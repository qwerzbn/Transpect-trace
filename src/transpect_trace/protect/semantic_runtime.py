"""Online local semantic retrieval, snapshot pinning, and optional reranking.

Key invariants:
- Single request deadline is threaded through chunking, embedding, lexical
  search, exact cosine search, optional reranking, and structured verification.
- Model-backed retrieval runs independently of hash matches. The standalone
  lexical backend never loads a model, a numerical library or a vector cache.
- Each request pins one immutable SQLite snapshot ID at start so concurrent
  index updates never mix versions mid-decision.
- Observe mode never blocks or degrades deterministic rules; enforce mode fails
  closed on timeout, partial coverage, or version/snapshot mismatch.
"""
from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import Future
from contextlib import closing, nullcontext
from array import array
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
from pathlib import Path
import queue
import secrets
import re
import sqlite3
import threading
import time
from typing import Callable, Iterable, Protocol, Sequence

from .request_budget import clamp_deadline
from .semantic_index import (
    Embedder,
    LexicalAnalyzer,
    SEMANTIC_CHUNKER_VERSION,
    SemanticIndexStore,
    SnapshotMetadata,
    chunk_semantic_text,
    l2_normalize,
    lexical_terms,
    unpack_vector,
)
from .semantic_verifier import (
    ChunkFeatures,
    SemanticThresholds,
    VerificationResult,
    extract_chunk_features,
    extract_lexical_features,
    fact_terms,
    verify_candidate,
    verify_lexical_candidate,
)

DEFAULT_EMBEDDING_MODEL = "BAAI/bge-small-zh-v1.5"


class SemanticRuntimeUnavailableError(RuntimeError):
    """Raised when a configured local semantic backend/model cannot be loaded."""


class Reranker(Protocol):
    """Optional local cross-encoder reranker over a small candidate set."""

    model_id: str

    def score_pairs(
        self,
        query: str,
        candidates: list[str],
        *,
        deadline: float | None = None,
    ) -> list[float]: ...


def _dot(a: tuple[float, ...] | list[float], b: tuple[float, ...] | list[float]) -> float:
    if len(a) != len(b) or not a or not all(math.isfinite(x) for x in (*a, *b)):
        raise ValueError("invalid semantic vector dimensions or values")
    return sum(x * y for x, y in zip(a, b))


def _local_model_digest(directory: Path, *, onnx: bool) -> str:
    """Bind embeddings to actual local weights, tokenizer and configuration."""
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise SemanticRuntimeUnavailableError("semantic model must be a local directory")
    if onnx:
        if not all((directory / name).is_file() for name in ("model.onnx", "tokenizer.json")):
            raise SemanticRuntimeUnavailableError("missing model.onnx or tokenizer.json")
        # Include external-data shards irrespective of their filename extension.
        paths = [p for p in directory.rglob("*") if p.is_file()
                 and p.name != "model-manifest.json"]
    else:
        paths = [p for p in directory.rglob("*") if p.is_file()
                 and p.suffix in {".safetensors", ".bin", ".onnx", ".json", ".txt", ".model", ".data"}
                 and p.name != "model-manifest.json"]
        if not any(p.suffix in {".safetensors", ".bin", ".onnx"} for p in paths):
            raise SemanticRuntimeUnavailableError("local semantic model weights are missing")
    digest = hashlib.sha256()
    for path in sorted(paths):
        if not path.is_file() or not path.resolve().is_relative_to(directory):
            raise SemanticRuntimeUnavailableError("missing or out-of-directory model file")
        digest.update(path.relative_to(directory).as_posix().encode() + b"\0")
        with path.open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()


class OnnxLocalEmbedder:
    """Lazy-loaded local ONNX/OpenVINO CPU embedder (e.g. bge-small-zh-v1.5).

    Requires optional dependencies ``onnxruntime``, ``tokenizers``, ``numpy``.
    """

    def __init__(
        self,
        model_dir: Path,
        *,
        model_id: str = DEFAULT_EMBEDDING_MODEL,
        model_version: str = "1.5",
        provider: str = "CPUExecutionProvider",
        max_tokens: int = 512,
        intra_op_threads: int = 2,
    ):
        self.model_dir = Path(model_dir)
        self.model_id = model_id
        self.model_fingerprint = _local_model_digest(self.model_dir, onnx=True)
        self.model_version = f"{model_version}+sha256:{self.model_fingerprint}"
        self.provider = provider
        self.backend = "openvino" if "OpenVINO" in provider else "onnxruntime"
        self.max_tokens = max_tokens
        self.intra_op_threads = intra_op_threads
        self.vector_dim = 512
        self._session = None
        self._tokenizer = None
        self._lock = threading.Lock()

    def _ensure_loaded(self) -> None:
        if self._session is not None and self._tokenizer is not None:
            return
        with self._lock:
            if self._session is not None and self._tokenizer is not None:
                return
            try:
                import numpy as np  # noqa: F401
                import onnxruntime as ort
                from tokenizers import Tokenizer
            except ImportError as error:
                raise SemanticRuntimeUnavailableError(
                    "ONNX semantic runtime requires optional dependencies: onnxruntime, tokenizers, numpy"
                ) from error
            model_path = self.model_dir / "model.onnx"
            tok_path = self.model_dir / "tokenizer.json"
            if not model_path.is_file() or not tok_path.is_file():
                raise SemanticRuntimeUnavailableError(
                    f"missing model.onnx or tokenizer.json under {self.model_dir}"
                )
            if _local_model_digest(self.model_dir, onnx=True) != self.model_fingerprint:
                raise SemanticRuntimeUnavailableError("model files changed before load")
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = self.intra_op_threads
            opts.inter_op_num_threads = 1
            opts.add_session_config_entry("session.intra_op.allow_spinning", "0")
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            if self.provider not in ort.get_available_providers():
                raise SemanticRuntimeUnavailableError(f"execution provider unavailable: {self.provider}")
            providers = [self.provider]
            self._session = ort.InferenceSession(str(model_path), sess_options=opts, providers=providers)
            self._tokenizer = Tokenizer.from_file(str(tok_path))
            # Never silently truncate inputs; chunker guarantees <= max_tokens.
            self._tokenizer.no_truncation()
            output_shape = self._session.get_outputs()[0].shape
            if isinstance(output_shape[-1], int):
                self.vector_dim = output_shape[-1]

    def warmup(self) -> None:
        self._ensure_loaded()
        self.embed(["预热文本"])

    def count_tokens(self, text: str) -> int:
        self._ensure_loaded()
        return len(self._tokenizer.encode(text).ids)

    def embed(self, texts: list[str], *, deadline: float | None = None) -> list[list[float]]:
        self._ensure_loaded()
        import numpy as np
        import onnxruntime as ort

        if not texts:
            return []
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic embedding deadline exceeded")
        encoded = [self._tokenizer.encode(t) for t in texts]
        for enc in encoded:
            if len(enc.ids) > self.max_tokens:
                raise ValueError(f"chunk length {len(enc.ids)} exceeds max_tokens={self.max_tokens}")
        max_len = max(len(enc.ids) for enc in encoded)
        input_ids = np.zeros((len(encoded), max_len), dtype=np.int64)
        attention_mask = np.zeros((len(encoded), max_len), dtype=np.int64)
        token_type_ids = np.zeros((len(encoded), max_len), dtype=np.int64)
        for row, enc in enumerate(encoded):
            length = len(enc.ids)
            input_ids[row, :length] = enc.ids
            attention_mask[row, :length] = enc.attention_mask
        inputs = {"input_ids": input_ids, "attention_mask": attention_mask}
        input_names = {item.name for item in self._session.get_inputs()}
        if "token_type_ids" in input_names:
            inputs["token_type_ids"] = token_type_ids
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic embedding deadline exceeded")
        run_options = ort.RunOptions()
        timer = None
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("semantic embedding deadline exceeded")
            timer = threading.Timer(remaining, lambda: setattr(run_options, "terminate", True))
            timer.daemon = True
            timer.start()
        try:
            outputs = self._session.run(None, inputs, run_options)[0]
        except Exception as error:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("semantic embedding deadline exceeded") from error
            raise
        finally:
            if timer is not None:
                timer.cancel()
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic embedding deadline exceeded")
        # CLS pooling (standard for BGE models) + L2 normalization.
        cls_vecs = outputs[:, 0, :] if outputs.ndim == 3 else outputs
        return [l2_normalize(vec.tolist()) for vec in cls_vecs]


class SentenceTransformerLocalEmbedder:
    """Lazy-loaded SentenceTransformer embedder supporting torch/onnx/openvino backends."""

    def __init__(
        self,
        model_name_or_path: str = DEFAULT_EMBEDDING_MODEL,
        *,
        model_version: str = "1.5",
        backend: str = "torch",
        max_tokens: int = 512,
    ):
        self.model_dir = Path(model_name_or_path)
        self.model_id = str(self.model_dir.resolve())
        self.model_fingerprint = _local_model_digest(self.model_dir, onnx=False)
        self.model_version = f"{model_version}+sha256:{self.model_fingerprint}"
        self.backend = backend
        self.max_tokens = max_tokens
        self.vector_dim = 512
        self._model = None
        self._lock = threading.Lock()

    def _ensure_loaded(self) -> None:
        if self._model is not None:
            return
        with self._lock:
            if self._model is not None:
                return
            try:
                from sentence_transformers import SentenceTransformer
            except ImportError as error:
                raise SemanticRuntimeUnavailableError(
                    "SentenceTransformer backend requires optional dependency: sentence-transformers"
                ) from error
            if _local_model_digest(self.model_dir, onnx=False) != self.model_fingerprint:
                raise SemanticRuntimeUnavailableError("model files changed before load")
            self._model = SentenceTransformer(
                self.model_id, backend=self.backend, local_files_only=True,
                trust_remote_code=False, device="cpu",
            )
            self.max_tokens = min(self.max_tokens, int(self._model.max_seq_length))
            dim = self._model.get_sentence_embedding_dimension()
            if isinstance(dim, int):
                self.vector_dim = dim

    def warmup(self) -> None:
        self._ensure_loaded()
        self.embed(["预热文本"])

    def count_tokens(self, text: str) -> int:
        self._ensure_loaded()
        return len(self._model.tokenizer.encode(text, truncation=False))

    def embed(self, texts: list[str], *, deadline: float | None = None) -> list[list[float]]:
        self._ensure_loaded()
        if not texts:
            return []
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic embedding deadline exceeded")
        for t in texts:
            if self.count_tokens(t) > self.max_tokens:
                raise ValueError(f"chunk exceeds max_tokens={self.max_tokens}")
        vectors = self._model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic embedding deadline exceeded")
        return [l2_normalize(vec.tolist()) for vec in vectors]


@dataclass(frozen=True)
class _IndexedChunk:
    chunk_id: str
    doc_id: str
    sensitivity: str
    scope: tuple[str, ...]
    vector: tuple[float, ...]
    features: ChunkFeatures


class SemanticSnapshotHandle:
    """Immutable in-memory + read-only SQLite handle for one pinned snapshot."""

    def __init__(self, metadata: SnapshotMetadata, db_path: Path):
        self.metadata = metadata
        self.db_path = db_path
        self._chunks: dict[str, _IndexedChunk] = {}
        self._chunk_list: tuple[_IndexedChunk, ...] = ()
        self._matrix = None
        stat = db_path.stat()
        self.file_identity = (stat.st_size, stat.st_mtime_ns)
        self._load()
        self.legacy_features = any(chunk.features.business is None for chunk in self._chunk_list)

    def _load(self) -> None:
        lexical = self.metadata.backend == "lexical"
        conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        try:
            docs: dict[str, tuple[str, tuple[str, ...]]] = {}
            for doc_id, sensitivity, scope_json in conn.execute(
                "SELECT doc_id, sensitivity, scope_json FROM documents"
            ).fetchall():
                docs[doc_id] = (sensitivity, tuple(json.loads(scope_json)))

            loaded: list[_IndexedChunk] = []
            for chunk_id, doc_id, blob, feat_json in conn.execute(
                "SELECT chunk_id, doc_id, embedding_blob, features_json FROM chunks"
            ).fetchall():
                sensitivity, scope = docs[doc_id]
                item = _IndexedChunk(
                    chunk_id=chunk_id,
                    doc_id=doc_id,
                    sensitivity=sensitivity,
                    scope=scope,
                    vector=() if lexical else array("f", unpack_vector(blob, self.metadata.vector_dim)),
                    features=ChunkFeatures.from_dict(json.loads(feat_json)),
                )
                self._chunks[chunk_id] = item
                loaded.append(item)
            self._chunk_list = tuple(loaded)
            if loaded and not lexical:
                try:
                    import numpy as np
                except ImportError:
                    pass  # The model-free test doubles remain usable without ML extras.
                else:
                    self._matrix = np.asarray([item.vector for item in loaded], dtype=np.float32)
        finally:
            conn.close()

    def vector_search(
        self,
        query_vector: list[float],
        *,
        top_k: int = 8,
        deadline: float | None = None,
    ) -> list[tuple[str, float]]:
        if self.metadata.backend == "lexical":
            raise ValueError("lexical snapshots contain no vectors")
        if len(query_vector) != self.metadata.vector_dim or not all(math.isfinite(x) for x in query_vector):
            raise ValueError("semantic query vector is invalid")
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic vector search deadline exceeded")
        if top_k == 0:
            return []
        if self._matrix is not None:
            import numpy as np
            # Avoid Python float objects and per-document dot-product loops.
            scores = np.einsum("ij,j->i", self._matrix, np.asarray(query_vector, dtype=np.float32))
            count = min(max(0, top_k), len(scores))
            indices = np.argpartition(-scores, count - 1)[:count] if count else []
            indices = sorted(indices, key=lambda idx: (-float(scores[idx]), self._chunk_list[idx].chunk_id))
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("semantic vector search deadline exceeded")
            return [(self._chunk_list[idx].chunk_id, float(scores[idx])) for idx in indices]
        scored: list[tuple[float, str]] = []
        for idx, item in enumerate(self._chunk_list):
            if not (idx & 0xFF) and deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("semantic vector search deadline exceeded")
            score = _dot(query_vector, item.vector)
            scored.append((score, item.chunk_id))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [(chunk_id, score) for score, chunk_id in scored[:top_k]]

    def open_search(self, deadline: float | None) -> sqlite3.Connection:
        """One read transaction per inspection, never shared with other threads."""
        conn = sqlite3.connect(self.db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0)
        try:
            if deadline is not None:
                conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 500)
            conn.execute("BEGIN")
            return conn
        except Exception:
            conn.close()
            raise

    def lexical_search(
        self,
        query_text: str,
        *,
        top_k: int = 8,
        deadline: float | None = None,
        features: ChunkFeatures | None = None,
        _connection: sqlite3.Connection | None = None,
    ) -> list[tuple[str, float]]:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic lexical search deadline exceeded")
        if features is not None and not (features.bound_facts or features.business):
            # No lexical candidate can satisfy the fact verifier. The
            # separate rules and verbatim fingerprints still cover this text.
            return []
        terms = list(dict.fromkeys(lexical_terms(query_text).split()))
        # Give exact relation hints their own lookup. Long shared boilerplate
        # must not displace the bound fact from the top-k before verification.
        groups = ([terms[:32]] if features is None else
                  [_sample_terms(fact_terms(features), 32), _sample_terms(terms, 48)])
        conn = _connection if _connection is not None else self.open_search(deadline)
        rows = {}
        try:
            for group in groups:
                if not group or len(rows) >= top_k:
                    continue
                fts_query = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in group)
                for cid, rank in conn.execute(
                    "SELECT chunk_id, bm25(chunks_fts) AS rank FROM chunks_fts "
                    "WHERE chunks_fts MATCH ? ORDER BY rank, chunk_id LIMIT ?",
                    (fts_query, top_k),
                ).fetchall():
                    rows.setdefault(cid, rank)
                    if len(rows) == top_k:
                        break
        except sqlite3.OperationalError as error:
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("semantic lexical search deadline exceeded") from error
            raise  # A broken lexical route is incomplete inspection, not zero matches.
        finally:
            if _connection is None:
                conn.close()
        # SQLite bm25 returns negative values (more negative = stronger match).
        results: list[tuple[str, float]] = []
        for chunk_id, raw_rank in rows.items():
            strength = max(0.0, -float(raw_rank))
            normalized = strength / (1.0 + strength)
            results.append((chunk_id, normalized))
        return results

    def chunk(self, chunk_id: str) -> _IndexedChunk | None:
        return self._chunks.get(chunk_id)


@dataclass(frozen=True)
class SemanticInspectionOutcome:
    """Coverage counts original positions; LRU counters count unique queries.

    A repeated position can use the fully verified result of identical text in
    the same request. Only complete inspection publishes any matches.
    """

    status: str  # completed | timeout | unconfigured | error | skipped_empty
    snapshot_id: str | None
    model_id: str | None
    model_version: str | None
    chunks_total: int
    chunks_checked: int
    embedding_cache_hits: int
    embedding_cache_misses: int
    matches: tuple[VerificationResult, ...] = ()
    error: str | None = None
    elapsed_ms: float = 0.0
    chunks_reused: int = 0
    chunks_incremental: int = 0

    @property
    def complete(self) -> bool:
        if self.error is not None or self.chunks_checked != self.chunks_total:
            return False
        return ((self.status == "completed" and self.chunks_total > 0)
                or (self.status == "skipped_empty" and self.chunks_total == 0))


def _sample_terms(terms: Sequence[str], limit: int) -> Sequence[str]:
    if len(terms) <= limit:
        return terms
    return [terms[i * (len(terms) - 1) // (limit - 1)] for i in range(limit)]


class SemanticRuntime:
    """Thread-safe online semantic retrieval + verification runtime."""

    def __init__(
        self,
        store: SemanticIndexStore,
        embedder: Embedder | LexicalAnalyzer,
        *,
        mode: str = "observe",  # observe | enforce
        enforced_scopes: Iterable[str] = (),
        thresholds: SemanticThresholds = SemanticThresholds(),
        top_k_vector: int = 6,
        top_k_lexical: int = 6,
        max_verify_candidates: int = 8,
        embedding_cache_size: int = 16_384,
        verification_cache_size: int = 32_768,
        hmac_key: bytes | None = None,
        reranker: Reranker | None = None,
        observation_sink: Callable[[dict], None] | None = None,
        observation_queue_size: int = 4,
        observation_max_bytes: int = 2 * 1024 * 1024,
        observation_timeout_seconds: float = 1.5,
    ):
        if mode not in ("observe", "enforce"):
            raise ValueError("semantic runtime mode must be 'observe' or 'enforce'")
        self.store = store
        self.embedder = embedder
        self.mode = mode
        self.enforced_scopes = frozenset(enforced_scopes)
        self.thresholds = thresholds
        self.lexical_only = isinstance(embedder, LexicalAnalyzer)
        if self.lexical_only and any(type(k) is not int or k < 1 for k in (top_k_lexical, max_verify_candidates)):
            raise ValueError("lexical retrieval requires positive candidate limits")
        self.top_k_vector = 0 if self.lexical_only else top_k_vector
        self.top_k_lexical = top_k_lexical
        self.max_verify_candidates = max_verify_candidates
        self.reranker = reranker
        if reranker is not None or thresholds.min_rerank_score is not None:
            raise ValueError("online reranking is not implemented; omit reranker and min_rerank_score")
        self._hmac_key = bytes(hmac_key) if hmac_key is not None else None

        self._lock = threading.Lock()
        self._snapshot_cache: dict[str, SemanticSnapshotHandle] = {}
        self._embedding_cache: OrderedDict[tuple[str, str, str, bytes], list[float]] = OrderedDict()
        self._embedding_cache_size = 0 if self.lexical_only else embedding_cache_size
        # Separate from vector reuse. Only complete, position-independent
        # verification evidence is kept here. Never cache a policy decision.
        if type(verification_cache_size) is not int or verification_cache_size < 0:
            raise ValueError("invalid semantic verification cache size")
        self._verification_limit = verification_cache_size
        self._verification: OrderedDict[tuple, tuple[VerificationResult, ...]] = OrderedDict()
        self._verification_weight = 0
        self._token_counts: OrderedDict[tuple, int] = OrderedDict()
        self._reuse_secret = secrets.token_bytes(32)
        self._precheck_slot = threading.BoundedSemaphore(1)
        # One background file precheck can coexist with a foreground review.
        # Inline fallback when the early lane is busy shares this same bound.
        self._large_slots = threading.BoundedSemaphore(2)
        self._observation_sink = observation_sink
        self._observation_queue = queue.Queue(maxsize=max(1, observation_queue_size))
        self._observation_max_bytes = observation_max_bytes
        self._observation_pending_bytes = 0
        self._observation_timeout = observation_timeout_seconds
        self._observation_thread = None
        self._observation_lock = threading.Lock()
        self._observation_stats = dict.fromkeys((
            "queued", "dropped", "completed", "timeouts", "errors", "sink_errors",
            "chunks_total", "chunks_checked", "chunks_reused",
        ), 0)

    def submit_observation(self, text: str, *, snapshot_id: str | None = None,
                           context: dict | None = None) -> bool:
        """Queue optional inspection without waiting for tokenization or inference.

        Only a bounded amount of plaintext stays in RAM. Results never change the
        already-computed decision; audit rows contain metadata, not query text.
        """
        if self.mode != "observe":
            return False
        if not text or len(text) > self._observation_max_bytes:
            with self._observation_lock:
                self._observation_stats["dropped"] += 1
            return False
        size = len(text.encode("utf-8", "surrogatepass"))
        context = context or {}
        category = context.get("source_category")
        metadata = {"source_category": category if category in (
            "user_prompt", "tool_output", "tool_input", "assistant_output", "assistant",
            "system", "system_prompt", "history", "file_content", "metadata",
            "user_input", "tool_result", "file", "raw_body", "generic", "tool_call_args",
            "user_attachment", "client_instructions", "environment_context", "system_developer_prompt",
            "model_output_history", "request_envelope", "network_egress",
        ) else "unknown"}
        trace, index = context.get("observation_id"), context.get("item_index")
        if (isinstance(trace, str) and re.fullmatch("[0-9a-f]{32}", trace)
                and type(index) is int and 0 <= index < 2**31):
            metadata.update(observation_id=trace, item_index=index)
        with self._observation_lock:
            if self._observation_pending_bytes + size > self._observation_max_bytes:
                self._observation_stats["dropped"] += 1
                return False
            try:
                if self._observation_thread is None:
                    worker = threading.Thread(
                        target=self._observe_worker, name="semantic-observe", daemon=True,
                    )
                    worker.start()
                    self._observation_thread = worker
                self._observation_queue.put_nowait((text, snapshot_id, metadata, size))
            except (queue.Full, RuntimeError, OSError):
                self._observation_stats["dropped"] += 1
                return False
            self._observation_pending_bytes += size
            self._observation_stats["queued"] += 1
        return True

    @property
    def observation_sink(self) -> Callable[[dict], None] | None:
        return self._observation_sink

    @observation_sink.setter
    def observation_sink(self, sink: Callable[[dict], None] | None) -> None:
        self._observation_sink = sink

    @property
    def observation_stats(self) -> dict:
        with self._observation_lock:
            stats = self._observation_stats
            return dict(stats, pending_bytes=self._observation_pending_bytes,
                        attempted=stats["queued"] + stats["dropped"],
                        pending=stats["queued"] - stats["completed"] - stats["timeouts"] - stats["errors"])

    def _observe_worker(self) -> None:
        while True:
            try:
                text, snapshot_id, context, size = self._observation_queue.get(timeout=30)
            except queue.Empty:
                with self._observation_lock:
                    if self._observation_queue.empty():
                        self._observation_thread = None
                        return
                continue
            result = "errors"
            total = checked = reused = 0
            try:
                outcome = self.inspect_text(
                    text, snapshot_id=snapshot_id,
                    deadline=time.monotonic() + self._observation_timeout,
                )
                row = {
                    "schema": "transpect.semantic.observation/1.0",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "snapshot_id": outcome.snapshot_id,
                    "model_id": outcome.model_id, "model_version": outcome.model_version,
                    "status": outcome.status, "elapsed_ms": outcome.elapsed_ms,
                    "chunks_total": outcome.chunks_total, "chunks_checked": outcome.chunks_checked,
                    "content_digest": self._chunk_key(text)[-1].hex(),
                    **context,
                    "chunks_reused": getattr(outcome, "chunks_reused", 0),
                    "matches": [{"doc_id": m.doc_id, "classification": m.classification,
                                 "cosine_score": m.cosine_score} for m in outcome.matches],
                }
                total, checked, reused = outcome.chunks_total, outcome.chunks_checked, row["chunks_reused"]
                if outcome.status == "timeout":
                    result = "timeouts"
                elif outcome.status in ("completed", "skipped_empty") and total == checked:
                    result = "completed"
                sink = self._observation_sink
                if sink is not None:
                    try:
                        sink(row)
                    except Exception:
                        with self._observation_lock:
                            self._observation_stats["sink_errors"] += 1
            except Exception:
                result = "errors"
            finally:
                # Drop the local reference as well as the queued reference.
                text = None
                with self._observation_lock:
                    self._observation_stats[result] += 1
                    self._observation_stats["chunks_total"] += total
                    self._observation_stats["chunks_checked"] += checked
                    self._observation_stats["chunks_reused"] += reused
                    self._observation_pending_bytes -= size
                self._observation_queue.task_done()

    def warmup(self) -> SnapshotMetadata:
        self.embedder.warmup()
        handle = self.pin_snapshot()
        return handle.metadata

    def _chunk_key(self, text: str) -> tuple[str, str, str, bytes]:
        encoded = text.encode("utf-8", "surrogatepass")
        digest = (
            hmac.new(self._hmac_key, encoded, hashlib.sha256).digest()
            if self._hmac_key is not None
            else hashlib.sha256(encoded).digest()
        )
        return (
            self.embedder.model_id,
            self.embedder.model_version,
            SEMANTIC_CHUNKER_VERSION,
            digest,
        )

    def pin_snapshot(self, snapshot_id: str | None = None) -> SemanticSnapshotHandle:
        """Verify and return an immutable snapshot handle for one request."""
        pointer = self.store.read_current_pointer()
        target_id = snapshot_id or (pointer["snapshot_id"] if pointer else None)
        if not target_id:
            raise ValueError("no semantic index snapshot published")
        with self._lock:
            cached = self._snapshot_cache.get(target_id)
            if cached is not None:
                stat = cached.db_path.stat()
                if cached.file_identity == (stat.st_size, stat.st_mtime_ns):
                    self._check_model_compatibility(cached.metadata)
                    self._check_features(cached)
                    return cached
        meta = self.store.verify_snapshot(target_id)
        self._check_model_compatibility(meta)
        handle = SemanticSnapshotHandle(meta, self.store.snapshot_path(target_id))
        self._check_features(handle)
        with self._lock:
            self._snapshot_cache[target_id] = handle
            # Keep at most 4 recent snapshots pinned in memory for in-flight requests.
            while len(self._snapshot_cache) > 4:
                oldest = next(iter(self._snapshot_cache))
                if oldest != target_id:
                    del self._snapshot_cache[oldest]
                else:
                    break
        return handle

    def _check_features(self, handle: SemanticSnapshotHandle) -> None:
        if self.mode == "enforce" and handle.legacy_features:
            raise ValueError("legacy semantic features require index rebuild before enforcement")

    def _check_model_compatibility(self, meta: SnapshotMetadata) -> None:
        if (
            (meta.backend == "lexical") != self.lexical_only
            or meta.model_id != self.embedder.model_id
            or meta.model_version != self.embedder.model_version
            or meta.vector_dim != self.embedder.vector_dim
            or meta.max_model_tokens != self.embedder.max_tokens
        ):
            raise ValueError(
                f"semantic snapshot model mismatch: snapshot={meta.model_id}@{meta.model_version} "
                f"runtime={self.embedder.model_id}@{self.embedder.model_version}"
            )

    def _text_digest(self, text: str) -> bytes:
        return hmac.digest(self._reuse_secret, text.encode("utf-8", "surrogatepass"), "sha256")

    def _count_tokens(self, text: str) -> int:
        # Splitting, shrinking and the final coverage pass may count the
        # very same segment repeatedly. Never retain the tokenizer input.
        key = (self.embedder.model_id, self.embedder.model_version, self._text_digest(text))
        with self._lock:
            cached = self._token_counts.get(key)
            if cached is not None:
                self._token_counts.move_to_end(key)
                return cached
        count = self.embedder.count_tokens(text)
        if type(count) is int and count > 0:
            with self._lock:
                self._token_counts[key] = count
                if len(self._token_counts) > self._verification_limit:
                    self._token_counts.popitem(last=False)
        return count

    def _verification_scope(self, meta: SnapshotMetadata) -> tuple:
        return (meta, self.mode, self.enforced_scopes, self.thresholds,
                self.top_k_lexical, self.top_k_vector, self.max_verify_candidates,
                self.embedder.model_id, self.embedder.model_version, SEMANTIC_CHUNKER_VERSION)

    def _remember_chunk(self, key: tuple, evidence: tuple[VerificationResult, ...]) -> None:
        with self._lock:
            if key in self._verification:
                return
            self._verification[key] = evidence
            self._verification_weight += 1 + len(evidence)
            while self._verification_weight > self._verification_limit:
                _, removed = self._verification.popitem(last=False)
                self._verification_weight -= 1 + len(removed)

    def precheck_text(self, text: str, *, deadline: float,
                      snapshot_id: str | None = None) -> SemanticInspectionOutcome:
        """Warm local evidence for explicitly supplied text. This cannot authorize a send."""
        if self.mode != "enforce":
            raise ValueError("prechecks require an enforced semantic runtime")
        return self.inspect_text(text, deadline=deadline, snapshot_id=snapshot_id)

    def start_precheck(self, text: str, *, deadline: float,
                       snapshot_id: str | None) -> Future | None:
        """Overlap a long item's semantics with its mandatory deterministic checks.

        No unbounded queue or detached authorization. The caller must await the
        result under the original deadline, or inspect inline when busy.
        """
        # Pure Python lexical checks contend with the rule scanner for the
        # GIL. They still benefit from file prechecks and incremental reuse.
        if (self.mode != "enforce" or self.lexical_only or len(text) < 4096
                or not self._precheck_slot.acquire(False)):
            return None
        result = Future()

        def run():
            try:
                result.set_result(self.precheck_text(text, deadline=deadline, snapshot_id=snapshot_id))
            except Exception:
                result.set_exception(RuntimeError("semantic precheck failed"))
            finally:
                self._precheck_slot.release()

        try:
            threading.Thread(target=run, name="semantic-precheck", daemon=True).start()
        except RuntimeError:
            self._precheck_slot.release()
            return None
        return result

    def inspect_text(
        self,
        text: str,
        *,
        deadline: float | None = None,
        snapshot_id: str | None = None,
    ) -> SemanticInspectionOutcome:
        """Pin one snapshot and verify each batch before embedding the next."""
        began = time.perf_counter()
        deadline = clamp_deadline(deadline)
        chunks = ()
        chunks_checked = chunks_reused = chunks_incremental = cache_hits = cache_misses = 0
        resolved_snapshot_id = snapshot_id
        best_per_doc: dict[str, VerificationResult] = {}
        acquired = False

        def check_deadline() -> None:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("semantic inspection deadline exceeded")

        def outcome(status: str, *, error: str | None = None) -> SemanticInspectionOutcome:
            matches = ()
            if status == "completed":
                if chunks_checked != len(chunks) or not chunks:
                    raise ValueError("incomplete semantic coverage")
                matches = tuple(sorted(
                    best_per_doc.values(),
                    key=lambda m: (m.corroboration_score, m.cosine_score), reverse=True,
                ))
            if status in ("completed", "skipped_empty"):
                check_deadline()
            return SemanticInspectionOutcome(
                status=status,
                snapshot_id=resolved_snapshot_id,
                model_id=self.embedder.model_id,
                model_version=self.embedder.model_version,
                chunks_total=len(chunks),
                chunks_checked=chunks_checked,
                chunks_reused=chunks_reused,
                chunks_incremental=chunks_incremental,
                embedding_cache_hits=cache_hits,
                embedding_cache_misses=cache_misses,
                matches=matches,
                error=error,
                elapsed_ms=round((time.perf_counter() - began) * 1000, 3),
            )

        try:
            check_deadline()
            if not text or not text.strip():
                return outcome("skipped_empty")
            if len(text) >= 4096:
                wait = None if deadline is None else max(0.0, deadline - time.monotonic())
                acquired = self._large_slots.acquire(timeout=wait)
                if not acquired:
                    raise TimeoutError
            check_deadline()
            handle = self.pin_snapshot(snapshot_id)
            meta = handle.metadata
            resolved_snapshot_id = meta.snapshot_id
            check_deadline()
            # Short one-off prompts and observers do not populate evidence.
            incremental = (self.mode == "enforce" and self._verification_limit > 0
                           and len(text) >= 1024 and isinstance(meta, SnapshotMetadata))
            scope = self._verification_scope(meta) if incremental else None
            chunks = chunk_semantic_text(
                text,
                chunk_tokens=meta.chunk_tokens,
                overlap_tokens=meta.overlap_tokens,
                max_model_tokens=meta.max_model_tokens,
                token_counter=self._count_tokens if incremental else self.embedder.count_tokens,
                deadline=deadline,
            )
            check_deadline()
            if not chunks:
                raise ValueError("semantic chunker returned no coverage for nonempty text")

            def verify_chunk(query: str, qvec: list[float] | array | None,
                             search: sqlite3.Connection | None) -> tuple[VerificationResult, ...]:
                verified_matches = []
                if qvec is None:
                    query_features = extract_lexical_features(query)
                    lex_hits = dict(handle.lexical_search(
                        query, features=query_features, top_k=self.top_k_lexical, deadline=deadline,
                        _connection=search))
                    ranked_ids = list(lex_hits)[:self.max_verify_candidates]
                else:
                    # Independent dual recall, even when one route finds nothing.
                    vec_hits = dict(handle.vector_search(qvec, top_k=self.top_k_vector, deadline=deadline))
                    check_deadline()
                    lex_hits = dict(handle.lexical_search(
                        query, top_k=self.top_k_lexical, deadline=deadline,
                        **({"_connection": search} if search is not None else {})))
                    check_deadline()
                    ranked_ids = sorted(
                        dict.fromkeys([*vec_hits, *lex_hits]),
                        key=lambda cid: 0.75 * max(0.0, vec_hits.get(cid, 0.0)) + 0.25 * lex_hits.get(cid, 0.0),
                        reverse=True,
                    )[:self.max_verify_candidates]
                    if not ranked_ids:
                        return ()
                    query_features = extract_chunk_features(query)
                for cid in ranked_ids:
                    check_deadline()
                    indexed = handle.chunk(cid)
                    if indexed is None:
                        raise ValueError("semantic candidate missing from pinned snapshot")
                    evidence = dict(
                        doc_id=indexed.doc_id,
                        chunk_id=indexed.chunk_id,
                        sensitivity=indexed.sensitivity,
                        scope=indexed.scope,
                        lexical_score=lex_hits.get(cid, 0.0),
                        thresholds=self.thresholds,
                    )
                    if qvec is None:
                        ver = verify_lexical_candidate(query_features, indexed.features, **evidence)
                    else:
                        cos = vec_hits.get(cid)
                        if cos is None:
                            cos = _dot(qvec, indexed.vector)
                        ver = verify_candidate(query_features, indexed.features, cosine_score=cos, **evidence)
                    if ver.classification == "NONE":
                        continue
                    verified_matches.append(ver)
                return tuple(verified_matches)

            def merge(evidence: tuple[VerificationResult, ...]) -> None:
                for ver in evidence:
                    prev = best_per_doc.get(ver.doc_id)
                    if prev is None or (
                        (ver.classification == "SEMANTIC_CORROBORATED", ver.corroboration_score, ver.cosine_score)
                        > (prev.classification == "SEMANTIC_CORROBORATED", prev.corroboration_score, prev.cosine_score)
                    ):
                        best_per_doc[ver.doc_id] = ver

            def embed_batch(queries):
                nonlocal cache_hits, cache_misses
                vectors: dict[str, list[float] | array] = {}
                pending: dict[str, tuple[str, str, str, bytes]] = {}
                for query in queries:
                    check_deadline()
                    key = self._chunk_key(query)
                    with self._lock:
                        cached = self._embedding_cache.get(key)
                        if cached is not None:
                            self._embedding_cache.move_to_end(key)
                    if cached is None:
                        pending[query] = key
                        cache_misses += 1
                    else:
                        vectors[query] = cached
                        cache_hits += 1

                if pending:
                    check_deadline()
                    batch_vecs = self.embedder.embed(list(pending), deadline=deadline)
                    check_deadline()
                    if len(batch_vecs) != len(pending):
                        raise ValueError("embedder returned mismatched batch size")
                    for query, vec in zip(pending, batch_vecs):
                        check_deadline()
                        norm_vec = l2_normalize(vec)
                        if len(norm_vec) != meta.vector_dim:
                            raise ValueError("embedding vector dimension mismatch")
                        vectors[query] = norm_vec
                    if self._embedding_cache_size > 0:
                        for query, key in pending.items():
                            check_deadline()
                            packed = array("f", vectors[query])
                            with self._lock:
                                self._embedding_cache[key] = packed
                                self._embedding_cache.move_to_end(key)
                                while len(self._embedding_cache) > self._embedding_cache_size:
                                    self._embedding_cache.popitem(last=False)

                return vectors

            # Match exact text and its two neighbours. Re-chunking an edit
            # automatically invalidates overlapping or shifted boundaries.
            digests = [b""]
            if incremental:
                for chunk in chunks:
                    check_deadline()
                    digests.append(self._text_digest(chunk.text))
                digests.append(b"")
            verified: set[str] = set()
            # Use one read transaction for this request on both backends.
            connection = (closing(handle.open_search(deadline))
                          if isinstance(handle, SemanticSnapshotHandle) else nullcontext())
            with connection as search:
                for start in range(0, len(chunks), 16):
                    batch = chunks[start:start + 16]
                    work = {}
                    for offset, chunk in enumerate(batch, start):
                        check_deadline()
                        query = chunk.text
                        if query in verified or query in work:
                            continue
                        key = evidence = None
                        if incremental:
                            key = (scope, digests[offset], digests[offset + 1], digests[offset + 2])
                            with self._lock:
                                evidence = self._verification.get(key)
                                if evidence is not None:
                                    self._verification.move_to_end(key)
                        work[query] = key, evidence
                    vectors = {} if self.lexical_only else embed_batch(
                        query for query, (_, evidence) in work.items() if evidence is None
                    )
                    for chunk in batch:
                        check_deadline()
                        query = chunk.text
                        if query in verified:
                            chunks_reused += 1
                        else:
                            key, evidence = work[query]
                            if evidence is None:
                                evidence = verify_chunk(query, vectors.get(query), search)
                                check_deadline()
                                if key is not None:
                                    if self._verification_scope(meta) != scope:
                                        raise ValueError("semantic policy changed")
                                    # A retry can resume after the last fully
                                    # verified chunk, even if a later batch times out.
                                    self._remember_chunk(key, evidence)
                            else:
                                chunks_incremental += 1
                            merge(evidence)
                            verified.add(query)
                        chunks_checked += 1
            if incremental and self._verification_scope(meta) != scope:
                raise ValueError("semantic policy changed")
            return outcome("completed")
        except TimeoutError:
            return outcome("timeout", error="semantic inspection deadline exceeded")
        except Exception as error:
            # Backends may include input text in their exception messages.
            return outcome("error", error=f"semantic inspection failed ({type(error).__name__})")
        finally:
            if acquired:
                self._large_slots.release()

    def scope_enforced(self, scopes: Iterable[str]) -> bool:
        if self.mode != "enforce":
            return False
        if not self.enforced_scopes:
            return False
        return bool(self.enforced_scopes & set(scopes))
