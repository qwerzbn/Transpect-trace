"""Offline semantic index builder and atomic SQLite snapshot store.

Persists document metadata, versioned chunk positions, FTS5 lexical tokens,
structured corroboration features, and optional L2-normalized dense embeddings
in a gate-private SQLite snapshot. Index files are sensitive assets and must be
stored under the gate account directory alongside the encrypted archive.
"""
from __future__ import annotations

from array import array
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from itertools import islice
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import time
import unicodedata
from typing import Callable, Iterable, Protocol
import uuid

from .file_extract import extract_text
from .semantic_registry import SemanticDocumentSpec, load_registry_manifest
from .semantic_verifier import (
    FEATURE_VERSION, ChunkFeatures, extract_chunk_features, extract_lexical_features, fact_terms,
)

INDEX_SCHEMA_VERSION = "transpect.protect.semantic-index/2.0"
SEMANTIC_CHUNKER_VERSION = "para-token-window/2"
# Bump when lexical extraction changes without changing the readable feature
# format. Earlier snapshots have SQLite's default user_version of zero.
_LEXICAL_EXTRACTOR_VERSION = 1
DEFAULT_CHUNK_TOKENS = 256
DEFAULT_OVERLAP_TOKENS = 64
DEFAULT_MAX_MODEL_TOKENS = 512

_TOKEN_RE = re.compile(r"[\u3400-\u9fff]|[^\W_]+|_|[^\s\w]")
_LEX_WORD_RE = re.compile(r"[a-z0-9_]{2,32}|[\u3400-\u9fff]+")


class Embedder(Protocol):
    """Local embedding model interface (real ONNX/OpenVINO/ST or test double)."""

    model_id: str
    model_version: str
    backend: str
    max_tokens: int
    vector_dim: int

    def warmup(self) -> None: ...

    def count_tokens(self, text: str) -> int: ...

    def embed(self, texts: list[str], *, deadline: float | None = None) -> list[list[float]]: ...


def estimate_token_units(text: str) -> list[tuple[int, int]]:
    """Return (char_start, char_end) units covering every non-whitespace character.

    These are only size estimates, not a tokenizer or a token-limit guarantee.
    A configured model's counter, including its special tokens, checks each chunk.
    """
    return list(_token_units(text))


def _token_units(text: str):
    for match in _TOKEN_RE.finditer(text):
        start, end = match.start(), match.end()
        if end - start <= 6:
            yield start, end
        else:
            for sub in range(start, end, 6):
                yield sub, min(end, sub + 6)


class LexicalAnalyzer:
    """Explicit model-free index backend. No embedding API or model assets."""

    __slots__ = ()
    backend = "lexical"
    model_id = "lexical-zh"
    model_version = "1"
    vector_dim = 0
    max_tokens = DEFAULT_MAX_MODEL_TOKENS

    def warmup(self) -> None:
        pass

    def count_tokens(self, text: str) -> int:
        # Same six-character units as estimate_token_units, without allocating
        # coordinate pairs for token-count-only passes over long requests.
        return sum((len(token) + 5) // 6 for token in _TOKEN_RE.findall(text))


def _validate_backend(backend: str, model_id: str, version: str, dim: int, limit: int) -> None:
    """Reserve the zero-dimensional representation for one exact identity."""
    if type(dim) is not int or type(limit) is not int or not 1 <= limit <= 65536:
        raise ValueError("invalid semantic backend dimensions")
    if backend == LexicalAnalyzer.backend or model_id == LexicalAnalyzer.model_id:
        if (backend, model_id, version, dim, limit) != (
            LexicalAnalyzer.backend, LexicalAnalyzer.model_id, LexicalAnalyzer.model_version,
            LexicalAnalyzer.vector_dim, LexicalAnalyzer.max_tokens,
        ):
            raise ValueError("invalid lexical backend identity")
    elif not 1 <= dim <= 65536:
        raise ValueError("invalid embedding dimension")


def _prepare_analyzer(analyzer: Embedder | LexicalAnalyzer) -> None:
    analyzer.warmup()
    _validate_backend(analyzer.backend, analyzer.model_id, analyzer.model_version,
                      analyzer.vector_dim, analyzer.max_tokens)
    if (analyzer.backend == LexicalAnalyzer.backend) != isinstance(analyzer, LexicalAnalyzer):
        raise ValueError("lexical indexing requires LexicalAnalyzer")


def lexical_terms(text: str) -> str:
    """Build FTS5-friendly space-separated tokens (ASCII words + CJK bigrams)."""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    terms: list[str] = []
    for match in _LEX_WORD_RE.finditer(normalized):
        token = match.group(0)
        if "\u3400" <= token[0] <= "\u9fff":
            if len(token) == 1:
                terms.append(token)
            else:
                terms.extend(token[i:i + 2] for i in range(len(token) - 1))
        else:
            terms.append(token)
    return " ".join(terms)


@dataclass(frozen=True)
class SemanticTextChunk:
    """One bounded chunk guaranteed not to exceed ``max_model_tokens``."""

    chunk_index: int
    char_start: int
    char_end: int
    token_count: int
    text: str


def chunk_semantic_text(
    text: str,
    *,
    chunk_tokens: int = DEFAULT_CHUNK_TOKENS,
    overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
    max_model_tokens: int = DEFAULT_MAX_MODEL_TOKENS,
    token_counter: Callable[[str], int] | None = None,
    deadline: float | None = None,
) -> tuple[SemanticTextChunk, ...]:
    """Split text by paragraphs first, then sliding token windows.

    Never silently truncates text exceeding ``max_model_tokens``: oversized
    paragraphs are recursively split into overlapping windows whose token count
    is strictly verified against ``max_model_tokens``.
    """
    if any(type(value) is not int for value in (chunk_tokens, overlap_tokens, max_model_tokens)):
        raise ValueError("chunk sizes must be integers")
    if chunk_tokens <= 0 or max_model_tokens <= 0:
        raise ValueError("chunk_tokens and max_model_tokens must be positive")
    if chunk_tokens > max_model_tokens:
        raise ValueError("chunk_tokens cannot exceed max_model_tokens (truncation forbidden)")
    if not 0 <= overlap_tokens < chunk_tokens:
        raise ValueError("overlap_tokens must satisfy 0 <= overlap_tokens < chunk_tokens")
    if not text or not text.strip():
        return ()

    def count_toks(segment: str) -> int:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic chunking deadline exceeded")
        count = token_counter(segment) if token_counter is not None else len(estimate_token_units(segment))
        if type(count) is not int or count < 0 or (segment.strip() and count == 0):
            raise ValueError("token counter returned an invalid token count")
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("semantic tokenization deadline exceeded")
        return count

    raw_spans: list[tuple[int, int]] = []
    current_start: int | None = None
    current_end: int = 0

    def emit_oversized(start: int, end: int) -> None:
        # One extra unit differentiates an exact final window from a
        # nonfinal one. Never allocate a tuple for every token in a long log.
        remaining = _token_units(text[start:end])
        units = list(islice(remaining, chunk_tokens + 1))
        while units:
            window_end_idx = min(len(units), chunk_tokens)
            sub_start = start + units[0][0]
            sub_end = start + units[window_end_idx - 1][1]
            # Shrink if the real model tokenizer reports more tokens than estimated.
            size = count_toks(text[sub_start:sub_end]) if token_counter is not None else window_end_idx
            while window_end_idx > 1 and size > max_model_tokens:
                window_end_idx = max(1, window_end_idx * 3 // 4)
                sub_end = start + units[window_end_idx - 1][1]
                size = count_toks(text[sub_start:sub_end])
            if size > max_model_tokens:
                # Single unit still exceeded model limit -> split by characters.
                char_pos = sub_start
                while char_pos < sub_end:
                    char_step = max(1, (sub_end - char_pos) // 2)
                    piece_end = min(sub_end, char_pos + char_step)
                    while piece_end > char_pos + 1 and count_toks(text[char_pos:piece_end]) > max_model_tokens:
                        piece_end = char_pos + max(1, (piece_end - char_pos) // 2)
                    if count_toks(text[char_pos:piece_end]) > max_model_tokens:
                        raise ValueError("single character exceeds max_model_tokens")
                    raw_spans.append((char_pos, piece_end))
                    char_pos = piece_end
            else:
                raw_spans.append((sub_start, sub_end))
            if window_end_idx >= len(units):
                break
            # Shrinking changes the number of covered units. Advancing by the
            # original step can skip entire intervals (and the final suffix).
            advance = max(1, window_end_idx - overlap_tokens)
            del units[:advance]
            units.extend(islice(remaining, advance))

    for paragraph in re.finditer(r"[^\n]+(?:\n(?!\n)[^\n]*)*", text):
        p_start, p_end = paragraph.span()
        if not text[p_start:p_end].strip():
            continue
        p_tokens = count_toks(text[p_start:p_end])
        if p_tokens > chunk_tokens:
            if current_start is not None:
                raw_spans.append((current_start, current_end))
                current_start = None
            emit_oversized(p_start, p_end)
            continue
        if current_start is None:
            current_start, current_end = p_start, p_end
        else:
            merged_tokens = count_toks(text[current_start:p_end])
            if merged_tokens <= chunk_tokens:
                current_end = p_end
            else:
                raw_spans.append((current_start, current_end))
                current_start, current_end = p_start, p_end

    if current_start is not None:
        raw_spans.append((current_start, current_end))

    result: list[SemanticTextChunk] = []
    for chunk_index, (start, end) in enumerate(raw_spans):
        segment = text[start:end]
        tok_count = count_toks(segment)
        if tok_count > max_model_tokens:
            raise ValueError(
                f"chunk {chunk_index} token_count={tok_count} exceeds max_model_tokens={max_model_tokens}"
            )
        result.append(
            SemanticTextChunk(
                chunk_index=chunk_index,
                char_start=start,
                char_end=end,
                token_count=tok_count,
                text=segment,
            )
        )
    covered_until = 0
    for chunk in result:
        if text[covered_until:chunk.char_start].strip():
            raise ValueError("semantic chunking left uncovered text")
        covered_until = max(covered_until, chunk.char_end)
    if text[covered_until:].strip():
        raise ValueError("semantic chunking left an uncovered suffix")
    return tuple(result)


def l2_normalize(vector: Iterable[float]) -> list[float]:
    values = [float(v) for v in vector]
    if not values or not all(math.isfinite(v) for v in values):
        raise ValueError("embedding vector must be nonempty and finite")
    norm = math.sqrt(sum(v * v for v in values))
    if not math.isfinite(norm) or norm <= 0.0:
        raise ValueError("zero or invalid norm embedding vector")
    return [v / norm for v in values]


def pack_vector(vector: Iterable[float]) -> bytes:
    arr = array("f", l2_normalize(vector))
    return arr.tobytes()


def unpack_vector(blob: bytes, expected_dim: int) -> tuple[float, ...]:
    if type(expected_dim) is not int or not 1 <= expected_dim <= 65536:
        raise ValueError("invalid embedding dimension")
    arr = array("f")
    arr.frombytes(blob)
    if len(arr) != expected_dim:
        raise ValueError(f"vector dimension mismatch: {len(arr)} != {expected_dim}")
    if not all(math.isfinite(v) for v in arr) or not math.isclose(
            sum(v * v for v in arr), 1.0, rel_tol=1e-4, abs_tol=1e-5):
        raise ValueError("snapshot embedding must be finite and L2-normalized")
    return tuple(arr)


def _chunk_hmac(text: str, key: bytes | None) -> str:
    data = text.encode("utf-8", "surrogatepass")
    if key is not None:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
    try:
        with tmp.open("wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _read_json(path: Path) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate semantic snapshot metadata field")
            result[key] = value
        return result
    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("invalid semantic snapshot metadata")
    return value


def _lexical_version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def _init_schema(conn: sqlite3.Connection, *, lexical_version: int = 0) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode = DELETE;
        PRAGMA synchronous = FULL;
        CREATE TABLE index_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE documents (
            doc_id TEXT PRIMARY KEY,
            version TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            scope_json TEXT NOT NULL,
            source_sha256 TEXT NOT NULL,
            chunk_count INTEGER NOT NULL
        );
        CREATE TABLE chunks (
            chunk_id TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            char_start INTEGER NOT NULL,
            char_end INTEGER NOT NULL,
            token_count INTEGER NOT NULL,
            chunk_hmac TEXT NOT NULL,
            embedding_blob BLOB NOT NULL,
            features_json TEXT NOT NULL,
            FOREIGN KEY (doc_id) REFERENCES documents(doc_id)
        );
        CREATE INDEX idx_chunks_doc ON chunks(doc_id, chunk_index);
        CREATE VIRTUAL TABLE chunks_fts USING fts5(
            chunk_id UNINDEXED,
            doc_id UNINDEXED,
            terms
        );
        """
    )
    if lexical_version:
        conn.execute(f"PRAGMA user_version = {lexical_version}")


@dataclass(frozen=True)
class SnapshotMetadata:
    snapshot_id: str
    schema_version: str
    registry_version: str
    model_id: str
    model_version: str
    backend: str
    chunker_version: str
    chunk_tokens: int
    overlap_tokens: int
    max_model_tokens: int
    vector_dim: int
    document_count: int
    chunk_count: int
    created_at: str
    sqlite_sha256: str


class SemanticIndexStore:
    """Manages immutable, atomically published SQLite semantic index snapshots."""

    CURRENT_POINTER = "current-snapshot.json"

    def __init__(self, index_dir: Path, *, hmac_key: bytes | None = None):
        self.index_dir = Path(index_dir)
        self.index_dir.mkdir(parents=True, exist_ok=True)
        self._hmac_key = bytes(hmac_key) if hmac_key is not None else None

    def current_pointer_path(self) -> Path:
        return self.index_dir / self.CURRENT_POINTER

    def read_current_pointer(self) -> dict | None:
        pointer = self.current_pointer_path()
        if not pointer.exists():
            return None
        value = _read_json(pointer)
        self.snapshot_path(value.get("snapshot_id"))
        return value

    def snapshot_path(self, snapshot_id: str) -> Path:
        if not isinstance(snapshot_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{8,96}", snapshot_id):
            raise ValueError(f"invalid snapshot_id: {snapshot_id!r}")
        return self.index_dir / f"snapshot-{snapshot_id}.sqlite"

    def snapshot_metadata_path(self, snapshot_id: str) -> Path:
        return self.snapshot_path(snapshot_id).with_suffix(".json")

    def _publish(self, metadata: SnapshotMetadata) -> None:
        # Each snapshot keeps its own expected digest, including after the
        # current pointer advances. Old snapshots never trust their own bytes.
        _atomic_write_json(self.snapshot_metadata_path(metadata.snapshot_id), metadata.__dict__)
        self.verify_snapshot(metadata.snapshot_id)
        _atomic_write_json(self.current_pointer_path(), metadata.__dict__)

    def build_from_registry(
        self,
        registry_dir: Path,
        embedder: Embedder | LexicalAnalyzer,
        *,
        chunk_tokens: int = DEFAULT_CHUNK_TOKENS,
        overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
        previous_snapshot_id: str | None = None,
    ) -> SnapshotMetadata:
        """Build or incrementally update a snapshot from an explicit registry directory."""
        manifest, loaded = load_registry_manifest(registry_dir)
        return self.build_from_documents(
            documents=[
                (spec, extract_text(Path(spec.path).name, data))
                for spec, data in loaded.values()
            ],
            registry_version=manifest.registry_version,
            embedder=embedder,
            chunk_tokens=chunk_tokens,
            overlap_tokens=overlap_tokens,
            previous_snapshot_id=previous_snapshot_id,
        )

    def build_from_documents(
        self,
        *,
        documents: Iterable[tuple[SemanticDocumentSpec, str]],
        registry_version: str,
        embedder: Embedder | LexicalAnalyzer,
        chunk_tokens: int = DEFAULT_CHUNK_TOKENS,
        overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
        previous_snapshot_id: str | None = None,
    ) -> SnapshotMetadata:
        """Atomically construct and publish a new immutable SQLite snapshot.

        If ``previous_snapshot_id`` is provided and uses the exact same model,
        chunker, lexical extractor and parameters, unchanged documents (matching ``doc_id``,
        ``version``, ``source_sha256``) reuse their previously computed chunks
        and embeddings while updated/deleted documents are reflected in the new
        snapshot.
        """
        _prepare_analyzer(embedder)
        max_model_tokens = embedder.max_tokens
        chunk_semantic_text("", chunk_tokens=chunk_tokens, overlap_tokens=overlap_tokens,
                            max_model_tokens=max_model_tokens)
        if any(not isinstance(v, str) or not v or len(v) > 1024
               for v in (registry_version, embedder.model_id, embedder.model_version, embedder.backend)):
            raise ValueError("invalid semantic model or registry metadata")
        docs_list = list(documents)
        if len(docs_list) > 4096 or len({spec.doc_id for spec, _ in docs_list}) != len(docs_list):
            raise ValueError("invalid or duplicate semantic document registrations")
        snapshot_id = f"snap_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:12]}"
        tmp_db = self.index_dir / f".snapshot-{snapshot_id}.sqlite.tmp"
        final_db = self.snapshot_path(snapshot_id)

        lexical = isinstance(embedder, LexicalAnalyzer)
        reusable_docs: dict[str, tuple[str, str]] = {}
        prev_conn: sqlite3.Connection | None = None
        if previous_snapshot_id is not None:
            self.verify_snapshot(previous_snapshot_id)
            prev_path = self.snapshot_path(previous_snapshot_id)
            if prev_path.exists():
                prev_conn = sqlite3.connect(f"file:{prev_path}?mode=ro", uri=True)
                meta = dict(prev_conn.execute("SELECT key, value FROM index_meta").fetchall())
                same_params = (
                    meta.get("model_id") == embedder.model_id
                    and meta.get("model_version") == embedder.model_version
                    and meta.get("backend") == embedder.backend
                    and meta.get("chunker_version") == SEMANTIC_CHUNKER_VERSION
                    and int(meta.get("chunk_tokens", "-1")) == chunk_tokens
                    and int(meta.get("overlap_tokens", "-1")) == overlap_tokens
                    and int(meta.get("max_model_tokens", "-1")) == max_model_tokens
                    and int(meta.get("vector_dim", "-1")) == embedder.vector_dim
                    and (not lexical or _lexical_version(prev_conn) == _LEXICAL_EXTRACTOR_VERSION)
                )
                if same_params:
                    for doc_id, version, src_sha in prev_conn.execute(
                        "SELECT doc_id, version, source_sha256 FROM documents"
                    ).fetchall():
                        reusable_docs[doc_id] = (version, src_sha)
                else:
                    prev_conn.close()
                    prev_conn = None

        total_chunks = 0
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            conn = sqlite3.connect(str(tmp_db))
            try:
                _init_schema(conn, lexical_version=_LEXICAL_EXTRACTOR_VERSION if lexical else 0)
                for spec, text in docs_list:
                    can_reuse = (
                        prev_conn is not None
                        and reusable_docs.get(spec.doc_id) == (spec.version, spec.source_sha256)
                    )
                    if can_reuse and prev_conn is not None:
                        prev_chunks = prev_conn.execute(
                            "SELECT chunk_id, chunk_index, char_start, char_end, token_count, "
                            "chunk_hmac, embedding_blob, features_json FROM chunks WHERE doc_id = ? "
                            "ORDER BY chunk_index",
                            (spec.doc_id,),
                        ).fetchall()
                        # Older features remain readable for inspection. Rebuild the
                        # whole document before publishing a new snapshot, even
                        # if the source file and embedding model are unchanged.
                        can_reuse = bool(prev_chunks) and all(
                            json.loads(row[-1]).get("feature_version") == FEATURE_VERSION
                            for row in prev_chunks
                        )
                    if can_reuse and prev_conn is not None:
                        prev_fts = dict(
                            prev_conn.execute(
                                "SELECT chunk_id, terms FROM chunks_fts WHERE doc_id = ?",
                                (spec.doc_id,),
                            ).fetchall()
                        )
                        conn.execute(
                            "INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                spec.doc_id,
                                spec.version,
                                spec.sensitivity,
                                json.dumps(list(spec.scope)),
                                spec.source_sha256,
                                len(prev_chunks),
                            ),
                        )
                        for row in prev_chunks:
                            cid = row[0]
                            conn.execute(
                                "INSERT INTO chunks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (cid, spec.doc_id, *row[1:]),
                            )
                            conn.execute(
                                "INSERT INTO chunks_fts (chunk_id, doc_id, terms) VALUES (?, ?, ?)",
                                (cid, spec.doc_id, prev_fts[cid]),
                            )
                            total_chunks += 1
                        continue

                    chunks = chunk_semantic_text(
                        text,
                        chunk_tokens=chunk_tokens,
                        overlap_tokens=overlap_tokens,
                        max_model_tokens=max_model_tokens,
                        token_counter=embedder.count_tokens,
                    )
                    vectors = None
                    if not lexical:
                        vectors = embedder.embed([c.text for c in chunks]) if chunks else []
                        if len(vectors) != len(chunks):
                            raise ValueError("embedder returned mismatched vector count")

                    conn.execute(
                        "INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            spec.doc_id,
                            spec.version,
                            spec.sensitivity,
                            json.dumps(list(spec.scope)),
                            spec.source_sha256,
                            len(chunks),
                        ),
                    )
                    for i, chunk in enumerate(chunks):
                        chunk_id = f"{spec.doc_id}#{spec.version}:{chunk.chunk_index}"
                        terms = lexical_terms(chunk.text)
                        if vectors is None:
                            blob = b""
                            features = extract_lexical_features(chunk.text, registered=True)
                            terms += " " + " ".join(fact_terms(features))
                        else:
                            vec = vectors[i]
                            if len(vec) != embedder.vector_dim:
                                raise ValueError(
                                    f"embedder vector_dim mismatch: {len(vec)} != {embedder.vector_dim}"
                                )
                            blob = pack_vector(vec)
                            features = extract_chunk_features(chunk.text, registered=True)
                        conn.execute(
                            "INSERT INTO chunks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                chunk_id,
                                spec.doc_id,
                                chunk.chunk_index,
                                chunk.char_start,
                                chunk.char_end,
                                chunk.token_count,
                                _chunk_hmac(chunk.text, self._hmac_key),
                                blob,
                                json.dumps(features.to_dict(), ensure_ascii=False, separators=(",", ":")),
                            ),
                        )
                        conn.execute(
                            "INSERT INTO chunks_fts (chunk_id, doc_id, terms) VALUES (?, ?, ?)",
                            (chunk_id, spec.doc_id, terms),
                        )
                        total_chunks += 1

                meta_rows = {
                    "snapshot_id": snapshot_id,
                    "schema_version": INDEX_SCHEMA_VERSION,
                    "registry_version": registry_version,
                    "model_id": embedder.model_id,
                    "model_version": embedder.model_version,
                    "backend": embedder.backend,
                    "chunker_version": SEMANTIC_CHUNKER_VERSION,
                    "chunk_tokens": str(chunk_tokens),
                    "overlap_tokens": str(overlap_tokens),
                    "max_model_tokens": str(max_model_tokens),
                    "vector_dim": str(embedder.vector_dim),
                    "document_count": str(len(docs_list)),
                    "chunk_count": str(total_chunks),
                    "created_at": created_at,
                }
                conn.executemany(
                    "INSERT INTO index_meta (key, value) VALUES (?, ?)",
                    list(meta_rows.items()),
                )
                conn.commit()
            finally:
                conn.close()

            with tmp_db.open("rb") as stream:
                sqlite_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
            os.replace(tmp_db, final_db)
        except Exception:
            tmp_db.unlink(missing_ok=True)
            raise
        finally:
            if prev_conn is not None:
                prev_conn.close()

        metadata = SnapshotMetadata(
            snapshot_id=snapshot_id,
            schema_version=INDEX_SCHEMA_VERSION,
            registry_version=registry_version,
            model_id=embedder.model_id,
            model_version=embedder.model_version,
            backend=embedder.backend,
            chunker_version=SEMANTIC_CHUNKER_VERSION,
            chunk_tokens=chunk_tokens,
            overlap_tokens=overlap_tokens,
            max_model_tokens=max_model_tokens,
            vector_dim=embedder.vector_dim,
            document_count=len(docs_list),
            chunk_count=total_chunks,
            created_at=created_at,
            sqlite_sha256=sqlite_sha256,
        )
        self._publish(metadata)
        return metadata

    def remove_documents(
        self,
        doc_ids: Iterable[str],
        *,
        embedder: Embedder | LexicalAnalyzer | None = None,
    ) -> SnapshotMetadata:
        """Publish a new immutable snapshot with ``doc_ids`` removed."""
        pointer = self.read_current_pointer()
        if pointer is None:
            raise ValueError("no current semantic index snapshot to update")
        old_id = pointer["snapshot_id"]
        self.verify_snapshot(old_id)
        old_path = self.snapshot_path(old_id)
        remove_set = set(doc_ids)
        if any(not isinstance(doc_id, str) or not doc_id for doc_id in remove_set):
            raise ValueError("invalid document ID to remove")
        snapshot_id = f"snap_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:12]}"
        tmp_db = self.index_dir / f".snapshot-{snapshot_id}.sqlite.tmp"
        final_db = self.snapshot_path(snapshot_id)
        created_at = datetime.now(timezone.utc).isoformat()

        prev_conn = sqlite3.connect(f"file:{old_path}?mode=ro", uri=True)
        try:
            meta = dict(prev_conn.execute("SELECT key, value FROM index_meta").fetchall())
            if embedder is not None:
                _prepare_analyzer(embedder)
            if embedder is not None and (
                meta.get("model_id") != embedder.model_id
                or meta.get("model_version") != embedder.model_version
                or meta.get("backend") != embedder.backend
                or int(meta.get("vector_dim", "-1")) != embedder.vector_dim
                or int(meta.get("max_model_tokens", "-1")) != embedder.max_tokens
            ):
                raise ValueError("embedder mismatch when removing documents from snapshot")
            conn = sqlite3.connect(str(tmp_db))
            try:
                version = _lexical_version(prev_conn) if meta["backend"] == LexicalAnalyzer.backend else 0
                _init_schema(conn, lexical_version=version)
                kept_docs = 0
                kept_chunks = 0
                kept_sources = []
                for row in prev_conn.execute(
                    "SELECT doc_id, version, sensitivity, scope_json, source_sha256, chunk_count FROM documents"
                ).fetchall():
                    if row[0] in remove_set:
                        continue
                    conn.execute("INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?)", row)
                    kept_docs += 1
                    kept_sources.append(list(row[:5]))
                for row in prev_conn.execute(
                    "SELECT chunk_id, doc_id, chunk_index, char_start, char_end, token_count, "
                    "chunk_hmac, embedding_blob, features_json FROM chunks"
                ).fetchall():
                    if row[1] in remove_set:
                        continue
                    conn.execute("INSERT INTO chunks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
                    kept_chunks += 1
                for row in prev_conn.execute(
                    "SELECT chunk_id, doc_id, terms FROM chunks_fts"
                ).fetchall():
                    if row[1] in remove_set:
                        continue
                    conn.execute(
                        "INSERT INTO chunks_fts (chunk_id, doc_id, terms) VALUES (?, ?, ?)",
                        row,
                    )
                meta["snapshot_id"] = snapshot_id
                meta["document_count"] = str(kept_docs)
                meta["chunk_count"] = str(kept_chunks)
                meta["created_at"] = created_at
                meta["registry_version"] = "semreg/2:" + hashlib.sha256(json.dumps(
                    sorted(kept_sources), ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")).hexdigest()[:24]
                conn.executemany(
                    "INSERT INTO index_meta (key, value) VALUES (?, ?)",
                    list(meta.items()),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception:
            tmp_db.unlink(missing_ok=True)
            raise
        finally:
            prev_conn.close()

        with tmp_db.open("rb") as stream:
            sqlite_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        os.replace(tmp_db, final_db)
        metadata = SnapshotMetadata(
            snapshot_id=snapshot_id,
            schema_version=meta["schema_version"],
            registry_version=meta["registry_version"],
            model_id=meta["model_id"],
            model_version=meta["model_version"],
            backend=meta["backend"],
            chunker_version=meta["chunker_version"],
            chunk_tokens=int(meta["chunk_tokens"]),
            overlap_tokens=int(meta["overlap_tokens"]),
            max_model_tokens=int(meta["max_model_tokens"]),
            vector_dim=int(meta["vector_dim"]),
            document_count=int(meta["document_count"]),
            chunk_count=int(meta["chunk_count"]),
            created_at=created_at,
            sqlite_sha256=sqlite_sha256,
        )
        self._publish(metadata)
        return metadata

    def verify_snapshot(self, snapshot_id: str | None = None) -> SnapshotMetadata:
        """Verify current or pinned snapshots against independent metadata.

        SHA-256 detects corruption, not an attacker able to rewrite both files;
        the index directory still requires access control.
        """
        pointer = self.read_current_pointer()
        if snapshot_id is None:
            if pointer is None:
                raise ValueError("no current semantic index snapshot")
            snapshot_id = pointer["snapshot_id"]
        db_path = self.snapshot_path(snapshot_id)
        if not db_path.exists():
            raise ValueError(f"semantic index snapshot file missing: {snapshot_id}")
        metadata_path = self.snapshot_metadata_path(snapshot_id)
        if not metadata_path.is_file():
            raise ValueError("semantic snapshot metadata missing; rebuild the index")
        raw = _read_json(metadata_path)
        fields = set(SnapshotMetadata.__dataclass_fields__)
        if set(raw) != fields:
            raise ValueError("invalid semantic snapshot metadata fields")
        integer_fields = {"chunk_tokens", "overlap_tokens", "max_model_tokens", "vector_dim",
                          "document_count", "chunk_count"}
        if any(type(raw[k]) is not int for k in integer_fields):
            raise ValueError("invalid integer semantic snapshot metadata")
        if any(not isinstance(raw[k], str) or not raw[k] or len(raw[k]) > 1024
               for k in fields - integer_fields):
            raise ValueError("invalid string semantic snapshot metadata")
        if raw["snapshot_id"] != snapshot_id:
            raise ValueError("snapshot_id mismatch in snapshot metadata")
        if raw["schema_version"] != INDEX_SCHEMA_VERSION:
            raise ValueError("unsupported semantic index schema_version; rebuild the index")
        if raw["chunker_version"] != SEMANTIC_CHUNKER_VERSION:
            raise ValueError("unsupported semantic chunker_version; rebuild the index")
        _validate_backend(raw["backend"], raw["model_id"], raw["model_version"],
                          raw["vector_dim"], raw["max_model_tokens"])
        lexical = raw["backend"] == LexicalAnalyzer.backend
        if (not 1 <= raw["chunk_tokens"] <= raw["max_model_tokens"]
                or not 0 <= raw["overlap_tokens"] < raw["chunk_tokens"]
                or not 0 <= raw["document_count"] <= 4096 or raw["chunk_count"] < 0
                or not re.fullmatch(r"[0-9a-f]{64}", raw["sqlite_sha256"])):
            raise ValueError("invalid semantic snapshot parameters")
        if pointer and pointer.get("snapshot_id") == snapshot_id and pointer != raw:
            raise ValueError("current pointer differs from immutable snapshot metadata")
        with db_path.open("rb") as stream:
            actual_sha = hashlib.file_digest(stream, "sha256").hexdigest()
        if raw["sqlite_sha256"] != actual_sha:
            raise ValueError("semantic index snapshot SHA-256 mismatch")

        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            meta = dict(conn.execute("SELECT key, value FROM index_meta").fetchall())
            if meta != {k: str(v) for k, v in raw.items() if k != "sqlite_sha256"}:
                raise ValueError("SQLite metadata differs from immutable snapshot metadata")
            if conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ValueError("semantic SQLite integrity check failed")

            doc_count = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
            chunk_count = conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
            fts_count = conn.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0]
            if doc_count != raw["document_count"] or chunk_count != raw["chunk_count"]:
                raise ValueError("snapshot document/chunk count mismatch")
            if fts_count != chunk_count:
                raise ValueError("snapshot FTS5 row count mismatch")

            # Counts alone cannot establish that lexical and dense retrieval
            # cover the same chunks, exactly once and under the same document.
            if conn.execute("""SELECT 1 FROM chunks_fts f LEFT JOIN chunks c
                    ON f.chunk_id = c.chunk_id AND f.doc_id = c.doc_id
                    WHERE c.chunk_id IS NULL OR typeof(f.terms) != 'text' LIMIT 1""").fetchone():
                raise ValueError("snapshot FTS5 chunk coverage mismatch")
            if conn.execute("SELECT 1 FROM chunks_fts GROUP BY chunk_id HAVING COUNT(*) != 1 LIMIT 1").fetchone():
                raise ValueError("snapshot FTS5 duplicate chunk")

            doc_versions: dict[str, str] = {}
            doc_counts: dict[str, int] = {}
            for doc_id, version, sensitivity, scope_json, source_sha, count in conn.execute(
                    "SELECT doc_id, version, sensitivity, scope_json, source_sha256, chunk_count FROM documents"):
                scope = json.loads(scope_json)
                if (not isinstance(doc_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", doc_id)
                        or not isinstance(version, str) or not 1 <= len(version) <= 64
                        or sensitivity not in {"INTERNAL", "CONFIDENTIAL", "SECRET"}
                        or not isinstance(scope, list) or not 1 <= len(scope) <= 32
                        or any(not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,64}", s) for s in scope)
                        or len(set(scope)) != len(scope)
                        or not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", source_sha)
                        or type(count) is not int or count < 0):
                    raise ValueError("invalid document metadata in semantic snapshot")
                doc_versions[doc_id] = version
                doc_counts[doc_id] = count
            seen_counts = dict.fromkeys(doc_counts, 0)
            last_start: dict[str, int] = {}
            # Scan the FTS table once when checking relation hints. Its chunk_id
            # is unindexed, so a lookup per chunk would cost quadratic time.
            source = ("f.terms FROM chunks_fts f CROSS JOIN chunks c ON c.chunk_id = f.chunk_id"
                      if lexical else "NULL FROM chunks c")
            for chunk_id, doc_id, idx, start, end, tok_count, digest, blob, feat_json, terms in conn.execute(
                    "SELECT c.chunk_id, c.doc_id, c.chunk_index, c.char_start, c.char_end, c.token_count, "
                    "c.chunk_hmac, c.embedding_blob, c.features_json, " + source +
                    " ORDER BY c.doc_id, c.chunk_index"):
                if (doc_id not in doc_versions
                        or any(type(v) is not int for v in (idx, start, end, tok_count))
                        or idx != seen_counts[doc_id]
                        or chunk_id != f"{doc_id}#{doc_versions[doc_id]}:{idx}"
                        or start < 0 or end <= start or start < last_start.get(doc_id, 0)
                        or not 1 <= tok_count <= raw["max_model_tokens"]
                        or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                    raise ValueError("invalid chunk metadata in semantic snapshot")
                seen_counts[doc_id] += 1
                last_start[doc_id] = start
                if not isinstance(blob, bytes):
                    raise ValueError("snapshot embedding must use BLOB storage")
                data = json.loads(feat_json)
                features = ChunkFeatures.from_dict(data)
                if lexical:
                    if blob != b"":
                        raise ValueError("lexical snapshot requires an empty embedding BLOB")
                    if (data.get("feature_version") != FEATURE_VERSION
                            or not terms.endswith(" " + " ".join(fact_terms(features)))):
                        raise ValueError("lexical snapshot feature or relation term mismatch")
                else:
                    unpack_vector(blob, raw["vector_dim"])
            if seen_counts != doc_counts:
                raise ValueError("document chunk_count mismatch in semantic snapshot")
        except sqlite3.DatabaseError as exc:
            raise ValueError("invalid semantic SQLite snapshot") from exc
        finally:
            conn.close()

        return SnapshotMetadata(**raw)
