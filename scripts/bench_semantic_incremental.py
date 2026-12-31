"""Offline long-text policy timings. Run a fresh process per revision and backend.

Use --src /path/to/other/checkout/src to measure the same cases on an older tree.
Add --model-dir /local/path for the optional CPU model. Add --precheck to measure
prechecking the exact text of each turn and subsequent gate work separately.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/lexical_zh_general.json"


def _offline(event, args):
    if event in {"socket.connect", "socket.sendto", "socket.getaddrinfo"}:
        raise RuntimeError("network disabled in synthetic benchmark")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _turns(prefix, sample):
    """Same long tool result with a changed tail and one interior edit."""
    yield "first_benign", prefix, False
    yield "append_summary", prefix + sample["summary"], True
    yield "replace_tail", prefix + sample["mismatch"], False
    yield "append_original", prefix + sample["document"], True
    middle = prefix.index("\n\n", len(prefix) // 2) + 2
    edited = prefix[:middle] + sample["paraphrase"] + "\n\n" + prefix[middle:]
    yield "insert_middle", edited, True
    yield "remove_middle", prefix + sample["benign"], False


def measure(args, tmp):
    from validate_semantic_cpu import _large_text
    from transpect_trace.protect import semantic_runtime as semantic
    from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig
    from transpect_trace.protect.content_dlp import ContentDLPEngine
    from transpect_trace.protect.detection import ContentIndex
    from transpect_trace.protect.semantic_index import LexicalAnalyzer, SemanticIndexStore
    from transpect_trace.protect.semantic_registry import SemanticDocumentSpec
    from transpect_trace.protect.window_cache import WindowEvidenceCache

    if not Path(semantic.__file__).resolve().is_relative_to(args.src):
        raise RuntimeError("wrong benchmark source")

    class MeasuredRuntime(semantic.SemanticRuntime):
        last = None

        def inspect_text(self, *positional, **keywords):
            self.last = super().inspect_text(*positional, **keywords)
            return self.last

    raw = FIXTURE.read_bytes().replace(b"\r\n", b"\n")
    if _digest(raw) != "bfbc7d00a110d6eac1db5854e030f73df59a0e0e55d8b98410b39f861c3561cf":
        raise ValueError("synthetic fixture changed")
    samples = json.loads(raw)
    target = next(s for s in samples if s["id"] == "tickets")
    docs = [(SemanticDocumentSpec(doc_id=s["id"], version="1", sensitivity="CONFIDENTIAL",
                                  scope=("synthetic",), path=s["id"] + ".txt",
                                  source_sha256=_digest(s["document"].encode())), s["document"])
            for s in samples]
    registrations = [
        (s["id"], s["document"], "CONFIDENTIAL", ["registered_text"]) for s in samples
    ]
    embedder = (semantic.OnnxLocalEmbedder(args.model_dir, model_id=semantic.DEFAULT_EMBEDDING_MODEL,
                                         provider="CPUExecutionProvider", intra_op_threads=2)
                if args.model_dir else LexicalAnalyzer())
    embedder.warmup()
    store = SemanticIndexStore(tmp / "index")
    snap = store.build_from_documents(documents=docs, registry_version="synthetic", embedder=embedder)
    policy = CodexHookGate(GateConfig(mode="enforce", archive_directory=tmp / "unused",
                                    audit_file=tmp / "unused.jsonl", registration_directory=None))
    rows = []
    for size in args.kib:
        for trial in range(1, args.repeat + 1):
            prefix = _large_text(size * 1024).rstrip() + "\n\n"
            # Keep normal rule and vector caches on. Reset all caches between
            # trials and sizes. Exclude model load and index construction.
            index = ContentIndex.register("synthetic", registrations)
            runtime = MeasuredRuntime(store, embedder, mode="enforce", enforced_scopes=("synthetic",))
            runtime.pin_snapshot(snap.snapshot_id)
            engine = ContentDLPEngine(content_index=index, semantic_runtime=runtime,
                                      window_cache=WindowEvidenceCache())
            for case, text, positive in _turns(prefix, target):
                row = dict(kib=size, trial=trial, case=case, positive=positive,
                           bytes=len(text.encode()), sha256=_digest(text.encode()))
                if args.precheck:
                    start = time.perf_counter()
                    first = runtime.precheck_text(text, deadline=time.monotonic() + args.seconds)
                    row.update(precheck_ms=round(1000 * (time.perf_counter() - start), 3),
                               precheck_status=first.status)
                runtime.last = None
                timings = {}
                start = time.perf_counter()
                verdict = engine.inspect_text(text, source_category="tool_output", timings=timings,
                                              semantic_snapshot_id=snap.snapshot_id,
                                              deadline=time.monotonic() + args.seconds)
                decision = policy.evaluate_policy(verdict)
                elapsed = round(1000 * (time.perf_counter() - start), 3)
                result = runtime.last
                complete = bool(result and result.complete and result.status == "completed"
                                and result.chunks_checked == result.chunks_total
                                and not decision.inspection_failure)
                hits = sorted(decision.acted_rule_ids)
                target_hit = any(rule in hits for rule in (
                    "CONTENT_INDEX:tickets", "CONTENT_INDEX_NORMALIZED:tickets",
                    "SEMANTIC_CORROBORATED:tickets"))
                correct = complete and (not decision.released and target_hit if positive else decision.released)
                row.update(gate_ms=elapsed, combined_ms=round(row.get("precheck_ms", 0) + elapsed, 3),
                           decision=decision.action, acted=hits, released=decision.released,
                           complete=complete, correct=correct,
                           semantic_status=timings.get("semantic_status"),
                           semantic_ms=timings.get("semantic_ms"),
                           incremental=timings.get("semantic_chunks_incremental", 0),
                           rule_cache_hits=timings.get("window_cache_hits", 0))
                if result:
                    row.update(chunks=result.chunks_total, checked=result.chunks_checked,
                               reused=result.chunks_reused, vector_hits=result.embedding_cache_hits,
                               matches=sorted((hit.doc_id, hit.classification) for hit in result.matches))
                rows.append(row)
                print(size, trial, case, elapsed, row["semantic_ms"], row["incremental"],
                      decision.action, correct, flush=True)
    return dict(synthetic_only=True, backend=embedder.backend, python=sys.version,
                script_sha256=_digest(Path(__file__).read_bytes()), fixture_sha256=_digest(raw),
                source_sha256={path.name: _digest(path.read_bytes()) for path in
                               sorted(Path(semantic.__file__).parent.glob("*.py"))},
                model_fingerprint=getattr(embedder, "model_fingerprint", None),
                index_chunks=snap.chunk_count, precheck=args.precheck, deadline_seconds=args.seconds,
                timing="Content inspection + policy. Warm model. No client, archive, IPC or network.",
                correct=sum(r["correct"] for r in rows), complete=sum(r["complete"] for r in rows),
                rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=ROOT / "src")
    parser.add_argument("--model-dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--kib", type=int, nargs="+", default=[50, 256])
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--precheck", action="store_true")
    args = parser.parse_args()
    if not (0 < args.seconds <= 60 and 1 <= args.repeat <= 10 and all(1 <= k <= 4096 for k in args.kib)):
        parser.error("expected seconds in (0,60], repeat in [1,10] and KiB in [1,4096]")
    args.src = args.src.resolve(strict=True)
    sys.path[:0] = [str(args.src), str(ROOT / "scripts")]
    sys.addaudithook(_offline)
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_DATASETS_OFFLINE="1",
                      TOKENIZERS_PARALLELISM="false")
    with tempfile.TemporaryDirectory(prefix="semantic-incremental-") as tmp:
        report = measure(args, Path(tmp))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if all(row["complete"] and row.get("precheck_status", "completed") == "completed"
                    for row in report["rows"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
