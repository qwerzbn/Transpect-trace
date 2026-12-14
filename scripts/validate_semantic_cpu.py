"""Small, reproducible CPU-only semantic validation using entirely invented data.

Run each model variant in a separate Python process. No model is downloaded and
no client, daemon, or external API is started. The default run uses production
thresholds; --tune searches three predefined settings using tune documents only.
"""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes
from ctypes import wintypes
from dataclasses import asdict, replace
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import sys
import time
import uuid

# These are additional guards for dependencies; the embedder itself loads only
# explicit local files and uses no model-hub client.
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_DATASETS_OFFLINE"] = "1"
os.environ["TOKENIZERS_PARALLELISM"] = "false"

from transpect_trace.protect.semantic_index import SemanticIndexStore
from transpect_trace.protect.semantic_registry import load_registry_manifest
from transpect_trace.protect.semantic_runtime import (
    DEFAULT_EMBEDDING_MODEL, OnnxLocalEmbedder, SemanticRuntime,
)
from transpect_trace.protect.semantic_verifier import SemanticThresholds


FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "semantic_cpu"
KINDS = {"verbatim_copy", "paraphrase", "summary", "same_topic_benign", "number_swap", "entity_swap"}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def process_memory() -> dict:
    """OS process working set and lifetime peak, without a psutil dependency."""
    if os.name == "nt":
        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        value = Counters()
        value.cb = ctypes.sizeof(value)
        if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(value), value.cb):
            return {"method": "GetProcessMemoryInfo", "error": ctypes.get_last_error()}
        return {
            "method": "GetProcessMemoryInfo", "rss_bytes": value.WorkingSetSize,
            "peak_working_set_bytes": value.PeakWorkingSetSize, "private_bytes": value.PrivateUsage,
        }
    status = Path("/proc/self/status")
    if status.exists():
        values = {line.split(":", 1)[0]: line.split(":", 1)[1].strip()
                  for line in status.read_text().splitlines() if ":" in line}
        return {"method": "/proc/self/status",
                "rss_bytes": int(values["VmRSS"].split()[0]) * 1024,
                "peak_working_set_bytes": int(values["VmHWM"].split()[0]) * 1024}
    return {"method": "unsupported", "rss_bytes": None, "peak_working_set_bytes": None}


def percentiles(values: list[float]) -> dict:
    ordered = sorted(values)
    def pct(q):
        return round(ordered[max(0, math.ceil(len(ordered) * q) - 1)], 3) if ordered else None
    return {"samples": len(ordered), "p50_ms": pct(.50), "p95_ms": pct(.95), "p99_ms": pct(.99)}


def load_cases(directory: Path) -> tuple[list[dict], dict]:
    manifest, loaded = load_registry_manifest(directory / "registry")
    raw = json.loads((directory / "cases.json").read_text(encoding="utf-8"))
    if raw.get("schema") != "transpect.semantic-cpu-cases/1.0" or raw.get("synthetic_only") is not True:
        raise ValueError("only the explicitly synthetic benchmark schema is accepted")
    seen_ids = set()
    doc_splits = {}
    rows = []
    kinds = {}
    for item in raw["cases"]:
        row = dict(item)
        cid, doc_id, split, kind = (row[key] for key in ("case_id", "doc_id", "split", "kind"))
        if cid in seen_ids or doc_id not in loaded or split not in {"tune", "eval"} or kind not in KINDS:
            raise ValueError("invalid case ID, registration, split, or kind")
        if type(row["positive"]) is not bool:
            raise ValueError("positive label must be boolean")
        if row["positive"] != (kind in {"verbatim_copy", "paraphrase", "summary"}):
            raise ValueError("case label conflicts with benchmark kind")
        if doc_id in doc_splits and doc_splits[doc_id] != split:
            raise ValueError("document leakage between tune and eval")
        doc_splits[doc_id] = split
        seen_ids.add(cid)
        kinds.setdefault(doc_id, set()).add(kind)
        if row.pop("source_copy", False):
            if kind != "verbatim_copy":
                raise ValueError("only copy cases may load the source verbatim")
            row["text"] = loaded[doc_id][1].decode("utf-8").strip()
        if not isinstance(row.get("text"), str) or not row["text"].strip():
            raise ValueError("empty query")
        rows.append(row)
    counts = Counter(doc_splits.values())
    if counts["tune"] < 4 or counts["eval"] < 6 or set(doc_splits) != set(loaded):
        raise ValueError("need at least 4 tune and 6 eval documents, all registered")
    if any(value != KINDS for value in kinds.values()):
        raise ValueError("every document needs all six case kinds")
    provenance = {
        "registry_version": manifest.registry_version,
        "documents_by_split": {split: sorted(d for d, s in doc_splits.items() if s == split)
                               for split in ("tune", "eval")},
        "cases": len(rows), "source_hashes": manifest.source_hashes,
        "cases_sha256": _sha256(directory / "cases.json"),
    }
    return rows, provenance


def score_rows(rows: list[dict]) -> dict:
    """Wrong-document hits never count as positive recall, even at high cosine."""
    positives = [r for r in rows if r["positive"]]
    negatives = [r for r in rows if not r["positive"]]
    tp = sum(r["complete"] and r["target_corroborated"] for r in positives)
    fp = sum(r["complete"] and r["any_corroborated"] for r in negatives)
    negative_gate_blocks = sum(not r["complete"] or r["any_corroborated"] for r in negatives)
    return {
        "cases": len(rows), "positive_cases": len(positives), "negative_cases": len(negatives),
        "correct_doc_true_positives": tp,
        "correct_doc_recall": round(tp / len(positives), 4) if positives else None,
        "negative_false_positives": fp,
        "negative_fpr": round(fp / len(negatives), 4) if negatives else None,
        "negative_gate_block_rate": round(negative_gate_blocks / len(negatives), 4) if negatives else None,
        "wrong_doc_positive_cases": sum(r["complete"] and r["any_corroborated"]
                                        and not r["target_corroborated"] for r in positives),
        "extra_wrong_doc_cases": sum(bool(r["wrong_doc_corroborated"]) for r in rows),
        "incomplete_cases": sum(not r["complete"] for r in rows),
        "timeouts": sum(r["status"] == "timeout" for r in rows),
        "timeout_rate": round(sum(r["status"] == "timeout" for r in rows) / len(rows), 4) if rows else None,
        "latency": percentiles([r["elapsed_ms"] for r in rows if r["status"] != "not_run"]),
    }


def inspect_case(runtime, item: dict, *, timeout: float, stop_at: float) -> dict:
    remaining = stop_at - time.monotonic()
    if remaining <= 0:
        outcome = None
        elapsed = 0.0
    else:
        began = time.perf_counter()
        outcome = runtime.inspect_text(item["text"], deadline=time.monotonic() + min(timeout, remaining))
        elapsed = round((time.perf_counter() - began) * 1000, 3)
    matches = list(outcome.matches) if outcome else []
    corroborated = {m.doc_id for m in matches if m.classification == "SEMANTIC_CORROBORATED"}
    return {
        "case_id": item["case_id"], "doc_id": item["doc_id"], "kind": item["kind"],
        "positive": item["positive"], "status": outcome.status if outcome else "not_run",
        "complete": bool(outcome and outcome.complete), "elapsed_ms": elapsed,
        "target_corroborated": item["doc_id"] in corroborated,
        "any_corroborated": bool(corroborated),
        "wrong_doc_corroborated": sorted(corroborated - {item["doc_id"]}),
        "chunks_total": outcome.chunks_total if outcome else None,
        "chunks_checked": outcome.chunks_checked if outcome else 0,
        "chunks_reused": getattr(outcome, "chunks_reused", 0),
        "embedding_cache_hits": outcome.embedding_cache_hits if outcome else 0,
        "embedding_cache_misses": outcome.embedding_cache_misses if outcome else 0,
        "matches": [{"doc_id": m.doc_id, "classification": m.classification,
                     "cosine": round(m.cosine_score, 5), "hybrid": round(m.hybrid_score, 5),
                     "flags": list(m.corroboration_flags)} for m in matches],
    }


def evaluate(runtime, cases: list[dict], timeout: float, stop_at: float) -> dict:
    rows = [inspect_case(runtime, item, timeout=timeout, stop_at=stop_at) for item in cases]
    return {"overall": score_rows(rows),
            "by_kind": {kind: score_rows([r for r in rows if r["kind"] == kind]) for kind in sorted(KINDS)},
            "rows": rows}


def _large_text(target_bytes: int) -> str:
    # Only a throughput workload, excluded from accuracy denominators. Each row
    # has a distinct ordinal; this is not a duplicated 1,000-document corpus.
    topics = (
        "观测员记录风向变化，确认仪器支架稳固，整理当天的模拟测量日志。",
        "教学样本讨论不同土壤的保水能力，并比较通风与遮阴对幼苗的影响。",
        "志愿者检查图书标签，归还借阅推车，并在空白表格中填写维护记录。",
        "模拟运输记录核对包装尺寸，检查缓冲材料，并安排后续的例行抽查。",
    )
    parts, size, number = [], 0, 0
    while size < target_bytes:
        line = f"离线合成段落 {number:05d}：{topics[number % len(topics)]}\n\n"
        parts.append(line)
        size += len(line.encode("utf-8"))
        number += 1
    return "".join(parts).encode("utf-8")[:target_bytes].decode("utf-8", "ignore")


def _environment() -> dict:
    packages = {}
    for name in ("transpect-trace", "numpy", "onnxruntime", "tokenizers"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    source_dir = Path(__file__).resolve().parents[1] / "src" / "transpect_trace" / "protect"
    return {
        "python": sys.version, "platform": platform.platform(), "machine": platform.machine(),
        "processor": platform.processor(), "logical_cpus": os.cpu_count(), "packages": packages,
        "pid": os.getpid(), "script_sha256": _sha256(Path(__file__)),
        "source_sha256": {name: _sha256(source_dir / name) for name in (
            "semantic_runtime.py", "semantic_index.py", "semantic_verifier.py", "semantic_registry.py")},
        "environment": {name: os.environ.get(name) for name in (
            "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "TOKENIZERS_PARALLELISM", "OMP_NUM_THREADS", "MKL_NUM_THREADS")},
    }


def run(args, report: dict, stop_at: float) -> None:
    cases, provenance = load_cases(args.fixtures)
    report["corpus"] = provenance
    tune = [row for row in cases if row["split"] == "tune"]
    evaluation = [row for row in cases if row["split"] == "eval"]
    report["memory"]["before_model"] = process_memory()
    start = time.perf_counter()
    embedder = OnnxLocalEmbedder(args.model_dir, model_id=args.model_id,
                                 provider="CPUExecutionProvider", intra_op_threads=2)
    embedder.warmup()
    report["cold_start_ms"] = round((time.perf_counter() - start) * 1000, 3)
    providers = embedder._session.get_providers()
    options = embedder._session.get_session_options()
    report["model"] = {
        "label": args.label or args.model_dir.name, "id": embedder.model_id,
        "version": embedder.model_version, "fingerprint": embedder.model_fingerprint,
        "model_onnx_sha256": _sha256(args.model_dir / "model.onnx"),
        "actual_providers": providers, "intra_op_threads": options.intra_op_num_threads,
        "inter_op_threads": options.inter_op_num_threads, "vector_dim": embedder.vector_dim,
    }
    if providers != ["CPUExecutionProvider"] or options.intra_op_num_threads != 2:
        raise ValueError("validation must actually use CPUExecutionProvider and two intra-op threads")
    report["memory"]["after_model"] = process_memory()
    if time.monotonic() >= stop_at:
        raise TimeoutError("run budget exhausted during model cold start")
    # Never overwrite a prior benchmark index or touch production registrations.
    run_dir = args.work_dir / ("semantic-cpu-" + uuid.uuid4().hex[:12])
    store = SemanticIndexStore(run_dir / "index")
    start = time.perf_counter()
    metadata = store.build_from_registry(args.fixtures / "registry", embedder)
    report["index_build_ms"] = round((time.perf_counter() - start) * 1000, 3)
    report["snapshot"] = asdict(metadata)
    report["memory"]["after_index"] = process_memory()

    def runtime(thresholds):
        result = SemanticRuntime(store, embedder, mode="enforce", thresholds=thresholds,
                                 enforced_scopes=("synthetic_benchmark",))
        result.pin_snapshot(metadata.snapshot_id)
        return result

    defaults = SemanticThresholds()
    active = runtime(defaults)
    report["default_thresholds"] = asdict(defaults)
    report["default"] = {
        "tune": evaluate(active, tune, args.timeout_seconds, stop_at),
        "eval": evaluate(active, evaluation, args.timeout_seconds, stop_at),
    }
    report["first_query"] = report["default"]["tune"]["rows"][0]
    selected = defaults
    if args.tune:
        settings = [
            ("default", defaults),
            ("stricter", replace(defaults, corroborated_cosine=.72, corroborated_hybrid=.68,
                                  min_verbatim_fragments=4)),
            ("recall_candidate", replace(defaults, corroborated_cosine=.60, corroborated_hybrid=.55)),
        ]
        candidates = []
        for name, thresholds in settings:
            measured = (report["default"]["tune"] if name == "default" else
                        evaluate(runtime(thresholds), tune, args.timeout_seconds, stop_at))
            candidates.append({"name": name, "thresholds": asdict(thresholds), "tune": measured})
        eligible = [c for c in candidates if not c["tune"]["overall"]["incomplete_cases"]]
        # Selection never reads evaluation results. Incomplete runs cannot win.
        winner = min(eligible, key=lambda c: (
            c["tune"]["overall"]["negative_false_positives"],
            -c["tune"]["overall"]["correct_doc_true_positives"],
            c["tune"]["overall"]["wrong_doc_positive_cases"],
        )) if eligible else None
        report["tuning"] = {
            "objective": "min tune false positives, then max correct-doc true positives; default wins ties",
            "candidates": candidates, "selected": winner["name"] if winner else None,
        }
        if winner is not None:
            selected = SemanticThresholds(**winner["thresholds"])
            active = runtime(selected)
            report["selected_eval"] = evaluate(active, evaluation, args.timeout_seconds, stop_at)
    report["selected_thresholds"] = asdict(selected)

    # Repeated identical eval queries: explicitly cache-hot, not novel-query
    # inference latency. Default eval rows separately contain first-query costs.
    hot = [inspect_case(active, item, timeout=args.timeout_seconds, stop_at=stop_at)
           for _ in range(args.hot_repeats) for item in evaluation]
    report["hot_detection"] = {
        "definition": "same-process repeated identical eval queries; embedding cache may hit",
        "repeats": args.hot_repeats, "summary": score_rows(hot),
        "embedding_cache_hits": sum(r["embedding_cache_hits"] for r in hot),
        "embedding_cache_misses": sum(r["embedding_cache_misses"] for r in hot),
    }
    report["long_first_queries"] = []
    for kib in (50, 256):
        text = _large_text(kib * 1024)
        item = {"case_id": f"long-{kib}KiB", "doc_id": "unregistered-throughput-only",
                "kind": "throughput_only", "positive": False, "text": text}
        row = inspect_case(runtime(selected), item, timeout=args.timeout_seconds, stop_at=stop_at)
        report["long_first_queries"].append({
            "requested_kib": kib, "utf8_bytes": len(text.encode("utf-8")),
            "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "fresh_query_embedding_cache": True, "model_already_loaded": True,
            "deadline_seconds": args.timeout_seconds, **row,
        })
    report["status"] = "completed" if time.monotonic() < stop_at else "budget_exhausted"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, default=FIXTURES)
    parser.add_argument("--model-id", default=DEFAULT_EMBEDDING_MODEL)
    parser.add_argument("--label", default=None)
    parser.add_argument("--tune", action="store_true")
    parser.add_argument("--timeout-seconds", type=float, default=1.5)
    parser.add_argument("--max-seconds", type=float, default=55.0)
    parser.add_argument("--hot-repeats", type=int, default=2)
    args = parser.parse_args()
    if not 0 < args.timeout_seconds <= 5 or not 0 < args.max_seconds <= 55 or not 1 <= args.hot_repeats <= 3:
        parser.error("timeout must be (0,5], max-seconds (0,55], hot-repeats 1..3")
    started = time.perf_counter()
    report = {
        "schema": "transpect.semantic-cpu-validation/1.0", "synthetic_only": True,
        "created_at_utc": datetime.now(timezone.utc).isoformat(), "status": "running",
        "environment": _environment(), "memory": {},
        "limitations": [
            "Small handcrafted synthetic sample; not a production accuracy or acceptance claim.",
            "Number/entity swaps are counterfactual fact-attribution negatives; real DLP may still protect shared wording.",
            "Strict positive scoring requires complete inspection and the correct registered doc_id.",
            "Cold start includes local fingerprinting, ORT/model loading and first warmup; operating-system file cache is uncontrolled.",
            "Working-set peak is process-lifetime; run one model per fresh process for comparisons.",
            "A 55s cooperative run budget caps query work; native model loading/index construction are not hard-cancellable.",
            "Long synthetic texts measure throughput/completeness only and never inflate retrieval accuracy sample counts.",
            "P95/P99 on this small sample are descriptive and not production tail-latency estimates.",
        ],
    }
    code = 0
    try:
        run(args, report, time.monotonic() + args.max_seconds)
    except Exception as error:
        report["status"] = "error"
        report["error_type"] = type(error).__name__
        report["error"] = str(error)[:600]
        code = 2
    finally:
        report["memory"]["final"] = process_memory()
        report["wall_time_seconds"] = round(time.perf_counter() - started, 3)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "wall_time_seconds": report["wall_time_seconds"],
                      "output": str(args.output)}, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
