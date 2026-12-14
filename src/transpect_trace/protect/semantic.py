"""Offline semantic evaluation contract and document-split benchmark harness."""
from __future__ import annotations

import hashlib
import math
import time
from typing import Any, Iterable, Protocol

from pydantic import Field

from .models import Record
from .semantic_runtime import SemanticRuntime

LABELS = (
    "credential",
    "private_key",
    "source_code",
    "personal_information",
    "internal_document",
    "none",
    "unknown",
)
BENCHMARK_KINDS = ("verbatim_copy", "paraphrase", "summary", "same_topic_benign")


class SemanticResult(Record):
    detector_version: str
    labels: list[str] = Field(default_factory=list)
    status: str = "not_run"
    limitations: list[str] = Field(
        default_factory=lambda: ["no_local_semantic_model_configured"]
    )


class LocalSemanticDetector(Protocol):
    """Offline evaluation detector protocol."""

    def evaluate(self, text: str) -> SemanticResult: ...


class RuntimeSemanticDetector:
    """Adapter exposing a ``SemanticRuntime`` through ``LocalSemanticDetector``."""

    def __init__(self, runtime: SemanticRuntime, *, timeout_seconds: float = 1.5):
        self.runtime = runtime
        self.timeout_seconds = timeout_seconds

    def evaluate(self, text: str) -> SemanticResult:
        deadline = time.monotonic() + self.timeout_seconds
        outcome = self.runtime.inspect_text(text, deadline=deadline)
        version = f"semantic-runtime/1:{outcome.model_id or 'unknown'}@{outcome.model_version or '0'}"
        if outcome.status == "timeout":
            return SemanticResult(
                detector_version=version,
                labels=[],
                status="timeout",
                limitations=["semantic_deadline_exceeded"],
            )
        if not outcome.complete:
            return SemanticResult(
                detector_version=version,
                labels=[],
                status="error",
                limitations=[outcome.error or "semantic_runtime_error"],
            )
        corroborated = [m for m in outcome.matches if m.classification == "SEMANTIC_CORROBORATED"]
        labels = ["internal_document"] if corroborated else ["none"]
        return SemanticResult(
            detector_version=version,
            labels=labels,
            status="completed",
            limitations=[],
        )


def evaluate_offline(dataset: Iterable[dict[str, Any]], detector: LocalSemanticDetector | None = None) -> dict[str, Any]:
    rows = []
    for item in dataset:
        began = time.perf_counter()
        result = (
            detector.evaluate(item["text"])
            if detector
            else SemanticResult(detector_version="unconfigured")
        )
        if any(label not in LABELS for label in result.labels):
            raise ValueError("unknown semantic label")
        rows.append(
            {
                "case_id": item["case_id"],
                "text_sha256": hashlib.sha256(item["text"].encode()).hexdigest(),
                "expected_labels": item["labels"],
                "result": result.model_dump(),
                "elapsed_ms": (time.perf_counter() - began) * 1000,
            }
        )
    scored = [r for r in rows if r["result"]["status"] == "completed"]
    return {
        "schema_version": "transpect.protect.semantic-evaluation/1.0",
        "cases": rows,
        "evaluated_cases": len(scored),
        "exact_label_matches": sum(
            set(r["expected_labels"]) == set(r["result"]["labels"]) for r in scored
        ),
        "semantic_capability_passed": False,
        "online_hard_block_enabled": False,
    }


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(len(ordered) * pct / 100.0) - 1))
    return round(ordered[idx], 3)


def validate_document_split(dataset: Iterable[dict[str, Any]]) -> None:
    """Reject leakage between tuning and evaluation splits for the same doc_id."""
    split_docs: dict[str, set[str]] = {}
    for item in dataset:
        split = item.get("split")
        doc_id = item.get("doc_id")
        if split not in ("tune", "eval"):
            raise ValueError(f"dataset case {item.get('case_id')!r} must set split to 'tune' or 'eval'")
        if not isinstance(doc_id, str) or not doc_id:
            raise ValueError(f"dataset case {item.get('case_id')!r} missing doc_id")
        split_docs.setdefault(split, set()).add(doc_id)
    overlap = split_docs.get("tune", set()) & split_docs.get("eval", set())
    if overlap:
        raise ValueError(f"document split leakage detected across tune/eval: {sorted(overlap)}")


def evaluate_semantic_benchmark(
    dataset: list[dict[str, Any]],
    runtime: SemanticRuntime | None,
    *,
    timeout_seconds: float = 1.5,
    max_fpr: float = 0.02,
    min_recall: float = 0.80,
    max_p95_ms: float = 1200.0,
    max_timeout_rate: float = 0.01,
    require_doc_split: bool = True,
) -> dict[str, Any]:
    """Evaluate semantic retrieval + verification across all 4 required case kinds.

    Splits must be disjoint by ``doc_id`` so paraphrases/summaries of a tuning
    document never leak into the evaluation set.
    """
    if require_doc_split:
        validate_document_split(dataset)

    eval_cases = [item for item in dataset if item.get("split", "eval") == "eval"]
    per_kind: dict[str, dict[str, Any]] = {
        kind: {
            "total": 0,
            "completed": 0,
            "timeout": 0,
            "corroborated": 0,
            "similar_only": 0,
            "none": 0,
            "latencies_ms": [],
        }
        for kind in BENCHMARK_KINDS
    }
    rows: list[dict[str, Any]] = []
    all_latencies: list[float] = []
    total_timeouts = 0
    total_completed = 0

    for item in eval_cases:
        kind = item.get("kind")
        if kind not in per_kind:
            raise ValueError(f"unsupported benchmark kind: {kind!r}")
        bucket = per_kind[kind]
        bucket["total"] += 1
        began = time.perf_counter()
        if runtime is None:
            status = "not_run"
            classification = "NONE"
            matches_summary: list[dict[str, Any]] = []
            elapsed_ms = round((time.perf_counter() - began) * 1000, 3)
        else:
            outcome = runtime.inspect_text(
                item["text"], deadline=time.monotonic() + timeout_seconds
            )
            status = outcome.status
            elapsed_ms = outcome.elapsed_ms
            if outcome.status == "timeout":
                total_timeouts += 1
                bucket["timeout"] += 1
                classification = "TIMEOUT"
            elif outcome.complete:
                total_completed += 1
                bucket["completed"] += 1
                corroborated = [m for m in outcome.matches
                                if m.classification == "SEMANTIC_CORROBORATED"]
                correct_document = (kind == "same_topic_benign" or any(
                    m.doc_id == item.get("doc_id") for m in corroborated))
                if corroborated and correct_document:
                    classification = "SEMANTIC_CORROBORATED"
                    bucket["corroborated"] += 1
                elif corroborated:
                    classification = "WRONG_DOCUMENT"
                elif any(m.classification == "SEMANTIC_SIMILAR_ONLY" for m in outcome.matches):
                    classification = "SEMANTIC_SIMILAR_ONLY"
                    bucket["similar_only"] += 1
                else:
                    classification = "NONE"
                    bucket["none"] += 1
            else:
                classification = "ERROR"
            matches_summary = [
                {
                    "doc_id": m.doc_id,
                    "chunk_id": m.chunk_id,
                    "classification": m.classification,
                    "cosine_score": m.cosine_score,
                    "lexical_score": m.lexical_score,
                    "corroboration_flags": list(m.corroboration_flags),
                }
                for m in outcome.matches[:3]
            ]
        bucket["latencies_ms"].append(elapsed_ms)
        all_latencies.append(elapsed_ms)
        rows.append(
            {
                "case_id": item["case_id"],
                "doc_id": item.get("doc_id"),
                "kind": kind,
                "status": status,
                "classification": classification,
                "elapsed_ms": elapsed_ms,
                "top_matches": matches_summary,
            }
        )

    pos_total = sum(per_kind[k]["total"] for k in ("verbatim_copy", "paraphrase", "summary"))
    pos_hit = sum(per_kind[k]["corroborated"] for k in ("verbatim_copy", "paraphrase", "summary"))
    neg_total = per_kind["same_topic_benign"]["total"]
    neg_fp = per_kind["same_topic_benign"]["corroborated"]

    recall = round(pos_hit / pos_total, 4) if pos_total else 0.0
    fpr = round(neg_fp / neg_total, 4) if neg_total else 0.0
    timeout_rate = round(total_timeouts / len(eval_cases), 4) if eval_cases else 0.0
    p50_ms = _percentile(all_latencies, 50)
    p95_ms = _percentile(all_latencies, 95)
    p99_ms = _percentile(all_latencies, 99)

    gate_passed = (
        runtime is not None
        and total_completed == len(eval_cases)
        and all(per_kind[k]["total"] > 0 for k in BENCHMARK_KINDS)
        and pos_total > 0
        and neg_total > 0
        and recall >= min_recall
        and fpr <= max_fpr
        and p95_ms <= max_p95_ms
        and timeout_rate <= max_timeout_rate
    )

    summary_by_kind = {}
    for kind, bucket in per_kind.items():
        lats = bucket["latencies_ms"]
        summary_by_kind[kind] = {
            "total": bucket["total"],
            "completed": bucket["completed"],
            "timeout": bucket["timeout"],
            "corroborated": bucket["corroborated"],
            "similar_only": bucket["similar_only"],
            "none": bucket["none"],
            "corroborated_rate": round(bucket["corroborated"] / bucket["total"], 4)
            if bucket["total"]
            else 0.0,
            "p50_ms": _percentile(lats, 50),
            "p95_ms": _percentile(lats, 95),
        }

    return {
        "schema_version": "transpect.protect.semantic-benchmark/1.0",
        "evaluated_cases": total_completed,
        "total_eval_cases": len(eval_cases),
        "metrics": {
            "recall": recall,
            "false_positive_rate": fpr,
            "timeout_rate": timeout_rate,
            "p50_ms": p50_ms,
            "p95_ms": p95_ms,
            "p99_ms": p99_ms,
        },
        "by_kind": summary_by_kind,
        "gate_thresholds": {
            "min_recall": min_recall,
            "max_fpr": max_fpr,
            "max_p95_ms": max_p95_ms,
            "max_timeout_rate": max_timeout_rate,
        },
        "semantic_capability_passed": gate_passed,
        "online_hard_block_enabled": bool(
            runtime is not None and runtime.mode == "enforce" and bool(runtime.enforced_scopes)
        ),
        "cases": rows,
    }
