"""Offline, frozen document families. No account, registry, clients or services."""
from __future__ import annotations

import sys

MODEL_LIBRARIES = frozenset({
    "onnxruntime", "numpy", "torch", "tokenizers", "transformers", "openvino", "sentence_transformers",
})


class _ModelFreeGuard:
    """Block model imports from the first project import through the last measurement."""

    def __init__(self):
        self.blocked = set()

    def find_spec(self, fullname, path=None, target=None):
        name = fullname.partition(".")[0]
        if name in MODEL_LIBRARIES:
            self.blocked.add(name)
            raise ModuleNotFoundError(f"disabled during model-free evaluation: {name}", name=fullname)
        return None

    def verify(self):
        loaded = {name.partition(".")[0] for name in sys.modules} & MODEL_LIBRARIES
        if loaded or self not in sys.meta_path:
            raise RuntimeError(f"model-free import isolation failed, loaded: {sorted(loaded)}")
        return {"forbidden": sorted(MODEL_LIBRARIES), "blocked": sorted(self.blocked), "loaded": []}


# Install before the evaluator imports CPU validation, application modules or plugins.
# Never change import behavior for test runners importing this module.
_guard = None
if __name__ == "__main__" and "--model-free" in sys.argv[1:]:
    _guard = _ModelFreeGuard()
    sys.meta_path.insert(0, _guard)
    _guard.verify()

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from validate_semantic_cpu import (DEFAULT_EMBEDDING_MODEL, OnnxLocalEmbedder,
                                   SemanticIndexStore, SemanticRuntime, SemanticThresholds,
                                   percentiles, process_memory)
from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.detection import ContentIndex
from transpect_trace.protect.semantic_registry import SemanticDocumentSpec

FIXTURE = ROOT / "tests/fixtures/stage5_holdout.json"
DIGEST = "039f32b9bbb55bf8b5b4d916f3ee59619dd9d7d70ed835b4f1cc5f3643d0da80"
SUITES = {
    "stage5": (FIXTURE, DIGEST, 10),
    "zh": (FIXTURE.with_name("semantic_zh_holdout.json"),
           "14e838b80ba3bba49e0cac500c61abfd008f44d815b7de29841a5aa11bd5e80f", 16),
    "external": (FIXTURE.with_name("semantic_zh_external.json"),
                 "570ab0ab1a569efcbb8797b7d74aa964aced450136fc1e9e7c80aed4a381569a", 18),
    "lexical": (FIXTURE.with_name("lexical_zh_blind.json"),
                "e4fea15033303d0a62dce0cd3f53a3e7986366288fc16fb740d96beb90457555", 20),
    "validation": (FIXTURE.with_name("lexical_zh_validation.json"),
                   "7c48892debe7eac41b8c09b128a7db89553846557de5eb4f586995052a4f4ac2", 20),
    "acceptance": (FIXTURE.with_name("lexical_zh_acceptance.json"),
                   "9390c84e27e80845147ec19c9a5caae67c60ebfa29fd8e7c0e726f69403dd0ae", 20),
    "general": (FIXTURE.with_name("lexical_zh_general.json"),
                "bfbc7d00a110d6eac1db5854e030f73df59a0e0e55d8b98410b39f861c3561cf", 20),
}
POSITIVE = ("document", "paraphrase", "summary")
NEGATIVE = ("benign", "number_swap", "entity_swap", "mismatch")
ARMS = ("base", "lexical_candidates", "hybrid")
MODEL_FREE_ARMS = ("base", "lexical")
# Family order is part of each frozen lexical fixture's digest.
LEXICAL_GROUPS = {"single": slice(0, 6), "dual": slice(6, 14), "multi": slice(14, 20)}


def _read_families(suite):
    path, digest, count = SUITES[suite]
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("frozen holdout digest mismatch")
    families = json.loads(raw)
    fields = POSITIVE + NEGATIVE
    if (not isinstance(families, list) or len(families) != count
            or any(not isinstance(d, dict) or set(d) != {"id", *fields}
                   or not all(isinstance(v, str) and v.strip() for v in d.values()) for d in families)
            or len({d["id"] for d in families}) != count
            or len({d[k] for d in families for k in fields}) != count * len(fields)):
        raise ValueError("holdout case count or uniqueness mismatch")
    # Corpus-local labels can coincide across independent authors.
    return families if suite == "stage5" else [dict(d, id=suite + "-" + d["id"]) for d in families]


def read_fixture(suite="stage5"):
    seen_ids, seen_texts = set(), set()
    for name in SUITES:
        families = _read_families(name)
        ids = {d["id"] for d in families}
        texts = {d[k] for d in families for k in POSITIVE + NEGATIVE}
        if ids & seen_ids or texts & seen_texts:
            raise ValueError("development / holdout overlap")
        if name == suite:
            return families
        seen_ids.update(ids)
        seen_texts.update(texts)
    raise KeyError(suite)


class _MeasuredRuntime(SemanticRuntime):
    """Report the original detector outcome separately from the policy action."""
    outcome = None

    def inspect_text(self, *args, **kwargs):
        self.outcome = super().inspect_text(*args, **kwargs)
        return self.outcome


def _check_lexical_index(analyzer, snapshot):
    if (analyzer.backend != "lexical" or analyzer.vector_dim != 0
            or snapshot.backend != analyzer.backend or snapshot.vector_dim != 0
            or snapshot.model_id != analyzer.model_id):
        raise RuntimeError("expected a consistent lexical-only snapshot and analyzer")


def _completed(decision, timings, runtime, arm):
    if decision.inspection_failure:
        return False
    if runtime is None:
        return arm == "base"
    outcome = runtime.outcome
    if (timings.get("semantic_status") != "completed" or outcome is None
            or not outcome.complete or outcome.status != "completed"):
        return False
    if arm == "lexical" and (
            outcome.embedding_cache_hits or outcome.embedding_cache_misses
            or any(m.cosine_score is not None or m.hybrid_score is not None for m in outcome.matches)):
        raise RuntimeError("unexpected model scores or embedding cache activity during lexical inspection")
    return True


def measure(arm, model_dir, tmp, suite="stage5"):
    families = read_fixture(suite)
    index = ContentIndex.register("holdout", [
        (d["id"], d["document"], "CONFIDENTIAL", ["registered_text"]) for d in families
    ])
    config = GateConfig(mode="enforce", archive_directory=tmp / "unused",
                        audit_file=tmp / "unused.jsonl", registration_directory=None)
    gate = CodexHookGate(config)
    runtime = None
    meta = {}
    if arm != "base":
        start = time.perf_counter()
        if arm == "lexical":
            from transpect_trace.protect.semantic_index import LexicalAnalyzer
            embedder = LexicalAnalyzer()
        else:
            embedder = OnnxLocalEmbedder(model_dir, model_id=DEFAULT_EMBEDDING_MODEL,
                                         provider="CPUExecutionProvider", intra_op_threads=2)
        embedder.warmup()
        meta["load_ms"] = round((time.perf_counter() - start) * 1000, 3)
        if arm != "lexical":
            providers = embedder._session.get_providers()
            if (providers != ["CPUExecutionProvider"]
                    or embedder._session.get_session_options().intra_op_num_threads != 2):
                raise RuntimeError("expected a two-thread CPU session")
            meta.update(model_fingerprint=embedder.model_fingerprint, providers=providers)
        store = SemanticIndexStore(tmp / "index")
        docs = [(SemanticDocumentSpec(
            doc_id=d["id"], version="1", sensitivity="CONFIDENTIAL", scope=("synthetic",),
            path=d["id"] + ".txt", source_sha256=hashlib.sha256(d["document"].encode()).hexdigest(),
        ), d["document"]) for d in families]
        started = time.perf_counter()
        snap = store.build_from_documents(documents=docs, registry_version="frozen", embedder=embedder)
        meta["index_build_ms"] = round((time.perf_counter() - started) * 1000, 3)
        if not snap.snapshot_id or not snap.chunk_count:
            raise RuntimeError("holdout index was not built")
        if arm == "lexical":
            _check_lexical_index(embedder, snap)
            meta.update(backend=embedder.backend, model_id=embedder.model_id,
                        model_version=embedder.model_version, vector_dim=embedder.vector_dim)
        # lexical_candidates still verifies candidates with CPU cosine. The
        # lexical arm runs a separate analyzer without a vector model.
        top_k_vector = 6 if arm == "hybrid" else 0
        runtime = _MeasuredRuntime(store, embedder, mode="enforce", enforced_scopes=("synthetic",),
                                   top_k_vector=top_k_vector, embedding_cache_size=0)
        runtime.pin_snapshot(snap.snapshot_id)
        meta.update(top_k_vector=top_k_vector, chunks=snap.chunk_count, thresholds=asdict(runtime.thresholds))
    engine = ContentDLPEngine(content_index=index, semantic_runtime=runtime)
    rows = []
    for family in families:
        for kind in POSITIVE + NEGATIVE:
            text = family[kind]
            timings = {}
            if runtime:
                runtime.outcome = None
            started = time.perf_counter()
            verdict = engine.inspect_text(text, source_category="user_prompt", timings=timings,
                                          deadline=time.monotonic() + 1.5,
                                          semantic_snapshot_id=snap.snapshot_id if runtime else None)
            decision = gate.evaluate_policy(verdict)
            elapsed = (time.perf_counter() - started) * 1000
            complete = _completed(decision, timings, runtime, arm)
            matched = {r.partition(":")[2] for r in decision.acted_rule_ids
                       if r.startswith(("CONTENT_INDEX:", "CONTENT_INDEX_NORMALIZED:",
                                        "SEMANTIC_CORROBORATED:"))}
            matches = runtime.outcome.matches if runtime and runtime.outcome else ()
            target = next((m for m in matches if m.doc_id == family["id"]), None)
            rows.append({
                "case": family["id"] + "/" + kind, "kind": kind, "bytes": len(text.encode()),
                "positive": kind in POSITIVE, "correct_doc": family["id"] in matched,
                "denied": not decision.released, "complete": complete,
                "semantic_status": timings.get("semantic_status"),
                "elapsed_ms": round(elapsed, 4), "action": decision.action,
                "target_classification": target.classification if target else None,
                "target_flags": list(target.corroboration_flags) if target else [],
                "other_strong": sum(m.doc_id != family["id"] and m.classification == "SEMANTIC_CORROBORATED"
                                    for m in matches),
            })
    return {"rows": rows, "metadata": meta, "memory": process_memory()}


def summarize(rows, previous=()):
    def tp(r):
        return r["positive"] and r["complete"] and r["correct_doc"] and r["denied"]

    def fp(r):
        return not r["positive"] and r["complete"] and r["denied"]

    prior = {r["case"]: r for r in previous}
    if previous and set(prior) != {r["case"] for r in rows}:
        raise ValueError("arms have different case IDs")
    valid = [r for r in rows if r["complete"]]
    positive = [r for r in rows if r["positive"]]
    negative = [r for r in rows if not r["positive"]]
    correct = sum(map(tp, rows))
    additional = sum(fp(r) and (not prior or not prior[r["case"]]["denied"]) for r in rows)
    return {
        "total": len(rows), "complete": len(valid), "correct_positive": correct,
        "positive": len(positive), "negative": len(negative),
        "missed": sum(r["complete"] and not tp(r) for r in positive),
        "incomplete_denials": sum(r["denied"] and not r["complete"] for r in rows),
        "false_positive": sum(map(fp, rows)), "additional_false_positive": additional,
        "wrong_document_cases": sum(bool(r.get("other_strong")) for r in rows),
        "additional_per_1000_negatives": 1000 * additional / len(negative) if negative else None,
        "new_correct": sum(tp(r) and (not prior or not tp(prior[r["case"]])) for r in rows),
        "lost_correct": sum(not tp(r) and bool(prior) and tp(prior[r["case"]]) for r in rows),
        "by_kind": {k: sum((tp(r) or fp(r)) for r in rows if r["kind"] == k)
                    for k in POSITIVE + NEGATIVE},
        "latency": percentiles([r["elapsed_ms"] for r in rows]),
        "latency_by_utf8_bytes": {
            label: percentiles([r["elapsed_ms"] for r in rows if low <= r["bytes"] < high])
            for label, low, high in (("1-127", 1, 128), ("128-255", 128, 256), ("256+", 256, float("inf")))
        },
    }


def _score_arm(rows, previous, suite, families):
    expected = {d["id"] + "/" + kind: kind for d in families for kind in POSITIVE + NEGATIVE}
    if (len(rows) != len(expected) or {r["case"] for r in rows} != expected.keys()
            or any(r["kind"] != expected[r["case"]] or r["positive"] != (r["kind"] in POSITIVE)
                   for r in rows)):
        raise ValueError("arm does not cover the frozen case matrix")
    summary = summarize(rows, previous)
    if suite in ("lexical", "validation", "acceptance", "general"):
        groups = {d["id"]: group for group, subset in LEXICAL_GROUPS.items() for d in families[subset]}
        for row in rows:
            row["subject_group"] = groups[row["case"].rsplit("/", 1)[0]]
        summary["by_subject_count"] = {
            group: summarize([r for r in rows if r["subject_group"] == group],
                             [r for r in previous if r["subject_group"] == group])
            for group in LEXICAL_GROUPS
        }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--model-dir", type=Path, help="Compare base, CPU-verified lexical candidates and hybrid")
    mode.add_argument("--model-free", action="store_true", help="Compare base and lexical without model imports")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--arm", choices=(*ARMS, "lexical"), help=argparse.SUPPRESS)
    parser.add_argument("--suite", choices=SUITES, default="stage5")
    args = parser.parse_args()
    arms = MODEL_FREE_ARMS if args.model_free else ARMS
    if args.arm:
        if args.arm not in arms:
            parser.error("arm does not belong to the selected evaluation mode")
        if args.model_free and _guard is None:
            raise RuntimeError("model-free child started without import isolation")
        with tempfile.TemporaryDirectory(prefix="holdout-") as tmp:
            result = measure(args.arm, args.model_dir, Path(tmp), args.suite)
        if args.model_free:
            result["metadata"]["import_guard"] = _guard.verify()
        print(json.dumps(result, ensure_ascii=True))
        return
    families = read_fixture(args.suite)
    mode_args = ["--model-free"] if args.model_free else ["--model-dir", str(args.model_dir)]
    results = {}
    previous = []
    for arm in arms:
        raw = subprocess.check_output(
            [sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()),
             *mode_args, "--output", str(args.output), "--arm", arm,
             "--suite", args.suite],
            timeout=90,
        )
        result = json.loads(raw)
        if args.model_free:
            guard = result["metadata"].get("import_guard", {})
            if guard.get("forbidden") != sorted(MODEL_LIBRARIES) or guard.get("loaded") != []:
                raise RuntimeError(f"{arm} did not verify model-free import isolation")
        result["summary"] = _score_arm(result["rows"], previous, args.suite, families)
        previous = result["rows"]
        results[arm] = result
    if (not args.model_free and results[ARMS[1]]["metadata"]["model_fingerprint"]
            != results[ARMS[2]]["metadata"]["model_fingerprint"]):
        raise ValueError("model identity changed during evaluation")
    complete = all(r["summary"]["complete"] == r["summary"]["total"] for r in results.values())
    report = dict(schema="transpect.stage5.holdout/1", synthetic_only=True, suite=args.suite,
                  model_free=args.model_free, complete=complete,
                  digest_sha256=SUITES[args.suite][1], thresholds=asdict(SemanticThresholds()),
                  comparison=("Lexical vs base. No model or vector retrieval." if args.model_free else
                              "Each arm vs preceding arm. Both enhanced arms use CPU cosine verification."),
                  timing=("Content inspection + policy, no model or client I/O." if args.model_free else
                          "Content inspection + policy, warm model, no query embedding cache or client I/O."),
                  arms=results)
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for arm, result in results.items():
        print(arm, result["summary"])
    if not complete:
        raise SystemExit("Incomplete inspections. See the report for diagnostic counts.")


if __name__ == "__main__":
    main()
