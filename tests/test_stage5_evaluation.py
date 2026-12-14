"""Check the scoring contract independently of model capability or thresholds."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
from types import SimpleNamespace

import pytest


@pytest.fixture(scope="module")
def evaluation():
    return runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/eval_stage5_holdout.py"))


def test_holdout_has_ten_frozen_families_and_does_not_require_ml(evaluation):
    assert len(evaluation["read_fixture"]()) == 10


def test_independent_suites_have_distinct_ids_and_no_reused_text(evaluation):
    suites = ("stage5", "zh", "external", "lexical", "validation", "acceptance", "general")
    rows = [d for suite in suites for d in evaluation["read_fixture"](suite)]
    assert len(rows) == len({row["id"] for row in rows}) == 124
    assert len({v for d in rows for k, v in d.items() if k != "id"}) == 124 * 7


@pytest.mark.parametrize("origin", ["stage5", "zh", "external", "lexical", "validation", "acceptance"])
def test_lexical_overlap_is_rejected_across_roles(evaluation, monkeypatch, origin):
    def fake_families(name):
        row = {k: f"{name}-{k}" for k in evaluation["POSITIVE"] + evaluation["NEGATIVE"]}
        if name == "general":
            row["benign"] = origin + "-summary"
        return [dict(row, id=name)]

    read = evaluation["read_fixture"]
    monkeypatch.setitem(read.__globals__, "_read_families", fake_families)
    with pytest.raises(ValueError, match="overlap"):
        read("general")


def _row(key, *, positive=True, correct=True, complete=True, denied=True):
    return {"case": key, "kind": "document" if positive else "benign", "bytes": 96,
            "positive": positive, "correct_doc": correct, "complete": complete,
            "denied": denied, "elapsed_ms": 1.0}


def test_incomplete_is_not_a_detection_and_wrong_source_is_a_miss(evaluation):
    summary = evaluation["summarize"]([
        _row("one"), _row("two", complete=False), _row("three", correct=False),
        _row("four", positive=False), _row("five", positive=False, complete=False),
    ])
    assert summary["correct_positive"] == summary["missed"] == summary["false_positive"] == 1
    assert summary["incomplete_denials"] == 2 and summary["complete"] == 3
    assert summary["latency_by_utf8_bytes"]["1-127"]["samples"] == 5


def test_paired_deltas_do_not_hide_lost_hits_or_count_shared_errors_twice(evaluation):
    previous = [_row("a"), _row("b", denied=False), _row("c", positive=False)]
    rows = [_row("b"), _row("a", denied=False), _row("c", positive=False)]
    summary = evaluation["summarize"](rows, previous)
    assert summary["new_correct"] == summary["lost_correct"] == 1
    assert summary["false_positive"] == 1 and summary["additional_per_1000_negatives"] == 0
    with pytest.raises(ValueError):
        evaluation["summarize"](rows, previous[1:])


def test_model_imports_are_blocked_before_application_imports(evaluation):
    # Stop on the first project import. Neither an analyzer nor a corpus is needed.
    probe = """
import runpy, sys
class Probe:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'validate_semantic_cpu':
            for module in ('onnxruntime', 'numpy', 'torch', 'tokenizers', 'transformers',
                           'openvino', 'sentence_transformers'):
                try:
                    __import__(module)
                except ModuleNotFoundError as exc:
                    if 'disabled during model-free evaluation' not in str(exc):
                        raise
                else:
                    raise AssertionError(module)
            print('isolated')
            raise SystemExit(0)
sys.meta_path.insert(0, Probe())
runpy.run_path(sys.argv[1], run_name='__main__')
"""
    output = subprocess.check_output([sys.executable, "-B", "-X", "utf8", "-c", probe,
                                      evaluation["__file__"], "--model-free", "--arm", "base"],
                                     timeout=30)
    assert output.strip() == b"isolated"


def test_guard_rejects_already_loaded_modules_and_removed_hook(evaluation, monkeypatch):
    guard = evaluation["_ModelFreeGuard"]()
    with pytest.raises(RuntimeError, match="isolation"):
        guard.verify()
    monkeypatch.setattr(sys, "meta_path", [guard, *sys.meta_path])
    monkeypatch.setitem(sys.modules, "numpy.preloaded", object())
    with pytest.raises(RuntimeError, match="numpy"):
        guard.verify()


def test_lexical_requires_ready_runtime_and_no_vector_work(evaluation):
    completed = evaluation["_completed"]
    decision = SimpleNamespace(inspection_failure=False)
    timing = {"semantic_status": "completed"}
    outcome = SimpleNamespace(complete=True, status="completed", embedding_cache_hits=0,
                              embedding_cache_misses=0, matches=[])
    runtime = SimpleNamespace(outcome=outcome)
    assert completed(decision, timing, runtime, "lexical")
    assert not completed(decision, timing, None, "lexical")
    assert not completed(decision, timing, SimpleNamespace(outcome=None), "lexical")
    assert not completed(decision, {}, runtime, "lexical")
    outcome.status = "unavailable"
    assert not completed(decision, timing, runtime, "lexical")
    outcome.status, outcome.complete = "completed", False
    assert not completed(decision, timing, runtime, "lexical")
    outcome.complete, outcome.embedding_cache_misses = True, 1
    with pytest.raises(RuntimeError, match="embedding cache"):
        completed(decision, timing, runtime, "lexical")
    outcome.embedding_cache_misses = 0
    outcome.matches = [SimpleNamespace(cosine_score=0.0, hybrid_score=None)]
    with pytest.raises(RuntimeError, match="model scores"):
        completed(decision, timing, runtime, "lexical")
    analyzer = SimpleNamespace(backend="lexical", model_id="test", vector_dim=0)
    snapshot = SimpleNamespace(backend="lexical", model_id="test", vector_dim=16)
    with pytest.raises(RuntimeError, match="snapshot"):
        evaluation["_check_lexical_index"](analyzer, snapshot)


def _fake_results(evaluation, monkeypatch, tmp_path, suite="lexical", *, model_free=True):
    # Exercise only the coordinator. Use synthetic keys and canned subprocess results.
    output = tmp_path / "report.json"
    args = ["--model-free"] if model_free else ["--model-dir", "mock-model"]
    monkeypatch.setattr(sys, "argv", ["evaluate", "--suite", suite, "--output", str(output), *args])
    families = [{"id": f"fake{i}"} for i in range(evaluation["SUITES"][suite][2])]
    monkeypatch.setitem(evaluation["main"].__globals__, "read_fixture", lambda name: families)
    results = {}
    for arm in evaluation["MODEL_FREE_ARMS" if model_free else "ARMS"]:
        rows = []
        for d in families:
            for kind in evaluation["POSITIVE"] + evaluation["NEGATIVE"]:
                positive = kind in evaluation["POSITIVE"]
                row = _row(d["id"] + "/" + kind, positive=positive, denied=kind == "document")
                rows.append(dict(row, kind=kind))
        metadata = ({"import_guard": {"forbidden": sorted(evaluation["MODEL_LIBRARIES"]), "loaded": []}}
                    if model_free else {"model_fingerprint": "mock"})
        results[arm] = {"rows": rows, "metadata": metadata, "memory": {"mock": 1}}

    calls = []

    def fake_child(cmd, timeout):
        assert cmd[cmd.index("--suite") + 1] == suite
        assert ("--model-free" in cmd) is model_free and ("--model-dir" in cmd) is not model_free
        arm = cmd[cmd.index("--arm") + 1]
        calls.append(arm)
        return json.dumps(results[arm]).encode()

    monkeypatch.setattr(subprocess, "check_output", fake_child)
    return results, calls, output


@pytest.mark.parametrize("suite", ["stage5", "zh", "external", "lexical"])
def test_model_free_coordinator_uses_two_children_and_reports_deltas(evaluation, monkeypatch, tmp_path, suite):
    results, calls, output = _fake_results(evaluation, monkeypatch, tmp_path, suite)
    rows = results["lexical"]["rows"]
    rows[1]["denied"] = True
    rows[6 * 7 + 3]["denied"] = True
    rows[-7]["denied"] = False
    evaluation["main"]()
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["model_free"] and report["complete"]
    assert calls == list(report["arms"]) == ["base", "lexical"]
    assert report["arms"]["lexical"]["memory"] == {"mock": 1}
    summary = report["arms"]["lexical"]["summary"]
    assert summary["new_correct"] == summary["lost_correct"] == summary["additional_false_positive"] == 1
    if suite == "lexical":
        groups = summary["by_subject_count"]
        assert [groups[k]["total"] for k in ("single", "dual", "multi")] == [42, 56, 42]
        assert groups["single"]["new_correct"] == 1
        assert groups["dual"]["additional_false_positive"] == 1
        assert groups["multi"]["lost_correct"] == 1
        assert groups["multi"]["latency"]["samples"] == 42
    else:
        assert "by_subject_count" not in summary


def test_incomplete_run_writes_diagnostics_but_exits_unsuccessfully(evaluation, monkeypatch, tmp_path):
    results, _, output = _fake_results(evaluation, monkeypatch, tmp_path)
    results["lexical"]["rows"][0]["complete"] = False
    with pytest.raises(SystemExit, match="Incomplete inspections"):
        evaluation["main"]()
    report = json.loads(output.read_text(encoding="utf-8"))
    assert not report["complete"]
    assert report["arms"]["lexical"]["summary"]["incomplete_denials"] == 1


def test_coordinator_rejects_unverified_imports_or_omitted_cases(evaluation, monkeypatch, tmp_path):
    results, _, output = _fake_results(evaluation, monkeypatch, tmp_path)
    results["base"]["metadata"]["import_guard"]["loaded"] = ["torch"]
    with pytest.raises(RuntimeError, match="import isolation"):
        evaluation["main"]()
    results["base"]["metadata"]["import_guard"]["loaded"] = []
    results["lexical"]["rows"].pop()
    with pytest.raises(ValueError, match="case matrix"):
        evaluation["main"]()
    assert not output.exists()


def test_cpu_evaluation_keeps_three_arms_and_model_identity_check(evaluation, monkeypatch, tmp_path):
    results, calls, output = _fake_results(evaluation, monkeypatch, tmp_path, "stage5", model_free=False)
    evaluation["main"]()
    assert calls == ["base", "lexical_candidates", "hybrid"]
    assert not json.loads(output.read_text(encoding="utf-8"))["model_free"]
    results["hybrid"]["metadata"]["model_fingerprint"] = "different"
    with pytest.raises(ValueError, match="model identity"):
        evaluation["main"]()
