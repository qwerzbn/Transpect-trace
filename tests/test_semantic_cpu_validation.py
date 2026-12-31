"""Benchmark integrity checks that need neither a real model nor network access."""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("validate_semantic_cpu", ROOT / "scripts" / "validate_semantic_cpu.py")
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


def test_synthetic_cpu_corpus_has_disjoint_documents_and_all_case_kinds():
    cases, provenance = benchmark.load_cases(benchmark.FIXTURES)
    tune = set(provenance["documents_by_split"]["tune"])
    evaluation = set(provenance["documents_by_split"]["eval"])
    assert len(tune) == 4 and len(evaluation) == 6
    assert tune.isdisjoint(evaluation)
    assert len(cases) == 60
    for doc_id in tune | evaluation:
        rows = [row for row in cases if row["doc_id"] == doc_id]
        assert {row["kind"] for row in rows} == benchmark.KINDS
        assert sum(row["positive"] for row in rows) == 3


def test_cpu_scoring_rejects_wrong_doc_hits_and_counts_timeout_gate_blocks():
    def row(*, positive, target, any_hit, complete=True, status="completed"):
        return {"positive": positive, "target_corroborated": target,
                "any_corroborated": any_hit, "complete": complete, "status": status,
                "wrong_doc_corroborated": ["wrong-document"] if any_hit and not target else [],
                "elapsed_ms": 1.0}

    summary = benchmark.score_rows([
        row(positive=True, target=True, any_hit=True),
        row(positive=True, target=False, any_hit=True),
        row(positive=True, target=True, any_hit=True, complete=False, status="timeout"),
        row(positive=False, target=False, any_hit=True),
        row(positive=False, target=False, any_hit=False, complete=False, status="timeout"),
    ])
    assert summary["correct_doc_true_positives"] == 1
    assert summary["correct_doc_recall"] == 0.3333
    assert summary["wrong_doc_positive_cases"] == 1
    assert summary["negative_false_positives"] == 1
    assert summary["negative_fpr"] == 0.5
    assert summary["negative_gate_block_rate"] == 1.0
    assert summary["timeouts"] == 2


def test_long_throughput_fixture_is_sized_but_not_part_of_accuracy_corpus():
    cases, _ = benchmark.load_cases(benchmark.FIXTURES)
    for kib in (50, 256):
        text = benchmark._large_text(kib * 1024)
        assert kib * 1024 - 3 < len(text.encode("utf-8")) <= kib * 1024
        assert "离线合成段落 00000" in text
        assert all(text != row["text"] for row in cases)


def test_incremental_benchmark_starts_each_trial_with_a_fresh_index(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import bench_semantic_incremental
    from transpect_trace.protect import content_dlp

    indexes = []
    engine = content_dlp.ContentDLPEngine

    def capture_engine(**kwargs):
        indexes.append(kwargs["content_index"])
        return engine(**kwargs)

    monkeypatch.setattr(content_dlp, "ContentDLPEngine", capture_engine)
    args = SimpleNamespace(src=ROOT / "src", model_dir=None, kib=[1], repeat=2,
                           seconds=10, precheck=False)
    report = bench_semantic_incremental.measure(args, tmp_path)
    assert report["complete"] == 12
    first, second = indexes
    assert first.cache_identity == second.cache_identity
    assert first is not second
