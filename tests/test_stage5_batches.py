"""Offline semantic batching with a one-token chunker and deterministic vectors."""
from dataclasses import replace
from types import SimpleNamespace
import time

import pytest

from transpect_trace.protect import semantic_runtime as semantic
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.request_budget import request_scope
from transpect_trace.protect.semantic_index import SemanticIndexStore


@pytest.fixture
def rig(tmp_path, monkeypatch):
    probe = SimpleNamespace(events=[], batches=[], deadlines=[], fail=None, late=None,
                            now=time.monotonic(), deadline=time.monotonic() + 120)
    meta = SimpleNamespace(snapshot_id="snapshot-A", model_id="stub", model_version="1",
                           chunk_tokens=1, overlap_tokens=0, max_model_tokens=8, vector_dim=2)
    indexed = SimpleNamespace(doc_id="doc", chunk_id="ref", sensitivity="SECRET", scope=("offline",),
                              features=semantic.extract_chunk_features("reference"), vector=(1.0, 0.0))

    def event(stage, deadline=None):
        probe.events.append(stage)
        if deadline is not None:
            probe.deadlines.append(deadline)
        if stage == probe.late:
            probe.now = probe.deadline

    def embed(texts, *, deadline):
        event("embed", deadline)
        probe.batches.append(tuple(texts))
        if "row16" in texts:
            if probe.fail == "timeout":
                raise TimeoutError("sensitive fragment")
            if probe.fail == "short":
                return []
            if probe.fail == "error":
                raise ValueError("sensitive fragment")
        return [[1.0, 0.0] for _ in texts]

    def vector_search(vector, *, top_k, deadline):
        event("vector", deadline)
        return [("ref", 1.0)]

    def lexical_search(query, *, top_k, deadline):
        event("lexical", deadline)
        return []

    original_verify = semantic.verify_candidate

    def verify(*args, **kwargs):
        result = original_verify(*args, **kwargs)
        event("verify")
        return result

    def pin(snapshot_id):
        event("pin")
        return SimpleNamespace(metadata=meta, vector_search=vector_search,
                               lexical_search=lexical_search,
                               chunk=lambda cid: None if probe.fail == "missing" else indexed)

    backend = SimpleNamespace(model_id=meta.model_id, model_version=meta.model_version,
                              count_tokens=lambda query: len(query.split()), embed=embed)
    probe.runtime = semantic.SemanticRuntime(
        SemanticIndexStore(tmp_path / "synthetic"), backend, mode="enforce",
        enforced_scopes=("offline",), embedding_cache_size=0,
    )
    monkeypatch.setattr(probe.runtime, "pin_snapshot", pin)
    monkeypatch.setattr(semantic, "verify_candidate", verify)
    return probe


_LONG = "\n\n".join(f"row{i}" for i in range(17))


def test_each_batch_finishes_retrieval_and_verification_before_next_embedding(rig):
    with request_scope(seconds=30, inspection_seconds=20) as budget:
        result = rig.runtime.inspect_text(_LONG, deadline=budget.deadline)
    assert result.complete and result.chunks_checked == result.chunks_total == 17
    assert [len(batch) for batch in rig.batches] == [16, 1]
    one = ["vector", "lexical", "verify"]
    assert rig.events == ["pin", "embed"] + one * 16 + ["embed"] + one
    assert set(rig.deadlines) == {budget.inspect_by}
    assert [match.doc_id for match in result.matches] == ["doc"]
    assert not replace(result, chunks_checked=16).complete
    assert not replace(result, status="timeout").complete


def test_text_reuse_within_and_across_batches_counts_every_position_without_lru(rig):
    rows = ["same", "same", *[f"row{i}" for i in range(14)], "same", "Same"]
    result = rig.runtime.inspect_text("\n\n".join(rows))
    assert result.complete and result.chunks_checked == len(rows)
    assert result.chunks_reused == 2
    assert result.embedding_cache_hits == 0 and result.embedding_cache_misses == 16
    assert [q for batch in rig.batches for q in batch] == list(dict.fromkeys(rows))
    assert rig.events.count("verify") == 16


def test_lru_reuses_only_vectors_between_requests(rig):
    rig.runtime._embedding_cache_size = 4
    text = "entry\n\nentry"
    assert rig.runtime.inspect_text(text).complete
    rig.fail = "missing"
    result = rig.runtime.inspect_text(text)
    assert result.status == "error" and not result.complete and not result.matches
    assert result.chunks_checked == result.chunks_reused == 0
    assert result.embedding_cache_hits == 1 and len(rig.batches) == 1
    assert rig.events.count("pin") == rig.events.count("vector") == 2


@pytest.mark.parametrize("fault,status", [("timeout", "timeout"), ("short", "error"), ("error", "error")])
def test_partial_results_never_authorize_or_publish_prefix_matches(rig, fault, status):
    rig.fail = fault
    result = rig.runtime.inspect_text(_LONG)
    assert result.status == status and not result.complete
    assert (result.chunks_checked, result.chunks_total) == (16, 17)
    assert result.matches == () and "sensitive fragment" not in str(result)
    verdict = ContentDLPEngine(semantic_runtime=rig.runtime).inspect_text(_LONG)
    assert verdict.decision == "BLOCK" and verdict.reason == "INSPECTION_FAILED"
    rig.fail = None
    assert rig.runtime.inspect_text(_LONG).complete


@pytest.mark.parametrize("stage", ["pin", "embed", "vector", "lexical", "verify"])
def test_late_return_at_deadline_cannot_complete_last_chunk(rig, stage, monkeypatch):
    rig.late = stage
    monkeypatch.setattr(semantic, "time", SimpleNamespace(
        monotonic=lambda: rig.now, perf_counter=time.perf_counter,
    ))
    result = rig.runtime.inspect_text("row", deadline=rig.deadline)
    assert result.status == "timeout" and not result.complete
    assert result.chunks_checked == 0 and result.matches == ()
    assert rig.events[-1] == stage


def test_empty_coverage_only_valid_for_empty_input(rig, monkeypatch):
    assert rig.runtime.inspect_text(" \n").complete
    assert rig.runtime.inspect_text(" \n", deadline=0.0).status == "timeout"
    monkeypatch.setattr(semantic, "chunk_semantic_text", lambda *args, **kwargs: ())
    result = rig.runtime.inspect_text("nonempty")
    assert result.status == "error" and not result.complete and not result.matches
