"""Observation queues work without running semantic inspection on the gate path."""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from transpect_trace.protect.content_dlp import ContentDLPEngine


@pytest.mark.parametrize("queue_result", [True, False, "error"])
@pytest.mark.parametrize("text", ["Explain safe worker queues.", "AKIA9876543210ABCDEF"])
def test_observe_only_submits_and_preserves_deterministic_verdict(queue_result, text):
    calls = []

    def forbidden(*_args, **_kwargs):
        pytest.fail("observe must not load an index or inspect synchronously")

    def submit(text, *, snapshot_id=None, context=None):
        calls.append((text, snapshot_id, context))
        if queue_result == "error":
            raise RuntimeError("observer unavailable")
        return queue_result

    runtime = SimpleNamespace(
        mode="observe",
        store=SimpleNamespace(read_current_pointer=lambda: {"snapshot_id": "snapshot-1"}),
        pin_snapshot=forbidden,
        inspect_text=forbidden,
        submit_observation=submit,
    )
    engine = ContentDLPEngine(semantic_runtime=runtime)
    snapshot_id = engine.pin_semantic_snapshot()
    assert snapshot_id == "snapshot-1"
    timings = {}
    actual = engine.inspect_text(
        text, source_category="tool_output", timings=timings,
        semantic_snapshot_id=snapshot_id,
    )
    assert actual == ContentDLPEngine().inspect_text(text)
    assert calls == [(text, "snapshot-1", {"source_category": "tool_output"})]
    queued = queue_result is True
    assert timings["semantic_status"] == ("queued" if queued else "dropped")
    assert timings["semantic_queued"] == int(queued)
    assert timings["semantic_dropped"] == int(not queued)
    assert timings["semantic_submit_ms"] >= 0.0
    assert not any(rule.startswith("SEMANTIC") for rule in actual.rule_ids)


def test_broken_observe_pointer_does_not_block_base_rules():
    def broken_pointer():
        raise ValueError("invalid current index pointer")

    runtime = SimpleNamespace(
        mode="observe", store=SimpleNamespace(read_current_pointer=broken_pointer),
        submit_observation=lambda *_args, **_kwargs: False,
    )
    engine = ContentDLPEngine(semantic_runtime=runtime)
    assert engine.pin_semantic_snapshot() is None
    assert engine.inspect_text("Explain safe worker queues.").decision == "ALLOW"
    assert engine.inspect_text("AKIA9876543210ABCDEF").decision == "BLOCK"


@pytest.mark.parametrize("complete", [True, False])
def test_enforce_still_waits_for_complete_semantic_result(complete):
    calls = []
    deadline = time.monotonic() + 5.0

    def inspect(text, **kwargs):
        calls.append((text, kwargs))
        return SimpleNamespace(
            complete=complete, status="complete" if complete else "timeout", error=None,
            elapsed_ms=1.0, chunks_total=1, chunks_checked=int(complete),
            embedding_cache_hits=0, embedding_cache_misses=1, snapshot_id="snapshot-1",
            matches=[SimpleNamespace(
                classification="SEMANTIC_CORROBORATED", scope="internal",
                doc_id="sensitive-note", corroboration_score=0.9,
            )] if complete else [],
        )

    def forbidden(*_args, **_kwargs):
        pytest.fail("enforce must not replace required work with background submission")

    runtime = SimpleNamespace(
        mode="enforce", inspect_text=inspect, submit_observation=forbidden,
        scope_enforced=lambda _scope: True,
    )
    engine = ContentDLPEngine(semantic_runtime=runtime)
    result = engine.inspect_text(
        "Explain safe worker queues.", deadline=deadline, semantic_snapshot_id="snapshot-1"
    )
    assert calls == [("Explain safe worker queues.", {"deadline": deadline, "snapshot_id": "snapshot-1"})]
    assert result.decision == "BLOCK"
    assert result.rule_ids == (
        ("SEMANTIC_CORROBORATED:sensitive-note",) if complete else ("INSPECTION_FAILED",)
    )
