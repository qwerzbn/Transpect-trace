"""Phase 1 tests: unified request deadline propagation and stage-level timing breakdown."""
from __future__ import annotations

import json
from pathlib import Path
import time

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.content_dlp import ContentDLPEngine


def _claude_req(text: str, req_id: str, session_id: str = "sess-deadline-1") -> GuardRequest:
    return _claude_messages_req(
        [{"role": "user", "content": [{"type": "text", "text": text}]}], req_id, session_id
    )


def _claude_messages_req(
    messages: list[dict], req_id: str, session_id: str = "sess-deadline-1"
) -> GuardRequest:
    body = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 256,
        "messages": messages,
    }
    return GuardRequest.model_validate({
        "schema": "transpect.guard.request/1.0",
        "request_id": req_id,
        "guard_session_id": session_id,
        "pid": 4242,
        "tid": 1,
        "kind": "model.request",
        "protocol": "http",
        "destination": "api.anthropic.com",
        "completeness": "complete",
        "payload_utf8": json.dumps(body),
    })


def test_inspect_text_respects_external_deadline_and_populates_timings():
    engine = ContentDLPEngine()
    timings: dict[str, float | int | str] = {}
    verdict = engine.inspect_text(
        "Normal benign engineering note about retry queues and shard balance.",
        deadline=time.monotonic() + 5.0,
        timings=timings,
    )
    assert verdict.decision == "ALLOW"
    for key in ("decode_ms", "rules_ms", "split_ms", "entropy_ms", "code_ms", "total_ms"):
        assert key in timings and isinstance(timings[key], (int, float))

    # An already-expired external deadline fails closed immediately.
    expired_timings: dict[str, float | int | str] = {}
    expired = engine.inspect_text(
        "Normal benign text.",
        deadline=time.monotonic() - 0.01,
        timings=expired_timings,
    )
    assert expired.decision == "BLOCK"
    assert expired.reason == "INSPECTION_FAILED"


def test_claude_collector_records_stage_timings_and_preserves_duplicate_envelope(tmp_path: Path):
    engine = create_claude_engine(tmp_path)
    first = engine.collector.collect(_claude_req("Explain how B-trees split nodes.", "req-1"))
    assert first.action == "ALLOW"
    for key in ("parse_ms", "archive_ms", "cache_lookup_ms", "inspect_ms", "history_recovery_ms"):
        assert key in first.envelope["extra"]
        assert isinstance(first.envelope["extra"][key], (int, float))
        assert first.envelope["extra"][key] >= 0.0
    assert "audit_write_ms" in first.timings
    assert "total_ms" in first.timings

    # Duplicate invocation envelope keeps exact contract while timings still populate.
    dup = engine.collector.collect(_claude_req("Explain how B-trees split nodes.", "req-2"))
    assert dup.reason == "DUPLICATE_INVOCATION"
    assert dup.envelope["extra"] == {"duplicate_invocation": True}
    assert "archive_ms" in dup.timings and "audit_write_ms" in dup.timings


def test_collector_propagates_single_deadline_to_engine(tmp_path: Path, monkeypatch):
    from transpect_trace.protect import native_collection as native

    seen_deadlines: list[float | None] = []
    engine = create_claude_engine(tmp_path)
    _, dlp = engine.gate._prepare()
    orig_inspect = dlp.inspect_text

    def spy_inspect(text: str, **kwargs):
        seen_deadlines.append(kwargs.get("deadline"))
        return orig_inspect(text, **kwargs)

    monkeypatch.setattr(dlp, "inspect_text", spy_inspect)
    res = engine.collector.collect(_claude_messages_req([
        {"role": "user", "content": [
            {"type": "text", "text": "Explain the worker queue."},
            {"type": "text", "text": "Then describe retry limits."},
            {"type": "text", "text": "Finally discuss backpressure."},
        ]},
    ], "req-3"))
    assert res.action == "ALLOW"
    assert len(seen_deadlines) >= 3 and all(d is not None for d in seen_deadlines)
    # Every item inspected within one request shares the exact same monotonic deadline.
    assert len(set(seen_deadlines)) == 1

    # Expired budget blocks with DECISION_DEADLINE_EXCEEDED.
    monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", -0.01)
    late = engine.collector.collect(_claude_req("Fresh prompt past budget.", "req-4"))
    assert (late.action, late.reason) == ("BLOCK", "DECISION_DEADLINE_EXCEEDED")
    assert late.envelope["extra"]["deadline_exceeded"] is True


def test_multiple_items_share_consumed_budget_instead_of_resetting_it(tmp_path: Path, monkeypatch):
    from transpect_trace.protect import native_collection as native

    engine = create_claude_engine(tmp_path)
    _, dlp = engine.gate._prepare()
    original = dlp.inspect_text
    now = [100.0]
    seen_deadlines = []
    monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", 1.75)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "perf_counter", lambda: now[0])

    def consume_budget(text: str, **kwargs):
        seen_deadlines.append(kwargs["deadline"])
        now[0] += 0.65
        return original(text, **kwargs)

    monkeypatch.setattr(dlp, "inspect_text", consume_budget)
    result = engine.collector.collect(_claude_messages_req([
        {"role": "user", "content": [
            {"type": "text", "text": "Explain worker queues."},
            {"type": "text", "text": "Explain retry limits."},
            {"type": "text", "text": "Explain backpressure."},
        ]},
    ], "consumed-budget"))
    assert len(seen_deadlines) >= 3  # the parser may also inspect request metadata
    assert set(seen_deadlines) == {101.75}
    assert (result.action, result.reason) == ("BLOCK", "DECISION_DEADLINE_EXCEEDED")


@pytest.mark.parametrize("expire_during_recheck", [False, True])
def test_history_recovery_and_clean_items_share_original_deadline(
    tmp_path: Path, monkeypatch, expire_during_recheck: bool
):
    from transpect_trace.protect import native_collection as native

    engine = create_claude_engine(tmp_path)
    secret = "AKIA9876543210ABCDEF"
    assert engine.collector.collect(_claude_req(secret, "denied-turn")).action == "BLOCK"
    _, dlp = engine.gate._prepare()
    original = dlp.inspect_text
    now = [100.0]
    seen = []
    rechecking = [False]
    monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", 1.75)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "perf_counter", lambda: now[0])

    def inspect_recovery(text: str, **kwargs):
        category = kwargs.get("source_category")
        seen.append((category, kwargs.get("deadline")))
        if category == "request_envelope":
            rechecking[0] = True
            if expire_during_recheck:
                now[0] += 1.6
        elif rechecking[0] and expire_during_recheck:
            now[0] += 0.2
        return original(text, **kwargs)

    monkeypatch.setattr(dlp, "inspect_text", inspect_recovery)
    result = engine.collector.collect(_claude_messages_req([
        {"role": "user", "content": [{"type": "text", "text": secret}]},
        {"role": "assistant", "content": [{"type": "text", "text": "Request was blocked."}]},
        {"role": "user", "content": [{"type": "text", "text": "Explain safe queue handling."}]},
    ], "safe-followup"))
    envelope_position = next(i for i, row in enumerate(seen) if row[0] == "request_envelope")
    assert len(seen) > envelope_position + 1  # cleaned items also receive the same budget
    assert {deadline for _, deadline in seen} == {101.75}
    if expire_during_recheck:
        assert result.action == "BLOCK"
        assert result.redacted_payload is None
    else:
        assert (result.action, result.reason) == ("ALLOW", "HISTORICAL_BLOCK_SCRUBBED")
        assert result.redacted_payload is not None
        assert secret not in result.redacted_payload
