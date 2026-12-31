"""Offline request decisions during detector outages and history recovery."""
import json
import os
from functools import partial

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect import content_dlp, native_collection
from transpect_trace.protect.codex_hook_gate import GateConfig


pytestmark = pytest.mark.skipif(os.name != "nt", reason="test archives use Windows DPAPI")

_NORMAL = "Original synthetic notes on queue capacity and job retries."
_FOLLOWUP = "Add a table of queue sizes."
_SECRET = "api_key=" + "Xy4qkLH8" * 5


def _request(route, request_id, *texts):
    if route == "claude":
        body = {
            "model": "fixture", "max_tokens": 80,
            "messages": [{"role": "user", "content": [{"type": "text", "text": t}]}
                         for t in texts],
        }
    else:
        # The same history retains its turn ID across transport retries.
        body = {
            "model": "fixture",
            "client_metadata": {
                "thread_id": "00000000-0000-7000-8000-000000000001",
                "turn_id": f"00000000-0000-7000-8001-{len(texts):012d}",
            },
            "input": [{"role": "user", "type": "message",
                       "content": [{"type": "input_text", "text": t}]} for t in texts],
        }
        if route == "codex-wss":
            body = {"type": "response.create", "response": body}
    return GuardRequest(
        schema="transpect.guard.request/1.0", request_id=request_id,
        guard_session_id="synthetic-session", pid=4242, tid=1, kind="model.request",
        protocol="wss" if route == "codex-wss" else "http", completeness="complete",
        payload_utf8=json.dumps(body),
    )


def _engine(tmp_path, *, claude, redact=False):
    config = GateConfig(
        mode="enforce", archive_directory=tmp_path / "archive", registration_directory=None,
        audit_file=tmp_path / "audit.jsonl", review_override_ttl_seconds=0,
        redact_on_block=redact,
    )
    return native_collection.NativeCollectionEngine(
        config, archive_full_body=True, shared_request_archive=True,
        scrub_denied_history=claude and not redact,
        scrub_codex_denied_history=not claude,
    )


@pytest.fixture(params=["claude", "codex-http", "codex-wss"])
def route(request, tmp_path):
    return _engine(tmp_path, claude=request.param == "claude"), partial(_request, request.param)


def _fail_rules_for(monkeypatch, needle):
    """Leave the rest of the real detector, parser and cache running."""
    original = content_dlp._rules

    def failing_rules(forms, *args, **kwargs):
        if any(needle in text for text, _ in forms):
            raise RuntimeError("synthetic rule failure")
        return original(forms, *args, **kwargs)

    monkeypatch.setattr(content_dlp, "_rules", failing_rules)


def _assert_denied(engine, request, reason):
    decision, audit = engine.evaluate(request)
    assert (decision.decision, decision.reason, decision.redacted_payload) == ("deny", reason, None)
    assert audit["reason"] == reason
    assert audit["released_by_route"] is False
    assert not audit["extra"].get("history_scrubbed")
    if reason in ("INSPECTION_FAILED", "DECISION_DEADLINE_EXCEEDED"):
        assert audit["extra"]["retryable"] is True


@pytest.mark.parametrize("followup", [False, True], ids=["same-body", "later-turn"])
def test_detector_failure_never_licenses_removal_of_normal_history(route, monkeypatch, followup):
    engine, make = route
    with monkeypatch.context() as fault:
        _fail_rules_for(fault, _NORMAL)
        _assert_denied(engine, make("a", _NORMAL), "INSPECTION_FAILED")
        _assert_denied(engine, make("b", _NORMAL), "INSPECTION_FAILED")

    retry = make("c", _NORMAL, _FOLLOWUP) if followup else make("c", _NORMAL)
    decision, audit = engine.evaluate(retry)
    assert (decision.decision, decision.reason) == ("allow", "REQUIRED_CHECKS_COMPLETE")
    assert decision.redacted_payload is None
    assert not audit["extra"].get("history_scrubbed")


def test_expired_budget_does_not_cache_a_denial_for_immediate_retry(route, monkeypatch):
    engine, make = route
    with monkeypatch.context() as expired:
        expired.setattr(native_collection, "_DECISION_BUDGET_SECONDS", -0.01)
        _assert_denied(engine, make("a", _NORMAL), "DECISION_DEADLINE_EXCEEDED")
    decision, _ = engine.evaluate(make("b", _NORMAL))
    assert (decision.decision, decision.reason) == ("allow", "REQUIRED_CHECKS_COMPLETE")
    assert decision.redacted_payload is None


def test_first_successful_inspection_must_still_deny_a_secret(route, monkeypatch):
    engine, make = route
    with monkeypatch.context() as fault:
        _fail_rules_for(fault, _SECRET)
        _assert_denied(engine, make("a", _SECRET), "INSPECTION_FAILED")

    # The detector never established that the first item was sensitive.
    # It must now inspect and deny it before any later turn can remove it.
    _assert_denied(engine, make("b", _SECRET, _NORMAL), "SENSITIVE_OR_AMBIGUOUS_CONTENT")
    decision, audit = engine.evaluate(make("c", _SECRET, _NORMAL, _FOLLOWUP))
    assert (decision.decision, decision.reason) == ("allow", "HISTORICAL_BLOCK_SCRUBBED")
    assert audit["extra"]["history_replacement_count"] == 1
    assert _SECRET not in decision.redacted_payload
    assert _NORMAL in decision.redacted_payload and _FOLLOWUP in decision.redacted_payload


def test_failed_recheck_keeps_only_the_original_sensitive_denial(route, monkeypatch):
    engine, make = route
    _assert_denied(engine, make("a", _SECRET), "SENSITIVE_OR_AMBIGUOUS_CONTENT")
    with monkeypatch.context() as fault:
        # Only the serialized replacement contains the quoted prompt.
        _fail_rules_for(fault, json.dumps(_FOLLOWUP))
        _assert_denied(engine, make("b", _SECRET, _FOLLOWUP), "INSPECTION_FAILED")

    retried = make("c", _SECRET, _FOLLOWUP)
    decision, audit = engine.evaluate(retried)
    assert (decision.decision, decision.reason) == ("allow", "HISTORICAL_BLOCK_SCRUBBED")
    assert audit["extra"]["history_replacement_count"] == 1
    assert len(decision.redacted_payload.encode()) == len(retried.payload_utf8.encode())
    assert _SECRET not in decision.redacted_payload and _FOLLOWUP in decision.redacted_payload


def test_audit_failure_cannot_publish_a_new_history_denial(route, monkeypatch):
    engine, make = route

    def unavailable(_records):
        raise OSError("synthetic audit write failure")

    with monkeypatch.context() as fault:
        fault.setattr(engine.collector.writer, "write", unavailable)
        decision, _ = engine.evaluate(make("a", _SECRET))
        assert decision.decision == "deny" and decision.redacted_payload is None

    # No successful audit was written for the original turn.
    _assert_denied(engine, make("b", _SECRET, _FOLLOWUP), "SENSITIVE_OR_AMBIGUOUS_CONTENT")


def test_legacy_redact_mode_cannot_release_a_detector_failure(tmp_path, monkeypatch):
    engine = _engine(tmp_path, claude=True, redact=True)
    _fail_rules_for(monkeypatch, _NORMAL)
    _assert_denied(engine, _request("claude", "a", _NORMAL), "INSPECTION_FAILED")


def test_mixed_content_and_fault_do_not_grant_partial_history_proof(route, monkeypatch):
    engine, make = route
    with monkeypatch.context() as fault:
        _fail_rules_for(fault, _NORMAL)
        _assert_denied(engine, make("a", _SECRET, _NORMAL), "INSPECTION_FAILED")
    cache = engine.collector.cache
    assert not cache._bodies and not cache._denials and not any(cache._items.values())
    _assert_denied(engine, make("b", _SECRET, _NORMAL, _FOLLOWUP), "SENSITIVE_OR_AMBIGUOUS_CONTENT")


def test_replacement_item_timeout_does_not_become_a_denial(route, monkeypatch):
    engine, make = route
    _assert_denied(engine, make("a", _SECRET), "SENSITIVE_OR_AMBIGUOUS_CONTENT")
    _, detector = engine.gate._prepare()
    inspect = detector.inspect_text
    rechecking = False

    def expire_after_envelope(text, **kwargs):
        nonlocal rechecking
        if kwargs["source_category"] == "request_envelope":
            rechecking = True
        elif rechecking and text == _FOLLOWUP:
            raise TimeoutError("synthetic recheck timeout")
        return inspect(text, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(detector, "inspect_text", expire_after_envelope)
        _assert_denied(engine, make("b", _SECRET, _FOLLOWUP), "DECISION_DEADLINE_EXCEEDED")
    restored, _ = engine.evaluate(make("c", _SECRET, _FOLLOWUP))
    assert restored.reason == "HISTORICAL_BLOCK_SCRUBBED"
    assert _SECRET not in restored.redacted_payload and _FOLLOWUP in restored.redacted_payload
    retry, audit = engine.evaluate(make("d", _SECRET, _FOLLOWUP))
    assert retry.reason == restored.reason and retry.redacted_payload == restored.redacted_payload
    assert audit["extra"]["history_scrubbed"] is True


def test_history_proof_is_independent_of_item_eviction(route):
    engine, make = route
    _assert_denied(engine, make("a", _SECRET), "SENSITIVE_OR_AMBIGUOUS_CONTENT")
    for cache in engine.collector.cache._items.values():
        cache.clear()
    decision, _ = engine.evaluate(make("b", _SECRET, _FOLLOWUP))
    assert decision.reason == "HISTORICAL_BLOCK_SCRUBBED"
    assert _SECRET not in decision.redacted_payload and _FOLLOWUP in decision.redacted_payload


def test_lower_confidence_block_does_not_authorize_deleting_history(route):
    engine, make = route
    review = "顾客姓名：张三，地址为虚构市星光区测试路123号"
    first = engine.collector.collect(make("a", review))
    assert first.action == "BLOCK"
    assert not engine.collector.cache._denials
    _assert_denied(engine, make("b", review, _FOLLOWUP), "SENSITIVE_OR_AMBIGUOUS_CONTENT")


@pytest.mark.parametrize("stage", ["whole", "leaf"])
def test_network_egress_fault_is_not_a_sensitive_match(tmp_path, monkeypatch, stage):
    engine = _engine(tmp_path, claude=True)
    _, detector = engine.gate._prepare()
    inspect = detector.inspect_text
    payload = json.dumps({"body": _NORMAL})
    req = _request("claude", "a", _NORMAL).model_copy(update={
        "kind": "network.egress", "payload_utf8": payload,
    })

    def unavailable(value, **kwargs):
        # The generic egress view joins JSON keys and values in document order.
        if value == (payload if stage == "whole" else "body\n" + _NORMAL):
            raise RuntimeError(_NORMAL)
        return inspect(value, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(detector, "inspect_text", unavailable)
        decision, row = engine.evaluate(req)
        assert (decision.decision, decision.reason) == ("deny", "INSPECTION_FAILED")
        assert row["reason"] == decision.reason and _NORMAL not in str(row)
    assert engine.evaluate(req)[0].decision == "allow"


def test_uninspectable_attachment_does_not_inherit_a_text_attachment_allow(tmp_path):
    import base64

    engine = _engine(tmp_path, claude=True)
    req = _request("claude", "a", _NORMAL)
    body = json.loads(req.payload_utf8)

    def attachment(kind, source):
        body["messages"][0]["content"] = [{"type": kind, "source": source}]
        return req.model_copy(update={"request_id": kind, "payload_utf8": json.dumps(body)})

    readable = attachment("document", {"type": "text", "data": _NORMAL})
    assert engine.evaluate(readable)[0].decision == "allow"
    unreadable = attachment("image", {"type": "base64", "media_type": "image/png",
                                      "data": base64.b64encode(_NORMAL.encode()).decode()})
    for _ in range(2):
        _assert_denied(engine, unreadable, "CLAUDE_ATTACHMENT_UNINSPECTABLE")
    assert not engine.collector.cache._denials


def test_tool_path_review_before_output_can_recover_only_with_confirmed_output(tmp_path):
    engine = _engine(tmp_path, claude=True)
    req = _request("claude", "a", _NORMAL)
    body = json.loads(req.payload_utf8)
    messages = body["messages"]
    messages.append({"role": "assistant", "content": [
        {"type": "tool_use", "name": "Read", "id": "call_1", "input": {"file_path": "secret.txt"}},
    ]})
    def request(number):
        return req.model_copy(update={"request_id": number, "payload_utf8": json.dumps(body)})

    assert engine.collector.collect(request("a")).action == "BLOCK"
    assert not engine.collector.cache._denials
    messages.append({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "call_1", "content": _SECRET},
    ]})
    _assert_denied(engine, request("b"), "SENSITIVE_OR_AMBIGUOUS_CONTENT")
    messages.append({"role": "user", "content": _FOLLOWUP})
    recovered, row = engine.evaluate(request("c"))
    assert recovered.reason == "HISTORICAL_BLOCK_SCRUBBED"
    assert row["extra"]["history_replacement_count"] == 2
    assert "secret.txt" not in recovered.redacted_payload and _SECRET not in recovered.redacted_payload
    assert _NORMAL in recovered.redacted_payload and _FOLLOWUP in recovered.redacted_payload


def test_failed_corrective_audit_still_revokes_previous_authorization(route, monkeypatch):
    engine, make = route
    req = make("a", _NORMAL)
    result = engine.collector.collect(req)
    assert result.action == "ALLOW"

    def unavailable(_rows):
        raise OSError("synthetic audit fault")

    with monkeypatch.context() as fault:
        fault.setattr(engine.collector.writer, "write", unavailable)
        with pytest.raises(OSError):
            engine.collector.supersede(result, "DECISION_DEADLINE_EXCEEDED")
    _assert_denied(engine, make("b", _NORMAL), "DUPLICATE_INVOCATION")
    assert not engine.collector.cache._denials
    next_turn, _ = engine.evaluate(make("c", _NORMAL, _FOLLOWUP))
    assert next_turn.decision == "allow" and next_turn.redacted_payload is None


def test_codex_event_inspection_exception_is_not_an_approval_or_content_match(tmp_path, monkeypatch):
    engine = _engine(tmp_path, claude=False)
    _, detector = engine.gate._prepare()
    event = {"hook_event_name": "UserPromptSubmit", "prompt": _NORMAL, "session_id": "offline"}
    with monkeypatch.context() as fault:
        def unavailable(_text):
            raise RuntimeError(_NORMAL)

        fault.setattr(detector, "inspect_text", unavailable)
        outcome = engine.gate.decide(event)
        assert not outcome.allowed and outcome.reason == "INSPECTION_FAILED"
        assert _NORMAL not in str(outcome.audit)
    assert engine.gate.decide(event).allowed
