"""Synthetic metadata and bodies only. No listener, client or network access."""
import json

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.codex_hook_gate import GateConfig
from transpect_trace.protect.native_collection import NativeCollectionEngine


@pytest.fixture(params=["enforce", "observe"])
def engine(tmp_path, request):
    return NativeCollectionEngine(GateConfig(
        mode=request.param, archive_directory=tmp_path / "archive",
        audit_file=tmp_path / "audit.jsonl", registration_directory=None,
        review_override_ttl_seconds=0,
    ))


def _request(protocol, completeness):
    return GuardRequest(
        schema="transpect.guard.request/1.0", request_id="offline-1",
        guard_session_id="offline-session", pid=4123, tid=1, kind="network.egress",
        protocol=protocol, completeness=completeness,
        payload_utf8=json.dumps({"note": "synthetic meeting agenda"}),
    )


@pytest.mark.parametrize("protocol", ["http", "wss", "tcp", "udp"])
@pytest.mark.parametrize("state", ["partial", "unknown"])
def test_incomplete_egress_never_authorizes_or_inspects_fragments(engine, monkeypatch, protocol, state):
    complete = _request(protocol, "complete")
    fragment = _request(protocol, state)
    assert engine.evaluate(complete)[0].decision == "allow"
    with monkeypatch.context() as check:
        check.setattr(engine.gate, "_prepare", lambda: pytest.fail("incomplete body submitted"))
        decision, row = engine.evaluate(fragment)
    assert (decision.decision, decision.action, decision.reason) == (
        "deny", "block_request", "INCOMPLETE_CONTENT",
    )
    assert decision.redacted_payload is None
    assert row["capture_completeness"] == state
    assert row["reason"] == decision.reason and row["decision"] == "deny"
    assert row["actionable_decision"] == "BLOCK" and row["matched_rule_ids"] == []
    assert "synthetic meeting agenda" not in str(row)
    # Retrying the same bytes after restoring complete capture still works.
    decision, row = engine.evaluate(complete)
    assert decision.decision == "allow" and row["capture_completeness"] == "complete"


def test_complete_egress_preserves_policy_failures_in_both_modes(engine, monkeypatch):
    _, detector = engine.gate._prepare()
    original = detector.inspect_text

    def unavailable(text, **kwargs):
        if text.startswith("note\n"):
            raise RuntimeError("synthetic detector unavailable")
        return original(text, **kwargs)

    monkeypatch.setattr(detector, "inspect_text", unavailable)
    decision, row = engine.evaluate(_request("http", "complete"))
    assert decision.decision == "deny" and decision.reason == "INSPECTION_FAILED"
    assert row["reason"] == decision.reason and "synthetic detector unavailable" not in str(row)


@pytest.mark.parametrize("boundary,blank", [("\n\n", "\r\n\r\n"), ("\r\n\r\n", "\n\n")])
def test_first_http_boundary_preserves_json_checks(engine, boundary, blank):
    prefix = "/invoice\nHost: example.test" + boundary

    def decide(body):
        request = _request("http", "complete").model_copy(update={"payload_utf8": prefix + body})
        return engine.evaluate(request)[0]

    bad = decide('{"x":1,' + blank + '"x":2}')
    assert (bad.decision, bad.reason) == ("deny", "WIRE_PARSE_FAILED")
    assert decide('{"x":1,' + blank + '"y":2}').decision == "allow"
    assert decide("[notes] plan the picnic").decision == "allow"
