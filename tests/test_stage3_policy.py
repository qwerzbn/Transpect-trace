"""Synthetic decision-table checks. No client, service, network or persistent config."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from transpect_trace.protect import codex_hook_gate as hook
from transpect_trace.protect.collection import IMAGE_GAP
from transpect_trace.protect.content_dlp import DLPVerdict
from transpect_trace.protect.decision_policy import POLICY_VERSION, route_decision


def _gate(tmp_path, mode="enforce", **options):
    config = hook.GateConfig(mode, tmp_path / "archive", tmp_path / "audit.jsonl", None,
                             review_override_ttl_seconds=0, **options)
    return hook.CodexHookGate(config)


def _verdict(*triples):
    return DLPVerdict("BLOCK", "MATCHED_SENSITIVE_CONTENT",
                      tuple(t[1] for t in triples), tuple(t[0] for t in triples), evidence=triples)


_CLEAN = DLPVerdict("ALLOW", "REQUIRED_CHECKS_COMPLETE")
_BLOCK = _verdict(("SECRET", "VERIFIED_TOKEN", .95))
_REVIEW = DLPVerdict("REVIEW", "AMBIGUOUS_CONTENT", ("PHONE",), ("PII",),
                     evidence=(("PII", "PHONE", .65),))
_EVENT = {"hook_event_name": "UserPromptSubmit", "session_id": "isolated",
          "prompt": "synthetic project notes for a local decision test"}


@pytest.mark.parametrize("mode,verdict,action,route,retryable,history", [
    ("enforce", _CLEAN, "ALLOW", "allow", False, False),
    ("enforce", _REVIEW, "BLOCK", "deny", False, False),
    ("enforce", _BLOCK, "BLOCK", "deny", False, True),
    ("observe", _CLEAN, "ALLOW", "observe_allow", False, False),
    ("observe", _BLOCK, "BLOCK", "observe_allow", False, False),
    ("observe", _REVIEW, "BLOCK", "observe_allow", False, False),
    ("enforce", DLPVerdict.failed(), "BLOCK", "deny", True, False),
    ("observe", DLPVerdict.failed(timed_out=True), "BLOCK", "deny", True, False),
    ("enforce", DLPVerdict("BLOCK", "FILE_UNINSPECTABLE"), "BLOCK", "deny", False, False),
])
def test_content_classification_and_send_action_are_distinct(
        tmp_path, mode, verdict, action, route, retryable, history):
    gate = _gate(tmp_path, mode)
    result = gate.evaluate_policy(verdict)
    assert gate.actionable(verdict) == result.action == action
    assert result.route_decision == route and result.released == (route != "deny")
    assert result.retryable is retryable and result.history_eligible is history
    assert result.authorized is (action == "ALLOW")
    assert result.audit()["decision_policy"] == POLICY_VERSION
    assert result.audit()["content_conclusion"] == ("UNKNOWN" if verdict.inspection_failure else action)
    if result.inspection_failure:
        assert result.reason == verdict.inspection_failure
    elif result.action == "BLOCK":
        assert result.reason == "SENSITIVE_OR_AMBIGUOUS_CONTENT"


def test_legacy_verdict_is_not_approvable_or_eligible_for_history_rewrite(tmp_path):
    gate = _gate(tmp_path)
    blocked = gate.evaluate_policy(_REVIEW)
    assert blocked.action == "BLOCK" and not blocked.released and not blocked.authorized
    assert blocked.acted_rule_ids == ("PHONE",) and not blocked.history_eligible
    assert not hasattr(blocked, "approved_review")
    for verdict in (_BLOCK, DLPVerdict.failed(), DLPVerdict.failed(timed_out=True)):
        denied = gate.evaluate_policy(verdict)
        assert not denied.authorized
    assert route_decision("ALLOW", mode="observe", failed=True) == ("deny", False)
    assert route_decision("BLOCK", mode="enforce", capture_only=True) == ("not_enforceable", None)
    assert route_decision("unknown", mode="observe") == ("deny", False)


def test_image_exception_is_explicit_and_cannot_cancel_a_stronger_match(tmp_path):
    gate = _gate(tmp_path)
    exception = gate.evaluate_policy(_CLEAN, (IMAGE_GAP,))
    assert exception.authorized and exception.inspection_status == "limited"
    assert exception.audit()["coverage_gaps"] == ["IMAGE_UNINSPECTED"]
    denied = gate.evaluate_policy(_BLOCK, (IMAGE_GAP,))
    assert not denied.released and not denied.history_eligible
    strict = _gate(tmp_path, enforced_categories=frozenset({"INSPECTION_GAP"}),
                   advisory_rule_ids=frozenset()).evaluate_policy(_CLEAN, (IMAGE_GAP,))
    assert strict.inspection_failure == "REQUIRED_CONTENT_UNINSPECTED"
    assert not strict.released and not strict.history_eligible
    assert not strict.authorized


@pytest.mark.parametrize("weight,action,history", [
    (.499, "ALLOW", False), (.50, "BLOCK", False), (.79, "BLOCK", False), (.80, "BLOCK", True),
])
def test_block_threshold_is_separate_from_history_authority(tmp_path, weight, action, history):
    result = _gate(tmp_path).evaluate_policy(_CLEAN, (("PII", "PHONE", weight),))
    assert result.action == action
    assert result.history_eligible == history
    assert result.acted_rule_ids == (() if action == "ALLOW" else ("PHONE",))


@pytest.mark.parametrize("extra", [
    ("INSPECTION_ERROR", "WIRE_PARSE_FAILED", 1.0),
    ("INSPECTION_ERROR", "ATTACHMENT_UNDECODABLE", 1.0),
    ("INSPECTION_ERROR", "CLAUDE_ATTACHMENT_UNINSPECTABLE", 1.0),
])
def test_unfinished_checks_cannot_be_suppressed_by_filters(tmp_path, extra):
    gate = _gate(tmp_path, mode="observe", enforced_categories=frozenset(),
                 advisory_rule_ids=frozenset({extra[1]}))
    denied = gate.evaluate_policy(_CLEAN, (extra,))
    assert denied.inspection_failure == extra[1]
    assert not denied.released and not denied.history_eligible and not denied.retryable


@pytest.mark.parametrize("bad", [
    ("SECRET", "TOKEN", float("nan")), ("PII", "PHONE", -0.1),
    ("PII", "PHONE", True), ("SECRET", "TOKEN", 1.01), ("PII", "PHONE"),
])
def test_malformed_evidence_does_not_authorize_a_send(tmp_path, bad):
    denied = _gate(tmp_path).evaluate_policy(_CLEAN, (bad,))
    assert denied.reason == "INSPECTION_FAILED" and not denied.released
    assert not denied.history_eligible


def test_hook_applies_only_effective_rules_when_advisory_evidence_is_stronger(tmp_path):
    gate = _gate(tmp_path)
    verdict = _verdict(("SECRET", "ENTROPY_TOKEN", .95), ("PII", "PHONE", .65))
    denied = gate.evaluate_policy(verdict)
    assert denied.acted_rule_ids == ("PHONE",)
    assert denied.actual_action == "BLOCK" and not denied.released and not denied.history_eligible
    advisory = gate.evaluate_policy(_verdict(("SECRET", "ENTROPY_TOKEN", .95)))
    assert advisory.acted_rule_ids == ()
    assert advisory.actual_action == "ALLOW" and advisory.released


@pytest.mark.parametrize("verdict", [_BLOCK, _REVIEW, _CLEAN, DLPVerdict.failed(), DLPVerdict.failed(timed_out=True)])
def test_hook_reuses_one_policy_result_for_response_and_audit(tmp_path, monkeypatch, verdict):
    gate = _gate(tmp_path)
    receipt = SimpleNamespace(record_id="synthetic")
    archive = SimpleNamespace(save=lambda *_: receipt)
    detector = SimpleNamespace(inspect_text=lambda _: verdict)
    monkeypatch.setattr(gate, "_prepare", lambda: (archive, detector))
    calls = []
    evaluate = gate.evaluate_policy

    def capture(*args):
        calls.append(evaluate(*args))
        return calls[-1]

    monkeypatch.setattr(gate, "evaluate_policy", capture)
    result = gate.decide(_EVENT)
    assert len(calls) == 1
    assert result.allowed == calls[0].authorized and bool(result.response) != calls[0].released
    assert result.audit["route_decision"] == calls[0].route_decision
    assert result.audit["content_conclusion"] == calls[0].audit()["content_conclusion"]
    expected = ("TIMEOUT" if verdict.timed_out else "REJECT" if verdict.inspection_failure else verdict.decision)
    assert result.audit["actual_action"] == expected
    assert result.audit["dlp_decision"] in ("BLOCK", "ALLOW")
    assert result.audit["actionable_decision"] in ("BLOCK", "ALLOW")
    assert _EVENT["prompt"] not in json.dumps(result.audit)


@pytest.mark.parametrize("failure", ["inspection", "archive", "collection", "audit", "none"])
def test_hook_observe_releases_completed_matches_only(tmp_path, monkeypatch, failure):
    gate = _gate(tmp_path, "observe")
    audits = []

    def unavailable(*args):
        raise OSError(_EVENT["prompt"])

    archive = SimpleNamespace(save=unavailable if failure == "archive"
                              else lambda *_: SimpleNamespace(record_id="fixture"))
    detector = SimpleNamespace(inspect_text=unavailable if failure == "inspection" else lambda _: _BLOCK)
    monkeypatch.setattr(gate, "_prepare", lambda: (archive, detector))
    monkeypatch.setattr(gate, "append_audit", unavailable if failure == "audit" else audits.append)
    if failure == "collection":
        monkeypatch.setattr(gate, "append_collection", unavailable)
    response = hook.run_event(_EVENT, None, None, gate)
    if failure == "none":
        assert response == {} and audits[0]["route_decision"] == "observe_allow"
    else:
        assert response["decision"] == "block"
        if audits:
            assert audits[0]["route_decision"] == "deny"
            assert not audits[0]["history_eligible"]
    assert _EVENT["prompt"] not in json.dumps([response, audits])
    assert hook.run_event({"hook_event_name": "PreModelRequest"}, None, None, gate) == {}
