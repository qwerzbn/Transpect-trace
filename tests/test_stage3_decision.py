"""Synthetic offline regressions for content decisions and business-record boundaries."""
from __future__ import annotations

import base64
from dataclasses import replace
import json
import os

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig
from transpect_trace.protect.content_dlp import ContentDLPEngine, EDMIndex
from transpect_trace.protect.detection import ContentIndex
from transpect_trace.protect.native_collection import NativeCollectionEngine
from transpect_trace.protect.window_cache import WindowEvidenceCache


_TEMPLATE = ("Public event. Please use the sections below to summarize the meeting agenda.\n" * 2)[:128]
_RESTRICTED = ("Synthetic product brief. Prototype four enters the review queue in July. " * 2)[:128]
_NAME = "姓名：张三"
_ADDRESS = "地址：测试市示例区青山路17号"
_TOKEN = "xqeF7P2mZk9Lw3Rt8Vb1Nc6Hy4Jd0Gs5Pa2"
_CODE = "const add = (a, b) => a + b;\nexport {add};"
_KEY = b"fixture-" * 4


@pytest.fixture
def config(tmp_path):
    return GateConfig(mode="enforce", registration_directory=None, review_override_ttl_seconds=0,
                      archive_directory=tmp_path / "archive", audit_file=tmp_path / "audit.jsonl")


@pytest.fixture
def gate(config):
    return CodexHookGate(config)


def _index(count, sensitivity="PUBLIC", *, restricted=None):
    # Distinct documents share the first 128 characters, not their remaining content.
    entries = [(f"memo.{i}", _TEMPLATE + f"Section {i}. " + "meeting notes " * 4,
                sensitivity, ["registered_text"]) for i in range(count)]
    if restricted:
        entries.append(("plan", _RESTRICTED, restricted, ["registered_text"]))
    index = ContentIndex.register("record-fixture", entries)
    return ContentIndex.model_validate_json(index.model_dump_json())


@pytest.mark.parametrize("level", ["PUBLIC", "INTERNAL", "UNKNOWN"])
@pytest.mark.parametrize("text", [_TEMPLATE, _TEMPLATE.replace("\n", "\r\n")], ids=["exact", "normalized"])
def test_one_shared_passage_does_not_become_independent_evidence(gate, level, text):
    for count in (1, 2, 8):
        index = _index(count, level)
        assert len(list(index.matches(text))) == count
        verdict = ContentDLPEngine(content_index=index).inspect_text(text)
        assert verdict.decision == "ALLOW"
        assert gate.actionable(verdict) == "ALLOW"


@pytest.mark.parametrize("level", ["CONFIDENTIAL", "SECRET"])
def test_public_template_does_not_exempt_an_independent_restricted_passage(gate, level):
    engine = ContentDLPEngine(content_index=_index(3, restricted=level))
    verdict = engine.inspect_text(_TEMPLATE + "\n" + _RESTRICTED)
    assert verdict.decision == gate.actionable(verdict) == "BLOCK"
    assert not verdict.inspection_failure
    assert _RESTRICTED not in repr(verdict)


@pytest.mark.parametrize("encode", [False, True], ids=["raw", "encoded"])
def test_public_context_does_not_exempt_an_independent_credential(gate, encode):
    text = "api_key=" + _TOKEN
    if encode:
        text = base64.b64encode(text.encode()).decode()
    verdict = ContentDLPEngine(content_index=_index(4)).inspect_text(_TEMPLATE + "\n" + text)
    assert not verdict.inspection_failure
    assert gate.actionable(verdict) == "BLOCK"
    assert "SECRET" in verdict.categories
    assert _TOKEN not in repr(verdict)


@pytest.mark.parametrize(("text", "signal"), [
    (_TOKEN, "ENTROPY_TOKEN"), (_CODE, "CODE_STRUCTURE"),
])
def test_ordinary_code_and_isolated_entropy_are_advisory(gate, text, signal):
    engine = ContentDLPEngine(content_index=_index(2))
    verdict = engine.inspect_text(text + "\n" + _TEMPLATE)
    assert signal in verdict.rule_ids
    assert gate.actionable(verdict) == "ALLOW"
    assert gate.actionable(engine.inspect_text(text + "\napi_key=" + _TOKEN)) == "BLOCK"


@pytest.mark.parametrize("text", [
    _NAME + " " + _NAME,
    _NAME + " " + base64.b64encode(_NAME.encode()).decode(),
    _NAME.replace("：", ":") + " " + _NAME,
])
def test_repeating_or_reencoding_one_weak_field_does_not_create_a_pair(gate, text):
    verdict = ContentDLPEngine().inspect_text(text)
    assert "CN_NAME" in verdict.rule_ids
    assert gate.actionable(verdict) == "ALLOW"


def test_same_value_in_two_edm_columns_is_one_fact(gate):
    edm = EDMIndex.from_records({"a": {"name": "Alice Example", "alias": "Alice Example",
                                       "employee_id": "E10293"}}, _KEY)
    engine = ContentDLPEngine(edm_index=edm)
    assert gate.actionable(engine.inspect_text("Alice Example")) == "ALLOW"
    assert gate.actionable(engine.inspect_text("Alice Example E10293")) == "BLOCK"


def test_same_name_matched_by_rule_and_edm_is_one_fact(gate):
    edm = EDMIndex.from_records({"a": {"name": "张三", "employee_id": "E10293"}}, _KEY)
    engine = ContentDLPEngine(edm_index=edm)
    assert gate.actionable(engine.inspect_text(_NAME)) == "ALLOW"
    assert gate.actionable(engine.inspect_text(_NAME + " E10293")) == "BLOCK"


def _b64(text):
    return base64.b64encode(text.encode()).decode()


@pytest.mark.parametrize("fmt", ["csv", "json"])
@pytest.mark.parametrize("encoding", ["plain", "both", "id-only"])
def test_edm_cannot_join_fields_from_different_rows(gate, fmt, encoding):
    edm = EDMIndex.from_records({
        "a": {"name": "Alice Example", "employee_id": "E10293"},
        "b": {"name": "Bob Example", "employee_id": "E20481"},
    }, _KEY)
    engine = ContentDLPEngine(edm_index=edm)

    def inspect(first, second):
        rows = [["Alice Example", first], ["Bob Example", second]]
        if encoding != "plain":
            rows = [[_b64(name) if encoding == "both" else name, _b64(num)] for name, num in rows]
        text = ("name,employee_id\n" + "\n".join(",".join(row) for row in rows)
                if fmt == "csv" else json.dumps([{"name": name, "employee_id": num}
                                                  for name, num in rows]))
        verdict = engine.inspect_text(text)
        assert not verdict.inspection_failure
        return gate.actionable(verdict)

    assert inspect("E10293", "E20481") == "BLOCK"
    assert inspect("E20481", "E10293") == "ALLOW"


def test_one_enrolled_record_can_still_use_two_standalone_encoded_lines(gate):
    edm = EDMIndex.from_records({"a": {"name": "Alice Example", "employee_id": "E10293"},
                                 "b": {"name": "Bob Example", "employee_id": "E20481"}}, _KEY)
    engine = ContentDLPEngine(edm_index=edm)
    prefix = _b64("Alice Example") + "\n"
    good = engine.inspect_text(prefix + _b64("E10293"))
    assert not good.inspection_failure and gate.actionable(good) == "BLOCK"
    assert gate.actionable(engine.inspect_text(prefix + _b64("E20481"))) == "ALLOW"


def test_repeated_encoded_field_can_correlate_at_its_second_origin(gate):
    edm = EDMIndex.from_records({"a": {"name": "Alice Example", "employee_id": "E10293"}}, _KEY)
    name = _b64("Alice Example")
    table = f"name,employee_id\n{name},pending\n{name},{_b64('E10293')}"
    verdict = ContentDLPEngine(edm_index=edm).inspect_text(table)
    assert not verdict.inspection_failure
    assert gate.actionable(verdict) == "BLOCK"


@pytest.mark.parametrize(("same", "different"), [
    ("序号,业务摘要\n1," + _NAME + " " + _ADDRESS,
     "序号,业务摘要\n1," + _NAME + "\n2," + _ADDRESS),
    (json.dumps([{"contact": _NAME, "delivery": _ADDRESS}], ensure_ascii=False),
     json.dumps([{"contact": _NAME}, {"delivery": _ADDRESS}], ensure_ascii=False)),
], ids=["csv", "json"])
def test_weak_fields_combine_inside_one_record_only(gate, same, different):
    engine = ContentDLPEngine()
    for text, expected in [(same, True), (different, False)]:
        verdict = engine.inspect_text(text)
        assert not verdict.inspection_failure
        assert {"CN_NAME", "CN_ADDRESS"} <= set(verdict.rule_ids)
        assert (verdict.decision != "ALLOW") is expected
        assert (gate.actionable(verdict) != "ALLOW") is expected
        assert _NAME not in repr(verdict) and _ADDRESS not in repr(verdict)


def test_policy_filtering_cannot_reintroduce_a_filtered_field(config):
    engine = ContentDLPEngine()
    filtered = CodexHookGate(replace(config, advisory_rule_ids=config.advisory_rule_ids | {"CN_NAME"}))
    text = _NAME + " " + _ADDRESS
    verdict = engine.inspect_text(text)
    assert CodexHookGate(config).actionable(verdict) == "REVIEW"
    assert filtered.actionable(verdict) == "ALLOW"
    assert filtered.actionable(engine.inspect_text(text + "\napi_key=" + _TOKEN)) == "BLOCK"


def test_window_reuse_keeps_record_boundaries_after_a_local_edit(gate):
    engine = ContentDLPEngine(window_cache=WindowEvidenceCache(hmac_key=_KEY), window_target_chars=4096)
    pad = "An ordinary planning note about release windows and activity counts.\n\n" * 173
    cases = [(" ", "REVIEW"), ("\n", "ALLOW"), (" ", "REVIEW")]
    for scan, (separator, expected) in enumerate(cases):
        timings = {}
        value = pad + _NAME + separator + _ADDRESS + "\n\n" + pad
        verdict = engine.inspect_text(value, timings=timings)
        if scan:
            assert timings["window_cache_hits"] > 0
        assert gate.actionable(verdict) == gate.actionable(ContentDLPEngine().inspect_text(value)) == expected


def _message(route, parts):
    claude = route == "claude"
    blocks = [{"type": "text" if claude else "input_text", "text": text} for text in parts]
    message = {"role": "user", "content": blocks}
    if not claude:
        message["type"] = "message"
    return message


def _request(route, items, number=1):
    if route == "claude":
        body = {"model": "fixture", "max_tokens": 80, "messages": items}
    else:
        body = {"model": "fixture", "input": items}
        if route == "codex-wss":
            body = {"type": "response.create", "response": body}
    return GuardRequest(
        schema="transpect.guard.request/1.0", request_id=f"{route}-{number}",
        guard_session_id="synthetic-session", pid=4242, tid=1, kind="model.request",
        protocol="wss" if route == "codex-wss" else "http", completeness="complete",
        payload_utf8=json.dumps(body),
    )


@pytest.fixture(params=["claude", "codex-http", "codex-wss"])
def native(request, config):
    if os.name != "nt":
        pytest.skip("encrypted fixture archives use Windows DPAPI")
    return request.param, NativeCollectionEngine(
        config, archive_full_body=True, shared_request_archive=True)


@pytest.mark.parametrize(("groups", "expected"), [
    ([[_NAME + " " + _ADDRESS]], "deny"),
    ([[_NAME, _ADDRESS]], "deny"),
    ([[_NAME, "，", _ADDRESS]], "deny"),
    ([[_NAME, " ", _ADDRESS]], "deny"),
    ([[_NAME, "、", _ADDRESS]], "deny"),
    ([[_NAME, "\n", _ADDRESS]], "allow"),
    ([[_NAME], [_ADDRESS]], "allow"),
    ([[_NAME, _NAME]], "allow"),
], ids=["one-block", "two-blocks", "comma", "space", "list-comma", "new-row", "two-messages", "same-field"])
def test_message_boundaries_control_evidence_not_text_block_count(native, groups, expected):
    route, engine = native
    request = _request(route, [_message(route, parts) for parts in groups])
    decision, audit = engine.evaluate(request)
    assert decision.decision == expected
    if expected == "deny":
        assert decision.reason == "SENSITIVE_OR_AMBIGUOUS_CONTENT"
    assert decision.redacted_payload is None
    assert _NAME not in repr(audit) and _ADDRESS not in repr(audit)


@pytest.mark.parametrize(("groups", "expected"), [
    ([["Alice Example", "E10293"]], "deny"),
    ([["Alice Example"], ["E10293"]], "allow"),
    ([["Alice Example", "E20481"]], "allow"),
    ([["Alice Example", "Alice Example"]], "allow"),
], ids=["same-enrollment", "different-messages", "different-enrollments", "same-value"])
def test_enrolled_fields_require_one_record_and_one_subject(native, monkeypatch, groups, expected):
    route, engine = native
    # Supply an in-memory registration. No account-specific registry or model is loaded.
    edm = EDMIndex.from_records({
        "a": {"name": "Alice Example", "employee_id": "E10293"},
        "b": {"name": "Bob Example", "employee_id": "E20481"},
    }, _KEY)
    monkeypatch.setattr(engine.gate._engine, "edm_index", edm)
    items = [_message(route, parts) for parts in groups]
    decision, audit = engine.evaluate(_request(route, items))
    assert decision.decision == expected
    if expected == "deny":
        assert decision.reason == "SENSITIVE_OR_AMBIGUOUS_CONTENT"
    assert "Alice Example" not in repr(audit) and "E10293" not in repr(audit)


def test_cached_fields_must_be_reassociated_with_current_message(native):
    route, engine = native
    # The evidence is reusable. Its previous grouping and decision are not.
    for number, (same_record, expected) in enumerate([(False, "allow"), (True, "deny"),
                                                       (False, "allow")], start=1):
        groups = [[_NAME, _ADDRESS]] if same_record else [[_NAME], [_ADDRESS]]
        items = [_message(route, parts) for parts in groups]
        items.append(_message(route, [f"Draft summary number {number}."]))
        decision, _ = engine.evaluate(_request(route, items, number))
        assert decision.decision == expected
        assert decision.redacted_payload is None


def test_separate_tool_calls_do_not_create_one_personal_record(native):
    route, engine = native
    if route == "claude":
        items = [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "first", "content": _NAME},
            {"type": "tool_result", "tool_use_id": "second", "content": _ADDRESS}]}]
    else:
        items = [{"type": "function_call_output", "call_id": "first", "output": _NAME},
                 {"type": "function_call_output", "call_id": "second", "output": _ADDRESS}]
    decision, _ = engine.evaluate(_request(route, items))
    assert decision.decision == "allow" and decision.redacted_payload is None
