"""Offline model envelopes. Any archives are synthetic and live under tmp_path."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from collections import Counter

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.observe import semantics
from transpect_trace.protect import native_collection as native
from transpect_trace.protect.archive import EncryptedRequestArchive
from transpect_trace.protect.claude_wire import parse_claude_messages
from transpect_trace.protect.codex_hook_gate import GateConfig
from transpect_trace.protect.desktop_bridge import DesktopDLPBridge
from transpect_trace.protect.redact import redact_raw_json
from transpect_trace.protect.wire_items import parse_wire_request

_SECRET = "api_key=" + "Xy4qkLH8" * 5
_NORMAL = "请整理本周的图书馆活动日程。"
_ROUTES = ("claude", "responses", "wss", "wrapped")
_WINDOWS = pytest.mark.skipif(os.name != "nt", reason="test-only archives use Windows DPAPI")


def _body(route, *texts):
    entries = [
        {"role": "user", "content": [{"type": "text" if route == "claude" else "input_text",
                                      "text": text}]}
        for text in texts
    ]
    if route == "claude":
        return {"model": "fixture", "messages": entries}
    for index, entry in enumerate(entries):
        entry.update(type="message", id=f"msg_00000000-0000-7000-9000-{index:012d}")
    body = {"model": "fixture", "input": entries, "client_metadata": {
        "thread_id": "00000000-0000-7000-8000-000000000001",
        "turn_id": f"00000000-0000-7000-8001-{len(entries):012d}",
    }}
    if route == "responses":
        return body
    return {"type": "response.create", **({"response": body} if route == "wrapped" else body)}


def _protocol(route):
    return "wss" if route in ("wss", "wrapped") else "http"


def _bytes(route, *texts):
    return json.dumps(_body(route, *texts), indent=2, ensure_ascii=False).encode()


def _semantics(raw, encoding="identity"):
    return semantics.extract_request(raw, observation_id="fixture", capture_source="offline",
                                     content_encoding=encoding, completeness="complete")


@pytest.mark.parametrize("route", _ROUTES)
@pytest.mark.parametrize("bad", [
    b'{"k":1,"\\u006b":2}', b'NaN', b'Infinity', b'-Infinity', b'1e9999', b'-1e9999',
    b'"\\ud800"', b'{"\\udfff":1}', b'"\xff"', b'[' * 65 + b'0' + b']' * 65,
    b'[' * 2_000 + b'0' + b']' * 2_000, b'[0' + b',0' * 100_000 + b']',
], ids=("duplicate", "nan", "inf", "neg-inf", "overflow", "neg-overflow", "surrogate",
        "key-surrogate", "encoding", "depth", "recursion", "nodes"))
def test_invalid_json_rejected_by_all_paths(route, bad):
    raw = _bytes(route, _NORMAL)[:-1] + b',"extra":' + bad + b'}'
    with pytest.raises(ValueError):
        parse_wire_request(raw, protocol=_protocol(route))
    wire, items, failed = native.NativeRequestCollector._items(raw, _protocol(route))
    assert failed and wire is None and len(items) == 1
    assert not items[0].inspectable and items[0].payload == raw
    observed = _semantics(raw)
    assert observed.status == "failed" and not observed.prompt
    assert _NORMAL not in observed.model_dump_json()


def test_limits_include_root_and_valid_supplementary_characters(monkeypatch):
    raw = b'{"\\ud83d\\udcd6": "\\ud83d\\udcd6"}'
    assert semantics.parse_request_json(raw) == {"📖": "📖"}
    assert semantics.parse_json_bytes(b'[0' + b',0' * 99_998 + b']')[-1] == 0
    assert semantics.parse_json_bytes(b'[' * 64 + b'0' + b']' * 64)
    with pytest.raises(ValueError):
        semantics.parse_request_json(b'[]')
    with pytest.raises(ValueError):
        semantics.parse_request_json('{"x":1}'.encode("utf-16"))
    monkeypatch.setattr(semantics, "BODY_LIMIT", len(raw))
    assert semantics.parse_request_json(raw)
    with pytest.raises(ValueError, match="body_limit"):
        parse_wire_request(raw + b' ', protocol="http")


@pytest.mark.parametrize("route", _ROUTES)
def test_semantic_field_limit_applies_before_release(route, monkeypatch):
    monkeypatch.setattr(semantics, "MAX_SEMANTIC_FIELDS", 1)
    monkeypatch.setattr("transpect_trace.protect.claude_wire.MAX_SEMANTIC_FIELDS", 1)
    raw = _bytes(route, _NORMAL, _NORMAL)
    assert native.NativeRequestCollector._items(raw, _protocol(route))[2]


def test_observer_preserves_transport_hash_and_validates_after_decompression():
    raw = _bytes("responses", _NORMAL)
    compressed = gzip.compress(raw)
    result = _semantics(compressed, "gzip")
    assert result.raw_body_sha256 == hashlib.sha256(compressed).hexdigest()
    assert result.decoded_body_sha256 == hashlib.sha256(raw).hexdigest()
    assert result.prompt[0].value == _NORMAL
    assert _semantics(gzip.compress(raw[:-1] + b',"x":1e999}'), "gzip").status == "failed"


def _count_decodes(monkeypatch):
    counts = Counter()
    original = json.loads

    def counted(raw, *args, **kwargs):
        counts[raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)] += 1
        return original(raw, *args, **kwargs)

    monkeypatch.setattr(json, "loads", counted)
    return counts


@pytest.mark.parametrize("raw", [b'{"model":"fixture", "messages":[], "input":"sample"}',
                                 b'{"other":"sample", "file":"data:text/plain;base64,SGVsbG8="}',
                                 b'{"type":"response.create","response":{"messages":[],"input":"sample"}}'])
def test_unknown_json_keeps_whole_payload_and_decoded_attachments(raw, monkeypatch):
    counts = _count_decodes(monkeypatch)
    wire, items, failed = native.NativeRequestCollector._items(raw, "http")
    assert not failed and wire.format == "unknown" and not wire.items
    assert counts[raw] == 1 and items[0].payload == raw and "sample" in items[0].inspect_text
    if b"data:" in raw:
        assert items[1].payload == b"Hello"


@pytest.mark.parametrize("route", ["responses", "wss", "wrapped"])
def test_projected_part_metadata_cannot_shadow_a_real_field(route):
    body = _body(route, _NORMAL)
    message = body.get("response", body)["input"][0]
    message["content/0"] = "fixture-extension"
    message["content"][0]["annotations"] = []
    raw = json.dumps(body).encode()
    with pytest.raises(ValueError, match="ambiguous residual"):
        parse_wire_request(raw, protocol=_protocol(route))
    wire, items, failed = native.NativeRequestCollector._items(raw, _protocol(route))
    assert failed and wire is None and not items[0].inspectable and items[0].payload == raw


def test_raw_redaction_preserves_escaped_keys_and_never_accepts_shadow_values(monkeypatch):
    raw = br' { "\u0078" : [ null, true, 2.30, {}, [], {"text" : "Pi\u0065"} ], "tail":"ok" } '
    counts = _count_decodes(monkeypatch)
    cleaned = redact_raw_json(raw, [("/x/5/text", ("FIXTURE",))])
    assert len(cleaned) == len(raw) and cleaned != raw
    before, after = raw.split(br'Pi\u0065')
    assert cleaned.startswith(before) and cleaned.endswith(after)
    assert counts == {raw: 1, cleaned: 1}
    with pytest.raises(ValueError, match="duplicate"):
        redact_raw_json(br'{"x":"a","\u0078":"b"}', [("/x", ())])
    with pytest.raises(ValueError):
        parse_claude_messages(_body("claude", _NORMAL), _bytes("claude", "different"))


@pytest.mark.parametrize("embedded", ['{"memo":"first","memo":"second"}',
                                      '{"memo":"first","turn_started_at_unix_ms":1700000000000}'])
def test_embedded_turn_metadata_once_and_no_loss_on_duplicate(embedded, monkeypatch):
    body = _body("wss", _NORMAL)
    body["client_metadata"]["x-codex-turn-metadata"] = embedded
    raw = json.dumps(body).encode()
    counts = _count_decodes(monkeypatch)
    wire = parse_wire_request(raw, protocol="wss")
    metadata = next(item for item in wire.items if item.category == "request_metadata")
    assert counts[raw] == counts[embedded.encode()] == 1
    assert "first" in metadata.inspect_text
    assert ("second" if "second" in embedded else "<protocol-start-ms>") in metadata.inspect_text


def _engine(tmp_path, *, mode="enforce"):
    config = GateConfig(mode=mode, archive_directory=tmp_path / "archive", registration_directory=None,
                        audit_file=tmp_path / "audit.jsonl", review_override_ttl_seconds=0)
    return native.NativeCollectionEngine(config, archive_full_body=True, shared_request_archive=True,
                                         scrub_denied_history=mode == "enforce",
                                         scrub_codex_denied_history=mode == "enforce")


def _request(raw, protocol, seq=1, kind="model.request"):
    return GuardRequest(schema="transpect.guard.request/1.0", request_id=f"fixture-{seq}",
                        guard_session_id="offline-parsing", pid=4242, tid=1, kind=kind,
                        protocol=protocol, completeness="complete", payload_utf8=raw.decode())


def _tool_request(route, call):
    body = _body(route, _NORMAL)
    body.get("response", body)["input"].append(call)
    return json.dumps(body, ensure_ascii=False).encode()


@pytest.mark.parametrize("route", ["responses", "wss", "wrapped"])
@pytest.mark.parametrize("arguments", [
    r'{"region":"west","\u0072egion":"east"}', '{"value":1e9999}', '{"value":NaN}',
    r'{"name":"\ud800"}', "[" * 65 + "0" + "]" * 65, "{bad", "false", None,
], ids=("duplicate", "overflow", "nonfinite", "surrogate", "depth", "syntax", "scalar", "null"))
def test_standard_tool_arguments_must_be_inspectable(route, arguments):
    raw = _tool_request(route, {"type": "function_call", "name": "lookup", "arguments": arguments})
    observed = _semantics(raw)
    assert observed.status == "partial" and not observed.tool_calls[0].inspected
    assert "tool_arguments_not_parsed" in observed.limitations
    with pytest.raises(ValueError, match="standard tool arguments"):
        parse_wire_request(raw, protocol=_protocol(route))
    wire, items, failed = native.NativeRequestCollector._items(raw, _protocol(route))
    assert failed and wire is None and items[0].payload == raw and not items[0].inspectable


@pytest.mark.parametrize("route", ["responses", "wss", "wrapped"])
def test_standard_arguments_decoded_once_and_custom_inputs_stay_text(route, monkeypatch):
    arguments = r'{"region":"\u897f\u533a"}'
    raw = _tool_request(route, {"type": "function_call", "name": "lookup", "arguments": arguments})
    custom = _tool_request(route, {"type": "custom_tool_call", "name": "lookup",
                                   "input": "{project notes}"})
    counts = _count_decodes(monkeypatch)
    wire = parse_wire_request(raw, protocol=_protocol(route))
    assert counts[raw] == counts[arguments.encode()] == 1
    assert any("西区" in item.inspect_text for item in wire.items if item.category == "tool_call_args")
    other = parse_wire_request(custom, protocol=_protocol(route))
    assert any("{project notes}" in item.inspect_text for item in other.items
               if item.category == "tool_call_args")


@_WINDOWS
@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_invalid_nested_call_is_a_parse_failure_in_both_modes(tmp_path, mode):
    engine = _engine(tmp_path, mode=mode)
    raw = _tool_request("wrapped", {"role": "assistant", "tool_calls": [{
        "type": "function", "function": {"name": "lookup", "arguments": '{"k":1,"k":2}'},
    }]})
    decision, _ = engine.evaluate(_request(raw, "wss"))
    assert (decision.decision, decision.reason, decision.redacted_payload) == (
        "deny", "WIRE_PARSE_FAILED", None,
    )


@_WINDOWS
@pytest.mark.parametrize("route", ["responses", "wss", "wrapped"])
def test_bridge_validates_standard_calls_once_and_checks_the_decoded_view(tmp_path, route, monkeypatch):
    bridge = DesktopDLPBridge({"pid": 4242}, EncryptedRequestArchive(tmp_path / "archive"))
    protocol = _protocol(route)

    def evaluate(arguments):
        raw = _tool_request(route, {"type": "function_call", "name": "lookup", "arguments": arguments})
        return bridge.evaluate(_request(raw, protocol))[0]

    counts = _count_decodes(monkeypatch)
    valid = r'{"region":"\u897f\u533a"}'
    assert evaluate(valid).decision == "allow"
    assert counts[valid.encode()] == 1
    assert evaluate('{"region":"a","region":"b"}').reason == "UNINSPECTABLE_CONTENT"
    assert evaluate(r'{"fi\u006ce_id":"file_missing"}').reason == "UNINSPECTABLE_CONTENT"
    assert evaluate(r'{"pass\u0077ord":"FakeSecret12345"}').decision == "deny"


@_WINDOWS
@pytest.mark.parametrize("route", _ROUTES)
def test_single_decode_for_original_history_replacement_and_duplicate(tmp_path, monkeypatch, route):
    engine, protocol = _engine(tmp_path), _protocol(route)
    first, follow = _bytes(route, _SECRET), _bytes(route, _SECRET, _NORMAL)
    counts = _count_decodes(monkeypatch)
    assert engine.evaluate(_request(first, protocol))[0].decision == "deny"
    request = _request(follow, protocol, 2)
    decision, audit = engine.evaluate(request)
    assert decision.decision == "allow" and decision.reason == "HISTORICAL_BLOCK_SCRUBBED"
    cleaned = decision.redacted_payload.encode()
    assert len(cleaned) == len(follow) and _SECRET.encode() not in cleaned and _NORMAL.encode() in cleaned
    assert _SECRET not in str(audit) and _NORMAL not in str(audit)
    again, _ = engine.evaluate(_request(follow, protocol, 3))
    assert again.redacted_payload == decision.redacted_payload
    assert counts[first] == counts[follow] == counts[cleaned] == 1


@_WINDOWS
def test_replacement_failed_validation_cannot_be_released(tmp_path, monkeypatch):
    engine = _engine(tmp_path)
    engine.evaluate(_request(_bytes("claude", _SECRET), "http"))
    strict = semantics.parse_request_json

    def fail_cleaned(raw):
        if _SECRET.encode() not in raw:
            raise ValueError("synthetic recheck failure")
        return strict(raw)

    monkeypatch.setattr(semantics, "parse_request_json", fail_cleaned)
    follow = _request(_bytes("claude", _SECRET, _NORMAL), "http", 2)
    denied, _ = engine.evaluate(follow)
    assert denied.decision == "deny" and denied.redacted_payload is None
    assert denied.reason == native._RECHECK_FAILED


@_WINDOWS
def test_shared_archive_replay_uses_untouched_bytes_and_one_parse(tmp_path, monkeypatch):
    engine = _engine(tmp_path)
    raw = b" \r\n" + _bytes("responses", _NORMAL) + b"\t"
    result = engine.collector.collect(_request(raw, "http"))
    row = next(r for r in result.records if r["category"] == "user_prompt")
    archive, _ = engine.gate._prepare()
    assert archive.read(row["archive_record_id"])[1] == raw
    counts = _count_decodes(monkeypatch)
    assert native.read_shared_request_item(archive, row) == _NORMAL.encode()
    assert counts[raw] == 1
    with pytest.raises(ValueError):
        native.read_shared_request_item(archive, {**row, "request_sha256": "0" * 64})


@_WINDOWS
def test_wrong_transport_does_not_inherit_history_or_cached_replacement(tmp_path):
    engine = _engine(tmp_path)
    engine.evaluate(_request(_bytes("wrapped", _SECRET), "wss"))
    follow = _bytes("wrapped", _SECRET, _NORMAL)
    assert engine.evaluate(_request(follow, "wss", 2))[0].redacted_payload
    decision, _ = engine.evaluate(_request(follow, "http", 3))
    assert decision.decision == "deny" and decision.redacted_payload is None


@_WINDOWS
@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_network_json_and_plain_text_are_distinct(tmp_path, mode):
    engine = _engine(tmp_path, mode=mode)
    invalid = [b'{"x":1,"x":2}', b'POST /offline\r\n\r\n{"x":1e999}', b'[\n\n"\\udfff"]']
    for index, body in enumerate(invalid):
        decision, _ = engine.evaluate(_request(body, "http", index, kind="network.egress"))
        assert (decision.decision, decision.reason) == ("deny", "WIRE_PARSE_FAILED")
    plain = _request(b"[notes] plan the picnic", "tcp", 4, kind="network.egress")
    assert engine.evaluate(plain)[0].decision == "allow"


@_WINDOWS
def test_desktop_bridge_rejects_numeric_overflow_after_archiving_original(tmp_path):
    bridge = DesktopDLPBridge({"pid": 4242}, EncryptedRequestArchive(tmp_path / "archive"))
    raw = b'{"model":"fixture", "input":"hello", "meta":-1e999}'
    decision, row = bridge.evaluate(_request(raw, "http"))
    assert (decision.decision, decision.reason) == ("deny", "UNINSPECTABLE_CONTENT")
    assert bridge.archive.read(row["archive_record_id"])[1] == raw
