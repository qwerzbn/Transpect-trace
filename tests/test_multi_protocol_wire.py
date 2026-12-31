"""Multi-provider wire parsing & enforcement for Chat Completions and Gemini APIs."""
from __future__ import annotations

import base64
import json
import os
import struct
import zlib

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect import wire_items
from transpect_trace.protect.agent_policy import create_agent_engine
from transpect_trace.protect.collection import ATTACHMENT_UNDECODABLE, ATTACHMENT_UNINSPECTABLE
from transpect_trace.protect.native_collection import NativeRequestCollector


FAKE_KEY = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
_WINDOWS = pytest.mark.skipif(os.name != "nt", reason="encrypted archive uses Windows DPAPI")


def _png_bytes(comment: bytes = b"ordinary-image") -> bytes:
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * 4 for _ in range(4))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\x00" + comment)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _by(wire_req, category):
    return [item for item in wire_req.items if item.category == category]


def test_openai_chat_completions_full_itemization_and_base64_tool_output():
    encoded_secret = base64.b64encode(f"secret_token={FAKE_KEY}".encode()).decode()
    png = _png_bytes()
    body = {
        "model": "gpt-4.1",
        "max_completion_tokens": 256,
        "messages": [
            {"role": "system", "content": "Follow security policy."},
            {"role": "user", "content": [
                {"type": "text", "text": "Inspect this screenshot."},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(png).decode(), "detail": "low"}},
            ]},
            {"role": "assistant", "content": None, "reasoning_content": "Checking file now.", "tool_calls": [
                {"id": "call_abc", "type": "function", "function": {
                    "name": "read_file", "arguments": '{"path":"notes.txt"}',
                }},
            ]},
            {"role": "tool", "tool_call_id": "call_abc", "content": encoded_secret},
        ],
        "tools": [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}],
    }
    parsed = wire_items.parse_wire_request(json.dumps(body).encode(), protocol="http")
    assert parsed.format == "chat_completions"
    assert parsed.correlation["model"] == "gpt-4.1"
    assert _by(parsed, "system_developer_prompt")[0].inspect_text == "Follow security policy."
    assert _by(parsed, "user_prompt")[0].inspect_text == "Inspect this screenshot."
    attachments = [i for i in _by(parsed, "user_attachment") if i.archive_kind == "attachment"]
    assert len(attachments) == 1 and attachments[0].payload == png and attachments[0].file_name == "attachment.png"
    (call,) = _by(parsed, "tool_call_args")
    assert (call.call_id, call.tool_name) == ("call_abc", "read_file")
    assert "notes.txt" in call.inspect_text
    outputs = _by(parsed, "tool_output")
    assert any(o.location.endswith("#base64-decoded") and FAKE_KEY in o.inspect_text for o in outputs)
    assert any(o.tool_name == "read_file" for o in outputs)
    assert any("Checking file now." in i.inspect_text for i in _by(parsed, "model_output_history"))


def test_openai_chat_completions_attachments_and_unknown_blocks_fail_closed():
    # Remote image URL -> uninspectable fail-closed
    remote = {
        "model": "gpt-4.1",
        "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "https://example.invalid/pic.png"}},
        ]}],
    }
    parsed = wire_items.parse_wire_request(json.dumps(remote).encode(), protocol="http")
    assert parsed.format == "chat_completions"
    img = _by(parsed, "user_attachment")[0]
    assert not img.inspectable and img.findings == (ATTACHMENT_UNINSPECTABLE,)

    # Inline file (raw base64) -> real bytes extracted for file inspection
    raw_txt = b"api_key=" + FAKE_KEY.encode()
    inline_file = {
        "model": "gpt-4.1",
        "messages": [{"role": "user", "content": [
            {"type": "file", "file": {"filename": "cfg.txt", "file_data": base64.b64encode(raw_txt).decode()}},
        ]}],
    }
    parsed_file = wire_items.parse_wire_request(json.dumps(inline_file).encode(), protocol="http")
    f_item = next(i for i in _by(parsed_file, "user_attachment") if i.archive_kind == "attachment")
    assert f_item.payload == raw_txt and f_item.file_name == "cfg.txt" and f_item.inspectable

    # Corrupted base64 file -> ATTACHMENT_UNDECODABLE
    bad_file = {
        "model": "gpt-4.1",
        "messages": [{"role": "user", "content": [
            {"type": "file", "file": {"filename": "cfg.txt", "file_data": "%%%not-base64%%%"}},
        ]}],
    }
    parsed_bad = wire_items.parse_wire_request(json.dumps(bad_file).encode(), protocol="http")
    assert _by(parsed_bad, "user_attachment")[0].findings == (ATTACHMENT_UNDECODABLE,)

    # Unknown content block or malformed tool JSON arguments -> ValueError (WIRE_PARSE_FAILED)
    for bad_body in (
        {"model": "gpt-4.1", "tool_choice": "auto", "messages": [{"role": "user", "content": [{"type": "mystery_block"}]}]},
        {"model": "gpt-4.1", "messages": [{"role": "assistant", "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "x", "arguments": '{"a":1,"a":2}'}},
        ]}]},
    ):
        raw = json.dumps(bad_body).encode()
        with pytest.raises(ValueError):
            wire_items.parse_wire_request(raw, protocol="http")
        wire, items, failed = NativeRequestCollector._items(raw, "http")
        assert failed and wire is None and not items[0].inspectable


def test_gemini_generate_content_itemizes_parts_tools_and_inline_attachments():
    png = _png_bytes()
    body = {
        "systemInstruction": {"parts": [{"text": "Protect internal records."}]},
        "contents": [
            {"role": "user", "parts": [
                {"text": "Review this artifact."},
                {"inlineData": {"mimeType": "image/png", "data": base64.b64encode(png).decode()}},
            ]},
            {"role": "model", "parts": [
                {"text": "Thinking step.", "thought": True, "thoughtSignature": "opaque_sig_xyz"},
                {"functionCall": {"id": "fc_1", "name": "lookup", "args": {"ticket": "T-9"}}},
            ]},
            {"role": "user", "parts": [
                {"functionResponse": {
                    "id": "fc_1", "name": "lookup",
                    "response": {"status": "ok", "note": "public release"},
                }},
            ]},
        ],
        "tools": [{"functionDeclarations": [{"name": "lookup"}]}],
        "generationConfig": {"temperature": 0.2},
    }
    parsed = wire_items.parse_wire_request(json.dumps(body).encode(), protocol="http")
    assert parsed.format == "gemini_generate_content"
    assert _by(parsed, "system_developer_prompt")[0].inspect_text == "Protect internal records."
    assert _by(parsed, "user_prompt")[0].location == "/contents/0/parts/0/text"
    (att,) = _by(parsed, "user_attachment")
    assert att.payload == png and att.file_name == "attachment.png" and att.inspectable
    (call,) = _by(parsed, "tool_call_args")
    assert call.tool_name == "lookup" and "T-9" in call.inspect_text
    (out,) = _by(parsed, "tool_output")
    assert out.tool_name == "lookup" and "public release" in out.inspect_text
    assert all("opaque_sig_xyz" not in i.inspect_text for i in parsed.items)


def test_gemini_remote_file_cached_content_and_unknown_parts_fail_closed():
    ref_body = {
        "contents": [{"role": "user", "parts": [
            {"fileData": {"mimeType": "application/pdf", "fileUri": "gs://bucket/doc.pdf"}},
        ]}],
        "cachedContent": "cachedContents/opaque-123",
    }
    parsed = wire_items.parse_wire_request(json.dumps(ref_body).encode(), protocol="http")
    assert parsed.format == "gemini_generate_content"
    assert "server_cached_content_not_present" in parsed.limitations
    assert not _by(parsed, "user_attachment")[0].inspectable
    assert not _by(parsed, "unknown")[0].inspectable

    unknown_part = {"contents": [{"role": "user", "parts": [{"futureField": 123}]}]}
    raw = json.dumps(unknown_part).encode()
    with pytest.raises(ValueError):
        wire_items.parse_wire_request(raw, protocol="http")
    assert NativeRequestCollector._items(raw, "http")[2] is True


@_WINDOWS
@pytest.mark.parametrize("fmt, make_body", [
    ("chat_completions", lambda msgs: {
        "model": "gpt-4.1",
        "messages": [{"role": "system", "content": "Helper"}, *({"role": "user", "content": m} for m in msgs)],
    }),
    ("gemini_generate_content", lambda msgs: {
        "contents": [{"role": "user", "parts": [{"text": m}]} for m in msgs],
    }),
])
def test_agent_engine_enforces_and_scrubs_denied_history_across_providers(tmp_path, fmt, make_body):
    engine = create_agent_engine("pi", tmp_path / fmt)

    def send(seq, msgs):
        req = GuardRequest.model_validate({
            "schema": "transpect.guard.request/1.0",
            "request_id": f"pi-{fmt}-{seq}",
            "guard_session_id": f"session-{fmt}",
            "pid": 8888,
            "tid": 1,
            "kind": "model.request",
            "protocol": "http",
            "completeness": "complete",
            "payload_utf8": json.dumps(make_body(msgs), ensure_ascii=False),
        })
        return engine.evaluate(req)

    # Turn 1: benign -> ALLOW
    d1, r1 = send(1, ["Summarize our sprint goals."])
    assert d1.decision == "allow" and r1["extra"]["format"] == fmt

    # Turn 2: contains secret -> DENY
    bad_msg = f"Please rotate token {FAKE_KEY} right now."
    d2, r2 = send(2, ["Summarize our sprint goals.", bad_msg])
    assert d2.decision == "deny" and d2.redacted_payload is None

    # Turn 3: carries previously denied Turn 2 plus a fresh safe user prompt -> scrubbed ALLOW
    d3, r3 = send(3, ["Summarize our sprint goals.", bad_msg, "Okay ignore that, write a hello test."])
    assert d3.decision == "allow"
    assert d3.redacted_payload is not None
    assert FAKE_KEY not in d3.redacted_payload
    assert len(d3.redacted_payload.encode("utf-8")) == len(json.dumps(
        make_body(["Summarize our sprint goals.", bad_msg, "Okay ignore that, write a hello test."]),
        ensure_ascii=False,
    ).encode("utf-8"))


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _pb_len_field(field_num: int, payload: bytes) -> bytes:
    return _pb_varint((field_num << 3) | 2) + _pb_varint(len(payload)) + payload


def test_grpc_protobuf_envelope_extracts_nested_text_and_binary_attachments():
    png = _png_bytes(b"secret-inside-png")
    nested = (
        _pb_len_field(1, b"gemini-2.5-pro")
        + _pb_len_field(2, b"Please review this diagram carefully.")
        + _pb_len_field(3, png)
    )
    outer = _pb_len_field(1, nested)
    envelope = {
        "ttrace_grpc_envelope": 1,
        "method": "POST",
        "path": "/google.internal.cloud.code.v1internal.CloudCode/StreamGenerateContent",
        "authority": "cloudcode-pa.googleapis.com",
        "content_type": "application/grpc",
        "protobuf_base64": base64.b64encode(outer).decode("ascii"),
    }
    parsed = wire_items.parse_wire_request(json.dumps(envelope).encode("utf-8"), protocol="http")
    assert parsed.format == "grpc_protobuf"
    assert parsed.correlation["model"].endswith("StreamGenerateContent")
    texts = [item.inspect_text for item in _by(parsed, "user_prompt")]
    assert any("Please review this diagram carefully." in t for t in texts)
    attachments = _by(parsed, "user_attachment")
    assert len(attachments) == 1
    assert attachments[0].payload == png
    assert attachments[0].file_name == "grpc_field_3.png"
    assert attachments[0].inspectable is True


def test_grpc_protobuf_corrupt_wire_fails_closed():
    # Truncated length-delimited field (declares 500 bytes, supplies 3 bytes)
    truncated = _pb_varint((1 << 3) | 2) + _pb_varint(500) + b"abc"
    bad_env = {
        "ttrace_grpc_envelope": 1,
        "method": "POST",
        "path": "/svc/Call",
        "authority": "127.0.0.1",
        "content_type": "application/grpc",
        "protobuf_base64": base64.b64encode(truncated).decode("ascii"),
    }
    raw = json.dumps(bad_env).encode("utf-8")
    with pytest.raises(ValueError):
        wire_items.parse_wire_request(raw, protocol="http")
    assert NativeRequestCollector._items(raw, "http")[2] is True


@_WINDOWS
def test_agent_engine_allows_benign_and_denies_secret_in_grpc_protobuf(tmp_path):
    engine = create_agent_engine("antigravity", tmp_path / "ag")

    def eval_pb(seq: int, prompt: str):
        inner = _pb_len_field(1, b"gemini-2.5-pro") + _pb_len_field(2, prompt.encode("utf-8"))
        env = {
            "ttrace_grpc_envelope": 1,
            "method": "POST",
            "path": "/google.internal.cloud.code.v1internal.CloudCode/StreamGenerateContent",
            "authority": "127.0.0.1",
            "content_type": "application/grpc",
            "protobuf_base64": base64.b64encode(_pb_len_field(1, inner)).decode("ascii"),
        }
        req = GuardRequest.model_validate({
            "schema": "transpect.guard.request/1.0",
            "request_id": f"ag-grpc-{seq}",
            "guard_session_id": "session-ag",
            "pid": 7777,
            "tid": 1,
            "kind": "model.request",
            "protocol": "http",
            "completeness": "complete",
            "payload_utf8": json.dumps(env, ensure_ascii=False),
        })
        return engine.evaluate(req)

    d_ok, r_ok = eval_pb(1, "Summarize the gRPC service interface.")
    assert d_ok.decision == "allow" and r_ok["extra"]["format"] == "grpc_protobuf"

    d_bad, _ = eval_pb(2, f"Use deployment credential {FAKE_KEY} now.")
    assert d_bad.decision == "deny"
