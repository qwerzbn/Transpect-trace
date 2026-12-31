"""Fail-closed wire parsers for OpenAI Chat Completions and Google Gemini APIs.

Multi-provider AI coding agents (such as Pi, OMP, Gemini CLI and custom agents)
send model requests across Anthropic Messages, OpenAI Responses, OpenAI Chat
Completions and Google Gemini / Vertex AI endpoints. Every text field, tool
argument, tool output, inline attachment and residual metadata field is
itemized for the shared local DLP engine; unknown content blocks or remote-only
file references fail closed.
"""
from __future__ import annotations

import base64
import binascii
import json
import mimetypes

import transpect_trace.observe.semantics as semantics
from transpect_trace.observe.semantics import _RequestJSON, _standard_arguments
from .claude_wire import _maybe_base64_decoded
from .codex_hook_gate import leaves
from .collection import (
    ATTACHMENT_UNDECODABLE,
    ATTACHMENT_UNINSPECTABLE,
    CollectedItem,
    data_urls,
    normalize_match_text,
    parse_data_url,
)
from .wire_items import WireRequest, data_url_item


_MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024
_MAX_ID = 256
_MIME_EXTENSIONS = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/tiff": ".tif",
    "image/bmp": ".bmp",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "text/csv": ".csv",
    "application/json": ".json",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
}
_ANTHROPIC_ONLY_BLOCK_TYPES = frozenset((
    "tool_use", "server_tool_use", "tool_result", "thinking",
    "redacted_thinking", "document", "image",
))
_OPENAI_CHAT_ONLY_BLOCK_TYPES = frozenset((
    "image_url", "input_audio", "file", "input_file", "input_text", "output_text", "refusal",
))
_OPENAI_CHAT_ONLY_TOP_KEYS = frozenset((
    "max_completion_tokens", "response_format", "tool_choice", "parallel_tool_calls",
    "functions", "function_call", "n", "frequency_penalty", "presence_penalty",
    "logit_bias", "logprobs", "top_logprobs", "seed", "reasoning_effort",
    "stream_options", "store", "prediction", "audio", "modalities",
))
_OPENAI_CHAT_ROLES = frozenset(("system", "developer", "user", "assistant", "tool", "function"))
_GEMINI_ROLES = frozenset(("user", "model", "function", "tool"))
_GRPC_MAX_DEPTH = 32
_GRPC_MAX_FIELDS = 8192
_BINARY_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF-", ".pdf"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"PK\x03\x04", ".zip"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"\x1f\x8b\x08", ".gz"),
    (b"{\\rtf", ".rtf"),
)


def _encoded(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _ident(value: object) -> str | None:
    return value[:_MAX_ID] if isinstance(value, str) and value else None


def _has_unmodeled_base64(value: object) -> bool:
    if isinstance(value, dict):
        if value.get("type") == "base64" and isinstance(value.get("data"), str):
            return True
        if any(k in value for k in ("inlineData", "inline_data", "file_data", "image_base64")):
            return True
        return any(_has_unmodeled_base64(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_unmodeled_base64(item) for item in value)
    return False


def _without_data_urls(value: object) -> object:
    if isinstance(value, str):
        return None if parse_data_url(value) else value
    if isinstance(value, dict):
        return {key: _without_data_urls(item) for key, item in value.items()}
    return [_without_data_urls(item) for item in value] if isinstance(value, list) else value


def _check_field_limit(items: list[CollectedItem]) -> None:
    if len(items) > semantics.MAX_SEMANTIC_FIELDS:
        raise ValueError("model request semantic field limit exceeded")


def _json_item(category: str, location: str, value: object, role: str | None = None,
               *, call_id: str | None = None,
               tool_name: str | None = None) -> CollectedItem:
    if data_urls(value) or _has_unmodeled_base64(value):
        raise ValueError("unmodeled inline attachment in JSON field")
    return CollectedItem(category, location, _encoded(value), "\n".join(leaves(value)),
                         None, role=role, call_id=call_id, tool_name=tool_name)


def _append_text_with_data_urls(items: list[CollectedItem], category: str, location: str,
                                value: str, role: str, *, tool_result: bool = False,
                                call_id: str | None = None,
                                tool_name: str | None = None) -> None:
    if not value:
        return
    urls = data_urls(value)
    items.append(CollectedItem(
        category, location, value.encode("utf-8"), value,
        normalize_match_text(category, value), role=role,
        call_id=call_id, tool_name=tool_name,
    ))
    if tool_result:
        _maybe_base64_decoded(items, location, value, role,
                              call_id=call_id, tool_name=tool_name)
    attach_cat = "tool_output" if tool_result else "user_attachment"
    for index, url in enumerate(urls):
        items.append(data_url_item(attach_cat, f"{location}#dataurl/{index}", url,
                                   role=role, call_id=call_id, tool_name=tool_name))
    _check_field_limit(items)


def _decode_base64_bytes(encoded_text: str) -> bytes:
    if not isinstance(encoded_text, str) or not encoded_text:
        raise ValueError("base64 attachment payload is empty")
    if len(encoded_text) > (_MAX_ATTACHMENT_BYTES * 4 // 3 + 16):
        raise ValueError("base64 attachment payload exceeds size limit")
    compact = "".join(encoded_text.split())
    try:
        raw = base64.b64decode(compact.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError, binascii.Error) as error:
        raise ValueError("malformed base64 attachment payload") from error
    if not raw or len(raw) > _MAX_ATTACHMENT_BYTES:
        raise ValueError("decoded attachment is empty or exceeds size limit")
    return raw


def _attachment_filename(explicit: object, media_type: object) -> str:
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    mime = media_type.split(";")[0].strip().lower() if isinstance(media_type, str) else ""
    ext = _MIME_EXTENSIONS.get(mime) or (mimetypes.guess_extension(mime) if mime else None) or ""
    return "attachment" + ext


# ---------------------------------------------------------------------------
# Format disambiguation
# ---------------------------------------------------------------------------

def is_grpc_protobuf_body(body: dict, *, protocol: str) -> bool:
    """True when the native HTTP/2 hook wrapped a gRPC / Connect Protobuf message."""
    return (
        protocol == "http"
        and body.get("ttrace_grpc_envelope") == 1
        and isinstance(body.get("protobuf_base64"), str)
    )


def is_gemini_body(body: dict, *, protocol: str) -> bool:
    """True when an HTTP JSON body matches Google Gemini / Vertex generateContent."""
    if (protocol != "http" or "messages" in body or "input" in body
            or body.get("type") == "response.create"):
        return False
    contents = body.get("contents")
    return (isinstance(contents, list) and bool(contents)
            and all(isinstance(entry, dict) and isinstance(entry.get("parts"), list)
                    for entry in contents))


def is_chat_completions_body(body: dict, *, protocol: str) -> bool:
    """Distinguish OpenAI Chat Completions from Anthropic Messages without breaking Claude."""
    if (protocol != "http" or "input" in body or body.get("type") == "response.create"
            or not isinstance(body.get("model"), str)
            or not isinstance(body.get("messages"), list) or not body["messages"]):
        return False
    if "system" in body or "anthropic_version" in body:
        return False
    saw_openai_signal = any(key in body for key in _OPENAI_CHAT_ONLY_TOP_KEYS)
    for message in body["messages"]:
        if not isinstance(message, dict):
            return False
        role = message.get("role")
        if role in ("tool", "function", "developer"):
            saw_openai_signal = True
        elif role == "system":
            saw_openai_signal = True
        if any(k in message for k in ("tool_calls", "function_call", "tool_call_id")):
            saw_openai_signal = True
        if message.get("content") is None and ("tool_calls" in message or "function_call" in message):
            saw_openai_signal = True
        content = message.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                kind = block.get("type")
                if kind in _ANTHROPIC_ONLY_BLOCK_TYPES:
                    return False
                if kind in _OPENAI_CHAT_ONLY_BLOCK_TYPES:
                    saw_openai_signal = True
    return saw_openai_signal


# ---------------------------------------------------------------------------
# OpenAI Chat Completions parser
# ---------------------------------------------------------------------------

def _chat_image_url(items: list[CollectedItem], block: dict, location: str, role: str,
                    *, tool_result: bool, call_id: str | None, tool_name: str | None) -> None:
    category = "tool_output_image" if tool_result else "user_attachment"
    spec = block.get("image_url")
    url_str = spec if isinstance(spec, str) else spec.get("url") if isinstance(spec, dict) else None
    if not isinstance(url_str, str) or not url_str:
        raise ValueError("chat_completions image_url is malformed")
    parsed = parse_data_url(url_str)
    if parsed is None:
        # Remote URL carries no local bytes: archive fields and fail closed.
        items.append(CollectedItem(
            category, location, _encoded(block), "\n".join(leaves(block)), None,
            archive_kind="attachment", inspectable=False,
            findings=(ATTACHMENT_UNINSPECTABLE,), role=role,
            call_id=call_id, tool_name=tool_name,
        ))
    else:
        items.append(data_url_item(category, location, parsed, role=role,
                                   call_id=call_id, tool_name=tool_name))
        fields = _without_data_urls(block)
        items.append(CollectedItem(
            category, f"{location}#fields", _encoded(fields), "\n".join(leaves(fields)),
            None, role=role, call_id=call_id, tool_name=tool_name,
        ))
    _check_field_limit(items)


def _chat_file_block(items: list[CollectedItem], block: dict, location: str, role: str,
                     *, tool_result: bool, call_id: str | None, tool_name: str | None) -> None:
    category = "tool_output" if tool_result else "user_attachment"
    inner = block.get("file") if isinstance(block.get("file"), dict) else block
    filename = inner.get("filename")
    file_data = inner.get("file_data")
    if isinstance(file_data, str) and file_data:
        parsed = parse_data_url(file_data)
        if parsed is not None:
            items.append(data_url_item(category, location, parsed, filename, role=role,
                                       call_id=call_id, tool_name=tool_name))
        else:
            try:
                raw = _decode_base64_bytes(file_data)
            except ValueError:
                items.append(CollectedItem(
                    category, location, file_data.encode("utf-8"), "", None,
                    archive_kind="attachment", inspectable=False,
                    findings=(ATTACHMENT_UNDECODABLE,), role=role,
                    call_id=call_id, tool_name=tool_name,
                ))
            else:
                items.append(CollectedItem(
                    category, location, raw, "", None,
                    archive_kind="attachment",
                    file_name=_attachment_filename(filename, None),
                    role=role, call_id=call_id, tool_name=tool_name,
                ))
        cleaned_inner = {k: v for k, v in inner.items() if k != "file_data"}
        cleaned_outer = {k: v for k, v in block.items() if k not in ("file", "file_data")}
        fields = {**cleaned_outer, **({"file": cleaned_inner} if inner is not block else cleaned_inner)}
        if fields:
            items.append(CollectedItem(
                category, f"{location}#fields", _encoded(fields), "\n".join(leaves(fields)),
                None, role=role, call_id=call_id, tool_name=tool_name,
            ))
    else:
        # file_id or remote reference has no verifiable bytes: fail closed.
        items.append(CollectedItem(
            category, location, _encoded(block), "\n".join(leaves(block)), None,
            archive_kind="attachment", inspectable=False,
            findings=(ATTACHMENT_UNINSPECTABLE,), role=role,
            call_id=call_id, tool_name=tool_name,
        ))
    _check_field_limit(items)


def _chat_audio_block(items: list[CollectedItem], block: dict, location: str, role: str,
                      *, tool_result: bool, call_id: str | None, tool_name: str | None) -> None:
    category = "tool_output" if tool_result else "user_attachment"
    audio = block.get("input_audio")
    if not isinstance(audio, dict) or not isinstance(audio.get("data"), str):
        raise ValueError("chat_completions input_audio is malformed")
    raw = _decode_base64_bytes(audio["data"])
    # Local DLP cannot currently transcribe raw audio; fail closed with real bytes archived.
    items.append(CollectedItem(
        category, location, raw, "", None,
        archive_kind="attachment", inspectable=False,
        findings=(ATTACHMENT_UNINSPECTABLE,), role=role,
        call_id=call_id, tool_name=tool_name,
    ))
    _check_field_limit(items)


def _chat_content(items: list[CollectedItem], content: object, location: str, role: str,
                  *, tool_result: bool = False, call_id: str | None = None,
                  tool_name: str | None = None) -> None:
    category = (
        "tool_output" if tool_result
        else "user_prompt" if role == "user"
        else "model_output_history" if role == "assistant"
        else "system_developer_prompt"
    )
    if content is None:
        return
    if isinstance(content, str):
        _append_text_with_data_urls(items, category, location, content, role,
                                    tool_result=tool_result, call_id=call_id,
                                    tool_name=tool_name)
        return
    if not isinstance(content, list):
        raise ValueError("chat_completions message content must be string, list or null")
    for index, block in enumerate(content):
        path = f"{location}/{index}"
        if isinstance(block, str):
            _append_text_with_data_urls(items, category, path, block, role,
                                        tool_result=tool_result, call_id=call_id,
                                        tool_name=tool_name)
            continue
        if not isinstance(block, dict) or not isinstance(block.get("type"), str):
            raise ValueError("chat_completions content block missing type")
        kind = block["type"]
        if kind in ("text", "input_text", "output_text"):
            text = block.get("text")
            if not isinstance(text, str):
                raise ValueError("chat_completions text block missing string text")
            _append_text_with_data_urls(items, category, f"{path}/text", text, role,
                                        tool_result=tool_result, call_id=call_id,
                                        tool_name=tool_name)
            extras = {k: v for k, v in block.items() if k not in ("type", "text")}
            if extras:
                items.append(_json_item("request_metadata", f"{path}#metadata", extras, role))
        elif kind == "refusal":
            refusal = block.get("refusal")
            if not isinstance(refusal, str):
                raise ValueError("chat_completions refusal block malformed")
            _append_text_with_data_urls(items, "model_output_history", f"{path}/refusal",
                                        refusal, role)
        elif kind == "image_url":
            _chat_image_url(items, block, path, role, tool_result=tool_result,
                            call_id=call_id, tool_name=tool_name)
        elif kind in ("file", "input_file"):
            _chat_file_block(items, block, path, role, tool_result=tool_result,
                             call_id=call_id, tool_name=tool_name)
        elif kind == "input_audio":
            _chat_audio_block(items, block, path, role, tool_result=tool_result,
                              call_id=call_id, tool_name=tool_name)
        else:
            raise ValueError(f"unsupported chat_completions content block: {kind}")
        _check_field_limit(items)


def _chat_tool_call(items: list[CollectedItem], call: dict, location: str,
                    decoded_args: dict[str, dict | list]) -> None:
    if call.get("type") not in (None, "function"):
        raise ValueError(f"unsupported chat_completions tool call type: {call.get('type')!r}")
    function = call.get("function") if isinstance(call.get("function"), dict) else call
    tool_name = function.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        raise ValueError("chat_completions tool call missing name")
    parsed_args = _standard_arguments(call, decoded_args)
    if data_urls(parsed_args) or _has_unmodeled_base64(parsed_args):
        raise ValueError("unmodeled inline attachment in chat_completions tool arguments")
    call_id = _ident(call.get("id"))
    raw_args = _encoded(parsed_args)
    items.append(CollectedItem(
        "tool_call_args", location, raw_args,
        f"tool_name={tool_name}\n" + "\n".join(leaves(parsed_args)),
        None, role="assistant", call_id=call_id, tool_name=tool_name,
    ))
    fn_extras = {k: v for k, v in function.items() if k not in ("name", "arguments")}
    outer_extras = {k: v for k, v in call.items()
                    if k not in ("type", "id", "function", "name", "arguments")}
    extras = {**outer_extras, **({"function": fn_extras} if fn_extras and function is not call else fn_extras)}
    if extras:
        items.append(_json_item("request_metadata", f"{location}#metadata", extras, "assistant"))
    _check_field_limit(items)


def parse_chat_completions(document: _RequestJSON) -> WireRequest:
    """Parse one OpenAI Chat Completions JSON request body (fail-closed)."""
    body = document.body
    if (not isinstance(body.get("model"), str)
            or not isinstance(body.get("messages"), list) or not body["messages"]):
        raise ValueError("not an OpenAI Chat Completions request")
    items: list[CollectedItem] = []
    names: dict[str, str] = {}
    for message in body["messages"]:
        if isinstance(message, dict) and isinstance(message.get("tool_calls"), list):
            for call in message["tool_calls"]:
                if isinstance(call, dict) and isinstance(call.get("id"), str):
                    fn = call.get("function") if isinstance(call.get("function"), dict) else call
                    if isinstance(fn.get("name"), str):
                        names[call["id"]] = fn["name"]
    decoded_args: dict[str, dict | list] = {}
    for index, message in enumerate(body["messages"]):
        path = f"/messages/{index}"
        if not isinstance(message, dict):
            raise ValueError("chat_completions message must be an object")
        role = message.get("role")
        if not isinstance(role, str) or role not in _OPENAI_CHAT_ROLES:
            raise ValueError(f"unsupported chat_completions role: {role!r}")
        if role in ("tool", "function"):
            if "content" not in message:
                raise ValueError("chat_completions tool message missing content")
            call_id = _ident(message.get("tool_call_id"))
            tool_name = _ident(message.get("name")) or (names.get(call_id) if call_id else None)
            _chat_content(items, message.get("content"), f"{path}/content", role,
                          tool_result=True, call_id=call_id, tool_name=tool_name)
            covered = ("role", "content", "tool_call_id", "name")
        else:
            has_body = False
            if "content" in message and message["content"] is not None:
                _chat_content(items, message["content"], f"{path}/content", role)
                has_body = True
            if isinstance(message.get("refusal"), str) and message["refusal"]:
                _append_text_with_data_urls(items, "model_output_history", f"{path}/refusal",
                                            message["refusal"], role)
                has_body = True
            for rkey in ("reasoning_content", "reasoning"):
                if isinstance(message.get(rkey), str) and message[rkey]:
                    _append_text_with_data_urls(items, "model_output_history", f"{path}/{rkey}",
                                                message[rkey], role)
                    has_body = True
            if "tool_calls" in message and message["tool_calls"] is not None:
                calls = message["tool_calls"]
                if not isinstance(calls, list):
                    raise ValueError("chat_completions tool_calls must be a list")
                for c_idx, call in enumerate(calls):
                    if not isinstance(call, dict):
                        raise ValueError("chat_completions tool_call must be an object")
                    _chat_tool_call(items, call, f"{path}/tool_calls/{c_idx}", decoded_args)
                has_body = True
            if "function_call" in message and message["function_call"] is not None:
                if not isinstance(message["function_call"], dict):
                    raise ValueError("chat_completions function_call must be an object")
                _chat_tool_call(items, message["function_call"], f"{path}/function_call", decoded_args)
                has_body = True
            if not has_body and "content" not in message:
                raise ValueError("chat_completions message has no content or tool calls")
            covered = ("role", "content", "refusal", "reasoning_content", "reasoning",
                       "tool_calls", "function_call")
        extras = {k: v for k, v in message.items() if k not in covered}
        if extras:
            items.append(_json_item("request_metadata", f"{path}#metadata", extras, role))
        _check_field_limit(items)

    for def_key in ("tools", "functions"):
        if def_key in body and body[def_key] is not None:
            defs = body[def_key]
            if not isinstance(defs, list):
                raise ValueError(f"chat_completions {def_key} must be a list")
            for index, tool in enumerate(defs):
                items.append(_json_item("tool_definitions", f"/{def_key}/{index}", tool))
                _check_field_limit(items)

    rest = {k: v for k, v in body.items() if k not in ("messages", "tools", "functions")}
    if rest:
        items.append(_json_item("request_metadata", "/", rest))
    _check_field_limit(items)
    items = [item for item in items if item.payload]
    correlation = {
        "session_id": _ident(body.get("user")),
        "thread_id": None,
        "turn_id": None,
        "model": _ident(body.get("model")),
    }
    return WireRequest("chat_completions", items, correlation, False, [], document.sha256)


# ---------------------------------------------------------------------------
# Google Gemini / Vertex AI generateContent parser
# ---------------------------------------------------------------------------

def _gemini_part(items: list[CollectedItem], part: dict, location: str, role: str,
                 names: dict[str, str], *, tool_result: bool = False,
                 call_id: str | None = None, tool_name: str | None = None,
                 depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("gemini part nesting limit exceeded")
    if not isinstance(part, dict) or not part:
        raise ValueError("gemini part must be a non-empty object")
    covered: set[str] = {"thought", "thoughtSignature", "thought_signature"}
    is_thought = part.get("thought") is True
    handled = False

    if "text" in part:
        text = part["text"]
        if not isinstance(text, str):
            raise ValueError("gemini text part must be string")
        category = (
            "tool_output" if tool_result
            else "system_developer_prompt" if role == "system"
            else "model_output_history" if role == "model" or is_thought
            else "user_prompt"
        )
        _append_text_with_data_urls(items, category, f"{location}/text", text,
                                    "assistant" if role == "model" else role,
                                    tool_result=tool_result, call_id=call_id,
                                    tool_name=tool_name)
        covered.add("text")
        handled = True

    for inline_key in ("inlineData", "inline_data"):
        if inline_key in part:
            blob = part[inline_key]
            if not isinstance(blob, dict):
                raise ValueError("gemini inlineData must be an object")
            mime = blob.get("mimeType") if "mimeType" in blob else blob.get("mime_type")
            data = blob.get("data")
            if not isinstance(mime, str) or not mime or not isinstance(data, str):
                raise ValueError("gemini inlineData missing mimeType or data")
            if set(blob) - {"mimeType", "mime_type", "data", "displayName", "display_name"}:
                raise ValueError("unsupported gemini inlineData fields")
            raw = _decode_base64_bytes(data)
            display = blob.get("displayName") or blob.get("display_name")
            category = (
                "tool_output_image" if tool_result and mime.lower().startswith("image/")
                else "tool_output" if tool_result
                else "user_attachment"
            )
            items.append(CollectedItem(
                category, f"{location}/{inline_key}", raw, "", None,
                archive_kind="attachment",
                file_name=_attachment_filename(display, mime),
                role="assistant" if role == "model" else role,
                call_id=call_id, tool_name=tool_name,
            ))
            covered.add(inline_key)
            handled = True

    for file_key in ("fileData", "file_data"):
        if file_key in part:
            ref = part[file_key]
            if not isinstance(ref, dict):
                raise ValueError("gemini fileData must be an object")
            category = "tool_output" if tool_result else "user_attachment"
            items.append(CollectedItem(
                category, f"{location}/{file_key}", _encoded(ref),
                "\n".join(leaves(ref)), None,
                archive_kind="attachment", inspectable=False,
                findings=(ATTACHMENT_UNINSPECTABLE,),
                role="assistant" if role == "model" else role,
                call_id=call_id, tool_name=tool_name,
            ))
            covered.add(file_key)
            handled = True

    for call_key in ("functionCall", "function_call"):
        if call_key in part:
            call = part[call_key]
            if not isinstance(call, dict) or not isinstance(call.get("name"), str):
                raise ValueError("gemini functionCall malformed")
            args = call.get("args", {})
            if not isinstance(args, dict):
                raise ValueError("gemini functionCall args must be an object")
            if data_urls(args) or _has_unmodeled_base64(args):
                raise ValueError("unmodeled inline attachment in gemini functionCall")
            cid = _ident(call.get("id"))
            tname = call["name"]
            items.append(CollectedItem(
                "tool_call_args", f"{location}/{call_key}/args", _encoded(args),
                f"tool_name={tname}\n" + "\n".join(leaves(args)), None,
                role="assistant", call_id=cid, tool_name=tname,
            ))
            extra_call = {k: v for k, v in call.items() if k not in ("name", "args", "id")}
            if extra_call:
                items.append(_json_item("request_metadata", f"{location}/{call_key}#metadata",
                                        extra_call, "assistant"))
            covered.add(call_key)
            handled = True

    for resp_key in ("functionResponse", "function_response"):
        if resp_key in part:
            resp = part[resp_key]
            if not isinstance(resp, dict) or not isinstance(resp.get("name"), str):
                raise ValueError("gemini functionResponse malformed")
            cid = _ident(resp.get("id"))
            tname = resp["name"] or (names.get(cid) if cid else None)
            payload_obj = resp.get("response")
            if payload_obj is not None:
                if data_urls(payload_obj) or _has_unmodeled_base64(payload_obj):
                    raise ValueError("unmodeled inline attachment in gemini functionResponse")
                resp_text = payload_obj if isinstance(payload_obj, str) else "\n".join(leaves(payload_obj))
                items.append(CollectedItem(
                    "tool_output", f"{location}/{resp_key}/response",
                    resp_text.encode("utf-8") if isinstance(payload_obj, str) else _encoded(payload_obj),
                    resp_text, normalize_match_text("tool_output", resp_text),
                    role="tool", call_id=cid, tool_name=tname,
                ))
                _maybe_base64_decoded(items, f"{location}/{resp_key}/response", resp_text,
                                      "tool", call_id=cid, tool_name=tname)
            nested_parts = resp.get("parts")
            if nested_parts is not None:
                if not isinstance(nested_parts, list):
                    raise ValueError("gemini functionResponse parts must be a list")
                for n_idx, nested in enumerate(nested_parts):
                    _gemini_part(items, nested, f"{location}/{resp_key}/parts/{n_idx}",
                                 "tool", names, tool_result=True,
                                 call_id=cid, tool_name=tname, depth=depth + 1)
            extra_resp = {k: v for k, v in resp.items()
                          if k not in ("name", "response", "id", "parts")}
            if extra_resp:
                items.append(_json_item("request_metadata", f"{location}/{resp_key}#metadata",
                                        extra_resp, "tool"))
            covered.add(resp_key)
            handled = True

    for code_key in ("executableCode", "executable_code"):
        if code_key in part:
            code_obj = part[code_key]
            if not isinstance(code_obj, dict) or not isinstance(code_obj.get("code"), str):
                raise ValueError("gemini executableCode malformed")
            _append_text_with_data_urls(items, "model_output_history",
                                        f"{location}/{code_key}/code", code_obj["code"],
                                        "assistant")
            covered.add(code_key)
            handled = True

    for res_key in ("codeExecutionResult", "code_execution_result"):
        if res_key in part:
            res_obj = part[res_key]
            if not isinstance(res_obj, dict):
                raise ValueError("gemini codeExecutionResult malformed")
            out_text = res_obj.get("output")
            if isinstance(out_text, str) and out_text:
                _append_text_with_data_urls(items, "tool_output",
                                            f"{location}/{res_key}/output", out_text,
                                            "tool", tool_result=True)
            covered.add(res_key)
            handled = True

    unknown_keys = set(part) - covered
    if unknown_keys or (not handled and not (set(part) & {"thoughtSignature", "thought_signature"})):
        raise ValueError(f"unsupported gemini part fields: {sorted(unknown_keys) or sorted(part)}")
    _check_field_limit(items)


def parse_gemini_generate_content(document: _RequestJSON) -> WireRequest:
    """Parse one Google Gemini / Vertex AI generateContent JSON body (fail-closed)."""
    body = document.body
    contents = body.get("contents")
    if not isinstance(contents, list) or not contents:
        raise ValueError("not a Gemini generateContent request")
    items: list[CollectedItem] = []
    names: dict[str, str] = {}
    for entry in contents:
        if isinstance(entry, dict) and isinstance(entry.get("parts"), list):
            for part in entry["parts"]:
                if isinstance(part, dict):
                    call = part.get("functionCall") or part.get("function_call")
                    if (isinstance(call, dict) and isinstance(call.get("id"), str)
                            and isinstance(call.get("name"), str)):
                        names[call["id"]] = call["name"]

    for sys_key in ("systemInstruction", "system_instruction"):
        if sys_key in body and body[sys_key] is not None:
            sys_val = body[sys_key]
            if isinstance(sys_val, str):
                _append_text_with_data_urls(items, "system_developer_prompt",
                                            f"/{sys_key}", sys_val, "system")
            elif isinstance(sys_val, dict) and isinstance(sys_val.get("parts"), list):
                for p_idx, part in enumerate(sys_val["parts"]):
                    _gemini_part(items, part, f"/{sys_key}/parts/{p_idx}", "system", names)
            else:
                raise ValueError(f"gemini {sys_key} malformed")

    for index, entry in enumerate(contents):
        if not isinstance(entry, dict) or not isinstance(entry.get("parts"), list):
            raise ValueError("gemini content entry must have parts list")
        role = entry.get("role", "user")
        if not isinstance(role, str) or role not in _GEMINI_ROLES:
            raise ValueError(f"unsupported gemini role: {role!r}")
        for p_idx, part in enumerate(entry["parts"]):
            _gemini_part(items, part, f"/contents/{index}/parts/{p_idx}", role, names)
        extras = {k: v for k, v in entry.items() if k not in ("role", "parts")}
        if extras:
            items.append(_json_item("request_metadata", f"/contents/{index}#metadata", extras))
        _check_field_limit(items)

    if "tools" in body and body["tools"] is not None:
        tools = body["tools"]
        if not isinstance(tools, list):
            raise ValueError("gemini tools must be a list")
        for index, tool in enumerate(tools):
            items.append(_json_item("tool_definitions", f"/tools/{index}", tool))
            _check_field_limit(items)

    limitations: list[str] = []
    for cache_key in ("cachedContent", "cached_content"):
        if body.get(cache_key):
            limitations.append("server_cached_content_not_present")
            items.append(CollectedItem(
                "unknown", f"/{cache_key}", _encoded(body[cache_key]),
                str(body[cache_key]), None, inspectable=False,
                findings=(ATTACHMENT_UNINSPECTABLE,),
            ))

    covered_top = {"contents", "systemInstruction", "system_instruction", "tools",
                   "cachedContent", "cached_content"}
    rest = {k: v for k, v in body.items() if k not in covered_top}
    if rest:
        items.append(_json_item("request_metadata", "/", rest))
    _check_field_limit(items)
    items = [item for item in items if item.payload]
    correlation = {
        "session_id": None,
        "thread_id": None,
        "turn_id": None,
        "model": _ident(body.get("model")),
    }
    return WireRequest("gemini_generate_content", items, correlation, False,
                       limitations, document.sha256)


# ---------------------------------------------------------------------------
# gRPC / Connect Protobuf wire-format parser (fail-closed)
# ---------------------------------------------------------------------------

def _sniff_binary_ext(raw: bytes) -> str | None:
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return ".webp"
    for magic, ext in _BINARY_MAGIC_PREFIXES:
        if raw.startswith(magic):
            return ext
    return None


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(buf)
    for _ in range(10):
        if pos >= n:
            raise ValueError("truncated protobuf varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("overflowing protobuf varint")


def _parse_protobuf_fields(buf: bytes) -> list[tuple[int, int, bytes]]:
    """Strictly parse one protobuf message into (field_num, wire_type, raw_bytes)."""
    pos = 0
    n = len(buf)
    fields: list[tuple[int, int, bytes]] = []
    while pos < n:
        if len(fields) >= _GRPC_MAX_FIELDS:
            raise ValueError("protobuf field limit exceeded")
        tag, pos = _decode_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or field_num > 536_870_911:
            raise ValueError("invalid protobuf field number")
        if wire_type == 0:
            _, pos = _decode_varint(buf, pos)
            fields.append((field_num, wire_type, b""))
        elif wire_type == 1:
            if pos + 8 > n:
                raise ValueError("truncated protobuf 64-bit field")
            fields.append((field_num, wire_type, buf[pos:pos + 8]))
            pos += 8
        elif wire_type == 2:
            length, pos = _decode_varint(buf, pos)
            if length < 0 or pos + length > n:
                raise ValueError("truncated protobuf length-delimited field")
            fields.append((field_num, wire_type, buf[pos:pos + length]))
            pos += length
        elif wire_type == 5:
            if pos + 4 > n:
                raise ValueError("truncated protobuf 32-bit field")
            fields.append((field_num, wire_type, buf[pos:pos + 4]))
            pos += 4
        else:
            raise ValueError(f"unsupported protobuf wire type: {wire_type}")
    return fields


def _looks_like_utf8_text(chunk: bytes) -> str | None:
    if not chunk or b"\x00" in chunk:
        return None
    try:
        text = chunk.decode("utf-8")
    except UnicodeDecodeError:
        return None
    ctrl = sum(1 for ch in text if ord(ch) < 32 and ch not in ("\t", "\r", "\n"))
    if ctrl * 100 > len(text) * 5:
        return None
    return text


def _walk_protobuf_message(
    buf: bytes,
    items: list[CollectedItem],
    location: str,
    depth: int,
    counter: list[int],
) -> None:
    if depth > _GRPC_MAX_DEPTH:
        raise ValueError("protobuf nesting depth exceeded")
    fields = _parse_protobuf_fields(buf)
    for idx, (field_num, wire_type, value) in enumerate(fields):
        counter[0] += 1
        if counter[0] > _GRPC_MAX_FIELDS:
            raise ValueError("protobuf total field count exceeded")
        if wire_type != 2 or not value:
            continue
        loc = f"{location}/f{field_num}_{idx}"
        # 1. Real-bytes container signature always routes to isolated file inspection.
        ext = _sniff_binary_ext(value)
        if ext is not None:
            items.append(CollectedItem(
                "user_attachment", loc, value, "", None,
                archive_kind="attachment", file_name=f"grpc_field_{field_num}{ext}",
                role="user",
            ))
            _check_field_limit(items)
            continue

        # 2. Prefer recursive protobuf submessage decoding when valid & structured,
        #    unless the chunk is already clean printable UTF-8 prose/JSON.
        text = _looks_like_utf8_text(value)
        parsed_as_submsg = False
        if depth < _GRPC_MAX_DEPTH and len(value) >= 2:
            # Avoid misinterpreting plain ASCII/UTF-8 prompt text as protobuf wire bytes.
            is_likely_text = text is not None and (
                len(text) <= 2 or all(ch.isprintable() or ch in "\t\r\n" for ch in text)
            )
            if not is_likely_text:
                sub_items: list[CollectedItem] = []
                sub_counter = [counter[0]]
                try:
                    _walk_protobuf_message(value, sub_items, loc, depth + 1, sub_counter)
                except ValueError:
                    parsed_as_submsg = False
                else:
                    if sub_items:
                        items.extend(sub_items)
                        counter[0] = sub_counter[0]
                        _check_field_limit(items)
                        parsed_as_submsg = True
        if parsed_as_submsg:
            continue

        # 3. Clean UTF-8 string field (prompt, system context, tool arg, JSON string, etc.).
        if text is not None:
            _append_text_with_data_urls(items, "user_prompt", loc, text, "user")
            continue

        # 4. Opaque binary >= 64B that is neither submessage nor text: route to attachment inspection.
        if len(value) >= 64:
            items.append(CollectedItem(
                "user_attachment", loc, value, "", None,
                archive_kind="attachment", file_name=f"grpc_field_{field_num}.bin",
                role="user",
            ))
            _check_field_limit(items)


def parse_grpc_protobuf(document: _RequestJSON) -> WireRequest:
    """Parse one HTTP/2 gRPC/Connect Protobuf envelope emitted by the native Hook (fail-closed)."""
    body = document.body
    if not is_grpc_protobuf_body(body, protocol="http"):
        raise ValueError("not a gRPC protobuf envelope")
    encoded_pb = body.get("protobuf_base64", "")
    if not isinstance(encoded_pb, str):
        raise ValueError("grpc protobuf_base64 must be string")
    raw_pb = b"" if encoded_pb == "" else _decode_base64_bytes(encoded_pb)
    items: list[CollectedItem] = []
    meta = {
        k: body.get(k) for k in ("method", "path", "authority", "content_type")
        if isinstance(body.get(k), str) and body.get(k)
    }
    if meta:
        items.append(_json_item("request_metadata", "/grpc#meta", meta))
    if raw_pb:
        # Top-level payload must decode cleanly as either valid protobuf OR clean UTF-8/JSON.
        counter = [0]
        try:
            _walk_protobuf_message(raw_pb, items, "/pb", 0, counter)
        except ValueError:
            text = _looks_like_utf8_text(raw_pb)
            if text is None:
                raise
            _append_text_with_data_urls(items, "user_prompt", "/pb#text", text, "user")
    items = [item for item in items if item.payload]
    correlation = {
        "session_id": None,
        "thread_id": None,
        "turn_id": None,
        "model": _ident(body.get("path")),
    }
    return WireRequest("grpc_protobuf", items, correlation, False, [], document.sha256)
