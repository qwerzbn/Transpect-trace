"""Request-side semantics, independent of capture backend and policy decisions.

Default serialization contains positions, lengths and hashes, never content.
User-role messages are prompt candidates, not proof of human authorship.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import zlib
from dataclasses import dataclass
from functools import cached_property
from typing import Literal

from pydantic import Field

from .models import BODY_LIMIT, Record
from .protocol import CoverageGap, decode_body

VERSION = "request-semantics/1"
GROUPS = ("prompt", "context", "tool_calls", "tool_results", "attachments", "tool_definitions", "unknown")
_MAX_JSON_NODES = 100_000
_MAX_JSON_DEPTH = 64
MAX_SEMANTIC_FIELDS = 4096
_SURROGATE = re.compile(r"[\ud800-\udfff]")


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encoded(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


class SemanticPart(Record):
    location: str
    role: Literal["system", "developer", "user", "assistant", "tool", "function", "unknown"] = "unknown"
    representation: Literal["text", "json", "json_string", "opaque", "attachment"]
    bytes: int
    sha256: str
    inspected: bool
    call_id_sha256: str | None = None
    tool_name_sha256: str | None = None
    # No raw arguments, names or identifiers in repr/default exports.
    value: object = Field(default=None, exclude=True, repr=False)
    call_id: str | None = Field(default=None, exclude=True, repr=False)
    tool_name: str | None = Field(default=None, exclude=True, repr=False)


class ToolLink(Record):
    call_location: str
    result_location: str
    basis: Literal["unique_call_id_within_request"] = "unique_call_id_within_request"
    proves_execution: Literal[False] = False


class RequestSemantics(Record):
    schema_version: Literal["transpect.observe.request-semantics/1.0"] = "transpect.observe.request-semantics/1.0"
    extractor_version: str = VERSION
    observation_id: str
    capture_source: str
    capture_point: str
    protocol: str
    completeness: Literal["complete", "partial", "unknown"]
    encoding_state: Literal["identity", "decoded", "unsupported", "unknown"] = "unknown"
    format: Literal["responses", "chat_completions", "wss_response_create", "unknown"] = "unknown"
    status: Literal["extracted", "partial", "unsupported", "failed"] = "unsupported"
    raw_body_sha256: str
    decoded_body_sha256: str | None = None
    prompt: list[SemanticPart] = Field(default_factory=list)
    context: list[SemanticPart] = Field(default_factory=list)
    tool_calls: list[SemanticPart] = Field(default_factory=list)
    tool_results: list[SemanticPart] = Field(default_factory=list)
    attachments: list[SemanticPart] = Field(default_factory=list)
    tool_definitions: list[SemanticPart] = Field(default_factory=list)
    unknown: list[SemanticPart] = Field(default_factory=list)
    tool_links: list[ToolLink] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    can_enforce: Literal[False] = False

    def synthetic_export(self):
        """Explicit fake-data laboratory export, never used by default auditing."""
        result = self.model_dump()
        result["synthetic_content_export"] = True
        for group in GROUPS:
            for row, part in zip(result[group], getattr(self, group)):
                row.update(value=part.value, call_id=part.call_id, tool_name=part.tool_name)
        return result


def _json(raw: str):
    """Validate a decoded JSON document, including JSON embedded as text."""
    def reject(_):
        raise ValueError("non-finite JSON number")

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            if not key.isascii() and _SURROGATE.search(key):
                raise ValueError("invalid Unicode in JSON key")
            value[key] = item
        return value

    try:
        value = json.loads(raw, parse_constant=reject, object_pairs_hook=unique)
    except RecursionError as exc:
        raise CoverageGap("semantic_structure_limit") from exc
    # Bounds apply before walking semantic fields or serializing subtrees.
    todo = [(value, 0)]
    count = 0
    while todo:
        item, depth = todo.pop()
        count += 1
        if depth > _MAX_JSON_DEPTH:
            raise CoverageGap("semantic_structure_limit")
        if isinstance(item, (dict, list)):
            # Reserve nodes before expanding a potentially very wide array.
            if count + len(todo) + len(item) > _MAX_JSON_NODES:
                raise CoverageGap("semantic_structure_limit")
            children = item.values() if isinstance(item, dict) else item
            todo.extend((child, depth + 1) for child in children)
        elif isinstance(item, float) and not math.isfinite(item):
            # parse_constant only catches literal Infinity/NaN, not 1e9999.
            raise ValueError("non-finite JSON number")
        elif isinstance(item, str) and not item.isascii() and _SURROGATE.search(item):
            raise ValueError("invalid Unicode in JSON string")
    return value


def parse_json_bytes(raw: bytes, *, max_bytes: int | None = None):
    """Read a bounded UTF-8 JSON payload without encoding auto-detection."""
    limit = BODY_LIMIT if max_bytes is None else max_bytes
    if len(raw) > limit:
        raise CoverageGap("body_limit")
    return _json(raw.decode("utf-8"))


def parse_request_json(raw: bytes, *, max_bytes: int | None = None) -> dict:
    value = parse_json_bytes(raw, max_bytes=max_bytes)
    if not isinstance(value, dict):
        raise ValueError("request object required")
    return value


def _standard_arguments(call: dict, decoded: dict[str, dict | list]) -> dict | list:
    """A standard function call carries JSON. Custom tool inputs can be text."""
    function = call.get("function")
    if isinstance(function, dict):
        if "arguments" in call:
            raise ValueError("ambiguous standard tool arguments")
    else:
        function = call
    value = function.get("arguments")
    if isinstance(value, str):
        if value in decoded:
            return decoded[value]
        if len(value.encode()) > 1024 * 1024:
            raise ValueError("arguments limit")
        parsed = _json(value)
        if not isinstance(parsed, (dict, list)):
            raise ValueError("structured tool arguments required")
        decoded[value] = parsed
        return parsed
    if not isinstance(value, (dict, list)):
        raise ValueError("structured tool arguments required")
    return value


def decoded_tool_arguments(request: dict) -> dict[str, dict | list]:
    """Supplement whole-body scans with strict, request-local argument views.

    Visit protocol slots only. A schema, arbitrary tool result, provider
    extension or custom tool's text is not a standard function call.
    """
    decoded: dict[str, dict | list] = {}
    response = request.get("response") if request.get("type") == "response.create" else None
    for base in (request, response):
        if not isinstance(base, dict):
            continue
        for field in ("input", "messages"):
            entries = base.get(field)
            if not isinstance(entries, list):
                continue
            for item in entries:
                if not isinstance(item, dict):
                    continue
                kind = item.get("type")
                if kind == "function_call":
                    _standard_arguments(item, decoded)
                    continue
                if kind not in (None, "message") or item.get("role") in ("tool", "function"):
                    continue
                calls = item.get("tool_calls")
                if isinstance(calls, list):
                    for call in calls:
                        if isinstance(call, dict) and call.get("type") in (None, "function", "function_call"):
                            _standard_arguments(call, decoded)
                legacy = item.get("function_call")
                if isinstance(legacy, dict) and legacy.get("type") in (None, "function", "function_call"):
                    _standard_arguments(legacy, decoded)
    return decoded


@dataclass(frozen=True, eq=False, repr=False)
class _RequestJSON:
    """One read-only view for a single inspection. Never store it in session state.

    Only bytes enter the constructor. A replacement always gets a fresh view,
    and neither a caller-supplied dictionary nor a digest can skip validation.
    """
    raw: bytes
    max_bytes: int | None = None

    @cached_property
    def body(self) -> dict:
        limit = BODY_LIMIT if self.max_bytes is None else self.max_bytes
        if len(self.raw) > limit:
            raise CoverageGap("body_limit")
        if limit == BODY_LIMIT or len(self.raw) <= BODY_LIMIT:
            return parse_request_json(self.raw)
        return parse_request_json(self.raw, max_bytes=limit)

    @cached_property
    def sha256(self) -> str:
        return digest(self.raw)


def extract_request(raw: bytes, *, observation_id: str, capture_source: str,
                    completeness="unknown", content_encoding="identity",
                    capture_point="unknown", protocol="unknown") -> RequestSemantics:
    return _extract_request(_RequestJSON(raw), observation_id=observation_id,
                            capture_source=capture_source, completeness=completeness,
                            content_encoding=content_encoding, capture_point=capture_point,
                            protocol=protocol)


def _extract_request(document: _RequestJSON, *, observation_id: str, capture_source: str,
                     completeness="unknown", content_encoding="identity",
                     capture_point="unknown", protocol="unknown") -> RequestSemantics:
    result = RequestSemantics(observation_id=observation_id, capture_source=capture_source,
        capture_point=capture_point, protocol=protocol, completeness=completeness,
        raw_body_sha256=document.sha256,
        limitations=["user_role_is_not_proof_of_human_input",
                     "context_only_includes_content_present_in_this_request",
                     "request_tool_records_do_not_prove_actual_execution"])
    if completeness != "complete":
        result.limitations.append("request_boundary_not_complete")
    try:
        limit = BODY_LIMIT if document.max_bytes is None else document.max_bytes
        if len(document.raw) > limit:
            raise CoverageGap("body_limit")
        decoded = decode_body(document.raw, content_encoding)
        result.encoding_state = "identity" if content_encoding.strip().lower() in {"", "identity"} else "decoded"
        payload = document if decoded is document.raw else _RequestJSON(decoded, max_bytes=document.max_bytes)
        result.decoded_body_sha256 = payload.sha256
        value = payload.body
        if "input" in value and "messages" in value:
            result.limitations.append("ambiguous_request_structure")
            return result
        base, prefix = value, ""
        if value.get("type") == "response.create":
            base = value.get("response", value)
            if not isinstance(base, dict) or not any(k in base for k in ("input", "instructions")):
                result.limitations.append("unknown_request_structure")
                return result
            if "messages" in base or (base is not value and ("input" in value or "messages" in value)):
                result.limitations.append("ambiguous_request_structure")
                return result
            prefix = "/response" if base is not value else ""
            result.format = "wss_response_create"
        elif isinstance(value.get("model"), str) and "input" in value:
            result.format = "responses"
        elif isinstance(value.get("model"), str) and isinstance(value.get("messages"), list):
            result.format = "chat_completions"
        else:
            result.limitations.append("unknown_request_structure")
            return result

        count = 0

        def add(group, path, data, role="unknown", representation=None, call_id=None, name=None, inspected=True):
            nonlocal count
            count += 1
            if count > MAX_SEMANTIC_FIELDS:
                raise CoverageGap("semantic_field_limit")
            role = role if isinstance(role, str) and role in {"system", "developer", "user", "assistant", "tool", "function"} else "unknown"
            call_id = call_id if isinstance(call_id, str) and call_id else None
            name = name if isinstance(name, str) and name else None
            payload = encoded(data)
            part = SemanticPart(location=path, role=role,
                representation=representation or ("text" if isinstance(data, str) else "json"),
                bytes=len(payload), sha256=digest(payload), inspected=inspected,
                call_id_sha256=digest(call_id.encode()) if call_id else None,
                tool_name_sha256=digest(name.encode()) if name else None,
                value=data, call_id=call_id, tool_name=name)
            getattr(result, group).append(part)
            return part

        def unknown(path, data):
            add("unknown", path, data, representation="opaque", inspected=False)
            result.limitations.append("unknown_semantic_content")

        def content(data, path, role):
            group = "prompt" if role == "user" else "context" if role in ("system", "developer", "assistant") else "unknown"
            if isinstance(data, str):
                add(group, path, data, role, inspected=group != "unknown")
                if group == "unknown":
                    result.limitations.append("unknown_message_role")
            elif isinstance(data, list):
                for i, part in enumerate(data):
                    location = f"{path}/{i}"
                    if isinstance(part, str):
                        content(part, location, role)
                    elif isinstance(part, dict) and part.get("type") in ("text", "input_text", "output_text") and isinstance(part.get("text"), str):
                        content(part["text"], location + "/text", role)
                    elif isinstance(part, dict) and part.get("type") in ("input_file", "file", "input_image", "image_url", "input_audio"):
                        add("attachments", location, part, role, representation="attachment", inspected=False)
                        result.limitations.append("attachment_content_not_inspected")
                    else:
                        unknown(location, part)
            else:
                unknown(path, data)

        decoded_args: dict[str, dict | list] = {}

        def call(item, path):
            function = item.get("function") if isinstance(item.get("function"), dict) else item
            if item.get("type") not in (None, "function", "function_call"):
                unknown(path, item)
                return
            arguments = function.get("arguments")
            representation = "json_string" if isinstance(arguments, str) else "json"
            try:
                arguments = _standard_arguments(item, decoded_args)
                inspected = True
            except ValueError:
                # Keep the original in memory for passive observations only.
                representation = "opaque"
                inspected = False
                result.limitations.append("tool_arguments_not_parsed")
            add("tool_calls", path, arguments, "assistant", representation=representation,
                call_id=item.get("call_id") or item.get("id"), name=function.get("name"), inspected=inspected)

        def output(data, path, role="tool", call_id=None, name=None):
            # Preserve structured tool output. Only inspect top-level content
            # parts; arbitrary nested tool JSON is not a new protocol message.
            inspected = True
            parts = enumerate(data) if isinstance(data, list) else [(None, data)]
            for index, part in parts:
                location = path if index is None else f"{path}/{index}"
                if isinstance(part, dict) and part.get("type") in (
                    "input_file", "file", "input_image", "image_url", "input_audio"):
                    add("attachments", location, part, role, representation="attachment", inspected=False)
                    result.limitations.append("attachment_content_not_inspected")
                    inspected = False
            add("tool_results", path, data, role, call_id=call_id, name=name, inspected=inspected)

        input_key = "messages" if result.format == "chat_completions" else "input"
        if input_key in base:
            items = base[input_key]
            if isinstance(items, str) and input_key == "input":
                content(items, prefix + "/input", "user")
            elif isinstance(items, list):
                for i, item in enumerate(items):
                    path = f"{prefix}/{input_key}/{i}"
                    if not isinstance(item, dict):
                        unknown(path, item)
                        continue
                    typ, role = item.get("type"), item.get("role")
                    if typ == "function_call":
                        call(item, path)
                    elif typ == "function_call_output":
                        if "output" not in item:
                            unknown(path, item)
                        else:
                            output(item["output"], path + "/output", call_id=item.get("call_id"))
                    elif typ not in (None, "message"):
                        unknown(path, item)
                    elif role in ("tool", "function"):
                        if "content" in item:
                            output(item["content"], path + "/content", role,
                                call_id=item.get("tool_call_id"), name=item.get("name"))
                        else:
                            unknown(path, item)
                    else:
                        if "content" in item and item["content"] is not None:
                            content(item["content"], path + "/content", role)
                        calls = item.get("tool_calls", [])
                        if isinstance(calls, list):
                            for n, tool in enumerate(calls):
                                if isinstance(tool, dict):
                                    call(tool, f"{path}/tool_calls/{n}")
                                else:
                                    unknown(f"{path}/tool_calls/{n}", tool)
                        else:
                            unknown(path + "/tool_calls", calls)
                        if "function_call" in item:
                            if isinstance(item["function_call"], dict):
                                call(item["function_call"], path + "/function_call")
                            else:
                                unknown(path + "/function_call", item["function_call"])
                        if not any(k in item for k in ("content", "tool_calls", "function_call")):
                            unknown(path, item)
            else:
                unknown(prefix + "/" + input_key, items)
        if "instructions" in base:
            content(base["instructions"], prefix + "/instructions", "system")
        if "tools" in base:
            add("tool_definitions", prefix + "/tools", base["tools"])
        if "functions" in base:
            add("tool_definitions", prefix + "/functions", base["functions"])

        # Explicit identifiers only. Never match results to calls by name/order/time.
        for output in result.tool_results:
            matches = [c for c in result.tool_calls if output.call_id and c.call_id == output.call_id]
            outputs = [r for r in result.tool_results if output.call_id and r.call_id == output.call_id]
            if len(matches) == len(outputs) == 1:
                result.tool_links.append(ToolLink(call_location=matches[0].location, result_location=output.location))
            else:
                result.limitations.append("tool_result_call_unresolved")
        if not any(getattr(result, g) for g in ("prompt", "context", "tool_calls", "tool_results")):
            result.limitations.append("no_supported_runtime_content")
        incomplete = (completeness != "complete" or result.unknown or result.attachments
                      or any(not p.inspected for p in result.tool_calls)
                      or "no_supported_runtime_content" in result.limitations)
        result.status = "partial" if incomplete else "extracted"
    except (ValueError, TypeError, UnicodeError, RecursionError, zlib.error):
        # Clear partial values after failure; exceptions must not export payloads.
        for group in GROUPS:
            getattr(result, group).clear()
        result.tool_links.clear()
        result.status = "failed"
        result.limitations.append("semantic_decode_or_parse_failed")
    result.limitations = sorted(set(result.limitations))
    return result


def from_unified(unified, raw, content_encoding="identity"):
    """Keep the existing v1 record unchanged and link an additive result to it."""
    result = extract_request(raw, observation_id=unified.observation_id,
        capture_source=unified.capture_source, completeness=unified.completeness,
        content_encoding=content_encoding, capture_point=unified.capture_point,
        protocol=unified.application_protocol)
    if (result.raw_body_sha256 != unified.raw_payload_sha256 or len(raw) != unified.raw_payload_bytes
            or (unified.decoded_payload_sha256 is not None
                and result.decoded_body_sha256 != unified.decoded_payload_sha256)):
        for group in GROUPS:
            getattr(result, group).clear()
        result.tool_links.clear()
        result.status = "failed"
        result.limitations.append("unified_body_identity_mismatch")
    return result
