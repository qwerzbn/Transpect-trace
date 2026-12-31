"""Session state and ownership of completed, auditable denials.

Item verdicts, exact-body retries and permission to replace older denied
content have independent keys and lifetimes. A reused finding alone never
authorizes modifying history.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, replace
import hashlib
import json
import re
import threading
import time

from transpect_trace.observe.semantics import _RequestJSON
from .collection import CollectedItem
from .content_dlp import DLPVerdict
from .decision_policy import PolicyDecision
from .redact import RedactionProof
from .wire_items import WireRequest, item_identity

DUPLICATE_WINDOW_SECONDS = 10.0
_MAX_RETRIES = 256
_MAX_RETRY_SPANS = 256
_MAX_RETRY_RULE_CHARS = 4096


def _content_position(location: str) -> tuple[int, int] | None:
    parts = location.split("/")
    if len(parts) < 3 or not parts[2].isdigit():
        return None
    if parts[1] == "messages":
        content = int(parts[4]) if len(parts) > 4 and parts[3] == "content" and parts[4].isdigit() else -1
        return int(parts[2]), content
    if parts[1] == "contents":
        part = int(parts[4]) if len(parts) > 4 and parts[3] == "parts" and parts[4].isdigit() else -1
        return int(parts[2]), part
    return None


_CODEX_INPUT_POSITION = re.compile(
    r"(?:/response)?/input/(\d+)/(?:content(?:/\d+(?:/text)?)?|output)$"
)
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _codex_input_position(location: str) -> tuple[int, int] | None:
    # All text parts of one message share the same ordering position. A benign
    # sibling part never establishes a subsequent user message.
    match = _CODEX_INPUT_POSITION.fullmatch(location)
    return (int(match[1]), -1) if match else None


def _wss_message_anchors(body: dict) -> tuple[dict[int, bytes], set[int], int]:
    """Stable Codex message IDs let a denied delta be found after its input index moves.

    Bind the whole user message (including ID, role, all keys and part order).
    An ID repeated anywhere in the request is ambiguous, even across roles.
    """
    entries = body.get("response", body).get("input")
    if not isinstance(entries, list):
        return {}, set(), 0
    ids = Counter(x["id"] for x in entries if isinstance(x, dict) and isinstance(x.get("id"), str))
    anchors, ambiguous = {}, set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or entry.get("type") != "message" or entry.get("role") != "user":
            continue
        ident = entry.get("id")
        if not isinstance(ident, str) or not ident.startswith("msg_") or not _UUID.fullmatch(ident[4:]):
            continue
        if ids[ident] != 1:
            ambiguous.add(index)
        else:
            encoded = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
            anchors[index] = hashlib.sha256(encoded).digest()
    return anchors, ambiguous, len(entries)


@dataclass(frozen=True)
class CachedItem:
    archive_record_id: str
    content_hmac: str
    actionable: str
    first_request_id: str
    first_location: str
    # Evidence is metadata only. Cross-item decisions are recomputed for each
    # new request because the surrounding record can change.
    verdict: DLPVerdict | None = None
    high_confidence: bool = False


@dataclass(frozen=True)
class HistoryDenial:
    """An audited content denial, bound to a session, policy and item by its key."""

    request_id: str
    location: str
    boundary: tuple[int, int]
    turn_id: str | None
    exact_only: bool = False


@dataclass(frozen=True, slots=True)
class _Retry:
    action: str
    request_id: str
    created: float
    proof: RedactionProof | None


class SessionItemCache:
    """Item decisions, exact retries and historical denials have separate lifetimes."""

    def __init__(self, max_items: int = 65_536, max_sessions: int = 64):
        self.max_items, self.max_sessions = max_items, max_sessions
        self._items: OrderedDict[str, OrderedDict[bytes, CachedItem]] = OrderedDict()
        self._denials: dict[str, OrderedDict[bytes, HistoryDenial]] = {}
        self._bodies: OrderedDict[tuple[str, str], _Retry] = OrderedDict()
        self._lock = threading.Lock()

    def _session(self, session: str) -> OrderedDict[bytes, CachedItem]:
        items = self._items.setdefault(session, OrderedDict())
        self._items.move_to_end(session)
        while len(self._items) > self.max_sessions:
            evicted, _ = self._items.popitem(last=False)
            for key in [key for key in self._bodies if key[0] == evicted]:
                del self._bodies[key]
            self._denials.pop(evicted, None)
        return items

    def get(self, session: str, key: bytes) -> CachedItem | None:
        with self._lock:
            items = self._session(session)
            if key in items:
                items.move_to_end(key)
            return items.get(key)

    def put(self, session: str, key: bytes, item: CachedItem) -> None:
        with self._lock:
            items = self._session(session)
            items[key] = item
            items.move_to_end(key)
            while len(items) > self.max_items:
                items.popitem(last=False)

    def prior_denial(self, session: str, key: bytes) -> HistoryDenial | None:
        with self._lock:
            denied = self._denials.get(session)
            if not denied or key not in denied:
                return None
            denied.move_to_end(key)
            return denied[key]

    def record_denials(self, session: str, entries: dict[bytes, HistoryDenial]) -> None:
        if not entries:
            return
        with self._lock:
            self._session(session)
            denied = self._denials.setdefault(session, OrderedDict())
            for key, entry in entries.items():
                # Replays cannot move the original turn boundary.
                denied.setdefault(key, entry)
                denied.move_to_end(key)
            while len(denied) > self.max_items:
                denied.popitem(last=False)

    def _expire_retries(self, now: float) -> None:
        # Insertion order is global. A retry hit never extends the deadline.
        while self._bodies and now - next(iter(self._bodies.values())).created >= DUPLICATE_WINDOW_SECONDS:
            self._bodies.popitem(last=False)

    def recent_body(self, session: str, sha256: str, *,
                    raw: bytes | None = None) -> tuple[str, str, str | None] | None:
        """Replay from the current request only, or fall back to complete inspection."""
        key = session, sha256
        with self._lock:
            self._expire_retries(time.monotonic())
            seen = self._bodies.get(key)
            if seen is None:
                return None
            if seen.proof is None:
                return seen.action, seen.request_id, None
        # Rebuilding a large request must not hold the lock for other sessions.
        try:
            cleaned = seen.proof.restore(raw) if raw is not None else None
        except (ValueError, TypeError, OverflowError):
            cleaned = None
        with self._lock:
            self._expire_retries(time.monotonic())
            if self._bodies.get(key) is not seen:
                return None
            if cleaned is None:
                del self._bodies[key]
                return None
            return seen.action, seen.request_id, cleaned

    def remember_body(self, session: str, sha256: str, action: str, request_id: str,
                      redacted_payload: str | None = None, *, proof: RedactionProof | None = None) -> None:
        with self._lock:
            self._session(session)
            now = time.monotonic()
            self._expire_retries(now)
            key = session, sha256
            self._bodies.pop(key, None)
            # Never downgrade an uncacheable replacement to a plain ALLOW.
            if (redacted_payload is None) != (proof is None):
                return
            if proof and (not 0 < len(proof.spans) <= _MAX_RETRY_SPANS or
                          sum(len(rule) for _, _, rules in proof.spans
                              for rule in rules) > _MAX_RETRY_RULE_CHARS):
                return
            self._bodies[key] = _Retry(action, request_id, now, proof)
            while len(self._bodies) > _MAX_RETRIES:
                self._bodies.popitem(last=False)


@dataclass(frozen=True)
class ItemBinding:
    """Cache identity and original history position, independent of detection."""

    key: bytes
    position: tuple[int, int] | None
    ambiguous: bool = False
    delta_key: bytes | None = None


@dataclass(frozen=True, slots=True)
class _PendingDenial:
    binding: ItemBinding
    item: CollectedItem
    paired_path: bool
    high_confidence: bool


class RequestHistory:
    """Track blocked locations and later safe turns for one request only."""

    def __init__(self, cache: SessionItemCache, session: str, wire: WireRequest | None,
                 raw: bytes | _RequestJSON, protocol: str, *, claude: bool, codex: bool):
        self.cache, self.session = cache, session
        document = raw if isinstance(raw, _RequestJSON) else _RequestJSON(raw)
        if wire and wire.body_sha256 != document.sha256:
            raise ValueError("request history does not match the parsed body")
        self.codex = bool(codex and wire and (protocol, wire.format) in (
            ("http", "responses"), ("wss", "wss_response_create")))
        self.claude = bool(
            claude and wire and protocol == "http"
            and wire.format in ("anthropic_messages", "chat_completions", "gemini_generate_content")
        )
        self._incremental = bool(wire and wire.incremental)
        self._locate = _codex_input_position if self.codex else _content_position
        ids = wire.correlation if wire else {}
        valid_ids = self.codex and all(_UUID.fullmatch(ids.get(key) or "")
                                      for key in ("thread_id", "turn_id"))
        self._thread_id = ids["thread_id"] if valid_ids else None
        self._turn_id = ids["turn_id"] if valid_ids else None
        self.enabled = self.claude or bool(valid_ids)
        self._anchors, self._ambiguous, self._input_count = (
            _wss_message_anchors(document.body)
            if valid_ids and wire.format == "wss_response_create"
            else ({}, set(), 0)
        )
        self.blocked: list[tuple[CollectedItem, tuple[str, ...]]] = []
        self._last_boundary: tuple[int, int] | None = None
        self._last_safe_user: tuple[int, int] | None = None
        self._fresh = False
        self._last_user: tuple[int, int] | None = None
        self._pending: list[_PendingDenial] = []

    def _item_key(self, item: CollectedItem) -> bytes:
        # Repeating a secret at a different position is a new submission.
        # The same payload may also have a different text projection or be
        # presented as a file, which requires its own inspection.
        digest = hashlib.sha256(item_identity(item))
        digest.update(hashlib.sha256(item.inspect_text.encode("utf-8", "surrogatepass")).digest())
        digest.update(json.dumps([self._thread_id, item.location, item.role, item.file_name,
                                  item.findings, item.inspectable], separators=(",", ":")).encode())
        return digest.digest()

    def bind(self, item: CollectedItem) -> ItemBinding:
        key = self._item_key(item)
        position = self._locate(item.location)
        ambiguous = bool(position and position[0] in self._ambiguous)
        anchor = self._anchors.get(position[0]) if position and item.category == "user_prompt" else None
        delta_key = None
        if anchor is not None:
            key = hashlib.sha256(key + anchor).digest()
            suffix = item.location[_CODEX_INPUT_POSITION.fullmatch(item.location).end(1):]
            if not self._incremental or self._input_count == 1:
                delta_key = hashlib.sha256(b"wss-denied-delta\0" + self._thread_id.encode("ascii")
                                           + anchor + suffix.encode("ascii") + item_identity(item)).digest()
        if self.codex and self._incremental:
            key = hashlib.sha256(b"incremental\0" + key).digest()
        return ItemBinding(key, position, ambiguous, delta_key)

    def _trimmed_key(self, item: CollectedItem) -> bytes | None:
        if self.claude and item.category in ("user_prompt", "tool_output"):
            trimmed = item.payload.rstrip(b" \t\r\n")
            if trimmed != item.payload:
                return self._item_key(replace(item, payload=trimmed,
                                              inspect_text=item.inspect_text.rstrip(" \t\r\n")))
        return None

    def _proof(self, item: CollectedItem, binding: ItemBinding) -> HistoryDenial | None:
        proof = self.cache.prior_denial(self.session, binding.key)
        if proof is None and binding.delta_key is not None:
            delta = self.cache.prior_denial(self.session, binding.delta_key)
            if delta is not None:
                proof = replace(delta, location=item.location, boundary=binding.position)
        if proof is None and (trimmed := self._trimmed_key(item)) is not None:
            proof = self.cache.prior_denial(self.session, trimmed)
            if proof and proof.exact_only:
                return None
        if (proof is not None and proof.location == item.location
                and (not self.codex or (proof.turn_id and proof.turn_id != self._turn_id))):
            return proof
        return None

    def note(self, item: CollectedItem, binding: ItemBinding, action: str, *,
             policy: PolicyDecision | None, findings: tuple | None,
             repeated: bool, correlated: bool) -> None:
        """Accumulate request-local evidence. Commit only after the mandatory audit."""
        position = binding.position
        if item.category == "user_prompt" and position is not None:
            self._last_user = max(position, self._last_user or position)
            if action == "ALLOW":
                self._last_safe_user = max(position, self._last_safe_user or position)
        if action == "ALLOW":
            return
        rules = tuple(rule for _, rule, _ in findings) if findings is not None else ("SENSITIVE",)
        self.blocked.append((item, rules))
        if repeated or correlated or binding.ambiguous or position is None or not self.enabled:
            # A record-level finding cannot become an individual denial.
            self._fresh = True
            return
        if policy is not None and not policy.inspection_failure:
            paired_path = (self.claude and item.category == "tool_call_args"
                           and any(cat == "SENSITIVE_PATH" for cat, _, _ in findings or ()))
            if paired_path or (policy.history_eligible and action == "BLOCK"
                               and item.category in ("user_prompt", "tool_output")):
                # Medium-strength context rules must match the original
                # bytes even where Claude normally trims trailing whitespace.
                self._pending.append(_PendingDenial(binding, item, paired_path, policy.high_confidence))
        proof = None if self._incremental else self._proof(item, binding)
        if proof is None:
            self._fresh = True
        else:
            self._last_boundary = max(proof.boundary, self._last_boundary or proof.boundary)

    @property
    def recoverable(self) -> bool:
        return (not self._fresh and self._last_boundary is not None
                and self._last_safe_user is not None and self._last_safe_user > self._last_boundary)

    def commit_denials(self, request_id: str, items: list[CollectedItem]) -> None:
        """Remember only individually confirmed denials and uniquely paired tool paths."""
        # A context-only match is evidence for that exact output alone. It
        # cannot authorize removing an independently denied tool argument.
        blocked_calls = {p.item.call_id for p in self._pending
                         if p.high_confidence and p.item.category == "tool_output" and p.item.call_id}
        call_counts = Counter(item.call_id for item in items if item.category == "tool_call_args")
        entries: dict[bytes, HistoryDenial] = {}
        for pending in self._pending:
            binding, item = pending.binding, pending.item
            if pending.paired_path and (item.call_id not in blocked_calls or call_counts[item.call_id] != 1):
                continue
            boundary = max(binding.position, self._last_user or binding.position)
            proof = HistoryDenial(request_id, item.location, boundary, self._turn_id,
                                  exact_only=not pending.high_confidence)
            entries[binding.key] = proof
            if self._incremental and binding.delta_key is not None:
                entries[binding.delta_key] = proof
            if not proof.exact_only and (trimmed := self._trimmed_key(item)) is not None:
                entries[trimmed] = proof
        self.cache.record_denials(self.session, entries)
