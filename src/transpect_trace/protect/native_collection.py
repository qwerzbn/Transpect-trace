"""Route N collection: archive and decide each new content item of a model request.

The native guard hands the policy service the complete serialized request
(`transpect.guard.request/1.0`). Codex resends the whole context every turn
(`store=false`), and the guard calls the HTTP gate twice per body about 55 ms
apart, so this collector works on items, not bodies: an item already archived
in this guard session reuses its decision, and only new items are inspected
and recorded. In the ordinary mode they are also archived separately. In the
shared-request mode one durable full-body snapshot backs every item record.
A request is released only if every item is.

Required inspection failures block even in gate observation mode. The
independent optional semantic observer has no authority over these decisions.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path
import re
import time
import uuid
from types import SimpleNamespace

from transpect_trace.guard.policy import GuardDecision, GuardRequest
from transpect_trace.observe.semantics import _RequestJSON, parse_json_bytes
from .archive import ArchiveReceipt, EncryptedRequestArchive
from .codex_hook_gate import MODES, CodexHookGate, GateConfig, leaves
from .collection import (CollectedItem, CollectionWriter, build_record, data_urls,
                         normalize_match_text, supersede)
from .content_dlp import DLPVerdict, inspect_safely
from .decision_policy import PolicyDecision, route_decision
from .record_evidence import correlate_records
from .request_budget import (DEADLINE as _DEADLINE, INSPECTION_SECONDS, REQUEST_SECONDS,
                             clamp_deadline, current_budget, request_scope)
from .redact import RedactionProof, _redact_request
from .session_state import CachedItem, ItemBinding, RequestHistory, SessionItemCache
from .wire_items import WireRequest, _parse_wire_request, data_url_item, metadata_view

# guard/pipe.py blocks a model request whose decision takes longer than this.
DECISION_DEADLINE_SECONDS = REQUEST_SECONDS
# Decided past this, the collector blocks itself, leaving time to write the rows.
_DECISION_BUDGET_SECONDS = INSPECTION_SECONDS
_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
_NOT_INSPECTED = DLPVerdict("ALLOW", "NOT_INSPECTED")
_PARSE_FAILED = ("INSPECTION_ERROR", "WIRE_PARSE_FAILED", 1.0)
_POLICY_CHANGED = "POLICY_CHANGED_DURING_INSPECTION"
_SENSITIVE = "SENSITIVE_OR_AMBIGUOUS_CONTENT"
_RECHECK_FAILED = "REDACTION_RECHECK_FAILED"


@dataclass
class CollectionResult:
    action: str                 # ALLOW | REVIEW | BLOCK
    reason: str
    records: list[dict]
    envelope: dict
    # Cleaned body for a recovered historical denial or legacy redact mode.
    redacted_payload: str | None = None
    # Per-stage latency breakdown (ms) and window cache counts for diagnostics.
    timings: dict[str, float | int | str] = field(default_factory=dict)
    # Internal request-pinned namespace, also used if the pipe supersedes a result.
    cache_session: str | None = field(default=None, repr=False)


@dataclass
class _Decided:
    item: CollectedItem
    receipt: ArchiveReceipt
    content_hmac: str
    match_hmac: str | None
    verdict: DLPVerdict | None
    findings: tuple
    policy: PolicyDecision
    elapsed_ms: float
    observation: tuple[str, int, str] | None = None

    @property
    def actionable(self) -> str:
        return self.policy.action

    @property
    def inspection_failure(self) -> str | None:
        return self.policy.inspection_failure


class NativeRequestCollector:
    def __init__(self, gate: CodexHookGate, writer: CollectionWriter, *,
                 archive_full_body: bool = False, cache: SessionItemCache | None = None,
                 capture_only: bool = False, shared_request_archive: bool = False,
                 allowed_formats: frozenset[str] | None = None,
                 redact_on_block: bool = False,
                 scrub_denied_history: bool = False,
                 scrub_codex_denied_history: bool = False):
        self.gate, self.writer = gate, writer
        self.archive_full_body = archive_full_body
        self.capture_only = capture_only
        self.shared_request_archive = shared_request_archive
        self.allowed_formats = allowed_formats
        self.redact_on_block = redact_on_block
        self.scrub_denied_history = scrub_denied_history
        self.scrub_codex_denied_history = scrub_codex_denied_history
        if scrub_codex_denied_history and (redact_on_block or capture_only or gate.config.mode != "enforce"):
            raise ValueError("Codex history recovery requires enforce mode and direct denial")
        self.cache = cache or SessionItemCache()

    @property
    def policy_version(self) -> str:
        return f"native-collection/1:{self.gate._policy_version}"[:127]

    def collect(self, request: GuardRequest) -> CollectionResult:
        started = time.monotonic()
        began = time.perf_counter()
        # A lone surrogate must not escape the fail-closed path below: kept as
        # bytes, it makes the body invalid UTF-8, so parsing fails and it blocks.
        raw = request.payload_utf8.encode("utf-8", "surrogatepass")
        document = _RequestJSON(raw)
        try:
            if self.capture_only:
                return self._collect(request, document, began)
            with request_scope(started=started, inspection_seconds=_DECISION_BUDGET_SECONDS):
                return self._collect(request, document, began)
        except Exception as error:  # fail closed
            return CollectionResult("BLOCK", f"COLLECTION_FAILED_{type(error).__name__}", [], {
                "request_id": request.request_id, "guard_session_id": request.guard_session_id,
                "request_sha256": document.sha256, "content_bytes": len(raw),
                "elapsed_ms": round((time.perf_counter() - began) * 1000, 3)})

    def _expired(self, began: float, deadline: float | None) -> bool:
        return not self.capture_only and (
            time.perf_counter() - began >= _DECISION_BUDGET_SECONDS
            or (deadline is not None and time.monotonic() >= deadline)
        )

    def _record_audit_timeout(self, records: list[dict], envelope: dict,
                              began: float) -> tuple[list[dict], dict]:
        """Correct any tentative allow recorded by a write that finished too late."""
        denied = supersede(records, _DEADLINE)
        if denied:
            self.writer.write(denied)
        envelope = {**envelope, "route_decision": "deny", "released_by_route": False,
                    "elapsed_ms": round((time.perf_counter() - began) * 1000, 3),
                    "extra": {**envelope.get("extra", {}), "deadline_exceeded": True,
                              "retryable": True, "superseded_reason": _DEADLINE}}
        return [*records, *denied], envelope

    def _collect(self, request: GuardRequest, document: _RequestJSON, began: float) -> CollectionResult:
        raw, sha = document.raw, document.sha256
        session = request.guard_session_id
        ids = {"guard_session_id": session, "request_id": request.request_id,
               "request_sha256": sha}
        budget = None if self.capture_only else current_budget()
        deadline = clamp_deadline(None) if budget else None
        archive, engine = self.gate._prepare()
        observing = getattr(getattr(engine, "semantic_runtime", None), "mode", None) == "observe"
        try:
            if self._expired(began, deadline):
                raise TimeoutError
            semantic_snapshot_id = engine.decision_snapshot()
        except Exception as error:
            reason = _DEADLINE if isinstance(error, TimeoutError) else "INSPECTION_FAILED"
            envelope = self._envelope(request, raw, archive, None, ids, "BLOCK", began,
                                      {"inspection_failure": reason, "retryable": True,
                                       "deadline_exceeded": reason == _DEADLINE},
                                      fail_closed=True)
            self.writer.write([envelope])
            return CollectionResult("BLOCK", reason, [envelope], envelope)
        policy_cache_version = self.gate.cache_policy_version(semantic_snapshot_id)
        # A shared cache must not transfer a replay or decision from a
        # capture-only route, a different protocol, or a different policy.
        scope = (request.protocol, self.capture_only, self.redact_on_block, self.scrub_denied_history,
                 self.scrub_codex_denied_history,
                 sorted(self.allowed_formats) if self.allowed_formats is not None else None)
        cache_session = f"{session}:policy:{policy_cache_version}:{json.dumps(scope)}"
        t_arch_start = time.perf_counter()
        # One flushed snapshot is sufficient to recover every parsed item by
        # location and keyed digest. It also bounds durable writes for long
        # desktop contexts with hundreds of items.
        body_receipt = None
        if self.shared_request_archive:
            body_receipt = (budget.archive_model(archive, raw) if budget
                            else archive.save("model_request", raw))
        archive_ms = (time.perf_counter() - t_arch_start) * 1000
        if self._expired(began, deadline):
            envelope = self._envelope(request, raw, archive, body_receipt, ids, "BLOCK", began,
                                      {"inspection_failure": _DEADLINE, "retryable": True,
                                       "deadline_exceeded": True}, fail_closed=True)
            self.writer.write([envelope])
            return CollectionResult("BLOCK", _DEADLINE, [envelope], envelope)
        if request.completeness != "complete":
            # A partial capture must not inherit a cached allow for identical
            # bytes, nor seed the cache for a later complete capture.
            receipt = body_receipt
            if receipt is None and self.archive_full_body:
                t_a = time.perf_counter()
                receipt = archive.save("model_request", raw)
                archive_ms += (time.perf_counter() - t_a) * 1000
            envelope = self._envelope(
                request, raw, archive, receipt, {**ids, "first_request_id": request.request_id},
                "BLOCK", began,
                {"capture_completeness": request.completeness,
                 "limitations": ["capture_incomplete"]},
                fail_closed=True,
            )
            t_w = time.perf_counter()
            self.writer.write([envelope])
            return CollectionResult(
                "BLOCK", "INCOMPLETE_CONTENT", [envelope], envelope,
                timings={"archive_ms": round(archive_ms, 3),
                         "audit_write_ms": round((time.perf_counter() - t_w) * 1000, 3)},
            )
        body_key = f"{request.protocol}:{sha}"
        seen = self.cache.recent_body(cache_session, body_key, raw=raw)
        if (seen is not None
                and self.gate.cache_policy_version(semantic_snapshot_id) == policy_cache_version):
            action, first, cached_redacted = seen
            receipt = body_receipt
            if receipt is None and self.capture_only and self.archive_full_body:
                t_a = time.perf_counter()
                receipt = archive.save("model_request", raw)
                archive_ms += (time.perf_counter() - t_a) * 1000
            extra = {"duplicate_invocation": True}
            if observing:
                extra["semantic_reused_request"] = True
            duplicate_reason = "DUPLICATE_INVOCATION"
            duplicate_late = self._expired(began, deadline)
            if (not duplicate_late and cached_redacted is not None and not self.redact_on_block
                    and (self.scrub_codex_denied_history or self.scrub_denied_history)):
                # A duplicate still authorizes only the cleaned body. Preserve
                # the forwarding proof and policy reason on this attempt.
                extra.update(history_scrubbed=True,
                             forwarded_body_hmac=archive.keyed_digest(cached_redacted.encode("utf-8")))
                duplicate_reason = "HISTORICAL_BLOCK_SCRUBBED"
            if duplicate_late:
                action, duplicate_reason, cached_redacted = "BLOCK", _DEADLINE, None
                extra["deadline_exceeded"] = True
            envelope = self._envelope(request, raw, archive, receipt, {**ids, "first_request_id": first},
                                      action, began, extra, late=duplicate_late)
            t_w = time.perf_counter()
            self.writer.write([envelope])
            records = [envelope]
            if not duplicate_late and self._expired(began, deadline):
                action, duplicate_reason, cached_redacted = "BLOCK", _DEADLINE, None
                records, envelope = self._record_audit_timeout(records, envelope, began)
            return CollectionResult(
                action, duplicate_reason, records, envelope, cached_redacted,
                timings={"archive_ms": round(archive_ms, 3),
                         "audit_write_ms": round((time.perf_counter() - t_w) * 1000, 3)},
                cache_session=cache_session,
            )

        t_parse = time.perf_counter()
        wire, items, failed = self._request_items(document, request.protocol)
        parse_ms = (time.perf_counter() - t_parse) * 1000
        if self.allowed_formats is not None and (wire is None or wire.format not in self.allowed_formats):
            wire, items, failed = (None, [CollectedItem("unknown", "/", raw, "", None,
                                                       inspectable=False)], True)
        correlation = {**ids, **(wire.correlation if wire else {}),
                       "first_request_id": request.request_id}
        history = RequestHistory(self.cache, cache_session, wire, document, request.protocol,
                                 claude=self.scrub_denied_history, codex=self.scrub_codex_denied_history)
        decided: dict[bytes, _Decided] = {}
        inspected: list[tuple[ItemBinding, _Decided | CachedItem, bool]] = []
        # A detector invocation is independent of its position. Audit, tool
        # policy, record correlation and history proofs remain per occurrence.
        memo: dict[tuple, DLPVerdict] = {}
        failure = "WIRE_PARSE_FAILED" if failed else None
        cached = reused = 0
        cache_lookup_ms = 0.0
        inspect_ms = 0.0
        window_cache_hits = 0
        window_cache_misses = 0
        semantic_ms = 0.0
        observation = ({"observation_id": uuid.uuid4().hex, "queued": 0, "dropped": 0,
                        "reused": 0, "not_submitted": 0} if observing else None)
        for index, item in enumerate(items):
            if self._expired(began, deadline):
                failure = _DEADLINE
                break
            t_lk = time.perf_counter()
            binding = history.bind(item)
            key = binding.key
            same_body = decided.get(key)
            hit = same_body or self.cache.get(cache_session, key)
            cache_lookup_ms += (time.perf_counter() - t_lk) * 1000
            if hit is None:
                item_timings: dict[str, float | int | str] = {}
                if observation:
                    item_timings.update(observation_id=observation["observation_id"], item_index=index)
                hit, item_arch_ms, item_insp_ms = self._decide(
                    item, archive, failed, body_receipt,
                    deadline=deadline, semantic_snapshot_id=semantic_snapshot_id,
                    timings=item_timings, memo=memo,
                )
                decided[key] = hit
                reused += int(item_timings.get("verdict_reused", 0))
                archive_ms += item_arch_ms
                inspect_ms += item_insp_ms
                window_cache_hits += int(item_timings.get("window_cache_hits", 0))
                window_cache_misses += int(item_timings.get("window_cache_misses", 0))
                semantic_ms += float(item_timings.get("semantic_ms", 0.0))
                if observation:
                    status = item_timings.get("semantic_status")
                    if item_timings.get("verdict_reused"):
                        status = "reused"
                    elif status not in ("queued", "dropped"):
                        status = "not_submitted"
                    observation[status] += 1
                    hit.observation = observation["observation_id"], index, status
                if hit.inspection_failure:
                    failure = failure or hit.inspection_failure
            else:
                cached += 1
                if observation:
                    observation["reused"] += 1
            inspected.append((binding, hit, same_body is not None))

        # Re-evaluate membership even on cache hits. Neither an upgraded action
        # nor a history proof for a standalone item can be inferred from a peer.
        upgrades = ({} if failure else correlate_records(
            items, [hit.verdict for _, hit, _ in inspected], self.gate))
        action = "ALLOW"
        for index, (binding, hit, repeated) in enumerate(inspected):
            item = items[index]
            effective = max(hit.actionable, upgrades.get(index, "ALLOW"), key=_RANK.__getitem__)
            action = max(action, effective, key=_RANK.__getitem__)
            is_new = isinstance(hit, _Decided)
            history.note(
                item, binding, effective,
                policy=hit.policy if is_new and hit.verdict is not None else None,
                findings=hit.findings if is_new else None,
                repeated=repeated, correlated=effective != hit.actionable,
            )

        if failure:
            action = "BLOCK"
        reason = failure or ("REQUIRED_CHECKS_COMPLETE" if action == "ALLOW" else _SENSITIVE)
        late = failure == _DEADLINE or self._expired(began, deadline)
        if late:
            action, reason = "BLOCK", _DEADLINE
        # A denied turn must never reach the model. On a later, safe user turn,
        # old blocked items may be replaced in that new request's history. A
        # fresh non-ALLOW item still denies the entire request.
        history_recovery = not self.redact_on_block and history.recoverable
        legacy_redaction = self.redact_on_block and action == "BLOCK" and request.protocol == "http"
        redacted_payload: str | None = None
        proofs: list[RedactionProof] = []
        t_hist = time.perf_counter()
        if not failure and not late and (history_recovery or legacy_redaction):
            targets = ([(item, ("SENSITIVE",)) for item, _ in history.blocked]
                       if history_recovery else history.blocked)
            redacted_payload, failure = self._checked_replacement(
                document, request.protocol, targets, archive, body_receipt, codex=history.codex,
                deadline=deadline, semantic_snapshot_id=semantic_snapshot_id, proofs=proofs,
            )
            if failure:
                action, reason = "BLOCK", failure
            elif history_recovery:
                action, reason = "ALLOW", "HISTORICAL_BLOCK_SCRUBBED"
            if failure == _DEADLINE or self._expired(began, deadline):
                late, action, reason, redacted_payload = True, "BLOCK", _DEADLINE, None
        history_recovery_ms = (time.perf_counter() - t_hist) * 1000
        policy_changed = self.gate.cache_policy_version(semantic_snapshot_id) != policy_cache_version
        if policy_changed:
            # A configuration change cannot publish mixed-policy evidence under
            # the old request namespace. Snapshot publication alone is safe:
            # this comparison deliberately uses the already pinned snapshot.
            action, reason, redacted_payload = "BLOCK", _POLICY_CHANGED, None
        fail_closed = bool(failure or policy_changed)
        records = [self._record(request, result, correlation, action, fail_closed=late or fail_closed)
                   for result in decided.values()]
        if body_receipt is None and self.archive_full_body:
            t_a = time.perf_counter()
            body_receipt = archive.save("model_request", raw)
            archive_ms += (time.perf_counter() - t_a) * 1000
        extra = {"items_total": len(items), "items_new": len(decided), "items_cached": cached,
                 "verdicts_reused": reused,
                 "history_scrubbed": bool(history_recovery and redacted_payload is not None),
                 "incremental": bool(wire and wire.incremental),
                 "format": wire.format if wire else "unparsed",
                 "limitations": (wire.limitations if wire else ["wire_parse_failed"])[:64],
                 "parse_ms": round(parse_ms, 3),
                 "archive_ms": round(archive_ms, 3),
                 "cache_lookup_ms": round(cache_lookup_ms, 3),
                 "inspect_ms": round(inspect_ms, 3),
                 "history_recovery_ms": round(history_recovery_ms, 3),
                 "window_cache_hits": window_cache_hits,
                 "window_cache_misses": window_cache_misses,
                 **({"semantic_ms": round(semantic_ms, 3)} if semantic_ms > 0 else {}),
                 **({"semantic_snapshot_id": semantic_snapshot_id} if semantic_snapshot_id else {}),
                 **({"deadline_exceeded": True} if late else {})}
        if observation:
            observation["not_submitted"] += len(items) - len(inspected)
            extra["observation_id"] = observation["observation_id"]
            for key in ("queued", "dropped", "reused", "not_submitted"):
                extra["semantic_" + key] = observation[key]
        if upgrades:
            extra.update(record_rule="PII_SAME_RECORD", record_item_count=len(upgrades),
                         record_item_indices=sorted(upgrades)[:64])
        if failure:
            extra["inspection_failure"] = failure
            extra["items_unchecked"] = len(items) - len(inspected)
        if failure or late:
            extra["retryable"] = reason in (_DEADLINE, "INSPECTION_FAILED")
        if history_recovery and redacted_payload is not None:
            extra["forwarded_body_hmac"] = archive.keyed_digest(redacted_payload.encode("utf-8"))
            extra["history_replacement_count"] = len(history.blocked)
        envelope = self._envelope(request, raw, archive, body_receipt, correlation, action,
                                  began, extra, late, fail_closed=fail_closed)
        records.append(envelope)
        t_write = time.perf_counter()
        self.writer.write(records)
        audit_write_ms = (time.perf_counter() - t_write) * 1000
        audit_late = not late and self._expired(began, deadline)
        if audit_late:
            late, action, reason, redacted_payload = True, "BLOCK", _DEADLINE, None
            records, envelope = self._record_audit_timeout(records, envelope, began)
        # Publish only after all mandatory inspections, replacement checks and
        # the audit completed. A rejected attempt is not necessarily a policy denial.
        def publish():
            if (action == "BLOCK" and reason == _SENSITIVE and redacted_payload is None
                    and not self.capture_only and self.gate.config.mode == "enforce"
                    and history.enabled):
                history.commit_denials(request.request_id, items)
            for key, result in decided.items():
                # A tool argument may precede its result by one request. Keep
                # checking denied paths until a paired output can establish
                # why the path belongs to a previously refused turn.
                if (history.claude and result.item.category == "tool_call_args"
                        and result.actionable != "ALLOW"):
                    continue
                self.cache.put(cache_session, key, CachedItem(
                    result.receipt.record_id, result.content_hmac, result.actionable,
                    request.request_id, result.item.location, result.verdict,
                ))
            self.cache.remember_body(cache_session, body_key, action, request.request_id, redacted_payload,
                                     proof=proofs[0] if proofs else None)

        def revoke(reason: str):
            # Only correct tentative allows. A failed outer audit must never
            # publish a retry decision or authorize a historical replacement.
            denied = supersede(records, reason)
            if denied:
                self.writer.write(denied)

        if not late and not fail_closed:
            if budget:
                budget.defer(publish, revoke)
            else:
                publish()
        timings = {
            "parse_ms": round(parse_ms, 3),
            "archive_ms": round(archive_ms, 3),
            "cache_lookup_ms": round(cache_lookup_ms, 3),
            "inspect_ms": round(inspect_ms, 3),
            "history_recovery_ms": round(history_recovery_ms, 3),
            "audit_write_ms": round(audit_write_ms, 3),
            "verdicts_reused": reused,
            "semantic_ms": round(semantic_ms, 3),
            "window_cache_hits": window_cache_hits,
            "window_cache_misses": window_cache_misses,
            "total_ms": round((time.perf_counter() - began) * 1000, 3),
        }
        return CollectionResult(action, reason, records, envelope, redacted_payload, timings,
                                cache_session=cache_session)

    def _checked_replacement(
        self, document: _RequestJSON, protocol: str, targets: list[tuple[CollectedItem, tuple[str, ...]]],
        archive, body_receipt: ArchiveReceipt | None, *, codex: bool,
        deadline: float | None, semantic_snapshot_id: str | None,
        proofs: list[RedactionProof] | None = None,
    ) -> tuple[str | None, str | None]:
        """Only return a replacement after both wire and individual checks finish."""
        if deadline is not None and time.monotonic() >= deadline:
            return None, _DEADLINE
        try:
            replacement = _redact_request(
                document, [(item.location.removesuffix("#base64-decoded"), rules)
                           for item, rules in targets], strings_only=codex, proofs=proofs,
            )
            wire, items, failed = self._request_items(replacement, protocol)
            if (not targets or failed or wire is None or
                    (self.allowed_formats is not None and wire.format not in self.allowed_formats)):
                return None, _RECHECK_FAILED
            text = replacement.raw.decode("utf-8")
        except (KeyError, ValueError, TypeError, UnicodeError):
            return None, _RECHECK_FAILED
        _, engine = self.gate._prepare()
        verdict = inspect_safely(engine.inspect_text, text, deadline=deadline,
                                 source_category="request_envelope",
                                 semantic_snapshot_id=semantic_snapshot_id)
        if verdict.inspection_failure or self.gate.actionable(verdict) != "ALLOW":
            return None, verdict.inspection_failure or _RECHECK_FAILED
        # Always perform a separate post-rewrite pass. The initial memo cannot
        # authorize the replacement or suppress any of its mandatory checks.
        memo: dict[tuple, DLPVerdict] = {}
        verdicts = []
        for item in items:
            if deadline is not None and time.monotonic() >= deadline:
                return None, _DEADLINE
            checked, _, _ = self._decide(
                item, archive, False, body_receipt,
                deadline=deadline, semantic_snapshot_id=semantic_snapshot_id, memo=memo,
            )
            if checked.inspection_failure or checked.actionable != "ALLOW":
                return None, checked.inspection_failure or _RECHECK_FAILED
            verdicts.append(checked.verdict)
        if correlate_records(items, verdicts, self.gate):
            return None, _RECHECK_FAILED
        return text, None

    def supersede(self, result: CollectionResult, reason: str) -> None:
        """The pipe overrode an allow: record the denial and answer the guard's
        second call on the same body with it."""
        if self.capture_only:
            raise ValueError("capture-only observations cannot be superseded as enforcement")
        envelope = result.envelope
        # Revoke the earlier authorization even if the corrective audit fails.
        key = f"{envelope['protocol']}:{envelope['request_sha256']}"
        self.cache.remember_body(result.cache_session or envelope["guard_session_id"], key,
                                 "BLOCK", envelope["request_id"])
        self.writer.write(supersede(result.records, reason))

    @staticmethod
    def _items(raw: bytes, protocol: str) -> tuple[WireRequest | None, list[CollectedItem], bool]:
        return NativeRequestCollector._request_items(_RequestJSON(raw), protocol)

    @staticmethod
    def _request_items(document: _RequestJSON, protocol: str) -> tuple[WireRequest | None, list[CollectedItem], bool]:
        """Items to decide. A delta (`previous_response_id`) carries only new items,
        which are itemized like a full body and flagged incremental on the
        envelope; an unparsed body is one whole-body `unknown` item, plus one item
        per inline base64 payload, which that text omits."""
        raw = document.raw
        try:
            wire = _parse_wire_request(document, protocol=protocol)
        except (ValueError, TypeError):
            return None, [CollectedItem("unknown", "/", raw, "", None, inspectable=False)], True
        if wire.format != "unknown":
            return wire, wire.items, False
        body = document.body
        view = metadata_view(body)
        urls = [url for url in data_urls(body) if url.base64]
        return wire, [CollectedItem("unknown", "/", raw, "\n".join(leaves(view)), None),
                      *(data_url_item("unknown", f"/#{index}", url)
                        for index, url in enumerate(urls))], False

    def _decide(
        self,
        item: CollectedItem,
        archive,
        failed: bool,
        body_receipt: ArchiveReceipt | None = None,
        *,
        deadline: float | None = None,
        semantic_snapshot_id: str | None = None,
        timings: dict[str, float | int | str] | None = None,
        memo: dict[tuple, DLPVerdict] | None = None,
    ) -> tuple[_Decided, float, float]:
        began = time.perf_counter()
        t_arch = time.perf_counter()
        receipt = body_receipt or archive.save(item.archive_kind, item.payload)
        item_arch_ms = 0.0 if body_receipt is not None else (time.perf_counter() - t_arch) * 1000
        content_hmac = archive.keyed_digest(item.payload)
        if item.archive_kind == "attachment":
            match_hmac = content_hmac
        elif item.match_text is not None:
            match_hmac = archive.keyed_digest(
                normalize_match_text(item.category, item.match_text).encode("utf-8"))
        else:
            match_hmac = None
        t_insp = time.perf_counter()
        verdict = None
        if item.inspectable:
            # Exact inputs only. This dictionary dies with the current pass.
            key = (item.category, item.role, item.file_name,
                   item.payload if item.file_name else item.inspect_text)
            if memo is not None and key in memo:
                verdict = memo[key]
                if timings is not None:
                    timings["verdict_reused"] = 1
            else:
                _, engine = self.gate._prepare()
                detector, args = ((engine.inspect_file_bytes, (item.file_name, item.payload))
                                  if item.file_name else (engine.inspect_text, (item.inspect_text,)))
                verdict = inspect_safely(
                    detector, *args, deadline=deadline, source_category=item.category,
                    timings=timings, semantic_snapshot_id=semantic_snapshot_id,
                )
                if memo is not None and not verdict.inspection_failure:
                    memo[key] = verdict
        item_insp_ms = (time.perf_counter() - t_insp) * 1000
        findings: list = list(item.findings)
        if item.category == "tool_call_args" and item.tool_name:
            # inspect_text is "tool_name=<name>\n" + the argument leaves, as on the hook.
            findings.extend(self.gate.policy.inspect(item.tool_name,
                                                     [item.inspect_text.partition("\n")[2]]))
        if failed:
            findings.append(_PARSE_FAILED)
        policy = self.gate.evaluate_policy(verdict or _NOT_INSPECTED, tuple(findings))
        decided = _Decided(item, receipt, content_hmac, match_hmac, verdict, tuple(findings),
                           policy, (time.perf_counter() - began) * 1000)
        return decided, item_arch_ms, item_insp_ms

    def _route(self, action: str, late: bool = False,
               fail_closed: bool = False) -> tuple[str, bool | None]:
        return route_decision(action, mode=self.gate.config.mode,
                              capture_only=self.capture_only, failed=late or fail_closed)

    def _record(self, request: GuardRequest, result: _Decided, correlation: dict,
                action: str, *, fail_closed: bool = False) -> dict:
        item = result.item
        route_decision, released = self._route(action, fail_closed=fail_closed)
        extra = {"tool_executed_before_decision": True} if item.category == "tool_output" else {}
        if self.shared_request_archive:
            extra["shared_request_archive"] = True
        if result.policy.coverage_gaps:
            extra["coverage_gaps"] = list(result.policy.coverage_gaps)[:64]
        if result.observation:
            trace, index, state = result.observation
            extra.update(observation_id=trace, item_index=index, semantic_submission=state)
        return build_record(
            route="native", route_event="model.request", protocol=request.protocol,
            category=item.category, location=item.location, collection="content",
            receipt=result.receipt, content_hmac=result.content_hmac,
            match_hmac=result.match_hmac, inspected=result.verdict is not None,
            decision_point="none" if self.capture_only else "before_upstream", verdict=result.verdict,
            actionable=result.actionable, route_decision=route_decision,
            released_by_route=released,
            correlation={**correlation, "call_id": item.call_id, "tool_name": item.tool_name},
            policy_version=self.policy_version,
            gate_mode="observe" if self.capture_only else self.gate.config.mode,
            elapsed_ms=result.elapsed_ms, extra=extra, findings=result.findings,
            content_bytes=len(item.payload))

    def _envelope(self, request: GuardRequest, raw: bytes, archive, receipt, correlation: dict,
                  action: str, began: float, extra: dict, late: bool = False,
                  fail_closed: bool = False) -> dict:
        route_decision, released = self._route(action, late, fail_closed)
        return build_record(
            route="native", route_event="model.request", protocol=request.protocol,
            category="request_envelope", location="/",
            collection="content" if receipt else "metadata_only", receipt=receipt,
            content_hmac=archive.keyed_digest(raw), match_hmac=None, inspected=False,
            decision_point="none" if self.capture_only else "before_upstream",
            verdict=None, actionable=action,
            route_decision=route_decision, released_by_route=released,
            correlation=correlation, policy_version=self.policy_version,
            gate_mode="observe" if self.capture_only else self.gate.config.mode,
            elapsed_ms=(time.perf_counter() - began) * 1000,
            extra=extra, content_bytes=len(raw),
            findings=(("PII", "PII_SAME_RECORD", 1.0),) if extra.get("record_rule") else ())


class NativeCollectionEngine:
    """Native pipe policy engine, or a post-capture lab collector without enforcement."""

    def __init__(self, config: GateConfig, *, mode: str | None = None,
                 collection_file: Path | None = None, archive_full_body: bool = False,
                 capture_only: bool = False, shared_request_archive: bool = False,
                 allowed_formats: frozenset[str] | None = None,
                 scrub_denied_history: bool = False,
                 scrub_codex_denied_history: bool = False,
                 semantic_runtime=None):
        if capture_only and not archive_full_body:
            raise ValueError("capture_only requires archive_full_body")
        if shared_request_archive and not archive_full_body:
            raise ValueError("shared_request_archive requires archive_full_body")
        if mode is not None:
            if mode not in MODES:
                raise ValueError("mode must be enforce or observe")
            config = replace(config, mode=mode)
        path = (collection_file or getattr(config, "collection_file", None)
                or config.audit_file.parent / "collection.jsonl")
        self.gate = CodexHookGate(config, semantic_runtime=semantic_runtime)
        self.capture_only = capture_only
        # The pipe path has a 2 s deadline; the capture-only path still benefits
        # from a prepared archive and engine before its first observation.
        self.gate._prepare()
        self.collector = NativeRequestCollector(self.gate, CollectionWriter(path),
                                                archive_full_body=archive_full_body,
                                                capture_only=capture_only,
                                                shared_request_archive=shared_request_archive,
                                                allowed_formats=allowed_formats,
                                                redact_on_block=getattr(config, "redact_on_block", False),
                                                scrub_denied_history=scrub_denied_history,
                                                scrub_codex_denied_history=scrub_codex_denied_history)
        self.policy = SimpleNamespace(version=self.collector.policy_version)

    def _evaluate_network_egress(self, request) -> tuple[GuardDecision, dict | None]:
        """Inspect non-model outbound HTTP/WS/TCP/UDP traffic with the shared 4-layer DLP."""
        began = time.perf_counter()
        deadline = clamp_deadline(time.monotonic() + DECISION_DEADLINE_SECONDS)
        text = request.payload_utf8 or ""
        if request.completeness != "complete":
            # A partial capture cannot support a content conclusion. Do not
            # enqueue the fragment for observation or report a policy match.
            policy = PolicyDecision.failed("INCOMPLETE_CONTENT")
            matched_rules = []
        else:
            _, engine = self.gate._prepare()
            try:
                snapshot_id = engine.decision_snapshot()
            except Exception as error:
                verdict = DLPVerdict.failed(timed_out=isinstance(error, TimeoutError))
            else:
                verdict = inspect_safely(
                    engine.inspect_text, text, deadline=deadline, source_category="network_egress",
                    semantic_snapshot_id=snapshot_id,
                )
            policy = self.gate.evaluate_policy(verdict)
            matched_rules = sorted(verdict.rule_ids)
        # Also inspect JSON leaf strings (e.g. non-model JSON POST/PUT/WS bodies)
        # so JSON-escaped secrets like `password=\"...\"` are caught cleanly.
        json_candidate = text.strip()
        if not json_candidate.startswith(("{", "[")):
            # The native HTTP projection uses LF even when JSON contains CRLF.
            # Prefer the first boundary so a blank line inside the body cannot
            # hide its opening token or earlier fields from the JSON decoder.
            boundary = re.search(r"\r?\n\r?\n", text)
            if boundary:
                json_candidate = text[boundary.end():].strip()
        if not policy.inspection_failure and json_candidate.startswith(("{", "[")):
            try:
                parsed = parse_json_bytes(json_candidate.encode("utf-8"))
            except json.JSONDecodeError:
                # Arbitrary non-JSON traffic can also start with '[' or '{'.
                parsed = None
            except ValueError:
                policy = PolicyDecision.failed("WIRE_PARSE_FAILED")
                parsed = None
            if parsed is not None:
                leaf_text = "\n".join(leaves(parsed))
                if leaf_text:
                    leaf_verdict = inspect_safely(
                        engine.inspect_text, leaf_text, deadline=deadline, source_category="network_egress",
                        semantic_snapshot_id=snapshot_id,
                    )
                    leaf_policy = self.gate.evaluate_policy(leaf_verdict)
                    matched_rules = sorted(set(matched_rules) | set(leaf_verdict.rule_ids))
                    if leaf_policy.inspection_failure or _RANK[leaf_policy.action] > _RANK[policy.action]:
                        policy = leaf_policy
        elapsed_ms = (time.perf_counter() - began) * 1000
        late = time.monotonic() >= deadline
        allowed = not late and policy.released
        decision = "allow" if allowed else "deny"
        reason = _DEADLINE if late else policy.inspection_failure or ("OK" if allowed else "SENSITIVE_NETWORK_EGRESS")
        row = {
            "route": "native",
            "route_event": "network.egress",
            "protocol": request.protocol,
            "request_id": request.request_id,
            "guard_session_id": request.guard_session_id,
            "destination": request.destination,
            "capture_completeness": request.completeness,
            "content_bytes": len(text.encode("utf-8", "surrogatepass")),
            "actionable_decision": policy.action,
            "matched_rule_ids": matched_rules,
            "decision": decision,
            "action": policy.action,
            "reason": reason,
            "elapsed_ms": round(elapsed_ms, 3),
        }
        return GuardDecision(
            request_id=request.request_id,
            decision=decision,
            action="none" if allowed else "block_request",
            reason=reason,
            policy_version=self.policy.version,
        ), row

    def evaluate(self, request) -> tuple[GuardDecision, dict | None]:
        if self.capture_only:
            raise ValueError("capture_only cannot serve pipe enforcement decisions")
        if request.kind == "network.egress":
            with request_scope(seconds=DECISION_DEADLINE_SECONDS,
                               inspection_seconds=DECISION_DEADLINE_SECONDS):
                return self._evaluate_network_egress(request)
        if request.kind != "model.request":
            return GuardDecision(request_id=request.request_id, decision="allow", action="none",
                                 reason="CONTROL", policy_version=self.policy.version), None
        with request_scope(seconds=DECISION_DEADLINE_SECONDS,
                           inspection_seconds=_DECISION_BUDGET_SECONDS) as budget:
            return self._evaluate_model(request, budget)

    def _evaluate_model(self, request, budget) -> tuple[GuardDecision, dict]:
        result = self.collector.collect(request)
        redacted = result.redacted_payload
        # Observation can release a completed policy match. Failed inspections
        # never yield a releasable envelope or an approved replacement.
        allowed = (result.action == "ALLOW"
                   or (self.gate.config.mode == "observe"
                       and result.envelope.get("released_by_route") is True)
                   or redacted is not None)
        if budget.expired() and result.reason != _DEADLINE:
            allowed, redacted = False, None
            budget.cancel(_DEADLINE)
            result = replace(result, action="BLOCK", reason=_DEADLINE,
                             envelope={**result.envelope, "route_decision": "deny",
                                       "released_by_route": False,
                                       "extra": {**result.envelope.get("extra", {}),
                                                 "deadline_exceeded": True, "retryable": True,
                                                 "superseded_reason": _DEADLINE}})
        decision = "allow" if allowed else "deny"
        row = {**result.envelope, "decision": decision, "action": result.action,
               "reason": result.reason}
        reason = ("REDACTED_SENSITIVE_CONTENT" if redacted is not None
                  and result.reason != "HISTORICAL_BLOCK_SCRUBBED"
                  else result.reason)[:1023]
        return GuardDecision(request_id=request.request_id, decision=decision,
                             action="none" if allowed else "block_request",
                             reason=reason,
                             policy_version=self.policy.version,
                             redacted_payload=redacted if decision == "allow" else None), row


def read_shared_request_item(archive: EncryptedRequestArchive, record: dict) -> bytes:
    """Recover an item referenced by a durable full-request snapshot.

    The category and JSON location select the item, while its keyed digest
    verifies the exact bytes. A repeated location with distinct content is
    therefore never accepted merely because the path matches.
    """
    if (record.get("extra", {}).get("shared_request_archive") is not True
            or record.get("archive_kind") != "model_request"):
        raise ValueError("record is not backed by a shared request archive")
    receipt, raw = archive.read(record["archive_record_id"])
    if (receipt.kind != "model_request"
            or hashlib.sha256(raw).hexdigest() != record.get("request_sha256")):
        raise ValueError("shared request archive does not match the record")
    _, items, _ = NativeRequestCollector._items(raw, record["protocol"])
    for item in items:
        if (item.category == record.get("category")
                and item.location == record.get("location")
                and len(item.payload) == record.get("content_bytes")
                and archive.keyed_digest(item.payload) == record.get("content_hmac")):
            return item.payload
    raise ValueError("shared request item is absent or differs")
