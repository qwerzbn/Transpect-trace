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
import os
from pathlib import Path
import re
import stat
import time
import uuid
from types import SimpleNamespace

from transpect_trace.guard.policy import GuardDecision, GuardRequest
from transpect_trace.observe.semantics import _RequestJSON, parse_json_bytes
from .archive import ArchiveReceipt, EncryptedRequestArchive, PlaintextRequestArchive
from .codex_hook_gate import MODES, CodexHookGate, GateConfig, leaves
from .collection import (ATTACHMENT_UNINSPECTABLE, CollectedItem, CollectionWriter, build_record,
                         data_urls, normalize_match_text, supersede)
from .content_dlp import DLPVerdict, inspect_captured_text, inspect_safely, is_document_text
from .decision_policy import PolicyDecision, route_decision
from .file_limits import (MODEL_REQUEST_MAX_BYTES, file_byte_limit, has_desktop_attached_files,
                          has_inline_attachment)
from .hook_forms import form_views
from .record_evidence import correlate_records
from .request_budget import (CLAUDE_REQUEST_LIMITS, DEADLINE as _DEADLINE,
                             DEFAULT_REQUEST_LIMITS, RequestLimits, clamp_deadline,
                             current_budget, request_scope)
from .redact import RedactionProof, _redact_request
from .session_state import CachedItem, ItemBinding, RequestHistory, SessionItemCache
from .wire_items import (WireRequest, _parse_wire_request, data_url_item,
                         extract_desktop_attached_files, metadata_view)

# Hard ceilings. A transport's own limits and the outer request can only
# shorten them. In particular the generic and Codex budgets remain 2/1.75 s.
DECISION_DEADLINE_SECONDS = CLAUDE_REQUEST_LIMITS.seconds
_DECISION_BUDGET_SECONDS = CLAUDE_REQUEST_LIMITS.inspection_seconds
_LARGE_ATTACHED_MODEL_LIMITS = RequestLimits(120.5, 120.0, CLAUDE_REQUEST_LIMITS.observation_seconds)
_MAX_DESKTOP_ATTACHED_FILES = 16
_NOT_INSPECTED = DLPVerdict("ALLOW", "NOT_INSPECTED")
_PARSE_FAILED = ("INSPECTION_ERROR", "WIRE_PARSE_FAILED", 1.0)
_POLICY_CHANGED = "POLICY_CHANGED_DURING_INSPECTION"
_SENSITIVE = "SENSITIVE_OR_AMBIGUOUS_CONTENT"
_RECHECK_FAILED = "REDACTION_RECHECK_FAILED"


def _model_scope(limits: RequestLimits, *, started: float | None = None):
    max_sec = max(DECISION_DEADLINE_SECONDS, _LARGE_ATTACHED_MODEL_LIMITS.seconds) if limits is _LARGE_ATTACHED_MODEL_LIMITS else DECISION_DEADLINE_SECONDS
    max_insp = max(_DECISION_BUDGET_SECONDS, _LARGE_ATTACHED_MODEL_LIMITS.inspection_seconds) if limits is _LARGE_ATTACHED_MODEL_LIMITS else _DECISION_BUDGET_SECONDS
    return request_scope(started=started, seconds=min(limits.seconds, max_sec),
                         inspection_seconds=min(limits.inspection_seconds, max_insp))


def _read_desktop_attached_file(raw_path: str) -> tuple[str, bytes | None, str]:
    """Safely read a regular local file referenced in a Codex Desktop Ctrl+U prompt.

    Returns ``(status, data, detail)`` where ``status`` is:
      - ``"ok"``: exact file bytes read cleanly
      - ``"skip"``: an existing directory reference
      - ``"uninspectable"``: missing, symlink/reparse point, UNC, oversized, or read failure
    and ``detail`` is a safe, path-free sub-reason token.
    """
    if not raw_path or raw_path.startswith("\\\\"):
        return "uninspectable", None, "unc"
    path = Path(raw_path)
    if not path.is_absolute() or ".." in path.parts:
        return "uninspectable", None, "relative"
    try:
        # Check every parent component for reparse points / symlinks
        cur = path
        checked = 0
        while checked < 64:
            checked += 1
            info = cur.lstat()
            if (stat.S_ISLNK(info.st_mode)
                    or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return "uninspectable", None, "symlink"
            if cur == cur.parent:
                break
            cur = cur.parent
        info = path.lstat()
    except FileNotFoundError:
        return "uninspectable", None, "missing"
    except OSError:
        return "uninspectable", None, "io"
    if stat.S_ISDIR(info.st_mode):
        return "skip", None, "dir"
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return "uninspectable", None, "hardlink"
    limit = file_byte_limit(path.name)
    # A zero-byte file still has an identity and a complete snapshot. The
    # shared parser decides whether its actual content can be inspected.
    if info.st_size > limit:
        return "uninspectable", None, "oversize"
    expected = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    try:
        with path.open("rb") as stream:
            finfo = os.fstat(stream.fileno())
            if (finfo.st_dev, finfo.st_ino, finfo.st_size, finfo.st_mtime_ns) != expected:
                return "uninspectable", None, "changed"
            data = stream.read(info.st_size)
            if len(data) != info.st_size or stream.read(1):
                return "uninspectable", None, "changed"
            finfo2 = os.fstat(stream.fileno())
            if (finfo2.st_dev, finfo2.st_ino, finfo2.st_size, finfo2.st_mtime_ns) != expected:
                return "uninspectable", None, "changed"
        return "ok", data, "ok"
    except OSError:
        return "uninspectable", None, "io"


def _expand_desktop_attached_files(items: list[CollectedItem]) -> list[CollectedItem]:
    """Append real-byte file items for Codex Desktop Ctrl+U / pasted file attachments."""
    extra: list[CollectedItem] = []
    seen_paths: set[str] = set()
    file_count = 0
    for item in items:
        if item.category != "user_prompt" or not item.inspect_text:
            continue
        local_files, sediment_lines = extract_desktop_attached_files(item.inspect_text)
        for s_idx, line in enumerate(sediment_lines):
            extra.append(CollectedItem(
                "user_attachment",
                f"{item.location}#sediment/{s_idx}",
                line.encode("utf-8"),
                "",
                None,
                archive_kind="attachment",
                inspectable=False,
                findings=(ATTACHMENT_UNINSPECTABLE,),
                role=item.role or "user",
                failure_detail="sediment",
            ))
        for f_idx, (_label, raw_path) in enumerate(local_files):
            norm = os.path.normcase(raw_path)
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            file_count += 1
            if file_count > _MAX_DESKTOP_ATTACHED_FILES:
                extra.append(CollectedItem(
                    "user_attachment",
                    f"{item.location}#attached/{f_idx}",
                    raw_path.encode("utf-8"),
                    "",
                    None,
                    archive_kind="attachment",
                    inspectable=False,
                    findings=(ATTACHMENT_UNINSPECTABLE,),
                    role=item.role or "user",
                    failure_detail="too_many",
                ))
                continue
            status, data, detail = _read_desktop_attached_file(raw_path)
            if status == "skip":
                continue
            if status != "ok" or data is None:
                extra.append(CollectedItem(
                    "user_attachment",
                    f"{item.location}#attached/{f_idx}",
                    raw_path.encode("utf-8"),
                    "",
                    None,
                    archive_kind="attachment",
                    inspectable=False,
                    findings=(ATTACHMENT_UNINSPECTABLE,),
                    role=item.role or "user",
                    failure_detail=detail,
                ))
                continue
            extra.append(CollectedItem(
                "user_attachment",
                f"{item.location}#attached/{f_idx}",
                data,
                "",
                None,
                archive_kind="attachment",
                file_name=Path(raw_path).name,
                role=item.role or "user",
            ))
    return [*items, *extra] if extra else items


_RULE_LABELS = {
    "AWS_ACCESS_KEY": "AWS访问密钥",
    "PRIVATE_KEY": "私钥",
    "GITHUB_TOKEN": "GitHub令牌",
    "OPENAI_API_KEY": "OpenAI密钥",
    "ANTHROPIC_API_KEY": "Anthropic密钥",
    "SK_API_KEY": "API密钥",
    "SLACK_TOKEN": "Slack令牌",
    "GOOGLE_API_KEY": "Google密钥",
    "ALIYUN_ACCESS_KEY": "阿里云密钥",
    "TENCENT_SECRET_ID": "腾讯云密钥",
    "STRIPE_SECRET_KEY": "Stripe密钥",
    "JWT": "JWT令牌",
    "URL_PASSWORD": "URL密码",
    "BEARER_TOKEN": "Bearer令牌",
    "ASSIGNED_SECRET": "凭据/密码赋值",
    "ASSIGNED_SECRET_DECODED": "编码凭据/密码",
    "ENTROPY_TOKEN_CONTEXT": "高熵敏感令牌",
    "ENTROPY_TOKEN_DECODED": "编码高熵令牌",
    "CN_ID": "身份证号",
    "CN_PHONE": "手机号",
    "CN_PASSPORT": "护照号",
    "PAYMENT_CARD": "银行/支付卡号",
    "US_SSN": "社保号",
    "EMAIL": "邮箱",
    "CN_NAME": "姓名",
    "CN_ADDRESS": "地址",
    "PII_SAME_RECORD": "同记录多项个人敏感信息",
    "CONFIDENTIAL_DECLARATION": "商业机密声明",
    "PROMPT_INJECTION": "提示词注入",
    "REGISTERED_DOCUMENT": "受保护机密文档",
    "REGISTERED_EDM": "受保护敏感数据记录",
    "REGISTERED_TEXT": "受保护敏感文本",
    "SEMANTIC_MATCH": "语义机密匹配",
    "GATEWAY_TEST_MARKER": "验收测试标记",
}
_REASON_LABELS = {
    "SENSITIVE_OR_AMBIGUOUS_CONTENT": "命中敏感内容规则",
    "SENSITIVE_CONTENT_DETECTED": "命中敏感内容规则",
    "SENSITIVE_NETWORK_EGRESS": "外发请求命中敏感内容规则",
    "ATTACHMENT_UNINSPECTABLE": "附件无法安全检查",
    "ATTACHMENT_UNDECODABLE": "内联附件解码失败",
    "FILE_UNINSPECTABLE": "文件损坏、加密或超限，无法完成检查",
    "TEXT_UNINSPECTABLE": "文本超限或编码异常，无法完成检查",
    "DECISION_DEADLINE_EXCEEDED": "内容检测超时，已按安全策略拒绝",
    "WIRE_PARSE_FAILED": "请求报文解析失败",
    "POLICY_CHANGED_DURING_INSPECTION": "检测期间策略变更，请重试",
    "HISTORY_WIRE_REWRITE_FAILED": "历史敏感消息清理失败",
    "INSPECTION_FAILED": "内容检查异常",
    "AUDIT_UNAVAILABLE": "审计记录写入失败",
    "INCOMPLETE_CONTENT": "请求内容不完整，无法安全检查",
}
_CATEGORY_LABELS = {
    "user_prompt": "消息文本",
    "user_attachment": "附件",
    "tool_output": "工具输出",
    "tool_output_image": "工具图片",
    "tool_call_args": "工具参数",
    "model_output_history": "历史模型回复",
    "client_instructions": "项目说明",
    "environment_context": "环境上下文",
    "request_metadata": "请求元数据",
    "unknown": "请求内容",
}
_SCOPED_CATEGORY_LABELS = {
    "user_prompt": "消息",
    "user_attachment": "附件",
    "tool_output": "工具输出",
    "tool_output_image": "工具图片",
    "tool_call_args": "工具参数",
    "unknown": "请求内容",
}
_TURN_INDEX_RE = re.compile(r"^(?:/response)?/(?:input|messages|contents)/(\d+)(?:/|#|$)")
_ASSISTANT_TURN_CATEGORIES = frozenset({"model_output_history", "reasoning_opaque", "tool_call_args"})
_USER_TURN_CATEGORIES = frozenset({"user_prompt", "user_attachment"})
_ATTACHMENT_DETAIL_LABELS = {
    "sediment": "云端文件指针无法本地校验",
    "unc": "网络共享路径不支持",
    "relative": "非本地绝对路径不支持",
    "symlink": "符号链接/重解析点不支持",
    "hardlink": "硬链接或非普通文件不支持",
    "missing": "本地附件不存在",
    "oversize": "附件超出大小限制",
    "changed": "读取期间文件发生变化",
    "io": "文件不可读",
    "too_many": "单次附件数量超限",
}
_IGNORED_ADVISORY_RULES = frozenset({
    "ENTROPY_TOKEN", "CODE_STRUCTURE", "ATTACHMENT_UNINSPECTABLE",
    "ATTACHMENT_UNDECODABLE", "FILE_UNINSPECTABLE", "TEXT_UNINSPECTABLE",
})


def _turn_index(location: object) -> int | None:
    if not isinstance(location, str):
        return None
    match = _TURN_INDEX_RE.match(location)
    return int(match.group(1)) if match else None


def format_deny_reason(reason: str, records: list[dict] | None = None, *,
                       request_id: str = "", extra: dict | None = None) -> str:
    """Build a concise, content-free Chinese + rule-ID summary for the client UI.

    Never includes prompt text, matched secrets, filenames, or filesystem paths.
    """
    rows = records or []
    item_rows = [r for r in rows if r.get("category") != "request_envelope"]
    blocked_rows = [r for r in item_rows
                    if r.get("actionable_decision") not in (None, "ALLOW")]
    incremental = isinstance(extra, dict) and extra.get("incremental") is True
    seq_indices: list[int] = []
    assistant_indices: list[int] = []
    user_indices: list[int] = []
    for row in item_rows:
        idx = _turn_index(row.get("location"))
        if idx is None:
            continue
        seq_indices.append(idx)
        cat = row.get("category")
        if cat in _ASSISTANT_TURN_CATEGORIES:
            assistant_indices.append(idx)
        if cat in _USER_TURN_CATEGORIES:
            user_indices.append(idx)
    assistant_cutoff = max(assistant_indices) if assistant_indices else None
    max_user_idx = max(user_indices) if user_indices else None
    max_seq_idx = max(seq_indices) if seq_indices else None

    def _category_label(row: dict) -> tuple[int, str] | None:
        cat = row.get("category")
        if not isinstance(cat, str):
            return None
        if cat == "model_output_history":
            return 1, _CATEGORY_LABELS[cat]
        idx = _turn_index(row.get("location"))
        scoped_base = _SCOPED_CATEGORY_LABELS.get(cat)
        if idx is None or scoped_base is None:
            return 2, _CATEGORY_LABELS.get(cat, cat)
        if incremental:
            is_current = True
        elif assistant_cutoff is not None:
            is_current = idx > assistant_cutoff
        elif cat in _USER_TURN_CATEGORIES and max_user_idx is not None:
            is_current = idx == max_user_idx
        else:
            is_current = max_seq_idx is None or idx == max_seq_idx
        return (0, f"当前{scoped_base}") if is_current else (1, f"历史{scoped_base}")

    rule_ids: list[str] = []
    seen_rules: set[str] = set()
    scoped_cats: list[tuple[int, str]] = []
    seen_cats: set[str] = set()
    att_details: list[str] = []
    seen_details: set[str] = set()
    for row in blocked_rows:
        labeled = _category_label(row)
        if labeled is not None and labeled[1] not in seen_cats:
            seen_cats.add(labeled[1])
            scoped_cats.append(labeled)
        row_extra = row.get("extra") if isinstance(row.get("extra"), dict) else {}
        detail = row_extra.get("attachment_failure_detail")
        if isinstance(detail, str) and detail not in seen_details:
            seen_details.add(detail)
            att_details.append(_ATTACHMENT_DETAIL_LABELS.get(detail, detail))
        for rule in row.get("matched_rule_ids") or ():
            if isinstance(rule, str) and rule not in _IGNORED_ADVISORY_RULES and rule not in seen_rules:
                seen_rules.add(rule)
                rule_ids.append(rule)
    categories = [label for _, label in sorted(scoped_cats, key=lambda pair: pair[0])]
    if isinstance(extra, dict):
        rec_rule = extra.get("record_rule")
        if isinstance(rec_rule, str) and rec_rule not in seen_rules:
            seen_rules.add(rec_rule)
            rule_ids.append(rec_rule)

    def _fmt_rule(code: str) -> str:
        label = _RULE_LABELS.get(code)
        return f"{label}({code})" if label else code

    parts: list[str] = []
    if reason in ("SENSITIVE_OR_AMBIGUOUS_CONTENT", "SENSITIVE_CONTENT_DETECTED", "SENSITIVE_NETWORK_EGRESS") and rule_ids:
        shown = "、".join(_fmt_rule(code) for code in rule_ids[:4])
        if len(rule_ids) > 4:
            shown += f" 等{len(rule_ids)}项"
        parts.append(f"命中规则：{shown}")
    else:
        base = _REASON_LABELS.get(reason)
        head = f"{base}({reason})" if base else reason
        if att_details:
            head += f"（{'、'.join(att_details[:2])}）"
        parts.append(head)
        if rule_ids:
            shown = "、".join(_fmt_rule(code) for code in rule_ids[:3])
            parts.append(f"同时命中：{shown}")
    meta: list[str] = []
    if categories:
        meta.append(f"位置：{'/'.join(categories[:3])}")
    if request_id:
        meta.append(f"请求 {request_id}")
    if meta:
        parts.append(f"[{'；'.join(meta)}]")
    text = "；".join(parts[:2]) + (f" {parts[2]}" if len(parts) > 2 else "")
    return text if len(parts) != 2 or not meta else f"{parts[0]} {parts[1]}"


@dataclass
class CollectionResult:
    action: str                 # ALLOW | BLOCK
    reason: str
    records: list[dict]
    envelope: dict
    # Cleaned body for a recovered historical denial or legacy redact mode.
    redacted_payload: str | None = None
    # Per-stage latency breakdown (ms) and window cache counts for diagnostics.
    timings: dict[str, float | int | str] = field(default_factory=dict)
    # Internal request-pinned namespace, also used if the pipe supersedes a result.
    cache_session: str | None = field(default=None, repr=False)
    # Kept off the collection records and the retry cache.
    inspection_status: str = field(default="failed", repr=False)
    # Full per-item summaries (including cached items) for UI deny-reason scoping.
    display_records: list[dict] | None = field(default=None, repr=False)

    @property
    def actual_action(self) -> str | None:
        """Only the final audit can report an enforced check of the original body."""
        if (self.reason in (_DEADLINE, "COLLECTION_FAILED_TimeoutError")
                or self.envelope.get("extra", {}).get("deadline_exceeded")):
            return "TIMEOUT"
        # Exact retries retain a transport decision, not the original inspection coverage.
        if self.redacted_payload is not None or self.reason == "DUPLICATE_INVOCATION":
            return None
        return PolicyDecision(self.inspection_status, self.action,
                              self.envelope.get("route_decision", "deny"), self.reason).actual_action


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
    file_metadata: dict = field(default_factory=dict)

    @property
    def actionable(self) -> str:
        return self.policy.action

    @property
    def inspection_failure(self) -> str | None:
        return self.policy.inspection_failure


class NativeRequestCollector:
    def __init__(self, gate: CodexHookGate, writer: CollectionWriter, *,
                 request_limits: RequestLimits = DEFAULT_REQUEST_LIMITS,
                 archive_full_body: bool = False, cache: SessionItemCache | None = None,
                 capture_only: bool = False, shared_request_archive: bool = False,
                 allowed_formats: frozenset[str] | None = None,
                 redact_on_block: bool = False,
                 scrub_denied_history: bool = False,
                 scrub_codex_denied_history: bool = False):
        self.gate, self.writer = gate, writer
        self.request_limits = request_limits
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

    def _effective_limits(self, request: GuardRequest) -> RequestLimits:
        if self.request_limits is DEFAULT_REQUEST_LIMITS and request.kind == "model.request":
            if has_desktop_attached_files(request.payload_utf8):
                lower = request.payload_utf8.casefold()
                if ".txt" in lower or ".jsonl" in lower:
                    return _LARGE_ATTACHED_MODEL_LIMITS
                return CLAUDE_REQUEST_LIMITS
            if has_inline_attachment(request.payload_utf8):
                return CLAUDE_REQUEST_LIMITS
        return self.request_limits

    def collect(self, request: GuardRequest) -> CollectionResult:
        started = time.monotonic()
        began = time.perf_counter()
        # A lone surrogate must not escape the fail-closed path below: kept as
        # bytes, it makes the body invalid UTF-8, so parsing fails and it blocks.
        raw = request.payload_utf8.encode("utf-8", "surrogatepass")
        document = _RequestJSON(raw, max_bytes=MODEL_REQUEST_MAX_BYTES)
        limits = self._effective_limits(request)
        try:
            if self.capture_only:
                return self._collect(request, document, began)
            with _model_scope(limits, started=started):
                return self._collect(request, document, began)
        except Exception as error:  # fail closed
            return CollectionResult("BLOCK", f"COLLECTION_FAILED_{type(error).__name__}", [], {
                "request_id": request.request_id, "guard_session_id": request.guard_session_id,
                "request_sha256": document.sha256, "content_bytes": len(raw),
                "elapsed_ms": round((time.perf_counter() - began) * 1000, 3)})

    def _expired(self, began: float, deadline: float | None,
                 limits: RequestLimits | None = None) -> bool:
        effective = limits or self.request_limits
        ceiling = (_LARGE_ATTACHED_MODEL_LIMITS.inspection_seconds
                   if effective is _LARGE_ATTACHED_MODEL_LIMITS else _DECISION_BUDGET_SECONDS)
        return not self.capture_only and (
            time.perf_counter() - began >= min(effective.inspection_seconds, ceiling)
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
        limits = self._effective_limits(request)
        allow_large = request.kind == "model.request" and has_inline_attachment(request.payload_utf8)
        session = request.guard_session_id
        ids = {"guard_session_id": session, "request_id": request.request_id,
               "request_sha256": sha}
        budget = None if self.capture_only else current_budget()
        deadline = clamp_deadline(None) if budget else None
        archive, engine = self.gate._prepare()
        observing = getattr(getattr(engine, "semantic_runtime", None), "mode", None) == "observe"
        try:
            if self._expired(began, deadline, limits):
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
            body_receipt = (budget.archive_model(archive, raw, allow_large=allow_large) if budget
                            else archive.save("model_request", raw, allow_large_model_request=allow_large))
        archive_ms = (time.perf_counter() - t_arch_start) * 1000
        if self._expired(began, deadline, limits):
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
                receipt = archive.save("model_request", raw, allow_large_model_request=allow_large)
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
                receipt = archive.save("model_request", raw, allow_large_model_request=allow_large)
                archive_ms += (time.perf_counter() - t_a) * 1000
            extra = {"duplicate_invocation": True}
            if observing:
                extra["semantic_reused_request"] = True
            duplicate_reason = "DUPLICATE_INVOCATION"
            duplicate_late = self._expired(began, deadline, limits)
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
            if not duplicate_late and self._expired(began, deadline, limits):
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
        if (not failed and not self.capture_only and wire is not None
                and wire.format in ("responses", "wss_response_create")):
            items = _expand_desktop_attached_files(items)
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
        semantic_counts = dict.fromkeys(("semantic_chunks_total", "semantic_chunks_checked",
                                        "semantic_chunks_incremental", "semantic_precheck"), 0)
        observation = ({"observation_id": uuid.uuid4().hex, "queued": 0, "dropped": 0,
                        "reused": 0, "not_submitted": 0} if observing else None)
        for index, item in enumerate(items):
            if self._expired(began, deadline, limits):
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
                for name in semantic_counts:
                    semantic_counts[name] += int(item_timings.get(name, 0))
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
        high_confidence = False
        complete = bool(items)
        for index, (binding, hit, repeated) in enumerate(inspected):
            item = items[index]
            upgrade = upgrades.get(index)
            effective = upgrade.action if upgrade else hit.actionable
            if effective == "BLOCK":
                action = "BLOCK"
            is_new = isinstance(hit, _Decided)
            if not item.inspectable or (is_new and hit.policy.coverage_gaps):
                complete = False
            evidence = upgrade or (hit.policy if is_new else hit)
            high_confidence |= evidence.high_confidence
            history.note(
                item, binding, effective,
                policy=hit.policy if is_new and hit.verdict is not None else None,
                findings=hit.findings if is_new else None,
                repeated=repeated, correlated=upgrade is not None,
            )

        if failure:
            action = "BLOCK"
        reason = failure or ("REQUIRED_CHECKS_COMPLETE" if action == "ALLOW" else _SENSITIVE)
        late = failure == _DEADLINE or self._expired(began, deadline, limits)
        if late:
            action, reason = "BLOCK", _DEADLINE
        # A denied turn must never reach the model. On a later, safe user turn,
        # old blocked items may be replaced in that new request's history. A
        # fresh non-ALLOW item still denies the entire request.
        history_recovery = not self.redact_on_block and history.recoverable
        legacy_redaction = (self.redact_on_block and action == "BLOCK" and high_confidence
                            and request.protocol == "http")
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
            if failure == _DEADLINE or self._expired(began, deadline, limits):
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
            body_receipt = archive.save("model_request", raw, allow_large_model_request=allow_large)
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
        if semantic_counts["semantic_chunks_total"]:
            extra.update(semantic_counts)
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
        audit_late = not late and self._expired(began, deadline, limits)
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
                    request.request_id, result.item.location, result.verdict, result.policy.high_confidence,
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
            **semantic_counts,
            "window_cache_hits": window_cache_hits,
            "window_cache_misses": window_cache_misses,
            "total_ms": round((time.perf_counter() - began) * 1000, 3),
        }
        status = "complete" if complete else "limited"
        display_records: list[dict] | None = None
        if action != "ALLOW":
            display_records = []
            for index, (_binding, hit, _repeated) in enumerate(inspected):
                item = items[index]
                upgrade = upgrades.get(index)
                effective = upgrade.action if upgrade else hit.actionable
                rules: list[str] = []
                if hit.verdict is not None:
                    rules.extend(hit.verdict.rule_ids)
                if isinstance(hit, _Decided):
                    for finding in hit.findings:
                        if isinstance(finding, tuple) and len(finding) >= 2 and isinstance(finding[1], str):
                            rules.append(finding[1])
                if upgrade is not None:
                    rules.append("PII_SAME_RECORD")
                row_extra = ({"attachment_failure_detail": item.failure_detail}
                             if item.failure_detail else {})
                display_records.append({
                    "category": item.category,
                    "location": item.location,
                    "actionable_decision": effective,
                    "matched_rule_ids": rules,
                    "extra": row_extra,
                })
            for item in items[len(inspected):]:
                display_records.append({
                    "category": item.category,
                    "location": item.location,
                    "actionable_decision": "ALLOW",
                    "matched_rule_ids": [],
                    "extra": {},
                })
        return CollectionResult(action, reason, records, envelope, redacted_payload, timings,
                                cache_session=cache_session,
                                inspection_status="failed" if fail_closed or late else status,
                                display_records=display_records)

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
        return NativeRequestCollector._request_items(_RequestJSON(raw, max_bytes=MODEL_REQUEST_MAX_BYTES), protocol)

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
        use_shared = (body_receipt is not None
                      and "#attached/" not in item.location
                      and "#sediment/" not in item.location)
        receipt = body_receipt if use_shared else archive.save(
            item.archive_kind,
            item.payload,
            filename=item.file_name if item.archive_kind == "attachment" and item.file_name else None,
        )
        item_arch_ms = 0.0 if use_shared else (time.perf_counter() - t_arch) * 1000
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
                options = dict(deadline=deadline, source_category=item.category,
                               timings=timings, semantic_snapshot_id=semantic_snapshot_id)
                if item.file_name:
                    verdict = inspect_safely(engine.inspect_file_bytes, item.file_name, item.payload, **options)
                else:
                    verdict = inspect_captured_text(engine, item.inspect_text, **options)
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
        policy = self.gate.evaluate_policy(
            verdict or _NOT_INSPECTED, tuple(findings),
            allow_context_history=(
                (self.scrub_denied_history or self.scrub_codex_denied_history)
                and not self.redact_on_block and not self.capture_only
                and item.category in ("user_prompt", "tool_output")
                and item.archive_kind == "model_request" and not item.file_name
            ),
        )
        decided = _Decided(item, receipt, content_hmac, match_hmac, verdict, tuple(findings),
                           policy, (time.perf_counter() - began) * 1000)
        if timings:
            decided.file_metadata = {k: timings[k] for k in (
                "detected_format", "format_mismatch", "archive_format_mismatches") if k in timings}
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
        extra.update(result.file_metadata)
        if item.failure_detail:
            extra["attachment_failure_detail"] = item.failure_detail
        if self.shared_request_archive and result.receipt.kind == "model_request":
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
                 request_limits: RequestLimits = DEFAULT_REQUEST_LIMITS,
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
        self.request_limits = request_limits
        self.gate = CodexHookGate(config, semantic_runtime=semantic_runtime,
                                  observation_timeout_seconds=request_limits.observation_seconds)
        self.capture_only = capture_only
        # Warm before the first decision so model loading does not consume
        # the transport's per-request budget.
        self.gate._prepare()
        self.collector = NativeRequestCollector(self.gate, CollectionWriter(path),
                                                request_limits=request_limits,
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
        deadline = clamp_deadline(time.monotonic() + min(self.request_limits.seconds, DECISION_DEADLINE_SECONDS))
        text = request.payload_utf8 or ""
        file_metrics = {}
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
        body = text
        json_candidate = text.strip()
        if not json_candidate.startswith(("{", "[", "--")):
            # The native HTTP projection uses LF even when JSON contains CRLF.
            # Prefer the first boundary so a blank line inside the body cannot
            # hide its opening token or earlier fields from the JSON decoder.
            boundary = re.search(r"\r?\n\r?\n", text)
            if boundary:
                body = text[boundary.end():]
                json_candidate = body.strip()
        if not policy.inspection_failure and is_document_text(body):
            # Keep the original request check (including headers). Inspect the
            # document as well, with the same deadline and no new transport.
            document = inspect_captured_text(
                engine, body, deadline=deadline, source_category="network_egress",
                timings=file_metrics, semantic_snapshot_id=snapshot_id,
            )
            document_policy = self.gate.evaluate_policy(document)
            matched_rules = sorted(set(matched_rules) | set(document.rule_ids))
            if document_policy.inspection_failure or policy.action == "ALLOW":
                policy = document_policy
        elif not policy.inspection_failure and json_candidate.startswith(("{", "[")):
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
                    if leaf_policy.inspection_failure or (leaf_policy.action == "BLOCK" and policy.action == "ALLOW"):
                        policy = leaf_policy
        # Inspect structured fields with the same policy snapshot and budget
        # as the original capture. A failed part cannot be reported as a hit.
        formats = []
        if request.protocol == "http" and not policy.inspection_failure:
            first_line = text.partition("\n")[0]
            target = first_line if first_line.startswith(("/", "GET ", "POST ", "PUT ", "PATCH ")) else ""
            try:
                for filename, value in form_views(target, body):
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    metrics = {}
                    if filename is None:
                        item = inspect_captured_text(
                            engine, value, deadline=deadline, source_category="network_egress",
                            timings=metrics, semantic_snapshot_id=snapshot_id,
                        )
                    else:
                        item = inspect_safely(
                            engine.inspect_file_bytes, filename, value.encode("utf-8"),
                            deadline=deadline, source_category="network_egress",
                            timings=metrics, semantic_snapshot_id=snapshot_id,
                        )
                    if "detected_format" in metrics:
                        formats.append({k: metrics[k] for k in (
                            "detected_format", "format_mismatch", "archive_format_mismatches"
                        ) if k in metrics})
                    part_policy = self.gate.evaluate_policy(item)
                    if not part_policy.inspection_failure:
                        matched_rules = sorted(set(matched_rules) | set(item.rule_ids))
                    if part_policy.inspection_failure or policy.action == "ALLOW":
                        policy = part_policy
                    if policy.inspection_failure:
                        break
            except TimeoutError:
                policy = PolicyDecision.failed(_DEADLINE)
            except ValueError:
                policy = PolicyDecision.failed("WIRE_PARSE_FAILED")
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
            "actual_action": "TIMEOUT" if late else policy.actual_action,
            "matched_rule_ids": matched_rules,
            **({"file_formats": formats} if formats else {}),
            **{k: file_metrics[k] for k in ("detected_format", "format_mismatch")
               if k in file_metrics},
            "decision": decision,
            "action": policy.action,
            "reason": reason,
            "elapsed_ms": round(elapsed_ms, 3),
        }
        guard_decision = GuardDecision(
            request_id=request.request_id,
            decision=decision,
            action="none" if allowed else "block_request",
            reason=reason,
            policy_version=self.policy.version,
        )
        if not allowed:
            guard_decision._display_reason = format_deny_reason(
                reason,
                [{"category": "unknown", "actionable_decision": "BLOCK",
                  "matched_rule_ids": matched_rules}],
                request_id=request.request_id,
            )
        return guard_decision, row

    def evaluate(self, request) -> tuple[GuardDecision, dict | None]:
        if self.capture_only:
            raise ValueError("capture_only cannot serve pipe enforcement decisions")
        if request.kind == "network.egress":
            # Direct non-model checks used the entire 2 s legacy allowance.
            # A pipe's earlier outer deadline still wins.
            seconds = min(self.request_limits.seconds, DECISION_DEADLINE_SECONDS)
            with request_scope(seconds=seconds, inspection_seconds=min(seconds, _DECISION_BUDGET_SECONDS)):
                return self._evaluate_network_egress(request)
        if request.kind != "model.request":
            return GuardDecision(request_id=request.request_id, decision="allow", action="none",
                                 reason="CONTROL", policy_version=self.policy.version), None
        with _model_scope(self.collector._effective_limits(request)) as budget:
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
               "reason": result.reason, "actual_action": result.actual_action}
        reason = ("REDACTED_SENSITIVE_CONTENT" if redacted is not None
                  and result.reason != "HISTORICAL_BLOCK_SCRUBBED"
                  else result.reason)[:1023]
        guard_decision = GuardDecision(request_id=request.request_id, decision=decision,
                                       action="none" if allowed else "block_request",
                                       reason=reason,
                                       policy_version=self.policy.version,
                                       redacted_payload=redacted if decision == "allow" else None)
        if not allowed:
            guard_decision._display_reason = format_deny_reason(
                reason, result.display_records or result.records,
                request_id=request.request_id,
                extra=result.envelope.get("extra"),
            )
        return guard_decision, row


def read_shared_request_item(archive: EncryptedRequestArchive | PlaintextRequestArchive, record: dict) -> bytes:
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
