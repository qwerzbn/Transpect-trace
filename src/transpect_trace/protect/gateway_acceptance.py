"""Opt-in file benchmark. Never load test rules from a client request or a resident policy."""
from __future__ import annotations

from functools import partial
import time

from .content_dlp import MAX_TEXT_BYTES, ContentDLPEngine, DLPVerdict, _Finding, _canonical_forms
from .decision_policy import PolicyDecision, evaluate_policy
from .request_budget import clamp_deadline


def build_acceptance_worker_engine(
    required_rule: dict, transforms: bool, ocr_mode: str
) -> "GatewayAcceptanceEngine":
    return GatewayAcceptanceEngine(required_rule, transforms=transforms, ocr_mode=ocr_mode)


class GatewayAcceptanceEngine(ContentDLPEngine):
    """Keep the normal file gate and enforcement, replacing only the text detector."""

    RULE_ID = "TEST_EXACT_BLOCK"
    CATEGORY = "GATEWAY_ACCEPTANCE"

    def __init__(
        self,
        required_rule: dict,
        *,
        transforms: bool = False,
        ocr=None,
        ocr_mode: str | None = None,
        isolated_file_worker: bool = False,
    ):
        effective_ocr_mode = ocr_mode if ocr_mode is not None else "off"
        super().__init__(ocr_mode=effective_ocr_mode, isolated_file_worker=isolated_file_worker)
        if (not isinstance(required_rule, dict)
                or required_rule.get("id") != self.RULE_ID
                or required_rule.get("action") != "BLOCK"
                or required_rule.get("case_sensitive") is not True
                or required_rule.get("match") != "AI_GATEWAY_TEST_BLOCK"):
            raise ValueError("Expected the case-sensitive TEST_EXACT_BLOCK benchmark rule")
        self._required_rule = dict(required_rule)
        self._marker = required_rule["match"]
        self.transforms = transforms
        self.ocr = ocr

    def _ensure_file_worker(self):
        if self._file_worker is None:
            from .file_worker import IsolatedFileInspector
            self._file_worker = IsolatedFileInspector(
                ocr_mode=self.ocr_mode,
                engine_factory=partial(
                    build_acceptance_worker_engine,
                    self._required_rule,
                    self.transforms,
                    self.ocr_mode,
                ),
            )
        return self._file_worker

    def inspect_text(
        self, text: str, *, deadline: float | None = None, source_category: str = "generic",
        timings: dict[str, float | int | str] | None = None, semantic_snapshot_id: str | None = None,
        continued_line: bool = False,
    ) -> DLPVerdict:
        began = time.perf_counter()
        deadline = clamp_deadline(deadline)
        if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            return DLPVerdict.failed()
        # Use the same case-sensitive rule for each view. The fixed benchmark only
        # enables the original view; optional capabilities apply to a whole run.
        offset = text.find(self._marker)
        view = "original"
        decode_ms = 0.0
        if offset < 0 and self.transforms:
            t_dec = time.perf_counter()
            try:
                for candidate, decoded in _canonical_forms(text, deadline if deadline is not None else float("inf")):
                    offset = candidate.find(self._marker)
                    if offset >= 0:
                        view = "decoded" if decoded else "normalized"
                        break
            except (TimeoutError, ValueError) as error:
                return DLPVerdict.failed(timed_out=isinstance(error, TimeoutError))
            finally:
                decode_ms = round((time.perf_counter() - t_dec) * 1000, 3)
        if deadline is not None and time.monotonic() > deadline:
            return DLPVerdict.failed(timed_out=True)
        if timings is not None:
            scan_ms = round((time.perf_counter() - began) * 1000, 3)
            timings["decode_ms"] = decode_ms
            timings["scan_ms"] = scan_ms
            timings["total_ms"] = scan_ms
            if offset >= 0:
                timings["match_view"] = view
                timings["match_offset"] = offset
        return DLPVerdict.from_findings([_Finding(self.CATEGORY, self.RULE_ID, 1.0)] if offset >= 0 else [])

    def inspect_file_bytes(
        self,
        name: str,
        data: bytes,
        *,
        deadline: float | None = None,
        source_category: str = "attachment",
        timings: dict | None = None,
        semantic_snapshot_id: str | None = None,
        password: str | None = None,
        ocr=None,
        _inject_delay_ms: float = 0.0,
    ) -> DLPVerdict:
        if timings is not None:
            timings["transforms_enabled"] = int(self.transforms)

        if self._can_use_isolated_worker(ocr) and self.ocr is None:
            return self._ensure_file_worker().inspect_file_bytes(
                name,
                data,
                deadline=deadline,
                source_category=source_category,
                timings=timings,
                semantic_snapshot_id=semantic_snapshot_id,
                password=password,
                _inject_delay_ms=_inject_delay_ms,
            )

        base_ocr = ocr if ocr is not None else (self.ocr if self.ocr is not None else self._default_ocr())
        ocr_match = False

        def read_pixels(ext, payload, **options):
            nonlocal ocr_match
            text = base_ocr(ext, payload, **options)
            ocr_match |= self._marker in text
            return text

        verdict = super().inspect_file_bytes(
            name,
            data,
            deadline=deadline,
            source_category=source_category,
            timings=timings,
            semantic_snapshot_id=semantic_snapshot_id,
            password=password,
            ocr=read_pixels if base_ocr is not None else None,
        )
        if timings is not None and ocr_match and self.RULE_ID in verdict.rule_ids:
            timings["match_view"] = "ocr"
        return verdict

    def evaluate_file(
        self,
        name: str,
        data: bytes,
        *,
        deadline: float | None = None,
        password: str | None = None,
        timings: dict | None = None,
        _inject_delay_ms: float = 0.0,
    ) -> PolicyDecision:
        deadline = clamp_deadline(deadline)
        verdict = self.inspect_file_bytes(
            name,
            data,
            deadline=deadline,
            password=password,
            timings=timings,
            _inject_delay_ms=_inject_delay_ms,
        )
        # A parser rejection may return without ever entering inspect_text.
        if deadline is not None and time.monotonic() > deadline:
            verdict = DLPVerdict.failed(timed_out=True)
        return evaluate_policy(
            verdict,
            (),
            mode="enforce",
            enforced_categories=frozenset({self.CATEGORY}),
            advisory_rule_ids=frozenset(),
        )
