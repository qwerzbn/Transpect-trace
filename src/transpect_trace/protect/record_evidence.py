"""Link metadata from adjacent text fields without joining or logging their bytes."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .content_dlp import DLPVerdict, _Finding, _RECORD_END, edm_strength

if TYPE_CHECKING:
    from .collection import CollectedItem
    from .codex_hook_gate import CodexHookGate


_BLOCK = re.compile(r"(/(?:messages|(?:response/)?input)/\d+/content(?:/\d+/content)?)/(\d+)(?:/text)?")
_SEPARATOR = re.compile(r"[ \t,，、|]{1,64}")
_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}


def correlate_records(items: list[CollectedItem], verdicts: list[DLPVerdict | None],
                      gate: CodexHookGate) -> dict[int, str]:
    """Recompute links for this wire layout, even when every item is cached.

    Only adjacent fields of a single message (and, for a tool, a single
    invocation) are eligible. A missing part, new row or attachment ends it.
    """
    upgraded: dict[int, str] = {}
    group: list[int] = []
    previous = None

    def finish() -> None:
        if len(group) < 2:
            return
        findings = []
        facts = []
        for index in group:
            for signal in verdicts[index].record_signals:
                if signal.edm is not None:
                    facts.append(signal.edm)
                elif signal.category == "PII":
                    findings.append(_Finding("PII", signal.rule_id, signal.score))
        score = edm_strength(facts)
        if score:
            findings.append(_Finding("PII", "EDM_CORROBORATED", score))
        combined = gate.actionable(DLPVerdict.from_findings(findings))
        if combined == "ALLOW":
            return
        # An independently sufficient item is not evidence against a sibling.
        if any(_RANK[gate.actionable(verdicts[i])] >= _RANK[combined] for i in group):
            return
        upgraded.update((i, combined) for i in group)

    for i, (item, verdict) in enumerate(zip(items, verdicts, strict=True)):
        match = _BLOCK.fullmatch(item.location)
        if (not match or not verdict or verdict.inspection_failure
                or (not verdict.record_signals and not _SEPARATOR.fullmatch(item.inspect_text))
                or item.category not in ("user_prompt", "model_output_history", "tool_output")
                or item.archive_kind != "model_request" or item.file_name
                or _RECORD_END.search(item.inspect_text)):
            finish()
            group.clear()
            previous = None
            continue
        identity = match[1], item.role, item.category, item.call_id
        position = int(match[2])
        if previous != (identity, position - 1):
            finish()
            group.clear()
        previous = identity, position
        if verdict.record_signals:
            group.append(i)
    finish()
    return upgraded
