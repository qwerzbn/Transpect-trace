"""Pure content policy shared by local Hooks and resident request handlers."""
from __future__ import annotations

from dataclasses import dataclass

from .content_dlp import DLPVerdict, HIGH_CONFIDENCE_THRESHOLD, decide


POLICY_VERSION = "content-policy/5"
CONTEXT_RULES = {
    "CONFIDENTIALITY": "CONFIDENTIAL_DECLARATION",
    "PROMPT_INJECTION": "PROMPT_INJECTION",
}
_FINDING = tuple[str, str, float]
_FAILURE = "INSPECTION_FAILED"
_DEADLINE = "DECISION_DEADLINE_EXCEEDED"
_MATCH = "SENSITIVE_OR_AMBIGUOUS_CONTENT"


def route_decision(action: str, *, mode: str, capture_only: bool = False,
                   failed: bool = False) -> tuple[str, bool | None]:
    """Decide whether this route can release an inspected item."""
    if capture_only:
        return "not_enforceable", None
    if failed or action not in ("ALLOW", "BLOCK") or mode not in ("observe", "enforce"):
        return "deny", False
    if mode == "observe":
        return "observe_allow", True
    return ("allow", True) if action == "ALLOW" else ("deny", False)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Only a completed ALLOW can authorize an enforced send.

    History eligibility is a necessary condition only. The session layer must
    additionally prove the original denial, identity, turn and item boundary.
    """
    inspection_status: str
    action: str
    route_decision: str
    reason: str
    retryable: bool = False
    history_eligible: bool = False
    acted_rule_ids: tuple[str, ...] = ()
    coverage_gaps: tuple[str, ...] = ()
    high_confidence: bool = False

    @property
    def inspection_failure(self) -> str | None:
        return self.reason if self.inspection_status == "failed" else None

    @property
    def released(self) -> bool:
        return self.route_decision in ("allow", "observe_allow")

    @property
    def authorized(self) -> bool:
        """A completed match can be observed without being approved by policy."""
        return self.released and self.action == "ALLOW"

    @property
    def actual_action(self) -> str | None:
        """File acceptance action. Observation and partial coverage cannot certify a scan."""
        if self.route_decision == "deny" and self.action == "BLOCK":
            if self.inspection_status == "failed":
                return "TIMEOUT" if self.reason == _DEADLINE else "REJECT"
            if self.inspection_status == "complete":
                return "BLOCK"
        if self.inspection_status == "complete" and self.route_decision == "allow" and self.action == "ALLOW":
            return "ALLOW"
        return None

    def audit(self) -> dict:
        return {"decision_policy": POLICY_VERSION, "inspection_status": self.inspection_status,
                "actual_action": self.actual_action,
                "content_conclusion": "UNKNOWN" if self.inspection_failure else self.action,
                "route_decision": self.route_decision, "retryable": self.retryable,
                "history_eligible": self.history_eligible,
                "acted_rule_ids": list(self.acted_rule_ids),
                "coverage_gaps": list(self.coverage_gaps)}

    @classmethod
    def failed(cls, reason: str = _FAILURE) -> PolicyDecision:
        return cls("failed", "BLOCK", "deny", reason,
                   retryable=reason in (_FAILURE, _DEADLINE, "COLLECTION_UNAVAILABLE",
                                        "AUDIT_UNAVAILABLE"))


def evaluate_policy(verdict: DLPVerdict, extra: tuple[_FINDING, ...], *,
                    mode: str, enforced_categories: frozenset[str],
                    advisory_rule_ids: frozenset[str],
                    allow_context_history: bool = False) -> PolicyDecision:
    """Apply deployment filters once and retain the detector's record boundaries."""
    if not isinstance(verdict, DLPVerdict) or mode not in ("observe", "enforce"):
        return PolicyDecision.failed()
    if verdict.inspection_failure:
        return PolicyDecision.failed(verdict.inspection_failure)
    if (verdict.decision not in ("ALLOW", "BLOCK")
            or (verdict.decision != "ALLOW" and not verdict.evidence)):
        return PolicyDecision.failed()
    acted = []
    gaps = set()
    for finding in (*verdict.evidence, *extra):
        if not isinstance(finding, (tuple, list)) or len(finding) != 3:
            return PolicyDecision.failed()
        category, rule, score = finding
        if (not isinstance(category, str) or not category or not isinstance(rule, str) or not rule
                or type(score) not in (float, int) or not 0 <= score <= 1):
            return PolicyDecision.failed()
        if category == "INSPECTION_ERROR":
            return PolicyDecision.failed(rule if rule in (
                _DEADLINE, "WIRE_PARSE_FAILED", "ATTACHMENT_UNDECODABLE",
                "ATTACHMENT_UNINSPECTABLE", "CLAUDE_ATTACHMENT_UNINSPECTABLE") else _FAILURE)
        enforced = category in enforced_categories and rule not in advisory_rule_ids
        if category == "INSPECTION_GAP":
            if enforced:
                return PolicyDecision.failed("REQUIRED_CONTENT_UNINSPECTED")
            gaps.add(rule)
        elif enforced:
            acted.append((category, rule, score))
    scores = verdict.scores_for(tuple(acted))
    highest = max(scores.values(), default=0.0)
    action = decide(highest)
    high_confidence = highest >= HIGH_CONFIDENCE_THRESHOLD
    route, _ = route_decision(action, mode=mode)
    # A native history collector can prove an exact prior denial of these
    # specific rules. Never promote their confidence or grant this exception
    # to a mixed denial, a route finding, or a partial inspection.
    context_only = (allow_context_history and not extra and bool(acted)
                    and all(CONTEXT_RULES.get(category) == rule.removesuffix("_DECODED")
                            for category, rule, _ in acted))
    contributing = {category for category, score in scores.items()
                    if decide(score) == "BLOCK" and (not high_confidence or score >= HIGH_CONFIDENCE_THRESHOLD)}
    return PolicyDecision(
        "limited" if gaps else "complete", action, route,
        "REQUIRED_CHECKS_COMPLETE" if action == "ALLOW" else _MATCH,
        history_eligible=(high_confidence or context_only) and route == "deny" and not gaps,
        high_confidence=high_confidence,
        acted_rule_ids=tuple(sorted({rule for category, rule, _ in acted if category in contributing})),
        coverage_gaps=tuple(sorted(gaps)),
    )
