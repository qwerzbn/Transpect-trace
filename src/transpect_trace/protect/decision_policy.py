"""Pure content policy shared by hook, proxy and resident request routes."""
from __future__ import annotations

from dataclasses import dataclass, replace

from .content_dlp import DLPVerdict, decide


POLICY_VERSION = "content-policy/3"
_FINDING = tuple[str, str, float]
_FAILURE = "INSPECTION_FAILED"
_DEADLINE = "DECISION_DEADLINE_EXCEEDED"
_MATCH = "SENSITIVE_OR_AMBIGUOUS_CONTENT"


def route_decision(action: str, *, mode: str, capture_only: bool = False,
                   failed: bool = False) -> tuple[str, bool | None]:
    """Decide whether this route can release an inspected item."""
    if capture_only:
        return "not_enforceable", None
    if failed or action not in ("ALLOW", "REVIEW", "BLOCK") or mode not in ("observe", "enforce"):
        return "deny", False
    if mode == "observe":
        return "observe_allow", True
    return ("allow", True) if action == "ALLOW" else ("deny", False)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """A REVIEW denies an enforced send unless a supported hook verifies an approval.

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

    @property
    def inspection_failure(self) -> str | None:
        return self.reason if self.inspection_status == "failed" else None

    @property
    def released(self) -> bool:
        return self.route_decision in ("allow", "observe_allow")

    @property
    def authorized(self) -> bool:
        """A completed match can be observed without being approved by policy."""
        return self.released and (self.action == "ALLOW" or self.reason == "REVIEW_APPROVED_BY_USER")

    def approved_review(self) -> PolicyDecision:
        if self.action != "REVIEW" or self.inspection_failure or self.route_decision != "deny":
            return self
        return replace(self, route_decision="allow", reason="REVIEW_APPROVED_BY_USER")

    def audit(self) -> dict:
        return {"decision_policy": POLICY_VERSION, "inspection_status": self.inspection_status,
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
                    advisory_rule_ids: frozenset[str]) -> PolicyDecision:
    """Apply deployment filters once and retain the detector's record boundaries."""
    if not isinstance(verdict, DLPVerdict) or mode not in ("observe", "enforce"):
        return PolicyDecision.failed()
    if verdict.inspection_failure:
        return PolicyDecision.failed(verdict.inspection_failure)
    if (verdict.decision not in ("ALLOW", "REVIEW", "BLOCK")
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
                "CLAUDE_ATTACHMENT_UNINSPECTABLE") else _FAILURE)
        enforced = category in enforced_categories and rule not in advisory_rule_ids
        if category == "INSPECTION_GAP":
            if enforced:
                return PolicyDecision.failed("REQUIRED_CONTENT_UNINSPECTED")
            gaps.add(rule)
        elif enforced:
            acted.append((category, rule, score))
    scores = verdict.scores_for(tuple(acted))
    action = decide(max(scores.values(), default=0.0))
    route, _ = route_decision(action, mode=mode)
    contributing = {category for category, score in scores.items()
                    if action != "ALLOW" and decide(score) == action}
    return PolicyDecision(
        "limited" if gaps else "complete", action, route,
        "REQUIRED_CHECKS_COMPLETE" if action == "ALLOW" else _MATCH,
        history_eligible=action == "BLOCK" and route == "deny" and not gaps,
        acted_rule_ids=tuple(sorted({rule for category, rule, _ in acted if category in contributing})),
        coverage_gaps=tuple(sorted(gaps)),
    )
