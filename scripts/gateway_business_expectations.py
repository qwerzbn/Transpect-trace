"""Independent, version-bound deployment expectations for the 113 business cases.

Fill deployment_expected_action (ALLOW or BLOCK) and rationale on a copy before
running the comparison. Never infer an expectation from sensitivity or a verdict.
"""
from __future__ import annotations

import csv
from collections.abc import Iterable
from pathlib import Path
import re

from transpect_trace.protect.content_dlp import RULE_VERSION
from transpect_trace.protect.decision_policy import POLICY_VERSION


_CATALOG_FIELDS = ("case_id", "sha256", "relative_path", "industry", "sensitivity",
                   "comparison_pair_id", "expected_action")
_FIELDS = (*_CATALOG_FIELDS, "policy_version", "rule_version", "deployment_expected_action", "rationale")

# The existing deployment plan names these rules directly or describes its
# PII fields and credential assignments in Chinese. Never infer the action or
# the rule family from a filename, case ID, raw/masked flag or observed result.
_PII_FIELDS = {"手机号": "CN_PHONE", "证件": "CN_ID", "地址": "CN_ADDRESS",
               "银行卡": "PAYMENT_CARD", "邮箱": "EMAIL"}
_BUSINESS_RULES = frozenset((*_PII_FIELDS.values(), "ASSIGNED_SECRET",
                             "CONFIDENTIAL_DECLARATION", "PROMPT_INJECTION"))


def _rule_scope(rationale: str) -> frozenset[str]:
    explicit = _BUSINESS_RULES.intersection(re.findall(r"[A-Z][A-Z0-9_]*", rationale))
    if explicit:
        return explicit
    if "凭据赋值" in rationale:
        return frozenset({"ASSIGNED_SECRET"})
    if "PII" in rationale:
        return frozenset(rule for field, rule in _PII_FIELDS.items() if field in rationale)
    return frozenset()


def business_rule_matches(acted_rule_ids: Iterable[str], expected_rules: frozenset[str]) -> bool:
    """Require a contributing deployment rule and keep the marker out of business scoring."""
    rules = {rule.removesuffix("_DECODED") for rule in acted_rule_ids}
    return "TEST_EXACT_BLOCK" not in rules and bool(rules.intersection(expected_rules))


def _references(catalog: list[dict]) -> dict[str, dict]:
    references = {}
    for case in catalog:
        if case.get("expected_action") != "POLICY_DEPENDENT":
            continue
        key = case.get("case_id") or ""
        if not re.fullmatch(r"GW2-[0-9]{4}", key) or key in references:
            raise ValueError("Invalid or duplicate business case ID in catalog")
        if not re.fullmatch(r"[0-9a-f]{64}", case.get("sha256") or ""):
            raise ValueError(f"{key}: invalid catalog SHA-256")
        # Explicit allowlist excludes supplied answers, passwords and previous observations.
        reference = {field: case.get(field) or "" for field in _CATALOG_FIELDS}
        reference.update(policy_version=POLICY_VERSION, rule_version=RULE_VERSION)
        references[key] = reference
    if len(references) != 113:
        raise ValueError("Expected exactly 113 POLICY_DEPENDENT cases in catalog")
    return references


def write_template(path: Path, catalog: list[dict]) -> None:
    """Create a blank UTF-8 CSV without overwriting any existing file."""
    references = _references(catalog)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=_FIELDS)
        writer.writeheader()
        writer.writerows(references.values())


def load_expectations(path: Path, catalog: list[dict], *,
                      rule_scopes: dict[str, frozenset[str]] | None = None) -> dict[str, str]:
    """Reject partial, stale, or ambiguous plans before any files are inspected."""
    references = _references(catalog)
    expected = {}
    scopes = {}
    try:
        with path.open(encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file, strict=True)
            fields = reader.fieldnames or []
            if len(fields) != len(_FIELDS) or set(fields) != set(_FIELDS):
                raise ValueError("Expected the business template columns, each exactly once")
            for row in reader:
                key = row["case_id"]
                if key not in references or key in expected:
                    raise ValueError(f"Line {reader.line_num}: unknown or duplicate business case ID")
                if None in row or None in row.values():
                    raise ValueError(f"{key}: incorrect field count")
                for field, value in references[key].items():
                    if row[field] != value:
                        raise ValueError(f"{key}: {field} does not match the catalog or deployed version")
                action = row["deployment_expected_action"]
                if action not in ("BLOCK", "ALLOW"):
                    raise ValueError(f"{key}: deployment_expected_action must be BLOCK or ALLOW")
                if not row["rationale"].strip():
                    raise ValueError(f"{key}: missing rationale for deployment expectation")
                if rule_scopes is not None and action == "BLOCK":
                    scopes[key] = _rule_scope(row["rationale"])
                    if not scopes[key]:
                        raise ValueError(f"{key}: include an expected business rule ID in rationale")
                expected[key] = action
    except csv.Error as error:
        raise ValueError("Malformed business expectation CSV") from error
    missing = references.keys() - expected.keys()
    if missing:
        raise ValueError(f"Missing {len(missing)} business case(s), including {min(missing)}")
    if rule_scopes is not None:
        rule_scopes.clear()
        rule_scopes.update(scopes)
    return expected
