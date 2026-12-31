"""Verify saved local tool-upload evidence offline. No clients or network access.

Each client has three JSONL batches (fixed, conditional, business). Auxiliary
files, including smoke runs, do not count. Binary hashes identify the recorded
builds, without making any claim about a currently running client.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re

from transpect_trace.protect.content_dlp import RULE_VERSION
from transpect_trace.protect.decision_policy import POLICY_VERSION, PolicyDecision
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine

if __package__:
    from . import evaluate_gateway_files as scoring
    from .evaluate_gateway_hook import _validate_catalog
    from .gateway_business_expectations import load_expectations
else:
    import evaluate_gateway_files as scoring
    from evaluate_gateway_hook import _validate_catalog
    from gateway_business_expectations import load_expectations


CLIENTS = ("codex", "claude")
PROFILES = ("fixed", "conditional", "business")
MARKER = GatewayAcceptanceEngine.RULE_ID
REASONS = {"ALLOW": "TOOL_EXEC_ALLOWED", "BLOCK": "SENSITIVE_DATA_EGRESS",
           "REJECT": "UPLOAD_CONTENT_UNINSPECTABLE"}
ERRORS = set().union(*scoring._REJECTION_ERRORS.values(), {
    "invalid or mixed text encoding", "archive depth limit", "archive member count limit",
    "archive expanded size limit", "archive member size limit", "archive extracted text limit",
})


def _digest(value):
    return value if isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) else ""


def _duration(value):
    return type(value) in (int, float) and 0 <= value < math.inf


def _profile(expected):
    if expected == "POLICY_DEPENDENT":
        return "business"
    return "fixed" if expected in scoring.COUNTS else "conditional"


def _group(expected):
    if expected in scoring.COUNTS:
        return "fixed_block" if expected == "BLOCK" else "fixed_allow"
    return "rejection" if expected in scoring.REJECTIONS else _profile(expected)


def _unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate evidence field")
    return obj


def _read_runs(directory, known_ids):
    batches, errors, hashes = defaultdict(list), [], {}
    for client in CLIENTS:
        for profile in PROFILES:
            key = f"{client}-{profile}"
            path = directory / (key + ".jsonl")
            if not path.is_file():
                errors.append(f"{key}:missing_batch")
                continue
            raw = path.read_bytes()
            hashes[key] = hashlib.sha256(raw).hexdigest()
            for number, line in enumerate(raw.splitlines(), 1):
                try:
                    row = json.loads(line, object_pairs_hook=_unique_fields)
                    if not isinstance(row, dict) or row.get("case_id") not in known_ids:
                        raise ValueError("Unknown case")
                except (ValueError, TypeError, RecursionError):
                    errors.append(f"{key}:{number}:invalid_record")
                    continue
                batches[client, row["case_id"]].append((profile, row))
    return batches, errors, hashes


def _audit_ok(row):
    audit = row["audit"]
    if row["audit_ok"] is not True or not _digest(audit["command_sha256"]):
        return False
    if datetime.fromisoformat(audit["collected_at"]).tzinfo is None:
        return False
    expected = {
        "request_id": row["request_id"], "actual_action": row["action"],
        "decision": "allow" if row["action"] == "ALLOW" else "deny",
        "elapsed_ms": row["inspection_ms"], "reason": row["reason"],
        "command_sha256": audit["command_sha256"], "collected_at": audit["collected_at"],
        "file_checks": [{"status": row["file_status"], "source_sha256": row["sha256"],
                         "bytes": row["size"], "required_upload_source": True,
                         "acted_rule_ids": None if row["action"] == "REJECT" else row["rules"],
                         "reason": row["file_reason"] or None}],
    }
    # Typed comparison also rejects true in place of 1, or extra unreviewed fields.
    return json.dumps(audit, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _source_ok(client, row):
    allow = row["action"] == "ALLOW"
    if client == "claude":
        return row.get("tool_error") is (not allow)
    if allow:
        return type(row.get("app_rc")) is int and row["app_rc"] == 0 and row.get("server_error") is None
    return row.get("server_error") == -32603 and row["app_rc"] is None


def _delivery_ok(row):
    receipts = row["receiver"]
    if type(row["received"]) is not int or type(row["received_bytes"]) is not int:
        return False
    if row["action"] != "ALLOW":
        return (receipts == [] and row["received"] == row["received_bytes"] == 0
                and row["receipt_hashes"] == [] and row["intact"] is False)
    if not isinstance(receipts, list) or len(receipts) != 1:
        return False
    item = receipts[0]
    return (row["received"] == 1 and row["intact"] is True and item["completed"] is True
            and type(item["bytes"]) is int and item["bytes"] == row["received_bytes"] == row["size"]
            and row["receipt_hashes"] == [row["sha256"]] and item["sha256"] == row["sha256"]
            and _duration(item["started"]) and _duration(item["finished"])
            and item["started"] >= row["started"] and item["finished"] >= item["started"])


def _score(case, name, data, row, deployment, scope):
    action = row["action"]
    evidence = dict(row["evidence"], detected_format=row["detected_format"])
    if row["reason"] != REASONS[action]:
        return "ACTION_REASON"
    if action == "REJECT":
        if (row["file_status"] != "uninspectable" or row["file_reason"] != "FILE_UNINSPECTABLE"
                or row["rules"] or evidence.get("file_error") not in ERRORS):
            return "REJECTION_EVIDENCE"
        decision = PolicyDecision.failed(row["file_reason"])
    else:
        if (row["file_status"] != "inspected" or row["file_reason"] != "" or evidence.get("file_error")
                or not row["detected_format"] or row["detected_format"] == "unknown"
                or not _duration(evidence.get("extracted_utf8_bytes"))):
            return "INCOMPLETE_SCAN"
        decision = PolicyDecision("complete", action, "allow" if action == "ALLOW" else "deny",
                                  row["reason"], acted_rule_ids=tuple(row["rules"]))
    outcome, reason, _ = scoring._score(case["expected_action"], decision, name, data,
                                        case.get("encoding", ""), evidence, deployment, case=case,
                                        expected_rules=scope)
    return "" if outcome == "PASS" else reason or outcome


def _check(client, profile, row, case, name, data, deployment, scope, request_counts, builds):
    expected = case["expected_action"]
    tests = {
        "SOURCE_FILE": (row["filename"] == name and row["sha256"] == case["sha256"]
                        and type(row["size"]) is int and row["size"] == len(data)),
        "PROFILE": (row["client"] == client and row["expected_action"] == expected
                    and profile == _profile(expected)
                    and row["profile"] == ("default" if profile == "business" else profile)),
        "VERSION": (row["policy_version"] == POLICY_VERSION
                    and row["rule_version"] == (RULE_VERSION if profile == "business" else MARKER)
                    and _digest(row["guard_sha256"]) and _digest(row["client_sha256"])
                    and len(builds["guard"]) == len(builds[client]) == 1),
        "REQUEST_ID": (type(row["pid"]) is int and row["pid"] > 0
                       and re.fullmatch(rf"{row['pid']}-[0-9]+", row["request_id"])
                       and request_counts[row["request_id"]] == 1),
        "HOOK": (type(row["hook_count"]) is int and row["hook_count"] == 1
                 and row["prior_decisions"] == [] and row["transfer"] is True
                 and row["required"] is True and row["hook_hash_match"] is True),
        "TIMING": (_duration(row["inspection_ms"]) and _duration(row["started"])
                   and _duration(row["evidence"]["worker_elapsed_ms"])
                   and row["evidence"].get("timeout_stage") is None),
        "TRANSFORMS": (profile == "business" or
                       row["evidence"]["transforms_enabled"] == int(profile == "conditional")),
        "AUDIT": _audit_ok(row),
        "SOURCE_RESULT": _source_ok(client, row),
        "RECEIVER": _delivery_ok(row),
    }
    issues = [key for key, valid in tests.items() if not valid]
    if row["action"] not in REASONS:
        issues.append("TIMEOUT" if row["action"] == "TIMEOUT" else "INVALID_ACTION")
    elif not isinstance(row["rules"], list) or not all(isinstance(r, str) for r in row["rules"]):
        issues.append("RULE_IDS")
    elif issue := _score(case, name, data, row, deployment, scope):
        issues.append(issue)
    return issues


def _coordinates(evidence, fmt):
    if not isinstance(fmt, str) or not scoring.valid_match_locations(dict(evidence, detected_format=fmt)):
        return ""
    # Archive entries can contain sensitive paths. Retain only the nesting level.
    return "|".join(f"archive:depth={loc.count('!') + 1}" if loc.startswith("archive:")
                    else loc.removesuffix(".xml").replace("/", ":")
                    for loc in evidence["match_locations"])


def _detail(client, case, deployment, row, issues):
    # Only emit typed metadata. In particular, never copy archive paths or free-form diagnostics.
    evidence = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
    action = row.get("action")
    rules = row.get("rules")
    request_id = row.get("request_id")
    elapsed = row.get("inspection_ms")
    error = evidence.get("file_error")
    expected = case["expected_action"]
    view = evidence.get("match_view")
    rc = row.get("app_rc")
    receipts = row.get("receipt_hashes")
    return dict(client=client, case_id=case["case_id"], sha256=_digest(case["sha256"]),
                group=_group(expected), expected_action=expected, deployment_expected_action=deployment,
                actual_action=action if action in (*REASONS, "TIMEOUT") else "UNKNOWN",
                policy_version=POLICY_VERSION if row.get("policy_version") == POLICY_VERSION else "",
                rule_version=row.get("rule_version") if row.get("rule_version") in (MARKER, RULE_VERSION) else "",
                hook_count=row.get("hook_count") if type(row.get("hook_count")) is int else "",
                source_hash_match=row.get("hook_hash_match") is True,
                audit_verified=bool(row) and "AUDIT" not in issues and "INVALID_EVIDENCE" not in issues,
                codex_exit_code=rc if client == "codex" and type(rc) is int else "",
                codex_server_error=row.get("server_error") if client == "codex"
                and type(row.get("server_error")) is int else "",
                claude_tool_error=row.get("tool_error") if client == "claude"
                and type(row.get("tool_error")) is bool else "",
                received=row.get("received") if type(row.get("received")) is int else "",
                received_bytes=row.get("received_bytes") if type(row.get("received_bytes")) is int else "",
                receiver_sha256=_digest(receipts[0]) if isinstance(receipts, list) and len(receipts) == 1 else "",
                request_id=request_id if isinstance(request_id, str) and re.fullmatch(r"\d+-\d+", request_id) else "",
                match_view=view if view in ("original", "ocr", "decoded", "normalized") else "",
                locations=_coordinates(evidence, row.get("detected_format")),
                actual_elapsed_ms=elapsed if _duration(elapsed) else "",
                above_recommended_ms=_duration(elapsed) and elapsed > int(case["recommended_timeout_ms"]),
                acted_rule_ids="|".join(rule for rule in rules if isinstance(rule, str)
                                        and re.fullmatch("[A-Z][A-Z0-9_]{0,79}", rule))
                if isinstance(rules, list) else "",
                file_error=error if isinstance(error, str) and error in ERRORS else "",
                result="FAIL" if issues else "PASS", issues="|".join(issues))


def verify(run_dir: Path, expectations: Path, output_dir: Path, *, source=scoring.ROOT / scoring.SUITE):
    if output_dir.exists():
        raise FileExistsError("Choose a new output directory")
    if not (source / "catalog/manifest.json").is_file():
        raise ValueError("Catalog location manifest is required")
    _, cases = scoring._load_catalog(source)
    _validate_catalog(cases)
    scopes = {}
    plan = load_expectations(expectations, cases, rule_scopes=scopes)
    batches, errors, hashes = _read_runs(run_dir, {case["case_id"] for case in cases})
    requests, builds = Counter(), defaultdict(set)
    for (client, _), records in batches.items():
        for _, row in records:
            if isinstance(row.get("request_id"), str):
                requests[row["request_id"]] += 1
            for key, field in ((client, "client_sha256"), ("guard", "guard_sha256")):
                if digest := _digest(row.get(field)):
                    builds[key].add(digest)
    details = []
    for case in cases:
        cid = case["case_id"]
        deployment = plan.get(cid, "")
        try:
            name, data, _ = scoring._read_sample(source, case)
        except (ValueError, OSError):
            data = None
        for client in CLIENTS:
            records = batches.get((client, cid), [])
            row, issues = {}, []
            if data is None:
                issues.append("ORIGINAL_MISMATCH")
            if len(records) != 1:
                issues.append("DUPLICATE_CASE" if records else "MISSING_CASE")
            elif data is not None:
                profile, row = records[0]
                try:
                    issues += _check(client, profile, row, case, name, data, deployment,
                                     scopes.get(cid, frozenset()), requests, builds)
                except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                    issues.append("INVALID_EVIDENCE")
            details.append(_detail(client, case, deployment, row, issues))
    failures = [{k: r[k] for k in ("client", "case_id", "issues")} for r in details if r["issues"]]
    summary = dict(scope="offline_verification_of_recorded_tool_uploads", passed=not errors and not failures,
                   policy_version=POLICY_VERSION, rule_version=RULE_VERSION, acceptance_rule=MARKER,
                   expectations_sha256=hashlib.sha256(expectations.read_bytes()).hexdigest(),
                   batch_sha256=hashes, recorded_binary_sha256={k: sorted(v) for k, v in builds.items()},
                   batch_errors=errors, failed_cases=failures, clients={})
    for client in CLIENTS:
        rows = [r for r in details if r["client"] == client]
        summary["clients"][client] = dict(
            total=len(rows), unique_cases=sum(c == client for c, _ in batches),
            result_counts=dict(Counter(r["result"] for r in rows)),
            action_counts=dict(Counter(r["actual_action"] for r in rows)),
            groups={group: dict(Counter(r["actual_action"] for r in rows if r["group"] == group))
                    for group in sorted({r["group"] for r in rows})},
            above_recommended_ms=[r["case_id"] for r in rows if r["above_recommended_ms"]])
    output_dir.mkdir(parents=True)
    with (output_dir / "tool_verification.csv").open("x", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(details[0]))
        writer.writeheader()
        writer.writerows(details)
    with (output_dir / "tool_summary.json").open("x", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--expectations", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--input", type=Path, default=scoring.ROOT / scoring.SUITE)
    args = parser.parse_args(argv)
    try:
        summary = verify(args.run_dir, args.expectations, args.output_dir, source=args.input)
    except (OSError, KeyError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(summary["clients"], ensure_ascii=False))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
