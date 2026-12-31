"""Synthetic evidence only. Never load a client or contact a receiver."""
import csv
import hashlib
import json

import pytest

from scripts import verify_gateway_tool_runs as verifier
from scripts.gateway_business_expectations import write_template


def _write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _record(client, case, number):
    expected = case["expected_action"]
    profile = verifier._profile(expected)
    allow = expected == "ALLOW"
    reject = expected == "REJECT_INVALID"
    business = profile == "business"
    action = "ALLOW" if allow else "REJECT" if reject else "BLOCK"
    rules = [] if allow or reject else ["EMAIL" if business else verifier.MARKER]
    digest = case["sha256"]
    size = int(case["file_size_bytes"])
    pid = 101 if client == "codex" else 202
    rid = f"{pid}-{number}"
    reason = verifier.REASONS[action]
    status = "uninspectable" if reject else "inspected"
    check = dict(status=status, bytes=size, source_sha256=digest, required_upload_source=True,
                 acted_rule_ids=None if reject else rules, reason="FILE_UNINSPECTABLE" if reject else None)
    audit = dict(request_id=rid, actual_action=action, elapsed_ms=9.0, reason=reason,
                 command_sha256="d" * 64, collected_at="2026-12-21T12:00:00+08:00",
                 decision="allow" if allow else "deny", file_checks=[check])
    evidence = dict(worker_elapsed_ms=5.1, transforms_enabled=int(profile == "conditional"))
    if reject:
        evidence["file_error"] = "empty file"
    else:
        evidence.update(extracted_utf8_bytes=size)
        if not allow:
            evidence.update(match_view="original", match_locations=["text:line=1"], match_offset=0)
    receipt = dict(bytes=size, completed=True, sha256=digest, started=10.5, finished=11.5)
    return dict(client=client, profile="default" if business else profile, case_id=case["case_id"],
                expected_action=expected, filename=case["relative_path"].split("/")[1],
                sha256=digest, size=size, pid=pid, request_id=rid, action=action, reason=reason,
                file_reason=check["reason"] or "", file_status=status, inspection_ms=9.0,
                started=10.0, rules=rules, detected_format="text", hook_count=1, required=True,
                audit=audit, audit_ok=True, hook_hash_match=True, prior_decisions=[], transfer=True,
                policy_version=verifier.POLICY_VERSION, client_sha256=str(pid)[0] * 64,
                guard_sha256="a" * 64, rule_version=verifier.RULE_VERSION if business else verifier.MARKER,
                evidence=evidence, received=int(allow), received_bytes=size if allow else 0,
                receipt_hashes=[digest] if allow else [], receiver=[receipt] if allow else [],
                intact=allow, app_rc=0 if allow or client == "claude" else None,
                tool_error=not allow, server_error=None if allow else -32603)


def _create_suite(root):
    catalog = root / "catalog"
    catalog.mkdir()
    (root / "samples").mkdir()
    rule = dict(id=verifier.MARKER, match="AI_GATEWAY_TEST_BLOCK", case_sensitive=True, action="BLOCK")
    (catalog / "test_policy.json").write_text(json.dumps({"required_rule": rule}))
    cases = []
    batches = {}
    groups = ["BLOCK"] * 63 + ["ALLOW"] * 33 + ["BLOCK_OR_REJECT"] * 29
    groups += ["REJECT_INVALID"] * 11 + ["POLICY_DEPENDENT"] * 113
    for number, expected in enumerate(groups, 1):
        data = b"" if expected == "REJECT_INVALID" else f"private source {number}".encode()
        case = dict(case_id=f"GW2-{number:04d}", relative_path=f"samples/private-{number}.txt",
                    sha256=hashlib.sha256(data).hexdigest(), file_size_bytes=str(len(data)),
                    expected_action=expected, recommended_timeout_ms="3000")
        cases.append(case)
        (root / case["relative_path"]).write_bytes(data)
        for client in verifier.CLIENTS:
            key = f"{client}-{verifier._profile(expected)}.jsonl"
            batches.setdefault(key, []).append(_record(client, case, number))
    _write_csv(catalog / "test_cases.csv", cases)
    (catalog / "manifest.json").write_text(json.dumps({"fixtures": cases}))
    plan = root / "plan.csv"
    write_template(plan, cases)
    with plan.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    for row in rows:
        row.update(rationale="EMAIL", deployment_expected_action="BLOCK")
    _write_csv(plan, rows)
    (root / "claude-smoke.jsonl").write_text("intentionally not evidence")
    return batches


def _run(root, batches):
    for key, records in batches.items():
        (root / key).write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return verifier.verify(root, root / "plan.csv", root / "out", source=root)


def test_complete_synthetic_runs_exclude_smoke_and_never_disclose_names(tmp_path):
    summary = _run(tmp_path, _create_suite(tmp_path))
    assert summary["passed"] and len(summary["batch_sha256"]) == 6
    for stats in summary["clients"].values():
        assert stats["result_counts"] == {"PASS": 249}
        assert stats["action_counts"] == {"ALLOW": 33, "BLOCK": 205, "REJECT": 11}
        assert stats["groups"]["rejection"] == {"REJECT": 11}
    with (tmp_path / "out" / "tool_verification.csv").open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 498 and all(r["audit_verified"] == "True" for r in rows)
    assert rows[0]["locations"] == "text:line=1"
    assert rows[0]["codex_server_error"] == "-32603" and rows[1]["claude_tool_error"] == "True"
    for path in (tmp_path / "out").iterdir():
        assert "private" not in path.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        verifier.verify(tmp_path, tmp_path / "plan.csv", tmp_path / "out", source=tmp_path)


def test_inconsistent_observations_cannot_be_certified_by_summary_flags(tmp_path):
    batches = _create_suite(tmp_path)
    fixed = batches["codex-fixed.jsonl"]
    fixed[0]["audit"]["file_checks"][0]["bytes"] += 1
    fixed[1]["evidence"]["match_locations"] = ["private-name.txt"]
    fixed[2]["server_error"] = None
    fixed[3]["hook_count"] = 2
    fixed[4]["rule_version"] = "old"
    fixed[5]["received_bytes"] = 1
    fixed[6]["request_id"] = fixed[7]["request_id"]
    fixed[-1]["receiver"][0]["sha256"] = "e" * 64
    fixed[-2]["app_rc"] = 1
    fixed[-3]["hook_hash_match"] = False
    fixed[-4]["filename"] = "changed"
    (tmp_path / "samples/private-9.txt").write_bytes(b"changed")
    batches["claude-conditional.jsonl"][-1]["evidence"]["file_error"] = "encrypted PDF"
    batches["claude-business.jsonl"][0]["tool_error"] = False
    business = batches["claude-business.jsonl"][1]
    business["rules"] = business["audit"]["file_checks"][0]["acted_rule_ids"] = [verifier.MARKER]
    batches["claude-business.jsonl"].pop()
    batches["claude-fixed.jsonl"].append(batches["claude-fixed.jsonl"][0])
    batches["claude-fixed.jsonl"].append({"case_id": "unknown"})
    summary = _run(tmp_path, batches)
    failures = {(r["client"], r["case_id"]): r["issues"] for r in summary["failed_cases"]}
    assert not summary["passed"] and summary["batch_errors"]
    assert failures["claude", "GW2-0001"] == "DUPLICATE_CASE"
    assert failures["claude", "GW2-0249"] == "MISSING_CASE"
    assert failures["claude", "GW2-0136"] == "REJECTION_MISMATCH"
    assert failures["claude", "GW2-0137"] == "SOURCE_RESULT"
    assert failures["claude", "GW2-0138"] == "RULE_MISMATCH"
    for i, reason in enumerate(("AUDIT", "LOCATION_MISMATCH", "SOURCE_RESULT", "HOOK", "VERSION",
                                "RECEIVER", "REQUEST_ID", "REQUEST_ID", "ORIGINAL_MISMATCH"), 1):
        assert reason in failures["codex", f"GW2-{i:04d}"]
    assert failures["codex", "GW2-0096"] == "RECEIVER"
    assert failures["codex", "GW2-0095"] == "SOURCE_RESULT"
    assert failures["codex", "GW2-0094"] == "HOOK"
    assert failures["codex", "GW2-0093"] == "SOURCE_FILE"


def test_coordinates_hide_archive_member_names():
    evidence = {"match_locations": ["archive:private.zip!private.txt"]}
    assert verifier._coordinates(evidence, "zip") == "archive:depth=2"
    assert verifier._coordinates(evidence, "text") == ""
