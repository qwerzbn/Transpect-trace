"""Offline attachment replay exercises the same gate used by native requests."""
import base64
from collections import Counter
import hashlib
import json

import pytest

from scripts import evaluate_gateway_hook as replay
from transpect_trace.protect.codex_hook_gate import CodexHookGate
from transpect_trace.protect.content_dlp import RULE_VERSION


RULE = dict(id="TEST_EXACT_BLOCK", match="AI_GATEWAY_TEST_BLOCK", case_sensitive=True, action="BLOCK")


def _case(root, number, payload, expected, suffix=".txt"):
    relative = f"samples/report-{number}{suffix}"
    (root / "samples").mkdir(exist_ok=True)
    (root / relative).write_bytes(payload)
    return dict(case_id=f"GW2-{number:04d}", relative_path=relative, expected_action=expected,
                file_size_bytes=str(len(payload)), sha256=hashlib.sha256(payload).hexdigest(),
                recommended_timeout_ms="10000", password="catalog-only")


def test_hook_replay_separates_three_profiles_and_verifies_audit(tmp_path, monkeypatch):
    monkeypatch.setenv("TRANSPECT_GATEWAY_CONFIDENTIALITY", "on")
    marker = RULE["match"].encode()
    cases = [
        _case(tmp_path, 1, marker, "BLOCK"),
        _case(tmp_path, 2, base64.b64encode(marker), "ALLOW"),
        _case(tmp_path, 3, base64.b64encode(marker), "BLOCK_IF_DECODED"),
        _case(tmp_path, 4, marker, "POLICY_DEPENDENT"),
        _case(tmp_path, 5, "机密：北斗项目内部报价，不得外传。".encode(), "POLICY_DEPENDENT"),
        _case(tmp_path, 6, b"", "REJECT_INVALID", ".pdf"),
        _case(tmp_path, 7, b"", "ALLOW"),
    ]
    expected = {"GW2-0004": "ALLOW", "GW2-0005": "BLOCK"}
    audit = tmp_path / "audit.jsonl"
    rows = replay._replay(tmp_path, cases, RULE, expected, audit_file=audit, ocr_mode="off",
                          rule_scopes={"GW2-0005": frozenset({"CONFIDENTIAL_DECLARATION"})})
    assert all(r["result"] == "PASS" and r["audit_verified"] for r in rows)
    assert [r["actual_action"] for r in rows] == [
        "BLOCK", "ALLOW", "BLOCK", "ALLOW", "BLOCK", "REJECT", "ALLOW",
    ]
    assert all(r["worker_elapsed_ms"] >= 0 for r in rows)
    assert rows[2]["match_view"] == "decoded"
    assert rows[3]["rule_version"] == RULE_VERSION and rows[3]["acted_rule_ids"] == ""
    assert rows[4]["acted_rule_ids"] == "CONFIDENTIAL_DECLARATION"
    assert rows[4]["detected_format"] == "text"
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert len(records) == len(rows) == len({r["audit_request_id"] for r in rows})
    assert [r["body_sha256"] for r in records] == [r["sha256"] for r in rows]
    assert [r["request_id"] for r in records] == [r["audit_request_id"] for r in rows]
    assert Counter(r["route_decision"] for r in records) == {"deny": 4, "allow": 3}
    assert not any(s in repr(records) for s in (RULE["match"], "北斗", "catalog-only", "report-1.txt"))
    assert "catalog-only" not in repr(rows)


def test_replay_requires_matching_rule_evidence_on_disk(tmp_path, monkeypatch):
    sample = _case(tmp_path, 1, RULE["match"].encode(), "BLOCK")
    append = CodexHookGate.append_audit

    def wrong_rule(gate, record):
        append(gate, {**record, "acted_rule_ids": []})

    monkeypatch.setattr(CodexHookGate, "append_audit", wrong_rule)
    rows = replay._replay(tmp_path, [sample], RULE, {}, audit_file=tmp_path / "audit", ocr_mode="off")
    assert rows[0]["actual_action"] == "BLOCK"
    assert not rows[0]["audit_verified"] and rows[0]["result"] == "FAIL"
    assert rows[0]["reason_group"] == "AUDIT_MISMATCH"


def test_partial_catalog_cannot_pass_as_249(tmp_path):
    sample = _case(tmp_path, 1, b"report", "ALLOW")
    with pytest.raises(ValueError, match="249"):
        replay._validate_catalog([sample])


@pytest.mark.parametrize("name", ["hook_summary.json", "hook_audit.jsonl", "hook_test_cases_run.csv"])
def test_replay_preserves_previous_reports(tmp_path, name):
    existing = tmp_path / name
    existing.write_text("prior evidence", encoding="utf-8")
    with pytest.raises(FileExistsError):
        replay.run_hook(tmp_path, output_dir=tmp_path, expectations_path=tmp_path / "plan.csv")
    assert existing.read_text(encoding="utf-8") == "prior evidence"
