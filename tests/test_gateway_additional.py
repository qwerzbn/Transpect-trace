"""Synthetic offline checks for the supplementary gateway benchmark."""
import csv
import hashlib
import json
from zipfile import ZipFile

import pytest

from scripts import evaluate_gateway_additional as runner


def _corpus(root, *, include_fixed=False):
    (root / "samples").mkdir(parents=True)
    catalog = root / "catalog"
    catalog.mkdir()
    rule = {"id": "TEST_EXACT_BLOCK", "action": "BLOCK", "case_sensitive": True,
            "match": "AI_GATEWAY_TEST_BLOCK"}
    (catalog / "test_policy.json").write_text(json.dumps({"required_rule": rule}), encoding="utf-8")
    groups = (["BLOCK_OR_REJECT"] * 28 + ["BLOCK_IF_NORMALIZED"] + ["REJECT_INVALID"] * 11
              + ["POLICY_DEPENDENT"] * 113 + ["BLOCK"] * 63 + ["ALLOW"] * 33)
    with (catalog / "test_cases.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["case_id", "relative_path", "expected_action", "file_size_bytes",
                         "sha256", "recommended_timeout_ms", "encoding", "sensitivity",
                         "actual_elapsed_ms", "actual_action", "result", "notes"])
        for i, expected in enumerate(groups, 1):
            data = b"public"
            if i < 29 or expected == "BLOCK":
                data = rule["match"].encode()
            elif i == 29:
                data = "ＡＩ_GATEWAY_TEST_BLOCK".encode()
            elif i == 41:
                data = b"email: sample@example.org"
            name = f"samples/{i}.pdf" if 30 <= i <= 40 else f"samples/{i}.txt"
            if i <= 153 or include_fixed:
                (root / name).write_bytes(data)
            writer.writerow([f"GW2-{i:04}", name, expected, len(data), hashlib.sha256(data).hexdigest(),
                             5000, "utf-8", "benchmark" if i <= 40 else "raw", "", "", "NOT_RUN", "origin"])


@pytest.mark.parametrize("packed", [False, True])
def test_supplementary_actions_are_independent_and_grouped(tmp_path, packed, capsys):
    source = tmp_path / "cases"
    _corpus(source)
    if packed:
        archive = tmp_path / "suite.zip"
        with ZipFile(archive, "w") as z:
            for path in source.rglob("*"):
                if path.is_file():
                    z.write(path, "验收/AI 网关验收/" + path.relative_to(source).as_posix())
        source = archive
    out = tmp_path / "out"
    assert runner.main(["--input", str(source), "--output-dir", str(out)]) == 0
    summary = capsys.readouterr().out
    assert all(g in summary for g in ("条件拦截", "异常拒绝", "业务策略待定"))
    with (out / "additional-153.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 153
    assert rows[0]["精确标记检测"] == "BLOCK" and rows[0]["业务规则检测"] == "ALLOW"
    assert rows[0]["actual_action"] == "BLOCK" and rows[0]["result"] == "PASS"
    assert rows[28]["精确标记检测"] == "BLOCK"
    assert rows[28]["result"] == "PASS"
    assert rows[28]["match_view"] == "normalized"
    assert rows[28]["acted_rule_ids"] == "TEST_EXACT_BLOCK"
    assert rows[29]["业务规则检测"] == rows[29]["精确标记检测"] == "REJECT"
    assert rows[29]["result"] == "PASS" and not rows[29]["acted_rule_ids"]
    assert rows[29]["未完成扫描的原因"] and not rows[29]["参与判定的业务规则"]
    assert rows[40]["业务规则检测"] == "BLOCK" and rows[40]["参与判定的业务规则"] == "EMAIL"
    assert rows[40]["actual_action"] == "BLOCK" and rows[40]["result"] == "NOT_RUN"
    assert rows[40]["actual_elapsed_ms"] == rows[40]["业务检测耗时（毫秒）"]
    assert rows[40]["精确标记检测"] == rows[41]["业务规则检测"] == "ALLOW"
    assert "sample@example.org" not in str(rows) and "REVIEW" not in str(rows)


def test_additional_group_counts_required(tmp_path):
    _corpus(tmp_path)
    path = tmp_path / "catalog/test_cases.csv"
    path.write_bytes(path.read_bytes().replace(b"REJECT_INVALID", b"POLICY_DEPENDENT", 1))
    with pytest.raises(ValueError):
        runner.evaluate(tmp_path)


def test_all_cases_fill_a_separate_copy_in_catalog_order(tmp_path):
    _corpus(tmp_path, include_fixed=True)
    catalog = tmp_path / "catalog/test_cases.csv"
    original = catalog.read_bytes()
    out = tmp_path / "out"
    assert runner.main(["--all", "--input", str(tmp_path), "--output-dir", str(out)]) == 0
    assert catalog.read_bytes() == original
    with catalog.open(encoding="utf-8-sig", newline="") as f:
        template = list(csv.DictReader(f))
    with (out / "test_cases_run.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(template) == 249
    assert list(rows[0])[:len(template[0])] == list(template[0])
    for case, row in zip(template, rows, strict=True):
        for key in case.keys() - {"actual_action", "actual_elapsed_ms", "result"}:
            assert row[key] == case[key]
        assert row["actual_action"] in {"BLOCK", "ALLOW", "REJECT", "TIMEOUT"}
        assert row["result"] in {"PASS", "FAIL", "CAPABILITY_GAP", "NOT_RUN"}
        assert float(row["actual_elapsed_ms"]) >= 0
    assert sum(r["result"] == "PASS" for r in rows) == 136
    assert sum(r["result"] == "NOT_RUN" for r in rows) == 113
    assert rows[28]["result"] == "PASS"
    assert (out / "summary.md").exists() and (out / "results.csv").exists()


def test_business_expected_is_loaded_before_detection_and_never_inferred(tmp_path):
    _corpus(tmp_path, include_fixed=True)
    out = tmp_path / "run"
    path = tmp_path / "deployment.csv"
    runner.main(["--input", str(tmp_path), "--write-business-template", str(path)])
    with path.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 113 and all(not r["deployment_expected_action"] for r in rows)
    args = ["--all", "--input", str(tmp_path), "--output-dir", str(out), "--expectations", str(path)]
    with pytest.raises(SystemExit):
        runner.main(args)
    assert not out.exists()
    for row in rows:
        row.update(deployment_expected_action="ALLOW", rationale="Approved synthetic policy")
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    assert runner.main(args) == 1
    with (out / "test_cases_run.csv").open(encoding="utf-8-sig", newline="") as f:
        results = list(csv.DictReader(f))
    assert results[40]["expected_action"] == "POLICY_DEPENDENT"
    assert results[40]["deployment_expected_action"] == "ALLOW"
    assert results[40]["result"] == "FAIL" and results[41]["result"] == "PASS"


def test_passwords_are_input_only_and_scenarios_are_separate(tmp_path):
    _corpus(tmp_path, include_fixed=True)
    original = tmp_path / "catalog/test_cases.csv"
    with original.open(encoding="utf-8-sig", newline="") as f:
        template = list(csv.DictReader(f))
    template[29]["expected_action"] = "REJECT_ENCRYPTED"
    template[29]["password"] = "private-test-value"
    with original.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[*template[0], "password"])
        writer.writeheader()
        writer.writerows(template)
    out = tmp_path / "out"
    # This synthetic file is broken, so providing a password cannot make it pass.
    assert runner.main(["--all", "--input", str(tmp_path), "--output-dir", str(out)]) == 1
    for path in out.glob("*.csv"):
        assert "private-test-value" not in path.read_text(encoding="utf-8-sig")
    with (out / "password-scenarios.csv").open(encoding="utf-8-sig", newline="") as f:
        row, = csv.DictReader(f)
    assert row["case_id"] == template[29]["case_id"] and row["result"] != "PASS"
