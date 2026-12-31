"""The reference plan must be complete and independent of the detector's output."""
import csv
from hashlib import sha256

import pytest

from scripts.gateway_business_expectations import load_expectations, write_template
from transpect_trace.protect.content_dlp import RULE_VERSION
from transpect_trace.protect.decision_policy import POLICY_VERSION


@pytest.fixture
def catalog():
    return [
        {"case_id": f"GW2-{i:04d}", "sha256": sha256(str(i).encode()).hexdigest(),
         "relative_path": f"samples/{i}.txt", "sensitivity": "masked" if i % 2 else "raw",
         "comparison_pair_id": f"pair-{i // 2}", "industry": "finance",
         "expected_action": "POLICY_DEPENDENT" if i < 113 else "BLOCK",
         "actual_action": "BLOCK", "deployment_expected_action": "ALLOW",
         "result": "PASS", "rationale": "stale", "password": "do not copy"}
        for i in range(114)]


def _read(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _write(path, rows, fields=None):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields or list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _plan(tmp_path, catalog):
    path = tmp_path / "template.csv"
    write_template(path, catalog)
    rows = _read(path)
    for i, row in enumerate(rows):
        row.update(deployment_expected_action="BLOCK" if i % 3 else "ALLOW",
                   rationale="适用规则及阈值, 见策略文件")
    return rows


def test_template_filters_only_business_cases_and_does_not_overwrite(tmp_path, catalog):
    path = tmp_path / "nested" / "template.csv"
    original = [dict(c) for c in catalog]
    write_template(path, catalog)
    assert catalog == original
    content = path.read_bytes()
    rows = _read(path)
    assert len(rows) == 113
    for row, case in zip(rows, catalog[:-1], strict=True):
        for field in ("case_id", "relative_path", "sha256", "sensitivity", "comparison_pair_id"):
            assert row[field] == case[field]
        assert row["policy_version"] == POLICY_VERSION and row["rule_version"] == RULE_VERSION
        assert row["deployment_expected_action"] == row["rationale"] == ""
        assert not {"actual_action", "result", "password"} & row.keys()
    with pytest.raises(ValueError):
        load_expectations(path, catalog)
    with pytest.raises(FileExistsError):
        write_template(path, catalog)
    assert path.read_bytes() == content


def test_complete_plan_matches_by_id_without_mutation(tmp_path, catalog):
    rows = _plan(tmp_path, catalog)
    path = tmp_path / "approved.csv"
    _write(path, rows[::-1])
    before = path.read_bytes()
    assert load_expectations(path, catalog) == {r["case_id"]: r["deployment_expected_action"] for r in rows}
    assert path.read_bytes() == before


@pytest.mark.parametrize("field,value", [
    ("case_id", "GW2-0113"), ("case_id", "GW2-9999"), ("sha256", "f" * 64),
    ("policy_version", "wrong"), ("rule_version", "wrong"), ("sensitivity", "masked"),
    ("comparison_pair_id", "different"), ("relative_path", "samples/substitute.txt"),
    ("deployment_expected_action", "REJECT"), ("deployment_expected_action", "allow"),
    ("deployment_expected_action", "TIMEOUT"), ("deployment_expected_action", ""),
    ("deployment_expected_action", "BLOCK "), ("rationale", "  "),
])
def test_invalid_business_expectation_rejected(tmp_path, catalog, field, value):
    rows = _plan(tmp_path, catalog)
    rows[0][field] = value
    path = tmp_path / "approved.csv"
    _write(path, rows)
    with pytest.raises(ValueError):
        load_expectations(path, catalog)


@pytest.mark.parametrize("defect", ["missing", "duplicate", "duplicate_header", "observation", "extra_cell"])
def test_incomplete_or_malformed_csv_rejected(tmp_path, catalog, defect):
    rows = _plan(tmp_path, catalog)
    path = tmp_path / "approved.csv"
    fields = list(rows[0])
    if defect == "missing":
        rows.pop()
    if defect == "duplicate":
        rows[0] = rows[1]
    if defect == "duplicate_header":
        fields.append("case_id")
    if defect == "observation":
        fields.append("actual_action")
    _write(path, rows, fields)
    if defect == "extra_cell":
        path.write_bytes(path.read_bytes().rstrip() + b",extra\r\n")
    with pytest.raises(ValueError):
        load_expectations(path, catalog)


def test_partial_catalog_cannot_generate_or_validate_a_plan(tmp_path, catalog):
    path = tmp_path / "approved.csv"
    _write(path, _plan(tmp_path, catalog))
    with pytest.raises(ValueError):
        load_expectations(path, catalog[1:])
    with pytest.raises(ValueError):
        write_template(tmp_path / "partial.csv", catalog[1:])
