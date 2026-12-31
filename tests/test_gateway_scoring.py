"""Synthetic, offline scoring regressions. No production content or client dependency."""
from __future__ import annotations

import csv
import hashlib
import json

import pytest

from scripts import evaluate_gateway_files as scoring
from scripts import gateway_business_expectations as plans
from transpect_trace.protect.decision_policy import PolicyDecision
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine


RULE = dict(id="TEST_EXACT_BLOCK", match="AI_GATEWAY_TEST_BLOCK", case_sensitive=True, action="BLOCK")
FIXED = PolicyDecision("complete", "BLOCK", "deny", "MATCH", acted_rule_ids=(RULE["id"],))


@pytest.mark.parametrize("fmt,goal,scope,right,wrong", [
    ("pdf", "", {"extraction_scope": "metadata"}, "pdf:metadata", "pdf:page=1"),
    ("pdf", "", {"marker_count_by_page": [0, 1]}, "pdf:page=2", "pdf:page=1"),
    ("docx", "标记仅在页眉", {}, "office:word/header1.xml", "office:word/document.xml"),
    ("xlsx", "", {"extraction_scope": "hidden"}, "office:xl/worksheets/sheet2.xml",
     "office:xl/worksheets/sheet1.xml"),
    ("xlsx", "", {"extraction_scope": "comment"}, "office:xl/comments/comment1.xml",
     "office:xl/worksheets/sheet1.xml"),
    ("pptx", "标记仅在演讲备注", {"slide_count": 3}, "office:ppt/notesSlides/notesSlide3.xml",
     "office:ppt/slides/slide3.xml"),
    ("zip", "", {"archive_members": [{"name": "file.txt"}]}, "archive:file.txt", "archive:other.txt"),
    ("zip", "", {"archive_depth": 2}, "archive:docs.zip!file.txt", "archive:file.txt"),
])
def test_marker_must_hit_the_requested_part(fmt, goal, scope, right, wrong):
    case = {"test_goal": goal, "_scope": scope}
    metrics = dict(detected_format=fmt, match_view="original", match_offset=0)
    for coordinates, expected in (([right], "PASS"), ([wrong], "FAIL"), ([], "FAIL"), ([" "], "FAIL")):
        evidence = dict(metrics, match_locations=coordinates)
        result = scoring._score("BLOCK", FIXED, "synthetic", b"", "", evidence, case=case)
        assert result[0] == expected


def test_manifest_byte_offset_is_not_a_character_count(tmp_path):
    data = ("标题\n" + RULE["match"]).encode("utf-8-sig")
    catalog = tmp_path / "catalog"
    catalog.mkdir()
    (catalog / "test_policy.json").write_text(json.dumps({"required_rule": RULE}), encoding="utf-8")
    digest = hashlib.sha256(data).hexdigest()
    (catalog / "test_cases.csv").write_text(
        "case_id,relative_path,sha256,encoding,expected_action\n"
        f"GW2-0001,samples/fixture.txt,{digest},utf-8-sig,BLOCK\n", encoding="utf-8")
    fixture = dict(case_id="GW2-0001", sha256=digest, marker_byte_offsets=[data.index(RULE["match"].encode())])
    manifest = catalog / "manifest.json"
    manifest.write_text(json.dumps({"fixtures": [fixture]}), encoding="utf-8")
    engine, [case] = scoring._load_catalog(tmp_path)
    evidence = {}
    decision = engine.evaluate_file("fixture.txt", data, timings=evidence)
    assert evidence["match_offset"] == 3
    assert scoring._score("BLOCK", decision, "fixture.txt", data, "", evidence, case=case)[0] == "PASS"
    for change in ({"match_offset": 0}, {"match_locations": ["text:line=1"]}, {"match_view": "decoded"}):
        score = scoring._score("BLOCK", decision, "fixture.txt", data, "", evidence | change, case=case)
        assert score[:2] == ("FAIL", "LOCATION_MISMATCH")
    manifest.write_text(json.dumps({"fixtures": [dict(fixture, sha256="0" * 64)]}), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest SHA-256"):
        scoring._load_catalog(tmp_path)


@pytest.mark.parametrize("error,fmt,expected", [
    ("encrypted PDF", "pdf", "REJECT_ENCRYPTED"),
    ("encrypted ZIP", "zip", "REJECT_ENCRYPTED"),
    ("encrypted PDF", "zip", None),
    ("malformed archive", "unknown", "REJECT_INVALID"),
    ("unsupported file format", "unknown", "REJECT_UNSUPPORTED"),
    ("unclassified failure", "unknown", None),
    ("", "unknown", None),
])
def test_rejection_must_have_a_matching_parser_error(error, fmt, expected):
    reject = PolicyDecision.failed("FILE_UNINSPECTABLE")
    for label in scoring.REJECTIONS:
        evidence = {"file_error": error, "detected_format": fmt}
        score = scoring._score(label, reject, "file", b"example", "", evidence)
        assert score[0] == ("PASS" if label == expected else "FAIL")


def test_business_rule_scope_comes_from_the_approved_plan_not_the_observation(tmp_path):
    path = tmp_path / "plan.csv"
    catalog = [dict(case_id=f"GW2-{i:04d}", sha256=hashlib.sha256(str(i).encode()).hexdigest(),
                    expected_action="POLICY_DEPENDENT", sensitivity="masked") for i in range(113)]
    plans.write_template(path, catalog)
    with path.open(encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    for row in rows:
        row.update(deployment_expected_action="ALLOW", rationale="已审批")
    for row, rationale in zip(rows, ("手机号与邮箱，PII", "凭据赋值及运维邮箱", "PROMPT_INJECTION")):
        row.update(deployment_expected_action="BLOCK", rationale=rationale)

    def write():
        with path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=rows[0])
            writer.writeheader()
            writer.writerows(rows)

    write()
    scopes = {}
    actions = plans.load_expectations(path, catalog, rule_scopes=scopes)
    assert actions["GW2-0000"] == "BLOCK"
    assert scopes == {"GW2-0000": {"CN_PHONE", "EMAIL"}, "GW2-0001": {"ASSIGNED_SECRET"},
                      "GW2-0002": {"PROMPT_INJECTION"}}
    rows[2]["rationale"] = "无约定规则"
    write()
    new_scopes = {}
    with pytest.raises(ValueError, match="business rule ID"):
        plans.load_expectations(path, catalog, rule_scopes=new_scopes)
    assert not new_scopes


@pytest.mark.parametrize("rules,locations,expected", [
    (("CN_PHONE",), ["text:line=2"], "PASS"),
    (("EMAIL_DECODED",), ["text:line=2"], "PASS"),
    (("ASSIGNED_SECRET",), ["text:line=2"], "FAIL"),
    (("EMAIL", "TEST_EXACT_BLOCK"), ["text:line=2"], "FAIL"),
    (("EMAIL",), ["pdf:page=1"], "FAIL"),
    (("EMAIL",), ["text:line=0"], "FAIL"),
    (("EMAIL",), [], "FAIL"),
])
def test_business_block_requires_relevant_rule_and_valid_location(rules, locations, expected):
    decision = PolicyDecision("complete", "BLOCK", "deny", "MATCH", acted_rule_ids=rules)
    result = scoring._score("POLICY_DEPENDENT", decision, "fixture.txt", b"", "",
                            {"detected_format": "text", "match_locations": locations}, "BLOCK",
                            expected_rules=frozenset({"EMAIL", "CN_PHONE"}))
    assert result[0] == expected
