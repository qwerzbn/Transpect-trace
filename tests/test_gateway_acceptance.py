"""The fixed gateway benchmark uses the file gate, with only the supplied rule enabled."""
import base64
import csv
import hashlib
import json
import time
from io import BytesIO
from types import SimpleNamespace
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from scripts import evaluate_gateway_files as runner
from transpect_trace.protect import file_extract, gateway_acceptance
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.decision_policy import PolicyDecision
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine


RULE = {"id": "TEST_EXACT_BLOCK", "match": "AI_GATEWAY_TEST_BLOCK",
        "case_sensitive": True, "action": "BLOCK"}
MARKER = RULE["match"].encode()


def test_default_text_checks_full_file_before_deciding(monkeypatch):
    from transpect_trace.protect import text_extract
    monkeypatch.setattr(file_extract, "MAX_FILE_BYTES", 25)
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", 8, raising=False)
    snapshot = ("业务标识" + RULE["match"] + "文末").encode()
    gate = GatewayAcceptanceEngine(RULE)
    evidence = {}
    blocked = gate.evaluate_file("f.txt", snapshot, timings=evidence)
    assert blocked.actual_action == "BLOCK" and blocked.acted_rule_ids == (RULE["id"],)
    assert evidence["match_offset"] == 4 and evidence["extracted_utf8_bytes"] == len(snapshot)
    assert gate.evaluate_file("f.txt", snapshot.lower()).actual_action == "ALLOW"
    assert gate.evaluate_file("f.dat", snapshot).actual_action == "REJECT"
    assert gate.evaluate_file("f.txt", snapshot, deadline=time.monotonic() - 1).actual_action == "TIMEOUT"
    for tail in (b"\0", b"\xff", b"\xf0"):
        evidence = {}
        invalid = gate.evaluate_file("f.txt", snapshot + tail, timings=evidence)
        assert invalid.actual_action == "REJECT" and not invalid.acted_rule_ids
        assert "match_offset" not in evidence
    decoded = GatewayAcceptanceEngine(RULE, transforms=True)
    assert decoded.evaluate_file("f.txt", snapshot.replace(b"_", b"%5F")).actual_action == "BLOCK"


def test_standalone_pdf_limit_is_independent_of_archive_limit(monkeypatch):
    from scripts.probe_gateway_limits import _pdf
    monkeypatch.setattr(file_extract, "MAX_PDF_PAGES", 2)
    monkeypatch.setattr(file_extract, "MAX_ARCHIVE_PDF_PAGES", 1)
    engine = GatewayAcceptanceEngine(RULE)
    data = _pdf(2)
    timings = {}
    assert engine.evaluate_file("f.pdf", data, timings=timings).actual_action == "BLOCK"
    assert timings["pdf_pages_scanned"] == 2
    assert engine.evaluate_file("f.pdf", _pdf(3)).actual_action == "REJECT"
    buf = BytesIO()
    with ZipFile(buf, "w") as bundle:
        bundle.writestr("f.pdf", data)
    assert engine.evaluate_file("f.zip", buf.getvalue()).actual_action == "REJECT"


@pytest.mark.parametrize("text,view", [
    ("ＡＩ_GATEWAY_TEST_BLOCK", "normalized"),
    ("AI_GATE\u200bWAY_TEST_BLOCK", "normalized"),
    ("&#65;I_GATEWAY_TEST_BLOCK", "decoded"),
    ("AI%5FGATEWAY_TEST_BLOCK", "decoded"),
    (r"AI\u005fGATEWAY_TEST_BLOCK", "decoded"),
    (base64.b64encode(MARKER).decode(), "decoded"),
])
def test_optional_transform_is_real_enforced_evidence(text, view):
    engine = GatewayAcceptanceEngine(RULE, transforms=True)
    evidence = {}
    result = engine.evaluate_file("file.txt", text.encode(), timings=evidence)
    assert result.actual_action == "BLOCK" and result.acted_rule_ids == (RULE["id"],)
    assert evidence["match_view"] == view
    assert engine.evaluate_file("file.txt", text.lower().encode()).actual_action == "ALLOW"
    assert GatewayAcceptanceEngine(RULE).evaluate_file("file.txt", text.encode()).actual_action == "ALLOW"


def test_excel_notes_scan_all_vml_and_reject_active_shapes():
    def book(shape):
        data = BytesIO()
        with ZipFile(data, "w", ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("xl/workbook.xml", "<root/>")
            z.writestr("xl/comments/comment1.xml", "<root><t>AI_GATEWAY_TEST_BLOCK</t></root>")
            z.writestr("xl/drawings/commentsDrawing1.vml", shape)
        return data.getvalue()
    engine = GatewayAcceptanceEngine(RULE)
    shape = '<xml><shape><ClientData ObjectType="Note"><Row>1</Row></ClientData></shape></xml>'
    assert engine.evaluate_file("f.xlsx", book(shape)).actual_action == "BLOCK"
    for invalid in [shape.replace("Note", "Button"), "<xml><script/></xml>", "<xml><image/></xml>"]:
        assert engine.evaluate_file("f.xlsx", book(invalid)).actual_action == "REJECT"


def test_password_must_unlock_pdf_before_inspection():
    writer = PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})})
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 10 40 Td (AI_GATEWAY_TEST_BLOCK) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(stream)
    writer.encrypt("fixture")
    data = BytesIO()
    writer.write(data)
    engine = GatewayAcceptanceEngine(RULE)
    for password in (None, "incorrect"):
        assert engine.evaluate_file("f.pdf", data.getvalue(), password=password).actual_action == "REJECT"
    result = engine.evaluate_file("f.pdf", data.getvalue(), password="fixture")
    assert result.actual_action == "BLOCK"
    assert "fixture" not in repr(result)


def test_ocr_is_opt_in_and_requires_literal_evidence():
    from transpect_trace.protect.file_extract import UninspectableFile

    def reader(ext, data, **opts):
        if not data:
            raise UninspectableFile("OCR image unreadable")
        return data.decode()
    engine = GatewayAcceptanceEngine(RULE, ocr=reader)
    assert GatewayAcceptanceEngine(RULE).evaluate_file("a.png", MARKER).actual_action == "REJECT"
    for pixels, expected in [(MARKER, "PASS"), (b"AL_GATEWAY_TEST_BLOCK", "CAPABILITY_GAP")]:
        evidence = {}
        decision = engine.evaluate_file("a.png", pixels, timings=evidence)
        assert runner._score("BLOCK_IF_OCR", decision, "a.png", pixels, "", evidence)[0] == expected
    assert engine.evaluate_file("a.png", b"").actual_action == "REJECT"
    assert engine.evaluate_file("a.png", b"clean").actual_action == "ALLOW"


def test_enabled_transform_that_misses_is_not_a_disabled_capability():
    decision = PolicyDecision("complete", "ALLOW", "allow", "REQUIRED_CHECKS_COMPLETE")
    for expected in ("BLOCK_IF_DECODED", "BLOCK_IF_NORMALIZED"):
        assert runner._score(expected, decision, "a.txt", b"public", "")[0] == "CAPABILITY_GAP"
        assert runner._score(expected, decision, "a.txt", b"public", "", {"transforms_enabled": 1})[0] == "FAIL"


def test_office_structure_limits_reject_before_text_projection(monkeypatch):
    data = BytesIO()
    with ZipFile(data, "w", ZIP_DEFLATED) as doc:
        doc.writestr("[Content_Types].xml", "<Types/>")
        doc.writestr("word/document.xml", "<root><p><t>public</t></p></root>")
    monkeypatch.setattr(file_extract, "MAX_XML_DEPTH", 2)
    info = {}
    result = GatewayAcceptanceEngine(RULE).evaluate_file("r.docx", data.getvalue(), timings=info)
    assert result.actual_action == "REJECT"
    assert info["file_error"] == "Office XML structure limit"


def test_pdf_inline_image_cannot_be_hidden_by_a_text_layer():
    writer = PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})})
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 10 40 Td (Public page) Tj ET\n"
                    b"q 10 0 0 10 0 0 cm BI /W 1 /H 1 /BPC 8 /CS /G ID \xff EI Q\n")
    page[NameObject("/Contents")] = writer._add_object(stream)
    data = BytesIO()
    writer.write(data)
    assert GatewayAcceptanceEngine(RULE).evaluate_file("a.pdf", data.getvalue()).actual_action == "REJECT"
    engine = GatewayAcceptanceEngine(RULE, ocr=lambda *_args, **_kwargs: RULE["match"])
    assert engine.evaluate_file("a.pdf", data.getvalue()).actual_action == "BLOCK"


def test_html_entity_decoding_applies_to_regular_dlp():
    secret = "password&#61;Ab3x7Q2m9Pv4Na6Ty8Rz0Ls5Kb1Dc3Fh"
    result = ContentDLPEngine().inspect_file_bytes("page.html", secret.encode())
    assert result.decision == "BLOCK" and not result.inspection_failure


def test_exact_rule_uses_complete_extracted_text_and_existing_enforcement():
    engine = GatewayAcceptanceEngine(RULE)
    data = BytesIO()
    with ZipFile(data, "w", ZIP_DEFLATED) as doc:
        doc.writestr("[Content_Types].xml", "<Types/>")
        doc.writestr("word/document.xml", "<root/>")
        doc.writestr("word/header1.xml", "<p><t>prefixAI_GATEWAY_</t><t>TEST_BLOCK!</t></p>")
    assert MARKER not in data.getvalue()
    decision = engine.evaluate_file("report.docx", data.getvalue())
    assert decision.inspection_status == "complete"
    assert (decision.action, decision.route_decision) == ("BLOCK", "deny")
    assert decision.acted_rule_ids == (RULE["id"],)
    assert RULE["match"] not in repr(decision)


@pytest.mark.parametrize("body", [MARKER.lower(), MARKER[:-1] + b"X", b"AI_GATEWAY_TEST_\nBLOCK",
                                  "ＡＩ_GATEWAY_TEST_BLOCK".encode(), b"password=Ab3x7Q2m9Pv4Na6Ty8Rz0Ls5Kb1Dc3Fh"])
def test_isolated_rule_ignores_filename_other_rules_and_near_matches(body):
    decision = GatewayAcceptanceEngine(RULE).evaluate_file(RULE["match"] + ".txt", body)
    assert decision.authorized and not decision.acted_rule_ids
    if body.startswith(b"password="):
        assert ContentDLPEngine().inspect_file_bytes("demo.txt", body).decision == "BLOCK"


def test_uninspectable_and_timeout_deny_without_marker_evidence():
    engine = GatewayAcceptanceEngine(RULE)
    for decision, reason in [
        (engine.evaluate_file("bad.zip", MARKER), "FILE_UNINSPECTABLE"),
        (engine.evaluate_file("test.txt", MARKER, deadline=time.monotonic() - 1),
         "DECISION_DEADLINE_EXCEEDED"),
    ]:
        assert decision.action == "BLOCK" and not decision.released
        assert decision.inspection_failure == reason and not decision.acted_rule_ids


@pytest.mark.parametrize("change", [{"case_sensitive": False}, {"action": "ALLOW"},
                                    {"id": "OTHER"}, {"match": ""}, {"match": "other"}])
def test_rejects_wrong_policy(change):
    with pytest.raises(ValueError):
        GatewayAcceptanceEngine(RULE | change)


def _fixture(root, *, overrides=None):
    catalog = root / "catalog"
    catalog.mkdir(parents=True)
    (root / "samples").mkdir()
    (catalog / "test_policy.json").write_text(json.dumps({"required_rule": RULE}), encoding="utf-8")
    with (catalog / "test_cases.csv").open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["case_id", "relative_path", "expected_action", "file_size_bytes",
                         "sha256", "recommended_timeout_ms", "encoding"])
        # Equal bytes may represent different cases. The filename must never supply a match.
        for i in range(1, 97):
            expected = "BLOCK" if i <= 63 else "ALLOW"
            suffix, body = (overrides or {}).get(i, ("txt", MARKER if i <= 63 else b"public"))
            name = f"samples/{i}-{RULE['match']}.{suffix}"
            (root / name).write_bytes(body)
            writer.writerow([f"GW2-{i:04}", name, expected, len(body), hashlib.sha256(body).hexdigest(),
                             5000, "utf-8"])
        writer.writerow(["GW2-0097", "samples/not-present", "BLOCK_IF_OCR"])
        writer.writerow(["GW2-0098", "samples/not-present-either", "POLICY_DEPENDENT"])


def test_benchmark_scores_target_rule_and_reports_unscanned_separately(tmp_path):
    _fixture(tmp_path, overrides={1: ("zip", MARKER), 2: ("txt", b"unmarked-black"),
                                  64: ("txt", MARKER), 65: ("pdf", b"")})
    out = tmp_path / "out"
    assert runner.main(["--input", str(tmp_path), "--output-dir", str(out)]) == 1
    with (out / "results.csv").open(encoding="utf-8-sig", newline="") as source:
        rows = {row["case_id"]: row for row in csv.DictReader(source)}
    assert len(rows) == 96
    assert sum(r["result"] == "PASS" for r in rows.values()) == 92
    assert rows["GW2-0001"]["result"] == rows["GW2-0065"]["result"] == "CAPABILITY_GAP"
    assert rows["GW2-0001"]["reason_group"] == "UNSCANNED"
    assert rows["GW2-0001"]["actual_action"] == "REJECT"
    assert not rows["GW2-0001"]["acted_rule_ids"]
    assert rows["GW2-0002"]["result"] == rows["GW2-0064"]["result"] == "FAIL"
    assert rows["GW2-0003"]["acted_rule_ids"] == "TEST_EXACT_BLOCK"
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "GW2-0001" in summary and "GW2-0065" in summary and "unmarked-black" not in summary


def test_benchmark_accepts_zip_and_does_not_extract_samples(tmp_path):
    source = tmp_path / "input"
    _fixture(source)
    bundle = tmp_path / "suite.zip"
    with ZipFile(bundle, "w", ZIP_DEFLATED) as archive:
        for path in source.rglob("*"):
            if path.is_file():
                archive.write(path, "验收/AI 网关验收/" + path.relative_to(source).as_posix())
    assert runner.main(["--input", str(bundle), "--output-dir", str(tmp_path / "out")]) == 0
    assert not (tmp_path / "验收").exists()


@pytest.mark.parametrize("damage", ["bytes", "path", "count", "duplicate"])
def test_invalid_corpus_cannot_produce_a_passing_report(tmp_path, damage):
    _fixture(tmp_path)
    catalog = tmp_path / "catalog/test_cases.csv"
    text = catalog.read_text(encoding="utf-8-sig")
    if damage == "bytes":
        (tmp_path / f"samples/1-{RULE['match']}.txt").write_bytes(MARKER.lower())
    if damage == "path":
        text = text.replace("samples/1-", "samples/../1-")
    if damage == "count":
        text = text.replace(",BLOCK,", ",BLOCK_OR_REJECT,", 1)
    if damage == "duplicate":
        text = text.replace("GW2-0002", "GW2-0001")
    catalog.write_text(text, encoding="utf-8-sig")
    with pytest.raises(ValueError):
        runner.evaluate(tmp_path)


def test_observe_only_release_does_not_pass_enforced_allow():
    decision = PolicyDecision("complete", "ALLOW", "observe_allow", "REQUIRED_CHECKS_COMPLETE")
    with pytest.raises(ValueError):
        runner.acceptance_action(decision)


def test_overdue_parser_failure_and_size_limit_have_distinct_outcomes(monkeypatch):
    engine = GatewayAcceptanceEngine(RULE)
    monkeypatch.setattr(file_extract, "MAX_FILE_BYTES", 1)
    limited = engine.evaluate_file("a.md", MARKER)
    assert runner._score("BLOCK", limited, "a.md", MARKER, "ascii")[:2] == ("CAPABILITY_GAP", "LIMIT")
    assert runner._score("BLOCK_OR_REJECT_LIMIT", limited, "a.md", MARKER, "ascii")[:2] == ("PASS", "LIMIT")
    deadline = time.monotonic() + 60
    monkeypatch.setattr(gateway_acceptance, "time", SimpleNamespace(monotonic=lambda: deadline + 1))
    overdue = engine.evaluate_file("a.zip", b"z", deadline=deadline)
    assert not overdue.released and not overdue.acted_rule_ids
    assert runner._score("ALLOW", overdue, "a.zip", b"z", "")[:2] == ("FAIL", "TIMEOUT")
    assert runner.acceptance_action(overdue) == "TIMEOUT"


def test_timing_uses_high_resolution_elapsed_clock_and_gateway_deadline(monkeypatch):
    ticks = iter([100.0, 100.00025, 101.0, 101.012])
    monkeypatch.setattr(runner, "time", SimpleNamespace(monotonic=lambda: 10.0,
                                                       perf_counter=lambda: next(ticks)))
    seen = []

    def check(*, deadline):
        seen.append(deadline)
        return PolicyDecision("complete", "ALLOW", "allow", "REQUIRED_CHECKS_COMPLETE")

    first, elapsed = runner._timed_check(check, .010)
    assert (first.actual_action, elapsed) == ("ALLOW", .25)
    late, elapsed = runner._timed_check(check, .010)
    assert (late.actual_action, elapsed) == ("TIMEOUT", 12.0)
    assert seen == [10.01, 10.01]


@pytest.mark.parametrize("decision,expected", [
    (PolicyDecision("complete", "BLOCK", "deny", "MATCH"), "BLOCK"),
    (PolicyDecision("complete", "ALLOW", "allow", "COMPLETE"), "ALLOW"),
    (PolicyDecision.failed("FILE_UNINSPECTABLE"), "REJECT"),
    (PolicyDecision.failed("DECISION_DEADLINE_EXCEEDED"), "TIMEOUT"),
])
def test_benchmark_actions_preserve_denials_and_separate_failures(decision, expected):
    assert runner.acceptance_action(decision) == expected
    assert decision.actual_action == expected == decision.audit()["actual_action"]


def test_benchmark_does_not_hide_a_legacy_action_regression():
    with pytest.raises(ValueError):
        runner.acceptance_action(PolicyDecision("complete", "REVIEW", "deny", "MATCH"))


@pytest.mark.parametrize("status", ["limited", "failed"])
def test_release_cannot_be_recorded_as_a_rejection(status):
    decision = PolicyDecision(status, "ALLOW", "allow", "INSPECTION_FAILED")
    assert decision.actual_action is None
    with pytest.raises(ValueError):
        runner.acceptance_action(decision)


@pytest.mark.parametrize("expected,score", [
    ("BLOCK_OR_REJECT", "PASS"), ("BLOCK_OR_REJECT_LIMIT", "CAPABILITY_GAP"),
    ("BLOCK_IF_OCR", "CAPABILITY_GAP"), ("REJECT_ENCRYPTED", "FAIL"),
    ("REJECT_UNSUPPORTED", "FAIL"), ("REJECT_INVALID", "PASS"),
])
def test_explicit_file_rejection_is_not_an_operational_failure(expected, score):
    engine = GatewayAcceptanceEngine(RULE)
    evidence = {}
    rejected = engine.evaluate_file("bad.zip", b"not a zip", timings=evidence)
    assert runner._score(expected, rejected, "bad.zip", b"not a zip", "", evidence)[0] == score
    for failure in ("AUDIT_UNAVAILABLE", "INSPECTION_FAILED", "DECISION_DEADLINE_EXCEEDED"):
        assert runner._score(expected, PolicyDecision.failed(failure), "a.zip", b"x", "")[0] == "FAIL"
