"""File signatures select a strict parser, including inside bounded archives."""
import gzip
from io import BytesIO
import struct
import time
from types import SimpleNamespace
from zipfile import ZIP_DEFLATED, ZipFile, crc32

import pytest

from scripts.probe_gateway_limits import _pdf
from transpect_trace.protect import archive_extract, file_extract
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.desktop_bridge import DesktopDLPBridge
from transpect_trace.protect.file_worker import IsolatedFileInspector
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine
from transpect_trace.protect.request_budget import request_scope


RULE = {"id": "TEST_EXACT_BLOCK", "match": "AI_GATEWAY_TEST_BLOCK",
        "case_sensitive": True, "action": "BLOCK"}
MARKER = RULE["match"]


def _zip(*entries):
    out = BytesIO()
    with ZipFile(out, "w", ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return out.getvalue()


def _office(root="word/document.xml", text=MARKER, *extra):
    return _zip(("[Content_Types].xml", "<Types/>"),
                (root, f"<p><t>{text[:4]}</t><t>{text[4:]}</t></p>"), *extra)


@pytest.mark.parametrize("name,payload,fmt,location", [
    ("invoice.txt", _pdf(12), "pdf", "pdf:page=12"),
    ("records.dat", _office(), "docx", "office:word/document.xml"),
    ("records.zip", _office(), "docx", "office:word/document.xml"),
    ("no_suffix", _office("xl/workbook.xml"), "xlsx", "office:xl/workbook.xml"),
    ("report.docx", _office("ppt/presentation.xml"), "pptx", "office:ppt/presentation.xml"),
    ("notes.txt", br"{\rtf1\ansi AI_GATE{\b WAY_TEST_BLOCK}}", "rtf", "rtf:body"),
], ids=["pdf", "word", "word-as-zip", "excel", "powerpoint", "rtf"])
def test_renamed_documents_reach_content_policy(name, payload, fmt, location):
    timings = {}
    result = GatewayAcceptanceEngine(RULE).evaluate_file(name, payload, timings=timings)
    assert result.actual_action == "BLOCK" and result.acted_rule_ids == (RULE["id"],)
    assert timings["detected_format"] == fmt and timings["format_mismatch"] == 1
    assert timings["match_locations"] == [location]


def test_renamed_document_is_not_blocked_based_on_filename_or_signature_alone():
    engine = ContentDLPEngine(ocr_mode="off")
    for name, mismatch in [("internal.DOCX", 0), ("internal.dat", 1)]:
        timings = {}
        clean = engine.inspect_file_bytes(name, _office(text="public notes"), timings=timings)
        assert clean.decision == "ALLOW"
        assert timings["detected_format"] == "docx" and timings["format_mismatch"] == mismatch
        sensitive = engine.inspect_file_bytes(name, _office(text="email=employee@example.org"))
        assert "EMAIL" in sensitive.rule_ids and not sensitive.inspection_failure


def test_renamed_archive_preserves_member_names_and_single_budget(monkeypatch):
    doc = _office()
    payload = _zip(("nested.txt", _zip(("report.dat", doc))))
    gate = GatewayAcceptanceEngine(RULE)
    timings = {}
    assert gate.evaluate_file("bundle.bin", payload, timings=timings).actual_action == "BLOCK"
    assert timings["archive_members_scanned"] == 4
    assert timings["detected_format"] == "zip" and timings["format_mismatch"] == 1
    assert timings["archive_format_mismatches"] == 2
    assert timings["match_locations"] == ["archive:nested.txt!report.dat!office:word/document.xml"]
    for key, limit in [("MAX_MEMBERS", 3), ("MAX_DEPTH", 2),
                       ("MAX_EXPANDED_BYTES", timings["archive_expanded_bytes"] - 1)]:
        with monkeypatch.context() as context:
            context.setattr(archive_extract, key, limit)
            assert gate.evaluate_file("bundle.bin", payload).actual_action == "REJECT"


@pytest.mark.parametrize("name,mismatches", [("invoice.txt", 1), ("invoice.PDF", 0)])
def test_archive_member_mismatch_keeps_the_outer_format(name, mismatches):
    timings = {}
    result = GatewayAcceptanceEngine(RULE).evaluate_file("bundle.zip", _zip((name, _pdf(1))), timings=timings)
    assert result.actual_action == "BLOCK" and timings["match_locations"] == [f"archive:{name}!pdf:page=1"]
    assert timings["detected_format"] == "zip" and timings["format_mismatch"] == 0
    assert timings["archive_format_mismatches"] == mismatches


def test_archive_mismatches_count_does_not_disclose_member_names_or_hide_a_partial_failure():
    gate = GatewayAcceptanceEngine(RULE)
    for extra, action in [([], "ALLOW"), ([("unknown.bin", b"\x01")], "REJECT")]:
        timings = {}
        data = _zip(("private-name.dat", _office(text="public")), *extra)
        assert gate.evaluate_file("bundle.zip", data, timings=timings).actual_action == action
        assert timings["archive_format_mismatches"] == 1 and "private-name" not in repr(timings)


@pytest.mark.parametrize("name", ["invoice.txt", "invoice.dat", "invoice.pdf"])
def test_default_pdf_budget_follows_bytes_and_respects_the_enclosing_request(monkeypatch, name):
    gate = GatewayAcceptanceEngine(RULE)
    desktop = DesktopDLPBridge({}, SimpleNamespace(save=lambda *a, **kw: None), gate)
    data = _pdf(1)
    seen = []
    parse = file_extract._extract_pdf

    def record_budget(payload, **kwargs):
        seen.append(kwargs["deadline"])
        return parse(payload, **kwargs)

    monkeypatch.setattr(file_extract, "_extract_pdf", record_budget)
    started = time.monotonic()
    assert gate.evaluate_file(name, data).actual_action == "BLOCK"
    assert seen[-1] - started == pytest.approx(60, abs=1)
    started = time.monotonic()
    assert desktop.evaluate_attachment(name, data).decision == "BLOCK"
    assert seen[-1] - started == pytest.approx(60, abs=1)
    with request_scope(seconds=3, inspection_seconds=2) as outer:
        assert desktop.evaluate_attachment(name, data).decision == "BLOCK"
        assert seen[-1] == outer.inspect_by
        assert gate.evaluate_file(name, data, deadline=outer.deadline).actual_action == "BLOCK"
        assert seen[-1] == outer.inspect_by


def test_isolated_worker_dispatch_uses_pdf_signature_without_relaxing_ordinary_files(monkeypatch):
    # Record the supervisor's actual IPC budget without sleeping or spawning.
    worker = IsolatedFileInspector(ocr_mode="off")
    sent = []
    result = ContentDLPEngine().inspect_text("public")
    monkeypatch.setattr(worker, "_start_locked", lambda: None)
    monkeypatch.setattr(worker, "_parent", SimpleNamespace(
        send=sent.append, poll=lambda wait: True, recv=lambda: ("result", result, {}, None)))
    for payload, seconds in [(_pdf(1), 60), (b"public", 5), (b"%PDF-1.4\nbroken", 5)]:
        assert worker.inspect_file_bytes("notes.txt", payload) is result
        assert sent[-1][3] == pytest.approx(seconds, abs=0.5)


def test_renamed_pdf_inside_a_compressed_stream_keeps_the_archived_page_limit(monkeypatch):
    data = _pdf(2)
    monkeypatch.setattr(file_extract, "MAX_ARCHIVE_PDF_PAGES", 1)
    gate = GatewayAcceptanceEngine(RULE)
    assert gate.evaluate_file("a.dat", data).actual_action == "BLOCK"
    timings = {}
    assert gate.evaluate_file("a.txt", gzip.compress(data), timings=timings).actual_action == "REJECT"
    assert timings["file_error"] == "PDF page limit"


@pytest.mark.parametrize("name,payload", [
    ("fake.docx", _zip(("notes.txt", "public"))),
    ("broken.txt", b"%PDF-1.7\n" + MARKER.encode()),
    ("conflict.txt", _pdf(1) + _zip(("public.txt", "public"))),
    ("broken.dat", _office()[:-5]),
    ("partial.dat", _zip(("word/document.xml", "<p>public</p>"))),
    ("two-roots.zip", _office("word/document.xml", MARKER, ("xl/workbook.xml", "<root/>"))),
    ("conflict.dat", _zip(("[Content_Types].xml", '<Types><Override PartName="/xl/workbook.xml" '
                            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                            '</Types>'), ("word/document.xml", "<p><t>public</t></p>"))),
    ("fake.dat", _zip(("[Content_Types].xml", "<html/>"), ("word/document.xml", "<p><t>public</t></p>"))),
    ("active.bin", _office("word/document.xml", MARKER, ("word/vbaProject.bin", b"macro"))),
    ("invalid.bin", _zip(("file.txt", MARKER), ("unknown.bin", b"\x00\xff"))),
    ("unknown.bin", b"plain bytes"),
], ids=["fake-word", "bad-pdf", "polyglot", "truncated", "partial-office", "two-roots",
        "conflicting-manifest", "fake-manifest", "active-content", "unknown-member", "unknown-format"])
def test_unsupported_or_incomplete_files_do_not_fall_back_to_another_parser(name, payload):
    result = GatewayAcceptanceEngine(RULE).evaluate_file(name, payload)
    assert result.actual_action == "REJECT" and result.inspection_failure == "FILE_UNINSPECTABLE"
    assert not result.acted_rule_ids


def test_office_detection_keeps_the_zip_integrity_checks():
    visible = b"<p><t>public</t></p>"
    data = bytearray(_zip(("word/document.xml", visible + MARKER.encode()),
                          ("[Content_Types].xml", "<Types/>")))
    # A ZIP reader that simply trusts these lengths will return a clean XML
    # prefix even though the complete compressed stream has more output.
    for offset in (14, data.index(b"PK\x01\x02") + 16):
        struct.pack_into("<L", data, offset, crc32(visible))
        struct.pack_into("<L", data, offset + 8, len(visible))
    gate = GatewayAcceptanceEngine(RULE)
    for payload in (bytes(data), _office("word/document.xml", "public", ("folder/", MARKER))):
        assert gate.evaluate_file("report.zip", payload).actual_action == "REJECT"


def test_renamed_image_requires_ocr():
    payload = b"\x89PNG\r\n\x1a\n" + b"pixels"
    assert GatewayAcceptanceEngine(RULE).evaluate_file("report.txt", payload).actual_action == "REJECT"

    def ocr(ext, data, **kwargs):
        assert ext == ".png" and data == payload
        return MARKER

    assert GatewayAcceptanceEngine(RULE, ocr=ocr).evaluate_file("report.txt", payload).actual_action == "BLOCK"


def test_text_suffix_is_not_evidence_that_opaque_data_is_text():
    metrics = {}
    verdict = ContentDLPEngine().inspect_file_bytes("notes.txt", b"\x01\x02\x80\xff", timings=metrics)
    assert verdict.inspection_failure == "FILE_UNINSPECTABLE"
    assert metrics["detected_format"] == "unknown"
