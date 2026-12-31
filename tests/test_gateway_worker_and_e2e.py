"""Tests for isolated worker hard cancellation, resident OCR, match locations, and local Hook decisions."""
from __future__ import annotations

from io import BytesIO
import json
import time
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from scripts import bench_gateway_ttft as benchmark, evaluate_gateway_e2e as local_replay, evaluate_gateway_hook
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.file_extract import UninspectableFile
from transpect_trace.protect.file_worker import IsolatedFileInspector
from transpect_trace.protect.gateway_acceptance import (
    GatewayAcceptanceEngine,
    build_acceptance_worker_engine,
)
from transpect_trace.protect.local_ocr import LazyLocalOCR, build_ocr


RULE = {
    "id": "TEST_EXACT_BLOCK",
    "match": "AI_GATEWAY_TEST_BLOCK",
    "case_sensitive": True,
    "action": "BLOCK",
}


def test_lazy_local_ocr_modes_fail_closed_when_unavailable(monkeypatch):
    assert build_ocr("off") is None
    with pytest.raises(ValueError):
        build_ocr("invalid")

    reader = LazyLocalOCR("auto")

    def missing():
        raise ImportError("no ocr runtime")

    monkeypatch.setattr("transpect_trace.protect.local_ocr.LocalOCR", missing)
    timings: dict = {}
    with pytest.raises(UninspectableFile, match="OCR component unavailable"):
        reader(".png", b"\x89PNG\r\n\x1a\n", timings=timings)
    assert timings["ocr_status"] == "unavailable"


def test_sanitized_match_locations_for_pdf_office_archive_and_text():
    engine = GatewayAcceptanceEngine(RULE)

    # 1. PDF page & metadata
    writer = PdfWriter()
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    ref = writer._add_object(font)
    for page_text in ("public page one", "secret AI_GATEWAY_TEST_BLOCK tail"):
        page = writer.add_blank_page(width=400, height=400)
        page[NameObject("/Resources")] = DictionaryObject({
            NameObject("/Font"): DictionaryObject({NameObject("/F1"): ref}),
        })
        stream = DecodedStreamObject()
        stream.set_data(f"BT /F1 12 Tf 10 40 Td ({page_text}) Tj ET".encode("ascii"))
        page[NameObject("/Contents")] = writer._add_object(stream)
    pdf_buf = BytesIO()
    writer.write(pdf_buf)
    pdf_timings: dict = {}
    assert engine.evaluate_file("doc.pdf", pdf_buf.getvalue(), timings=pdf_timings).actual_action == "BLOCK"
    assert pdf_timings["match_locations"] == ["pdf:page=2"]
    assert RULE["match"] not in repr(pdf_timings)

    # 2. OOXML header part
    docx_buf = BytesIO()
    with ZipFile(docx_buf, "w", ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<root><t>clean body</t></root>")
        z.writestr("word/header1.xml", "<root><t>AI_GATEWAY_TEST_BLOCK</t></root>")
    docx_timings: dict = {}
    assert engine.evaluate_file("doc.docx", docx_buf.getvalue(), timings=docx_timings).actual_action == "BLOCK"
    assert docx_timings["match_locations"] == ["office:word/header1.xml"]

    # 3. Archive member -> Office part
    zip_buf = BytesIO()
    with ZipFile(zip_buf, "w", ZIP_DEFLATED) as z:
        z.writestr("nested/report.docx", docx_buf.getvalue())
    zip_timings: dict = {}
    assert engine.evaluate_file("bundle.zip", zip_buf.getvalue(), timings=zip_timings).actual_action == "BLOCK"
    assert zip_timings["match_locations"] == ["archive:nested/report.docx!office:word/header1.xml"]
    assert "decompress_ms" in zip_timings

    # 4. Plain text line number with production business rule
    dlp = ContentDLPEngine()
    txt_timings: dict = {}
    payload = "line1\nline2\nAUTH_TOKEN=6f43d1c8a90e527b04dc719eb26835af\n".encode("utf-8")
    verdict = dlp.inspect_file_bytes("app.env", payload, timings=txt_timings)
    assert verdict.decision == "BLOCK" and "ASSIGNED_SECRET" in verdict.rule_ids
    assert txt_timings["match_locations"] == ["text:line=3"]
    assert "6f43d1c8" not in repr(txt_timings)


def test_isolated_worker_hard_cancellation_and_recovery():
    from functools import partial
    worker = IsolatedFileInspector(
        ocr_mode="off",
        engine_factory=partial(build_acceptance_worker_engine, RULE, False, "off"),
    )
    try:
        worker.warm()
        t_ok: dict = {}
        ok = worker.inspect_file_bytes("ok.txt", b"ordinary text", deadline=time.monotonic() + 3.0, timings=t_ok)
        assert ok.decision == "ALLOW"
        assert t_ok["cancelled"] is False
        assert t_ok.get("peak_memory_bytes", 0) > 0

        t_to: dict = {}
        timed = worker.inspect_file_bytes(
            "slow.txt",
            b"ordinary text",
            deadline=time.monotonic() + 0.010,
            timings=t_to,
            _inject_delay_ms=120.0,
        )
        assert timed.timed_out is True
        assert t_to["cancelled"] is True
        assert t_to["worker_stopped"] is True
        assert t_to["process_closed"] is True
        assert t_to["pipes_closed"] is True
        assert t_to["worker_elapsed_ms"] < 100.0
        killed_pid = t_to["worker_pid"]

        # Automatic clean recovery on a fresh worker PID
        t_rec: dict = {}
        blk = worker.inspect_file_bytes("hit.txt", b"AI_GATEWAY_TEST_BLOCK", deadline=time.monotonic() + 5.0, timings=t_rec)
        assert blk.decision == "BLOCK" and RULE["id"] in blk.rule_ids
        assert t_rec["worker_pid"] != killed_pid
        assert t_rec["match_locations"] == ["text:line=1"]
    finally:
        worker.close()


def test_old_cli_delegates_only_to_local_hook(monkeypatch):
    args = ["--input", "samples", "--expectations", "plan.csv", "--output-dir", "fresh"]
    calls = []
    monkeypatch.setattr(evaluate_gateway_hook, "main", lambda argv: calls.append(argv) or 7)
    assert local_replay.main(args) == 7 and calls == [args]


def test_desktop_spotchecks_keep_timeouts_and_continue(monkeypatch):
    """A slow scan must not swallow the case ID or stop the other checks."""
    import hashlib

    plain = b"public test notes"
    catalog = [{"case_id": f"GW2-{n:04d}", "sha256": hashlib.sha256(plain).hexdigest()}
               for n in range(1, 250)]
    monkeypatch.setattr(local_replay.fixed, "_read_sample", lambda *_: ("public.txt", plain, 5000))
    original = local_replay.DesktopDLPBridge.evaluate_attachment
    calls = []

    def first_late(bridge, name, data):
        calls.append(name)
        if len(calls) == 1:
            raise TimeoutError("DECISION_DEADLINE_EXCEEDED")
        return original(bridge, name, data)

    monkeypatch.setattr(local_replay.DesktopDLPBridge, "evaluate_attachment", first_late)
    rows = local_replay._run_desktop_bridge_spotchecks(None, catalog, RULE, "off")
    assert len(rows) == len(calls) == 10
    assert rows[0]["case_id"] == "GW2-0061"
    assert (rows[0]["actual"], rows[0]["result"]) == ("TIMEOUT", "FAIL")
    assert all(row["actual"] == "ALLOW" and row["archive_round_trip"] for row in rows[1:])


def test_local_hook_attachment_audit_and_denials(tmp_path):
    clean = "常规对账记录\n无敏感字段\n".encode("utf-16")
    secret = b"AUTH_TOKEN=6f43d1c8a90e527b04dc719eb26835af\n"
    zbuf = BytesIO()
    with ZipFile(zbuf, "w", ZIP_DEFLATED) as z:
        z.writestr("config/app.env", secret)
    cases = [
        ("结算说明_UTF16.txt", clean, "ALLOW"),
        ("空日志.txt", b"", "ALLOW"),
        ("空文档.pdf", b"", "REJECT"),
        ("邻里超市参数_无后缀", secret, "BLOCK"),
        ("月结归档.zip", zbuf.getvalue(), "BLOCK"),
        ("delay.txt", b"clean", "TIMEOUT"),
    ]
    with local_replay.LocalHook(tmp_path, ocr_mode="off") as local:
        observations = []
        for name, data, action in cases:
            delayed = action == "TIMEOUT"
            obs = local.inspect_attachment(name, data, deadline_ms=40 if delayed else 10000,
                                           inject_delay_ms=220 if delayed else 0)
            assert obs["actual_action"] == action
            assert obs["released"] == (action == "ALLOW")
            assert obs["route_decision"] == ("allow" if action == "ALLOW" else "deny")
            assert obs["body_bytes"] == len(data)
            if data:
                receipt, archived = local.archive.read(obs["archive_record_id"])
                assert archived == data and receipt.body_sha256 == obs["body_sha256"]
            observations.append(obs)
        assert "ASSIGNED_SECRET" in observations[3]["acted_rule_ids"]
        assert observations[3]["timings"]["match_locations"] == ["text:line=1"]
        assert observations[4]["timings"]["match_locations"] == ["archive:config/app.env"]
        assert observations[5]["timings"]["cancelled"] is True
        assert observations[5]["timings"]["worker_elapsed_ms"] < 180.0
        audit_text = local.audit_file.read_text(encoding="utf-8")
        assert "6f43d1c8" not in audit_text
        rows = [json.loads(line) for line in audit_text.splitlines()]
        assert len(rows) == len(cases)
        for row, obs in zip(rows, observations, strict=True):
            assert row == {key: value for key, value in obs.items() if key != "timings"}


def test_local_hook_password_control_never_audits_credentials(tmp_path):
    from scripts.probe_gateway_limits import _pdf

    password = "fixture-only-password"
    writer = PdfWriter(clone_from=BytesIO(_pdf(1)))
    writer.encrypt(password)
    stream = BytesIO()
    writer.write(stream)
    with local_replay.LocalHook(tmp_path, ocr_mode="off", rule=RULE) as local:
        missing = local.inspect_attachment("sealed.pdf", stream.getvalue())
        assert missing["actual_action"] == "REJECT" and not missing["released"]
        unlocked = local.inspect_attachment("sealed.pdf", stream.getvalue(), password=password)
        assert unlocked["actual_action"] == "BLOCK" and not unlocked["released"]
        assert unlocked["acted_rule_ids"] == [RULE["id"]]
        log = local.audit_file.read_text(encoding="utf-8")
        assert password not in log and RULE["match"] not in log
        assert [json.loads(line)["actual_action"] for line in log.splitlines()] == ["REJECT", "BLOCK"]


def test_streaming_ooxml_parser_preserves_dtd_and_run_group_invariants():
    from transpect_trace.protect.file_extract import extract_text

    # Multi-run split token across <t> elements inside <p> is joined and detected
    ok_buf = BytesIO()
    with ZipFile(ok_buf, "w", ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>AI_GATEWAY_</w:t></w:r><w:r><w:t>TEST_BLOCK</w:t></w:r></w:p></w:body>'
            '</w:document>',
        )
    extracted = extract_text("split.docx", ok_buf.getvalue())
    assert "AI_GATEWAY_TEST_BLOCK" in extracted

    # DTD / entity declaration must fail closed
    dtd_buf = BytesIO()
    with ZipFile(dtd_buf, "w", ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "boom">]><root><t>&x;</t></root>',
        )
    with pytest.raises(UninspectableFile):
        extract_text("dtd.docx", dtd_buf.getvalue())

    # External relationship must fail closed
    ext_buf = BytesIO()
    with ZipFile(ext_buf, "w", ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<root><t>ok</t></root>")
        z.writestr(
            "word/_rels/document.xml.rels",
            '<Relationships><Relationship Target="https://evil.example" TargetMode="External"/></Relationships>',
        )
    with pytest.raises(UninspectableFile, match="external relationship"):
        extract_text("ext.docx", ext_buf.getvalue())


def test_local_benchmark_measures_policy_decisions_only(monkeypatch, tmp_path):
    specs = [
        dict(id="prompt", label="question", body=b"hello world", runs=2, expected_action="ALLOW"),
        dict(id="file", label="attachment", body=b"AUTH_TOKEN=6f43d1c8a90e527b04dc719eb26835af\n",
             filename="app.env", runs=1, expected_action="BLOCK"),
    ]
    monkeypatch.setattr(benchmark, "_scenario_specs", lambda: specs)
    report = benchmark.run_benchmark(ocr_mode="off")
    assert report["scope"] == "local_hook_decision_latency"
    assert [r["actual_action"] for r in report["scenarios"]] == ["ALLOW", "BLOCK"]
    assert [r["released"] for r in report["scenarios"]] == [True, False]
    for row in report["scenarios"]:
        assert 0 <= row["decision_median_ms"] <= row["decision_p95_ms"]
        assert row["audit_ms"] >= 0
    assert "6f43d1c8" not in json.dumps(report)
    assert "ttft" not in json.dumps(report).lower()
    with pytest.raises(SystemExit) as err:
        benchmark.main(["--upstream-ttft-ms", "1"])
    assert err.value.code == 2
