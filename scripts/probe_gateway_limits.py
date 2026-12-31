"""Probe the configured file, text, PDF and ZIP boundaries without external traffic.

uv run --no-sync python scripts/probe_gateway_limits.py
"""
from __future__ import annotations

import argparse
import codecs
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
from pathlib import Path
from random import Random
import time
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from transpect_trace.protect import archive_extract, file_extract
from transpect_trace.protect.decision_policy import POLICY_VERSION
from transpect_trace.protect.file_limits import LARGE_TEXT_MAX_BYTES, STANDARD_FILE_BYTES
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine


_OUTPUT = Path(__file__).resolve().parents[1] / "reports/gateway-acceptance/remediation/limits.json"
_MARKER = "AI_GATEWAY_TEST_BLOCK"
_RULE = {"id": GatewayAcceptanceEngine.RULE_ID, "match": _MARKER, "case_sensitive": True, "action": "BLOCK"}


def _file_bytes(size: int, marker: bool) -> bytes:
    # The BOM contributes to the physical limit only. Even the +1 case would
    # fit the text budget, so the two protections can be distinguished.
    tail = _MARKER.encode() if marker else b"public"
    return codecs.BOM_UTF8 + b"x" * (size - len(codecs.BOM_UTF8) - len(tail)) + tail


def _stream_bytes(size: int, marker: bool, *, jsonl: bool) -> bytes:
    """Build one exact-size snapshot from shared references to a 4 KiB record."""
    start, end = (b'{"text":"', b'"}\n') if jsonl else (b"", b"")
    tail = _MARKER.encode() if marker else b"public"
    available = size - len(start) - len(tail) - len(end)
    if available < 0:
        raise ValueError("Snapshot too short for the final record")
    count, rest = divmod(available, 4096)
    record = start + b"x" * (4096 - len(start) - len(end)) + end
    last = start + b"x" * rest + tail + end
    return b"".join([record] * count + [last])


def _wide_text(size: int) -> bytes:
    # Each character takes two UTF-16LE bytes and three extracted UTF-8 bytes.
    count, rest = divmod(size - len(_MARKER), 3)
    return codecs.BOM_UTF16_LE + ("验" * count + "x" * rest + _MARKER).encode("utf-16-le")


def _pdf(count: int) -> bytes:
    writer = PdfWriter()
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    ref = writer._add_object(font)
    for index in range(count):
        page = writer.add_blank_page(width=612, height=792)
        page[NameObject("/Resources")] = DictionaryObject({
            NameObject("/Font"): DictionaryObject({NameObject("/F1"): ref}),
        })
        text = _MARKER if index == count - 1 else "public"
        content = DecodedStreamObject()
        content.set_data(f"BT /F1 12 Tf 50 700 Td ({text}) Tj ET".encode("ascii"))
        page[NameObject("/Contents")] = writer._add_object(content)
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _zip(members: int, depth: int) -> bytes:
    # ZIP_STORED throughout. Each entry has a fixed timestamp, and the only
    # match is in the last member of the innermost package.
    payload = _MARKER.encode()
    for level in range(depth):
        buf = BytesIO()
        with ZipFile(buf, "w") as z:
            if level == 0:
                for i in range(members - 1):
                    z.writestr(ZipInfo(f"file{i}.txt"), b"public")
            z.writestr(ZipInfo("last.zip" if level else "last.txt"), payload)
        payload = buf.getvalue()
    return payload


def _expanded_zip(size: int) -> bytes:
    """Isolate expanded member bytes from input size and decoded text length."""
    # Three UTF-32LE files (including BOMs) consume four bytes per ASCII
    # character. A short final UTF-8 member adjusts the sum one byte at a time.
    units = (size - 64) // 12
    tail_size = size - 12 * units
    rng = Random(90210)
    alphabet = bytes(ord("a") + i % 26 for i in range(256))
    buf = BytesIO()
    with ZipFile(buf, "w") as z:
        for index in range(3):
            letters = rng.randbytes(units - 1).translate(alphabet)
            text = "\ufeff" + letters.decode("ascii")
            z.writestr(ZipInfo(f"part{index}.txt"), text.encode("utf-32-le"),
                       compress_type=ZIP_DEFLATED, compresslevel=1)
        z.writestr(ZipInfo("tail.txt"), b"x" * (tail_size - len(_MARKER)) + _MARKER.encode())
    return buf.getvalue()


def _check(engine, boundary, limit, value, filename, payload, error, marker) -> dict:
    # Crossing the ordinary file limit changes how TXT/JSONL are inspected.
    # It must not change the decision until their own size limit is exceeded.
    reject = value > limit and boundary != "text_chunk_transition"
    expected = "REJECT" if reject else "BLOCK" if marker else "ALLOW"
    timings = {}
    start = time.perf_counter_ns()
    decision = engine.evaluate_file(filename, payload, deadline=time.monotonic() + 30, timings=timings)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    actual = decision.actual_action
    passed = actual == expected and decision.released == (expected == "ALLOW")
    if expected == "REJECT":
        passed &= (decision.inspection_failure == "FILE_UNINSPECTABLE"
                   and timings.get("file_error") == error and not decision.acted_rule_ids
                   and "match_offset" not in timings)
    elif expected == "BLOCK":
        passed &= (decision.acted_rule_ids == (engine.RULE_ID,) and timings.get("match_view") == "original"
                   and timings.get("match_offset") is not None)
    else:
        passed &= not decision.acted_rule_ids and "match_offset" not in timings
    if expected != "REJECT" and boundary in ("file_bytes", "text_utf8_bytes"):
        expected_bytes = value - len(codecs.BOM_UTF8) if boundary == "file_bytes" else value
        passed &= timings.get("extracted_utf8_bytes") == expected_bytes
    if expected != "REJECT" and boundary == "pdf_pages":
        passed &= timings.get("pdf_pages_scanned") == value
    if boundary in ("text_chunk_transition", "large_text_bytes"):
        passed &= len(payload) == value
        if not reject:
            passed &= timings.get("extracted_utf8_bytes") == value
            chunks = timings.get("chunks_scanned", 0)
            passed &= (chunks > 1 if value > STANDARD_FILE_BYTES else not chunks)
            if value > STANDARD_FILE_BYTES and filename.endswith(".jsonl"):
                passed &= timings.get("jsonl_records_scanned") == payload.count(b"\n")
            if marker:
                suffix = 3 if filename.endswith(".jsonl") else 0
                passed &= timings.get("match_offset") == value - len(_MARKER) - suffix
    return {
        "boundary": boundary, "limit": limit, "value": value, "tail_marker": marker,
        "filename": filename, "chunks_scanned": timings.get("chunks_scanned"),
        "jsonl_records_scanned": timings.get("jsonl_records_scanned"),
        "pdf_pages_scanned": timings.get("pdf_pages_scanned"),
        "file_size_bytes": len(payload), "file_sha256": hashlib.sha256(payload).hexdigest(),
        "extracted_utf8_bytes": timings.get("extracted_utf8_bytes"), "match_offset": timings.get("match_offset"),
        "expected_action": expected, "actual_action": actual, "actual_elapsed_ms": elapsed_ms,
        "released": decision.released, "acted_rule_ids": list(decision.acted_rule_ids),
        "file_error": timings.get("file_error"), "result": "PASS" if passed else "FAIL",
    }


def _expansion_case(engine, limit: int, size: int) -> dict:
    row = {"boundary": "archive_expanded_bytes", "limit": limit, "value": size, "result": "NOT_RUN"}
    if not 1024 <= size <= 32 * 1024 * 1024 + 1:
        return row | {"reason": "Outside the bounded fixture size range"}
    payload = _expanded_zip(size)
    with ZipFile(BytesIO(payload)) as archive:
        sizes = [entry.file_size for entry in archive.infolist()]
    # BOMs disappear and one separator is added between successive files.
    expected_text = sum(n // 4 - 1 for n in sizes[:3]) + sizes[3] + 3
    row.update(member_sizes=sizes, expected_text_utf8_bytes=expected_text)
    if not (sum(sizes) == size and size / 8 < len(payload) < file_extract.MAX_FILE_BYTES
            and max(sizes) < file_extract.MAX_FILE_BYTES and expected_text < file_extract.MAX_EXTRACTED_BYTES):
        return row | {"reason": "The aggregate cannot be isolated within the file, member and text budgets"}
    row.update(_check(engine, row["boundary"], limit, size, "expanded.zip", payload, "archive expanded size limit", True))
    if size <= limit and (row["extracted_utf8_bytes"] != expected_text
                          or row["match_offset"] != expected_text - len(_MARKER)):
        row["result"] = "FAIL"
    return row


def run() -> dict:
    engine = GatewayAcceptanceEngine(_RULE)
    cases = []
    profiles = (
        ("file_bytes", STANDARD_FILE_BYTES, "physical.md",
         lambda n: _file_bytes(n, True), "file size or type limit", True),
        ("file_bytes", STANDARD_FILE_BYTES, "physical.md",
         lambda n: _file_bytes(n, False), "file size or type limit", False),
        ("text_utf8_bytes", file_extract.MAX_EXTRACTED_BYTES, "wide.md",
         _wide_text, "extracted text limit", True),
        ("pdf_pages", file_extract.MAX_PDF_PAGES, "pages.pdf", _pdf, "PDF page limit", True),
        ("archive_depth", archive_extract.MAX_DEPTH, "nested.zip",
         lambda n: _zip(1, n), "archive depth limit", True),
        ("archive_members", archive_extract.MAX_MEMBERS, "members.zip",
         lambda n: _zip(n, 1), "archive member count limit", True),
    )
    for boundary, limit, filename, build, reason, marker in profiles:
        for value in (limit - 1, limit, limit + 1):
            # Drop each payload before building the next fixture.
            cases.append(_check(engine, boundary, limit, value, filename, build(value), reason, marker))
    for boundary, limit in (("text_chunk_transition", STANDARD_FILE_BYTES), ("large_text_bytes", LARGE_TEXT_MAX_BYTES)):
        for filename in ("stream.txt", "stream.jsonl"):
            for marker in (True, False):
                for size in (limit - 1, limit, limit + 1):
                    cases.append(_check(engine, boundary, limit, size, filename,
                                        _stream_bytes(size, marker, jsonl=filename.endswith(".jsonl")),
                                        "large text size or type limit", marker))
    pending = []
    limit = archive_extract.MAX_EXPANDED_BYTES
    for size in (limit - 1, limit, limit + 1):
        case = _expansion_case(engine, limit, size)
        (pending if case["result"] == "NOT_RUN" else cases).append(case)
    passed = sum(case["result"] == "PASS" for case in cases)
    return {
        "scope": "offline_synthetic", "created_utc": datetime.now(timezone.utc).isoformat(),
        "rule_id": engine.RULE_ID, "decision_policy": POLICY_VERSION,
        "counts": {"PASS": passed, "FAIL": len(cases) - passed, "NOT_RUN": len(pending)},
        "cases": cases,
        "unverified": pending,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=_OUTPUT)
    args = parser.parse_args(argv)
    report = run()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(report["counts"], args.output)
    return int(bool(report["counts"]["FAIL"] or report["counts"]["NOT_RUN"]))


if __name__ == "__main__":
    raise SystemExit(main())
