"""Exercise the full boundary matrix with scaled budgets and small snapshots."""
import json

import pytest

from scripts import probe_gateway_limits as probe
from transpect_trace.protect import archive_extract, file_extract, file_limits, text_extract


def test_default_gateway_limits():
    assert probe.STANDARD_FILE_BYTES == file_extract.MAX_FILE_BYTES == 16 * 1024 * 1024
    assert file_extract.MAX_EXTRACTED_BYTES == 16 * 1024 * 1024
    assert probe.LARGE_TEXT_MAX_BYTES == 100 * 1024 * 1024
    assert file_extract.MAX_PDF_PAGES == 500
    assert (archive_extract.MAX_DEPTH, archive_extract.MAX_MEMBERS) == (5, 500)
    assert archive_extract.MAX_EXPANDED_BYTES == 32 * 1024 * 1024


@pytest.mark.parametrize("size", [64, 4095, 4096, 4097, 65535, 65536, 65537])
@pytest.mark.parametrize("marker", [True, False])
def test_jsonl_boundaries_use_valid_complete_records(size, marker):
    data = probe._stream_bytes(size, marker, jsonl=True)
    assert len(data) == size and data.endswith(b"\n")
    values = [json.loads(line)["text"] for line in data.splitlines()]
    assert all(len(value) < 1024 * 1024 for value in values)
    assert values[-1].endswith(probe._MARKER if marker else "public")
    assert data.count(probe._MARKER.encode()) == int(marker)


def test_gateway_boundaries(tmp_path, monkeypatch):
    standard, large = 64 * 1024, 256 * 1024
    for module in (probe, file_limits):
        monkeypatch.setattr(module, "STANDARD_FILE_BYTES", standard)
        monkeypatch.setattr(module, "LARGE_TEXT_MAX_BYTES", large)
    monkeypatch.setattr(text_extract, "LARGE_TEXT_MAX_BYTES", large)
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", 8192)
    monkeypatch.setattr(file_extract, "MAX_FILE_BYTES", standard)
    monkeypatch.setattr(file_extract, "MAX_EXTRACTED_BYTES", standard)
    monkeypatch.setattr(file_extract, "MAX_PDF_PAGES", 3)
    monkeypatch.setattr(archive_extract, "MAX_DEPTH", 3)
    monkeypatch.setattr(archive_extract, "MAX_MEMBERS", 8)
    monkeypatch.setattr(archive_extract, "MAX_EXPANDED_BYTES", 2 * standard)
    path = tmp_path / "limits.json"
    assert probe.main(["--output", str(path)]) == 0
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["scope"] == "offline_synthetic"
    assert report["counts"] == {"PASS": 45, "FAIL": 0, "NOT_RUN": 0}
    assert report["unverified"] == []
    rows = report["cases"]
    for boundary, limit in (("file_bytes", standard), ("text_utf8_bytes", standard),
                            ("pdf_pages", 3), ("archive_depth", 3), ("archive_members", 8),
                            ("archive_expanded_bytes", 2 * standard)):
        group = [r for r in rows if r["boundary"] == boundary and r["tail_marker"]]
        assert [r["value"] for r in group] == [limit - 1, limit, limit + 1]
        assert [r["actual_action"] for r in group] == ["BLOCK", "BLOCK", "REJECT"]
        assert not any(r["released"] for r in group)
        assert group[-1]["file_error"] and not group[-1]["acted_rule_ids"]
        assert all(r["match_offset"] is not None for r in group[:2])
        if boundary == "file_bytes":
            assert all(r["filename"] == "physical.md" for r in group)
            assert all(r["file_size_bytes"] == r["value"] for r in group)
            assert all(r["extracted_utf8_bytes"] == r["value"] - 3 for r in group[:2])
        if boundary == "pdf_pages":
            assert [r["pdf_pages_scanned"] for r in group[:2]] == [2, 3]
        if boundary == "text_utf8_bytes":
            assert all(r["file_size_bytes"] < limit for r in group)
            assert all(r["extracted_utf8_bytes"] == r["value"] for r in group[:2])
        if boundary == "archive_expanded_bytes":
            for r in group:
                assert len(r["member_sizes"]) == 4 and sum(r["member_sizes"]) == r["value"]
                assert r["value"] / 8 < r["file_size_bytes"] < standard
                assert max(r["member_sizes"]) < standard
                expected = sum(n // 4 - 1 for n in r["member_sizes"][:3]) + r["member_sizes"][3] + 3
                assert r["expected_text_utf8_bytes"] == expected < standard
            for r in group[:2]:
                assert r["extracted_utf8_bytes"] == r["expected_text_utf8_bytes"]
                assert r["match_offset"] == r["extracted_utf8_bytes"] - len(probe._MARKER)
            assert group[-1]["file_error"] == "archive expanded size limit"
            assert group[-1]["match_offset"] is None
    assert [r["actual_action"] for r in rows if not r["tail_marker"] and r["boundary"] == "file_bytes"] == [
        "ALLOW", "ALLOW", "REJECT"]
    for filename in ("stream.txt", "stream.jsonl"):
        for marker in (True, False):
            for boundary, limit in (("text_chunk_transition", standard), ("large_text_bytes", large)):
                group = [r for r in rows if r["boundary"] == boundary and r["filename"] == filename
                         and r["tail_marker"] == marker]
                assert [r["value"] for r in group] == [limit - 1, limit, limit + 1]
                for row in group:
                    assert row["file_size_bytes"] == row["value"]
                    if row["value"] > large:
                        assert row["actual_action"] == "REJECT" and not row["released"]
                        assert row["file_error"] == "large text size or type limit"
                        assert row["match_offset"] is None
                    else:
                        assert row["actual_action"] == ("BLOCK" if marker else "ALLOW")
                        assert row["extracted_utf8_bytes"] == row["value"]
                        assert bool(row["chunks_scanned"]) == (row["value"] > standard)
                        if filename.endswith(".jsonl") and row["value"] > standard:
                            data = probe._stream_bytes(row["value"], marker, jsonl=True)
                            assert row["jsonl_records_scanned"] == len(data.splitlines())
                        if marker:
                            suffix = 3 if filename.endswith(".jsonl") else 0
                            assert row["match_offset"] == row["value"] - len(probe._MARKER) - suffix
    assert "AI_GATEWAY_TEST_BLOCK" not in path.read_text(encoding="utf-8")
