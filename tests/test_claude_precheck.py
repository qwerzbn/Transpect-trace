"""Local file preparation only. No client, model, service or network."""
import json
import os
from types import SimpleNamespace
import threading
import time

import pytest

from transpect_trace.protect import claude_precheck as prep


def _engine(runtime):
    detector = SimpleNamespace(semantic_runtime=runtime)
    return SimpleNamespace(gate=SimpleNamespace(_prepare=lambda: (None, detector)))


def _worker(paths, calls):
    def precheck(text, *, deadline):
        calls.append((text, deadline - time.monotonic()))

    return prep._FilePrechecks(SimpleNamespace(mode="enforce", precheck_text=precheck), tuple(paths))


def test_disabled_by_default_or_when_not_enforcing(tmp_path, monkeypatch):
    monkeypatch.delenv(prep._ENV, raising=False)
    monkeypatch.setattr(prep._FilePrechecks, "start", lambda _: pytest.fail("started"))
    assert prep.start_file_prechecks(_engine(SimpleNamespace(mode="enforce"))) is None
    monkeypatch.setenv(prep._ENV, json.dumps([str(tmp_path / "entry.txt")]))
    for runtime in (None, SimpleNamespace(mode="observe"), SimpleNamespace(mode="off")):
        assert prep.start_file_prechecks(_engine(runtime)) is None


@pytest.mark.parametrize("raw", [
    "{", "null", "{}", "[]", "[1]", '["relative.txt"]', '["/a/../b.txt"]',
    json.dumps(["//server/share/tool.txt", r"\\.\pipe\thing.txt", r"\\?\C:\test.txt"]),
    json.dumps(["C:/bad.txt:other.txt", "C:/AUX/safe.txt", "C:/NUL.txt"]),
    json.dumps(["/a/file.txt"] * 9),
])
def test_invalid_input_never_starts_or_probes_drives(monkeypatch, raw):
    monkeypatch.setenv(prep._ENV, raw)
    monkeypatch.setattr(prep._FilePrechecks, "start", lambda _: pytest.fail("started"))
    assert prep.start_file_prechecks(_engine(SimpleNamespace(mode="enforce"))) is None


def test_only_explicit_stable_text_versions_are_prepared(tmp_path):
    assert prep._configured_paths(" " * 32769) == ()
    path = tmp_path / "report.md"
    path.write_text("temporary", encoding="utf-8")
    (tmp_path / "unlisted.md").write_text("not selected", encoding="utf-8")
    raw = json.dumps([str(path), str(path), str(tmp_path / "archive.pdf")])
    assert prep._configured_paths(raw) == (path,)
    calls = []
    worker = _worker((path,), calls)
    worker._poll()
    path.write_bytes("工单明细\r\n退款记录".encode("utf-8-sig"))
    worker._poll()
    assert calls == []
    worker._poll()
    worker._poll()
    assert [c[0] for c in calls] == ["工单明细\r\n退款记录"]
    assert 58 < calls[0][1] <= 59.5
    path.write_bytes(b"new")
    worker._poll()
    worker._poll()
    assert [c[0] for c in calls] == ["工单明细\r\n退款记录", "new"]


def test_skips_non_files_binary_text_and_size_overflow(tmp_path, monkeypatch):
    monkeypatch.setattr(prep, "_MAX_FILE", 5)
    monkeypatch.setattr(prep, "_MAX_TOTAL", 10)
    paths = [tmp_path / f"item{i}.txt" for i in range(7)]
    for path, data in zip(paths, [b"excess", b"\xff", b"a\0", b"", b"okay", b"skip"]):
        path.write_bytes(data)
    paths[-1].mkdir()
    calls = []
    worker = _worker(paths, calls)
    worker._poll()
    worker._poll()
    assert [c[0] for c in calls] == ["okay"]
    worker._poll()
    assert [c[0] for c in calls] == ["okay", "skip"]


def test_background_text_precheck_does_not_parse_renamed_documents(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(br"{\rtf1\ansi protected document}")
    calls = []
    worker = _worker([path], calls)
    worker._poll()
    worker._poll()
    assert not calls


def test_mapped_drive_rejected_before_stat(tmp_path, monkeypatch):
    monkeypatch.setattr(prep, "_local_drive", lambda _: False)
    monkeypatch.setattr(prep, "archive_entry", lambda *a, **kw: pytest.fail("probe"))
    with pytest.raises(ValueError):
        prep._version(tmp_path / "unknown.txt")


@pytest.mark.parametrize("status,progress,expected", [
    ("timeout", [0], 1), ("error", [2], 1), ("timeout", [2, 2], 2),
    ("timeout", [2, 4, 5, 6], 3), ("timeout", [2, 7], 2),
])
def test_background_resumes_only_bounded_progress_on_same_version(tmp_path, status, progress, expected):
    path = tmp_path / "long.txt"
    path.write_bytes(b"first")
    calls = []

    def precheck(text, **kwargs):
        calls.append(text)
        checked = progress[min(len(calls) - 1, len(progress) - 1)]
        return SimpleNamespace(status=status, chunks_checked=checked, chunks_total=7)

    worker = prep._FilePrechecks(SimpleNamespace(mode="enforce", precheck_text=precheck), (path,))
    for _ in range(8):
        worker._poll()
    assert calls == ["first"] * expected
    path.write_bytes(b"version two")
    worker._poll()
    assert len(calls) == expected
    worker._poll()
    assert calls[-1] == "version two"


def test_redirected_ancestor_is_never_followed(tmp_path, monkeypatch):
    directory = tmp_path / "redirect"
    entry = prep.archive_entry
    checked = []

    def guarded(path, **kwargs):
        checked.append(path)
        if path == directory:
            raise ValueError("reparse point")
        return entry(path, **kwargs)

    directory.mkdir()
    monkeypatch.setattr(prep, "archive_entry", guarded)
    with pytest.raises(ValueError):
        prep._version(directory / "data.txt")
    assert checked[-1] == directory


def test_replaced_file_is_not_read_under_an_old_version(tmp_path):
    path = tmp_path / "current.md"
    path.write_bytes(b"one")
    stamp = prep._version(path)
    replacement = tmp_path / "replacement.md"
    replacement.write_bytes(b"two")
    os.replace(replacement, path)
    with pytest.raises(ValueError):
        prep._read_text(path, stamp)
    os.link(path, tmp_path / "alias.md")
    with pytest.raises(ValueError):
        prep._version(path)


def test_single_daemon_close_does_not_wait_for_preparation(tmp_path, monkeypatch, capsys):
    entered, release = threading.Event(), threading.Event()
    paths = [tmp_path / name for name in ("one.txt", "two.txt")]
    for path in paths:
        path.write_bytes(b"synthetic private data")
    monkeypatch.setenv(prep._ENV, json.dumps([str(p) for p in paths]))
    monkeypatch.setattr(prep, "_POLL_SECONDS", 0.01)
    calls = []

    def slow(text, **kwargs):
        calls.append(text)
        entered.set()
        release.wait(2)
        raise RuntimeError("must not print " + text)

    worker = prep.start_file_prechecks(_engine(SimpleNamespace(mode="enforce", precheck_text=slow)))
    assert worker is not None and worker.daemon
    try:
        assert entered.wait(1)
        worker.close()
        assert worker.is_alive()
    finally:
        release.set()
        worker.close()
        worker.join(2)
    assert not worker.is_alive()
    assert calls == ["synthetic private data"]
    assert capsys.readouterr() == ("", "")


def test_prepared_file_reuses_evidence_but_cannot_authorize_a_changed_tail(tmp_path):
    from transpect_trace.protect.content_dlp import ContentDLPEngine
    from transpect_trace.protect.semantic_index import LexicalAnalyzer, SemanticIndexStore
    from transpect_trace.protect.semantic_registry import REGISTRY_SCHEMA
    from transpect_trace.protect.semantic_runtime import SemanticRuntime

    registry = tmp_path / "registry"
    registry.mkdir()
    (registry / "report.txt").write_text("松岸书店本月申报的采购预算为二十万元。", encoding="utf-8")
    manifest = {"schema": REGISTRY_SCHEMA, "documents": [{
        "doc_id": "budget", "version": "1", "sensitivity": "CONFIDENTIAL",
        "scope": ["claude_outbound"], "path": "report.txt",
    }]}
    (registry / "semantic-registry.json").write_text(json.dumps(manifest), encoding="utf-8")
    store = SemanticIndexStore(tmp_path / "index")
    analyzer = LexicalAnalyzer()
    store.build_from_registry(registry, analyzer)
    runtime = SemanticRuntime(store, analyzer, mode="enforce", enforced_scopes=("claude_outbound",))
    detector = ContentDLPEngine(semantic_runtime=runtime)
    report = tmp_path / "draft.txt"
    safe = "\n\n".join(f"第 {i} 组常规测试均已完成。" for i in range(140))
    report.write_bytes(safe.encode("utf-8"))
    worker = prep._FilePrechecks(runtime, (report,))
    worker._poll()
    worker._poll()
    timings = {}
    assert detector.inspect_text(safe, timings=timings).decision == "ALLOW"
    assert timings["semantic_chunks_incremental"] == timings["semantic_chunks_total"] > 1
    changed = safe + "\n\n松岸书店本月采购预算20万元。"
    report.write_bytes(changed.encode("utf-8"))
    verdict = detector.inspect_file_bytes(report.name, report.read_bytes(), timings=timings)
    assert verdict.decision == "BLOCK"
    assert "SEMANTIC_CORROBORATED:budget" in verdict.rule_ids
    assert 0 < timings["semantic_chunks_incremental"] < timings["semantic_chunks_total"]
