"""OCR warmup is explicit, bounded and stays inside the isolated worker."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import time
from types import SimpleNamespace

import pytest

from transpect_trace.protect import local_ocr
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.file_extract import UninspectableFile
from transpect_trace.protect.file_worker import IsolatedFileInspector


class _ProbeReader(local_ocr.LazyLocalOCR):
    loaded = False

    def _ensure(self):
        self.loaded = True


class _ProbeEngine(ContentDLPEngine):
    def __init__(self):
        super().__init__(ocr_mode="auto")
        self._lazy_ocr = _ProbeReader()

    def inspect_file_bytes(self, name, data, **kwargs):
        kwargs["timings"]["reader_loaded"] = self._lazy_ocr.loaded
        return super().inspect_file_bytes(name, data, **kwargs)


@pytest.mark.parametrize("mode", ["auto", "off"])
def test_worker_stays_lazy_for_text_until_explicit_warmup(mode):
    worker = IsolatedFileInspector(ocr_mode=mode, engine_factory=_ProbeEngine)
    try:
        before, after = {}, {}
        assert worker.inspect_file_bytes(
            "notes.txt", b"public", timings=before, deadline=time.monotonic() + 10,
        ).decision == "ALLOW"
        assert not before["reader_loaded"]
        worker.warm()
        assert worker.inspect_file_bytes("notes.txt", b"public", timings=after).decision == "ALLOW"
        assert before["worker_pid"] == after["worker_pid"]
        assert after["reader_loaded"] is (mode == "auto")
    finally:
        worker.close()


def test_explicit_warmup_reuses_reader(monkeypatch):
    started = []

    def make_reader():
        started.append(True)
        return lambda *args, **kwargs: "test"

    monkeypatch.setattr(local_ocr, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(local_ocr, "LocalOCR", make_reader)
    reader = local_ocr.LazyLocalOCR("on")
    reader.warm()
    assert len(started) == 1
    reader.warm()
    assert reader(".png", b"") == "test"
    assert len(started) == 1


def test_missing_runtime_does_not_fail_warmup_or_permit_uninspected_images(monkeypatch):
    def missing():
        raise ImportError("optional OCR runtime unavailable")

    monkeypatch.setattr(local_ocr, "LocalOCR", missing)
    reader = local_ocr.LazyLocalOCR("auto")
    reader.warm()
    timings = {}
    with pytest.raises(UninspectableFile, match="OCR component unavailable"):
        reader(".png", b"", timings=timings)
    assert timings["ocr_status"] == "unavailable"


def test_queueing_behind_warmup_or_a_long_scan_respects_request_deadline():
    worker = IsolatedFileInspector()
    try:
        timings = {}

        def inspect():
            return worker.inspect_file_bytes(
                "notes.txt", b"public", timings=timings, deadline=time.monotonic() + 0.03,
            )

        with ThreadPoolExecutor(max_workers=1) as pool, worker._lock:
            verdict = pool.submit(inspect).result(timeout=3)
        assert verdict.timed_out and timings["timeout_stage"] == "worker_queue"
        assert not timings["cancelled"]
    finally:
        worker.close()


def test_ocr_warmup_timeout_recycles_worker(monkeypatch):
    worker = IsolatedFileInspector(ocr_mode="on", startup_seconds=3)
    waits, cleanup = [], []
    monkeypatch.setattr(worker, "_start_locked", lambda: None)
    monkeypatch.setattr(worker, "_teardown_locked", lambda *, cancel: cleanup.append(cancel))
    monkeypatch.setattr(worker, "_parent", SimpleNamespace(send=lambda _: None, poll=waits.append))
    with pytest.raises(RuntimeError, match="startup budget"):
        worker.warm()
    assert len(waits) == 1 and 0 <= waits[0] <= 3
    assert cleanup == [True]
