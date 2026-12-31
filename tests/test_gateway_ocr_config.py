"""OCR configuration at the local Hook boundary and in isolated file inspection."""
import json

import pytest

from transpect_trace.protect.codex_hook_gate import CONFIG_SCHEMA, CodexHookGate, GateConfig
from transpect_trace.protect.content_dlp import inspect_safely
from transpect_trace.protect.local_ocr import OCR_ENV


def _inspect_png(gate):
    _, engine = gate._prepare()
    metrics = {}
    try:
        verdict = inspect_safely(engine.inspect_file_bytes, "scan.png", b"\x89PNG\r\n\x1a\n",
                                 source_category="user_attachment", timings=metrics)
        decision = gate.evaluate_policy(verdict)
        assert decision.actual_action == "REJECT" and not decision.released
        return metrics
    finally:
        engine.close()


def test_hook_reads_ocr_env_once_and_propagates_off_to_worker(tmp_path, monkeypatch):
    monkeypatch.setenv(OCR_ENV, " OFF ")
    gate = CodexHookGate(GateConfig("enforce", tmp_path / "archive", tmp_path / "audit", None))
    assert gate.config.ocr_mode == "off"
    monkeypatch.setenv(OCR_ENV, "on")
    metrics = _inspect_png(gate)
    assert metrics["worker_elapsed_ms"] >= 0
    assert metrics["file_error"] == "unsupported file format"
    assert "ocr_status" not in metrics


def test_gate_ocr_precedence_and_validation(tmp_path, monkeypatch):
    path = tmp_path / "gate.json"
    config = dict(schema=CONFIG_SCHEMA, mode="enforce", archive_directory="archive",
                  audit_file="audit.jsonl")
    path.write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.delenv(OCR_ENV, raising=False)
    assert GateConfig.load(path).ocr_mode == "auto"
    monkeypatch.setenv(OCR_ENV, "on")
    assert GateConfig.load(path).ocr_mode == "on"
    assert GateConfig("enforce", tmp_path / "archive", tmp_path / "audit", None).ocr_mode == "on"
    monkeypatch.setenv(OCR_ENV, "invalid")
    with pytest.raises(ValueError, match="ocr_mode"):
        GateConfig.load(path)
    path.write_text(json.dumps(dict(config, ocr_mode="off")), encoding="utf-8")
    assert GateConfig.load(path).ocr_mode == "off"
    monkeypatch.setenv(OCR_ENV, "auto")
    path.write_text(json.dumps(dict(config, ocr_mode=None)), encoding="utf-8")
    with pytest.raises(ValueError, match="ocr_mode"):
        GateConfig.load(path)


@pytest.mark.parametrize("mode", ["auto", "on"])
def test_explicit_mode_overrides_env_and_missing_ocr_denies(tmp_path, monkeypatch, mode):
    def unavailable():
        raise ImportError("OCR dependency missing")

    monkeypatch.setenv(OCR_ENV, "off")
    monkeypatch.setattr("transpect_trace.protect.local_ocr.LocalOCR", unavailable)
    gate = CodexHookGate(GateConfig("enforce", tmp_path / "archive", tmp_path / "audit", None,
                                   ocr_mode=mode, isolated_file_worker=False))
    assert gate.config.ocr_mode == mode
    metrics = _inspect_png(gate)
    assert metrics["ocr_status"] == "unavailable"
    assert metrics["file_error"] == "OCR component unavailable"
