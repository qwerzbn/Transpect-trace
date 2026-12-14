"""Optional semantic gate configuration must be explicit and fail visibly."""
from dataclasses import replace
import builtins
import json
from pathlib import Path

import pytest

from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.codex_hook_gate import CONFIG_SCHEMA, CodexHookGate, GateConfig


def _config(tmp_path, **changes):
    return GateConfig(mode="enforce", archive_directory=tmp_path / "archive",
                      audit_file=tmp_path / "audit.jsonl", registration_directory=None,
                      **changes)


@pytest.mark.parametrize("changes", [
    {"semantic_mode": "enabled"}, {"semantic_mode": []},
    {"semantic_backend": "typo"}, {"semantic_backend": []},
    {"semantic_enforced_scopes": "everything"},
    {"semantic_enforced_scopes": frozenset({""})},
    {"semantic_index_directory": "not-a-Path"},
    {"enable_window_cache": 1},
])
def test_direct_config_validates_semantic_options(tmp_path, changes):
    with pytest.raises(ValueError):
        _config(tmp_path, **changes)


def test_json_config_uses_same_validation_and_resolves_thresholds(tmp_path):
    payload = {"schema": CONFIG_SCHEMA, "mode": "enforce", "archive_directory": "archive",
               "audit_file": "audit.jsonl", "registration_directory": None,
               "semantic_thresholds_file": "thresholds.json",
               "semantic_enforced_scopes": ["claude_outbound"]}
    path = tmp_path / "config.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    config = GateConfig.load(path)
    assert config.semantic_thresholds_file == tmp_path / "thresholds.json"
    assert config.semantic_enforced_scopes == frozenset({"claude_outbound"})
    payload["semantic_backend"] = "mistyped"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="semantic_backend"):
        GateConfig.load(path)


def test_off_requires_no_optional_model_modules_or_files(tmp_path, monkeypatch):
    original = builtins.__import__
    def deny_ml(name, *args, **kwargs):
        if name.split(".")[0] in {"numpy", "onnxruntime", "tokenizers", "sentence_transformers"}:
            raise AssertionError("basic mode imported optional model dependency")
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", deny_ml)
    engine = create_claude_engine(tmp_path, semantic_mode="off",
                                  semantic_index_directory=tmp_path / "absent",
                                  semantic_model_dir=tmp_path / "absent-model")
    assert engine.gate._engine.semantic_runtime is None
    assert engine.gate._engine.inspect_text("Normal engineering discussion.").decision == "ALLOW"


@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_enabled_mode_without_required_configuration_is_rejected(tmp_path, mode):
    with pytest.raises(ValueError, match="semantic_index_directory"):
        create_claude_engine(tmp_path / "a", semantic_mode=mode)
    index = tmp_path / "index"
    index.mkdir()
    with pytest.raises(ValueError, match="semantic_model_dir"):
        create_claude_engine(tmp_path / "b", semantic_mode=mode, semantic_index_directory=index)
    model = tmp_path / "model"
    model.mkdir()
    if mode == "enforce":
        with pytest.raises(ValueError, match="scopes"):
            create_claude_engine(tmp_path / "c", semantic_mode=mode,
                                  semantic_index_directory=index, semantic_model_dir=model)


@pytest.mark.parametrize("value", [
    '{"unknown": 1}', '{"observe_cosine": NaN}', '{"observe_cosine": true}',
    '{"min_corroboration_signals": 0}', '{"min_verbatim_fragments": 1.5}',
    '{"observe_cosine": 0.9, "corroborated_cosine": 0.1}',
    '{"observe_cosine": 0.5, "observe_cosine": 0.6}',
])
def test_threshold_configuration_is_strict(tmp_path, value):
    path = tmp_path / "thresholds.json"
    path.write_text(value, encoding="utf-8")
    gate = CodexHookGate(_config(tmp_path, semantic_thresholds_file=path))
    with pytest.raises(ValueError):
        gate._semantic_thresholds()


def test_claude_environment_wires_scopes_thresholds_and_cpu_defaults(tmp_path, monkeypatch):
    threshold_file = tmp_path / "thresholds.json"
    threshold_file.write_text('{"corroborated_cosine": 0.73}', encoding="utf-8")
    monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_MODE", "off")
    monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_ENFORCED_SCOPES", '["claude_outbound"]')
    monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_THRESHOLDS_FILE", str(threshold_file))
    monkeypatch.delenv("TRANSPECT_CLAUDE_SEMANTIC_BACKEND", raising=False)
    engine = create_claude_engine(tmp_path / "run")
    assert engine.gate.config.semantic_backend == "onnxruntime"
    assert engine.gate.config.semantic_enforced_scopes == frozenset({"claude_outbound"})
    assert engine.gate._semantic_thresholds().corroborated_cosine == 0.73
    monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_ENFORCED_SCOPES", '"claude_outbound"')
    with pytest.raises(ValueError):
        create_claude_engine(tmp_path / "bad")


def test_observation_log_contains_only_metadata(tmp_path):
    gate = CodexHookGate(_config(tmp_path))
    gate._write_semantic_observation({"schema": "semantic-observation/1", "status": "completed",
        "matched_doc_ids": ["doc-1"], "content_hmac": "a" * 64,
        "content_digest": "b" * 64,
        "matches": [{"doc_id": "doc-1", "classification": "SEMANTIC_SIMILAR_ONLY",
                     "cosine_score": 0.7, "raw_text": "must never appear"}],
        "text": "must never appear", "features": {"secret": "must never appear"}})
    record = json.loads((tmp_path / "semantic-observe.jsonl").read_text(encoding="utf-8"))
    assert record["status"] == "completed"
    assert "text" not in record and "features" not in record
    assert record["content_digest"] == "b" * 64
    assert "raw_text" not in record["matches"][0]
