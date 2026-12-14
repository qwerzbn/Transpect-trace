"""In-process CLI and policy checks with temporary, invented documents only."""
from __future__ import annotations

import builtins
import json
import os

import pytest
from typer.testing import CliRunner

from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.cli import app
from transpect_trace.protect.codex_hook_gate import CONFIG_SCHEMA, CodexHookGate, GateConfig
from transpect_trace.protect.semantic_registry import REGISTRY_SCHEMA

_WINDOWS = pytest.mark.skipif(os.name != "nt", reason="local policy tests use DPAPI under tmp_path")
_TEXT = "星露图书馆的冬季活动采购预算为三百六十万元，合作单位是云梯文化有限公司。"
_SCOPE = "synthetic-library"


@pytest.fixture(autouse=True)
def _without_models(monkeypatch):
    for name in tuple(os.environ):
        if name.startswith("TRANSPECT_CLAUDE_"):
            monkeypatch.delenv(name)
    original = builtins.__import__

    def no_models(name, *args, **kwargs):
        if name.partition(".")[0] in ("numpy", "onnxruntime", "openvino", "sentence_transformers",
                                      "tokenizers", "torch", "transformers"):
            raise AssertionError(f"Lexical detection tried to import {name}")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_models)


@pytest.fixture
def registry(tmp_path):
    root = tmp_path / "registry"
    root.mkdir()
    docs = []
    for name, text in [("winter", _TEXT), ("summer", "露天阅读日将在晴朗的夏夜举办。")]:
        (root / f"{name}.txt").write_text(text, encoding="utf-8")
        docs.append({"doc_id": name, "version": "1", "sensitivity": "CONFIDENTIAL",
                     "scope": [_SCOPE], "path": f"{name}.txt"})
    manifest = {"schema": REGISTRY_SCHEMA, "documents": docs}
    (root / "semantic-registry.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


def _run(command, index, *arguments):
    return CliRunner().invoke(app, ["semantic-index", command, "--index-dir", str(index), *arguments])


def _metadata(result):
    assert result.exit_code == 0, (result.output, result.exception)
    assert _TEXT not in result.output
    return json.loads(result.output)


def _build(registry, index):
    return _metadata(_run("build", index, "--registry-dir", str(registry), "--backend", "lexical"))


def test_cli_build_verify_and_remove_without_optional_packages(tmp_path, registry):
    index = tmp_path / "index"
    initial = _build(registry, index)
    assert initial["backend"] == "lexical" and initial["vector_dim"] == 0
    assert initial["document_count"] == 2 and initial["chunk_count"] >= 2
    assert _metadata(_run("verify", index)) == initial
    updated = _metadata(_run("remove", index, "--doc-id", "winter"))
    assert updated["backend"] == "lexical" and updated["vector_dim"] == 0
    assert updated["document_count"] == 1 and updated["snapshot_id"] != initial["snapshot_id"]
    assert _metadata(_run("verify", index)) == updated
    assert _metadata(_run("verify", index, "--snapshot-id", initial["snapshot_id"])) == initial
    assert _build(registry, index)["document_count"] == 2


@pytest.mark.parametrize(("backend", "option"), [
    ("lexical", "--model-dir"), ("lexical", "--model-id"), ("onnxruntime", None),
    ("openvino", None), ("sentence_transformers", None), ("unsupported", None),
])
def test_cli_rejects_invalid_backend_combination_before_creating_index(tmp_path, registry, backend, option):
    index = tmp_path / "index"
    extra = [option, str(registry)] if option else []
    result = _run("build", index, "--registry-dir", str(registry), "--backend", backend, *extra)
    assert result.exit_code != 0 and not index.exists()
    assert ("backend" if backend == "unsupported" else "model") in result.output.lower()


def _gate_config(tmp_path, **overrides):
    fields = {"schema": CONFIG_SCHEMA, "mode": "enforce", "archive_directory": "archive",
              "audit_file": "audit.jsonl", "registration_directory": None,
              "semantic_backend": "lexical", **overrides}
    path = tmp_path / "gate.json"
    path.write_text(json.dumps(fields), encoding="utf-8")
    return GateConfig.load(path)


@_WINDOWS
@pytest.mark.parametrize("mode", ["observe", "enforce"])
@pytest.mark.parametrize("channel", ["claude", "codex"])
def test_policies_pin_the_same_model_free_snapshot(tmp_path, registry, monkeypatch, mode, channel):
    index = tmp_path / "index"
    snapshot = _build(registry, index)
    scopes = [_SCOPE] if mode == "enforce" else []
    if channel == "claude":
        monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_MODE", mode)
        monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_BACKEND", "lexical")
        monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_INDEX_DIR", str(index))
        monkeypatch.setenv("TRANSPECT_CLAUDE_SEMANTIC_ENFORCED_SCOPES", json.dumps(scopes))
        gate = create_claude_engine(tmp_path / "run").gate
    else:
        config = _gate_config(tmp_path, semantic_mode=mode, semantic_index_directory="index",
                              semantic_enforced_scopes=scopes)
        gate = CodexHookGate(config)
    assert gate.config.semantic_model_dir is None and gate.config.semantic_backend == "lexical"
    _, detector = gate._prepare()
    runtime = detector.semantic_runtime
    assert runtime.mode == mode and runtime.enforced_scopes == frozenset(scopes)
    assert runtime.lexical_only and runtime.top_k_vector == 0 and not hasattr(runtime.embedder, "embed")
    result = runtime.inspect_text(_TEXT)
    assert result.complete and result.snapshot_id == snapshot["snapshot_id"]
    assert result.embedding_cache_hits == result.embedding_cache_misses == 0
    assert any(match.doc_id == "winter" for match in result.matches)
    assert runtime.scope_enforced((_SCOPE,)) == (mode == "enforce")
    assert not runtime.scope_enforced(("outside-scope",))


@_WINDOWS
def test_lexical_requires_a_snapshot_and_enforcement_scopes(tmp_path, registry):
    kwargs = {"semantic_backend": "lexical", "semantic_mode": "observe"}
    with pytest.raises(ValueError, match="semantic_index_directory"):
        create_claude_engine(tmp_path / "missing", **kwargs)
    kwargs["semantic_index_directory"] = tmp_path / "absent"
    with pytest.raises(ValueError, match="semantic_index_directory"):
        create_claude_engine(tmp_path / "bad", **kwargs)
    kwargs["semantic_index_directory"] = tmp_path / "index"
    _build(registry, kwargs["semantic_index_directory"])
    kwargs["semantic_mode"] = "enforce"
    with pytest.raises(ValueError, match="scopes"):
        create_claude_engine(tmp_path / "no-scope", **kwargs)
    kwargs["semantic_model_dir"] = registry
    with pytest.raises(ValueError, match="semantic_model_dir"):
        create_claude_engine(tmp_path / "model", **kwargs)
    with pytest.raises(ValueError, match="semantic_model_dir"):
        _gate_config(tmp_path, semantic_model_dir="registry")


@_WINDOWS
def test_backend_selection_alone_does_not_enable_detection(tmp_path):
    gate = CodexHookGate(_gate_config(tmp_path))
    assert gate.config.semantic_mode == "off"
    assert gate._prepare()[1].semantic_runtime is None
    engine = create_claude_engine(tmp_path / "run", semantic_backend="lexical")
    assert engine.gate._prepare()[1].semantic_runtime is None
