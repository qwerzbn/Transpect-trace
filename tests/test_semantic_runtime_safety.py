from pathlib import Path
import runpy
import sqlite3
import threading
import time

import pytest

from transpect_trace.protect.semantic_index import SemanticIndexStore
from transpect_trace.protect.semantic_runtime import (
    OnnxLocalEmbedder, SentenceTransformerLocalEmbedder, SemanticRuntime,
)


def _runtime(tmp_path, **kwargs):
    helpers = runpy.run_path(str(Path(__file__).with_name("test_semantic_pipeline.py")))
    embedder = helpers["_ConceptEmbedder"]()
    reg = helpers["_write_registry"](tmp_path / "reg", [(
        "reference", "v1", "CONFIDENTIAL", ["claude_outbound"],
        "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元。",
    )])
    store = SemanticIndexStore(tmp_path / "idx")
    store.build_from_registry(reg, embedder)
    return SemanticRuntime(store, embedder, **kwargs)


def test_model_identity_binds_weights_and_tokenizer_without_importing_ml(tmp_path):
    (tmp_path / "model.onnx").write_bytes(b"test-model")
    (tmp_path / "tokenizer.json").write_text("{}")
    first = OnnxLocalEmbedder(tmp_path)
    assert first.model_version == OnnxLocalEmbedder(tmp_path).model_version
    (tmp_path / "tokenizer.json").write_text('{"changed":true}')
    assert first.model_version != OnnxLocalEmbedder(tmp_path).model_version
    with pytest.raises((OSError, ValueError, RuntimeError)):
        SentenceTransformerLocalEmbedder("nonexistent-remote-owner/model-name")


def test_observation_is_nonblocking_bounded_and_metadata_only(tmp_path, monkeypatch):
    rows = []
    rt = _runtime(tmp_path, mode="observe", observation_sink=rows.append,
                  observation_queue_size=1, observation_max_bytes=64)
    original = rt.inspect_text
    entered, release = threading.Event(), threading.Event()

    def slow(text, **kwargs):
        entered.set()
        assert release.wait(3)
        return original(text, **kwargs)

    monkeypatch.setattr(rt, "inspect_text", slow)
    assert rt.submit_observation("private example", context={"source_category": "user_prompt"})
    assert entered.wait(1)
    assert rt.submit_observation("another example")
    assert not rt.submit_observation("queue full")
    assert not rt.submit_observation("x" * 65)
    assert rt.observation_stats["pending_bytes"] <= 64
    release.set()
    rt._observation_queue.join()
    assert rt.observation_stats["completed"] == 2
    assert rt.observation_stats["dropped"] == 2
    assert "private example" not in str(rows)
    assert rows[0]["source_category"] == "user_prompt"


def test_corrupt_lexical_route_and_invalid_vectors_are_not_empty_matches(tmp_path):
    rt = _runtime(tmp_path, mode="enforce", enforced_scopes=("claude_outbound",))
    handle = rt.pin_snapshot()
    with pytest.raises(ValueError):
        handle.vector_search([1.0])
    with pytest.raises(ValueError):
        handle.vector_search([float("nan")] * rt.embedder.vector_dim)
    with sqlite3.connect(handle.db_path) as conn:
        conn.execute("DROP TABLE chunks_fts")
    with pytest.raises(sqlite3.OperationalError):
        handle.lexical_search("数据库")
    assert rt.inspect_text("正常数据库笔记").status == "error"


def test_cached_snapshot_still_checks_current_model_identity(tmp_path):
    rt = _runtime(tmp_path, mode="enforce", enforced_scopes=("claude_outbound",))
    rt.pin_snapshot()
    rt.embedder.model_version = "different-weights"
    with pytest.raises(ValueError, match="model mismatch"):
        rt.pin_snapshot()


def test_onnx_deadline_requests_runtime_termination(monkeypatch):
    pytest.importorskip("numpy")
    pytest.importorskip("onnxruntime")
    from types import SimpleNamespace
    model = object.__new__(OnnxLocalEmbedder)
    model._ensure_loaded = lambda: None
    model.max_tokens = 512
    model._tokenizer = SimpleNamespace(encode=lambda _: SimpleNamespace(ids=[1, 2], attention_mask=[1, 1]))
    called = []

    def run(names, inputs, options):
        limit = time.monotonic() + 2
        while not options.terminate and time.monotonic() < limit:
            time.sleep(0.001)
        called.append(options.terminate)
        raise RuntimeError("terminated")

    model._session = SimpleNamespace(get_inputs=lambda: [], run=run)
    with pytest.raises(TimeoutError):
        model.embed(["offline"], deadline=time.monotonic() + 0.03)
    assert called == [True]
