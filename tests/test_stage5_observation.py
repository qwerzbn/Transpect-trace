"""Synthetic only. No client, model weights, real index or persistent state."""
import json
from pathlib import Path
import runpy
import sqlite3
import threading
from types import SimpleNamespace

import pytest

from transpect_trace.protect.semantic_index import SemanticIndexStore
from transpect_trace.protect.semantic_runtime import SemanticRuntime, SemanticInspectionOutcome
from transpect_trace.protect.semantic_verifier import FEATURE_VERSION


def _runtime(sink=None, **kwargs):
    return SemanticRuntime(None, SimpleNamespace(model_id="test", model_version="v1"),
                           observation_sink=sink, hmac_key=b"a" * 32, **kwargs)


def _result(status, checked, total=3):
    return SemanticInspectionOutcome(status, "snap1", "test", "v1", total, checked, 0, 0)


def test_queue_separates_completion_timeout_incomplete_and_sink_loss(monkeypatch):
    rows = []

    def sink(row):
        rows.append(row)
        if row["status"] == "error":
            raise OSError("offline sink")

    rt = _runtime(sink, observation_max_bytes=256)
    outcomes = iter([_result("completed", 3), _result("timeout", 1),
                     _result("error", 0), _result("completed", 1)])
    monkeypatch.setattr(rt, "inspect_text", lambda *a, **kw: next(outcomes))
    for _ in range(4):
        assert rt.submit_observation("hidden", context={
            "arbitrary": "hidden", "source_category": "hidden",
            "observation_id": "hidden", "item_index": True,
        })
    assert not rt.submit_observation("x" * 300)
    rt._observation_queue.join()
    stats = rt.observation_stats
    assert stats["attempted"] == 5 and stats["queued"] == 4 and stats["dropped"] == 1
    assert stats["completed"] == stats["timeouts"] == 1
    assert stats["errors"] == 2 and stats["sink_errors"] == 1
    assert stats["pending"] == stats["pending_bytes"] == 0
    assert stats["chunks_total"] == 12 and stats["chunks_checked"] == 5
    assert "hidden" not in json.dumps(rows)
    assert all("observation_id" not in row and "item_index" not in row for row in rows)


def test_worker_start_failure_retains_no_text_and_can_retry(monkeypatch):
    rt = _runtime()
    with monkeypatch.context() as patch:
        def failed(*args):
            raise RuntimeError("cannot start thread")
        patch.setattr(threading.Thread, "start", failed)
        assert not rt.submit_observation("hidden")
        assert rt.observation_stats["pending_bytes"] == 0
        assert rt._observation_queue.empty()
    monkeypatch.setattr(rt, "inspect_text", lambda *a, **kw: _result("completed", 3))
    assert rt.submit_observation("retry")
    rt._observation_queue.join()
    assert rt.observation_stats["completed"] == rt.observation_stats["dropped"] == 1


@pytest.mark.parametrize("client", ["claude", "codex"])
@pytest.mark.parametrize("drop", [False, True])
def test_request_item_and_snapshot_are_joinable_without_plaintext(tmp_path, client, drop, monkeypatch):
    fixture = runpy.run_path(str(Path(__file__).with_name("test_guard_observation_isolation.py")))
    secret = "ordinary-synthetic-message"
    req = fixture["_request"](client, 1, secret, secret)
    rt = _runtime(observation_max_bytes=1 if drop else 1024)
    monkeypatch.setattr(rt, "inspect_text", lambda *a, **kw: _result("completed", 3))
    engine = fixture["_engine"](tmp_path, client, rt)
    result = engine.collector.collect(req)
    assert result.action == "ALLOW"
    extra = result.envelope["extra"]
    obs = {k.removeprefix("semantic_"): v for k, v in extra.items()}
    assert sum(obs[k] for k in ("queued", "dropped", "reused", "not_submitted")) == extra["items_total"]
    assert obs["reused"] >= 1
    assert obs["dropped" if drop else "queued"] >= 1
    rt._observation_queue.join()
    log = tmp_path / "semantic-observe.jsonl"
    if not drop:
        rows = [json.loads(s) for s in log.read_text("utf-8").splitlines()]
        assert len(rows) == obs["queued"]
        assert all(row["observation_id"] == obs["observation_id"] for row in rows)
        assert all(row["snapshot_id"] == "snap1" for row in rows)
        assert len({row["item_index"] for row in rows}) == len(rows)
        submitted = {(row["extra"]["observation_id"], row["extra"]["item_index"])
                     for row in result.records if row["extra"].get("semantic_submission") == "queued"}
        assert submitted == {(row["observation_id"], row["item_index"]) for row in rows}
        assert secret not in json.dumps(rows)
    else:
        assert not log.exists()
    again = engine.collector.collect(req)
    assert again.envelope["extra"]["semantic_reused_request"] is True
    assert rt.observation_stats["attempted"] == obs["queued"] + obs["dropped"]
    plain = fixture["_engine"](tmp_path / "base", client, None).collector.collect(req)
    assert result.action == plain.action
    assert "observation_id" not in plain.envelope["extra"]


@pytest.mark.parametrize("version", [1, 2])
def test_incremental_publish_recomputes_legacy_features(tmp_path, version):
    h = runpy.run_path(str(Path(__file__).with_name("test_semantic_index_safety.py")))
    store = SemanticIndexStore(tmp_path)
    embedder = h["_OfflineEmbedder"]()
    old = h["_build"](store, embedder)
    with sqlite3.connect(store.snapshot_path(old.snapshot_id)) as conn:
        for cid, raw in conn.execute("SELECT chunk_id, features_json FROM chunks").fetchall():
            row = json.loads(raw)
            row.pop("business")
            if version == 1:
                row.pop("bound_facts")
                row.pop("feature_version")
            else:
                row["feature_version"] = 2
            conn.execute("UPDATE chunks SET features_json=? WHERE chunk_id=?", (json.dumps(row), cid))
    h["_refresh_digest"](store, old.snapshot_id)
    store.verify_snapshot()
    assert SemanticRuntime(store, embedder).pin_snapshot().legacy_features
    required = SemanticRuntime(store, embedder, mode="enforce", enforced_scopes=("synthetic",))
    with pytest.raises(ValueError, match="index rebuild"):
        required.pin_snapshot()
    current = h["_build"](store, embedder, previous=old.snapshot_id)
    assert embedder.calls == 2
    assert not required.pin_snapshot().legacy_features
    with sqlite3.connect(store.snapshot_path(current.snapshot_id)) as conn:
        assert all(json.loads(row[0])["feature_version"] == FEATURE_VERSION
                   for row in conn.execute("SELECT features_json FROM chunks"))
    h["_build"](store, embedder, previous=current.snapshot_id)
    assert embedder.calls == 2
