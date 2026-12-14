"""Snapshot and policy changes may not reuse old body, item or history decisions."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import threading

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.semantic_index import SemanticIndexStore
from transpect_trace.protect.semantic_registry import REGISTRY_SCHEMA
from transpect_trace.protect.semantic_runtime import SemanticRuntime
from transpect_trace.protect.semantic_verifier import SemanticThresholds

PROTECTED = ("Project Helios uses a custom memory allocator with striped reservation lanes. "
             "The private implementation stores recovery journals beside the planning graph "
             "and restores the scheduler using immutable transaction checkpoints.")
BENIGN = "Ordinary gardening notes describe planting seasonal flowers beside a sunny window."


class LocalTestEmbedder:
    model_id, model_version, backend = "local-test", "v1", "test-double"
    max_tokens, vector_dim = 512, 2
    def warmup(self):
        pass
    def count_tokens(self, text):
        return len(text.split())
    def embed(self, texts, *, deadline=None):
        return [[1.0, 0.0] for _ in texts]


def _publish(store, root, embedder, text):
    root.mkdir(exist_ok=True)
    (root / "doc.txt").write_text(text, encoding="utf-8")
    (root / "semantic-registry.json").write_text(json.dumps({"schema": REGISTRY_SCHEMA,
        "documents": [{"doc_id": "private-note", "version": text[:12],
            "sensitivity": "CONFIDENTIAL", "scope": ["claude_outbound"], "path": "doc.txt"}]}),
        encoding="utf-8")
    return store.build_from_registry(root, embedder)


def _request(ident, texts=(PROTECTED,), *, max_tokens=256):
    body = {"model": "local-offline-test", "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}
                         for text in texts]}
    return GuardRequest.model_validate({"schema": "transpect.guard.request/1.0",
        "request_id": ident, "guard_session_id": "cache-test-session", "pid": 4242,
        "tid": 1, "kind": "model.request", "protocol": "http",
        "destination": "api.anthropic.com", "completeness": "complete",
        "payload_utf8": json.dumps(body)})


def _setup(tmp_path, *, text=BENIGN, **options):
    embedder = LocalTestEmbedder()
    store = SemanticIndexStore(tmp_path / "index")
    _publish(store, tmp_path / "registry", embedder, text)
    runtime = SemanticRuntime(store, embedder, mode="enforce",
                              enforced_scopes=("claude_outbound",), **options)
    engine = create_claude_engine(tmp_path / "run", semantic_runtime=runtime)
    return engine, runtime, store, embedder


@pytest.mark.parametrize("request_kind", ["body", "item", "history"])
def test_new_snapshot_rechecks_old_allow_as_new_denial(tmp_path, request_kind):
    engine, runtime, store, embedder = _setup(tmp_path)
    first = engine.collector.collect(_request("before"))
    assert first.action == "ALLOW"
    _publish(store, tmp_path / "registry", embedder, PROTECTED)
    if request_kind == "body":
        req = _request("after")
    elif request_kind == "item":
        req = _request("after", max_tokens=257)
    else:
        req = _request("after", (PROTECTED, "Explain binary tree rotations."))
    result = engine.collector.collect(req)
    assert result.action == "BLOCK"
    assert result.reason != "DUPLICATE_INVOCATION"
    assert result.redacted_payload is None
    assert result.cache_session != first.cache_session
    assert result.envelope["extra"]["items_new"] > 0


def test_deleted_document_does_not_reuse_old_deny(tmp_path):
    engine, runtime, store, embedder = _setup(tmp_path, text=PROTECTED)
    denied = engine.collector.collect(_request("before"))
    assert denied.action == "BLOCK"
    store.remove_documents(["private-note"], embedder=embedder)
    allowed = engine.collector.collect(_request("after"))
    assert allowed.action == "ALLOW"
    assert allowed.reason == "REQUIRED_CHECKS_COMPLETE"


def test_observer_worker_reads_the_active_snapshot_and_survives_index_fault(tmp_path, monkeypatch):
    embedder = LocalTestEmbedder()
    store = SemanticIndexStore(tmp_path / "index")
    registry = tmp_path / "registry"
    first = _publish(store, registry, embedder, BENIGN)
    observations = []
    runtime = SemanticRuntime(store, embedder, mode="observe", observation_sink=observations.append)
    engine = create_claude_engine(tmp_path / "run", semantic_runtime=runtime)
    secret = "Synthetic credential AKIA9876543210ABCDEF"
    denied = engine.collector.collect(_request("blocked", (secret,)))
    runtime._observation_queue.join()
    assert denied.action == "BLOCK"
    assert {row["snapshot_id"] for row in observations} == {first.snapshot_id}

    observations.clear()
    second = _publish(store, registry, embedder, PROTECTED)
    continued = engine.collector.collect(_request("continued", (secret, BENIGN)))
    runtime._observation_queue.join()
    assert continued.reason == "HISTORICAL_BLOCK_SCRUBBED"
    assert continued.cache_session == denied.cache_session
    assert {row["snapshot_id"] for row in observations} == {second.snapshot_id}

    observations.clear()
    caller = threading.get_ident()
    readers = []

    def unavailable():
        readers.append(threading.get_ident())
        raise OSError("synthetic observer index failure")

    monkeypatch.setattr(store, "read_current_pointer", unavailable)
    with_fault = engine.collector.collect(_request("fault", (secret, BENIGN, "Write a short note.")))
    runtime._observation_queue.join()
    assert readers and caller not in readers
    assert observations and all(row["status"] == "error" for row in observations)
    assert with_fault.reason == "HISTORICAL_BLOCK_SCRUBBED"
    assert secret not in with_fault.redacted_payload and BENIGN in with_fault.redacted_payload


def test_required_snapshot_failure_cannot_reuse_cached_allow_or_seed_denial(tmp_path, monkeypatch):
    engine, runtime, store, embedder = _setup(tmp_path)
    assert engine.collector.collect(_request("before")).action == "ALLOW"

    def unavailable():
        raise OSError("synthetic required index failure")

    with monkeypatch.context() as fault:
        fault.setattr(store, "read_current_pointer", unavailable)
        decision, row = engine.evaluate(_request("fault"))
        assert (decision.decision, decision.reason) == ("deny", "INSPECTION_FAILED")
        assert row["released_by_route"] is False
        assert not engine.collector.cache._denials

    _publish(store, tmp_path / "registry", embedder, PROTECTED)
    after = engine.collector.collect(_request("after", (PROTECTED, BENIGN)))
    assert after.action == "BLOCK" and after.redacted_payload is None


@pytest.mark.parametrize("option", ["scopes", "thresholds", "mode"])
def test_policy_change_rechecks_old_allow(tmp_path, option):
    engine, runtime, store, embedder = _setup(tmp_path, text=PROTECTED)
    if option == "scopes":
        runtime.enforced_scopes = frozenset({"unrelated_scope"})
    elif option == "thresholds":
        runtime.thresholds = replace(runtime.thresholds, min_verbatim_fragments=1024,
                                     min_corroboration_signals=1024)
    else:
        runtime.mode = "observe"
    first = engine.collector.collect(_request("before"))
    assert first.action == "ALLOW"
    runtime.enforced_scopes = frozenset({"claude_outbound"})
    runtime.thresholds = SemanticThresholds()
    runtime.mode = "enforce"
    result = engine.collector.collect(_request("after"))
    assert result.action == "BLOCK"
    assert result.cache_session != first.cache_session


def test_inflight_old_snapshot_cannot_seed_new_snapshot_cache(tmp_path, monkeypatch):
    engine, runtime, store, embedder = _setup(tmp_path)
    entered, release = threading.Event(), threading.Event()
    archive, _ = engine.gate._prepare()
    original_save = archive.save
    def paused_save(*args, **kwargs):
        entered.set()
        assert release.wait(2)
        return original_save(*args, **kwargs)
    monkeypatch.setattr(archive, "save", paused_save)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(engine.collector.collect, _request("old-inflight"))
        assert entered.wait(2)
        _publish(store, tmp_path / "registry", embedder, PROTECTED)
        release.set()
        old = pending.result(timeout=3)
    assert old.action == "ALLOW"
    new = engine.collector.collect(_request("new-snapshot"))
    assert new.action == "BLOCK"
    assert new.cache_session != old.cache_session


def test_supersede_uses_original_request_namespace(tmp_path):
    engine, runtime, store, embedder = _setup(tmp_path)
    allowed = engine.collector.collect(_request("first"))
    engine.collector.supersede(allowed, "PIPE_TIMEOUT")
    repeat = engine.collector.collect(_request("retry"))
    assert repeat.action == "BLOCK"
    assert repeat.reason == "DUPLICATE_INVOCATION"


def test_policy_mutation_during_inspection_never_publishes_mixed_cache(tmp_path, monkeypatch):
    engine, runtime, store, embedder = _setup(tmp_path)
    original = engine.collector._decide
    def change_policy(*args, **kwargs):
        result = original(*args, **kwargs)
        runtime.thresholds = replace(runtime.thresholds, min_verbatim_fragments=4)
        return result
    monkeypatch.setattr(engine.collector, "_decide", change_policy)
    result = engine.collector.collect(_request("mixed"))
    assert result.action == "BLOCK"
    assert result.reason == "POLICY_CHANGED_DURING_INSPECTION"
    assert not any(engine.collector.cache._items.values())
    assert not engine.collector.cache._bodies


def test_injected_observer_retains_callers_sink(tmp_path):
    engine, runtime, store, embedder = _setup(tmp_path)
    sink = lambda row: None
    runtime.observation_sink = sink
    second = create_claude_engine(tmp_path / "second", semantic_runtime=runtime)
    assert second.gate._engine.semantic_runtime.observation_sink is sink


def test_duplicate_checks_deadline_after_archive_without_poisoning_cache(tmp_path, monkeypatch):
    from transpect_trace.protect import native_collection as native
    engine = create_claude_engine(tmp_path)
    assert engine.collector.collect(_request("first", (BENIGN,))).action == "ALLOW"
    archive, _ = engine.gate._prepare()
    original = archive.save
    budget = native._DECISION_BUDGET_SECONDS
    def expire_during_save(*args, **kwargs):
        receipt = original(*args, **kwargs)
        monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", -1)
        return receipt
    monkeypatch.setattr(archive, "save", expire_during_save)
    late = engine.collector.collect(_request("late", (BENIGN,)))
    assert (late.action, late.reason) == ("BLOCK", "DECISION_DEADLINE_EXCEEDED")
    assert late.envelope["route_decision"] == "deny"
    assert not late.envelope["released_by_route"]
    monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", budget)
    monkeypatch.setattr(archive, "save", original)
    # The old, valid result is still valid for a later in-budget invocation.
    retry = engine.collector.collect(_request("retry", (BENIGN,)))
    assert (retry.action, retry.reason) == ("ALLOW", "DUPLICATE_INVOCATION")


@pytest.mark.parametrize("duplicate", [False, True])
def test_audit_deadline_supersedes_allow_and_does_not_cache_it(tmp_path, monkeypatch, duplicate):
    from transpect_trace.protect import native_collection as native
    engine = create_claude_engine(tmp_path)
    if duplicate:
        assert engine.collector.collect(_request("before", (BENIGN,))).action == "ALLOW"
    original = engine.collector.writer.write
    budget = native._DECISION_BUDGET_SECONDS
    recorded = []
    def expire_during_write(rows):
        recorded.extend(rows)
        original(rows)
        monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", -1)
    monkeypatch.setattr(engine.collector.writer, "write", expire_during_write)
    result = engine.collector.collect(_request("late-audit", (BENIGN,)))
    assert (result.action, result.reason) == ("BLOCK", "DECISION_DEADLINE_EXCEEDED")
    assert result.envelope["route_decision"] == "deny"
    assert any(row["extra"].get("superseded_reason") == "DECISION_DEADLINE_EXCEEDED"
               and row["route_decision"] == "deny" for row in recorded)
    if not duplicate:
        assert not any(engine.collector.cache._items.values())
        assert not engine.collector.cache._bodies
    monkeypatch.setattr(native, "_DECISION_BUDGET_SECONDS", budget)
    monkeypatch.setattr(engine.collector.writer, "write", original)
    retry = engine.collector.collect(_request("retry", (BENIGN,)))
    assert retry.action == "ALLOW"
    assert (retry.reason == "DUPLICATE_INVOCATION") is duplicate
