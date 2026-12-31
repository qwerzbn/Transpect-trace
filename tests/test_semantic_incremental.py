"""Offline long-context checks. No clients, remote services or downloaded assets."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
from threading import Event
import time

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.request_budget import request_scope
from transpect_trace.protect.semantic_index import LexicalAnalyzer, SemanticIndexStore, chunk_semantic_text
from transpect_trace.protect.semantic_registry import SemanticDocumentSpec
from transpect_trace.protect.semantic_runtime import SemanticRuntime


SOURCE = "松杉公司本周入库三百六十箱，花湾公司本周入库二百八十箱。"
QUERY = "花湾公司本周入库280箱，松杉公司本周入库360箱。"
SAFE = "本周请核实会议安排，确认各小组负责人名单和材料存放位置。"
BLOCK = "SEMANTIC_CORROBORATED:private"


def _text(count=48):
    return "\n\n".join(f"第{i:03d}次记录，{SAFE}" for i in range(count))


def _publish(store, analyzer, source):
    doc = SemanticDocumentSpec(
        doc_id="private", version="v1", sensitivity="CONFIDENTIAL",
        scope=("lab",), path="synthetic.txt",
        source_sha256=hashlib.sha256(source.encode()).hexdigest(),
    )
    return store.build_from_documents(
        documents=[(doc, source)], registry_version="test", embedder=analyzer,
        chunk_tokens=40, overlap_tokens=8,
    )


class _LocalVectors:
    model_id, model_version, backend = "synthetic", "1", "local"
    max_tokens, vector_dim = 512, 2

    def warmup(self):
        pass

    def count_tokens(self, text):
        return len(text)

    def embed(self, texts, *, deadline=None):
        return [[1.0, 0.0] for _ in texts]


def _runtime(tmp_path, **kw):
    analyzer = kw.pop("analyzer", None) or LexicalAnalyzer()
    store = SemanticIndexStore(tmp_path / "index")
    _publish(store, analyzer, SOURCE)
    return SemanticRuntime(store, analyzer, mode=kw.pop("mode", "enforce"),
                           enforced_scopes=("lab",), **kw)


def _deadline():
    return time.monotonic() + 10


def _request(text, ident):
    return GuardRequest.model_validate({
        "schema": "transpect.guard.request/1.0", "request_id": ident,
        "guard_session_id": "local-test", "pid": 123, "tid": 1, "kind": "model.request",
        "protocol": "http", "completeness": "complete",
        "payload_utf8": json.dumps({"model": "local", "max_tokens": 100,
                                    "messages": [{"role": "user", "content": text}]}),
    })


def test_adjacent_chunks_rechecked_and_evidence_preserved(tmp_path):
    rt = _runtime(tmp_path)
    text = _text()
    first = rt.inspect_text(text)
    assert first.complete and first.chunks_total == 48 and not first.chunks_incremental
    changed = text.replace("第010次", "第123次")
    second = rt.inspect_text(changed)
    assert second.complete and second.chunks_incremental == 45
    with_tail = changed + "\n\n" + QUERY
    third = rt.inspect_text(with_tail)
    assert third.complete and third.chunks_incremental == 47
    assert any(m.classification == "SEMANTIC_CORROBORATED" for m in third.matches)
    engine = ContentDLPEngine(semantic_runtime=rt)
    timings = {}
    blocked = engine.inspect_text(with_tail, timings=timings)
    assert BLOCK in blocked.rule_ids and blocked.decision == "BLOCK"
    assert timings["semantic_chunks_incremental"] == 49
    assert engine.inspect_text(changed).decision == "ALLOW"
    assert SAFE not in repr(rt._verification) and QUERY not in repr(rt._token_counts)


@pytest.mark.parametrize("edit", ["scope", "threshold", "topk", "snapshot", "model"])
def test_precheck_must_not_cross_policy_changes(tmp_path, edit):
    rt = _runtime(tmp_path)
    text = _text() + "\n\n" + QUERY
    assert rt.precheck_text(text, deadline=_deadline()).complete
    assert rt.inspect_text(text).chunks_incremental == 49
    if edit == "scope":
        rt.enforced_scopes = frozenset({"other"})
    elif edit == "threshold":
        rt.thresholds = replace(rt.thresholds, min_corroboration_signals=3)
    elif edit == "topk":
        rt.top_k_lexical = 3
    elif edit == "snapshot":
        rt.store.remove_documents(["private"])
    else:
        class DifferentAnalyzer(LexicalAnalyzer):
            model_version = "changed"
        rt.embedder = DifferentAnalyzer()
    outcome = rt.inspect_text(text)
    assert not outcome.chunks_incremental
    assert outcome.complete == (edit != "model")
    if edit in ("model", "snapshot"):
        assert not outcome.matches


@pytest.mark.parametrize("limit", [0, 5])
def test_bounded_cache_eviction_cannot_drop_a_hit(tmp_path, limit):
    rt = _runtime(tmp_path, verification_cache_size=limit)
    text = QUERY + "\n\n" + _text()
    a = rt.precheck_text(text, deadline=_deadline())
    b = rt.inspect_text(text)
    assert a.complete and b.complete and a.matches == b.matches and a.matches
    assert len(rt._verification) <= rt._verification_weight <= limit
    assert len(rt._token_counts) <= limit


def test_interruption_can_reuse_only_completed_chunks_and_cannot_authorize(tmp_path, monkeypatch):
    rt = _runtime(tmp_path)
    handle = rt.pin_snapshot()
    real = handle.lexical_search
    calls = 0

    def timeout(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 23:
            raise TimeoutError
        return real(*args, **kwargs)

    monkeypatch.setattr(handle, "lexical_search", timeout)
    gate = create_claude_engine(tmp_path / "run", semantic_runtime=rt)
    text = _text() + "\n\n" + QUERY
    decision, row = gate.evaluate(_request(text, "stopped"))
    assert decision.decision == "deny" and not row["released_by_route"]
    assert not gate.collector.cache._bodies and not gate.collector.cache._denials
    decision, row = gate.evaluate(_request(text, "retry"))
    assert decision.decision == "deny" and not row["released_by_route"]
    assert row["extra"]["semantic_chunks_incremental"] == 22
    assert row["extra"]["semantic_chunks_checked"] == row["extra"]["semantic_chunks_total"]
    assert not row["extra"].get("inspection_failure")
    # A cached positive hit cannot disappear when the rest of a retry is safe.
    monkeypatch.setattr(handle, "lexical_search", real)
    assert BLOCK in ContentDLPEngine(semantic_runtime=rt).inspect_text(text).rule_ids


def test_prechecked_safe_text_still_checks_credentials_and_edited_tail(tmp_path):
    rt = _runtime(tmp_path)
    gate = create_claude_engine(tmp_path / "run", semantic_runtime=rt)
    text = _text()
    assert rt.precheck_text(text, deadline=_deadline()).complete
    allowed, row = gate.evaluate(_request(text, "clean"))
    assert allowed.decision == "allow" and row["extra"]["semantic_chunks_incremental"] == 48
    secret = text + "\n\n-----BEGIN PRIVATE KEY-----"
    assert rt.precheck_text(secret, deadline=_deadline()).complete
    for i, body in enumerate((secret, text + "\n\n" + QUERY)):
        decision, row = gate.evaluate(_request(body, f"blocked-{i}"))
        assert decision.decision == "deny" and not row["released_by_route"]
        assert not row["extra"].get("inspection_failure")


def test_background_precheck_cannot_release_before_result(tmp_path, monkeypatch):
    rt = _runtime(tmp_path, analyzer=_LocalVectors())
    gate = create_claude_engine(tmp_path / "run", semantic_runtime=rt)
    text = _text(160) + "\n\n" + QUERY
    started, resume = Event(), Event()
    original = rt.precheck_text

    def pending(*args, **kwargs):
        started.set()
        assert resume.wait(5)
        return original(*args, **kwargs)

    monkeypatch.setattr(rt, "precheck_text", pending)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(gate.evaluate, _request(text, "pending"))
        try:
            assert started.wait(4)
            assert not future.done()
            assert rt.start_precheck(text, deadline=_deadline(), snapshot_id=None) is None
        finally:
            resume.set()
        decision, row = future.result(timeout=5)
    assert row["extra"]["semantic_precheck"] == 1
    assert decision.decision == "deny" and not row["extra"].get("inspection_failure")


def test_exhausted_shared_budget_denies_even_with_a_complete_precheck(tmp_path):
    rt = _runtime(tmp_path)
    text = _text()
    assert rt.precheck_text(text, deadline=_deadline()).complete
    with request_scope(seconds=60, inspection_seconds=59.5) as budget:
        budget.inspect_by = 0
        verdict = ContentDLPEngine(semantic_runtime=rt).inspect_text(text)
    assert verdict.inspection_failure and verdict.decision == "BLOCK"


def test_observe_does_not_feed_required_checks(tmp_path):
    rt = _runtime(tmp_path, mode="observe")
    with pytest.raises(ValueError):
        rt.precheck_text(_text(), deadline=_deadline())
    assert rt.inspect_text(_text()).complete and not rt._verification
    assert rt.start_precheck(_text(160), deadline=_deadline(), snapshot_id=None) is None


@pytest.mark.parametrize("fault", ["wrong-index", "no-coverage", "worker-error", "changed-mode",
                                   "runtime-removed", "late"])
def test_precheck_faults_never_authorize_a_send(tmp_path, monkeypatch, fault):
    rt = _runtime(tmp_path, analyzer=_LocalVectors())
    engine = ContentDLPEngine(semantic_runtime=rt)
    pinned = engine.decision_snapshot()
    complete = rt.inspect_text(SAFE)
    assert complete.complete
    finished = Event()
    stop = Event()

    def faulty(*args, **kwargs):
        try:
            if fault == "wrong-index":
                return replace(complete, snapshot_id="unrelated")
            if fault == "no-coverage":
                return replace(complete, status="skipped_empty", chunks_checked=0, chunks_total=0)
            if fault == "worker-error":
                raise ValueError("must not disclose input")
            if fault == "changed-mode":
                rt.mode = "observe"
            elif fault == "runtime-removed":
                engine.semantic_runtime = None
            else:
                stop.wait(5)
            return complete
        finally:
            finished.set()

    monkeypatch.setattr(rt, "precheck_text", faulty)
    try:
        verdict = engine.inspect_text(_text(160), semantic_snapshot_id=pinned,
                                      deadline=time.monotonic() + (0.2 if fault == "late" else 5))
        assert verdict.decision == "BLOCK" and verdict.inspection_failure
        assert "must not disclose" not in str(verdict)
    finally:
        stop.set()
        assert finished.wait(2)


def test_capacity_wait_is_part_of_current_deadline(tmp_path):
    rt = _runtime(tmp_path)
    with rt._large_slots, rt._large_slots:
        outcome = rt.inspect_text(_text(160), deadline=time.monotonic() + 0.05)
        assert outcome.status == "timeout" and not outcome.complete
        assert rt.inspect_text(SAFE, deadline=_deadline()).complete
    assert rt.inspect_text(_text(160), deadline=_deadline()).complete


@pytest.mark.parametrize("length", [256, 257, 448, 449, 16384, 65537])
def test_long_paragraph_window_coverage_and_exact_overlap(length):
    text = "甲" * (length - 1) + "尾"
    chunks = chunk_semantic_text(text, chunk_tokens=256, overlap_tokens=64,
                                 token_counter=LexicalAnalyzer().count_tokens)
    assert chunks[0].char_start == 0 and chunks[-1].char_end == length
    assert chunks[-1].text.endswith("尾")
    assert all(a.char_end - b.char_start == 64 for a, b in zip(chunks, chunks[1:]))
    assert len(chunks) == 1 + (length - 256 + 191) // 192


@pytest.mark.parametrize("limit", [0, 1024], ids=["full", "incremental"])
def test_long_ticket_edits_distinguish_swapped_counts_from_sensitive_facts(tmp_path, monkeypatch, limit):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from bench_semantic_incremental import FIXTURE, _turns
    from validate_semantic_cpu import _large_text
    from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig

    sample = next(row for row in json.loads(FIXTURE.read_bytes()) if row["id"] == "tickets")
    source = sample["document"]
    doc = SemanticDocumentSpec(
        doc_id="tickets", version="1", sensitivity="CONFIDENTIAL", scope=("lab",),
        path="tickets.txt", source_sha256=hashlib.sha256(source.encode()).hexdigest(),
    )
    store = SemanticIndexStore(tmp_path / "index")
    analyzer = LexicalAnalyzer()
    store.build_from_documents(documents=[(doc, source)], registry_version="test", embedder=analyzer)
    policy = CodexHookGate(GateConfig(mode="enforce", archive_directory=tmp_path / "archive",
                                    audit_file=tmp_path / "audit.jsonl", registration_directory=None))
    prefix = _large_text(50 * 1024).rstrip() + "\n\n"
    # No exact fingerprint index here: every positive must pass semantic verification itself.
    runtime = SemanticRuntime(store, analyzer, mode="enforce", enforced_scopes=("lab",),
                              verification_cache_size=limit)
    engine = ContentDLPEngine(semantic_runtime=runtime)
    for case, text, sensitive in _turns(prefix, sample):
        timings = {}
        verdict = engine.inspect_text(text, source_category="tool_output", timings=timings,
                                      deadline=_deadline())
        decision = policy.evaluate_policy(verdict)
        assert not decision.inspection_failure and timings["semantic_status"] == "completed"
        if case == "replace_tail":
            assert bool(timings["semantic_chunks_incremental"]) == bool(limit)
        assert decision.released is not sensitive, (case, decision.acted_rule_ids)
        assert ("SEMANTIC_CORROBORATED:tickets" in decision.acted_rule_ids) == sensitive, case
