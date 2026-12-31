"""In-memory request scopes and synthetic local policy calls, without opening a pipe."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import threading
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from transpect_trace.guard.desktop_service import _DecisionLog
from transpect_trace.guard.pipe import PipeServer
from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.request_budget import (
    CLAUDE_CLIENT_SECONDS, CLAUDE_REQUEST_LIMITS, DEADLINE, DEFAULT_REQUEST_LIMITS,
    clamp_deadline, current_budget, request_scope,
)


SECRET = "Synthetic key AKIA9876543210ABCDEF"
NORMAL = "Draft the project summary."


def _body(*texts):
    return json.dumps({"model": "offline", "max_tokens": 80, "messages": [
        {"role": "user", "content": text} for text in texts]}).encode()


def _request(*texts):
    return GuardRequest(
        schema="transpect.guard.request/1.0", request_id=uuid4().hex, guard_session_id="offline",
        pid=123, tid=1, kind="model.request", protocol="http", completeness="complete",
        payload_utf8=_body(*texts).decode())


@pytest.fixture
def engine(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("temporary archive uses Windows DPAPI")
    for name in tuple(os.environ):
        if name.startswith("TRANSPECT_CLAUDE_"):
            monkeypatch.delenv(name)
    return create_claude_engine(tmp_path)


@pytest.fixture
def server(engine, tmp_path):
    # Exercise the resident Hook decision path without opening a real pipe.
    endpoint = object.__new__(PipeServer)
    endpoint.target_thread_id = None
    endpoint.engine = _DecisionLog(engine, {}, lambda *_: None)
    endpoint.audit = tmp_path / "pipe.jsonl"
    endpoint.lock = threading.Lock()
    endpoint.records = []
    return endpoint


def test_no_new_budget_or_premature_publication_at_nested_boundary():
    events = []
    assert current_budget() is None
    with request_scope(started=time.monotonic() - .1) as outer:
        with request_scope(seconds=99) as inner:
            assert inner is outer
            assert clamp_deadline(None) == outer.inspect_by
            assert clamp_deadline(outer.deadline) == outer.inspect_by
            assert clamp_deadline(outer.started) == outer.started
            inner.defer(lambda: events.append("allow"), events.append)
        assert not events
        outer.deadline = 0
    assert events == [DEADLINE] and current_budget() is None


def test_claude_content_review_has_a_single_minute_including_delivery():
    # A policy change must also reach the IPC caller, otherwise a successful
    # review may be discarded under an older, shorter client deadline.
    source = (Path(__file__).resolve().parents[1] / "native/guard/claude_guard.c").read_text(encoding="utf-8")
    assert int(re.search(r"(?m)^#define DECISION_MS (\d+)u", source)[1]) == CLAUDE_CLIENT_SECONDS * 1000 == 60_000
    assert CLAUDE_REQUEST_LIMITS.inspection_seconds == 59.5
    assert CLAUDE_REQUEST_LIMITS.seconds == 59.75
    assert CLAUDE_REQUEST_LIMITS.observation_seconds == 59.5
    assert DEFAULT_REQUEST_LIMITS.seconds == 2.0
    assert DEFAULT_REQUEST_LIMITS.inspection_seconds == 1.75
    assert DEFAULT_REQUEST_LIMITS.observation_seconds == 1.5


@pytest.mark.parametrize("route", ["collector", "engine", "pipe", "egress", "tool", "pipe_egress"])
@pytest.mark.parametrize("text,delay,expected", [
    (NORMAL, 59.4, True), (SECRET, 3.0, False), (NORMAL, 59.6, False),
])
def test_claude_routes_wait_for_complete_review_and_deny_late_results(
        engine, server, tmp_path, monkeypatch, route, text, delay, expected):
    # Move the synthetic clock once inside the real detector. No actual IPC,
    # network, sleeps or external clients are needed to cover the minute limit.
    _, detector = engine.gate._prepare()
    original = detector.inspect_text
    now = [100.0]
    seen = []
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "perf_counter", lambda: now[0])

    def slow_once(value, **kwargs):
        budget = current_budget()
        seen.append((budget.deadline, clamp_deadline(kwargs.get("deadline"))))
        if len(seen) == 1:
            now[0] += delay
        return original(value, **kwargs)

    monkeypatch.setattr(detector, "inspect_text", slow_once)
    request = _request(text)
    if route in ("egress", "pipe_egress"):
        request = request.model_copy(update={"kind": "network.egress", "payload_utf8": text})
    elif route == "tool":
        command = {"application": "fixture.exe", "command_line": "fixture.exe " + text, "cwd": str(tmp_path)}
        request = request.model_copy(update={"kind": "tool.exec", "payload_utf8": json.dumps(command)})
    if route == "collector":
        allowed = engine.collector.collect(request).action == "ALLOW"
    else:
        evaluate = engine.evaluate if route in ("engine", "egress") else server._evaluate_request
        decision, row = evaluate(request)
        allowed = decision.decision == "allow"
        assert row["actual_action"] == ("TIMEOUT" if delay > 59.5 else "ALLOW" if expected else "BLOCK")
        assert decision.redacted_payload is None
    assert set(seen) == {(159.75, 159.5)}
    assert allowed == expected
    if delay > 59.5:
        assert not engine.collector.cache._bodies
        assert not engine.collector.cache._denials
        assert not any(engine.collector.cache._items.values())


def test_archive_reuse_requires_internal_save_archive_owner_and_exact_bytes():
    calls = []

    def save(kind, body):
        calls.append(body)
        return SimpleNamespace(kind=kind, body_bytes=len(body), body_sha256=hashlib.sha256(body).hexdigest())

    owner = SimpleNamespace(save=save)
    with request_scope() as budget:
        receipt = budget.archive_model(owner, b"abc")
        assert budget.archive_model(owner, bytes(bytearray(b"abc"))) is receipt
        with pytest.raises(ValueError, match="identity mismatch"):
            budget.archive_model(SimpleNamespace(save=save), b"abc")
        with pytest.raises(ValueError, match="identity mismatch"):
            budget.archive_model(owner, b"xyz")
    assert calls == [b"abc"]


@pytest.mark.parametrize("body", [NORMAL, SECRET])
def test_hook_and_collector_share_one_durable_receipt_per_attempt(server, engine, body, monkeypatch):
    archive, _ = engine.gate._prepare()
    saved = []
    save = archive.save

    def count(*args, **kwargs):
        receipt = save(*args, **kwargs)
        saved.append(receipt.record_id)
        return receipt

    monkeypatch.setattr(archive, "save", count)
    for _ in range(2):
        decision, _ = server._evaluate_request(_request(body))
        assert (decision.decision == "allow") == (body == NORMAL)
    attempts = [json.loads(line) for line in server.audit.read_text(encoding="utf-8").splitlines()]
    rows = [json.loads(line) for line in engine.collector.writer.path.read_text(encoding="utf-8").splitlines()]
    assert len(set(saved)) == len(saved) == 2
    assert [row["archive_record_id"] for row in attempts] == saved
    assert {row["request_id"] for row in rows} == {row["request_id"] for row in attempts}
    for row in rows:
        assert any(attempt["request_id"] == row["request_id"]
                   and attempt["archive_record_id"] == row["archive_record_id"] for attempt in attempts)
    assert archive.read(saved[0])[1] == _body(body)


@pytest.mark.parametrize("text", [SECRET, NORMAL])
def test_hook_final_audit_failure_cannot_grant_permission_or_history(server, engine, monkeypatch, text):
    def fail(row):
        raise OSError("synthetic fault")

    with monkeypatch.context() as fault:
        fault.setattr(server, "_audit", fail)
        # The pipe handler cannot deliver an approval when the final write fails.
        with pytest.raises(OSError, match="synthetic fault"):
            server._evaluate_request(_request(text))
    assert not server.records
    cache = engine.collector.cache
    assert not cache._bodies and not cache._denials and not any(cache._items.values())
    if text == SECRET:
        retry, _ = server._evaluate_request(_request(SECRET, NORMAL))
        assert retry.decision == "deny" and retry.redacted_payload is None
    else:
        retry, row = server._evaluate_request(_request(text))
        assert retry.decision == "allow" and row["actual_action"] == "ALLOW"


def test_hook_lock_wait_is_bounded_by_original_deadline(server, engine):
    class Busy:
        def acquire(self, *, timeout):
            assert 0 < timeout <= 1.75
            return False

    server.lock = Busy()
    with request_scope(started=time.monotonic() - .3):
        denied, _ = server._evaluate_request(_request(NORMAL))
    assert denied.decision != "allow" and denied.reason == DEADLINE and denied.redacted_payload is None
    assert not engine.collector.cache._bodies


@pytest.mark.parametrize("elapsed", [59.6, CLAUDE_CLIENT_SECONDS])
def test_expired_archive_never_starts_the_detector(server, engine, monkeypatch, elapsed):
    archive, detector = engine.gate._prepare()
    save = archive.save
    # The collector captures its inspection deadline before archiving. Simulate
    # a write that exhausts the inspection budget or the entire reply budget.
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "perf_counter", lambda: now[0])

    def late(*args, **kwargs):
        receipt = save(*args, **kwargs)
        now[0] += elapsed
        return receipt

    monkeypatch.setattr(archive, "save", late)
    monkeypatch.setattr(detector, "inspect_text", lambda *a, **kw: pytest.fail("late detector"))
    decision, row = server._evaluate_request(_request(NORMAL))
    assert decision.reason == DEADLINE and decision.action == "block_request"
    if elapsed < CLAUDE_REQUEST_LIMITS.seconds:
        assert row["actual_action"] == "TIMEOUT" and not row["released_by_route"]
    else:
        # No budget remains for the record lock. The collection audit was
        # already written by the engine, before the pipe refused the request.
        recorded = json.loads(engine.collector.writer.path.read_text(encoding="utf-8").splitlines()[-1])
        assert recorded["request_id"] == decision.request_id
        assert recorded["extra"]["deadline_exceeded"] and not recorded["released_by_route"]


@pytest.mark.parametrize("text", [SECRET, NORMAL])
def test_in_memory_pipe_late_audit_cannot_publish_or_release(server, engine, text):
    class LateWrite(io.StringIO):
        def flush(self):
            current_budget().deadline = 0
            super().flush()

    server.audit = SimpleNamespace(open=lambda *a, **kw: LateWrite())
    decision, row = server._evaluate_request(_request(text))
    assert decision.decision != "allow" and decision.reason == DEADLINE
    assert row["released_by_route"] is False and server.records[-1]["reason"] == DEADLINE
    assert row["actual_action"] == server.records[-1]["actual_action"] == "TIMEOUT"
    cache = engine.collector.cache
    assert not cache._bodies and not cache._denials and not any(cache._items.values())
