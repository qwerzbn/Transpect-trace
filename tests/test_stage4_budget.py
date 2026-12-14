"""In-memory request scopes and synthetic local policy calls, without opening a pipe."""
from __future__ import annotations

import hashlib
import io
import json
import os
import threading
import time
from types import SimpleNamespace

import pytest

from transpect_trace.guard.claude_model_proxy import ClaudeModelProxyPolicy, ModelProxyConfig
from transpect_trace.guard.pipe import PipeServer
from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.request_budget import DEADLINE, clamp_deadline, current_budget, request_scope


ORIGIN = "https://offline.example:443"
SECRET = "Synthetic key AKIA9876543210ABCDEF"
NORMAL = "Draft the project summary."


def _body(*texts):
    return json.dumps({"model": "offline", "max_tokens": 80, "messages": [
        {"role": "user", "content": text} for text in texts]}).encode()


def _decide(policy, *texts, path="/v1/messages"):
    return policy.decide(client_connection_id="test", method="POST", url=ORIGIN + path,
                         headers=[("Content-Type", "application/json")], body=_body(*texts),
                         content_type="application/json", content_encoding="")


@pytest.fixture
def policy(tmp_path, monkeypatch):
    if os.name != "nt":
        pytest.skip("temporary archive uses Windows DPAPI")
    for name in tuple(os.environ):
        if name.startswith("TRANSPECT_CLAUDE_"):
            monkeypatch.delenv(name)
    return ClaudeModelProxyPolicy(ModelProxyConfig(tmp_path / "proxy", "synthetic", frozenset({ORIGIN})))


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
def test_proxy_and_collector_share_one_durable_receipt_per_attempt(policy, body, monkeypatch):
    archive, _ = policy.engine.gate._prepare()
    saved = []
    save = archive.save

    def count(*args, **kwargs):
        receipt = save(*args, **kwargs)
        saved.append(receipt.record_id)
        return receipt

    monkeypatch.setattr(archive, "save", count)
    for _ in range(2):
        result = _decide(policy, body)
        assert result.allow == (body == NORMAL)
    proxy = [json.loads(line) for line in policy.audit_file.read_text(encoding="utf-8").splitlines()]
    rows = [json.loads(line) for line in policy.engine.collector.writer.path.read_text(encoding="utf-8").splitlines()]
    assert len(set(saved)) == len(saved) == 2
    assert [row["archive_record_id"] for row in proxy] == saved
    for row in rows:
        assert any(attempt["request_id"] == row["request_id"]
                   and attempt["archive_record_id"] == row["archive_record_id"] for attempt in proxy)
    assert archive.read(saved[0])[1] == _body(body)


@pytest.mark.parametrize("text", [SECRET, NORMAL])
@pytest.mark.parametrize("failure", ["late", "error"])
def test_proxy_final_audit_failure_cannot_grant_permission_or_history(policy, monkeypatch, text, failure):
    write = policy._write_audit

    def fail(row):
        if failure == "error":
            raise OSError("synthetic fault")
        write(row)
        current_budget().deadline = 0

    with monkeypatch.context() as fault:
        fault.setattr(policy, "_write_audit", fail)
        result = _decide(policy, text)
    assert not result.allow and result.forward_body is None
    assert result.reason == (DEADLINE if failure == "late" else "MODEL_PROXY_AUDIT_FAILED")
    cache = policy.engine.collector.cache
    assert not cache._bodies and not cache._denials and not any(cache._items.values())
    if text == SECRET:
        assert not _decide(policy, SECRET, NORMAL).allow
    else:
        assert _decide(policy, text).reason == "REQUIRED_CHECKS_COMPLETE"


def test_proxy_lock_wait_is_bounded_by_original_deadline(policy, monkeypatch):
    class Busy:
        def acquire(self, *, timeout):
            assert 0 < timeout <= 1.75
            return False

    monkeypatch.setattr(policy, "_lock", Busy())
    with request_scope(started=time.monotonic() - .3):
        denied = _decide(policy, NORMAL)
    assert not denied.allow and denied.reason == DEADLINE and denied.forward_body is None
    assert not policy.engine.collector.cache._bodies


def test_expired_archive_never_starts_the_detector(policy, monkeypatch):
    archive, detector = policy.engine.gate._prepare()
    save = archive.save

    def late(*args, **kwargs):
        receipt = save(*args, **kwargs)
        current_budget().deadline = 0
        return receipt

    monkeypatch.setattr(archive, "save", late)
    monkeypatch.setattr(detector, "inspect_text", lambda *a, **kw: pytest.fail("late detector"))
    assert _decide(policy, NORMAL).reason == DEADLINE


@pytest.mark.parametrize("text", [SECRET, NORMAL])
def test_in_memory_pipe_late_audit_cannot_publish_or_forward(policy, text):
    request = GuardRequest(
        schema="transpect.guard.request/1.0", request_id="unit-test", guard_session_id="synthetic",
        pid=123, tid=1, kind="model.request", protocol="http", completeness="complete",
        payload_utf8=_body(text).decode())

    class LateWrite(io.StringIO):
        def flush(self):
            current_budget().deadline = 0
            super().flush()

    server = object.__new__(PipeServer)
    server.target_thread_id = None
    server.engine = policy.engine
    server.audit = SimpleNamespace(open=lambda *a, **kw: LateWrite())
    server.lock = threading.Lock()
    server.records = []
    decision, row = server._evaluate_request(request)
    assert decision.decision != "allow" and decision.reason == DEADLINE
    assert row["released_by_route"] is False and server.records[-1]["reason"] == DEADLINE
    cache = policy.engine.collector.cache
    assert not cache._bodies and not cache._denials and not any(cache._items.values())
