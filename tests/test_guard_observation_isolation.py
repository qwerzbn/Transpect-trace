"""Local policy regression tests for optional semantic observation across turns."""
from __future__ import annotations

from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.codex_hook_gate import GateConfig
from transpect_trace.protect.native_collection import NativeCollectionEngine
from transpect_trace.protect.semantic_runtime import SemanticRuntime


SECRET = "Synthetic key AKIA9876543210ABCDEF"
FOLLOWUP = "请整理会议记录中的待办事项。"


class _Observer(SemanticRuntime):
    """Exercise the real gate without an index, model, or background worker."""

    def __init__(self):
        super().__init__(
            SimpleNamespace(read_current_pointer=self._pointer),
            SimpleNamespace(model_id="offline", model_version="v1"),
            mode="observe",
        )
        self.event = None
        self.submitted = []
        self.pointer_reads = 0

    def _pointer(self):
        self.pointer_reads += 1
        if self.event == "unreadable":
            raise OSError("synthetic pointer failure")
        return {"snapshot_id": "second" if self.event == "publish" else "first"}

    def submit_observation(self, text, *, snapshot_id=None, context=None):
        self.submitted.append((text, snapshot_id))
        if self.event == "exception":
            raise RuntimeError("synthetic queue failure")
        if self.event == "retune":
            self.thresholds = replace(self.thresholds, min_verbatim_fragments=5)
        return self.event != "full"

    def inspect_text(self, *_args, **_kwargs):
        pytest.fail("the send path must never invoke the observer synchronously")


def _engine(root, client, observer):
    config = GateConfig(
        mode="enforce", archive_directory=root / "archive", audit_file=root / "audit.jsonl",
        registration_directory=None, review_override_ttl_seconds=0,
        semantic_mode="observe" if observer else "off",
    )
    return NativeCollectionEngine(
        config, archive_full_body=True, shared_request_archive=True,
        scrub_denied_history=client == "claude", scrub_codex_denied_history=client == "codex",
        semantic_runtime=observer,
    )


def _request(client, number, *texts):
    body = {"model": "offline"}
    if client == "claude":
        body["max_tokens"] = 256
        body["messages"] = [
            {"role": "user", "content": [{"type": "text", "text": text}]} for text in texts
        ]
    else:
        body["client_metadata"] = {
            "thread_id": "00000000-0000-7000-8000-000000000000",
            "turn_id": f"00000000-0000-7000-8000-{number:012d}",
        }
        body["input"] = [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}
            for text in texts
        ]
    return GuardRequest(
        schema="transpect.guard.request/1.0", request_id=f"offline-{number}",
        guard_session_id="offline-session", pid=4242, tid=1, kind="model.request",
        protocol="http", completeness="complete", payload_utf8=json.dumps(body, ensure_ascii=False),
    )


@pytest.mark.parametrize("client", ["claude", "codex"])
@pytest.mark.parametrize("event", ["publish", "unreadable", "full", "exception", "retune"])
def test_observation_cannot_change_denial_or_recovered_bytes(tmp_path, client, event):
    observer = _Observer()
    base = _engine(tmp_path / "base", client, None)
    observing = _engine(tmp_path / "observing", client, observer)
    first = _request(client, 1, SECRET)
    followup = _request(client, 2, SECRET, FOLLOWUP)
    fresh_secret = _request(client, 3, SECRET, FOLLOWUP, SECRET)

    for engine in (base, observing):
        decision, _ = engine.evaluate(first)
        assert decision.decision == "deny" and decision.redacted_payload is None
    assert (SECRET, None) in observer.submitted
    initial_policy = observing.gate.cache_policy_version("first")

    observer.event = event
    expected, _ = base.evaluate(followup)
    actual, row = observing.evaluate(followup)
    assert (expected.decision, expected.reason) == ("allow", "HISTORICAL_BLOCK_SCRUBBED")
    assert (actual.decision, actual.reason) == (expected.decision, expected.reason)
    assert actual.redacted_payload == expected.redacted_payload
    assert SECRET not in actual.redacted_payload and FOLLOWUP in actual.redacted_payload
    assert row["extra"]["history_replacement_count"] == 1
    # Snapshot selection belongs to the worker. Even callers supplying an
    # explicit observation ID must get the same enforcement namespace.
    assert observer.pointer_reads == 0
    assert (FOLLOWUP, None) in observer.submitted
    assert observing.gate.cache_policy_version("second") == initial_policy
    assert observing.gate.cache_policy_version(None) == base.gate.cache_policy_version(None)

    # A new occurrence of the same secret still requires a fresh denial.
    for engine in (base, observing):
        decision, _ = engine.evaluate(fresh_secret)
        assert decision.decision == "deny" and decision.redacted_payload is None


def test_reconfiguring_observation_does_not_interrupt_an_ordinary_request(tmp_path):
    observer = _Observer()
    engine = _engine(tmp_path, "claude", observer)
    observer.event = "retune"
    initial = _request("claude", 1, FOLLOWUP)
    decision, _ = engine.evaluate(initial)
    assert (decision.decision, decision.reason) == ("allow", "REQUIRED_CHECKS_COMPLETE")
    assert decision.redacted_payload is None
    assert (FOLLOWUP, None) in observer.submitted

    observer.event = "publish"
    retry = initial.model_copy(update={"request_id": "offline-repeat"})
    repeated, _ = engine.evaluate(retry)
    assert (repeated.decision, repeated.reason) == ("allow", "DUPLICATE_INVOCATION")
    assert repeated.redacted_payload is None
