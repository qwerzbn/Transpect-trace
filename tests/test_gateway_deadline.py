"""Verify real gateway hard cancellation and resource reclamation inside IsolatedFileInspector."""
import json
import multiprocessing

from scripts import probe_gateway_deadline as probe


def test_gateway_hard_cancellation_and_cleanup(tmp_path):
    before = {p.pid for p in multiprocessing.active_children()}
    path = tmp_path / "proof.json"
    assert probe.main(["--output", str(path)]) == 0
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["scope"] == "gateway_isolated_worker"
    assert report["result"] == "PASS"
    assert report["gateway_hard_cancellation_verified"] is True
    assert report["leaked_child_pids"] == []
    by_name = {c["scenario"]: c for c in report["cases"]}
    assert set(by_name) == {
        "allow_control",
        "block_control",
        "gateway_hard_timeout",
        "post_cancel_recovery",
        "hook_hard_timeout",
    }
    assert by_name["allow_control"]["actual_action"] == "ALLOW"
    assert by_name["allow_control"]["released"] is True
    assert by_name["block_control"]["actual_action"] == "BLOCK"
    assert by_name["block_control"]["acted_rule_ids"] == ["TEST_EXACT_BLOCK"]
    assert by_name["post_cancel_recovery"]["actual_action"] == "ALLOW"
    assert by_name["post_cancel_recovery"]["new_worker_spawned"] is True

    for key in ("gateway_hard_timeout", "hook_hard_timeout"):
        case = by_name[key]
        assert case["deadline_ms"] == 10 and case["injected_delay_ms"] == 100
        assert case["actual_action"] == "TIMEOUT"
        assert case["error_code"] == "DECISION_DEADLINE_EXCEEDED"
        assert case["cancelled"] is True
        assert case["worker_stopped"] and case["process_closed"] and case["pipes_closed"]
        assert case["worker_exitcode"] not in (None, 0)
        assert 10 <= case["elapsed_ms"] < 100
        assert not case["released"] and case["route_decision"] == "deny"
        assert case["acted_rule_ids"] == []
        assert case["worker_pid"] not in ({p.pid for p in multiprocessing.active_children()} - before)
    assert by_name["hook_hard_timeout"]["audit_recorded"] is True
    assert by_name["hook_hard_timeout"]["decision_source"] == "local_hook_worker"
    assert "AI_GATEWAY_TEST_BLOCK" not in path.read_text(encoding="utf-8")


def test_late_delivery_and_incomplete_cleanup_are_not_proof():
    row = dict(
        actual_action="TIMEOUT",
        deadline_ms=10,
        injected_delay_ms=100,
        elapsed_ms=15,
        cancelled=True,
        worker_exitcode=-15,
        worker_stopped=True,
        process_closed=True,
        pipes_closed=True,
        released=False,
        route_decision="deny",
        acted_rule_ids=[],
        error_code="DECISION_DEADLINE_EXCEEDED",
    )
    assert probe._valid(row, "gateway_hard_timeout")
    for invalid in (
        dict(elapsed_ms=9),
        dict(elapsed_ms=105),
        dict(worker_exitcode=0),
        dict(cancelled=False),
        dict(pipes_closed=False),
        dict(process_closed=False),
        dict(released=True),
        dict(actual_action="ALLOW"),
    ):
        assert not probe._valid(row | invalid, "gateway_hard_timeout")
