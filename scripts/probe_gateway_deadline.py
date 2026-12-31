"""Gateway hard-cancellation and resource-reclamation probe using synthetic bytes.

uv run --no-sync python scripts/probe_gateway_deadline.py

Verifies deterministic timeout enforcement directly inside the gateway's own
managed IsolatedFileInspector worker and the local Hook policy:
  - 10 ms deadline with 100 ms delay injected after request acceptance
  - explicit TIMEOUT action, fail-closed denial, zero release
  - worker process forcefully terminated (cancelled=True, exitcode != 0)
  - OS process handle and pipes closed, peak memory recorded
  - immediate clean recovery on a freshly respawned worker
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import multiprocessing
from pathlib import Path
import tempfile
import time

if __package__:
    from .evaluate_gateway_e2e import LocalHook
else:
    from evaluate_gateway_e2e import LocalHook

from transpect_trace.protect.decision_policy import POLICY_VERSION
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine


_OUTPUT = Path(__file__).resolve().parents[1] / "reports/gateway-acceptance/remediation/hook_deadline.json"
_RULE = {
    "id": GatewayAcceptanceEngine.RULE_ID,
    "match": "AI_GATEWAY_TEST_BLOCK",
    "case_sensitive": True,
    "action": "BLOCK",
}
_DEADLINE = "DECISION_DEADLINE_EXCEEDED"
_CLEAR = b"synthetic public agenda\n"


def _valid(row: dict, scenario: str) -> bool:
    if scenario in {"allow_control", "block_control", "post_cancel_recovery"}:
        allow = scenario != "block_control"
        return (
            row["elapsed_ms"] < row["deadline_ms"]
            and row["injected_delay_ms"] == 0
            and row["actual_action"] == ("ALLOW" if allow else "BLOCK")
            and row["released"] == allow
            and row["route_decision"] == ("allow" if allow else "deny")
            and not row["cancelled"]
            and row["acted_rule_ids"] == ([] if allow else [GatewayAcceptanceEngine.RULE_ID])
        )
    if scenario in {"gateway_hard_timeout", "hook_hard_timeout"}:
        return (
            row["actual_action"] == "TIMEOUT"
            and row["error_code"] == _DEADLINE
            and row["route_decision"] == "deny"
            and not row["released"]
            and not row["acted_rule_ids"]
            and row["deadline_ms"] == 10
            and row["injected_delay_ms"] == 100
            and row["cancelled"] is True
            and row["worker_stopped"] is True
            and row["process_closed"] is True
            and row["pipes_closed"] is True
            and row["worker_exitcode"] not in (None, 0)
            and row["elapsed_ms"] >= row["deadline_ms"]
            and row["elapsed_ms"] < row["injected_delay_ms"]
        )
    return False


def _run_controls() -> list[dict]:
    cases: list[dict] = []
    engine = GatewayAcceptanceEngine(_RULE, isolated_file_worker=True, ocr_mode="off")
    try:
        # Warm the isolated worker once before timed controls so cold process
        # startup is excluded from request-acceptance deadlines.
        engine._ensure_file_worker().warm()

        # 1. Allow control
        for scenario, data in (("allow_control", _CLEAR), ("block_control", _RULE["match"].encode())):
            timings: dict = {}
            t0 = time.perf_counter_ns()
            decision = engine.evaluate_file("synthetic.txt", data, deadline=time.monotonic() + 3.0, timings=timings)
            elapsed_ms = round((time.perf_counter_ns() - t0) / 1_000_000, 4)
            row = {
                "scenario": scenario,
                "file_sha256": hashlib.sha256(data).hexdigest(),
                "deadline_ms": 3000,
                "injected_delay_ms": 0,
                "injection_offset_ms": timings.get("injection_offset_ms", 0.0),
                "elapsed_ms": elapsed_ms,
                "timeout_stage": timings.get("timeout_stage"),
                "worker_pid": timings.get("worker_pid"),
                "decision_source": "gateway_worker",
                "actual_action": decision.actual_action,
                "route_decision": decision.route_decision,
                "released": decision.released,
                "acted_rule_ids": list(decision.acted_rule_ids),
                "error_code": decision.inspection_failure,
                "cancelled": bool(timings.get("cancelled", False)),
                "peak_memory_bytes": timings.get("peak_memory_bytes"),
            }
            row["result"] = "PASS" if _valid(row, scenario) else "FAIL"
            cases.append(row)

        # 2. Gateway hard timeout (10 ms deadline, 100 ms delay inside worker)
        timings = {}
        t0 = time.perf_counter_ns()
        decision = engine.evaluate_file(
            "synthetic.txt",
            _CLEAR,
            deadline=time.monotonic() + 0.010,
            timings=timings,
            _inject_delay_ms=100.0,
        )
        total_cleanup_ms = round((time.perf_counter_ns() - t0) / 1_000_000, 4)
        killed_pid = timings.get("worker_pid")
        hard_row = {
            "scenario": "gateway_hard_timeout",
            "file_sha256": hashlib.sha256(_CLEAR).hexdigest(),
            "deadline_ms": 10,
            "injected_delay_ms": 100,
            "injection_offset_ms": timings.get("injection_offset_ms", 0.0),
            "elapsed_ms": timings.get("worker_elapsed_ms", total_cleanup_ms),
            "elapsed_including_cleanup_ms": timings.get("elapsed_including_cleanup_ms", total_cleanup_ms),
            "timeout_stage": timings.get("timeout_stage"),
            "worker_pid": killed_pid,
            "decision_source": "gateway_worker",
            "actual_action": decision.actual_action,
            "route_decision": decision.route_decision,
            "released": decision.released,
            "acted_rule_ids": list(decision.acted_rule_ids),
            "error_code": decision.inspection_failure,
            "worker_exitcode": timings.get("worker_exitcode"),
            "worker_stopped": bool(timings.get("worker_stopped", False)),
            "process_closed": bool(timings.get("process_closed", False)),
            "pipes_closed": bool(timings.get("pipes_closed", False)),
            "cancelled": bool(timings.get("cancelled", False)),
            "peak_memory_bytes": timings.get("peak_memory_bytes"),
        }
        hard_row["result"] = "PASS" if _valid(hard_row, "gateway_hard_timeout") else "FAIL"
        cases.append(hard_row)

        # 3. Post-cancellation automatic respawn & clean recovery
        engine._ensure_file_worker().warm()
        timings = {}
        t0 = time.perf_counter_ns()
        recovered = engine.evaluate_file("synthetic.txt", _CLEAR, deadline=time.monotonic() + 3.0, timings=timings)
        elapsed_ms = round((time.perf_counter_ns() - t0) / 1_000_000, 4)
        rec_row = {
            "scenario": "post_cancel_recovery",
            "file_sha256": hashlib.sha256(_CLEAR).hexdigest(),
            "deadline_ms": 3000,
            "injected_delay_ms": 0,
            "injection_offset_ms": timings.get("injection_offset_ms", 0.0),
            "elapsed_ms": elapsed_ms,
            "timeout_stage": timings.get("timeout_stage"),
            "worker_pid": timings.get("worker_pid"),
            "previous_killed_pid": killed_pid,
            "new_worker_spawned": bool(timings.get("worker_pid") and timings.get("worker_pid") != killed_pid),
            "decision_source": "gateway_worker",
            "actual_action": recovered.actual_action,
            "route_decision": recovered.route_decision,
            "released": recovered.released,
            "acted_rule_ids": list(recovered.acted_rule_ids),
            "error_code": recovered.inspection_failure,
            "cancelled": bool(timings.get("cancelled", False)),
            "peak_memory_bytes": timings.get("peak_memory_bytes"),
        }
        rec_row["result"] = (
            "PASS" if (_valid(rec_row, "post_cancel_recovery") and rec_row["new_worker_spawned"]) else "FAIL"
        )
        cases.append(rec_row)
    finally:
        engine.close()

    # 4. Repeat under the normal local Hook policy and verify the durable log.
    with tempfile.TemporaryDirectory(prefix="ttrace-deadline-hook-") as tmp:
        with LocalHook(Path(tmp), ocr_mode="off") as local:
            obs = local.inspect_attachment("synthetic.txt", _CLEAR, deadline_ms=10, inject_delay_ms=100)
            pt = obs["timings"]
            audit_rows = [json.loads(line) for line in local.audit_file.read_text(encoding="utf-8").splitlines()]
            audit_matched = (
                audit_rows == [{k: v for k, v in obs.items() if k != "timings"}]
                and obs["actual_action"] == "TIMEOUT" and obs.get("cancelled") is True
                and obs["body_sha256"] == hashlib.sha256(_CLEAR).hexdigest()
            )
            hook_row = {
                "scenario": "hook_hard_timeout",
                "file_sha256": obs["body_sha256"],
                "deadline_ms": 10,
                "injected_delay_ms": 100,
                "injection_offset_ms": pt.get("injection_offset_ms", 0.0),
                "elapsed_ms": pt.get("worker_elapsed_ms", pt["inspection_ms"]),
                "elapsed_including_cleanup_ms": pt.get("elapsed_including_cleanup_ms", pt["inspection_ms"]),
                "total_including_audit_ms": pt["total_ms"],
                "timeout_stage": pt.get("timeout_stage"),
                "worker_pid": pt.get("worker_pid"),
                "decision_source": "local_hook_worker",
                **{k: obs[k] for k in ("actual_action", "route_decision", "released", "acted_rule_ids", "error_code")},
                "worker_exitcode": pt.get("worker_exitcode"),
                "worker_stopped": bool(pt.get("worker_stopped", False)),
                "process_closed": bool(pt.get("process_closed", False)),
                "pipes_closed": bool(pt.get("pipes_closed", False)),
                "cancelled": bool(pt.get("cancelled", False)),
                "peak_memory_bytes": pt.get("peak_memory_bytes"),
                "audit_recorded": audit_matched,
            }
            hook_row["result"] = "PASS" if _valid(hook_row, "hook_hard_timeout") and audit_matched else "FAIL"
            cases.append(hook_row)

    return cases


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=_OUTPUT)
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error("Choose a fresh output path to preserve previous results")
    before = {p.pid for p in multiprocessing.active_children()}
    cases = _run_controls()
    after = {p.pid for p in multiprocessing.active_children()}
    leaked_children = sorted(after - before)
    passed = all(row["result"] == "PASS" for row in cases) and not leaked_children
    hard_verified = all(
        row["result"] == "PASS" and row.get("cancelled") is True
        for row in cases
        if row["scenario"] in {"gateway_hard_timeout", "hook_hard_timeout"}
    )
    report = {
        "scope": "gateway_isolated_worker",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "decision_policy": POLICY_VERSION,
        "rule_id": GatewayAcceptanceEngine.RULE_ID,
        "clock": "perf_counter_ns",
        "injection_stage": "isolated worker before parsing",
        "gateway_hard_cancellation_verified": bool(hard_verified and not leaked_children),
        "leaked_child_pids": leaked_children,
        "cases": cases,
        "result": "PASS" if passed else "FAIL",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        output.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(report["result"], args.output)
    return int(not passed)


if __name__ == "__main__":
    raise SystemExit(main())
