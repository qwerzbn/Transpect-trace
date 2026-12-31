"""Serve the local monitor. Only the resident instance participates in hub recovery."""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import hub
from transpect_trace.guard.monitor_web import create_server


def _stop_marker() -> int | None:
    try:
        return (hub.STATE_DIR / hub.STOP_INTENT_FILE).stat().st_mtime_ns
    except FileNotFoundError:
        return None


class Watchdog:
    def __init__(self, hub_pid: int | None):
        self.hub_pid = hub_pid
        self.initial_stop = _stop_marker()
        self.next_recovery = 0.0

    def tick(self, now: float) -> bool:
        state = hub.read_json(hub.STATE_DIR / "state.json")
        stop = _stop_marker()
        pid = state.get("pid")
        if hub.mutex_running(hub.MUTEX, uncertain_is_running=True):
            # A watch-only instance must be adopted by a live hub before it
            # can recover one. A stale RUNNING file alone never arms recovery.
            if (state.get("monitor_pid") == os.getpid() and state.get("monitor_running") is True
                    and state.get("status") == "RUNNING" and type(pid) is int and pid > 0):
                self.hub_pid = pid
            return True
        if stop is not None and (self.hub_pid is not None or stop != self.initial_stop):
            return state.get("status") == "STOP_INCOMPLETE"
        if self.hub_pid is None:
            return True
        if state.get("status") == "STOPPED" and pid == self.hub_pid:
            return False
        if now >= self.next_recovery and hub.recovery_allowed(
                state, stop_requested=stop is not None, expected_pid=self.hub_pid):
            self.next_recovery = now + 5
            attempt = {"prior_hub_pid": pid, "requested_at": datetime.now().isoformat(),
                       "live_test": bool(state.get("claude_live_test"))}
            with (hub.STATE_DIR / "monitor-recovery.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(attempt) + "\n")
            # The launcher checks the PID and stop intent a second time.
            hub.hidden_process([sys.executable, str(ROOT / "scripts" / "guard_hub.py"),
                                "start", "--recover-hub-pid", str(pid)], log_name="monitor.log")
        return True


def resident(hub_pid: int | None, *, open_browser: bool) -> int:
    k = hub.kernel()
    lock = k.CreateMutexW(None, True, hub.MONITOR_MUTEX)
    if not lock:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        k.CloseHandle(lock)
        return 0
    try:
        watchdog = Watchdog(hub_pid)
        with create_server(hub.STATE_DIR / "state.json") as server:
            hub.atomic_json(hub.STATE_DIR / "monitor-state.json", {
                "pid": os.getpid(), "started_at": datetime.now().isoformat(),
                "script": str(Path(__file__).resolve()), "port": server.server_port,
            })
            hub.show_monitor(server.server_port, open_browser=open_browser)
            next_check = time.monotonic()
            while True:
                now = time.monotonic()
                if now >= next_check:
                    try:
                        if not watchdog.tick(now):
                            return 0
                    except OSError as error:
                        # Keep serving the read-only view if recovery cannot
                        # inspect the stop marker or launch the hub this time.
                        print(f"监视平台暂时无法检查或恢复守护进程 ({error.errno})", file=sys.stderr)
                    next_check = now + 1
                server.timeout = max(0, next_check - time.monotonic())
                server.handle_request()
    finally:
        k.ReleaseMutex(lock)
        k.CloseHandle(lock)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-path", type=Path, help="只读快照路径，默认读取本机统一守护状态")
    parser.add_argument("--port", type=int, default=0, help="本机端口，默认由系统分配")
    parser.add_argument("--no-browser", action="store_true", help="只打印本机地址")
    parser.add_argument("--resident", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--hub-pid", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.resident:
        if args.state_path or args.port:
            parser.error("常驻监视平台仅支持默认状态路径和动态端口")
        return resident(args.hub_pid, open_browser=not args.no_browser)
    if args.hub_pid is not None or not 0 <= args.port <= 65535:
        parser.error("请使用独立监视模式和有效端口")
    with create_server(args.state_path or hub.STATE_DIR / "state.json", args.port) as server:
        hub.show_monitor(server.server_port, open_browser=not args.no_browser)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
