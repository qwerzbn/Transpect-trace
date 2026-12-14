"""Unified resident supervisor and truthful, payload-free monitor snapshots.

The hub owns neither client processes nor their pins. Existing per-client
supervisors remain responsible for identity validation and injection.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from .atomic_json import write_json

ROOT = Path(__file__).resolve().parents[3]
STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "TranspectTrace" / "guard-hub"
MUTEX = "Local\\ttrace-unified-guard-hub"
STOP_EVENT = "Local\\ttrace-unified-guard-hub-stop"
MONITOR_MUTEX = "Local\\ttrace-unified-guard-monitor"
STOP_INTENT_FILE = "stop-request.json"
SERVICE_MUTEXES = {
    "codex": "Local\\ttrace-desktop-guard-supervisor",
    "claude": "Local\\ttrace-claude-guard-supervisor",
}
SERVICE_DIRS = {"codex": "desktop-guard", "claude": "claude-guard"}
SERVICE_SCRIPTS = {"codex": "desktop_guard.py", "claude": "claude_guard.py"}
SERVICE_STOP_EVENTS = {
    "codex": "Local\\ttrace-desktop-guard-stop",
    "claude": "Local\\ttrace-claude-guard-supervisor-stop",
}


def service_enabled(name: str) -> bool:
    if name not in SERVICE_SCRIPTS:
        raise ValueError(f"unknown guard service: {name}")
    return not (STATE_DIR / f"service-{name}.disabled").exists()


def set_service_enabled(name: str, enabled: bool) -> None:
    service_enabled(name)  # Validate before constructing a writable path.
    path = STATE_DIR / f"service-{name}.disabled"
    if enabled:
        path.unlink(missing_ok=True)
    else:
        atomic_json(path, {"schema": "transpect.guard-hub.service-disabled/1.0", "service": name})


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def atomic_json(path: Path, value: dict) -> None:
    write_json(path, value, attempts=20)


def service_environment(name: str, *, live_test: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    if name == "claude":
        # Do not inherit the old daemon's implicit acceptance bypass.
        env.pop("TTRACE_CLAUDE_LIVE_TEST", None)
        env["TTRACE_CLAUDE_ALLOW_ATTACH"] = "1"
        if live_test:
            env["TTRACE_CLAUDE_LIVE_TEST"] = "1"
    return env


def recovery_allowed(state: dict, *, stop_requested: bool, expected_pid: int) -> bool:
    """A watchdog may restore only the observed unexpected hub exit."""
    return (not stop_requested and state.get("status") == "RUNNING"
            and isinstance(expected_pid, int) and expected_pid > 0 and state.get("pid") == expected_pid)


@dataclass
class Recovery:
    failures: int = 0
    next_attempt: float = 0.0
    started: float | None = None
    last_error: str = ""

    def failed(self, now: float, error: str) -> None:
        self.failures += 1
        self.next_attempt = now + min(30.0, 2.0 ** min(self.failures, 5))
        self.last_error = error
        self.started = None

    def healthy(self, now: float) -> None:
        if self.started is None:
            self.started = now
        if now - self.started >= 30:
            self.failures = 0
            self.last_error = ""


_ATTACHED = {"HOOK_READY_LIMITED", "PROTECTED"}
_ATTACHING = {"DISCOVERED", "STARTING", "ATTACHING"}
_PROBLEMS = {"FAILED", "UNSUPPORTED_VERSION", "ATTACH_DISABLED", "WAITING_ACCEPTANCE",
             "FAILED_CLOSED", "STOPPED", "UNKNOWN"}
_PROCESS_STATES = _ATTACHED | _ATTACHING | _PROBLEMS | {"ADAPTING", "OUT_OF_SCOPE", "EXITED"}


def _positive_id(value: object) -> bool:
    return type(value) is int and value > 0


def _attachment_verified(row: dict, state: dict) -> bool:
    """Require process identity and the time the guard actually took over."""
    version, sha = row.get("version"), row.get("binary_sha256")
    if not (_positive_id(row.get("pid")) and _positive_id(row.get("creation_filetime"))
            and isinstance(version, str) and version.strip().casefold() not in ("", "unknown")
            and isinstance(sha, str) and re.fullmatch("[0-9a-fA-F]{64}", sha)):
        return False
    try:
        started = datetime.fromisoformat(state["started_at"])
        attached = datetime.fromisoformat(row["attached_at"])
        return ("T" in state["started_at"] and "T" in row["attached_at"]
                and started <= attached <= datetime.fromisoformat(state["updated_at"]))
    except (KeyError, ValueError, TypeError):
        return False


def _capability(value: object, title: str, inactive: str) -> dict:
    if inactive:
        return {"ready": False, "reason": inactive}
    value = value if isinstance(value, dict) else {}
    ready = value.get("ready") is True
    reason = value.get("reason") if isinstance(value.get("ready"), bool) else None
    if not isinstance(reason, str) or not reason.strip():
        reason = title + ("已验收" if ready else "未验收")
    return {"ready": ready, "reason": reason}


def service_snapshot(name: str, state: dict, *, running: bool, now: datetime | None = None,
                     experimental: bool = False, enabled: bool = True) -> dict:
    """Use one conservative interpretation for the monitor, CLI and login task."""
    now = now or datetime.now()
    try:
        age = (now - datetime.fromisoformat(state["updated_at"])).total_seconds()
    except (KeyError, ValueError, TypeError):
        age = None
    fresh = age is not None and 0 <= age <= 15 and "stopped_at" not in state
    inactive = ("STOPPING" if running else "DISABLED") if not enabled else (
        "OFFLINE" if not running else "STARTING" if not state else "STALE" if not fresh else "")
    inactive_reason = {"DISABLED": "已手动关闭", "STOPPING": "正在停止，尚未确认退出",
                       "OFFLINE": "守护未运行", "STARTING": "等待守护状态",
                       "STALE": "心跳过期或无效，当前状态未确认"}.get(inactive, "")
    experimental = experimental or state.get("experimental", False) is not False
    unavailable = inactive_reason or ("实验采证模式，不能作为正式验收" if experimental else
                                      "缺少运行模式记录" if name == "claude" and "experimental" not in state
                                      else "")
    checks = {"coverage": _capability(state.get("coverage"), "模型路径", unavailable),
              "egress": _capability(state.get("egress"), "工具出口", unavailable)}
    if name == "claude":
        checks["dual_layer"] = _capability(state.get("dual_layer"), "进程内双层检查", unavailable)
    expected_schema = f"transpect.{SERVICE_DIRS[name]}.state/1.0"
    full = (state.get("schema") == expected_schema and _positive_id(state.get("supervisor_pid"))
            and all(check["ready"] for check in checks.values()))
    sources = state.get("backends" if name == "codex" else "processes", [])
    if not isinstance(sources, list):
        sources = [{}]
    rows = []
    for original in sources:
        original = original if isinstance(original, dict) else {}
        source = original.get("state")
        if not isinstance(source, str) or source not in _PROCESS_STATES:
            source = "UNKNOWN"
        if source == "EXITED":
            continue
        row = {key: original.get(key) for key in
               ("pid", "creation_filetime", "version", "binary_sha256", "attached_at",
                "requests", "allowed", "denied", "detail", "mode")}
        row.update(source_state=source, state=inactive or source)
        row["experimental"] = experimental or original.get("experimental", False) is not False
        row["attached"] = bool(not inactive and source in _ATTACHED
                               and _attachment_verified(row, state))
        verified = (row["attached"] and not row["experimental"]
                    and (name != "claude" or original.get("experimental") is False))
        row["model_verified"] = verified and original.get("model_verified") is True
        if name == "claude":
            row["dual_layer_verified"] = verified and original.get("dual_layer_verified") is True
        if inactive:
            row["detail"] = inactive_reason
        elif source in _ATTACHED and not (full and row["model_verified"]
                                          and row.get("dual_layer_verified", True)):
            row["state"] = "HOOK_READY_LIMITED"
            row["detail"] = ("实验采证模式" if row["experimental"] else
                             "缺少可核对的进程身份或接入时间" if not row["attached"] else
                             "本进程模型路径未验收" if not row["model_verified"] else
                             "本进程双层检查未验收" if not row.get("dual_layer_verified", True) else
                             "工具出口未独立验收" if not checks["egress"]["ready"] else
                             "守护验收信息不足，详见各项状态")
        elif source == "UNKNOWN":
            row["detail"] = "进程状态无法识别"
        rows.append(row)
    scoped = [row for row in rows if row["source_state"] != "OUT_OF_SCOPE"]
    states = {row["state"] for row in scoped}
    status = inactive or ("ATTENTION" if states & _PROBLEMS else
                          "ADAPTING" if "ADAPTING" in states or state.get("adapting") else
                          "ATTACHING" if states & _ATTACHING else
                          "HOOK_READY_LIMITED" if "HOOK_READY_LIMITED" in states else
                          "PROTECTED" if states == {"PROTECTED"} else "WATCHING")
    if status == "PROTECTED" and (name == "claude" or "overall" in state) and state.get("overall") != "READY":
        status = "ATTENTION"
        for row in scoped:
            row["state"] = "HOOK_READY_LIMITED"
            row["detail"] = "守护器汇总状态与进程验收记录不一致"
    return {"name": name, "running": running, "enabled": enabled, "experimental": experimental,
            "status": status, "state_age_seconds": age,
            "supervisor_pid": state.get("supervisor_pid"), "processes": rows,
            "run_dir": state.get("run_dir", ""), "updated_at": state.get("updated_at", ""),
            **checks}


def current_service(name: str, *, running: bool | None = None, live_test: bool = False) -> dict:
    return service_snapshot(
        name, read_json(STATE_DIR.parent / SERVICE_DIRS[name] / "state.json"),
        running=mutex_running(SERVICE_MUTEXES[name]) if running is None else running,
        enabled=service_enabled(name), experimental=name == "claude" and live_test,
    )


def kernel():
    from ctypes import wintypes
    from .desktop_service import _kernel
    result = _kernel()
    result.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    result.OpenMutexW.restype = wintypes.HANDLE
    return result


def mutex_running(name: str) -> bool:
    k = kernel()
    handle = k.OpenMutexW(0x00100000, False, name)
    if not handle:
        return False
    k.CloseHandle(handle)
    return True


def signal_stop(name: str = STOP_EVENT) -> bool:
    k = kernel()
    event = k.OpenEventW(0x0002, False, name)
    if not event:
        return False
    try:
        return bool(k.SetEvent(event))
    finally:
        k.CloseHandle(event)


@contextmanager
def supervisor_session(name: str, k) -> Iterator[Callable[[], bool]]:
    """Publish the stop event before rechecking a launcher's enabled decision."""
    guard = k.CreateMutexW(None, True, SERVICE_MUTEXES[name])
    if not guard:
        raise RuntimeError(f"cannot create {name} supervisor mutex")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS, no mutex ownership
        k.CloseHandle(guard)
        raise RuntimeError(f"{name} 防护已在运行（guard-service.bat status 查看）")
    try:
        event = k.CreateEventW(None, True, False, SERVICE_STOP_EVENTS[name])
        if not event:
            raise RuntimeError(f"cannot create {name} supervisor stop event")
        try:
            def active() -> bool:
                if not service_enabled(name):
                    return False
                result = k.WaitForSingleObject(event, 0)
                if result not in (0, 258):  # WAIT_OBJECT_0, WAIT_TIMEOUT
                    raise RuntimeError(f"cannot check {name} supervisor stop event")
                return result == 258

            # A new event is already nonsignalled. Resetting it here could erase
            # a stop sent immediately after CreateEventW by a concurrent command.
            if not active():
                raise RuntimeError(f"{name} 已收到停止请求，取消启动")
            yield active
        finally:
            k.CloseHandle(event)
    finally:
        k.ReleaseMutex(guard)
        k.CloseHandle(guard)


def hidden_process(args: list[str], *, env=None, log_name="hub-process.log"):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with (STATE_DIR / log_name).open("ab", buffering=0) as stream:
        return subprocess.Popen(args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=stream,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


class Hub:
    def __init__(self, *, live_test=False, new_session=False):
        self.live_test = live_test
        self.new_session = new_session
        self.children = {}
        self.recovery = {name: Recovery() for name in (*SERVICE_SCRIPTS, "monitor")}
        self.owned = set()
        self.observed = set()

    def launch(self, name):
        if name == "monitor":
            args = ["powershell.exe", "-NoProfile", "-STA", "-WindowStyle", "Hidden",
                    "-File", str(ROOT / "scripts" / "guard_monitor.ps1"),
                    "-StatePath", str(STATE_DIR / "state.json")]
            return hidden_process(args, log_name="monitor.log")
        args = [sys.executable, str(ROOT / "scripts" / SERVICE_SCRIPTS[name]), "start", "--background"]
        return hidden_process(args, env=service_environment(name, live_test=self.live_test),
                              log_name=f"{name}-startup.log")

    def maintain(self, name: str, now: float) -> bool:
        mutex = MONITOR_MUTEX if name == "monitor" else SERVICE_MUTEXES[name]
        running = mutex_running(mutex)
        if name in SERVICE_SCRIPTS and not service_enabled(name):
            # Persisted intent survives hub/monitor recovery. Stop through the
            # normal lease protocol; never kill an attached policy controller.
            if running:
                signal_stop(SERVICE_STOP_EVENTS[name])
            self.observed.discard(name)
            self.recovery[name] = Recovery()
            child = self.children.get(name)
            if child is not None and child.poll() is not None:
                self.children.pop(name, None)
            return running
        recovery = self.recovery[name]
        child = self.children.get(name)
        if running:
            recovery.healthy(now)
            self.observed.add(name)
            return True
        if name in self.observed:
            self.observed.remove(name)
            recovery.failed(now, "进程已退出；等待自动恢复")
        if child is not None:
            if child.poll() is None:
                # A live but hung process is visible as stale, never killed here.
                return False
            if recovery.started is not None:
                recovery.failed(now, f"退出码 {child.returncode}")
            self.children.pop(name, None)
        if now >= recovery.next_attempt:
            try:
                self.children[name] = self.launch(name)
                self.owned.add(name)
                recovery.started = now
            except OSError as error:
                recovery.failed(now, f"{type(error).__name__}: {error}")
        return False

    def snapshot(self, running: dict, now: float) -> dict:
        services = {}
        for name in SERVICE_DIRS:
            services[name] = current_service(name, running=running[name], live_test=self.live_test)
            services[name]["managed_start"] = name in self.owned
            services[name]["restart_attempts"] = self.recovery[name].failures
            services[name]["recovery_error"] = self.recovery[name].last_error
            services[name]["retry_in_seconds"] = max(0, round(self.recovery[name].next_attempt - now))
        monitor_pid = getattr(self.children.get("monitor"), "pid", None)
        if monitor_pid is None and running["monitor"]:
            monitor_pid = read_json(STATE_DIR / "monitor-state.json").get("pid")
        return {"schema": "transpect.guard-hub.state/1.0", "pid": os.getpid(),
                "updated_at": datetime.now().isoformat(timespec="seconds"), "status": "RUNNING",
                "claude_live_test": self.live_test, "monitor_running": running["monitor"],
                "monitor_pid": monitor_pid,
                "services": services}

    def run(self) -> int:
        import ctypes
        k = kernel()
        handle = k.CreateMutexW(None, True, MUTEX)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if ctypes.get_last_error() == 183:
            k.CloseHandle(handle)
            return 0
        if self.new_session:
            (STATE_DIR / STOP_INTENT_FILE).unlink(missing_ok=True)
        event = k.CreateEventW(None, True, False, STOP_EVENT)
        if not event:
            k.ReleaseMutex(handle)
            k.CloseHandle(handle)
            raise ctypes.WinError(ctypes.get_last_error())
        k.ResetEvent(event)
        try:
            while (not (STATE_DIR / STOP_INTENT_FILE).exists()
                   and k.WaitForSingleObject(event, 1000) != 0):
                now = time.monotonic()
                running = {name: self.maintain(name, now) for name in self.recovery}
                atomic_json(STATE_DIR / "state.json", self.snapshot(running, now))
            # Only explicit stop reaches here. Do not terminate clients or DLLs.
            from . import desktop_service, claude_service
            desktop_service.request_stop()
            claude_service.request_claude_stop()
            state = read_json(STATE_DIR / "state.json")
            state.update(status="STOPPING", updated_at=datetime.now().isoformat(timespec="seconds"))
            atomic_json(STATE_DIR / "state.json", state)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and any(mutex_running(m) for m in SERVICE_MUTEXES.values()):
                time.sleep(0.25)
            state["status"] = "STOPPED" if not any(mutex_running(m) for m in SERVICE_MUTEXES.values()) else "STOP_INCOMPLETE"
            state["updated_at"] = datetime.now().isoformat(timespec="seconds")
            atomic_json(STATE_DIR / "state.json", state)
            return 0 if state["status"] == "STOPPED" else 2
        finally:
            k.CloseHandle(event)
            k.ReleaseMutex(handle)
            k.CloseHandle(handle)
