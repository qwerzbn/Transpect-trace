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
from . import clients

ROOT = Path(__file__).resolve().parents[3]
STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "TranspectTrace" / "guard-hub"
MUTEX = "Local\\ttrace-unified-guard-hub"
STOP_EVENT = "Local\\ttrace-unified-guard-hub-stop"
MONITOR_MUTEX = "Local\\ttrace-unified-guard-monitor"
STOP_INTENT_FILE = "stop-request.json"
HUB_HEARTBEAT_SECONDS = 10
SERVICE_SPECS = clients.BUILTIN_CLIENT_MAP
SERVICE_MUTEXES = {name: spec.mutex for name, spec in SERVICE_SPECS.items()}
SERVICE_DIRS = {name: spec.state_dir_name for name, spec in SERVICE_SPECS.items()}
SERVICE_SCRIPTS = {name: spec.script for name, spec in SERVICE_SPECS.items()}
SERVICE_STOP_EVENTS = {name: spec.stop_event for name, spec in SERVICE_SPECS.items()}


def registered_clients() -> dict[str, clients.ClientSpec]:
    """Built-in plus optional validated custom client definitions."""
    return clients.all_clients(STATE_DIR)


def get_service_spec(name: str) -> clients.ClientSpec:
    specs = registered_clients()
    if name not in specs:
        raise ValueError(f"unknown guard service: {name}")
    return specs[name]


def service_enabled(name: str) -> bool:
    spec = get_service_spec(name)
    disabled = (STATE_DIR / f"service-{name}.disabled").exists()
    if spec.default_enabled:
        return not disabled
    return (STATE_DIR / f"service-{name}.enabled").exists() and not disabled


def set_service_enabled(name: str, enabled: bool) -> None:
    spec = get_service_spec(name)  # Validate before constructing writable paths.
    disabled_path = STATE_DIR / f"service-{name}.disabled"
    enabled_path = STATE_DIR / f"service-{name}.enabled"
    if enabled:
        disabled_path.unlink(missing_ok=True)
        if not spec.default_enabled:
            atomic_json(enabled_path, {"schema": "transpect.guard-hub.service-enabled/1.0", "service": name})
    else:
        enabled_path.unlink(missing_ok=True)
        atomic_json(disabled_path, {"schema": "transpect.guard-hub.service-disabled/1.0", "service": name})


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
            and _positive_id(expected_pid) and _positive_id(state.get("pid")) and state["pid"] == expected_pid)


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
             "FAILED_CLOSED", "STOPPED", "RESTART_REQUIRED", "UNKNOWN"}
_PROCESS_STATES = _ATTACHED | _ATTACHING | _PROBLEMS | {"ADAPTING", "OUT_OF_SCOPE", "EXITED"}
_LEGACY_DLL_CONFLICT = "进程内已有其他版本的 DLL，请重启 Codex"
CODEX_RESTART_DETAIL = "DLL 版本冲突，当前进程未受保护。请保存工作并重启 Codex。"


def normalize_process_state(value: object, detail: object, *, codex: bool) -> str:
    """Older snapshots recorded the same version conflict as a generic failure."""
    if codex and value == "FAILED" and detail == _LEGACY_DLL_CONFLICT:
        return "RESTART_REQUIRED"
    return value if isinstance(value, str) and value in _PROCESS_STATES else "UNKNOWN"


def restart_detail(inactive_reason: str) -> str:
    if inactive_reason:
        return inactive_reason + "。上次记录显示 Codex 存在 DLL 版本冲突。"
    return CODEX_RESTART_DETAIL


def desktop_update_blocker() -> str:
    """Do not launch a second controller to resolve a known, still-busy build."""
    from .build_cleanup import clean_desktop_builds

    data = read_json(STATE_DIR.parent / SERVICE_DIRS["codex"] / "state.json")
    rows = data.get("backends")
    if not isinstance(rows, list):
        return ""
    versions = {
        row["version"] for row in rows
        if isinstance(row, dict) and isinstance(row.get("version"), str)
        and normalize_process_state(row.get("state"), row.get("detail"), codex=True) == "RESTART_REQUIRED"
    }
    if versions:
        try:
            preview = clean_desktop_builds(ROOT)
        except (OSError, ValueError):
            return "上次发生 DLL 版本冲突，无法核实本机构建，已暂停重复启动。"
        for entry in preview:
            if entry["path"].split("/")[0] in versions and entry["action"].startswith("skip_"):
                return "上次发生 DLL 版本冲突，旧构建仍被占用或无法核实，已暂停重复启动。"
    return ""


def _positive_id(value: object) -> bool:
    return type(value) is int and value > 0


def snapshot_number(value: object, minimum: int = 0) -> int | None:
    """Keep unknown values distinct from zero and safe to display in JavaScript."""
    if type(value) is int and minimum <= value <= 2**53 - 1:
        return value
    return None


def process_counters(row: dict) -> dict[str, int | None]:
    # Tool launch decisions are separate from request counts and say nothing
    # about network traffic after launch. Older snapshots may omit them.
    return {key: snapshot_number(row.get(key)) for key in
            ("requests", "allowed", "denied", "tools_allowed", "tools_denied")}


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


def reconcile_chat_upload(check: dict, processes: list[dict]) -> dict:
    """Only current in-scope native backends can substantiate upload coverage."""
    if not check["ready"]:
        return check
    active = [p for p in processes if p["state"] not in {"OUT_OF_SCOPE", "EXITED"}]
    if not active or not all(p.get("chat_upload_verified") is True for p in active):
        return {"ready": False, "reason": "当前进程缺少聊天附件发送前验收记录"}
    return check


def service_snapshot(name: str, state: dict, *, running: bool, now: datetime | None = None,
                     experimental: bool = False, enabled: bool = True) -> dict:
    """Use one conservative interpretation for the monitor, CLI and login task."""
    spec = get_service_spec(name)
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
                                      "缺少运行模式记录" if spec.require_explicit_experimental and "experimental" not in state
                                      else "")
    checks = {key: _capability(state.get(key), clients.CAPABILITY_TITLES[key], unavailable)
              for key in spec.capability_keys}
    expected_schema = spec.state_schema
    full = (state.get("schema") == expected_schema and _positive_id(state.get("supervisor_pid"))
            and all(check["ready"] for check in checks.values()))
    sources = state.get(spec.processes_field, [])
    if not isinstance(sources, list):
        sources = [{}]
    rows = []
    for original in sources:
        original = original if isinstance(original, dict) else {}
        source = normalize_process_state(original.get("state"), original.get("detail"),
                                         codex=spec.legacy_dll_conflict)
        if source == "EXITED":
            continue
        row = {key: original.get(key) for key in
               ("pid", "creation_filetime", "version", "binary_sha256", "attached_at", "detail", "mode")}
        row.update(process_counters(original))
        row.update(source_state=source, state=inactive or source)
        row["experimental"] = experimental or original.get("experimental", False) is not False
        row["attached"] = bool(not inactive and source in _ATTACHED
                               and _attachment_verified(row, state))
        verified = (row["attached"] and not row["experimental"]
                    and (not spec.require_explicit_experimental or original.get("experimental") is False))
        row["model_verified"] = verified and original.get("model_verified") is True
        if spec.has_dual_layer:
            row["dual_layer_verified"] = verified and original.get("dual_layer_verified") is True
        if spec.has_chat_upload:
            row["chat_upload_verified"] = (verified and checks["chat_upload"]["ready"]
                                           and original.get("chat_upload_verified") is True)
        if spec.legacy_dll_conflict and source == "RESTART_REQUIRED":
            row["detail"] = restart_detail(inactive_reason)
        elif inactive:
            row["detail"] = inactive_reason
        elif source in _ATTACHED and not (full and row["model_verified"]
                                          and row.get("dual_layer_verified", True)
                                          and row.get("chat_upload_verified", True)):
            row["state"] = "HOOK_READY_LIMITED"
            row["detail"] = ("实验采证模式" if row["experimental"] else
                             "缺少可核对的进程身份或接入时间" if not row["attached"] else
                             "本进程模型路径未验收" if not row["model_verified"] else
                             "本进程双层检查未验收" if not row.get("dual_layer_verified", True) else
                             "本进程聊天附件发送前检测与阻断未验收" if not row.get("chat_upload_verified", True) else
                             "工具出口未独立验收" if not checks["egress"]["ready"] else
                             "守护验收信息不足，详见各项状态")
        elif source == "UNKNOWN":
            row["detail"] = "进程状态无法识别"
        rows.append(row)
    if spec.has_chat_upload:
        checks["chat_upload"] = reconcile_chat_upload(checks["chat_upload"], rows)
    scoped = [row for row in rows if row["source_state"] != "OUT_OF_SCOPE"]
    states = {row["state"] for row in scoped}
    if spec.legacy_dll_conflict and "RESTART_REQUIRED" in states:
        checks["coverage"] = {"ready": False, "reason": CODEX_RESTART_DETAIL}
    status = inactive or ("ATTENTION" if states & _PROBLEMS else
                          "ADAPTING" if "ADAPTING" in states or state.get("adapting") else
                          "ATTACHING" if states & _ATTACHING else
                          "HOOK_READY_LIMITED" if "HOOK_READY_LIMITED" in states else
                          "PROTECTED" if states == {"PROTECTED"} else "WATCHING")
    if status == "PROTECTED" and (spec.require_overall_ready or "overall" in state) and state.get("overall") != "READY":
        status = "ATTENTION"
        for row in scoped:
            row["state"] = "HOOK_READY_LIMITED"
            row["detail"] = "守护器汇总状态与进程验收记录不一致"
    return {"name": name, "display_name": spec.display_name, "subtitle": spec.subtitle,
            "runtime_kind": spec.runtime_kind, "running": running, "enabled": enabled,
            "experimental": experimental, "status": status, "state_age_seconds": age,
            "supervisor_pid": state.get("supervisor_pid"), "processes": rows,
            "run_dir": state.get("run_dir", ""), "updated_at": state.get("updated_at", ""),
            **checks}


def _service_mutex(name: str, spec: clients.ClientSpec) -> str:
    return SERVICE_MUTEXES.get(name, spec.mutex)


def _service_stop_event(name: str, spec: clients.ClientSpec) -> str:
    return SERVICE_STOP_EVENTS.get(name, spec.stop_event)


def _service_dir(name: str, spec: clients.ClientSpec) -> str:
    return SERVICE_DIRS.get(name, spec.state_dir_name)


def _service_script(name: str, spec: clients.ClientSpec) -> str:
    return SERVICE_SCRIPTS.get(name, spec.script)


def current_service(name: str, *, running: bool | None = None, live_test: bool = False) -> dict:
    spec = get_service_spec(name)
    return service_snapshot(
        name, read_json(STATE_DIR.parent / _service_dir(name, spec) / "state.json"),
        running=mutex_running(_service_mutex(name, spec)) if running is None else running,
        enabled=service_enabled(name), experimental=name == "claude" and live_test,
    )


def kernel():
    from ctypes import wintypes
    from .desktop_service import _kernel
    result = _kernel()
    result.OpenMutexW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    result.OpenMutexW.restype = wintypes.HANDLE
    return result


def mutex_running(name: str, *, uncertain_is_running: bool = False) -> bool:
    k = kernel()
    handle = k.OpenMutexW(0x00100000, False, name)
    if not handle:
        # Only ERROR_FILE_NOT_FOUND proves absence to the recovery watchdog.
        return uncertain_is_running and ctypes.get_last_error() != 2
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
    spec = get_service_spec(name)
    guard = k.CreateMutexW(None, True, _service_mutex(name, spec))
    if not guard:
        raise RuntimeError(f"cannot create {name} supervisor mutex")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS, no mutex ownership
        k.CloseHandle(guard)
        raise RuntimeError(f"{name} 防护已在运行（scripts\\guard-service.bat status 查看）")
    try:
        event = k.CreateEventW(None, True, False, _service_stop_event(name, spec))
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


def launch_monitor(*, hub_pid: int | None = None):
    args = [sys.executable, str(ROOT / "scripts" / "guard_monitor.py"), "--resident"]
    if hub_pid is None:
        # The interactive watch command opens the page after checking readiness.
        args.append("--no-browser")
    else:
        args.extend(["--hub-pid", str(hub_pid)])
    return hidden_process(args, log_name="monitor.log")


def show_monitor(port: int, *, open_browser: bool) -> None:
    url = f"http://127.0.0.1:{port}/"
    print(url, flush=True)
    if open_browser:
        import webbrowser
        try:
            if webbrowser.open(url):
                return
        except (OSError, webbrowser.Error):
            pass
        print("无法自动打开浏览器，请手动访问上述地址。", file=sys.stderr)


def protected_generation(service: dict) -> tuple:
    """Compare the current supervisor and its verified processes, independent of row order."""
    return (service.get("supervisor_pid"), frozenset(
        (row["pid"], row["creation_filetime"], row["binary_sha256"], row["attached_at"])
        for row in service["processes"] if row["state"] == "PROTECTED"))


class CoverageHistory:
    """Account for observed intervals only, never infer protection across restarts."""

    def __init__(self):
        self.previous = None
        self.seconds = {key: 0.0 for key in ("protected", "watching", "unverified", "unknown")}

    def sample(self, service: dict, now: float) -> dict:
        status = service["status"]
        identity = protected_generation(service)
        if self.previous is not None:
            last, prior_status, prior_identity = self.previous
            interval = max(0.0, now - last)
            # Same bound as the monitor's hub heartbeat. A sleep or missing
            # snapshot must not extend the last known good status.
            if interval > HUB_HEARTBEAT_SECONDS or prior_identity != identity:
                key = "unknown"
            elif status == prior_status == "PROTECTED":
                key = "protected"
            elif status == prior_status == "WATCHING":
                key = "watching"
            else:
                key = "unverified"
            self.seconds[key] += interval
        self.previous = now, status, identity
        return {key: int(value) for key, value in self.seconds.items()}


class Hub:
    def __init__(self, *, live_test=False, new_session=False):
        self.live_test = live_test
        self.new_session = new_session
        self.specs = registered_clients()
        self.children = {}
        self.recovery = {name: Recovery() for name in (*self.specs, "monitor")}
        self.owned = set()
        self.observed = set()
        self.started_at = datetime.now().isoformat(timespec="seconds")
        self.history = {name: CoverageHistory() for name in self.specs}

    def launch(self, name):
        if name == "monitor":
            return launch_monitor(hub_pid=os.getpid())
        spec = self.specs[name]
        args = [sys.executable, str(ROOT / "scripts" / _service_script(name, spec)), *spec.script_args,
                "start", "--background"]
        return hidden_process(args, env=service_environment(name, live_test=self.live_test),
                              log_name=f"{name}-startup.log")

    def maintain(self, name: str, now: float) -> bool:
        spec = self.specs.get(name)
        mutex = MONITOR_MUTEX if name == "monitor" else _service_mutex(name, spec)
        running = mutex_running(mutex)
        if spec is not None and not service_enabled(name):
            # Persisted intent survives hub/monitor recovery. Stop through the
            # normal lease protocol; never kill an attached policy controller.
            if running:
                signal_stop(_service_stop_event(name, spec))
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
            if name == "codex" and (reason := desktop_update_blocker()):
                recovery.last_error = reason
                recovery.next_attempt = now + 30
                return False
            try:
                self.children[name] = self.launch(name)
                self.owned.add(name)
                recovery.started = now
            except OSError as error:
                recovery.failed(now, f"{type(error).__name__}: {error}")
        return False

    def snapshot(self, running: dict, now: float) -> dict:
        services = {}
        for name in self.specs:
            services[name] = current_service(name, running=bool(running.get(name, False)),
                                             live_test=self.live_test)
            services[name]["managed_start"] = name in self.owned
            services[name]["restart_attempts"] = self.recovery[name].failures
            services[name]["recovery_error"] = self.recovery[name].last_error
            services[name]["retry_in_seconds"] = max(0, round(self.recovery[name].next_attempt - now))
        # The venv launcher can have a different PID from the process holding
        # the mutex. A monitor started by "watch" can also win the startup race.
        monitor_pid = (read_json(STATE_DIR / "monitor-state.json").get("pid") if running.get("monitor")
                       else getattr(self.children.get("monitor"), "pid", None))
        return {"schema": "transpect.guard-hub.state/1.0", "pid": os.getpid(),
                "started_at": self.started_at,
                "session_seconds": {name: self.history[name].sample(service, now)
                                    for name, service in services.items()},
                "updated_at": datetime.now().isoformat(timespec="seconds"), "status": "RUNNING",
                "claude_live_test": self.live_test, "monitor_running": bool(running.get("monitor")),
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
            for name, spec in self.specs.items():
                signal_stop(_service_stop_event(name, spec))
            state = read_json(STATE_DIR / "state.json")
            state.update(status="STOPPING", updated_at=datetime.now().isoformat(timespec="seconds"))
            atomic_json(STATE_DIR / "state.json", state)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and any(
                mutex_running(_service_mutex(name, spec)) for name, spec in self.specs.items()
            ):
                time.sleep(0.25)
            state["status"] = ("STOPPED" if not any(
                mutex_running(_service_mutex(name, spec)) for name, spec in self.specs.items()
            ) else "STOP_INCOMPLETE")
            state["updated_at"] = datetime.now().isoformat(timespec="seconds")
            atomic_json(STATE_DIR / "state.json", state)
            return 0 if state["status"] == "STOPPED" else 2
        finally:
            k.CloseHandle(event)
            k.ReleaseMutex(handle)
            k.CloseHandle(handle)
