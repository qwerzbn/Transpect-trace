"""Start both client supervisors and the local read-only web monitor."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import hub

TASK_NAME = "TranspectTrace Unified Guard"


def _state_signature() -> tuple[int | None, object, object, object]:
    path = hub.STATE_DIR / "state.json"
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        mtime = None
    state = hub.read_json(path)
    return (mtime, state.get("pid"), state.get("started_at"), state.get("updated_at"))


def _wait_for_supervisors(live_test: bool, *, before: tuple[int | None, object, object, object],
                          timeout: float = 8.0) -> None:
    """Wait briefly after startup so enabled supervisors publish initial process discovery."""
    enabled = [name for name in hub.registered_clients() if hub.service_enabled(name)]
    transient = {"OFFLINE", "STARTING", "STALE", "ATTACHING", "DISCOVERED"}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not hub.mutex_running(hub.MUTEX):
            return
        current = _state_signature()
        state = hub.read_json(hub.STATE_DIR / "state.json")
        hub_ready = (current != before and state.get("status") == "RUNNING"
                     and hub.snapshot_number(state.get("pid"), 1) is not None)
        if hub_ready:
            settled = True
            for name in enabled:
                service = hub.current_service(name, live_test=live_test)
                if not service["running"] or service["status"] in transient:
                    settled = False
                    break
                if any(row.get("state") in transient for row in service["processes"]):
                    settled = False
                    break
            if settled:
                return
        time.sleep(0.25)


def start(live_test=False, *, recover_pid: int | None = None, wait_ready: bool = False) -> int:
    stop_file = hub.STATE_DIR / hub.STOP_INTENT_FILE
    before = _state_signature()
    state = hub.read_json(hub.STATE_DIR / "state.json")
    if recover_pid is not None:
        if not hub.recovery_allowed(state, stop_requested=stop_file.exists(), expected_pid=recover_pid):
            print("未执行自动恢复：已有停止意图或观察到的 hub 代次已改变。")
            return 0
        # Recovery inherits persisted mode; it cannot invent a weaker gate.
        live_test = bool(state.get("claude_live_test"))
    if hub.mutex_running(hub.MUTEX):
        print("统一守护已在运行；保留现有会话与启动配置。")
        if live_test and not state.get("claude_live_test"):
            print("当前不是 Claude 实机采证模式；本次命令不会热改现有守护配置。")
        return status()
    if recover_pid is None:
        stop_file.unlink(missing_ok=True)
    elif stop_file.exists():
        return 0
    args = [sys.executable, str(Path(__file__).resolve()), "run"]
    if live_test:
        args.append("--claude-live-test")
    # A monitor opened with "watch" before startup already owns the mutex.
    # The new hub will adopt it without launching another browser.
    reuse_monitor = (recover_pid is None and (hub.STATE_DIR / "monitor-state.json").is_file()
                     and hub.mutex_running(hub.MONITOR_MUTEX))
    child = hub.hidden_process(args, log_name="hub.log")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if hub.mutex_running(hub.MUTEX):
            if reuse_monitor and (port := _monitor_port()) is not None:
                hub.show_monitor(port, open_browser=True)
            enabled_names = ", ".join(
                spec.display_name for name, spec in hub.registered_clients().items()
                if hub.service_enabled(name)
            ) or "无（请用 enable <client> 启用）"
            print(f"统一守护已启动：按客户端启用配置监视已启用的客户端（{enabled_names}）。")
            print(r"浏览器将自动打开本机监视平台。关闭页面或终端不会停止守护，运行 .\scripts\guard-service.bat watch 可重新打开。")
            print(r"可以用 .\scripts\guard-service.bat status 查看各进程的防护状态，用 .\scripts\guard-service.bat stop 停止。")
            if wait_ready and recover_pid is None:
                _wait_for_supervisors(live_test, before=before)
                return status()
            return 0
        if child.poll() is not None:
            break
        time.sleep(0.1)
    print(f"启动失败，请查看 {hub.STATE_DIR / 'hub.log'}", file=sys.stderr)
    return 1


def status(as_json=False, *, require_protected: str | None = None) -> int:
    state = hub.read_json(hub.STATE_DIR / "state.json")
    running = hub.mutex_running(hub.MUTEX)
    state["hub_running"] = running
    if not running:
        if state.get("status") not in {"STOPPED", "STOP_INCOMPLETE"}:
            state["status"] = "OFFLINE"
        state["last_pid"] = hub.snapshot_number(state.get("pid"), 1)
        state["pid"] = None
        if "session_seconds" in state:
            state["last_session_seconds"] = state.pop("session_seconds")
    # The monitor can outlive the hub, or have been closed since its last snapshot.
    state["monitor_running"] = hub.mutex_running(hub.MONITOR_MUTEX)
    monitor = hub.read_json(hub.STATE_DIR / "monitor-state.json") if state["monitor_running"] else {}
    state["monitor_pid"] = hub.snapshot_number(monitor.get("pid"), 1)
    # Refresh liveness now; an old file must never look like active protection.
    live_test = running and bool(state.get("claude_live_test"))
    reported = state.get("services")
    specs = hub.registered_clients()
    state["services"] = {name: hub.current_service(name, live_test=live_test)
                         for name in specs}
    for service in state["services"].values():
        if not service["running"]:
            service["last_supervisor_pid"] = hub.snapshot_number(service.get("supervisor_pid"), 1)
            service["supervisor_pid"] = None
            for row in service["processes"]:
                row["historical"] = True
    desktop = state["services"].get("codex")
    if desktop and desktop["enabled"] and not desktop["running"]:
        desktop["restart_blocker"] = hub.desktop_update_blocker()
    code = 0 if running else 1
    if require_protected:
        from transpect_trace.guard.monitor_web import public_snapshot

        # Require agreement between a recent hub observation and the live
        # supervisor. The ordinary status code continues to denote hub liveness.
        prior = public_snapshot({**state, "services": reported})
        observed = prior["services"][require_protected]
        current = state["services"][require_protected]
        passed = False
        if running and observed["status"] == current["status"] == "PROTECTED":
            try:
                passed = (hub.protected_generation(reported[require_protected])
                          == hub.protected_generation(current))
            except (KeyError, TypeError):
                # Older or malformed snapshots cannot prove process continuity.
                pass
        state["readiness"] = {"client": require_protected, "passed": passed,
                              "hub_status": prior["status"], "observed": observed["status"],
                              "current": current["status"]}
        if running and not passed:
            code = 2
    if as_json:
        print(json.dumps(state, ensure_ascii=False, indent=2))
    else:
        print(f"统一守护：{'运行中' if running else '未运行'}")
        if require_protected:
            print(f"{require_protected} 部署检查  {'通过' if not code else '未通过'}")
        for name, service in state["services"].items():
            print(f"{name}   {service['status']}   守护 PID {service.get('supervisor_pid') or '-'}")
            if service.get("restart_blocker"):
                print(f"  {service['restart_blocker']}")
            for key, title in (("coverage", "模型路径"), ("chat_upload", "聊天附件"),
                               ("dual_layer", "进程内双层"), ("egress", "工具出口")):
                if key in service and service["enabled"]:
                    print(f"  {title}   {service[key]['reason']}")
            for row in service["processes"]:
                attachment = f"接入于 {row['attached_at']}" if row["attached"] else "未确认接管"
                label = "历史 PID" if row.get("historical") else "PID"
                print(f"  {label} {row['pid']}   {row['state']}   版本 {row['version'] or '-'}   {attachment}"
                      f"   请求 {row['requests'] or 0}，放行 {row['allowed'] or 0}，拒绝 {row['denied'] or 0}")
                if row["detail"]:
                    print(f"    {row['detail']}")
        print(f"状态与诊断日志：{hub.STATE_DIR}")
    return code


def stop() -> int:
    state = hub.read_json(hub.STATE_DIR / "state.json")
    hub.atomic_json(hub.STATE_DIR / hub.STOP_INTENT_FILE,
                    {"schema": "transpect.guard-hub.stop-request/1.0", "hub_pid": state.get("pid")})
    if not hub.signal_stop():
        print("统一守护未运行。自动恢复已停用，未停止独立启动的客户端守护。")
        return 1
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and hub.mutex_running(hub.MUTEX):
        time.sleep(0.25)
    state = hub.read_json(hub.STATE_DIR / "state.json")
    if hub.mutex_running(hub.MUTEX) or state.get("status") != "STOPPED":
        print("停止尚未完整确认，请检查状态；未强制终止客户端。", file=sys.stderr)
        return 2
    print("统一守护已停止；客户端会话保留。停止后不再提供该门控防护。")
    return 0


def _monitor_port() -> int | None:
    from http.client import HTTPConnection, HTTPException

    port = hub.read_json(hub.STATE_DIR / "monitor-state.json").get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    # An old port can be reassigned after a crash. Do not open a saved URL.
    connection = HTTPConnection("127.0.0.1", port, timeout=0.5)
    try:
        connection.request("HEAD", "/api/snapshot")
        with connection.getresponse() as response:
            if response.status == 200 and response.getheader("X-Transpect-Monitor") == "1":
                return port
    except (OSError, HTTPException):
        pass
    finally:
        connection.close()
    return None


def watch(*, open_browser: bool = True) -> int:
    if not hub.mutex_running(hub.MONITOR_MUTEX):
        hub.launch_monitor()
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if hub.mutex_running(hub.MONITOR_MUTEX):
            port = _monitor_port()
            if port is not None:
                hub.show_monitor(port, open_browser=open_browser)
                return 0
        time.sleep(0.1)
    print(f"监视平台尚未就绪，请查看 {hub.STATE_DIR / 'monitor.log'}", file=sys.stderr)
    return 1


def configure_service(name: str, enabled: bool) -> int:
    spec = hub.get_service_spec(name)
    hub.set_service_enabled(name, enabled)
    if enabled:
        print(f"已启用 {spec.display_name} ({name}) 防护；守护器将按本地 Hook 配置监视当前版本。")
        if spec.coverage_gap_reason:
            print(f"  注意：{spec.coverage_gap_reason}")
        return status() if hub.mutex_running(hub.MUTEX) else start()
    hub.signal_stop(spec.stop_event)
    deadline = time.monotonic() + 15
    while hub.mutex_running(spec.mutex):
        if time.monotonic() >= deadline:
            print(f"{name} 停用意图已保存，但停止尚未确认。", file=sys.stderr)
            return 2
        time.sleep(0.1)
    print(f"{name} 防护已关闭。统一守护和监视平台不会自动重新启用它。")
    return 0


def list_clients(as_json: bool = False) -> int:
    specs = hub.registered_clients()
    rows = []
    for name, spec in specs.items():
        rows.append({
            "name": name,
            "display_name": spec.display_name,
            "subtitle": spec.subtitle,
            "runtime_kind": spec.runtime_kind,
            "hook_backends": list(spec.supported_hook_backends),
            "allowed_formats": sorted(spec.allowed_formats),
            "enabled": hub.service_enabled(name),
            "default_enabled": spec.default_enabled,
            "custom": spec.custom,
            "coverage_gap": spec.coverage_gap_reason,
        })
    if as_json:
        print(json.dumps({"clients": rows}, ensure_ascii=False, indent=2))
        return 0
    for row in rows:
        flag = "已启用" if row["enabled"] else "已关闭"
        backends = ", ".join(row["hook_backends"]) if row["hook_backends"] else "待适配"
        print(f"{row['name']:<14} {flag:<6} {row['display_name']:<14} 运行时={row['runtime_kind']}  Hook={backends}")
        if row["coverage_gap"]:
            print(f"  覆盖缺口：{row['coverage_gap']}")
    return 0


def install() -> int:
    # Use the resident supervisors' formal or auto-adapted evidence for the
    # actual running binaries. A bundled default pin cannot vouch for them.
    specs = hub.registered_clients()
    enabled = [name for name in specs if hub.service_enabled(name)]
    if not enabled:
        print("所有客户端防护都已关闭，未安装登录自启。", file=sys.stderr)
        return 2
    live_test = ("claude" in enabled and hub.mutex_running(hub.MUTEX)
                 and bool(hub.read_json(hub.STATE_DIR / "state.json").get("claude_live_test")))
    for name in enabled:
        service = hub.current_service(name, live_test=live_test)
        if service["status"] != "PROTECTED":
            print(f"{name} 当前为 {service['status']}，未通过完整验收，未安装登录自启。", file=sys.stderr)
            return 2
    if enabled != [name for name in hub.registered_clients() if hub.service_enabled(name)]:
        print("验收期间客户端开关发生变化，未安装登录自启。", file=sys.stderr)
        return 2
    # PowerShell registers an interactive per-user task with failure recovery.
    script = ROOT / "scripts" / "install_guard_hub.ps1"
    result = subprocess.run(["powershell.exe", "-NoProfile", "-File", str(script),
                             "-PythonPath", sys.executable, "-ScriptPath", str(Path(__file__).resolve())])
    return result.returncode


def main() -> int:
    specs = hub.registered_clients()
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command")
    for name in ("start", "run"):
        sub = subs.add_parser(name)
        sub.add_argument("--claude-live-test", action="store_true",
                         help="固定版实验接入；仍显示未完整验收，不自动接受新版本")
        sub.add_argument("--background", action="store_true", help=argparse.SUPPRESS)
        if name == "start":
            sub.add_argument("--recover-hub-pid", type=int, help=argparse.SUPPRESS)
            sub.add_argument("--wait", action="store_true",
                             help="启动后短暂等待各客户端守护就绪并输出当前进程防护状态")
        else:
            sub.add_argument("--new-session", action="store_true", help=argparse.SUPPRESS)
    sub = subs.add_parser("status")
    sub.add_argument("--json", action="store_true")
    sub.add_argument("--require-protected", choices=tuple(specs),
                     help="要求统一守护在线且指定客户端当前已通过全部验收项")
    sub = subs.add_parser("clients", help="列出所有已注册客户端及其本地 Hook 支持状态")
    sub.add_argument("--json", action="store_true")
    sub = subs.add_parser("clean-builds", help="检查本项目的旧桌面构建，保留每个版本的最新构建")
    sub.add_argument("--apply", action="store_true", help="删除校验通过、未占用的旧构建及配套清单")
    sub = subs.add_parser("watch", help="打开只读监视平台，不启动客户端守护")
    sub.add_argument("--no-browser", action="store_true", help="只打印本机地址")
    for name in ("stop", "build", "install", "uninstall"):
        subs.add_parser(name)
    for name in ("enable", "disable"):
        sub = subs.add_parser(name, help="单独启用/关闭某一客户端防护，配置跨守护重启保留")
        sub.add_argument("client", choices=tuple(specs))
    args = parser.parse_args()
    choice = args.command or "start"
    if choice == "run":
        return hub.Hub(live_test=args.claude_live_test, new_session=args.new_session).run()
    if choice == "start":
        return start(getattr(args, "claude_live_test", False),
                     recover_pid=getattr(args, "recover_hub_pid", None),
                     wait_ready=getattr(args, "wait", False))
    if choice == "status":
        return status(args.json, require_protected=args.require_protected)
    if choice == "clients":
        return list_clients(args.json)
    if choice == "clean-builds":
        from transpect_trace.guard.build_cleanup import clean_desktop_builds
        rows = clean_desktop_builds(ROOT, apply=args.apply)
        print(json.dumps({"applied": args.apply, "builds": rows}, ensure_ascii=False, indent=2))
        return 2 if any(r["action"].startswith("skip_") or r["action"] == "removed_manifest_retained"
                        for r in rows) else 0
    if choice == "stop":
        return stop()
    if choice in ("enable", "disable"):
        return configure_service(args.client, choice == "enable")
    if choice == "watch":
        return watch(open_browser=not args.no_browser)
    if choice == "build":
        targets = [spec for name, spec in specs.items() if hub.service_enabled(name)]
        if not targets:
            targets = [specs["codex"], specs["claude"]]
        codes = [subprocess.run([sys.executable, str(ROOT / "scripts" / spec.script),
                                 *spec.script_args, "build"]).returncode
                 for spec in targets]
        return max(codes)
    if choice == "install":
        return install()
    if choice == "uninstall":
        result = subprocess.run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME], capture_output=True)
        print("已取消统一守护登录自启" if result.returncode == 0 else "未找到统一守护登录自启任务")
        return stop() if hub.mutex_running(hub.MUTEX) else 0
    return 1


if __name__ == "__main__":
    if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if sys.stderr is not None and hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
