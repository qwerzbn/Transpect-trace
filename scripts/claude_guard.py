"""Resident guard for the npm Claude Code Windows CLI with automatic version adaptation."""
from __future__ import annotations

import argparse
import ctypes as c
from ctypes import wintypes as w
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import threading
import time

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import claude_service as svc, hub  # noqa: E402


TASK_NAME = "TranspectTrace Claude Guard"
LOG_FILE = svc.RESIDENT_STATE_DIR / "guard.log"


def _log(message: str, *, background: bool) -> None:
    stamp = datetime.now()
    if not background:
        print(f"{stamp:%H:%M:%S} {message}", flush=True)
        return
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as stream:
        stream.write(f"{stamp:%Y-%m-%d %H:%M:%S} {message}\n")


def _running() -> bool:
    return hub.mutex_running(svc.SUPERVISOR_MUTEX)


def _stop_egress() -> bool:
    """Controlled stop removes VM network rules; never claim success if it fails."""
    try:
        from transpect_trace.guard.claude_egress import stop_egress
        stop_egress()
        return True
    except ImportError:
        print("NETWORK_RULES_UNKNOWN: Claude VM 出口组件尚未安装，无法核对网络规则", file=sys.stderr)
    except Exception as error:
        print(f"NETWORK_RULES_REMAIN: {type(error).__name__}: {error}", file=sys.stderr)
    return False


def start(background: bool) -> int:
    if not hub.service_enabled("claude"):
        _log("Claude 防护已手动关闭，未启动。", background=background)
        return 2
    supervisor = svc.ClaudeSupervisor(log=lambda message: _log(message, background=background))
    done = threading.Event()

    @c.WINFUNCTYPE(w.BOOL, w.DWORD)
    def on_console_event(_event):
        supervisor.stop.set()
        done.wait(4.5)
        return True

    if not background:
        c.windll.kernel32.SetConsoleCtrlHandler(on_console_event, True)
        print("正在监视 Claude Code CLI（支持新版本自动适配与热切换）；按 Ctrl+C 主动停止。",
              flush=True)
    try:
        supervisor.run()
    except KeyboardInterrupt:
        supervisor.stop.set()
    except Exception as error:
        _log(f"Claude 驻守服务失败：{type(error).__name__}: {error}", background=background)
        return 1
    finally:
        done.set()
    final = svc.read_claude_state()
    if not final or final.get("overall") != "STOPPED":
        print("Claude 主动停止未完成；网络规则保持生效", file=sys.stderr)
        return 2
    return 0 if _stop_egress() else 2


def stop() -> int:
    notified = svc.request_claude_stop()
    if not notified:
        print("Claude 驻守服务未在运行；网络规则保持原状")
        return 1
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline and _running():
        time.sleep(0.1)
    final = svc.read_claude_state()
    if _running() or not final or final.get("overall") != "STOPPED":
        print("Claude 防护未确认主动停止；网络规则保持生效", file=sys.stderr)
        return 2
    print("Claude Native 防护已主动停止")
    return 0 if _stop_egress() else 2


def status() -> int:
    state = hub.read_json(svc.RESIDENT_STATE_DIR / "state.json")
    service = hub.service_snapshot("claude", state, running=_running(),
                                   enabled=hub.service_enabled("claude"))
    print(f"Claude 防护  {service['status']}  当前版本 {state.get('target_version', 'unknown')}")
    for key, title in (("coverage", "模型路径"), ("dual_layer", "进程内双层检查"), ("egress", "工具出口")):
        print(f"{title}  {service[key]['reason']}")
    if service["run_dir"]:
        print(f"记录目录  {service['run_dir']}")
    if service["status"] not in ("DISABLED", "STALE", "OFFLINE", "STOPPING"):
        if state.get("adapted_versions"):
            print(f"已验收的自动适配版本  {', '.join(state['adapted_versions'])}")
        if state.get("adapting"):
            print(f"正在后台适配  {', '.join(state['adapting'])}")
    for row in service["processes"]:
        print(f"  PID {row['pid']}  {row['state']}  请求 {row['requests']}，"
              f"放行 {row['allowed']}，拒绝 {row['denied']}  {row['detail']}")
    return 0 if service["running"] and service["enabled"] else 1


def watch() -> int:
    """Show guard status without owning or stopping the supervisor."""
    print("只读监控 Claude 防护；按 Ctrl+C 仅关闭此窗口，不停止守护器。", flush=True)
    previous = None
    try:
        while True:
            state = hub.current_service("claude")
            processes = tuple((row["pid"], row["state"], row["requests"], row["allowed"], row["denied"])
                              for row in state["processes"])
            current = (state["status"], processes, state["coverage"], state["dual_layer"], state["egress"])
            if current != previous:
                print(f"{datetime.now():%H:%M:%S} 状态={state['status']} "
                      f"模型={state['coverage']['reason']} 双层={state['dual_layer']['reason']} "
                      f"出口={state['egress']['reason']}", flush=True)
                for pid, process_state, requests, allowed, denied in processes:
                    print(f"  PID {pid}  {process_state}  请求 {requests}，"
                          f"放行 {allowed}，拒绝 {denied}", flush=True)
                previous = current
            time.sleep(1)
    except KeyboardInterrupt:
        print("监控窗口已关闭；守护器未收到停止命令。", flush=True)
        return 0


def build() -> int:
    binary = svc.installed_claude()
    pin = (svc.pin_for_binary(svc.common.file_sha256(binary))
           if binary.is_file() else None) or svc.load_pin()
    try:
        print(svc.ensure_dll(pin, binary))
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Claude 固定版构建失败：{error}", file=sys.stderr)
        return 1


def adapt(exe: Path | None = None, *, force: bool = False,
          no_download: bool = False, no_dynamic: bool = False) -> int:
    from transpect_trace.guard.claude_adapt import adapt_claude_binary

    binary = (exe or svc.installed_claude()).resolve(strict=True)
    result = adapt_claude_binary(
        binary,
        allow_profile_download=not no_download,
        allow_dynamic_tier3=not no_dynamic,
        force=force,
        log=lambda message: _log(message, background=False),
    )
    if result.success:
        scope = "双层检查" if svc._dual_verified(result.pin) else "仅模型路径，有限防护"
        print(f"PASS ({scope}) {result.version} ({result.binary_sha256[:12]}…) -> {result.rva} "
              f"[{result.tier}/{result.method}] pin={result.pin_path}")
        return 0
    print(f"FAIL: {result.version} ({result.binary_sha256[:12]}…): {result.error}",
          file=sys.stderr)
    return 1


def install() -> int:
    if not hub.service_enabled("claude"):
        print("Claude 防护已手动关闭，未安装登录自启。", file=sys.stderr)
        return 2
    service = hub.current_service("claude")
    if service["status"] != "PROTECTED" or not hub.service_enabled("claude"):
        print(f"Claude 当前为 {service['status']}，未通过完整验收，未安装登录自启。", file=sys.stderr)
        return 2
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    command = f'"{pythonw}" "{Path(__file__).resolve()}" start --background'
    if len(command) > 261:
        print("仓库路径过长，计划任务无法注册", file=sys.stderr)
        return 1
    try:
        subprocess.run(["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED",
                        "/TN", TASK_NAME, "/TR", command], check=True, capture_output=True)
        subprocess.run(["schtasks", "/Run", "/TN", TASK_NAME], check=True, capture_output=True)
    except subprocess.CalledProcessError as error:
        print(f"注册 Claude 登录自启失败：{error.stderr.decode(errors='replace') if isinstance(error.stderr, bytes) else error.stderr}",
              file=sys.stderr)
        return 1
    print(f"Claude 驻守服务已设置登录自启；日志：{LOG_FILE}")
    return 0


def uninstall() -> int:
    stopped = stop() if _running() else (0 if _stop_egress() else 2)
    result = subprocess.run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME],
                            capture_output=True)
    print("已取消 Claude 登录自启" if result.returncode == 0 else "未设置 Claude 登录自启")
    return stopped


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command")
    command = commands.add_parser("start", help="监视固定版 Claude（默认）")
    command.add_argument("--background", action="store_true", help="无窗口运行")
    adapt_cmd = commands.add_parser("adapt", help="手动触发本机自动定位、编译与隔离自验")
    adapt_cmd.add_argument("--exe", type=Path, default=None, help="目标 claude.exe 路径")
    adapt_cmd.add_argument("--force", action="store_true", help="忽略已有本地 pin 强制重验")
    adapt_cmd.add_argument("--no-download", action="store_true", help="禁用 Tier 2 联网下载 Bun profile")
    adapt_cmd.add_argument("--no-dynamic", action="store_true", help="禁用 Tier 3 Frida 栈回溯")
    for name, help_text in (("status", "显示每个 Claude 进程状态"),
                            ("watch", "只读持续显示状态，关闭窗口不停止守护器"),
                            ("stop", "主动停止 Native 防护并撤销 VM 网络规则"),
                            ("build", "仅构建固定版 DLL"),
                            ("install", "注册登录自启"),
                            ("uninstall", "取消登录自启")):
        commands.add_parser(name, help=help_text)
    args = parser.parse_args()
    choice = args.command or "start"
    if choice == "start":
        return start(getattr(args, "background", False))
    if choice == "adapt":
        return adapt(args.exe, force=args.force,
                     no_download=args.no_download, no_dynamic=args.no_dynamic)
    return {"status": status, "watch": watch, "stop": stop, "build": build,
            "install": install, "uninstall": uninstall}[choice]()


if __name__ == "__main__":
    raise SystemExit(main())
