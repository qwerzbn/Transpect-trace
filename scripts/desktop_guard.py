"""Codex desktop guard: start, stop, status, build, install, uninstall.

Usually run through ./scripts/start.sh. `start` stays in the foreground and prints each
decision; Ctrl+C or closing the window stops the guard in a controlled way, after
which Codex requests pass again. A killed or crashed guard leaves attached Codex
backends denying requests until the guard is started again.
"""
from __future__ import annotations

import argparse
import ctypes as c
from ctypes import wintypes as w
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import threading

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import desktop_service as svc, hub  # noqa: E402

TASK_NAME = "TranspectTrace Desktop Guard"
LOG_FILE = svc.STATE_DIR / "guard.log"


def _console_log(message: str) -> None:
    print(f"{datetime.now():%H:%M:%S} {message}", flush=True)


def _file_log(message: str) -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as stream:
        stream.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {message}\n")


def start(background: bool) -> int:
    log = _file_log if background else _console_log
    if not hub.service_enabled("codex"):
        log("Codex 防护已手动关闭，未启动。请使用 scripts\\guard-service.bat enable codex 显式启用。")
        return 2
    if hub.mutex_running(svc.SUPERVISOR_MUTEX, uncertain_is_running=True):
        current = hub.current_service("codex", running=True)
        log(f"已有守护或无法确认独占状态，跳过重复启动。当前状态 {current['status']}")
        return 0 if current["status"] == "PROTECTED" else 2
    if reason := hub.desktop_update_blocker():
        log(reason)
        return 2
    supervisor = svc.Supervisor(log=log)
    done = threading.Event()

    # Ctrl+C, Ctrl+Break and closing the console window all stop the guard in
    # a controlled way; Windows allows a few seconds after a close event.
    @c.WINFUNCTYPE(w.BOOL, w.DWORD)
    def on_console_event(_event):
        supervisor.stop.set()
        done.wait(4.5)
        return True

    if not background:
        c.windll.kernel32.SetConsoleCtrlHandler(on_console_event, True)
        _console_log("按 Ctrl+C 停止防护")
    try:
        supervisor.run()
    except RuntimeError as error:
        log(str(error))
        return 1
    finally:
        done.set()
    return 0


def stop() -> int:
    if svc.request_stop():
        print("已通知防护停止")
        return 0
    print("防护未在运行")
    return 1


def status() -> int:
    state = hub.read_json(svc.STATE_DIR / "state.json")
    service = hub.service_snapshot("codex", state, running=hub.mutex_running(svc.SUPERVISOR_MUTEX),
                                   enabled=hub.service_enabled("codex"))
    print(f"Codex 防护   {service['status']}")
    for key, title in (("coverage", "模型路径"), ("chat_upload", "聊天附件"), ("egress", "工具出口")):
        print(f"{title}   {service[key]['reason']}")
    if service["status"] in {"OFFLINE", "DISABLED", "STOPPING", "STARTING", "STALE"}:
        return 1
    print(f"守护启动于 {state.get('started_at') or '-'}")
    for key, title in (("supported_versions", "支持的 Codex 版本"),
                       ("adapted_versions", "本地自动适配版本"), ("adapting", "后台自动适配中")):
        values = state.get(key)
        if isinstance(values, list) and values and all(isinstance(item, str) for item in values):
            print(f"{title}   {', '.join(values)}")
    print(f"记录目录   {service['run_dir']}")
    for row in service["processes"]:
        attachment = f"接入于 {row['attached_at']}" if row["attached"] else "未确认接管"
        print(f"  Codex {row['pid']}   {row['state']}   版本 {row['version'] or '-'}   {attachment}"
              f"   请求 {row['requests'] or 0}，放行 {row['allowed'] or 0}，拒绝 {row['denied'] or 0}")
        if row["detail"]:
            print(f"    {row['detail']}")
    return 0


def adapt(exe: str, force: bool) -> int:
    from transpect_trace.guard import desktop_adapt

    target = Path(exe) if exe else None
    if target is None:
        installed = svc.installed_backends()
        if not installed:
            print("未找到本机已安装的 Codex 后端，请使用 --exe 指定 codex.exe 路径")
            return 1
        target = installed[0]
    result = desktop_adapt.adapt_desktop_binary(target, force=force, log=_console_log)
    if not result.success:
        print(f"自动适配失败：{result.error}")
        return 1
    print(f"自动适配成功：{result.version} ({result.backend_version}) "
          f"[{result.tier}/{result.method}] pin={result.pin_path} dll={result.dll_path}")
    return 0


def build() -> int:
    # Repository pins plus those this machine derived automatically (tier 1).
    pins = svc.load_pins(svc.PIN_DIR, svc.STATE_DIR / "pins")
    hashes = svc.ImageHashCache()
    built = set()
    for backend in svc.installed_backends():
        pin = pins.get(hashes.sha256(str(backend)))
        if pin:
            output = svc.ensure_dll(pin, backend)
            print(output)
            built.add(Path(output).resolve())
    if not built:
        versions = ", ".join(sorted(p["codex_desktop_version"] for p in pins.values()))
        print(f"未找到受支持的 Codex 后端（支持：{versions}）")
        return 1
    from transpect_trace.guard.build_cleanup import clean_desktop_builds
    for entry in clean_desktop_builds(ROOT, apply=True, built=built):
        if entry["action"] != "keep":
            print(f"构建清理  {entry['path']}  {entry['action']}")
    return 0


def install() -> int:
    if not hub.service_enabled("codex"):
        print("Codex 防护已手动关闭，未安装登录自启。", file=sys.stderr)
        return 2
    service = hub.current_service("codex")
    if service["status"] != "PROTECTED" or not hub.service_enabled("codex"):
        print(f"Codex 当前为 {service['status']}，未通过完整验收，未安装登录自启。", file=sys.stderr)
        return 2
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    command = f'"{pythonw}" "{Path(__file__).resolve()}" start --background'
    if len(command) > 261:
        print("仓库路径过长，计划任务无法注册；请把仓库放到更短的路径")
        return 1
    subprocess.run(["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED",
                    "/TN", TASK_NAME, "/TR", command], check=True, capture_output=True)
    subprocess.run(["schtasks", "/Run", "/TN", TASK_NAME], check=True, capture_output=True)
    print(f"已设置登录自启并在后台启动，日志：{LOG_FILE}")
    return 0


def uninstall() -> int:
    svc.request_stop()
    result = subprocess.run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME],
                            capture_output=True)
    print("已取消登录自启" if result.returncode == 0 else "未设置登录自启")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command")
    run = commands.add_parser("start", help="启动防护（默认）")
    run.add_argument("--background", action="store_true", help="无窗口运行，日志写入文件")
    adapt_cmd = commands.add_parser("adapt", help="自动逆向重定位并隔离自验 Codex 后端")
    adapt_cmd.add_argument("--exe", default="", help="目标 codex.exe 路径（默认使用本机已安装版本）")
    adapt_cmd.add_argument("--force", action="store_true", help="忽略已有 pin 强制重新适配与自验")
    for name, text in (("stop", "停止防护"), ("status", "查看状态"), ("build", "仅构建 DLL"),
                       ("install", "登录自启并后台启动"), ("uninstall", "取消登录自启并停止")):
        commands.add_parser(name, help=text)
    args = parser.parse_args()
    command = args.command or "start"
    if command == "start":
        return start(getattr(args, "background", False))
    if command == "adapt":
        return adapt(getattr(args, "exe", ""), getattr(args, "force", False))
    return {"stop": stop, "status": status, "build": build,
            "install": install, "uninstall": uninstall}[command]()


if __name__ == "__main__":
    sys.exit(main())
