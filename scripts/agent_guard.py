"""Resident local-hook supervisor CLI for any registered multi-runtime AI agent."""
from __future__ import annotations

import argparse
import ctypes as c
from ctypes import wintypes as w
from datetime import datetime
from pathlib import Path
import shutil
import sys
import threading
import time

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import agent_adapt, agent_service as svc, hub  # noqa: E402


def _log_file(client_name: str) -> Path:
    spec = hub.get_service_spec(client_name)
    return svc.client_state_dir(spec) / "guard.log"


def _log(client_name: str, message: str, *, background: bool) -> None:
    stamp = datetime.now()
    if not background:
        print(f"{stamp:%H:%M:%S} {message}", flush=True)
        return
    path = _log_file(client_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(f"{stamp:%Y-%m-%d %H:%M:%S} {message}\n")


def _running(client_name: str) -> bool:
    return hub.mutex_running(hub.get_service_spec(client_name).mutex)


def _default_runtime_binary(client_name: str) -> Path | None:
    spec = hub.get_service_spec(client_name)
    candidates: list[str] = []
    for matcher in spec.process_matchers:
        candidates.extend(matcher.exe_names)
    for exe in candidates:
        found = shutil.which(exe) or shutil.which(Path(exe).stem)
        if found and Path(found).is_file() and Path(found).suffix.lower() == ".exe":
            return Path(found).resolve()
    return None


def start(client_name: str, background: bool) -> int:
    spec = hub.get_service_spec(client_name)
    if not hub.service_enabled(client_name):
        _log(client_name, f"{spec.display_name} 防护已关闭，未启动。", background=background)
        return 2
    supervisor = svc.AgentSupervisor(
        client_name, log=lambda msg: _log(client_name, msg, background=background)
    )
    done = threading.Event()

    @c.WINFUNCTYPE(w.BOOL, w.DWORD)
    def on_console_event(_event):
        supervisor.stop.set()
        done.wait(4.5)
        return True

    if not background:
        c.windll.kernel32.SetConsoleCtrlHandler(on_console_event, True)
        print(f"正在监视 {spec.display_name} ({client_name}) 本地 Hook；按 Ctrl+C 主动停止。", flush=True)
    try:
        supervisor.run()
    except KeyboardInterrupt:
        supervisor.stop.set()
    except Exception as error:
        _log(client_name, f"{spec.display_name} 驻守服务失败：{type(error).__name__}: {error}",
             background=background)
        return 1
    finally:
        done.set()
    final = svc.read_agent_state(client_name)
    if not final or final.get("overall") != "STOPPED":
        print(f"{spec.display_name} 主动停止未完成", file=sys.stderr)
        return 2
    return 0


def stop(client_name: str) -> int:
    spec = hub.get_service_spec(client_name)
    if not svc.request_agent_stop(client_name):
        print(f"{spec.display_name} 驻守服务未在运行")
        return 1
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline and _running(client_name):
        time.sleep(0.1)
    final = svc.read_agent_state(client_name)
    if _running(client_name) or not final or final.get("overall") != "STOPPED":
        print(f"{spec.display_name} 防护未确认主动停止", file=sys.stderr)
        return 2
    print(f"{spec.display_name} Native 防护已主动停止")
    return 0


def status(client_name: str) -> int:
    spec = hub.get_service_spec(client_name)
    state = svc.read_agent_state(client_name)
    service = hub.service_snapshot(client_name, state, running=_running(client_name),
                                   enabled=hub.service_enabled(client_name))
    print(f"{spec.display_name} ({client_name}) 防护  {service['status']}  运行时 {spec.runtime_kind}")
    for key, title in (("coverage", "模型路径"), ("dual_layer", "进程内双层检查"), ("egress", "工具出口")):
        if key in service:
            print(f"{title}  {service[key]['reason']}")
    for row in service["processes"]:
        print(f"  PID {row['pid']}  {row['state']}  版本 {row['version'] or '-'}  "
              f"请求 {row['requests'] or 0}，放行 {row['allowed'] or 0}，拒绝 {row['denied'] or 0}  {row['detail']}")
    return 0 if service["running"] and service["enabled"] else 1


def adapt(client_name: str, exe: Path | None = None, *, force: bool = False) -> int:
    spec = hub.get_service_spec(client_name)
    if not spec.supported_hook_backends:
        print(f"SKIP/UNSUPPORTED ({client_name}): {spec.coverage_gap_reason}", file=sys.stderr)
        return 2
    binary = (exe or _default_runtime_binary(client_name))
    if binary is None or not Path(binary).is_file():
        print(f"未找到 {spec.display_name} 可执行文件，请用 --exe 指定目标二进制路径。", file=sys.stderr)
        return 1
    result = agent_adapt.adapt_agent_binary(
        client_name,
        Path(binary).resolve(strict=True),
        backends=spec.supported_hook_backends,
        local_pin_dir=svc.client_state_dir(spec) / "pins",
        root=ROOT,
        force=force,
        log=lambda msg: _log(client_name, msg, background=False),
    )
    if result.success:
        print(f"PASS ({client_name}/{result.backend}) {result.version} ({result.binary_sha256[:12]}…) "
              f"pin={result.pin_path} dll={result.dll_path}")
        return 0
    print(f"FAIL ({client_name}): {result.error}", file=sys.stderr)
    return 1


def build(client_name: str) -> int:
    spec = hub.get_service_spec(client_name)
    if not spec.supported_hook_backends:
        print(f"{spec.display_name} 当前无本地 Hook 后端构建项：{spec.coverage_gap_reason}")
        return 0
    binary = _default_runtime_binary(client_name)
    if binary is None:
        print(f"{spec.display_name} 运行时未在本机安装，跳过构建。")
        return 0
    sha = svc.common.file_sha256(binary)
    pin = agent_adapt.pin_for_agent_binary(sha, local_pin_dir=svc.client_state_dir(spec) / "pins", root=ROOT)
    if pin is None:
        print(f"{spec.display_name} 尚未生成本地自验 pin，请先运行 adapt。")
        return 0
    print(agent_adapt.ensure_agent_dll(pin, binary, root=ROOT))
    return 0


def main() -> int:
    specs = hub.registered_clients()
    agent_choices = tuple(name for name, spec in specs.items() if spec.script == "agent_guard.py")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, choices=agent_choices,
                        help="目标客户端名称（如 pi、omp、antigravity 或自定义客户端）")
    subs = parser.add_subparsers(dest="command")
    cmd_start = subs.add_parser("start")
    cmd_start.add_argument("--background", action="store_true")
    cmd_adapt = subs.add_parser("adapt")
    cmd_adapt.add_argument("--exe", type=Path, default=None)
    cmd_adapt.add_argument("--force", action="store_true")
    for name in ("status", "stop", "build"):
        subs.add_parser(name)
    args = parser.parse_args()
    choice = args.command or "start"
    if choice == "start":
        return start(args.client, getattr(args, "background", False))
    if choice == "adapt":
        return adapt(args.client, args.exe, force=args.force)
    if choice == "status":
        return status(args.client)
    if choice == "stop":
        return stop(args.client)
    if choice == "build":
        return build(args.client)
    return 1


if __name__ == "__main__":
    if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if sys.stderr is not None and hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
