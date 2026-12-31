"""Generic resident local-hook supervisor for registered AI agent clients.

Handles any client declared in ``clients.py`` (or custom ``clients.json``) that
uses the shared multi-runtime native dual-layer guard (Node.js/OpenSSL 3.x for
Pi & Node agents, Bun/BoringSSL for OMP & Bun agents) as well as explicit
fail-closed gap reporting for clients whose native hook backend is not yet
implemented (e.g. Antigravity HTTP/2 + gRPC sidecar).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import ntpath
import os
from pathlib import Path
import threading
import time
from typing import Callable, Mapping

from ..protect.agent_policy import create_agent_engine
from . import agent_adapt, clients, desktop_service as common, hub
from .policy_sources import LOCAL_HOOK_BOUNDARY


ROOT = Path(__file__).resolve().parents[3]
ARTIFACTS_DIR = ROOT / "artifacts"


def client_state_dir(spec: clients.ClientSpec) -> Path:
    return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "TranspectTrace" / spec.state_dir_name


def read_agent_state(client_name: str, *, state_dir: Path | None = None) -> dict:
    spec = hub.get_service_spec(client_name)
    folder = Path(state_dir) if state_dir is not None else client_state_dir(spec)
    return hub.read_json(folder / "state.json")


def request_agent_stop(client_name: str) -> bool:
    spec = hub.get_service_spec(client_name)
    return hub.signal_stop(spec.stop_event)


@dataclass
class AgentProcessStatus:
    pid: int
    creation_filetime: int
    image_path: str
    binary_sha256: str = ""
    version: str = ""
    state: str = "DISCOVERED"
    detail: str = ""
    mode: str = ""
    attached_at: str = ""
    attach_ms: float = 0.0
    requests: int = 0
    allowed: int = 0
    denied: int = 0
    tools_allowed: int = 0
    tools_denied: int = 0
    last_decision: str = ""
    model_verified: bool = False
    dual_layer_verified: bool = False
    experimental: bool = False

    def as_dict(self) -> dict:
        return {
            "pid": self.pid,
            "creation_filetime": self.creation_filetime,
            "binary_sha256": self.binary_sha256,
            "version": self.version,
            "state": self.state,
            "detail": self.detail,
            "mode": self.mode,
            "attached_at": self.attached_at,
            "attach_ms": round(self.attach_ms, 1),
            "requests": self.requests,
            "allowed": self.allowed,
            "denied": self.denied,
            "tools_allowed": self.tools_allowed,
            "tools_denied": self.tools_denied,
            "last_decision": self.last_decision,
            "model_verified": self.model_verified,
            "dual_layer_verified": self.dual_layer_verified,
            "experimental": self.experimental,
        }


class _Exited(Exception):
    pass


class _Incompatible(Exception):
    pass


def _is_own_descendant(pid: int, parent_map: Mapping[int, int], own_pid: int | None = None) -> bool:
    self_pid = os.getpid() if own_pid is None else own_pid
    cursor = pid
    seen: set[int] = set()
    for _ in range(16):
        if cursor == self_pid:
            return True
        if cursor in seen or cursor <= 0:
            return False
        seen.add(cursor)
        parent = parent_map.get(cursor)
        if parent is None or parent == cursor:
            return False
        cursor = parent
    return False


def _is_bunx_launcher_shim(image_path: str) -> bool:
    """Skip tiny Bun `.bunx` wrapper shims (e.g. 8 KiB omp.exe) whose real bun.exe child is hooked."""
    try:
        path = Path(image_path)
        return path.with_suffix(".bunx").is_file() and path.stat().st_size < 128 * 1024
    except OSError:
        return False


class AgentController(threading.Thread):
    """Attach the verified dual-layer DLL and serve local DLP decisions for one PID."""

    def __init__(self, spec: clients.ClientSpec, details: dict, dll: Path, engine,
                 run_dir: Path, status: AgentProcessStatus, log: Callable[[str], None]):
        super().__init__(name=f"agent-guard-{spec.name}-{details['pid']}", daemon=True)
        self.spec = spec
        self.details, self.dll, self.engine = details, Path(dll), engine
        self.run_dir, self.status, self.log = Path(run_dir), status, log
        self.stop_requested = threading.Event()
        self.finished = threading.Event()
        self.controlled_stop = True

    def _decision(self, request, decision, rules, elapsed_ms):
        st = self.status
        st.requests += 1
        allowed = decision.decision == "allow"
        st.allowed += allowed
        st.denied += not allowed
        st.last_decision = datetime.now().strftime("%H:%M:%S")
        what = "放行" if allowed else "拒绝"
        reason = "" if allowed else f"  {', '.join(rules) or decision.reason}"
        kb = len(request.payload_utf8.encode("utf-8", "surrogatepass")) / 1024
        self.log(f"[{self.spec.display_name} {st.pid}] {what} {request.protocol} {kb:.0f} KB "
                 f"{elapsed_ms:.0f} ms{reason}")

    def _tool(self, row: dict) -> None:
        if not common.record_tool_decision(self.status, row):
            self.log(f"[{self.spec.display_name} {self.status.pid}] 拒绝工具进程：{row['reason']}")

    def run(self) -> None:
        from .native import inject, wait_ready
        from .pipe import PipeServer

        pid, birth = self.details["pid"], self.details["creation_filetime"]
        st, began = self.status, time.monotonic()
        identity = {
            "pid": pid,
            "creation_filetime": birth,
            "guard_session_id": f"{pid}-{birth}",
            "baseline": {"path": self.details["image_path"]},
        }
        lease = common.Lease(pid, birth)
        pipe = None
        controlled = True
        kernel = common._kernel()
        process = kernel.OpenProcess(0x100000, False, pid)

        def alive() -> bool:
            return bool(process) and kernel.WaitForSingleObject(process, 0) == 258

        try:
            if not alive():
                raise _Exited()
            st.state = "ATTACHING"
            engine = common._DecisionLog(self.engine, {}, self._decision, self._tool)
            pipe = PipeServer(pid, engine, self.run_dir / f"native-audit-{pid}-{birth}.jsonl",
                              client_sid=self.details["user_sid"])
            pipe.start()
            lease.acquire()
            for attempt in range(3):
                try:
                    resident = common.resident_guard_dlls(pid)
                    if not resident:
                        inject(pid, self.dll, identity,
                               identity_resolver=lambda _pid: dict(identity))
                        if not wait_ready(identity, 15):
                            raise RuntimeError(f"{self.spec.display_name} native hook did not become ready")
                        st.mode = "injected"
                    elif resident == [self.dll.name]:
                        lease.resume()
                        if not wait_ready(identity, 2):
                            raise RuntimeError(f"resident {self.spec.display_name} hook is not ready")
                        st.mode = "reconnected"
                    else:
                        raise _Incompatible()
                    break
                except _Incompatible:
                    raise
                except Exception:
                    if not alive():
                        raise _Exited()
                    if attempt == 2:
                        raise
                    time.sleep(0.5)
            st.attach_ms = (time.monotonic() - began) * 1000
            st.attached_at = datetime.now().isoformat(timespec="seconds")
            st.model_verified = True
            st.dual_layer_verified = True
            st.state = "HOOK_READY_LIMITED"
            st.detail = "已接入本地双层 Hook；外部工具运行后的网络出口尚未独立验收"
            self.log(f"[{self.spec.display_name} {pid}] 双层 Hook 已接入（{st.mode}, {st.attach_ms:.0f} ms）")
            while not self.stop_requested.wait(0.25):
                if kernel.WaitForSingleObject(process, 0) == 0:
                    st.state, st.detail = "EXITED", f"{self.spec.display_name} 进程已退出"
                    break
                if not any(worker.is_alive() for worker in pipe.threads):
                    raise RuntimeError("all local policy pipe workers stopped")
        except _Exited:
            st.state, st.detail = "EXITED", "进程在接入完成前已退出"
        except _Incompatible:
            controlled = False
            st.state, st.detail = "FAILED", "进程内已有另一版本 Guard DLL"
        except Exception as error:
            controlled = False
            st.state = "FAILED"
            st.detail = f"{type(error).__name__}: {error}"
            self.log(f"[{self.spec.display_name} {pid}] 接入失败：{st.detail}")
        finally:
            was_ready = st.state in ("HOOK_READY_LIMITED", "PROTECTED")
            allow_direct = controlled and self.controlled_stop and st.state != "FAILED"
            if was_ready and allow_direct and alive() and not lease._stop_event(True):
                allow_direct = False
                st.state, st.detail = "FAILED_CLOSED", "Native stop event 不可用，保持拒绝"
            try:
                lease.release(controlled=allow_direct)
                if was_ready and st.state != "FAILED_CLOSED":
                    if allow_direct:
                        st.state, st.detail = "STOPPED", "防护已主动停止，Native Hook 直连放行"
                    else:
                        st.state, st.detail = "FAILED_CLOSED", "控制器异常退出，Native Hook 拒绝请求"
            except Exception as error:
                lease._stop_event(False)
                st.state, st.detail = "FAILED_CLOSED", f"租约释放失败：{type(error).__name__}"
            finally:
                if process:
                    kernel.CloseHandle(process)
                try:
                    if pipe is not None:
                        pipe.close()
                finally:
                    self.finished.set()


class AgentSupervisor:
    """Resident same-user process watcher and auto-adapter for one registered AI agent."""

    def __init__(self, client_name: str, *, state_dir: Path | None = None,
                 artifacts_dir: Path | None = None, poll_seconds: float = 0.25,
                 log: Callable[[str], None] = print,
                 boundary_check: Callable[[], tuple[bool, str]] | None = None,
                 auto_adapt: bool | None = None):
        self.spec = hub.get_service_spec(client_name)
        self.client_name = self.spec.name
        self.state_dir = Path(client_state_dir(self.spec) if state_dir is None else state_dir)
        self.local_pin_dir = self.state_dir / "pins"
        self.poll, self.log = poll_seconds, log
        self.auto_adapt = (
            os.environ.get("TTRACE_AGENT_AUTO_ADAPT", "1") != "0"
            if auto_adapt is None else bool(auto_adapt)
        )
        self.boundary_check = boundary_check or (lambda: LOCAL_HOOK_BOUNDARY)
        self.stop = threading.Event()
        self.started = datetime.now()
        run_name = self.started.strftime("%Y%m%d-%H%M%S")
        if artifacts_dir is not None:
            self.run_dir = Path(artifacts_dir) / self.client_name / run_name
        elif state_dir is None:
            self.run_dir = ARTIFACTS_DIR / self.client_name / run_name
        else:
            self.run_dir = self.state_dir / "runs" / run_name
        self.processes: dict[tuple[int, int], AgentProcessStatus] = {}
        self.controllers: dict[tuple[int, int], AgentController] = {}
        self._dlls: dict[str, Path] = {}
        self._verified_pins: dict[str, dict] = {}
        self.hashes = common.ImageHashCache()
        self.kernel = common._kernel()
        self._adapt_lock = threading.RLock()
        self._adapting: dict[str, threading.Thread] = {}
        self._adapt_failed: dict[str, tuple[float, str]] = {}
        self.user_sid: str = ""
        self.engine = None

    def _prepare(self) -> None:
        self.user_sid = common.current_user_sid()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.local_pin_dir.mkdir(parents=True, exist_ok=True)
        self.engine = create_agent_engine(
            self.client_name, self.run_dir,
            allowed_formats=self.spec.allowed_formats,
            plaintext_archive=True,
        )

    def _start_adapt(self, image_path: Path, sha: str) -> tuple[str, str]:
        with self._adapt_lock:
            if any(worker.is_alive() for worker in self._adapting.values()):
                return "running", f"正在自动定位并隔离自验 {image_path.name} (SHA {sha[:12]}…)"
            failed = self._adapt_failed.get(sha)
            if failed is not None:
                failed_at, reason = failed
                if time.monotonic() - failed_at < 120.0:
                    return "failed", reason
                self._adapt_failed.pop(sha, None)

            def _worker() -> None:
                try:
                    result = agent_adapt.adapt_agent_binary(
                        self.client_name,
                        image_path,
                        backends=self.spec.supported_hook_backends,
                        local_pin_dir=self.local_pin_dir,
                        root=ROOT,
                        log=self.log,
                    )
                    with self._adapt_lock:
                        if (result.success and result.pin is not None
                                and result.dll_path is not None
                                and agent_adapt.verified_agent_dll_matches(result.pin, result.dll_path)):
                            self._verified_pins[sha] = result.pin
                            self._dlls[sha] = result.dll_path
                            self._adapt_failed.pop(sha, None)
                        else:
                            self._adapt_failed[sha] = (
                                time.monotonic(),
                                result.error or "隔离自验未通过",
                            )
                except Exception as error:
                    with self._adapt_lock:
                        self._adapt_failed[sha] = (time.monotonic(), f"{type(error).__name__}: {error}")
                finally:
                    with self._adapt_lock:
                        self._adapting.pop(sha, None)

            thread = threading.Thread(target=_worker, name=f"agent-adapt-{self.client_name}-{sha[:8]}",
                                      daemon=True)
            self._adapting[sha] = thread
            self.log(f"[{self.spec.display_name} adapt] 开始后台自动适配 {image_path.name} ({sha[:12]}…)…")
            thread.start()
            return "started", f"正在自动定位并隔离自验 {image_path.name} (SHA {sha[:12]}…)"

    def _resolve_verified_pin(self, image_path: Path, sha: str) -> tuple[dict | None, Path | None]:
        with self._adapt_lock:
            pin = self._verified_pins.get(sha)
            dll = self._dlls.get(sha)
            if (pin is not None and dll is not None
                    and agent_adapt.auto_adapted_agent_pin_valid(pin, root=ROOT,
                                                                 evidence_dir=self.local_pin_dir / "evidence")
                    and agent_adapt.verified_agent_dll_matches(pin, dll)):
                return pin, dll
        pin = agent_adapt.pin_for_agent_binary(sha, local_pin_dir=self.local_pin_dir, root=ROOT)
        if pin is None:
            return None, None
        try:
            dll = agent_adapt.ensure_agent_dll(pin, image_path, root=ROOT)
        except Exception:
            return None, None
        if not agent_adapt.verified_agent_dll_matches(pin, dll):
            return None, None
        with self._adapt_lock:
            self._verified_pins[sha] = pin
            self._dlls[sha] = dll
        return pin, dll

    def scan(self) -> None:
        rows = common.list_processes()
        parent_map = {pid: parent for pid, parent, _ in rows}
        wanted_exes = self.spec.candidate_exe_names()
        seen_keys: set[tuple[int, int]] = set()
        for pid, _parent, exe in rows:
            if exe.casefold() not in wanted_exes:
                continue
            if _is_own_descendant(pid, parent_map):
                continue
            details = common.process_details(pid)
            if not details or details.get("user_sid") != self.user_sid:
                continue
            image_path = details["image_path"]
            command_line = details.get("command_line", "")
            if _is_bunx_launcher_shim(image_path):
                continue
            if not self.spec.matches_process(image_path, command_line):
                continue
            key = (pid, details["creation_filetime"])
            seen_keys.add(key)
            if key in self.controllers and self.controllers[key].is_alive():
                continue
            try:
                sha = self.hashes.sha256(image_path)
            except OSError:
                continue
            status = self.processes.get(key)
            if status is None:
                status = AgentProcessStatus(
                    pid=pid,
                    creation_filetime=details["creation_filetime"],
                    image_path=image_path,
                    binary_sha256=sha,
                )
                self.processes[key] = status
            if not self.spec.supported_hook_backends:
                status.state = "UNSUPPORTED_VERSION"
                status.detail = self.spec.coverage_gap_reason or "当前客户端尚无已验证的本地 Hook 后端"
                continue
            pin, dll = self._resolve_verified_pin(Path(image_path), sha)
            if pin is None or dll is None:
                if self.auto_adapt:
                    mode, reason = self._start_adapt(Path(image_path), sha)
                    status.state = "ADAPTING" if mode in ("started", "running") else "UNSUPPORTED_VERSION"
                    status.detail = reason
                else:
                    status.state = "UNSUPPORTED_VERSION"
                    status.detail = "未找到匹配的本地自验 pin，且已禁用自动适配"
                continue
            status.version = pin["runtime_version"]
            if key not in self.controllers:
                controller = AgentController(
                    self.spec, details, dll, self.engine, self.run_dir, status, self.log,
                )
                self.controllers[key] = controller
                controller.start()

        for key, status in list(self.processes.items()):
            if key not in seen_keys and key not in self.controllers:
                status.state = "EXITED"
                status.detail = f"{self.spec.display_name} 进程已退出"

    def state(self, *, stopped: bool = False) -> dict:
        egress_ready, egress_reason = self.boundary_check()
        active_rows = [row for row in self.processes.values() if row.state != "EXITED"]
        with self._adapt_lock:
            adapting_shas = sorted(self._adapting)
            has_verified = bool(self._verified_pins)
        if not self.spec.supported_hook_backends:
            coverage = {"ready": False, "reason": self.spec.coverage_gap_reason or "当前客户端本地 Hook 后端待适配"}
            dual_layer = {"ready": False, "reason": self.spec.coverage_gap_reason or "进程内双层 Hook 尚未实现"}
        elif adapting_shas:
            coverage = {"ready": False, "reason": f"正在自动定位并隔离自验 {self.spec.display_name} 运行时…"}
            dual_layer = {"ready": False, "reason": "正在进行双层隔离自验…"}
        elif has_verified or any(row.model_verified for row in active_rows):
            coverage = {"ready": True, "reason": f"{self.spec.display_name} 本地 Hook 已通过零外发隔离自验"}
            dual_layer = {"ready": True, "reason": f"{self.spec.display_name} 进程内双层检查已通过隔离自验"}
        else:
            coverage = {"ready": False, "reason": f"等待发现或自动适配 {self.spec.display_name} 进程"}
            dual_layer = {"ready": False, "reason": "等待运行时通过双层隔离自验"}
        overall = "STOPPED" if stopped else (
            "READY" if (coverage["ready"] and dual_layer["ready"] and egress_ready) else "LIMITED"
        )
        payload = {
            "schema": self.spec.state_schema,
            "client": self.client_name,
            "supervisor_pid": os.getpid(),
            "started_at": self.started.isoformat(timespec="seconds"),
            "updated_at": datetime.now().isoformat(timespec="seconds"),
            "experimental": False,
            "overall": overall,
            "coverage": coverage,
            "dual_layer": dual_layer,
            "egress": {"ready": bool(egress_ready), "reason": egress_reason},
            "adapting": adapting_shas,
            "run_dir": str(self.run_dir),
            "processes": [row.as_dict() for row in self.processes.values()],
        }
        if stopped:
            payload["stopped_at"] = payload["updated_at"]
        return payload

    def _run_enabled(self, active: Callable[[], bool]) -> None:
        self._prepare()
        while not self.stop.is_set() and active():
            self.scan()
            hub.atomic_json(self.state_dir / "state.json", self.state())
            self.stop.wait(self.poll)
        for controller in list(self.controllers.values()):
            controller.stop_requested.set()
        for controller in list(self.controllers.values()):
            controller.finished.wait(5.0)
        hub.atomic_json(self.state_dir / "state.json", self.state(stopped=True))

    def run(self) -> None:
        with hub.supervisor_session(self.client_name, self.kernel) as active:
            self._run_enabled(active)
