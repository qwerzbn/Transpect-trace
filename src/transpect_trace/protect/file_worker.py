"""Managed isolated subprocess worker for bounded file inspection & hard cancellation.

Running untrusted file parsing, archive decompression, OCR, and DLP scanning
inside a dedicated child process lets the gateway enforce hard deadlines by
terminating the worker and reclaiming all OS handles, pipes, and memory.
"""
from __future__ import annotations

import atexit
from collections.abc import Callable
import ctypes
from ctypes import wintypes
import multiprocessing
from multiprocessing import shared_memory
import os
import threading
import time
import weakref

from .content_dlp import ContentDLPEngine, DLPVerdict
from .file_limits import file_byte_limit, file_inspection_seconds
from .local_ocr import LazyLocalOCR, resolve_ocr_mode
from .request_budget import clamp_deadline


_STARTUP_SECONDS = 45.0
_WATCHDOG_SECONDS = 5.0
_SHM_THRESHOLD = 1024 * 1024
_ACTIVE_WORKERS: weakref.WeakSet[IsolatedFileInspector] = weakref.WeakSet()


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _process_memory_bytes(pid: int | None = None) -> int | None:
    """Return PeakWorkingSetSize (or current RSS) in bytes without extra dependencies."""
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        counters = _PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        handle = None
        close_handle = False
        try:
            if pid is None:
                kernel32.GetCurrentProcess.restype = wintypes.HANDLE
                handle = kernel32.GetCurrentProcess()
            else:
                kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                kernel32.OpenProcess.restype = wintypes.HANDLE
                # PROCESS_QUERY_LIMITED_INFORMATION (0x1000) | PROCESS_VM_READ (0x0010)
                handle = kernel32.OpenProcess(0x1000, False, int(pid))
                if not handle:
                    return None
                close_handle = True
            fn = kernel32.K32GetProcessMemoryInfo
            fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
            fn.restype = wintypes.BOOL
            if fn(handle, ctypes.byref(counters), counters.cb):
                return int(max(counters.PeakWorkingSetSize, counters.WorkingSetSize))
            return None
        except (OSError, AttributeError):
            return None
        finally:
            if close_handle and handle:
                kernel32.CloseHandle(handle)
    return None


def _worker_main(
    pipe,
    *,
    ocr_mode: str,
    engine_factory: Callable[[], ContentDLPEngine] | None,
) -> None:
    """Long-lived isolated worker processing one file inspection at a time."""
    with pipe:
        # Pre-import parser modules before signaling ready so cold import time
        # is never charged to a request's deadline.
        from . import archive_extract, file_extract, large_file, text_extract  # noqa: F401

        if engine_factory is not None:
            engine: ContentDLPEngine = engine_factory()
        else:
            engine = ContentDLPEngine(ocr_mode=ocr_mode)

        pipe.send(("ready", os.getpid()))
        while True:
            try:
                message = pipe.recv()
            except (EOFError, OSError):
                break
            if message is None or message[0] == "shutdown":
                break
            if message[0] == "warm_ocr":
                if ocr_mode != "off":
                    reader = engine._default_ocr()
                    if isinstance(reader, LazyLocalOCR):
                        reader.warm()
                pipe.send(("ocr_prepared",))
                continue
            _, name, payload_ref, budget_seconds, source_category, semantic_snapshot_id, password, inject_delay_ms = message
            accepted_ns = time.perf_counter_ns()
            shm = None
            try:
                if isinstance(payload_ref, tuple) and payload_ref[0] == "shm":
                    _, shm_name, size = payload_ref
                    shm = shared_memory.SharedMemory(name=shm_name, create=False)
                    data = bytes(shm.buf[:size])
                else:
                    data = payload_ref
            except Exception:
                pipe.send(("result", DLPVerdict.failed(), {"error_code": "INSPECTION_FAILED"}, _process_memory_bytes()))
                continue
            finally:
                if shm is not None:
                    try:
                        shm.close()
                    except Exception:
                        pass

            timings: dict[str, object] = {}
            stage = "inspect_file_bytes"
            entered_ns = time.perf_counter_ns()
            try:
                if inject_delay_ms and inject_delay_ms > 0:
                    stage = "injected_delay"
                    pipe.send(("stage", stage, accepted_ns, entered_ns))
                    time.sleep(inject_delay_ms / 1000.0)
                else:
                    pipe.send(("stage", stage, accepted_ns, entered_ns))
                deadline = time.monotonic() + budget_seconds
                verdict = engine.inspect_file_bytes(
                    name,
                    data,
                    deadline=deadline,
                    source_category=source_category,
                    timings=timings,
                    semantic_snapshot_id=semantic_snapshot_id,
                    password=password,
                )
            except Exception as error:
                verdict = DLPVerdict.failed(timed_out=isinstance(error, TimeoutError))
            peak_bytes = _process_memory_bytes()
            if peak_bytes is not None:
                timings["peak_memory_bytes"] = peak_bytes
            timings["worker_pid"] = os.getpid()
            timings["injection_offset_ms"] = round((entered_ns - accepted_ns) / 1_000_000, 4)
            try:
                pipe.send(("result", verdict, timings, peak_bytes))
            except (EOFError, OSError, BrokenPipeError):
                break


class IsolatedFileInspector:
    """Supervisor managing a reusable isolated worker with hard deadline kill."""

    def __init__(
        self,
        *,
        ocr_mode: str | None = None,
        engine_factory: Callable[[], ContentDLPEngine] | None = None,
        startup_seconds: float = _STARTUP_SECONDS,
    ) -> None:
        self.ocr_mode = resolve_ocr_mode(ocr_mode)
        self._engine_factory = engine_factory
        self._startup_seconds = float(startup_seconds)
        self._lock = threading.Lock()
        self._process = None
        self._parent = None
        self._child = None
        self._pid: int | None = None
        self._closed = False
        _ACTIVE_WORKERS.add(self)

    def _start_locked(self) -> None:
        if self._process is not None and self._process.is_alive():
            return
        self._teardown_locked(cancel=True)
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe(duplex=True)
        process = ctx.Process(
            target=_worker_main,
            args=(child,),
            kwargs={
                "ocr_mode": self.ocr_mode,
                "engine_factory": self._engine_factory,
            },
            daemon=True,
        )
        process.start()
        child.close()
        self._process = process
        self._parent = parent
        self._child = child
        self._pid = process.pid
        if not parent.poll(self._startup_seconds):
            self._teardown_locked(cancel=True)
            raise RuntimeError("isolated file worker failed to become ready")
        greeting = parent.recv()
        if not (isinstance(greeting, tuple) and len(greeting) == 2 and greeting[0] == "ready"):
            self._teardown_locked(cancel=True)
            raise RuntimeError("invalid isolated file worker handshake")

    def _teardown_locked(self, *, cancel: bool) -> dict[str, object]:
        process = self._process
        parent = self._parent
        child = self._child
        pid = self._pid
        self._process = None
        self._parent = None
        self._child = None
        self._pid = None

        peak_before_kill = _process_memory_bytes(pid) if pid is not None else None
        if not cancel and parent is not None and not parent.closed:
            try:
                parent.send(("shutdown",))
            except Exception:
                pass
        if parent is not None:
            try:
                parent.close()
            except Exception:
                pass
        if child is not None:
            try:
                child.close()
            except Exception:
                pass

        stopped = True
        exitcode = None
        terminating = False
        closed = True
        if process is not None:
            if process.pid is not None:
                if cancel and process.is_alive():
                    terminating = True
                    process.terminate()
                process.join(_WATCHDOG_SECONDS)
                if process.is_alive():
                    terminating = True
                    process.kill()
                    process.join(_WATCHDOG_SECONDS)
                exitcode = process.exitcode
                stopped = exitcode is not None and not process.is_alive()
            try:
                process.close()
                try:
                    _ = process.sentinel
                    closed = False
                except ValueError:
                    closed = True
            except Exception:
                closed = False

        pipes_closed = (parent is None or parent.closed) and (child is None or child.closed)
        return {
            "worker_pid": pid,
            "worker_exitcode": exitcode,
            "worker_stopped": stopped,
            "process_closed": closed,
            "pipes_closed": pipes_closed,
            "cancelled": bool(terminating and stopped and exitcode not in (None, 0)),
            "peak_memory_bytes": peak_before_kill,
        }

    def warm(self) -> None:
        """Explicitly prepare parsers and optional OCR in the isolated child.

        The normal on-demand startup path stays lazy for text-only workloads.
        Use the existing startup budget for both phases, even after a restart.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError("isolated file inspector is closed")
            deadline = time.monotonic() + self._startup_seconds
            self._start_locked()
            if self.ocr_mode == "off":
                return
            try:
                self._parent.send(("warm_ocr",))
                if not self._parent.poll(max(0.0, deadline - time.monotonic())):
                    raise RuntimeError("isolated OCR warmup exceeded startup budget")
                if self._parent.recv() != ("ocr_prepared",):
                    raise RuntimeError("invalid isolated OCR warmup response")
            except Exception:
                self._teardown_locked(cancel=True)
                raise

    def close(self) -> dict[str, object]:
        with self._lock:
            self._closed = True
            return self._teardown_locked(cancel=True)

    def inspect_file_bytes(
        self,
        name: str,
        data: bytes,
        *,
        deadline: float | None = None,
        source_category: str = "attachment",
        timings: dict | None = None,
        semantic_snapshot_id: str | None = None,
        password: str | None = None,
        _inject_delay_ms: float = 0.0,
    ) -> DLPVerdict:
        deadline = clamp_deadline(deadline)
        if not isinstance(data, bytes) or not isinstance(name, str) or len(data) > file_byte_limit(name):
            if timings is not None:
                from .file_limits import is_large_text_name
                timings["file_error"] = (
                    "large text size or type limit"
                    if isinstance(name, str) and is_large_text_name(name)
                    else "file size or type limit"
                )
                timings["error_code"] = "FILE_UNINSPECTABLE"
                timings["cancelled"] = False
            return DLPVerdict("BLOCK", "FILE_UNINSPECTABLE", ("FILE_UNINSPECTABLE",), ("INSPECTION_ERROR",))

        now_mono = time.monotonic()
        if deadline is None:
            budget_seconds = file_inspection_seconds(name, len(data), data=data)
            deadline = now_mono + budget_seconds
        else:
            budget_seconds = deadline - now_mono
        if budget_seconds <= 0:
            if timings is not None:
                timings.update(
                    timeout_stage="preflight_deadline",
                    cancelled=False,
                    error_code="DECISION_DEADLINE_EXCEEDED",
                )
            return DLPVerdict.failed(timed_out=True)

        # A request racing an explicit warmup or a long scan must not wait for
        # the entire startup/scan budget of the other caller.
        if not self._lock.acquire(timeout=min(budget_seconds, threading.TIMEOUT_MAX)):
            if timings is not None:
                timings.update(timeout_stage="worker_queue", cancelled=False,
                               error_code="DECISION_DEADLINE_EXCEEDED")
            return DLPVerdict.failed(timed_out=True)
        try:
            if self._closed:
                return DLPVerdict.failed()
            try:
                self._start_locked()
            except Exception:
                return DLPVerdict.failed()

            # Start high-resolution budget AFTER worker is ready (consistent with
            # request acceptance semantics in test_policy.json).
            accepted_ns = time.perf_counter_ns()
            remaining_s = max(0.0, deadline - time.monotonic())
            if remaining_s <= 0:
                if timings is not None:
                    timings.update(
                        timeout_stage="worker_dispatch",
                        cancelled=False,
                        error_code="DECISION_DEADLINE_EXCEEDED",
                    )
                return DLPVerdict.failed(timed_out=True)
            due_ns = accepted_ns + int(remaining_s * 1_000_000_000)

            shm = None
            last_stage = "worker_ipc"
            injection_offset_ms: float | None = None
            try:
                if len(data) >= _SHM_THRESHOLD:
                    shm = shared_memory.SharedMemory(create=True, size=len(data))
                    shm.buf[:len(data)] = data
                    payload_ref: object = ("shm", shm.name, len(data))
                else:
                    payload_ref = data

                self._parent.send((
                    "inspect",
                    name,
                    payload_ref,
                    remaining_s,
                    source_category,
                    semantic_snapshot_id,
                    password,
                    float(_inject_delay_ms),
                ))

                while True:
                    left_ns = due_ns - time.perf_counter_ns()
                    if left_ns <= 0:
                        if self._parent.poll(0):
                            msg = self._parent.recv()
                            if isinstance(msg, tuple) and msg[0] == "result":
                                # Result already missed the deadline; enforce fail-closed timeout.
                                break
                        break
                    # Avoid 15.6 ms Windows tick rounding when budget is tight.
                    if left_ns < 200_000_000:
                        if self._parent.poll(0):
                            msg = self._parent.recv()
                        else:
                            time.sleep(min(0.001, left_ns / 1_000_000_000))
                            continue
                    else:
                        if not self._parent.poll(min(0.05, left_ns / 1_000_000_000)):
                            continue
                        msg = self._parent.recv()

                    if isinstance(msg, tuple) and msg[0] == "stage":
                        _, last_stage, w_acc, w_ent = msg
                        injection_offset_ms = round((w_ent - accepted_ns) / 1_000_000, 4)
                        if injection_offset_ms < 0:
                            injection_offset_ms = round((w_ent - w_acc) / 1_000_000, 4)
                        continue
                    if isinstance(msg, tuple) and msg[0] == "result":
                        _, verdict, worker_timings, peak_bytes = msg
                        elapsed_ms = round((time.perf_counter_ns() - accepted_ns) / 1_000_000, 3)
                        if timings is not None:
                            timings.update(worker_timings)
                            timings.setdefault("cancelled", False)
                            timings.setdefault("timeout_stage", None)
                            if peak_bytes is not None:
                                timings["peak_memory_bytes"] = peak_bytes
                            if injection_offset_ms is not None:
                                timings["injection_offset_ms"] = injection_offset_ms
                            timings["worker_elapsed_ms"] = elapsed_ms
                            if verdict.inspection_failure:
                                timings.setdefault("error_code", verdict.inspection_failure)
                        if time.perf_counter_ns() > due_ns:
                            break
                        return verdict
                    # Unexpected protocol frame -> fail closed and recycle worker.
                    cleanup = self._teardown_locked(cancel=True)
                    if timings is not None:
                        timings.update(cleanup)
                        timings["error_code"] = "INSPECTION_FAILED"
                    return DLPVerdict.failed()

                # Deadline exceeded: hard-cancel worker and reclaim OS resources.
                timeout_decision_ns = time.perf_counter_ns()
                cleanup = self._teardown_locked(cancel=True)
                elapsed_ms = round((timeout_decision_ns - accepted_ns) / 1_000_000, 3)
                cleanup_ms = round((time.perf_counter_ns() - accepted_ns) / 1_000_000, 3)
                if timings is not None:
                    timings.update(cleanup)
                    timings.update(
                        timeout_stage=last_stage,
                        error_code="DECISION_DEADLINE_EXCEEDED",
                        worker_elapsed_ms=elapsed_ms,
                        elapsed_including_cleanup_ms=cleanup_ms,
                    )
                    if injection_offset_ms is not None:
                        timings["injection_offset_ms"] = injection_offset_ms
                return DLPVerdict.failed(timed_out=True)
            except (EOFError, OSError, BrokenPipeError):
                cleanup = self._teardown_locked(cancel=True)
                if timings is not None:
                    timings.update(cleanup)
                    timings["error_code"] = "INSPECTION_FAILED"
                return DLPVerdict.failed()
            finally:
                if shm is not None:
                    try:
                        shm.close()
                    except Exception:
                        pass
                    try:
                        shm.unlink()
                    except Exception:
                        pass
        finally:
            self._lock.release()


def _cleanup_active_workers() -> None:
    for inspector in list(_ACTIVE_WORKERS):
        try:
            inspector.close()
        except Exception:
            pass


atexit.register(_cleanup_active_workers)
