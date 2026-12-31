"""Fixed-binary Claude Code guard and resident process discovery.

The print-mode lab still holds stdin until its own child is attached. The
resident supervisor instead discovers arbitrary same-user npm CLI processes;
its readiness applies only from the reported attach time, never retroactively.
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Mapping, Sequence

from ..protect.claude_policy import create_claude_engine as _engine
from . import desktop_service as common
from . import hub
from .claude_adapt import capability_for_hooks, read_report, required_cases, verified_rows
from .policy_sources import LOCAL_HOOK_BOUNDARY, policy_sources


ROOT = Path(__file__).resolve().parents[3]
ARTIFACTS_DIR = ROOT / "artifacts"
PIN_FILE = ROOT / "deploy" / "claude-guard-lab" / "2.1.317.json"
SOURCE = ROOT / "native" / "guard" / "claude_guard.c"
STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "TranspectTrace" / "claude-guard-lab"
RESIDENT_STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "TranspectTrace" / "claude-guard"
LOCAL_PIN_DIR = RESIDENT_STATE_DIR / "pins"
SUPERVISOR_MUTEX = hub.SERVICE_MUTEXES["claude"]
SUPERVISOR_STOP = hub.SERVICE_STOP_EVENTS["claude"]
RESIDENT_STATE_SCHEMA = "transpect.claude-guard.state/1.0"
PIN_SCHEMA = "transpect.claude-guard-lab.pin/1.0"
BUILD_SCHEMA = "transpect.claude-guard-lab.build/1.0"
ACCEPTANCE_SUITE_VERSION = "claude-2.1.317-full/5"
# One ordered specification for both the fixed-pin runner and resident verifier.
ACCEPTANCE_FULL = (
    *(("scripts/probe_claude_inprocess_lab.py", ("--case", name))
      for name in ("short_bearer_allow", "long_bearer_allow", "long_bearer_deny",
                   "short_key_allow", "long_key_allow", "long_key_deny")),
    ("scripts/probe_claude_pii_scenarios.py", ("--case", "pii_deny")),
    *(("scripts/probe_claude_multiturn.py", ("--test", name, "--deny-mode", "returnfail"))
      for name in ("abi_session", "scenario4_tool_result", "scenario4_block_continue",
                   "scenario5_base64", "realistic_benign_allow", "anthropic_prefix_allow")),
    ("scripts/probe_claude_gzip_exact.py", ()),
    *(("-m", ("pytest", "-q", f"tests/{name}.py"))
      for name in ("test_claude_redact", "test_content_dlp_core", "test_claude_accept_pin")),
)
ACCEPTANCE_FULL_CASES = len(ACCEPTANCE_FULL)
MAX_PROMPT_BYTES = 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
HOOK_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")


VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-.+][0-9A-Za-z]+)?\Z")


def pin_directory(root: Path = ROOT) -> Path:
    """Repository baseline pins live here."""
    return Path(root) / "deploy" / "claude-guard-lab"


def installed_claude() -> Path:
    """The npm native executable studied for this lab, never a shim or app copy."""
    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise RuntimeError("APPDATA is unavailable")
    return (Path(appdata) / "npm" / "node_modules" / "@anthropic-ai" /
            "claude-code" / "bin" / "claude.exe")


def load_pin(path: Path | None = None) -> dict:
    if path is None:
        path = Path(os.environ.get("TTRACE_PIN", PIN_FILE))
    path = Path(path)
    try:
        pin = read_report(path.read_text(encoding="utf-8"))
        binary = pin["binary"]
        hooks = pin["hooks"]
        capability_for_hooks(hooks)
        valid = (pin["schema"] == PIN_SCHEMA
                 and bool(VERSION.fullmatch(pin.get("claude_code_version", "")))
                 and binary["name"] == "claude.exe"
                 and bool(SHA256.fullmatch(binary["sha256"]))
                 and isinstance(hooks, dict) and bool(hooks)
                 and not ("accepted" in pin and "auto_adapted" in pin))
        for name, hook in hooks.items():
            prefix = bytes.fromhex(hook["prefix_hex"])
            valid = (valid and bool(HOOK_NAME.fullmatch(name))
                     and int(hook["rva"], 16) > 0 and len(prefix) >= 8)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        valid = False
    if not valid:
        raise ValueError(f"invalid Claude lab pin: {path}")
    return {**pin, "_path": path, "_sha256": _core_hash(pin)}


def _core_hash(pin: dict) -> str:
    core = {key: value for key, value in pin.items()
            if key not in ("accepted", "auto_adapted", "_path", "_sha256")}
    core_bytes = json.dumps(core, sort_keys=True, ensure_ascii=False,
                            separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(core_bytes).hexdigest()


def auto_adapt_source_hashes(root: Path = ROOT) -> dict[str, str]:
    """Bind an auto-adapted local pin to the Native DLL, policy runtime and probes."""
    root = Path(root)
    paths = [
        *_sources(root),
        *policy_sources(root, "claude"),
        root / "scripts" / "probe_claude_inprocess_lab.py",
        root / "scripts" / "probe_claude_pii_scenarios.py",
        root / "scripts" / "probe_claude_multiturn.py",
        root / "scripts" / "probe_claude_gzip_exact.py",
        root / "scripts" / "probe_claude_dual_layer.py",
    ]
    return {path.relative_to(root).as_posix(): common.normalized_sha256(path)
            for path in paths}


def _artifact(name: object, suffix: str) -> bool:
    return (isinstance(name, str) and name.endswith(suffix)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) is not None)


def _dll_path(root: Path, version: str, name: str) -> Path:
    return root / "build" / "claude-guard-lab" / version / name


def verified_dll_matches(pin: dict, dll: Path) -> bool:
    stamp = pin.get("auto_adapted", pin.get("accepted"))
    try:
        return (isinstance(stamp, dict) and _artifact(stamp.get("dll"), ".dll")
                and stamp["dll"] == dll.name and not dll.is_symlink() and dll.is_file()
                and common.file_sha256(dll) == stamp.get("dll_sha256"))
    except OSError:
        return False


def auto_adapted_pin_valid(pin: dict, *, root: Path = ROOT,
                           evidence_dir: Path | None = None) -> bool:
    """Recheck the exact capability, tested artifacts and all individual verdicts."""
    from .claude_adapt import AUTO_ADAPT_SCHEMA, AUTO_ADAPT_SUITE_VERSION

    try:
        stamp = pin["auto_adapted"]
        if not isinstance(stamp, dict) or "accepted" in pin:
            return False
        capability = capability_for_hooks(pin["hooks"])
        names = [name for name, _, _ in required_cases(capability)]
        if (stamp.get("schema") != AUTO_ADAPT_SCHEMA
                or stamp.get("suite_version") != AUTO_ADAPT_SUITE_VERSION
                or stamp.get("capability") != capability or stamp.get("cases") != names
                or any(type(stamp.get(k)) is not int or stamp[k] != n
                       for k, n in (("passed", len(names)), ("failed", 0), ("skipped", 0)))
                or not VERSION.fullmatch(pin["claude_code_version"])
                or not SHA256.fullmatch(pin["binary"]["sha256"])
                or stamp.get("binary_sha256") != pin["binary"]["sha256"]
                or stamp.get("pin_core_sha256") != pin["_sha256"]
                or pin["_sha256"] != _core_hash(pin)
                or not _artifact(stamp.get("evidence"), ".jsonl")
                or not _artifact(stamp.get("dll"), ".dll")):
            return False
        base = evidence_dir or (Path(pin["_path"]).parent / "evidence")
        path = Path(base) / stamp["evidence"]
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            return False
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != stamp.get("evidence_sha256"):
            return False
        rows = [read_report(line) for line in data.decode("utf-8").splitlines()]
        dll = _dll_path(root, pin["claude_code_version"], stamp["dll"])
        identity = {k: stamp[k] for k in ("binary_sha256", "pin_core_sha256", "dll_sha256")}
        return (verified_rows(rows, capability, identity) and verified_dll_matches(pin, dll)
                and stamp.get("sources") == auto_adapt_source_hashes(root))
    except (KeyError, TypeError, ValueError, OSError, AttributeError, RecursionError):
        return False


def pin_is_verified(pin: dict, *, root: Path = ROOT,
                    evidence_dir: Path | None = None) -> bool:
    return (accepted_pin_valid(pin, root=root)
            or auto_adapted_pin_valid(pin, root=root, evidence_dir=evidence_dir))


def load_all_pins(*, directory: Path | None = None,
                  local_directory: Path | None = None,
                  root: Path = ROOT) -> list[dict]:
    """Load all structurally valid pins from local auto-adapted and repo directories."""
    pins: list[dict] = []
    seen_paths: set[Path] = set()
    for folder in (local_directory or LOCAL_PIN_DIR, directory or pin_directory(root)):
        folder = Path(folder)
        if not folder.is_dir():
            continue
        for path in sorted(folder.glob("*.json")):
            resolved = path.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            try:
                pins.append(load_pin(path))
            except (OSError, ValueError):
                continue
    return pins


def acceptance_checks(script: str, args: Sequence[str], report: dict) -> dict:
    """Reduce a fixed-suite probe to the checks replayed at pin load time."""
    from .claude_adapt import _probe_checks

    if not isinstance(report, dict) or (script, tuple(args)) not in ACCEPTANCE_FULL:
        raise ValueError("unknown fixed-pin case")
    if script == "-m":
        if (report.get("test_file") != args[-1] or type(report.get("passed")) is not int
                or report["passed"] < 1 or type(report.get("skipped")) is not int
                or report["skipped"] != 0):
            raise ValueError("pytest did not complete the requested file")
        return {"test_file": args[-1], "passed": report["passed"], "skipped": 0}
    name = args[1] if args else "gzip_exact"
    if name in ("realistic_benign_allow", "anthropic_prefix_allow"):
        # The benign marker has no secrecy requirement. Check the actual POST route.
        path = "/anthropic/v1/messages" if name == "anthropic_prefix_allow" else "/v1/messages"
        bodies = report.get("sink_bodies")
        if (report.get("result") != "PASS" or report.get("test") != name
                or any(k in report for k in ("skipped", "error", "failed", "stage"))
                or report.get("mode") == "legacy_skipped" or report.get("decisions") != ["allow"]
                or type(report.get("post_count")) is not int or report["post_count"] != 1
                or not isinstance(bodies, list) or len(bodies) != 1 or not isinstance(bodies[0], dict)):
            raise ValueError("unexpected benign probe result")
        request = bodies[0].get("request_line")
        if not isinstance(request, str) or not re.match(rf"POST {path}(?:[? ]|$)", request):
            raise ValueError("wrong benign probe endpoint")
        return {"test": name, "result": "PASS", "decisions": ["allow"], "post_count": 1,
                "sink_bodies": [{"request_line": f"POST {path}"}]}
    return _probe_checks(name, report)


def accepted_pin_valid(pin: dict, *, root: Path = ROOT) -> bool:
    """Recheck the exact full suite, candidate, policy sources, live artifacts and DLL."""
    try:
        accepted = pin["accepted"]
        if (not isinstance(accepted, dict) or "auto_adapted" in pin
                or accepted.get("schema") != "transpect.claude-guard-lab.accepted/2.0"
                or accepted.get("suite") != "full"
                or accepted.get("suite_version") != ACCEPTANCE_SUITE_VERSION
                or any(type(accepted.get(k)) is not int or accepted[k] != n
                       for k, n in (("passed", ACCEPTANCE_FULL_CASES), ("failed", 0), ("skipped", 0)))
                or not VERSION.fullmatch(pin["claude_code_version"])
                or not SHA256.fullmatch(pin["binary"]["sha256"])
                or accepted.get("binary_sha256") != pin["binary"]["sha256"]
                or accepted.get("pin_core_sha256") != pin["_sha256"]
                or pin["_sha256"] != _core_hash(pin)
                or not _artifact(accepted.get("evidence"), ".jsonl")
                or not _artifact(accepted.get("dll"), ".dll")):
            return False
        base = root / "runs" / "accept"
        evidence_path = base / accepted["evidence"]
        if (evidence_path.is_symlink() or not evidence_path.is_file()
                or evidence_path.stat().st_size > 1024 * 1024):
            return False
        data = evidence_path.read_bytes()
        if hashlib.sha256(data).hexdigest() != accepted.get("evidence_sha256"):
            return False
        rows = [read_report(line) for line in data.decode("utf-8").splitlines()]
        if len(rows) != ACCEPTANCE_FULL_CASES:
            return False
        for row, (script, args) in zip(rows, ACCEPTANCE_FULL):
            if (set(row) != {"script", "args", "result", "exit", "started", "stdout_sha256",
                             "stderr_sha256", "evidence", "extra_env"}
                    or row["script"] != script or row["args"] != list(args)
                    or row["result"] != "PASS" or row["extra_env"] != []
                    or type(row["exit"]) is not int or row["exit"] != 0
                    or not isinstance(row["started"], str) or not row["started"]
                    or not SHA256.fullmatch(row["stdout_sha256"])
                    or not SHA256.fullmatch(row["stderr_sha256"])
                    or acceptance_checks(script, args, row["evidence"]) != row["evidence"]):
                return False
        artifacts = accepted.get("live_artifacts")
        if not isinstance(artifacts, dict) or not artifacts:
            return False
        live = (accepted.get("live_evidence"), accepted.get("live_evidence_sha256"))
        for name, digest in (live, *artifacts.items()):
            if (not isinstance(name, str) or ntpath.basename(name) != name
                    or not isinstance(digest, str) or not SHA256.fullmatch(digest)):
                return False
            path = base / name
            if path.is_symlink() or not path.is_file() or common.file_sha256(path) != digest:
                return False
        dll = _dll_path(root, pin["claude_code_version"], accepted["dll"])
        return (verified_dll_matches(pin, dll)
                and accepted.get("sources") == acceptance_source_hashes(root))
    except (KeyError, TypeError, ValueError, OSError, AttributeError, RecursionError):
        return False


def pin_for_binary(sha256: str, directory: Path | None = None,
                   *, local_directory: Path | None = None,
                   root: Path = ROOT) -> dict | None:
    """First verified pin (accepted or auto-adapted) whose binary SHA-256 matches."""
    folders = (local_directory or LOCAL_PIN_DIR, directory or pin_directory(root))
    for folder in folders:
        folder = Path(folder)
        if not folder.is_dir():
            continue
        for path in sorted(folder.glob("*.json")):
            try:
                pin = load_pin(path)
            except (OSError, ValueError):
                continue
            if pin["binary"]["sha256"] == sha256 and pin_is_verified(
                    pin, root=root, evidence_dir=folder / "evidence"):
                return pin
    return None


def check_binary(pin: dict, binary: Path) -> None:
    binary = Path(binary)
    if binary.name.lower() != pin["binary"]["name"]:
        raise ValueError("target is not claude.exe")
    if common.file_sha256(binary) != pin["binary"]["sha256"]:
        raise ValueError(
            f"Claude binary SHA-256 differs from pin {pin['claude_code_version']}")
    for name, hook in pin["hooks"].items():
        prefix = bytes.fromhex(hook["prefix_hex"])
        if common.pe_read(binary, int(hook["rva"], 16), len(prefix)) != prefix:
            raise ValueError(f"Claude {name} hook bytes differ from the pin")


def _defines(pin: dict) -> list[str]:
    defines = [f'-DTTRACE_EXPECTED_HASH="{pin["binary"]["sha256"]}"']
    for name, hook in sorted(pin["hooks"].items()):
        key = name.upper()
        prefix = bytes.fromhex(hook["prefix_hex"])
        defines.extend((f"-D{key}_RVA={hook['rva']}",
                        f"-D{key}_PREFIX_BYTES={{" +
                        ",".join(f"0x{byte:02x}" for byte in prefix) + "}"))
    return defines


def _sources(root: Path) -> list[Path]:
    native = root / "native" / "guard"
    third = native / "third_party"
    return [native / "claude_guard.c", native / "upload_wait.h", *sorted(path for path in third.rglob("*")
            if path.is_file() and path.suffix in (".c", ".h"))]


def acceptance_source_hashes(root: Path = ROOT) -> dict[str, str]:
    """Bind an approval to both the injected DLL and the local policy runtime."""
    paths = [*_sources(root),
             *policy_sources(root, "claude"),
             root / "scripts" / "accept_pin.py",
             root / "scripts" / "claude_guard.py",
             *(root / name for name in dict.fromkeys(
                 args[-1] if script == "-m" else script for script, args in ACCEPTANCE_FULL)),
             root / "scripts" / "probe_claude_tui_origin.py",
             root / "scripts" / "run_claude_tui_local.py",
             root / "scripts" / "verify_claude_tui_local.py",
             root / "scripts" / "prep_dlp_workspace.py",
             root / "pyproject.toml", root / "uv.lock"]
    return {path.relative_to(root).as_posix(): common.normalized_sha256(path)
            for path in paths}


def ensure_dll(pin: dict, binary: Path, *, root: Path = ROOT) -> Path:
    """Build a new immutable DLL name when the pin or source bytes change."""
    check_binary(pin, binary)
    sources = _sources(root)
    if not sources[0].is_file():
        raise FileNotFoundError(f"native hook implementation is absent: {sources[0]}")
    digests = {path.relative_to(root).as_posix(): common.normalized_sha256(path)
               for path in sources}
    key_material = json.dumps({"pin": pin["_sha256"], "sources": digests,
                               "defines": _defines(pin)}, sort_keys=True)
    key = hashlib.sha256(key_material.encode()).hexdigest()[:12]
    directory = root / "build" / "claude-guard-lab" / pin["claude_code_version"]
    dll = directory / f"ttrace-guard-claude-{key}.dll"
    manifest_path = dll.with_suffix(".json")
    if dll.is_file() and manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (manifest.get("dll_sha256") == common.file_sha256(dll)
                and manifest.get("sources") == digests
                and manifest.get("pin_sha256") == pin["_sha256"]):
            return dll
    directory.mkdir(parents=True, exist_ok=True)
    temporary = directory / f"build-{os.getpid()}-{key}.dll"
    compiled = ["native/guard/claude_guard.c",
                "native/guard/third_party/minhook/src/buffer.c",
                "native/guard/third_party/minhook/src/hook.c",
                "native/guard/third_party/minhook/src/trampoline.c",
                "native/guard/third_party/minhook/src/hde/hde64.c",
                "native/guard/third_party/miniz/miniz.c",
                "native/guard/third_party/miniz/miniz_tdef.c",
                "native/guard/third_party/miniz/miniz_tinfl.c",
                "native/guard/third_party/miniz/miniz_zip.c"]
    try:
        subprocess.run([sys.executable, "-m", "ziglang", "cc", "-target",
                        "x86_64-windows-gnu", "-O2", "-shared", "-DJSMN_PARENT_LINKS",
                        "-DMINIZ_NO_STDIO", "-DMINIZ_NO_TIME",
                        "-DMINIZ_NO_ARCHIVE_APIS", "-DMINIZ_NO_ARCHIVE_WRITING_APIS",
                        *_defines(pin), *compiled, "-lbcrypt", "-o", str(temporary)],
                       cwd=root, check=True)
        os.replace(temporary, dll)
    finally:
        temporary.unlink(missing_ok=True)
    manifest = {"schema": BUILD_SCHEMA, "pin_sha256": pin["_sha256"],
                "binary_sha256": pin["binary"]["sha256"], "sources": digests,
                "dll": dll.name, "dll_sha256": common.file_sha256(dll)}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return dll


def run_print(prompt: bytes, *, binary: Path | None = None, pin_path: Path | None = None,
              state_dir: Path = STATE_DIR,
              child_env: Mapping[str, str] | None = None,
              child_cwd: Path | None = None,
              child_args: Sequence[str] = (), child_stdout=None,
              child_stderr=None) -> int:
    """Launch one pinned print-mode child and release stdin only after ready."""
    from .desktop_service import Lease, current_user_sid, process_details, resident_guard_dlls
    from .native import inject, wait_ready
    from .pipe import PipeServer

    if not prompt or len(prompt) > MAX_PROMPT_BYTES:
        raise ValueError("prompt must contain 1 to 1048576 bytes")
    pin = load_pin(pin_path)
    binary = Path(binary or installed_claude()).resolve(strict=True)
    dll = ensure_dll(pin, binary)
    run_dir = Path(state_dir) / "runs" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-{time.time_ns()}"
    run_dir.mkdir(parents=True, exist_ok=False)
    engine = _engine(run_dir)
    environment = dict(os.environ if child_env is None else child_env)
    # The pinned writer experiment covers identity-encoded JSON and model
    # traffic only. Keep that shape stable for both isolated and manual runs.
    environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    environment["CLAUDE_CODE_GZIP_REQUEST_BODIES"] = "0"
    child = subprocess.Popen([str(binary), "-p", "--max-turns", "1",
                              "--no-session-persistence", *child_args],
                             stdin=subprocess.PIPE, stdout=child_stdout,
                             stderr=child_stderr,
                             env=environment, cwd=child_cwd)
    pipe = lease = None
    released = False
    try:
        details = None
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and child.poll() is None:
            details = process_details(child.pid)
            if details is not None:
                break
            time.sleep(0.05)
        if details is None or child.poll() is not None:
            raise RuntimeError("Claude exited before its identity was established")
        if Path(details["image_path"]).resolve() != binary:
            raise RuntimeError("launched Claude image changed")
        if details["user_sid"] != current_user_sid():
            raise RuntimeError("Claude is running under a different user")
        check_binary(pin, Path(details["image_path"]))
        if resident_guard_dlls(child.pid):
            raise RuntimeError("Claude process already has a guard DLL")
        birth = details["creation_filetime"]
        identity = {"pid": child.pid, "creation_filetime": birth,
                    "guard_session_id": f"{child.pid}-{birth}",
                    "baseline": {"path": details["image_path"]}}
        policy_engine = common._DecisionLog(engine, {}, lambda *_args: None)
        pipe = PipeServer(child.pid, policy_engine, run_dir / "native-audit.jsonl",
                          client_sid=details["user_sid"])
        pipe.start()
        lease = Lease(child.pid, birth)
        lease.acquire()
        inject(child.pid, dll, identity,
               identity_resolver=lambda _pid: dict(identity))
        if not wait_ready(identity, 15):
            raise RuntimeError("Claude native hook did not become ready")
        if child.poll() is not None:
            raise RuntimeError("Claude exited before its prompt was released")
        assert child.stdin is not None
        child.stdin.write(prompt)
        child.stdin.close()
        released = True
        exit_code = child.wait()
        decisions = [row for row in pipe.records
                     if row.get("route_event") == "model.request"]
        allowed = sum(row.get("decision") == "allow" for row in decisions)
        denied = len(decisions) - allowed
        print(f"[Claude DLP lab] requests={len(decisions)} allow={allowed} "
              f"deny={denied} audit={run_dir}", file=sys.stderr, flush=True)
        # A successful CLI without any pipe decision is not evidence that the
        # child's model traffic passed the guard.
        return 2 if exit_code == 0 and not decisions else exit_code
    except BaseException:
        # An interrupted controller must not leave its owned child sending
        # additional requests after the local lease and pipe are gone.
        if child.poll() is None:
            child.kill()
        raise
    finally:
        if not released and child.poll() is None:
            child.kill()  # no prompt is released when attach fails
        child.wait(timeout=5)
        if lease is not None:
            lease.release(controlled=False)
        if pipe is not None:
            pipe.close()


# --------------------------------------------------------------------------
# Resident guard. A ready native hook is deliberately not full-coverage proof.
# --------------------------------------------------------------------------


def _not_accepted() -> tuple[bool, str]:
    return False, ("2.1.317 currently has one accepted HTTPS Messages path; "
                   "all model routes and session-preserving denial are unverified")


def _model_path_accepted(pin: dict | None = None, *,
                         local_directory: Path | None = None,
                         root: Path = ROOT) -> tuple[bool, str]:
    """Coverage gate for resident attach: accepts formal or auto-adapted pins."""
    evidence_dir = (Path(local_directory) / "evidence") if local_directory else None
    try:
        candidate = pin
        if candidate is None:
            try:
                binary = installed_claude()
                if binary.is_file():
                    candidate = pin_for_binary(
                        common.file_sha256(binary),
                        local_directory=local_directory,
                        root=root,
                    )
            except (OSError, RuntimeError):
                candidate = None
        if candidate is None:
            candidate = load_pin()
        if accepted_pin_valid(candidate, root=root):
            return True, f"固定版 {candidate['claude_code_version']} Messages 路径已验收；其他提供商尚未验收"
        if auto_adapted_pin_valid(candidate, root=root, evidence_dir=evidence_dir):
            stamp = candidate["auto_adapted"]
            return True, (f"自动适配版 {candidate['claude_code_version']} 已通过本地零外发隔离自验"
                          f"（{stamp.get('tier', '?')}/{stamp.get('method', '?')}）")
        if os.environ.get("TTRACE_CLAUDE_LIVE_TEST") == "1":
            return True, "实机证据采集模式（TTRACE_CLAUDE_LIVE_TEST=1，未正式验收）"
        return False, "当前 pin、源码或 DLL 未通过验收或自动自验"
    except (OSError, ValueError):
        return False, "无法核对当前 pin 的验收印章"


def _same_path(left: str | Path, right: str | Path) -> bool:
    return ntpath.normcase(ntpath.normpath(str(left))) == ntpath.normcase(ntpath.normpath(str(right)))


@dataclass
class ClaudeProcessStatus:
    pid: int
    creation_filetime: int
    image_path: str
    state: str = "DISCOVERED"
    detail: str = ""
    mode: str = ""
    attach_ms: float | None = None
    attached_at: str = ""
    requests: int = 0
    allowed: int = 0
    denied: int = 0
    tools_allowed: int = 0
    tools_denied: int = 0
    last_decision: str = ""
    seen_at: float = field(default_factory=time.time)
    version: str = ""
    binary_sha256: str = ""
    model_verified: bool = False
    dual_layer_verified: bool = False
    experimental: bool = False


class _Exited(Exception):
    pass


class _Incompatible(Exception):
    pass


class ClaudeController(threading.Thread):
    """One controller/lease for one process generation."""

    def __init__(self, details: dict, dll: Path, engine, run_dir: Path,
                 status: ClaudeProcessStatus, log: Callable[[str], None]):
        super().__init__(name=f"claude-guard-{details['pid']}", daemon=True)
        self.details, self.dll, self.engine = details, Path(dll), engine
        self.run_dir, self.status, self.log = Path(run_dir), status, log
        self.stop_requested = threading.Event()
        self.finished = threading.Event()
        self.controlled_stop = True

    def _decision(self, request, decision, rules, elapsed_ms):
        status = self.status
        status.requests += 1
        allowed = decision.decision == "allow"
        status.allowed += allowed
        status.denied += not allowed
        status.last_decision = datetime.now().strftime("%H:%M:%S")
        what = "放行" if allowed else "拒绝"
        reason = "" if allowed else f"  {', '.join(rules) or decision.reason}"
        size = len(request.payload_utf8.encode("utf-8", "surrogatepass")) / 1024
        self.log(f"[Claude {status.pid}] {what} {request.protocol} {size:.0f} KB "
                 f"{elapsed_ms:.0f} ms{reason}")

    def _tool(self, row: dict) -> None:
        if not common.record_tool_decision(self.status, row):
            self.log(f"[Claude {self.status.pid}] 拒绝工具进程：{row['reason']}")

    def run(self) -> None:
        from .desktop_service import Lease, _DecisionLog, _kernel, resident_guard_dlls
        from .native import inject, wait_ready
        from .pipe import PipeServer

        pid, birth = self.details["pid"], self.details["creation_filetime"]
        status, began = self.status, time.monotonic()
        identity = {"pid": pid, "creation_filetime": birth,
                    "guard_session_id": f"{pid}-{birth}",
                    "baseline": {"path": self.details["image_path"]}}
        lease = Lease(pid, birth)
        pipe = None
        controlled = True
        kernel = _kernel()
        process = kernel.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE

        def alive() -> bool:
            return bool(process) and kernel.WaitForSingleObject(process, 0) == 258

        try:
            if not alive():
                raise _Exited()
            status.state = "ATTACHING"
            engine = _DecisionLog(self.engine, {}, self._decision, self._tool)
            pipe = PipeServer(pid, engine, self.run_dir / f"native-audit-{pid}-{birth}.jsonl",
                              client_sid=self.details["user_sid"])
            pipe.start()
            lease.acquire()
            for attempt in range(3):
                try:
                    resident = resident_guard_dlls(pid)
                    if not resident:
                        inject(pid, self.dll, identity,
                               identity_resolver=lambda _pid: dict(identity))
                        if not wait_ready(identity, 15):
                            raise RuntimeError("Claude native hook did not become ready")
                        status.mode = "injected"
                    elif resident == [self.dll.name]:
                        lease.resume()
                        if not wait_ready(identity, 2):
                            raise RuntimeError("resident Claude hook is not ready")
                        status.mode = "reconnected"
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
            status.attach_ms = (time.monotonic() - began) * 1000
            status.attached_at = datetime.now().isoformat(timespec="seconds")
            status.state = "HOOK_READY_LIMITED"
            status.detail = "仅已验证的 Messages HTTPS 路径；完整模型与工具出口尚未验收"
            self.log(f"[Claude {pid}] Hook 已接入（{status.mode}, {status.attach_ms:.0f} ms）；"
                     "等待完整覆盖验收")
            while not self.stop_requested.wait(0.25):
                if kernel.WaitForSingleObject(process, 0) == 0:
                    status.state, status.detail = "EXITED", "Claude 进程已退出"
                    break
                if not any(worker.is_alive() for worker in pipe.threads):
                    raise RuntimeError("all local policy pipe workers stopped")
        except _Exited:
            status.state, status.detail = "EXITED", "进程在接入完成前已退出"
        except _Incompatible:
            controlled = False
            status.state, status.detail = "FAILED", "进程内已有另一版本 Guard DLL"
        except Exception as error:
            controlled = False
            status.state = "FAILED"
            status.detail = f"{type(error).__name__}: {error}"
            self.log(f"[Claude {pid}] 接入失败：{status.detail}")
        finally:
            was_ready = status.state in ("HOOK_READY_LIMITED", "PROTECTED")
            allow_direct = controlled and self.controlled_stop and status.state != "FAILED"
            if was_ready and allow_direct and alive() and not lease._stop_event(True):
                allow_direct = False
                status.state, status.detail = "FAILED_CLOSED", "Native stop event 不可用，保持拒绝"
            try:
                lease.release(controlled=allow_direct)
                if was_ready and status.state != "FAILED_CLOSED":
                    if allow_direct:
                        status.state, status.detail = "STOPPED", "防护已主动停止，Native Hook 直连放行"
                    else:
                        status.state, status.detail = "FAILED_CLOSED", "控制器异常退出，Native Hook 拒绝请求"
            except Exception as error:
                lease._stop_event(False)
                status.state, status.detail = "FAILED_CLOSED", f"租约释放失败：{type(error).__name__}"
            finally:
                if process:
                    kernel.CloseHandle(process)
                try:
                    if pipe is not None:
                        pipe.close()
                finally:
                    self.finished.set()


def _is_own_descendant(pid: int, parent_map: Mapping[int, int],
                       own_pid: int | None = None) -> bool:
    """Return True if ``pid`` is this supervisor or one of its descendant processes."""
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


def _dual_verified(pin: dict | None) -> bool:
    """Only a verified auto suite includes the independent dual-layer probe."""
    stamp = pin.get("auto_adapted") if pin else None
    return isinstance(stamp, dict) and stamp.get("capability") == "dual_layer"


class ClaudeSupervisor:
    """Watch the npm Claude CLI and auto-adapt unknown versions via isolated self-verification."""

    def __init__(self, *, state_dir: Path | None = None,
                 pin_path: Path = PIN_FILE, artifacts_dir: Path | None = None,
                 poll_seconds: float = 0.25,
                 log: Callable[[str], None] = print,
                 coverage_check: Callable[[], tuple[bool, str]] | None = None,
                 boundary_check: Callable[[], tuple[bool, str]] | None = None,
                 auto_adapt: bool | None = None):
        self.state_dir = Path(RESIDENT_STATE_DIR if state_dir is None else state_dir)
        self.pin_path = Path(pin_path)
        self.local_pin_dir = self.state_dir / "pins"
        self.adapt_cache_dir = self.state_dir / "adapt-cache"
        self.poll, self.log = poll_seconds, log
        self.auto_adapt = (
            os.environ.get("TTRACE_CLAUDE_AUTO_ADAPT", "1") != "0"
            if auto_adapt is None else bool(auto_adapt)
        )
        self._uses_default_coverage = coverage_check is None
        self.experimental = os.environ.get("TTRACE_CLAUDE_LIVE_TEST") == "1"
        allow_attach = os.environ.get("TTRACE_CLAUDE_ALLOW_ATTACH") == "1" or self.auto_adapt
        self.coverage_check = coverage_check or (
            self._default_coverage_check if allow_attach else _not_accepted)
        self.boundary_check = boundary_check or self._default_boundary_check
        self.pin: dict | None = None
        self.target_path: Path | None = None
        self.dll: Path | None = None
        self._dlls: dict[str, Path] = {}
        self._process_pins: dict[tuple[int, int], dict] = {}
        self._checked_pin: dict | None = None
        self._verified_versions: list[str] = []
        self._installed_sha: str | None = None
        self.stop = threading.Event()
        self.started = datetime.now()
        run_name = self.started.strftime("%Y%m%d-%H%M%S")
        if artifacts_dir is not None:
            self.run_dir = Path(artifacts_dir) / "claude" / run_name
        elif state_dir is None:
            self.run_dir = ARTIFACTS_DIR / "claude" / run_name
        else:
            self.run_dir = self.state_dir / "runs" / run_name
        self.processes: dict[tuple[int, int], ClaudeProcessStatus] = {}
        self.controllers: dict[tuple[int, int], ClaudeController] = {}
        self.hashes = common.ImageHashCache()
        self.kernel = common._kernel()
        self.coverage_ready = self.boundary_ready = False
        self.coverage_reason = self.boundary_reason = "not checked"
        self.dual_layer_ready = False
        self.dual_layer_reason = "not checked"
        self._adapt_lock = threading.RLock()
        self._adapting: dict[str, threading.Thread] = {}
        self._adapt_failed: dict[str, tuple[float, str]] = {}

    def _default_boundary_check(self) -> tuple[bool, str]:
        return LOCAL_HOOK_BOUNDARY

    def _default_coverage_check(self) -> tuple[bool, str]:
        with self._adapt_lock:
            active_pin = self.pin
            adapting_now = bool(self._adapting)
        if active_pin is None or (self._installed_sha is not None
                                  and active_pin["binary"]["sha256"] != self._installed_sha):
            return False, "当前安装文件尚无匹配的验收记录"
        if load_pin(active_pin["_path"]) != active_pin:
            return False, "验收记录已改变，等待重新核验"
        ready, reason = _model_path_accepted(
            active_pin, local_directory=self.local_pin_dir)
        if not ready and adapting_now:
            return False, "正在自动定位并隔离自验当前 Claude 版本…"
        return ready, reason

    def _prepare(self):
        self.pin = load_pin(self.pin_path)
        self.user_sid = common.current_user_sid()
        self.target_path = installed_claude()
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.local_pin_dir.mkdir(parents=True, exist_ok=True)
        self.engine = _engine(self.run_dir, plaintext_archive=True)
        self.dll = None
        self._watch_installed()

    def _start_adapt(self, image_path: Path, sha: str) -> tuple[str, str]:
        """Kick off background auto-adaptation for one binary SHA-256 (single-flight)."""
        with self._adapt_lock:
            if any(worker.is_alive() for worker in self._adapting.values()):
                return "running", f"正在自动适配新版本 (SHA {sha[:12]}…)"
            failed = self._adapt_failed.get(sha)
            if failed is not None:
                failed_at, reason = failed
                if time.monotonic() - failed_at < 120.0:
                    return "failed", reason
                self._adapt_failed.pop(sha, None)

            def _worker() -> None:
                from . import claude_adapt
                try:
                    result = claude_adapt.adapt_claude_binary(
                        image_path,
                        local_pin_dir=self.local_pin_dir,
                        cache_dir=self.adapt_cache_dir,
                        log=self.log,
                    )
                    with self._adapt_lock:
                        if (result.success and result.pin is not None
                                and result.pin["binary"]["sha256"] == sha
                                and pin_is_verified(result.pin)
                                and result.dll_path is not None
                                and verified_dll_matches(result.pin, result.dll_path)):
                            self.pin = result.pin
                            self._dlls[sha] = result.dll_path
                            self.dll = result.dll_path
                            self._adapt_failed.pop(sha, None)
                        else:
                            self._adapt_failed[sha] = (
                                time.monotonic(),
                                result.error or "隔离自验未通过",
                            )
                            self.log(f"[Claude adapt] 自动适配失败 ({sha[:12]}…): {result.error}")
                except Exception as error:
                    msg = f"{type(error).__name__}: {error}"
                    with self._adapt_lock:
                        self._adapt_failed[sha] = (time.monotonic(), msg)
                    self.log(f"[Claude adapt] 自动适配异常 ({sha[:12]}…): {msg}")
                finally:
                    with self._adapt_lock:
                        self._adapting.pop(sha, None)

            thread = threading.Thread(target=_worker, name=f"claude-adapt-{sha[:8]}", daemon=True)
            self._adapting[sha] = thread
            self.log(f"[Claude adapt] 检测到待适配版本 {image_path.name} (SHA {sha[:12]}…)，开始后台自动适配…")
            thread.start()
            return "started", f"正在自动适配新版本 (SHA {sha[:12]}…)"

    def _watch_installed(self) -> None:
        """Proactively pre-adapt ``installed_claude()`` whenever its binary changes."""
        self._installed_sha = ""
        self._verified_versions = []
        if not self.target_path or not self.target_path.is_file():
            return
        try:
            sha = self.hashes.sha256(str(self.target_path))
        except OSError:
            return
        self._installed_sha = sha
        self._verified_versions = sorted({
            p["claude_code_version"] for p in load_all_pins(local_directory=self.local_pin_dir)
            if "auto_adapted" in p and auto_adapted_pin_valid(p)
        })
        verified = pin_for_binary(sha, local_directory=self.local_pin_dir)
        if verified is not None:
            with self._adapt_lock:
                self.pin = verified
                if sha not in self._dlls:
                    try:
                        self._dlls[sha] = ensure_dll(verified, self.target_path)
                        self.dll = self._dlls[sha]
                    except Exception as error:
                        self.log(f"[Claude] 预构建 DLL 失败：{error}")
            return
        if self.auto_adapt:
            try:
                from .claude_adapt import parse_pe
                parse_pe(self.target_path)  # skip partial file while npm is mid-write
            except (OSError, ValueError):
                return
            self._start_adapt(self.target_path, sha)

    def _consider(self, pid: int, details: dict | None = None):
        details = details if details is not None else common.process_details(pid)
        if not details or details["user_sid"] != self.user_sid:
            return
        key = (pid, details["creation_filetime"])
        previous = self.processes.get(key)
        if previous:
            recovered = (previous.state == "UNSUPPORTED_VERSION" and self.pin
                         and previous.binary_sha256 == self.pin["binary"]["sha256"]
                         and self.coverage_ready)
            if key in self.controllers or (previous.state not in ("ATTACH_DISABLED", "ADAPTING")
                                           and not recovered):
                return
        status = previous or ClaudeProcessStatus(pid, key[1], details["image_path"])
        self.processes[key] = status
        if not _same_path(details["image_path"], self.target_path):
            status.state = "OUT_OF_SCOPE"
            status.detail = "非固定 npm CLI 路径（可能是 VS Code 扩展或 Claude Desktop）"
            return
        image_path = Path(details["image_path"])
        try:
            sha = self.hashes.sha256(details["image_path"])
            status.binary_sha256 = sha
            status.experimental = self.experimental
            pin = pin_for_binary(sha, local_directory=self.local_pin_dir)
            if pin is not None:
                with self._adapt_lock:
                    self.pin = pin
                if self._uses_default_coverage:
                    self._refresh_readiness()
            elif self.pin is not None and sha == self.pin["binary"]["sha256"]:
                if (self.auto_adapt and self._uses_default_coverage
                        and not self.coverage_ready and image_path.is_file()):
                    mode, detail = self._start_adapt(image_path, sha)
                    if mode in ("started", "running"):
                        status.state, status.detail = "ADAPTING", detail
                        return
                    status.state, status.detail = "ATTACH_DISABLED", f"自动自验失败：{detail}"
                    return
                pin = self.pin
            else:
                if self.auto_adapt and image_path.is_file():
                    mode, detail = self._start_adapt(image_path, sha)
                    if mode in ("started", "running"):
                        status.state, status.detail = "ADAPTING", detail
                        return
                    status.state, status.detail = "UNSUPPORTED_VERSION", f"自动适配失败：{detail}"
                    return
                status.state, status.detail = "UNSUPPORTED_VERSION", \
                    f"SHA-256 {sha[:12]}… 未验收，未接入，无法确认请求已阻断"
                return
            status.version = pin["claude_code_version"]
            verified = pin_is_verified(pin)
            if not self.coverage_ready or (self._uses_default_coverage and not verified and not self.experimental):
                status.state = "ATTACH_DISABLED"
                status.detail = (f"等待模型路径完整验收："
                                 f"模型={self.coverage_reason}")
                return
            check_binary(pin, image_path)
            dll = self._dlls.get(sha)
            if dll is None or (verified and not verified_dll_matches(pin, dll)):
                dll = ensure_dll(pin, image_path)
            if verified and not verified_dll_matches(pin, dll):
                raise ValueError("DLL 与验收记录不一致")
            self._process_pins[key] = pin
            status.model_verified = verified and not self.experimental
            status.dual_layer_verified = status.model_verified and _dual_verified(pin)
            self._dlls[sha] = dll
            self.dll = dll
        except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
            status.state, status.detail = "FAILED", f"固定版核验或构建失败：{error}"
            return
        status.state = "ATTACHING"
        status.detail = ""
        controller = ClaudeController(details, dll, self.engine, self.run_dir, status, self.log)
        self.controllers[key] = controller
        self.log(f"[Claude {pid}] 发现已验证 npm 版 {pin['claude_code_version']}，正在接入")
        controller.start()

    @staticmethod
    def _checked(checker: Callable[[], tuple[bool, str]], name: str) -> tuple[bool, str]:
        try:
            ready, reason = checker()
            return ready is True, str(reason)
        except Exception as error:
            return False, f"{name} check failed: {type(error).__name__}: {error}"

    def _refresh_readiness(self):
        with self._adapt_lock:
            active = self.pin
            self.coverage_ready, self.coverage_reason = self._checked(self.coverage_check, "coverage")
            self._checked_pin = active
        self.boundary_ready, self.boundary_reason = self._checked(self.boundary_check, "egress")
        model = (self.coverage_ready and not self.experimental and active is not None
                 and (self._uses_default_coverage or pin_is_verified(active)))
        self.dual_layer_ready = model and _dual_verified(active)
        self.dual_layer_reason = ("本版本双层检查已通过隔离自验" if self.dual_layer_ready
                                  else "本版本缺少有效的双层验收记录")
        # A service-wide readiness bit must never promote a different version,
        # an old process generation, or a controller still waiting for attach.
        for key, status in self.processes.items():
            if status.state not in ("HOOK_READY_LIMITED", "PROTECTED"):
                continue
            bound = self._process_pins.get(key)
            previously_verified = status.model_verified
            status.model_verified = bool(
                model and not status.experimental and bound and bound == active
                and key == (status.pid, status.creation_filetime)
                and status.binary_sha256 == bound["binary"]["sha256"]
                and status.version == bound["claude_code_version"])
            status.dual_layer_verified = status.model_verified and self.dual_layer_ready
            full = (status.dual_layer_verified and self.boundary_ready
                    and bool(status.attached_at) and status.pid > 0 and status.creation_filetime > 0)
            controller = self.controllers.get(key)
            lost = ((previously_verified and not status.model_verified)
                    or (status.state == "PROTECTED" and not full))
            if controller and lost and not controller.finished.is_set():
                # An invalidated lease cannot be restored by a later UI refresh.
                controller.controlled_stop = False
                controller.stop_requested.set()
                self.log(f"[Claude {status.pid}] 准入条件失效，已通知控制器停止并拒绝后续发送")
            if not controller or controller.finished.is_set() or controller.stop_requested.is_set():
                full = False
                status.model_verified = status.dual_layer_verified = False
            if status.state not in ("HOOK_READY_LIMITED", "PROTECTED"):
                continue
            target = "PROTECTED" if full else "HOOK_READY_LIMITED"
            if status.state != target:
                status.state = target
                self.log(f"[Claude {status.pid}] 状态变为 {target}")
            status.detail = ("模型、双层检查与工具出口均已验收，仅覆盖接入后的请求" if full else
                             "实验采证模式，尚未正式验收" if status.experimental else
                             "当前进程的版本或验收记录已失效" if not status.model_verified else
                             self.dual_layer_reason if not status.dual_layer_verified else
                             self.boundary_reason if not self.boundary_ready else "等待确认接入时间")

    def state(self) -> dict:
        with self._adapt_lock:
            adapting = sorted(sha[:12] for sha in self._adapting)
            active = self.pin
            current = (active is not None and active == self._checked_pin and (
                self._installed_sha is None or active["binary"]["sha256"] == self._installed_sha))
        # A worker can finish between the health check and this snapshot. Do
        # not transfer the last check to a newly selected binary or stamp.
        rows = [vars(row).copy() for row in self.processes.values()]
        for row in rows:
            if row["state"] in ("HOOK_READY_LIMITED", "PROTECTED") and not current:
                row.update(state="HOOK_READY_LIMITED", model_verified=False,
                           dual_layer_verified=False, detail="等待核对当前版本的验收记录")
        scoped = [row for row in rows if row["state"] not in ("EXITED", "OUT_OF_SCOPE")]
        overall = ("ADAPTING" if adapting or any(row["state"] == "ADAPTING" for row in scoped)
                   else "WATCHING" if not scoped else
                   "READY" if all(row["state"] == "PROTECTED" for row in scoped)
                   and current and self.coverage_ready and self.dual_layer_ready and self.boundary_ready
                   and not self.experimental else "NOT_READY")
        return {"schema": RESIDENT_STATE_SCHEMA, "supervisor_pid": os.getpid(),
                "started_at": self.started.isoformat(timespec="seconds"),
                "updated_at": datetime.now().isoformat(timespec="seconds"),
                "run_dir": str(self.run_dir), "target_path": str(self.target_path or ""),
                "target_version": active["claude_code_version"] if active and (
                    self._installed_sha is None or active["binary"]["sha256"] == self._installed_sha
                ) else "unknown",
                "adapted_versions": self._verified_versions.copy(),
                "adapting": adapting,
                "overall": overall,
                "experimental": self.experimental,
                "coverage": {"ready": current and self.coverage_ready and not self.experimental,
                             "reason": self.coverage_reason if current else "等待核对当前版本"},
                "dual_layer": {"ready": current and self.dual_layer_ready,
                               "reason": self.dual_layer_reason if current else "等待核对当前版本"},
                "egress": {"ready": self.boundary_ready, "reason": self.boundary_reason},
                "processes": rows}

    def _mark_exits(self, current: set[int], current_births: dict[int, int]):
        for (pid, birth), status in self.processes.items():
            generation_gone = (pid not in current or
                               (pid in current_births and current_births[pid] != birth))
            if generation_gone and status.state != "EXITED":
                status.state = "EXITED"
                status.detail = "进程已退出"
                self._process_pins.pop((pid, birth), None)

    def run(self) -> None:
        with hub.supervisor_session("claude", self.kernel) as active:
            self._run_enabled(active)

    def _run_enabled(self, active: Callable[[], bool]) -> None:
        from ..protect.claude_precheck import start_file_prechecks

        state_file = self.state_dir / "state.json"
        orderly = False
        prechecks = None
        try:
            self._prepare()
            if self.stop.is_set() or not active():
                orderly = True
                return
            prechecks = start_file_prechecks(self.engine)
            self.log(f"Claude 防护正在监视 npm CLI（支持自动适配）；记录目录：{self.run_dir}")
            last_write = last_health = last_watch = 0.0
            while not self.stop.is_set() and active():
                now = time.monotonic()
                if now - last_watch >= 3:
                    self._watch_installed()
                    last_watch = now
                if now - last_health >= 1:
                    self._refresh_readiness()
                    last_health = now
                all_procs = common.list_processes()
                parent_map = {proc_pid: parent_pid for proc_pid, parent_pid, _exe in all_procs}
                current = {proc_pid for proc_pid, _parent, exe in all_procs
                           if exe.lower() == "claude.exe"
                           and not _is_own_descendant(proc_pid, parent_map)}
                current_births = {}
                # Recheck creation time on every scan so rapid PID reuse is visible.
                for pid in sorted(current):
                    details = common.process_details(pid)
                    if details is not None:
                        current_births[pid] = details["creation_filetime"]
                        self._consider(pid, details)
                self._mark_exits(current, current_births)
                if now - last_write >= 1:
                    common._write_state(state_file, self.state())
                    last_write = now
                time.sleep(self.poll)
            orderly = True
        except KeyboardInterrupt:
            self.stop.set()
            orderly = True
        finally:
            if prechecks is not None:
                prechecks.close()
            for controller in self.controllers.values():
                controller.controlled_stop = controller.controlled_stop and orderly
                controller.stop_requested.set()
            for controller in self.controllers.values():
                if not controller.finished.wait(5):
                    controller.controlled_stop = False
                    orderly = False
            if any(status.state == "FAILED_CLOSED" for status in self.processes.values()):
                orderly = False
            if self.state_dir.is_dir():
                final = self.state()
                final["overall"] = "STOPPED" if orderly else "FAILED_CLOSED"
                final["stopped_at"] = datetime.now().isoformat(timespec="seconds")
                common._write_state(state_file, final)
            self.log("Claude Native 防护已主动停止" if orderly else
                     "Claude 驻守服务异常退出；已注入进程保持拒绝")


def request_claude_stop() -> bool:
    return hub.signal_stop(SUPERVISOR_STOP)


def read_claude_state(state_dir: Path = RESIDENT_STATE_DIR) -> dict | None:
    try:
        return json.loads((Path(state_dir) / "state.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
