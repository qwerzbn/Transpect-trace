"""Multi-runtime static hook locator, DLL builder and isolated self-verifier.

Supports three native in-process TLS backends without network proxies:
  - ``openssl``   : PE export-table relocation for OpenSSL 3.x (Node.js ``node.exe``)
  - ``boringssl`` : Static ``ssl_lib.cc`` / ``tls_record.cc`` relocation for Bun
  - ``go_tls``    : Static Go 1.20+ ``pclntab`` relocation for ``crypto/tls`` + HTTP/2/gRPC
                    (Antigravity ``language_server.exe`` and Go AI agents)
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable, Sequence
import uuid

from .atomic_json import write_json as _atomic_write_json
from . import claude_adapt, clients, desktop_service as common
from .policy_sources import policy_sources


ROOT = Path(__file__).resolve().parents[3]
AGENT_PIN_SCHEMA = "transpect.agent-guard.pin/1.0"
AGENT_BUILD_SCHEMA = "transpect.agent-guard.build/1.0"
AGENT_AUTO_ADAPT_SCHEMA = "transpect.agent-guard.auto-adapted/1.0"
AGENT_AUTO_ADAPT_SUITE_VERSION = "agent-auto-adapt/1"
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-.+][0-9A-Za-z]+)?\Z")
HOOK_NAME_RE = re.compile(r"[a-z][a-z0-9_]*\Z")

_OPENSSL_REQUIRED_EXPORTS: tuple[tuple[str, str], ...] = (
    ("ssl_write", "SSL_write"),
    ("ssl_free", "SSL_free"),
    ("ssl_get_wbio", "SSL_get_wbio"),
    ("ssl_set_bio", "SSL_set_bio"),
    ("ssl_connect", "SSL_connect"),
    ("ssl_do_handshake", "SSL_do_handshake"),
    ("ssl_read", "SSL_read"),
    ("ssl_shutdown", "SSL_shutdown"),
    ("bio_write", "BIO_write"),
)
_OPENSSL_OPTIONAL_EXPORTS: tuple[tuple[str, str], ...] = (
    ("ssl_write_ex", "SSL_write_ex"),
    ("ssl_set0_wbio", "SSL_set0_wbio"),
    ("bio_write_ex", "BIO_write_ex"),
    ("err_new", "ERR_new"),
    ("err_set_error", "ERR_set_error"),
    ("err_put_error", "ERR_put_error"),
)
_BORINGSSL_REQUIRED_HOOKS = frozenset(("ssl_write", "err_put_error", "tls_seal_record"))
_GOTLS_REQUIRED_SYMBOLS: tuple[tuple[str, str], ...] = (
    ("go_tls_write", "crypto/tls.(*Conn).Write"),
    ("go_tls_raw_write", "crypto/tls.(*Conn).write"),
    ("go_tls_close", "crypto/tls.(*Conn).Close"),
)
_GOTLS_REQUIRED_HOOKS = frozenset(key for key, _ in _GOTLS_REQUIRED_SYMBOLS)
_GO_PCLNTAB_MAGIC_120 = b"\xf1\xff\xff\xff\x00\x00\x01\x08"


@dataclass(frozen=True)
class AgentAdaptResult:
    success: bool
    client: str
    backend: str
    binary_sha256: str
    version: str
    pin: dict | None = None
    pin_path: Path | None = None
    dll_path: Path | None = None
    evidence_path: Path | None = None
    error: str = ""


def _rva_to_offset(pe: claude_adapt.PeInfo, rva: int) -> int | None:
    for sec in pe.sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            off = sec.raw_offset + (rva - sec.virtual_address)
            if off < sec.raw_offset + sec.raw_size:
                return off
    return None


def locate_openssl_exports(
    binary: Path,
    *,
    log: Callable[[str], None] = lambda _m: None,
) -> dict[str, dict[str, str]] | None:
    """Locate exported OpenSSL SSL/BIO/ERR functions directly from a PE32+ image."""
    binary = Path(binary).resolve(strict=True)
    pe = claude_adapt.parse_pe(binary)
    with binary.open("rb") as stream:
        header = stream.read(4096)
        if len(header) < 0x40 or header[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", header, 0x3C)[0]
        stream.seek(pe_off)
        pe_hdr = stream.read(264)
        if len(pe_hdr) < 264 or pe_hdr[:4] != b"PE\x00\x00":
            return None
        opt_off = 24
        magic = struct.unpack_from("<H", pe_hdr, opt_off)[0]
        if magic != 0x20B:  # PE32+ (x64)
            return None
        exp_rva, exp_size = struct.unpack_from("<II", pe_hdr, opt_off + 112)
        if not exp_rva or exp_size < 40:
            return None
        exp_off = _rva_to_offset(pe, exp_rva)
        if exp_off is None:
            return None
        stream.seek(exp_off)
        exp_dir = stream.read(40)
        if len(exp_dir) < 40:
            return None
        num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from(
            "<IIIII", exp_dir, 20
        )
        if not num_funcs or not num_names or num_names > 250_000:
            return None
        funcs_off = _rva_to_offset(pe, funcs_rva)
        names_off = _rva_to_offset(pe, names_rva)
        ords_off = _rva_to_offset(pe, ords_rva)
        if funcs_off is None or names_off is None or ords_off is None:
            return None
        stream.seek(funcs_off)
        func_table = struct.unpack(f"<{num_funcs}I", stream.read(num_funcs * 4))
        stream.seek(names_off)
        name_rvas = struct.unpack(f"<{num_names}I", stream.read(num_names * 4))
        stream.seek(ords_off)
        ordinals = struct.unpack(f"<{num_names}H", stream.read(num_names * 2))

        wanted = {sym: key for key, sym in (*_OPENSSL_REQUIRED_EXPORTS, *_OPENSSL_OPTIONAL_EXPORTS)}
        found: dict[str, int] = {}
        for idx, nrva in enumerate(name_rvas):
            noff = _rva_to_offset(pe, nrva)
            if noff is None:
                continue
            stream.seek(noff)
            raw_name = stream.read(64).split(b"\x00", 1)[0].decode("ascii", "ignore")
            key = wanted.get(raw_name)
            if key is None:
                continue
            ord_idx = ordinals[idx]
            if ord_idx >= num_funcs:
                continue
            fn_rva = func_table[ord_idx]
            # Reject forwarded export strings pointing inside the export directory.
            if not fn_rva or (exp_rva <= fn_rva < exp_rva + exp_size):
                continue
            found[key] = fn_rva
            if len(found) == len(wanted):
                break

    required_keys = {key for key, _ in _OPENSSL_REQUIRED_EXPORTS}
    has_err = ({"err_new", "err_set_error"} <= set(found)) or ("err_put_error" in found)
    if not (required_keys <= set(found)) or not has_err:
        missing = sorted(required_keys - set(found))
        log(f"[Agent adapt] OpenSSL 导出符号不完整: missing={missing} has_err={has_err}")
        return None

    hooks: dict[str, dict[str, str]] = {}
    for key, fn_rva in sorted(found.items()):
        prefix = claude_adapt.read_rva(binary, pe, fn_rva, 16)
        hooks[key] = {"rva": hex(fn_rva), "prefix_hex": prefix.hex()}
    log(f"[Agent adapt] OpenSSL 导出表定位命中 {len(hooks)} 个符号: ssl_write={hooks['ssl_write']['rva']}")
    return hooks


def locate_go_tls_hooks(
    binary: Path,
    *,
    log: Callable[[str], None] = lambda _m: None,
) -> dict[str, dict[str, str]] | None:
    """Locate Go 1.20+ ``crypto/tls.(*Conn).{Write,write,Close}`` via PE ``pclntab``."""
    binary = Path(binary).resolve(strict=True)
    pe = claude_adapt.parse_pe(binary)
    data = binary.read_bytes()
    text_sec = next((s for s in pe.sections if s.name == ".text"), None)
    if text_sec is None:
        return None

    off = 0
    header_info: tuple[int, int, int, int, int] | None = None
    while True:
        idx = data.find(_GO_PCLNTAB_MAGIC_120, off)
        if idx == -1 or idx + 72 > len(data):
            break
        nfunc, _nfiles, text_start, funcname_off, _cu, _ft, _pc, pcln_off = struct.unpack_from(
            "<8Q", data, idx + 8
        )
        if (100 < nfunc < 2_000_000
                and 0 < funcname_off < len(data) - idx
                and 0 < pcln_off < len(data) - idx
                and idx + pcln_off + nfunc * 8 <= len(data)):
            header_info = (idx, nfunc, text_start, funcname_off, pcln_off)
            break
        off = idx + 1
    if header_info is None:
        log("[Agent adapt] 未找到 Go 1.20+ pclntab 结构")
        return None

    idx, nfunc, text_start, funcname_off, pcln_off = header_info
    if text_start >= pe.image_base:
        text_rva_base = text_start - pe.image_base
    else:
        # PIE / relocated Go 1.20+ Windows PE stores textStart in runtime.moduledata.
        text_rva_base = text_sec.virtual_address
        pclntab_va = None
        for sec in pe.sections:
            if sec.raw_offset <= idx < sec.raw_offset + sec.raw_size:
                pclntab_va = pe.image_base + sec.virtual_address + (idx - sec.raw_offset)
                break
        if pclntab_va is not None:
            packed_va = struct.pack("<Q", pclntab_va)
            lo = pe.image_base + text_sec.virtual_address
            hi = lo + min(text_sec.raw_size, 0x40000)
            found_base = False
            for sec in pe.sections:
                if sec.name not in (".data", ".rdata", ".noptrdata"):
                    continue
                sbytes = data[sec.raw_offset:sec.raw_offset + sec.raw_size]
                pos = sbytes.find(packed_va)
                while pos != -1:
                    base_off = sec.raw_offset + pos
                    if base_off + 40 * 8 <= len(data):
                        vals = struct.unpack_from("<40Q", data, base_off)
                        for k in range(10, 40):
                            if lo <= vals[k] < hi:
                                text_rva_base = vals[k] - pe.image_base
                                found_base = True
                                break
                    if found_base:
                        break
                    pos = sbytes.find(packed_va, pos + 8)
                if found_base:
                    break

    wanted = {sym: key for key, sym in _GOTLS_REQUIRED_SYMBOLS}
    ftab_base = idx + pcln_off
    funcname_base = idx + funcname_off
    found: dict[str, int] = {}
    for i in range(nfunc):
        entry_off, func_off = struct.unpack_from("<II", data, ftab_base + i * 8)
        fpos = ftab_base + func_off
        if fpos + 8 > len(data):
            continue
        _f_entry, name_off = struct.unpack_from("<Ii", data, fpos)
        if name_off < 0:
            continue
        npos = funcname_base + name_off
        if npos >= len(data):
            continue
        end = data.find(b"\x00", npos, min(npos + 256, len(data)))
        if end == -1:
            continue
        name = data[npos:end].decode("utf-8", "ignore")
        key = wanted.get(name)
        if key is None:
            continue
        rva = text_rva_base + entry_off
        if not (text_sec.virtual_address <= rva < text_sec.virtual_address + text_sec.raw_size):
            continue
        found[key] = rva
        if len(found) == len(wanted):
            break

    if not (_GOTLS_REQUIRED_HOOKS <= set(found)):
        missing = sorted(_GOTLS_REQUIRED_HOOKS - set(found))
        log(f"[Agent adapt] Go crypto/tls 符号不完整: missing={missing}")
        return None

    hooks: dict[str, dict[str, str]] = {}
    for key, fn_rva in sorted(found.items()):
        prefix = claude_adapt.read_rva(binary, pe, fn_rva, 16)
        hooks[key] = {"rva": hex(fn_rva), "prefix_hex": prefix.hex()}
    log(
        f"[Agent adapt] Go pclntab 定位命中 {len(hooks)} 个符号: "
        f"write={hooks['go_tls_write']['rva']} raw={hooks['go_tls_raw_write']['rva']} "
        f"close={hooks['go_tls_close']['rva']}"
    )
    return hooks


def locate_runtime_hooks(
    binary: Path,
    backends: Sequence[str],
    *,
    log: Callable[[str], None] = lambda _m: None,
) -> tuple[str, dict[str, dict[str, str]]] | None:
    """Locate static TLS hooks for the first matching supported backend."""
    for backend in backends:
        if backend == "openssl":
            hooks = locate_openssl_exports(binary, log=log)
            if hooks is not None:
                return "openssl", hooks
        elif backend == "boringssl":
            hooks = claude_adapt.locate_boringssl_hooks(binary, log=log)
            if hooks is not None:
                return "boringssl", hooks
        elif backend == "go_tls":
            hooks = locate_go_tls_hooks(binary, log=log)
            if hooks is not None:
                return "go_tls", hooks
    return None


def _detect_go_binary_version(binary: Path) -> str | None:
    try:
        raw = binary.read_bytes()
    except OSError:
        return None
    m = re.search(rb"go(1\.\d+(?:\.\d+)?)", raw)
    if not m:
        return None
    ver = m.group(1).decode("ascii")
    return ver if ver.count(".") >= 2 else f"{ver}.0"


def detect_runtime_version(binary: Path, binary_sha: str, *, backend: str = "") -> str:
    if backend == "go_tls":
        go_ver = _detect_go_binary_version(binary)
        if go_ver:
            return f"{go_ver}+{binary_sha[:8]}"
        return f"0.0.0+{binary_sha[:8]}"
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            [str(binary), "--version"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=10, creationflags=flags,
        )
        if proc.returncode == 0:
            match = re.search(r"([0-9]+\.[0-9]+\.[0-9]+(?:[-.+][0-9A-Za-z]+)?)", proc.stdout or "")
            if match:
                return match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    return f"0.0.0+{binary_sha[:8]}"


def _core_hash(pin: dict) -> str:
    core = {k: v for k, v in pin.items() if k not in ("auto_adapted", "_path", "_sha256")}
    raw = json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _hooks_valid(backend: str, hooks: dict) -> bool:
    if not isinstance(hooks, dict) or not hooks:
        return False
    names = set(hooks)
    if backend == "openssl":
        req = {key for key, _ in _OPENSSL_REQUIRED_EXPORTS}
        has_err = ({"err_new", "err_set_error"} <= names) or ("err_put_error" in names)
        if not (req <= names and has_err):
            return False
    elif backend == "boringssl":
        if not (_BORINGSSL_REQUIRED_HOOKS <= names):
            return False
    elif backend == "go_tls":
        if not (_GOTLS_REQUIRED_HOOKS <= names):
            return False
    else:
        return False
    for name, hook in hooks.items():
        if not isinstance(hook, dict) or not HOOK_NAME_RE.fullmatch(name):
            return False
        prefix = bytes.fromhex(hook["prefix_hex"])
        if int(hook["rva"], 16) <= 0 or len(prefix) < 8:
            return False
    return True


def load_agent_pin(path: Path) -> dict:
    path = Path(path)
    try:
        pin = claude_adapt.read_report(path.read_text(encoding="utf-8"))
        binary = pin["binary"]
        backend = pin["backend"]
        valid = (
            pin["schema"] == AGENT_PIN_SCHEMA
            and isinstance(pin.get("client"), str)
            and bool(clients.CLIENT_NAME_RE.fullmatch(pin["client"]))
            and bool(VERSION_RE.fullmatch(pin.get("runtime_version", "")))
            and backend in ("openssl", "boringssl", "go_tls")
            and isinstance(binary.get("name"), str)
            and binary["name"].lower().endswith(".exe")
            and bool(SHA256_RE.fullmatch(binary["sha256"]))
            and _hooks_valid(backend, pin["hooks"])
        )
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        valid = False
    if not valid:
        raise ValueError(f"invalid agent guard pin: {path}")
    return {**pin, "_path": path, "_sha256": _core_hash(pin)}


def check_agent_binary(pin: dict, binary: Path) -> None:
    binary = Path(binary)
    if binary.name.lower() != pin["binary"]["name"].lower():
        raise ValueError(f"target image name differs from pin: {binary.name}")
    if common.file_sha256(binary) != pin["binary"]["sha256"]:
        raise ValueError("target binary SHA-256 differs from pin")
    for name, hook in pin["hooks"].items():
        prefix = bytes.fromhex(hook["prefix_hex"])
        if common.pe_read(binary, int(hook["rva"], 16), len(prefix)) != prefix:
            raise ValueError(f"agent {name} hook entry bytes differ from pin")


def agent_native_sources(root: Path = ROOT) -> list[Path]:
    native = Path(root) / "native" / "guard"
    third = native / "third_party"
    return [
        native / "agent_guard.c",
        native / "http2_grpc.h",
        native / "go_tls_hook.h",
        native / "upload_wait.h",
        *sorted(path for path in third.rglob("*") if path.is_file() and path.suffix in (".c", ".h")),
    ]


def agent_adapt_source_hashes(root: Path = ROOT) -> dict[str, str]:
    root = Path(root)
    paths = [
        *agent_native_sources(root),
        *policy_sources(root, "agent"),
        root / "scripts" / "probe_agent_dual_layer.py",
        root / "scripts" / "probe_go_tls_dual_layer.py",
    ]
    return {path.relative_to(root).as_posix(): common.normalized_sha256(path) for path in paths}


def agent_defines(pin: dict, *, state_dir_name: str = "agent-guard") -> list[str]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", state_dir_name):
        raise ValueError("invalid state_dir_name")
    backend_flag = (
        "-DTTRACE_TLS_OPENSSL=1" if pin["backend"] == "openssl"
        else "-DTTRACE_TLS_GOTLS=1" if pin["backend"] == "go_tls"
        else "-DTTRACE_TLS_BORINGSSL=1"
    )
    defines = [
        backend_flag,
        f'-DTTRACE_EXPECTED_HASH="{pin["binary"]["sha256"]}"',
        f'-DTTRACE_CLIENT_DIR=L"{state_dir_name}"',
    ]
    for name, hook in sorted(pin["hooks"].items()):
        key = name.upper()
        prefix = bytes.fromhex(hook["prefix_hex"])
        defines.extend((
            f"-D{key}_RVA={hook['rva']}",
            f"-D{key}_PREFIX_BYTES={{" + ",".join(f"0x{b:02x}" for b in prefix) + "}",
        ))
    return defines


def _agent_dll_path(root: Path, client_name: str, version: str, filename: str) -> Path:
    return Path(root) / "build" / "agent-guard" / client_name / version / filename


def ensure_agent_dll(pin: dict, binary: Path, *, root: Path = ROOT) -> Path:
    """Compile and cache an immutable dual-layer DLL bound to this binary pin."""
    root = Path(root)
    check_agent_binary(pin, binary)
    client_name = pin["client"]
    spec = clients.all_clients(None).get(client_name)
    state_dir_name = spec.state_dir_name if spec else f"{client_name}-guard"
    sources = agent_native_sources(root)
    if not sources[0].is_file():
        raise FileNotFoundError(f"native agent hook source absent: {sources[0]}")
    digests = {path.relative_to(root).as_posix(): common.normalized_sha256(path) for path in sources}
    defines = agent_defines(pin, state_dir_name=state_dir_name)
    key_material = json.dumps({"pin": pin["_sha256"], "sources": digests, "defines": defines},
                              sort_keys=True)
    key = hashlib.sha256(key_material.encode()).hexdigest()[:12]
    directory = root / "build" / "agent-guard" / client_name / pin["runtime_version"]
    dll = directory / f"ttrace-guard-agent-{key}.dll"
    manifest_path = dll.with_suffix(".json")
    if dll.is_file() and manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (manifest.get("dll_sha256") == common.file_sha256(dll)
                and manifest.get("sources") == digests
                and manifest.get("pin_sha256") == pin["_sha256"]):
            return dll
    directory.mkdir(parents=True, exist_ok=True)
    temporary = directory / f"build-{os.getpid()}-{key}.dll"
    compiled = [
        "native/guard/agent_guard.c",
        "native/guard/third_party/minhook/src/buffer.c",
        "native/guard/third_party/minhook/src/hook.c",
        "native/guard/third_party/minhook/src/trampoline.c",
        "native/guard/third_party/minhook/src/hde/hde64.c",
        "native/guard/third_party/miniz/miniz.c",
        "native/guard/third_party/miniz/miniz_tdef.c",
        "native/guard/third_party/miniz/miniz_tinfl.c",
        "native/guard/third_party/miniz/miniz_zip.c",
    ]
    try:
        subprocess.run(
            [sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-windows-gnu", "-O2",
             "-shared", "-DJSMN_PARENT_LINKS", "-DMINIZ_NO_STDIO", "-DMINIZ_NO_TIME",
             "-DMINIZ_NO_ARCHIVE_APIS", "-DMINIZ_NO_ARCHIVE_WRITING_APIS",
             *defines, *compiled, "-lbcrypt", "-o", str(temporary)],
            cwd=root, check=True,
        )
        os.replace(temporary, dll)
    finally:
        for leftover in directory.glob(f"build-{os.getpid()}-{key}.*"):
            leftover.unlink(missing_ok=True)
    manifest = {
        "schema": AGENT_BUILD_SCHEMA,
        "client": client_name,
        "backend": pin["backend"],
        "pin_sha256": pin["_sha256"],
        "binary_sha256": pin["binary"]["sha256"],
        "sources": digests,
        "dll": dll.name,
        "dll_sha256": common.file_sha256(dll),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return dll


def _valid_artifact_name(name: object, suffix: str) -> bool:
    return (isinstance(name, str) and name.endswith(suffix)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) is not None)


def verified_agent_dll_matches(pin: dict, dll: Path) -> bool:
    stamp = pin.get("auto_adapted")
    try:
        return (isinstance(stamp, dict) and _valid_artifact_name(stamp.get("dll"), ".dll")
                and stamp["dll"] == dll.name and not dll.is_symlink() and dll.is_file()
                and common.file_sha256(dll) == stamp.get("dll_sha256"))
    except OSError:
        return False


def _probe_report_valid(report: dict, *, backend: str, identity: dict) -> bool:
    if not isinstance(report, dict):
        return False
    expected_mode = f"{backend}_winsock_dual_layer"
    if (report.get("result") != "PASS"
            or report.get("mode") != expected_mode
            or report.get("identity") != identity):
        return False
    selftest = report.get("c_selftest")
    if (not isinstance(selftest, dict) or selftest.get("result") != "PASS"
            or not isinstance(selftest.get("checks"), int) or selftest["checks"] < 5):
        return False
    checks = report.get("checks")
    if backend == "go_tls":
        required_true = (
            "h2_json_chat_allow", "h2_json_chat_deny_zero_bytes",
            "h2_json_gemini_allow", "h2_json_gemini_deny_zero_bytes",
            "h2_grpc_protobuf_allow", "h2_grpc_protobuf_deny_zero_bytes",
            "h2_large_allow", "h2_large_deny_zero_bytes",
            "h1_https_allow", "h1_https_deny_zero_bytes",
            "plain_http_allow", "plain_http_deny_zero_bytes",
            "forged_tls_rejected", "tool_exec_denied", "controlled_stop_pass",
        )
    else:
        required_true = (
            "https_chat_allow", "https_chat_deny_zero_bytes",
            "https_anthropic_allow", "https_anthropic_deny_zero_bytes",
            "https_gemini_allow", "https_gemini_deny_zero_bytes",
            "https_large_allow", "https_large_deny_zero_bytes",
            "fetch_responses_allow", "fetch_responses_deny_zero_bytes",
            "plain_http_allow", "plain_http_deny_zero_bytes",
            "forged_tls_rejected", "tool_exec_denied", "controlled_stop_pass",
        )
    if not isinstance(checks, dict):
        return False
    return all(checks.get(k) is True for k in required_true)


def auto_adapted_agent_pin_valid(pin: dict, *, root: Path = ROOT,
                                 evidence_dir: Path | None = None) -> bool:
    try:
        stamp = pin["auto_adapted"]
        if not isinstance(stamp, dict):
            return False
        if (stamp.get("schema") != AGENT_AUTO_ADAPT_SCHEMA
                or stamp.get("suite_version") != AGENT_AUTO_ADAPT_SUITE_VERSION
                or stamp.get("capability") != "dual_layer"
                or stamp.get("backend") != pin["backend"]
                or stamp.get("binary_sha256") != pin["binary"]["sha256"]
                or stamp.get("pin_core_sha256") != pin["_sha256"]
                or pin["_sha256"] != _core_hash(pin)
                or not _valid_artifact_name(stamp.get("evidence"), ".json")
                or not _valid_artifact_name(stamp.get("dll"), ".dll")):
            return False
        base = evidence_dir or (Path(pin["_path"]).parent / "evidence")
        ev_path = Path(base) / stamp["evidence"]
        if ev_path.is_symlink() or not ev_path.is_file() or ev_path.stat().st_size > 1024 * 1024:
            return False
        data = ev_path.read_bytes()
        if hashlib.sha256(data).hexdigest() != stamp.get("evidence_sha256"):
            return False
        report = claude_adapt.read_report(data.decode("utf-8"))
        dll = _agent_dll_path(root, pin["client"], pin["runtime_version"], stamp["dll"])
        identity = {k: stamp[k] for k in ("binary_sha256", "pin_core_sha256", "dll_sha256")}
        return (
            _probe_report_valid(report, backend=pin["backend"], identity=identity)
            and verified_agent_dll_matches(pin, dll)
            and stamp.get("sources") == agent_adapt_source_hashes(root)
        )
    except (KeyError, TypeError, ValueError, OSError, AttributeError, RecursionError):
        return False


def pin_for_agent_binary(sha256: str, *, local_pin_dir: Path, root: Path = ROOT) -> dict | None:
    folder = Path(local_pin_dir)
    if not folder.is_dir():
        return None
    for path in sorted(folder.glob("*.json")):
        try:
            pin = load_agent_pin(path)
        except (OSError, ValueError):
            continue
        if (pin["binary"]["sha256"] == sha256
                and auto_adapted_agent_pin_valid(pin, root=root, evidence_dir=folder / "evidence")):
            return pin
    return None


def adapt_agent_binary(
    client_name: str,
    binary: Path,
    *,
    backends: Sequence[str],
    local_pin_dir: Path,
    root: Path = ROOT,
    force: bool = False,
    log: Callable[[str], None] = lambda _m: None,
) -> AgentAdaptResult:
    """Locate static TLS hooks -> compile DLL -> run zero-egress probe -> stamp pin."""
    root = Path(root)
    local_pin_dir = Path(local_pin_dir)
    binary = Path(binary).resolve(strict=True)
    binary_sha = common.file_sha256(binary)

    if not force:
        existing = pin_for_agent_binary(binary_sha, local_pin_dir=local_pin_dir, root=root)
        if existing is not None:
            dll = ensure_agent_dll(existing, binary, root=root)
            if verified_agent_dll_matches(existing, dll):
                return AgentAdaptResult(
                    success=True, client=client_name, backend=existing["backend"],
                    binary_sha256=binary_sha, version=existing["runtime_version"],
                    pin=existing, pin_path=existing.get("_path"), dll_path=dll,
                )

    located = locate_runtime_hooks(binary, backends, log=log)
    if located is None:
        return AgentAdaptResult(
            success=False, client=client_name, backend="", binary_sha256=binary_sha,
            version=f"0.0.0+{binary_sha[:8]}",
            error="未能在目标二进制中定位受支持的 OpenSSL、BoringSSL 或 Go crypto/tls 本地 Hook 入口",
        )
    backend, hooks_map = located
    version = detect_runtime_version(binary, binary_sha, backend=backend)
    candidate_raw = {
        "schema": AGENT_PIN_SCHEMA,
        "client": client_name,
        "runtime_version": version,
        "backend": backend,
        "binary": {"name": binary.name, "sha256": binary_sha},
        "hooks": hooks_map,
    }
    evidence_dir = local_pin_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ttrace-agent-adapt-") as temp:
        temp_pin = Path(temp) / f"{client_name}-{version}-{binary_sha[:12]}.json"
        temp_pin.write_text(json.dumps(candidate_raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        loaded = load_agent_pin(temp_pin)
        sources = agent_adapt_source_hashes(root)
        try:
            dll = ensure_agent_dll(loaded, binary, root=root)
            dll_sha = common.file_sha256(dll)
        except Exception as error:
            return AgentAdaptResult(
                success=False, client=client_name, backend=backend, binary_sha256=binary_sha,
                version=version, error=f"编译 Native Guard DLL 失败: {type(error).__name__}: {error}",
            )

        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["TTRACE_AGENT_PIN"] = str(temp_pin.resolve())
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        probe_script = (
            "probe_go_tls_dual_layer.py" if backend == "go_tls"
            else "probe_agent_dual_layer.py"
        )
        cmd = [
            sys.executable, str(root / "scripts" / probe_script),
            "--client", client_name, "--binary", str(binary), "--pin", str(temp_pin),
        ]
        began = time.monotonic()
        try:
            proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=150, creationflags=flags)
        except subprocess.TimeoutExpired:
            return AgentAdaptResult(
                success=False, client=client_name, backend=backend, binary_sha256=binary_sha,
                version=version, error="隔离自验超时",
            )
        elapsed = round(time.monotonic() - began, 2)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            tail = detail[-1][:240] if detail else ""
            log(f"[Agent adapt:{client_name}] 隔离自验失败 (exit={proc.returncode}, {elapsed}s): {tail}")
            return AgentAdaptResult(
                success=False, client=client_name, backend=backend, binary_sha256=binary_sha,
                version=version, error=f"隔离自验未通过 (exit={proc.returncode}, {elapsed}s)",
            )
        try:
            report = claude_adapt.read_report(proc.stdout)
        except ValueError as error:
            return AgentAdaptResult(
                success=False, client=client_name, backend=backend, binary_sha256=binary_sha,
                version=version, error=f"隔离自验输出格式异常: {error}",
            )
        identity = {"binary_sha256": binary_sha, "pin_core_sha256": loaded["_sha256"], "dll_sha256": dll_sha}
        report["identity"] = identity
        report["elapsed_s"] = elapsed
        if not _probe_report_valid(report, backend=backend, identity=identity):
            return AgentAdaptResult(
                success=False, client=client_name, backend=backend, binary_sha256=binary_sha,
                version=version, error="隔离自验核对项不完整",
            )
        stamp_ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        evidence_path = evidence_dir / f"{binary_sha[:12]}-{stamp_ts}-{uuid.uuid4().hex}.json"
        evidence_bytes = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with evidence_path.open("xb") as out:
            out.write(evidence_bytes)

        stamped = {
            **candidate_raw,
            "auto_adapted": {
                "schema": AGENT_AUTO_ADAPT_SCHEMA,
                "suite_version": AGENT_AUTO_ADAPT_SUITE_VERSION,
                "adapted_at": datetime.now().isoformat(timespec="seconds"),
                "backend": backend,
                "capability": "dual_layer",
                "evidence": evidence_path.name,
                "evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
                "dll": dll.name,
                "dll_sha256": dll_sha,
                "pin_core_sha256": loaded["_sha256"],
                "binary_sha256": binary_sha,
                "sources": sources,
            },
        }
        pin_path = local_pin_dir / f"{client_name}-{version}-{binary_sha[:12]}.json"
        pending = {**loaded, "auto_adapted": stamped["auto_adapted"]}
        if (common.file_sha256(binary) != binary_sha
                or not verified_agent_dll_matches(pending, dll)
                or not auto_adapted_agent_pin_valid(pending, root=root, evidence_dir=evidence_dir)):
            return AgentAdaptResult(
                success=False, client=client_name, backend=backend, binary_sha256=binary_sha,
                version=version, error="自验产物一致性校验失败",
            )
        _atomic_write_json(pin_path, stamped)
        final_pin = load_agent_pin(pin_path)
        log(f"[Agent adapt:{client_name}] {binary.name} {version} ({backend}) 通过双层隔离自验 ({elapsed}s)")
        return AgentAdaptResult(
            success=True, client=client_name, backend=backend, binary_sha256=binary_sha,
            version=version, pin=final_pin, pin_path=pin_path, dll_path=dll,
            evidence_path=evidence_path,
        )
