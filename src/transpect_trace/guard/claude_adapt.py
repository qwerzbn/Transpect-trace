"""End-to-end local auto-adaptation for Claude Code CLI in-process Hook.

Given an unknown ``claude.exe`` binary, this module:
  1. Locates candidate plaintext HTTP request write hook RVAs via 4 tiers:
       - Tier 0: PE ``.text`` + ``.pdata`` digest reuse (instant, offline)
       - Tier 1: Capstone instruction-aware RIP/rel32 masked fingerprints + ``.pdata``
       - Tier 2: Official Bun profile normalized function symbol matching
       - Tier 3: Isolated ``WSASend`` backtrace + Frida plaintext write oracle (offline)
  2. Compiles a dedicated Native Guard DLL bound to the candidate RVA and SHA-256.
  3. Runs a zero-egress isolated HTTPS self-verification suite (allow, credential
     and PII zero-byte deny, soft-deny multi-turn survival, tool-result and
     base64 exfil deny, history scrub continuation, and exact gzip roundtrip).
  4. Stamps and atomically writes a local pin under
     ``%LOCALAPPDATA%\\TranspectTrace\\claude-guard\\pins\\`` only when every
     verification case passes. Any failure remains fail-closed.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
import difflib
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import pickle
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Sequence
import urllib.request
import uuid
import zipfile

from .atomic_json import write_json as _atomic_write_json


AUTO_ADAPT_SCHEMA = "transpect.claude-guard.auto-adapted/1.0"
AUTO_ADAPT_SUITE_VERSION = "claude-auto-adapt/3"
DEFAULT_SYMBOL_PATTERN = r"NewSocketHandler.*(?:5write|::write).*bun_http"
SIGNATURE_LENGTHS = (16, 32, 64, 96)
KNOWN_BUN_TAGS = {
    "388955fac7eb1b2acb2e4831d5c7b46bb64fe42c": "bun-v1.4.4",
    "6634fc3b5be00916fe75b1303ca4c6afdaf94cec": "bun-v1.4.4",
}

VERIFY_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("short_bearer_allow", "scripts/probe_claude_inprocess_lab.py", ("--case", "short_bearer_allow")),
    ("long_bearer_allow", "scripts/probe_claude_inprocess_lab.py", ("--case", "long_bearer_allow")),
    ("long_key_deny", "scripts/probe_claude_inprocess_lab.py", ("--case", "long_key_deny")),
    ("pii_deny", "scripts/probe_claude_pii_scenarios.py", ("--case", "pii_deny")),
    ("abi_session", "scripts/probe_claude_multiturn.py", ("--test", "abi_session", "--deny-mode", "returnfail")),
    ("scenario4_tool_result", "scripts/probe_claude_multiturn.py", ("--test", "scenario4_tool_result", "--deny-mode", "returnfail")),
    ("scenario4_block_continue", "scripts/probe_claude_multiturn.py", ("--test", "scenario4_block_continue", "--deny-mode", "returnfail")),
    ("scenario5_base64", "scripts/probe_claude_multiturn.py", ("--test", "scenario5_base64", "--deny-mode", "returnfail")),
    ("gzip_exact", "scripts/probe_claude_gzip_exact.py", ()),
    ("dual_layer_egress", "scripts/probe_claude_dual_layer.py", ()),
)
AUTO_ADAPT_CASE_COUNT = len(VERIFY_CASES)


def capability_for_hooks(hooks: dict) -> str:
    names = set(hooks)
    if {"ssl_write", "err_put_error", "tls_seal_record"} <= names and "request" not in names:
        return "dual_layer"
    if "request" in names and not names.intersection(("ssl_write", "err_put_error", "tls_seal_record")):
        return "model_only"
    raise ValueError("incomplete or ambiguous Claude pin")


def required_cases(capability: str) -> tuple:
    if capability == "dual_layer":
        return VERIFY_CASES
    if capability == "model_only":
        return tuple(case for case in VERIFY_CASES if case[0] != "dual_layer_egress")
    raise ValueError("unknown Claude capability")


def read_report(text: str) -> dict:
    """One JSON object only. A log string, repeated field or second report is ambiguous."""
    def unique(pairs):
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("duplicate JSON key")
        return record

    def invalid(_):
        raise ValueError("invalid JSON number")

    report = json.loads(text, object_pairs_hook=unique, parse_constant=invalid)
    if not isinstance(report, dict):
        raise ValueError("expected JSON object")
    return report


def _count(value, minimum=0) -> bool:
    return type(value) is int and value >= minimum


def _probe_checks(name: str, report: dict) -> dict:
    """Validate probe-specific outcomes. Persist only counters, hashes and decisions."""
    if (not isinstance(report, dict) or report.get("result") != "PASS"
            or any(k in report for k in ("error", "stage", "skipped", "failed"))
            or report.get("mode", "") == "legacy_skipped"):
        raise ValueError("missing or unsuccessful check")
    sensitive = "SENSITIVE_OR_AMBIGUOUS_CONTENT"
    if name in ("abi_session", "scenario4_tool_result", "scenario4_block_continue", "scenario5_base64"):
        expected = ["allow", "deny"]
        if name in ("abi_session", "scenario4_block_continue"):
            expected.append("allow")
        count = expected.count("allow")
        bodies = report.get("sink_bodies")
        if (report.get("test") != name or report.get("decisions") != expected
                or report.get("denial_reasons") != [sensitive]
                or not _count(report.get("post_count")) or report["post_count"] != count
                or not isinstance(bodies, list) or len(bodies) != count
                or any(not isinstance(b, dict) or type(b.get("marker_offset")) is not int
                       or b["marker_offset"] != -1 for b in bodies)):
            raise ValueError("unexpected multi-turn result")
        checks = {"test": name, "result": "PASS", "decisions": expected, "post_count": count,
                  "denial_reasons": [sensitive],
                  "sink_bodies": [{"marker_offset": -1} for _ in bodies]}
        if count == 2:
            errors = [False, True, False] if name == "abi_session" else [True, False]
            turns = report.get("turn_results")
            if (not isinstance(turns, list) or len(turns) != len(errors)
                    or any(not isinstance(turn, dict) or not isinstance(turn.get("result"), dict)
                           or turn["result"].get("is_error") is not expected_error
                           for turn, expected_error in zip(turns, errors))):
                raise ValueError("missing evidence of post-denial recovery")
            checks["turn_results"] = [{"result": {"is_error": value}} for value in errors]
        return checks
    if report.get("case") != name:
        raise ValueError("wrong probe case")
    if name == "dual_layer_egress":
        native = report.get("c_selftest")
        positive = ("plain_http_allow_posts", "mcp_benign_origin_hits")
        negative = ("plain_http_deny_origin_posts", "mcp_url_exfil_origin_hits")
        if (report.get("mode") != "boringssl_winsock_dual_layer"
                or not isinstance(native, dict) or native.get("result") != "PASS"
                or not _count(native.get("checks")) or native["checks"] != 5
                or any(not _count(report.get(k), 1) for k in positive)
                or any(not _count(report.get(k)) or report[k] != 0 for k in negative)):
            raise ValueError("dual layer evidence incomplete")
        return {"case": name, "result": "PASS", "mode": report["mode"],
                "c_selftest": {"result": "PASS", "checks": 5},
                **{k: report[k] for k in positive + negative}}
    size = report.get("upstream_app_bytes")
    if not _count(size):
        raise ValueError("missing upstream counter")
    if name == "gzip_exact":
        if (not _count(report.get("cases")) or report["cases"] != 4 or size != 0
                or report.get("decision") != "allow"):
            raise ValueError("incomplete gzip checks")
        return {k: report[k] for k in ("case", "result", "decision", "cases", "upstream_app_bytes")}
    allow = name.endswith("_allow")
    digest = report.get("audit_sha256")
    offset, length = report.get("marker_offset"), report.get("body_bytes")
    if (report.get("decision") != ("allow" if allow else "deny")
            or report.get("reason") != ("REQUIRED_CHECKS_COMPLETE" if allow else sensitive)
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
            or digest != report.get("archive_sha256")
            or not _count(offset) or not _count(length, 1) or offset >= length
            or (name.startswith("long_") and offset <= 32768)
            or (name.startswith("short_") and length > 32768)
            or (allow and (not size or report.get("upstream_sha256") != digest))
            or (not allow and (size or report.get("upstream_sha256") is not None))):
        raise ValueError("inconsistent request evidence")
    return {k: report.get(k) for k in ("case", "result", "decision", "reason", "body_bytes", "marker_offset",
                                       "audit_sha256", "archive_sha256", "upstream_sha256",
                                       "upstream_app_bytes")}


def verified_rows(rows: list, capability: str, identity: dict) -> bool:
    expected = required_cases(capability)
    if len(rows) != len(expected):
        return False
    for row, (name, script, args) in zip(rows, expected):
        if (not isinstance(row, dict)
                or set(row) != {"name", "script", "args", "elapsed_s", "exit_code", "checks", "identity",
                                "error_tail", "result"}
                or row.get("identity") != identity
                or type(row.get("elapsed_s")) not in (float, int)
                or not 0 <= row["elapsed_s"] < math.inf
                or row.get("name") != name or row.get("script") != script
                or row.get("args") != list(args) or row.get("result") != "PASS"
                or not _count(row.get("exit_code")) or row["exit_code"] != 0
                or row.get("error_tail") != []):
            return False
        try:
            if _probe_checks(name, row.get("checks")) != row["checks"]:
                return False
        except ValueError:
            return False
    return True


_HEX_RE = re.compile(r"0x[0-9a-f]+|\b\d+\b")
_MAP_LINE_RE = re.compile(r"^ 0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})\s")
_VERSION_RE = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+(?:[-.+][0-9A-Za-z]+)?)")


@dataclass(frozen=True)
class PeSection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


@dataclass(frozen=True)
class PeInfo:
    image_base: int
    size_of_image: int
    sections: tuple[PeSection, ...]

    def section(self, name: str) -> PeSection | None:
        lowered = name.lower()
        for item in self.sections:
            if item.name.lower() == lowered:
                return item
        return None


@dataclass(frozen=True)
class Candidate:
    rva: int
    tier: str
    method: str
    detail: dict = field(default_factory=dict)


@dataclass(frozen=True)
class AdaptResult:
    success: bool
    binary_sha256: str
    version: str
    tier: str = ""
    method: str = ""
    rva: str = ""
    pin: dict | None = None
    pin_path: Path | None = None
    dll_path: Path | None = None
    evidence_path: Path | None = None
    error: str = ""
    attempts: tuple[dict, ...] = ()


# --------------------------------------------------------------------------
# Pure-Python PE32+ parsing (.text, .pdata, .bunaot)
# --------------------------------------------------------------------------

def parse_pe(path: Path) -> PeInfo:
    with Path(path).open("rb") as stream:
        head = stream.read(0x2000)
    if len(head) < 0x100 or head[:2] != b"MZ":
        raise ValueError(f"not a PE image: {path}")
    pe_offset = struct.unpack_from("<I", head, 0x3C)[0]
    if pe_offset + 24 > len(head) or head[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"invalid PE signature: {path}")
    coff = pe_offset + 4
    num_sections = struct.unpack_from("<H", head, coff + 2)[0]
    opt_size = struct.unpack_from("<H", head, coff + 16)[0]
    opt = coff + 20
    if opt + opt_size + num_sections * 40 > len(head):
        with Path(path).open("rb") as stream:
            head = stream.read(opt + opt_size + num_sections * 40)
    magic = struct.unpack_from("<H", head, opt)[0]
    if magic != 0x20B:
        raise ValueError(f"PE32+ (x64) image required: {path}")
    image_base = struct.unpack_from("<Q", head, opt + 24)[0]
    size_of_image = struct.unpack_from("<I", head, opt + 56)[0]
    sec_offset = opt + opt_size
    sections: list[PeSection] = []
    for index in range(num_sections):
        entry = sec_offset + index * 40
        raw_name = head[entry:entry + 8].split(b"\x00", 1)[0].decode("latin1")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", head, entry + 8)
        sections.append(PeSection(raw_name, vaddr, vsize, roff, rsize))
    return PeInfo(image_base=image_base, size_of_image=size_of_image,
                  sections=tuple(sections))


def read_rva(path: Path, pe: PeInfo, rva: int, length: int) -> bytes:
    for sec in pe.sections:
        backed = min(sec.virtual_size, sec.raw_size) if sec.virtual_size else sec.raw_size
        if sec.virtual_address <= rva and rva + length <= sec.virtual_address + backed:
            with Path(path).open("rb") as stream:
                stream.seek(sec.raw_offset + (rva - sec.virtual_address))
                data = stream.read(length)
            if len(data) != length:
                raise ValueError(f"short read at RVA 0x{rva:x}")
            return data
    raise ValueError(f"RVA 0x{rva:x} ({length}B) is not file-backed")


def section_bytes(path: Path, sec: PeSection) -> bytes:
    with Path(path).open("rb") as stream:
        stream.seek(sec.raw_offset)
        return stream.read(sec.raw_size)


def text_section_sha256(path: Path, pe: PeInfo | None = None) -> str:
    """Digest of native code sections (.text + .pdata), ignoring JS bundle overlays."""
    pe = pe or parse_pe(path)
    text = pe.section(".text")
    pdata = pe.section(".pdata")
    if text is None:
        raise ValueError(f".text section missing: {path}")
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for sec in (text, pdata):
            if sec is None:
                continue
            digest.update(sec.name.encode("ascii") + struct.pack("<II", sec.virtual_address, sec.raw_size))
            stream.seek(sec.raw_offset)
            remaining = sec.raw_size
            while remaining > 0:
                chunk = stream.read(min(remaining, 1 << 20))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
    return digest.hexdigest()


def pdata_functions(path: Path, pe: PeInfo | None = None) -> list[tuple[int, int]]:
    """Return sorted (begin_rva, end_rva) pairs from PE .pdata unwind table."""
    pe = pe or parse_pe(path)
    pdata = pe.section(".pdata")
    if pdata is None:
        raise ValueError(f".pdata section missing: {path}")
    raw = section_bytes(path, pdata)
    limit = min(len(raw), pdata.virtual_size or len(raw))
    seen: dict[int, int] = {}
    for off in range(0, limit - 11, 12):
        begin, end, _unwind = struct.unpack_from("<III", raw, off)
        if begin and end > begin:
            if begin not in seen or end > seen[begin]:
                seen[begin] = end
    return sorted(seen.items())


def pdata_function_start(funcs: Sequence[tuple[int, int]], rva: int) -> int | None:
    """Map an interior code RVA (e.g., return address) to its .pdata function start."""
    if not funcs:
        return None
    starts = [item[0] for item in funcs]
    idx = bisect_right(starts, rva) - 1
    if idx >= 0:
        begin, end = funcs[idx]
        if begin <= rva < end:
            return begin
    return None


def bun_commit(path: Path, pe: PeInfo | None = None) -> str | None:
    pe = pe or parse_pe(path)
    sec = pe.section(".bunaot")
    if sec is None:
        return None
    with Path(path).open("rb") as stream:
        stream.seek(sec.raw_offset)
        data = stream.read(min(sec.raw_size, 128))
    candidate = data[16:56].decode("ascii", errors="ignore").lower()
    if len(candidate) == 40 and all(ch in "0123456789abcdef" for ch in candidate):
        return candidate
    return None


def bun_release_tag(path: Path, commit: str | None) -> str | None:
    if not commit:
        return None
    pattern = re.compile(rb"(?<![0-9])([0-9]+)\.([0-9]+)\.([0-9]+)\+"
                         + re.escape(commit[:9].encode("ascii")))
    with Path(path).open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
        match = pattern.search(view)
        if match:
            return "bun-v" + ".".join(part.decode("ascii") for part in match.groups())
    return KNOWN_BUN_TAGS.get(commit)


def detect_claude_version(binary: Path, binary_sha256: str) -> str:
    """Best-effort semver extraction from package.json or ``claude.exe --version``."""
    pkg = Path(binary).parent.parent / "package.json"
    if pkg.is_file():
        try:
            ver = json.loads(pkg.read_text(encoding="utf-8")).get("version", "")
            match = _VERSION_RE.match(str(ver).strip())
            if match:
                return match.group(1)
        except (OSError, ValueError):
            pass
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run([str(binary), "--version"], capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=10, creationflags=flags)
        if proc.returncode == 0:
            match = _VERSION_RE.search(proc.stdout or "")
            if match:
                return match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    return f"0.0.0+{binary_sha256[:8]}"


# --------------------------------------------------------------------------
# Tier 1: Capstone instruction-aware masking & signature scanning
# --------------------------------------------------------------------------

def mask_signature(sig: bytes, site_rva: int, pe: PeInfo) -> bytes:
    """Mask rel32 / RIP-relative displacement bytes accurately.

    Uses Capstone instruction details when available so every RIP-relative data
    reference and relative call/jump target is masked cleanly regardless of PE
    size. Falls back to an image-bounded sliding window when Capstone is absent.
    """
    n = len(sig)
    mask = bytearray(n)
    site_va = pe.image_base + site_rva
    image_end = pe.image_base + max(pe.size_of_image, 0x2000_0000)
    try:
        import capstone
        from capstone import x86 as cs_x86

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        covered = 0
        for insn in md.disasm(sig, site_va):
            off = insn.address - site_va
            end = off + insn.size
            if end > n:
                break
            covered = end
            # Mask RIP-relative memory displacements (e.g., lea/mov [rip + disp32]).
            if insn.disp_size > 0 and insn.disp_offset > 0:
                if any(op.type == cs_x86.X86_OP_MEM and op.mem.base == cs_x86.X86_REG_RIP
                       for op in insn.operands):
                    for k in range(insn.disp_offset, min(insn.size, insn.disp_offset + insn.disp_size)):
                        mask[off + k] = 1
            # Mask relative call/jump immediate targets (e.g., call rel32, jmp rel32, jcc rel32).
            if insn.imm_size > 0 and insn.imm_offset > 0:
                is_branch = (insn.mnemonic == "call" or insn.mnemonic.startswith("j"))
                if is_branch:
                    for k in range(insn.imm_offset, min(insn.size, insn.imm_offset + insn.imm_size)):
                        mask[off + k] = 1
        # Mask any trailing truncated instruction bytes so they never cause false mismatches.
        for k in range(covered, n):
            mask[k] = 1
        return bytes(mask)
    except ImportError:
        pass

    for w in range(max(0, n - 3)):
        rel = struct.unpack_from("<i", sig, w)[0]
        target = site_va + w + 4 + rel
        if pe.image_base <= target < image_end:
            for k in range(4):
                mask[w + k] = 1
    return bytes(mask)


def scan_masked_signature(text_data: bytes, text_rva: int, sig: bytes, mask: bytes) -> list[int]:
    """Find every RVA in ``.text`` matching ``sig`` under wildcard ``mask``."""
    n = len(sig)
    if not n or n != len(mask):
        return []
    runs: list[tuple[int, int]] = []
    start = None
    for idx, masked in enumerate(mask + b"\x01"):
        if not masked and start is None:
            start = idx
        elif masked and start is not None:
            runs.append((idx - start, start))
            start = None
    if not runs:
        return []
    run_len, run_off = max(runs)
    if run_len < 3:
        return []
    needle = sig[run_off:run_off + run_len]
    hits: list[int] = []
    cursor = 0
    limit = len(text_data) - n
    while True:
        found = text_data.find(needle, cursor)
        if found < 0:
            break
        pos = found - run_off
        if 0 <= pos <= limit and all(mask[k] or text_data[pos + k] == sig[k] for k in range(n)):
            hits.append(text_rva + pos)
        cursor = found + 1
    return hits


def extract_adapt_metadata(binary: Path, request_rva: int) -> dict:
    """Capture offline Tier-0 & Tier-1 anchor signatures from a verified binary."""
    pe = parse_pe(binary)
    commit = bun_commit(binary, pe)
    tag = bun_release_tag(binary, commit)
    sigs = []
    for length in SIGNATURE_LENGTHS:
        try:
            raw = read_rva(binary, pe, request_rva, length)
            mask = mask_signature(raw, request_rva, pe)
            sigs.append({"length": length, "sig_hex": raw.hex(), "mask_hex": mask.hex()})
        except ValueError:
            break
    return {
        "text_sha256": text_section_sha256(binary, pe),
        "bun_commit": commit,
        "bun_tag": tag,
        "request_signatures": sigs,
    }


# --------------------------------------------------------------------------
# Tier 2: Official Bun profile symbol-level matching
# --------------------------------------------------------------------------

def _extract_func_features(path: Path, cache_file: Path) -> dict[int, tuple]:
    if cache_file.is_file():
        with cache_file.open("rb") as stream:
            return pickle.load(stream)
    import capstone

    pe = parse_pe(path)
    text = pe.section(".text")
    if text is None:
        raise ValueError(f".text missing in {path}")
    code = section_bytes(path, text)
    base = text.virtual_address
    funcs = pdata_functions(path, pe)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.skipdata = True
    table: dict[int, tuple] = {}
    for begin, end in funcs:
        if not (base <= begin < base + len(code)) or end - begin > (1 << 20):
            continue
        chunk = code[begin - base:end - base]
        norm: list[str] = []
        mnems: list[str] = []
        calls = 0
        for _, _, mnem, ops in md.disasm_lite(chunk, begin):
            mnems.append(mnem)
            if mnem == "call":
                calls += 1
            norm.append(mnem + " " + _HEX_RE.sub("N", ops))
        digest = hashlib.sha1("\n".join(norm).encode()).hexdigest()
        table[begin] = (end - begin, digest, calls, " ".join(mnems[:64]), chunk[:16].hex())
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = cache_file.with_suffix(".tmp")
    with tmp.open("wb") as stream:
        pickle.dump(table, stream)
    os.replace(tmp, cache_file)
    return table


def _load_map_names(map_path: Path) -> dict[int, str]:
    names: dict[int, str] = {}
    with map_path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = _MAP_LINE_RE.match(line)
            if match:
                rva = int(match.group(2), 16) - 0x140000000
                names.setdefault(rva, match.group(1))
    return names


def _resolve_bun_profile(tag: str, cache_dir: Path, *, allow_download: bool = True,
                         extra_cache_dirs: Sequence[Path] = ()) -> tuple[Path, Path] | None:
    if not tag.startswith("bun-v") or not all(ch.isalnum() or ch in ".-" for ch in tag):
        raise ValueError(f"invalid Bun release tag: {tag}")
    for root in (cache_dir, *extra_cache_dirs):
        candidate_exe = root / tag / "bun.exe"
        candidate_map = root / tag / "bun-profile.map"
        if candidate_exe.is_file() and candidate_map.is_file():
            return candidate_exe, candidate_map
    if not allow_download:
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / f"{tag}-windows-x64-profile.zip"
    if not archive.is_file():
        url = f"https://github.com/oven-sh/bun/releases/download/{tag}/bun-windows-x64-profile.zip"
        partial = cache_dir / f"{tag}-windows-x64-profile.zip.part"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "transpect-adapt/1"})
            with urllib.request.urlopen(req, timeout=90) as response, partial.open("wb") as out:
                total = 0
                while block := response.read(1 << 20):
                    total += len(block)
                    if total > 650_000_000:
                        raise ValueError("profile archive exceeds size limit")
                    out.write(block)
            if not zipfile.is_zipfile(partial):
                raise ValueError("downloaded Bun profile is not a ZIP archive")
            os.replace(partial, archive)
        finally:
            partial.unlink(missing_ok=True)
    extract_dir = cache_dir / tag
    extract_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        entries = zf.infolist()
        exe_entries = [m for m in entries if Path(m.filename).name.lower() == "bun-profile.exe"]
        map_entries = [m for m in entries if Path(m.filename).name.lower() == "bun-profile.map"]
        if len(exe_entries) != 1 or len(map_entries) != 1:
            raise ValueError("Bun profile archive missing bun-profile.exe or bun-profile.map")
        for entry, dest_name in ((exe_entries[0], "bun.exe"), (map_entries[0], "bun-profile.map")):
            if entry.file_size > 550_000_000:
                raise ValueError("profile archive member exceeds size limit")
            dest = extract_dir / dest_name
            if not dest.is_file():
                tmp = dest.with_suffix(".part")
                try:
                    with zf.open(entry) as src, tmp.open("wb") as out:
                        while block := src.read(1 << 20):
                            out.write(block)
                    os.replace(tmp, dest)
                finally:
                    tmp.unlink(missing_ok=True)
    return extract_dir / "bun.exe", extract_dir / "bun-profile.map"


def _locate_tier2_profile(target: Path, target_sha: str, pe: PeInfo, starts: set[int],
                          cache_dir: Path, *, allow_download: bool = True,
                          extra_cache_dirs: Sequence[Path] = (),
                          symbol_pattern: str = DEFAULT_SYMBOL_PATTERN,
                          log: Callable[[str], None] = lambda _m: None) -> list[Candidate]:
    try:
        import capstone  # noqa: F401
    except ImportError:
        return []
    commit = bun_commit(target, pe)
    tag = bun_release_tag(target, commit)
    if not tag:
        return []
    profile = _resolve_bun_profile(tag, cache_dir, allow_download=allow_download,
                                   extra_cache_dirs=extra_cache_dirs)
    if profile is None:
        return []
    profile_exe, profile_map = profile
    from .desktop_service import file_sha256

    feat_dir = cache_dir / "features"
    prof_sha = file_sha256(profile_exe)
    log(f"[Claude adapt] Tier 2: 比对官方 {tag} profile 符号特征…")
    prof_table = _extract_func_features(profile_exe, feat_dir / f"{prof_sha[:16]}.pkl")
    target_table = _extract_func_features(target, feat_dir / f"{target_sha[:16]}.pkl")
    names = _load_map_names(profile_map)
    rx = re.compile(symbol_pattern, re.I)
    named = {rva: feat for rva, feat in prof_table.items() if rx.search(names.get(rva, ""))}
    if not named:
        return []
    prof_counts = Counter(v[1] for v in prof_table.values())
    target_counts = Counter(v[1] for v in target_table.values())
    rows: list[dict] = []
    for tr, tv in target_table.items():
        if tr not in starts:
            continue
        for pr, pv in named.items():
            exact = tv[1] == pv[1]
            if not exact and (abs(pv[0] - tv[0]) > max(96, tv[0] // 3)
                              or abs(pv[2] - tv[2]) > 4):
                continue
            ratio = (1.0 if exact else difflib.SequenceMatcher(
                None, pv[3].split(), tv[3].split()).ratio())
            if ratio < (1.0 if exact else 0.78):
                continue
            unique = exact and prof_counts[pv[1]] == 1 and target_counts[tv[1]] == 1
            rows.append({
                "target_rva": tr,
                "profile_rva": pr,
                "symbol": names[pr],
                "exact": exact,
                "unique_digest": unique,
                "similarity": round(ratio, 4),
                "size_delta": abs(pv[0] - tv[0]),
                "call_delta": abs(pv[2] - tv[2]),
            })
    rows.sort(key=lambda x: (not x["unique_digest"], not x["exact"],
                             -x["similarity"], x["size_delta"],
                             x["call_delta"], x["target_rva"]))
    candidates: list[Candidate] = []
    seen_rvas: set[int] = set()
    for row in rows:
        if row["target_rva"] in seen_rvas:
            continue
        seen_rvas.add(row["target_rva"])
        method = "bun_profile_exact" if row["unique_digest"] else "bun_profile_fuzzy"
        candidates.append(Candidate(
            rva=row["target_rva"],
            tier="tier2",
            method=method,
            detail={"bun_tag": tag, "symbol": row["symbol"],
                    "similarity": row["similarity"], "unique_digest": row["unique_digest"]},
        ))
        if row["unique_digest"] or len(candidates) >= 3:
            break
    return candidates


# --------------------------------------------------------------------------
# Tier 3: Pure dynamic WSASend backtrace + Frida plaintext write oracle
# --------------------------------------------------------------------------

_CERT_CONFIG = """[req]
prompt = no
distinguished_name = dn
x509_extensions = v3_req
[dn]
CN = localhost
[v3_req]
subjectAltName = IP:127.0.0.1,DNS:localhost
basicConstraints = CA:TRUE
keyUsage = digitalSignature,keyEncipherment,keyCertSign
extendedKeyUsage = serverAuth
"""

_FRIDA_WSASEND_SCRIPT = r"""
const mod = Process.findModuleByName("claude.exe");
const base = mod.base;
const end = base.add(mod.size);
let captured = 0;

function recordStack(ctx, tag) {
  if (captured >= 6) return;
  const frames = [];
  for (const mode of [Backtracer.ACCURATE, Backtracer.FUZZY]) {
    try {
      const bt = Thread.backtrace(ctx, mode);
      for (const addr of bt) {
        if (addr.compare(base) >= 0 && addr.compare(end) < 0) {
          frames.push(addr.sub(base).toUInt32());
        }
      }
    } catch (e) {}
  }
  if (frames.length > 0) {
    captured++;
    send({t: "STACK", tag: tag, frames: frames});
  }
}

const wsasend = Module.findExportByName("ws2_32.dll", "WSASend");
if (wsasend) {
  Interceptor.attach(wsasend, {
    onEnter(args) {
      try {
        const count = args[2].toUInt32();
        if (count > 0 && count < 64) {
          const bufLen = args[1].readU32();
          const bufPtr = args[1].add(Process.pointerSize).readPointer();
          if (bufLen >= 32 && !bufPtr.isNull()) {
            const first = bufPtr.readU8();
            if (first === 0x17 || bufLen >= 64) {
              recordStack(this.context, "WSASend");
            }
          }
        }
      } catch (e) {}
    }
  });
}
const sendfn = Module.findExportByName("ws2_32.dll", "send");
if (sendfn) {
  Interceptor.attach(sendfn, {
    onEnter(args) {
      const len = args[2].toInt32();
      if (len >= 32) recordStack(this.context, "send");
    }
  });
}
send({t: "READY"});
"""

_FRIDA_VERIFY_WRITERS_SCRIPT = r"""
const mod = Process.findModuleByName("claude.exe");
const base = mod.base;
const rvas = %(rvas)s;

function readPrefix(ptr, len) {
  if (ptr.isNull() || len < 16 || len > 16777216) return "";
  try {
    const take = Math.min(len, 128);
    const arr = new Uint8Array(ptr.readByteArray(take));
    let out = "";
    for (let i = 0; i < arr.length; i++) {
      const c = arr[i];
      out += (c >= 32 && c < 127) ? String.fromCharCode(c) : ".";
    }
    return out;
  } catch (e) {
    return "";
  }
}

rvas.forEach(rva => {
  const off = "0x" + rva.toString(16);
  try {
    Interceptor.attach(base.add(rva), {
      onEnter(args) {
        const len = args[2].toUInt32();
        const s = readPrefix(args[1], len);
        if (s.startsWith("POST ") && s.includes("/v1/messages")) {
          send({t: "WRITE_HIT", rva: rva, off: off, len: len, sample: s.slice(0, 96)});
        }
      }
    });
  } catch (e) {}
});
send({t: "READY"});
"""


def write_self_signed_localhost_cert(
    cert_path: Path,
    key_path: Path,
    *,
    openssl: str | None = None,
) -> None:
    """Write a self-signed 127.0.0.1/localhost TLS cert using openssl or cryptography."""
    if openssl:
        cfg = cert_path.parent / "openssl.cnf"
        cfg.write_text(_CERT_CONFIG, encoding="ascii")
        openssl_env = {
            name: value
            for name, value in os.environ.items()
            if name.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP"}
        }
        openssl_env["OPENSSL_CONF"] = str(cfg)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        result = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key_path), "-out", str(cert_path), "-days", "1",
             "-config", str(cfg), "-extensions", "v3_req"],
            capture_output=True, text=True, env=openssl_env, creationflags=flags,
        )
        if result.returncode == 0:
            return
    from datetime import timedelta, timezone
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    pub = private_key.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(pub), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class _MinimalLocalTlsOrigin:
    """Minimal non-forwarding local HTTPS sink for Tier 3 dynamic discovery."""

    def __init__(self, directory: Path, openssl: str = ""):
        cert = directory / "origin.pem"
        key = directory / "origin.key"
        write_self_signed_localhost_cert(cert, key, openssl=openssl or None)
        self.cert = cert
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.server.listen(16)
        self.server.settimeout(0.25)
        self.stop_event = threading.Event()
        self.received_post = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                raw, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw,), daemon=True).start()

    def _handle(self, raw: socket.socket) -> None:
        try:
            raw.settimeout(3.0)
            with self.context.wrap_socket(raw, server_side=True) as conn:
                data = conn.recv(65536)
                if data.startswith(b"POST "):
                    self.received_post = True
                conn.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 31\r\nConnection: close\r\n\r\n"
                    b'{"type":"error","error":"stop"}'
                )
        except OSError:
            pass
        finally:
            try:
                raw.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_event.set()
        try:
            self.server.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _isolated_probe_env(directory: Path, origin: _MinimalLocalTlsOrigin) -> dict[str, str]:
    home = directory / "home"
    appdata = directory / "appdata"
    local = directory / "local"
    for folder in (home, appdata, local):
        folder.mkdir(parents=True, exist_ok=True)
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith(("ANTHROPIC_", "CLAUDE_", "HTTP_PROXY",
                                       "HTTPS_PROXY", "ALL_PROXY", "NODE_EXTRA_CA_CERTS",
                                       "SSL_CERT_", "TTRACE_"))
    }
    env.update({
        "USERPROFILE": str(home),
        "HOME": str(home),
        "APPDATA": str(appdata),
        "LOCALAPPDATA": str(local),
        "ANTHROPIC_BASE_URL": f"https://127.0.0.1:{origin.port}",
        "ANTHROPIC_AUTH_TOKEN": "ttrace-tier3-synthetic-token",
        "NODE_EXTRA_CA_CERTS": str(origin.cert),
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_GZIP_REQUEST_BODIES": "0",
        "CLAUDE_CODE_MAX_RETRIES": "0",
        "NO_PROXY": "127.0.0.1,localhost",
    })
    (directory / "settings.json").write_text(json.dumps({"env": {
        "ANTHROPIC_BASE_URL": env["ANTHROPIC_BASE_URL"],
        "NODE_EXTRA_CA_CERTS": env["NODE_EXTRA_CA_CERTS"],
        "ANTHROPIC_AUTH_TOKEN": env["ANTHROPIC_AUTH_TOKEN"],
    }}), encoding="utf-8")
    return env


def _locate_tier3_dynamic(target: Path, funcs: Sequence[tuple[int, int]],
                          *, log: Callable[[str], None] = lambda _m: None) -> list[Candidate]:
    """Offline dynamic fallback: WSASend stack backtrace -> plaintext writer verification."""
    try:
        import frida
    except ImportError:
        return []
    openssl = shutil.which("openssl") or ""
    log("[Claude adapt] Tier 3: 运行本地隔离 WSASend 栈回溯定位写函数…")
    with tempfile.TemporaryDirectory(prefix="ttrace-cc-t3-") as temp:
        directory = Path(temp)
        origin = _MinimalLocalTlsOrigin(directory, openssl)
        try:
            env = _isolated_probe_env(directory, origin)
            argv = [str(target), "-p", "Reply OK", "--max-turns", "1",
                    "--no-session-persistence", "--tools", "",
                    "--settings", str(directory / "settings.json")]
            device = frida.get_local_device()
            messages: list[dict] = []

            def run_frida(script_source: str, timeout_s: float = 20.0) -> list[dict]:
                msgs: list[dict] = []
                pid = device.spawn(argv, env=env, cwd=str(directory))
                session = device.attach(pid)
                script = session.create_script(script_source)
                script.on("message", lambda msg, _data: msgs.append(msg.get("payload", {}))
                          if msg.get("type") == "send" else None)
                script.load()
                device.resume(pid)
                deadline = time.monotonic() + timeout_s
                try:
                    while time.monotonic() < deadline:
                        if any(m.get("t") == "WRITE_HIT" for m in msgs):
                            time.sleep(0.5)
                            break
                        if sum(1 for m in msgs if m.get("t") == "STACK") >= 2:
                            time.sleep(0.5)
                            break
                        time.sleep(0.2)
                finally:
                    try:
                        session.detach()
                    except Exception:
                        pass
                    try:
                        device.kill(pid)
                    except Exception:
                        pass
                return msgs

            messages = run_frida(_FRIDA_WSASEND_SCRIPT, timeout_s=22.0)
            frame_starts: list[int] = []
            seen: set[int] = set()
            for msg in messages:
                if msg.get("t") != "STACK":
                    continue
                for rva in msg.get("frames", []):
                    start = pdata_function_start(funcs, int(rva))
                    if start is not None and start not in seen:
                        seen.add(start)
                        frame_starts.append(start)
            if not frame_starts:
                return []
            probe_rvas = frame_starts[:24]
            log(f"[Claude adapt] Tier 3: 捕获 {len(probe_rvas)} 个调用栈候选函数，正在验证明文写入 ABI…")
            hit_msgs = run_frida(_FRIDA_VERIFY_WRITERS_SCRIPT % {"rvas": probe_rvas}, timeout_s=22.0)
            hit_set = {int(m["rva"]) for m in hit_msgs if m.get("t") == "WRITE_HIT"}
            # Preserve stack order (closest to WSASend first)
            ordered = [rva for rva in probe_rvas if rva in hit_set]
            return [Candidate(rva=rva, tier="tier3", method="wsasend_backtrace_frida",
                              detail={"stack_rank": idx})
                    for idx, rva in enumerate(ordered[:4])]
        finally:
            origin.close()


# --------------------------------------------------------------------------
# Combined 4-tier locator
# --------------------------------------------------------------------------

def locate_request_candidates(
    target: Path,
    baselines: Sequence[dict],
    *,
    cache_dir: Path,
    extra_cache_dirs: Sequence[Path] = (),
    allow_profile_download: bool = True,
    allow_dynamic_tier3: bool = True,
    log: Callable[[str], None] = lambda _m: None,
) -> list[Candidate]:
    """Return ordered candidate RVAs for ``NewSocketHandler<true>::write``."""
    from .desktop_service import file_sha256

    target = Path(target).resolve(strict=True)
    pe = parse_pe(target)
    text_sec = pe.section(".text")
    if text_sec is None:
        raise ValueError(f".text missing in {target}")
    funcs = pdata_functions(target, pe)
    starts = {begin for begin, _ in funcs}
    target_sha = file_sha256(target)
    target_text_sha = text_section_sha256(target, pe)

    candidates: list[Candidate] = []
    seen_rvas: set[int] = set()

    def add(cand: Candidate) -> None:
        if cand.rva not in seen_rvas and cand.rva in starts:
            seen_rvas.add(cand.rva)
            candidates.append(cand)

    # Tier 0: identical native .text + .pdata digest (JS-only Claude updates)
    for base in baselines:
        adapt = base.get("adapt") or {}
        if adapt.get("text_sha256") != target_text_sha:
            continue
        req = (base.get("hooks") or {}).get("request") or {}
        if not req.get("rva") or not req.get("prefix_hex"):
            continue
        rva = int(req["rva"], 16)
        prefix = bytes.fromhex(req["prefix_hex"])
        try:
            if rva in starts and read_rva(target, pe, rva, len(prefix)) == prefix:
                add(Candidate(rva=rva, tier="tier0", method="identical_text_section",
                              detail={"from_version": base.get("claude_code_version", "")}))
                return candidates
        except ValueError:
            continue

    # Tier 1: Capstone masked fingerprints from all known baseline pins
    text_data: bytes | None = None
    for base in baselines:
        adapt = base.get("adapt") or {}
        sigs = adapt.get("request_signatures") or []
        if not sigs:
            continue
        if text_data is None:
            text_data = section_bytes(target, text_sec)
        for spec in sorted(sigs, key=lambda item: int(item.get("length", 0))):
            sig = bytes.fromhex(spec["sig_hex"])
            mask = bytes.fromhex(spec["mask_hex"])
            hits = [rva for rva in scan_masked_signature(text_data, text_sec.virtual_address, sig, mask)
                    if rva in starts]
            if len(hits) == 1:
                add(Candidate(rva=hits[0], tier="tier1", method="masked_fingerprint",
                              detail={"length": len(sig),
                                      "from_version": base.get("claude_code_version", "")}))
                return candidates
            if 1 < len(hits) <= 4 and spec is sigs[-1]:
                for hit in hits:
                    add(Candidate(rva=hit, tier="tier1", method="masked_fingerprint_multi",
                                  detail={"length": len(sig), "hit_count": len(hits)}))

    # Tier 2: Official Bun profile symbol match
    try:
        tier2 = _locate_tier2_profile(
            target, target_sha, pe, starts, cache_dir,
            allow_download=allow_profile_download,
            extra_cache_dirs=extra_cache_dirs,
            log=log,
        )
        for cand in tier2:
            add(cand)
        if any(c.method == "bun_profile_exact" for c in tier2):
            return candidates
    except Exception as error:
        log(f"[Claude adapt] Tier 2 跳过：{type(error).__name__}: {error}")

    # Tier 3: Pure dynamic WSASend stack backtrace + Frida plaintext write check
    if allow_dynamic_tier3 and not candidates:
        try:
            for cand in _locate_tier3_dynamic(target, funcs, log=log):
                add(cand)
        except Exception as error:
            log(f"[Claude adapt] Tier 3 跳过：{type(error).__name__}: {error}")

    return candidates


# --------------------------------------------------------------------------
# Primary Tier: Pure-static BoringSSL dual-layer locator (SSL_write +
# ERR_put_error + tls_seal_record + optional SSL_free)
# --------------------------------------------------------------------------

_LEA_RIP_RE = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....", re.DOTALL)


def _find_cstr_rva(rdata_bytes: bytes, rdata_rva: int, suffix: bytes) -> int | None:
    pos = rdata_bytes.find(suffix)
    if pos < 0:
        return None
    start = rdata_bytes.rfind(b"\x00", 0, pos) + 1
    return rdata_rva + start


def locate_boringssl_hooks(
    binary: Path,
    *,
    log: Callable[[str], None] = lambda _m: None,
) -> dict[str, dict[str, str]] | None:
    """Locate BoringSSL ``SSL_write``, ``ERR_put_error``, ``tls_seal_record`` (and ``SSL_free``).

    Purely static (~1.5s on a 387 MB Bun executable, zero Frida / zero network downloads):
      - Anchors on BoringSSL's compiled-in ``ssl_lib.cc`` and ``tls_record.cc`` paths in ``.rdata``
      - Matches immutable OpenSSL/BoringSSL ``ERR_put_error`` reason codes + vtable dispatch
    """
    try:
        import capstone
        from capstone import x86 as cs_x86
    except ImportError:
        return None

    binary = Path(binary).resolve(strict=True)
    pe = parse_pe(binary)
    text_sec = pe.section(".text")
    rdata_sec = pe.section(".rdata")
    if text_sec is None or rdata_sec is None:
        return None

    rdata_bytes = section_bytes(binary, rdata_sec)
    a_ssllib = _find_cstr_rva(rdata_bytes, rdata_sec.virtual_address, b"ssl_lib.cc")
    a_tlsrec = _find_cstr_rva(rdata_bytes, rdata_sec.virtual_address, b"tls_record.cc")
    if a_ssllib is None or a_tlsrec is None:
        return None

    log("[Claude adapt] BoringSSL 静态定位：扫描 ssl_lib.cc / tls_record.cc 锚点…")
    text_bytes = section_bytes(binary, text_sec)
    text_rva = text_sec.virtual_address
    funcs = pdata_functions(binary, pe)
    func_map = dict(funcs)

    targets = {a_ssllib: "ssl_lib", a_tlsrec: "tls_record"}
    min_a, max_a = min(targets) - 4, max(targets) + 4
    by_key: dict[str, set[int]] = {"ssl_lib": set(), "tls_record": set()}
    for match in _LEA_RIP_RE.finditer(text_bytes):
        ins_rva = text_rva + match.start()
        disp = struct.unpack_from("<i", text_bytes, match.start() + 3)[0]
        tgt = ins_rva + 7 + disp
        if min_a <= tgt <= max_a and tgt in targets:
            fn = pdata_function_start(funcs, ins_rva)
            if fn is not None:
                by_key[targets[tgt]].add(fn)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def disasm_fn(fn_rva: int) -> list:
        end = func_map[fn_rva]
        return list(md.disasm(text_bytes[fn_rva - text_rva:end - text_rva], pe.image_base + fn_rva))

    # 1. Identify SSL_write and ERR_put_error inside ssl_lib.cc functions
    ssl_write_rvas: list[int] = []
    err_put_rva: int | None = None
    for fn in sorted(by_key["ssl_lib"]):
        insns = disasm_fn(fn)
        reasons: set[int] = set()
        has_vtable_48 = False
        local_err_calls: list[int] = []
        for idx, ins in enumerate(insns):
            if (ins.mnemonic == "mov" and len(ins.operands) == 2
                    and ins.operands[1].type == cs_x86.X86_OP_MEM
                    and ins.operands[1].mem.disp == 0x48):
                has_vtable_48 = True
            if (ins.mnemonic == "lea" and len(ins.operands) == 2
                    and ins.operands[1].type == cs_x86.X86_OP_MEM
                    and ins.operands[1].mem.base == cs_x86.X86_REG_RIP):
                tgt = (ins.address + ins.size + ins.operands[1].mem.disp) - pe.image_base
                if tgt == a_ssllib:
                    for k in range(max(0, idx - 5), min(len(insns), idx + 7)):
                        ik = insns[k]
                        if (ik.mnemonic == "mov" and len(ik.operands) == 2
                                and ik.operands[1].type == cs_x86.X86_OP_IMM
                                and ik.op_str.startswith("r8d,")):
                            reasons.add(ik.operands[1].imm)
                        if (k > idx and ik.mnemonic == "call" and ik.operands
                                and ik.operands[0].type == cs_x86.X86_OP_IMM):
                            local_err_calls.append(ik.operands[0].imm - pe.image_base)
                            break
        if {0x42, 0xd7, 0xe2} <= reasons and has_vtable_48:
            ssl_write_rvas.append(fn)
            if local_err_calls:
                err_put_rva = local_err_calls[0]

    # 2. Identify tls_seal_record inside tls_record.cc functions
    seal_rvas: list[int] = []
    for fn in sorted(by_key["tls_record"]):
        insns = disasm_fn(fn)
        reasons = set()
        for idx, ins in enumerate(insns):
            if (ins.mnemonic == "lea" and len(ins.operands) == 2
                    and ins.operands[1].type == cs_x86.X86_OP_MEM
                    and ins.operands[1].mem.base == cs_x86.X86_REG_RIP):
                tgt = (ins.address + ins.size + ins.operands[1].mem.disp) - pe.image_base
                if tgt == a_tlsrec:
                    for k in range(max(0, idx - 5), min(len(insns), idx + 7)):
                        ik = insns[k]
                        if (ik.mnemonic == "mov" and len(ik.operands) == 2
                                and ik.operands[1].type == cs_x86.X86_OP_IMM
                                and ik.op_str.startswith("r8d,")):
                            reasons.add(ik.operands[1].imm)
        if {189, 200, 121} <= reasons:
            seal_rvas.append(fn)

    if len(ssl_write_rvas) != 1 or err_put_rva is None or len(seal_rvas) != 1:
        log(f"[Claude adapt] BoringSSL 锚点不完整: ssl_write={ssl_write_rvas} "
            f"err_put_error={err_put_rva} tls_seal_record={seal_rvas}")
        return None

    ssl_write_rva = ssl_write_rvas[0]
    seal_rva = seal_rvas[0]

    # 3. Optional SSL_free discovery: small null-checked function in [ssl_write - 0x4000, ssl_write)
    #    called directly by one of SSL_write's callers (e.g. Bun's Zig TLS wrapper cleanup path).
    ssl_free_rva: int | None = None
    ssl_write_callers: set[int] = set()
    for match in re.finditer(rb"[\xe8\xe9]....", text_bytes, re.DOTALL):
        ins_rva = text_rva + match.start()
        rel = struct.unpack_from("<i", text_bytes, match.start() + 1)[0]
        if ins_rva + 5 + rel == ssl_write_rva:
            caller = pdata_function_start(funcs, ins_rva)
            if caller is not None:
                ssl_write_callers.add(caller)
    free_cands: set[int] = set()
    for caller in ssl_write_callers:
        for ins in disasm_fn(caller):
            if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
                callee = ins.operands[0].imm - pe.image_base
                if callee in func_map and (ssl_write_rva - 0x4000) <= callee < ssl_write_rva:
                    size = func_map[callee] - callee
                    if 80 <= size <= 320:
                        head = disasm_fn(callee)[:8]
                        has_null_guard = any(
                            head[i].mnemonic == "test" and head[i].op_str == "rcx, rcx"
                            and i + 1 < len(head) and head[i + 1].mnemonic == "je"
                            for i in range(len(head))
                        )
                        if has_null_guard:
                            free_cands.add(callee)
    if len(free_cands) == 1:
        ssl_free_rva = next(iter(free_cands))

    hooks: dict[str, dict[str, str]] = {
        "ssl_write": {"rva": hex(ssl_write_rva), "prefix_hex": read_rva(binary, pe, ssl_write_rva, 16).hex()},
        "err_put_error": {"rva": hex(err_put_rva), "prefix_hex": read_rva(binary, pe, err_put_rva, 16).hex()},
        "tls_seal_record": {"rva": hex(seal_rva), "prefix_hex": read_rva(binary, pe, seal_rva, 16).hex()},
    }
    if ssl_free_rva is not None:
        hooks["ssl_free"] = {"rva": hex(ssl_free_rva), "prefix_hex": read_rva(binary, pe, ssl_free_rva, 16).hex()}
    log(f"[Claude adapt] BoringSSL 双层锚点命中: "
        + " ".join(f"{k}={v['rva']}" for k, v in hooks.items()))
    return hooks


# --------------------------------------------------------------------------
# Real-DLL isolated zero-egress self-verification & local pin stamping
# --------------------------------------------------------------------------

_TRANSIENT_PROBE_ERRORS = (
    "WinError 24",
    "WinError 299",
    "WinError 5",
    "before its identity was established",
)


def _run_probe_case(script: str, extra_args: Sequence[str], *,
                    binary: Path, pin_path: Path, root: Path,
                    timeout_s: float = 150.0) -> dict:
    name = next(n for n, path, args in VERIFY_CASES
                if (path, args) == (script, tuple(extra_args)))
    cmd = [sys.executable, str(root / script), "--binary", str(binary), *extra_args]
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["TTRACE_PIN"] = str(pin_path.resolve())
    env.pop("TTRACE_CLAUDE_REDACT", None)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    last_row: dict = {}
    for attempt in range(2):
        began = time.monotonic()
        try:
            proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True,
                                  text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout_s, creationflags=flags)
        except subprocess.TimeoutExpired:
            return {"script": script, "args": list(extra_args), "result": "FAIL",
                    "exit_code": None, "elapsed_s": round(time.monotonic() - began, 2),
                    "error_tail": ["timeout"]}
        elapsed = round(time.monotonic() - began, 2)
        combined = proc.stdout + "\n" + proc.stderr
        checks = {}
        if type(proc.returncode) is int and proc.returncode == 0:
            try:
                checks = _probe_checks(name, read_report(proc.stdout))
            except (ValueError, RecursionError):
                pass
        passed = bool(checks)
        last_row = {
            "script": script,
            "args": list(extra_args),
            "result": "PASS" if passed else "FAIL",
            "exit_code": proc.returncode,
            "elapsed_s": elapsed,
            "checks": checks,
            "error_tail": [] if passed else ["probe failed or returned inconsistent evidence"],
        }
        if passed:
            return last_row
        if attempt == 0 and any(marker in combined for marker in _TRANSIENT_PROBE_ERRORS):
            time.sleep(0.5)
            continue
        return last_row
    return last_row


def adapt_claude_binary(
    binary: Path,
    *,
    root: Path | None = None,
    local_pin_dir: Path | None = None,
    cache_dir: Path | None = None,
    extra_cache_dirs: Sequence[Path] = (),
    allow_profile_download: bool = True,
    allow_dynamic_tier3: bool = True,
    force: bool = False,
    log: Callable[[str], None] = lambda _m: None,
) -> AdaptResult:
    """End-to-end auto-adapt one ``claude.exe``: locate -> build DLL -> self-verify -> stamp pin."""
    from . import claude_service as svc
    from .desktop_service import file_sha256

    root = Path(root or svc.ROOT)
    local_pin_dir = Path(local_pin_dir or svc.LOCAL_PIN_DIR)
    cache_dir = Path(cache_dir or (local_pin_dir.parent / "adapt-cache"))
    binary = Path(binary).resolve(strict=True)
    if binary.name.lower() != "claude.exe":
        raise ValueError(f"target is not claude.exe: {binary}")
    binary_sha = file_sha256(binary)
    version = detect_claude_version(binary, binary_sha)

    if not force:
        existing = svc.pin_for_binary(binary_sha, local_directory=local_pin_dir, root=root)
        if existing is not None:
            dll = svc.ensure_dll(existing, binary, root=root)
            if not svc.verified_dll_matches(existing, dll):
                raise ValueError("cached DLL differs from verified artifact")
            primary_hook = existing["hooks"].get("ssl_write") or existing["hooks"].get("request") or {}
            return AdaptResult(
                success=True,
                binary_sha256=binary_sha,
                version=existing["claude_code_version"],
                tier="cached",
                method="existing_valid_pin",
                rva=primary_hook.get("rva", ""),
                pin=existing,
                pin_path=existing.get("_path"),
                dll_path=dll,
            )

    baselines = svc.load_all_pins(local_directory=local_pin_dir, root=root)
    log(f"[Claude adapt] 开始适配 {version} (SHA {binary_sha[:12]}…)，基线 pin 数={len(baselines)}")

    pe = parse_pe(binary)
    attempts: list[dict] = []
    evidence_dir = local_pin_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    def _verify_and_stamp(
        hooks_map: dict[str, dict[str, str]],
        primary_rva_hex: str,
        tier: str,
        method: str,
        detail: dict,
        adapt_meta: dict,
    ) -> AdaptResult | None:
        candidate_pin_raw = {
            "schema": svc.PIN_SCHEMA,
            "claude_code_version": version,
            "binary": {"name": "claude.exe", "sha256": binary_sha},
            "hooks": hooks_map,
            "adapt": adapt_meta,
        }
        with tempfile.TemporaryDirectory(prefix="ttrace-cc-adapt-") as temp:
            temp_pin_path = Path(temp) / f"{version}-{binary_sha[:12]}.json"
            temp_pin_path.write_text(
                json.dumps(candidate_pin_raw, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            loaded = svc.load_pin(temp_pin_path)
            capability = capability_for_hooks(loaded["hooks"])
            sources = svc.auto_adapt_source_hashes(root)
            try:
                dll = svc.ensure_dll(loaded, binary, root=root)
                dll_sha = file_sha256(dll)
            except Exception as error:
                attempts.append({"rva": primary_rva_hex, "tier": tier, "method": method,
                                 "error": f"ensure_dll failed: {type(error).__name__}: {error}"})
                return None

            results: list[dict] = []
            all_passed = True
            for case_name, script, case_args in required_cases(capability):
                row = _run_probe_case(script, case_args, binary=binary,
                                      pin_path=temp_pin_path, root=root)
                row["name"] = case_name
                row["identity"] = {"binary_sha256": binary_sha, "pin_core_sha256": loaded["_sha256"],
                                   "dll_sha256": dll_sha}
                results.append(row)
                log(f"[Claude adapt]   [{row['result']}] {case_name} ({row['elapsed_s']}s)")
                if row["result"] != "PASS":
                    all_passed = False
                    break

            stamp_ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            evidence_path = evidence_dir / f"{binary_sha[:12]}-{stamp_ts}-{uuid.uuid4().hex}.jsonl"
            evidence_text = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in results)
            evidence_bytes = evidence_text.encode("utf-8")
            with evidence_path.open("xb") as out:
                out.write(evidence_bytes)

            if not all_passed:
                failed_case = results[-1]
                attempts.append({
                    "rva": primary_rva_hex, "tier": tier, "method": method,
                    "failed_case": failed_case["name"], "error_tail": failed_case["error_tail"],
                    "evidence": str(evidence_path),
                })
                return None

            stamped = {
                **candidate_pin_raw,
                "auto_adapted": {
                    "schema": AUTO_ADAPT_SCHEMA,
                    "suite_version": AUTO_ADAPT_SUITE_VERSION,
                    "adapted_at": datetime.now().isoformat(timespec="seconds"),
                    "tier": tier,
                    "method": method,
                    "detail": detail,
                    "capability": capability,
                    "passed": len(results),
                    "failed": 0,
                    "skipped": 0,
                    "cases": [row["name"] for row in results],
                    "evidence": evidence_path.name,
                    "evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
                    "dll": dll.name,
                    "dll_sha256": dll_sha,
                    "pin_core_sha256": loaded["_sha256"],
                    "binary_sha256": binary_sha,
                    "sources": sources,
                },
            }
            pin_path = local_pin_dir / f"{version}-{binary_sha[:12]}.json"
            pending = {**loaded, "auto_adapted": stamped["auto_adapted"]}
            if capability == "model_only":
                previous = svc.pin_for_binary(binary_sha, local_directory=local_pin_dir, root=root)
                if previous and previous.get("auto_adapted", {}).get("capability") == "dual_layer":
                    attempts.append({"tier": tier, "method": method,
                                     "error": "cannot replace verified dual layer with model-only evidence"})
                    return None
            if (file_sha256(binary) != binary_sha
                    or svc.load_pin(temp_pin_path)["_sha256"] != loaded["_sha256"]
                    or not svc.verified_dll_matches(pending, dll)
                    or not svc.auto_adapted_pin_valid(pending, root=root, evidence_dir=evidence_dir)):
                attempts.append({"tier": tier, "method": method,
                                 "error": "verification inputs changed or evidence incomplete"})
                return None
            _atomic_write_json(pin_path, stamped)
            final_pin = svc.load_pin(pin_path)
            scope = "双层检查" if capability == "dual_layer" else "仅模型路径，有限防护"
            log(f"[Claude adapt] {version} 通过 {len(results)} 项隔离自验（{scope}）")
            return AdaptResult(
                success=True,
                binary_sha256=binary_sha,
                version=version,
                tier=tier,
                method=method,
                rva=primary_rva_hex,
                pin=final_pin,
                pin_path=pin_path,
                dll_path=dll,
                evidence_path=evidence_path,
                attempts=tuple(attempts),
            )

    # Primary path: pure-static BoringSSL SSL_write + tls_seal_record + WinSock dual-layer gate
    bssl_hooks = locate_boringssl_hooks(binary, log=log)
    if bssl_hooks is not None:
        ssl_rva_hex = bssl_hooks["ssl_write"]["rva"]
        log(f"[Claude adapt] 验证 BoringSSL + WinSock 双层候选 ssl_write={ssl_rva_hex}…")
        bssl_meta = {
            "text_sha256": text_section_sha256(binary, pe),
            "bun_commit": bun_commit(binary, pe),
            "bun_tag": bun_release_tag(binary, bun_commit(binary, pe)),
            "architecture": "boringssl_winsock_dual_layer",
        }
        verified = _verify_and_stamp(
            bssl_hooks, ssl_rva_hex, "tier1_boringssl", "boringssl_dual_layer_static",
            {"hooks": {k: v["rva"] for k, v in bssl_hooks.items()}}, bssl_meta,
        )
        if verified is not None:
            return verified
        # An observed dual-layer failure cannot be cleared with a smaller suite.
        return AdaptResult(success=False, binary_sha256=binary_sha, version=version,
                           error="双层候选未通过自验，保留原验收记录", attempts=tuple(attempts))

    # Fallback path: legacy 4-tier NewSocketHandler::write relocation
    extra_caches = list(extra_cache_dirs)
    env_cache = os.environ.get("TTRACE_ADAPT_CACHE")
    if env_cache:
        extra_caches.append(Path(env_cache))
    if (root / "runs" / "adapt" / "cache").is_dir():
        extra_caches.append(root / "runs" / "adapt" / "cache")

    candidates = locate_request_candidates(
        binary,
        baselines,
        cache_dir=cache_dir,
        extra_cache_dirs=extra_caches,
        allow_profile_download=allow_profile_download,
        allow_dynamic_tier3=allow_dynamic_tier3,
        log=log,
    )
    if not candidates:
        return AdaptResult(
            success=False,
            binary_sha256=binary_sha,
            version=version,
            error="BoringSSL 双层定位及旧版四级定位均未找到有效写侧 Hook 候选 RVA",
            attempts=tuple(attempts),
        )

    for candidate in candidates:
        rva_hex = f"0x{candidate.rva:x}"
        log(f"[Claude adapt] 验证旧版候选 {rva_hex} ({candidate.tier}/{candidate.method})…")
        try:
            prefix_hex = read_rva(binary, pe, candidate.rva, 16).hex()
        except ValueError as error:
            attempts.append({"rva": rva_hex, "tier": candidate.tier, "method": candidate.method,
                             "error": f"read_rva failed: {error}"})
            continue
        adapt_meta = extract_adapt_metadata(binary, candidate.rva)
        verified = _verify_and_stamp(
            {"request": {"rva": rva_hex, "prefix_hex": prefix_hex}},
            rva_hex, candidate.tier, candidate.method, candidate.detail, adapt_meta,
        )
        if verified is not None:
            return verified

    last_err = attempts[-1] if attempts else {}
    return AdaptResult(
        success=False,
        binary_sha256=binary_sha,
        version=version,
        error=f"所有候选均未通过真实 DLL 隔离自验：{last_err}",
        attempts=tuple(attempts),
    )
