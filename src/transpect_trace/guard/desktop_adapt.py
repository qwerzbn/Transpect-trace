"""Multi-tier automatic reverse-engineering relocation & self-verification for Codex Desktop.

Given an unknown ``codex.exe`` (``app-server``) binary, this module:
  1. Locates all four hook RVAs (``http``, ``wss``, ``drop_headers``, ``api_error_map``)
     and extracts all five Rust enum ABI tags (``http_denied_tag``, ``wss_success_tag``,
     ``wss_denied_tag``, ``api_error_denied_tag``, ``api_error_build_tag``) statically:
       - Tier 0: Authenticode-stripped ``code_sha256`` match (identical re-signed build)
       - Tier 1: Multi-anchor RIP-relative string xrefs + Capstone CFG & jump-table
                 disassembly (handles 64-bit Rust niche discriminants & outlined helpers)
       - Tier 2: Masked fingerprint cross-check fallback for leaf helpers
  2. Compiles a dedicated Native Guard DLL bound to the candidate pin and binary SHA-256.
  3. Runs the 7-phase isolated zero-egress lifecycle lab across BOTH HTTP and WSS
     (attach deny/allow, controlled stop, reconnect deny/allow, lost-controller fail-closed,
     abandonment recovery, non-retry denial check, same PID alive throughout).
  4. Stamps and atomically writes a local pin to
     ``%LOCALAPPDATA%\\TranspectTrace\\desktop-guard\\pins\\`` only when every phase passes.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from datetime import datetime
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable, Sequence

from .claude_adapt import (
    PeInfo,
    mask_signature,
    parse_pe,
    pdata_function_start,
    pdata_functions,
    read_rva,
    scan_masked_signature,
    section_bytes,
)


DESKTOP_AUTO_ADAPT_SCHEMA = "transpect.desktop-guard.auto-adapted/1.0"
DESKTOP_AUTO_ADAPT_SUITE_VERSION = "desktop-auto-adapt/1"
VERIFY_TRANSPORTS = ("http", "wss")

_LEA_RIP_RE = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....", re.DOTALL)
_INVALID_PROMPT_TAIL_IMM = 0x74706D6F72705F64  # "d_prompt" in little-endian

_ANCHOR_PHRASES: tuple[tuple[str, bytes], ...] = (
    ("zstd", b"Compressed request body with zstd"),
    ("zstd_err", b"request compression was requested but content-encoding"),
    ("wss_enc", b"failed to encode websocket request"),
    ("cf", b"Access blocked by Cloudflare"),
    ("cyber", b"This request has been flagged for possible cybersecurity risk."),
    ("bio", b"This content was flagged for possible biological risk."),
    ("org_limit", b"organization_usage_limit_exceeded"),
    ("bad_img", b"The image data you provided does not represent a valid image."),
)

_TRANSIENT_ERRORS = (
    "WinError 24",
    "WinError 299",
    "WinError 5",
    "app-server initialize failed",
)


@dataclass(frozen=True)
class DesktopCandidate:
    hooks: dict[str, dict[str, str]]
    abi: dict[str, int]
    tier: str
    method: str
    detail: dict = field(default_factory=dict)


@dataclass(frozen=True)
class DesktopAdaptResult:
    success: bool
    binary_sha256: str
    code_sha256: str
    version: str
    backend_version: str = ""
    tier: str = ""
    method: str = ""
    pin: dict | None = None
    pin_path: Path | None = None
    dll_path: Path | None = None
    evidence_path: Path | None = None
    error: str = ""
    attempts: tuple[dict, ...] = ()


def detect_backend_version(binary: Path) -> str:
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run([str(binary), "--version"], capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=10, creationflags=flags)
        line = (proc.stdout or "").strip().splitlines()
        if proc.returncode == 0 and line and line[0].startswith("codex"):
            return line[0].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "codex-cli unknown"


def extract_desktop_adapt_metadata(binary: Path, hooks: dict[str, dict[str, str]]) -> dict:
    """Capture masked fingerprints for leaf helpers (notably ``drop_headers``)."""
    pe = parse_pe(binary)
    drop_rva = int(hooks["drop_headers"]["rva"], 16)
    drop_sigs = []
    for length in (32, 64):
        try:
            raw = read_rva(binary, pe, drop_rva, length)
            mask = mask_signature(raw, drop_rva, pe)
            drop_sigs.append({"length": length, "sig_hex": raw.hex(), "mask_hex": mask.hex()})
        except ValueError:
            break
    return {"drop_headers_signatures": drop_sigs}


# --------------------------------------------------------------------------
# Tier 1: Multi-anchor string xrefs + Capstone CFG & Rust ABI extraction
# --------------------------------------------------------------------------

def _scan_anchor_functions(
    text_bytes: bytes,
    text_rva: int,
    rdata_bytes: bytes,
    rdata_rva: int,
    funcs: Sequence[tuple[int, int]],
) -> dict[int, set[str]]:
    """Single-pass O(N) scan mapping each ``.pdata`` function start to referenced anchors."""
    anchors: list[tuple[int, int, str]] = []
    for key, phrase in _ANCHOR_PHRASES:
        cursor = 0
        for _ in range(5):
            pos = rdata_bytes.find(phrase, cursor)
            if pos < 0:
                break
            anchors.append((rdata_rva + pos, rdata_rva + pos + len(phrase), key))
            cursor = pos + 1
    if not anchors:
        return {}
    anchors.sort()
    starts = [item[0] for item in anchors]
    min_a = starts[0] - 32
    max_a = max(item[1] for item in anchors) + 32

    by_fn: dict[int, set[str]] = {}
    for match in _LEA_RIP_RE.finditer(text_bytes):
        ins_rva = text_rva + match.start()
        disp = struct.unpack_from("<i", text_bytes, match.start() + 3)[0]
        target = ins_rva + 7 + disp
        if min_a <= target <= max_a:
            idx = bisect.bisect_right(starts, target + 16) - 1
            while idx >= 0 and starts[idx] >= target - 256:
                a0, a1, key = anchors[idx]
                if a0 - 16 <= target < a1:
                    fn = pdata_function_start(funcs, ins_rva)
                    if fn is not None:
                        by_fn.setdefault(fn, set()).add(key)
                idx -= 1
    return by_fn


def _disasm_function(
    text_bytes: bytes, text_rva: int, pe: PeInfo, func_map: dict[int, int], fn_rva: int,
) -> list:
    import capstone

    end = func_map[fn_rva]
    chunk = text_bytes[fn_rva - text_rva:end - text_rva]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return list(md.disasm(chunk, pe.image_base + fn_rva))


def _direct_callees(insns: Sequence, image_base: int) -> list[int]:
    from capstone import x86 as cs_x86

    out: list[int] = []
    for ins in insns:
        if (ins.mnemonic == "call" and ins.operands
                and ins.operands[0].type == cs_x86.X86_OP_IMM):
            out.append(ins.operands[0].imm - image_base)
    return out


def _extract_http_drop_and_tag(
    text_bytes: bytes,
    text_rva: int,
    pe: PeInfo,
    func_map: dict[int, int],
    http_rva: int,
    drop_fp_hits: set[int],
) -> tuple[int, int] | None:
    """Extract ``(drop_headers_rva, http_denied_tag)`` directly from ``http`` CFG.

    In Codex's HTTP body preparation function, the error return path writes the
    owned String fields to ``[result + 8..24]``, stores ``HTTP_DENIED_TAG`` at
    ``[result]``, and immediately invokes ``drop_in_place<HeaderMap>(headers)``
    (a small leaf function).
    """
    from capstone import x86 as cs_x86

    insns = _disasm_function(text_bytes, text_rva, pe, func_map, http_rva)
    candidates: list[tuple[int, int, int]] = []  # (priority, drop_rva, tag)
    for i, ins in enumerate(insns):
        if not (ins.mnemonic == "call" and ins.operands
                and ins.operands[0].type == cs_x86.X86_OP_IMM):
            continue
        callee = ins.operands[0].imm - pe.image_base
        if callee not in func_map:
            continue
        size = func_map[callee] - callee
        if not (160 <= size <= 800):
            continue
        callee_insns = _disasm_function(text_bytes, text_rva, pe, func_map, callee)
        if _direct_callees(callee_insns, pe.image_base):
            continue  # drop_headers is a leaf function
        # Look back up to 6 instructions for `mov qword ptr [res_reg], <imm>`
        for j in range(max(0, i - 6), i):
            prev = insns[j]
            if (prev.mnemonic == "mov" and len(prev.operands) == 2
                    and prev.operands[0].type == cs_x86.X86_OP_MEM
                    and prev.operands[0].size == 8
                    and prev.operands[0].mem.disp == 0
                    and prev.operands[0].mem.index == 0
                    and prev.operands[1].type == cs_x86.X86_OP_IMM):
                # Check that neighboring instructions populate [res_reg + 8/16/24]
                base_reg = prev.operands[0].mem.base
                nearby_string_writes = sum(
                    1 for k in range(max(0, j - 6), j)
                    if insns[k].mnemonic.startswith("mov")
                    and insns[k].operands
                    and insns[k].operands[0].type == cs_x86.X86_OP_MEM
                    and insns[k].operands[0].mem.base == base_reg
                    and insns[k].operands[0].mem.disp in (8, 16, 24)
                )
                if nearby_string_writes >= 1:
                    tag = prev.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                    prio = 0 if callee in drop_fp_hits else 1
                    candidates.append((prio, callee, tag))
                    break
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    _, drop_rva, tag = candidates[0]
    return drop_rva, tag


def _extract_wss_success_tag(
    text_bytes: bytes,
    text_rva: int,
    pe: PeInfo,
    func_map: dict[int, int],
    rdata_bytes: bytes,
    rdata_rva: int,
    wss_rva: int,
) -> tuple[int, int | None] | None:
    """Extract ``(wss_success_tag, wss_stream_error_tag)`` from ``wss`` disassembly."""
    from capstone import x86 as cs_x86

    insns = _disasm_function(text_bytes, text_rva, pe, func_map, wss_rva)
    # 1. Identify the error tag associated with "failed to encode websocket request"
    err_pos = rdata_bytes.find(b"failed to encode websocket request")
    err_anchor = (rdata_rva + err_pos) if err_pos >= 0 else -1
    stream_err_tag: int | None = None
    err_idx: int | None = None
    for i, ins in enumerate(insns):
        if (ins.mnemonic == "lea" and len(ins.operands) == 2
                and ins.operands[1].type == cs_x86.X86_OP_MEM
                and ins.operands[1].mem.base == cs_x86.X86_REG_RIP):
            tgt = (ins.address + ins.size + ins.operands[1].mem.disp) - pe.image_base
            if err_anchor >= 0 and err_anchor - 16 <= tgt < err_anchor + 34:
                err_idx = i
                break
    if err_idx is not None:
        for j in range(err_idx, min(len(insns), err_idx + 40)):
            ins = insns[j]
            if (ins.mnemonic == "mov" and len(ins.operands) == 2
                    and ins.operands[1].type == cs_x86.X86_OP_IMM):
                val = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                # Either `mov qword ptr [res], tag` or `mov eax, tag; mov qword ptr [res], rax`
                if (ins.operands[0].type == cs_x86.X86_OP_MEM
                        and ins.operands[0].size == 8
                        and ins.operands[0].mem.disp == 0
                        and ins.operands[0].mem.index == 0
                        and val < 64):
                    stream_err_tag = val
                    break
                if (ins.operands[0].type == cs_x86.X86_OP_REG
                        and val < 64
                        and j + 1 < len(insns)
                        and insns[j + 1].mnemonic == "mov"
                        and insns[j + 1].operands[0].type == cs_x86.X86_OP_MEM
                        and insns[j + 1].operands[0].size == 8
                        and insns[j + 1].operands[0].mem.disp == 0):
                    stream_err_tag = val
                    break

    # 2. Identify Ok(String) discriminant write (preceded by [res+8/+16/+24] String stores)
    success_candidates: list[int] = []
    for i, ins in enumerate(insns):
        # Pattern A: direct `mov qword ptr [res], imm`
        if (ins.mnemonic == "mov" and len(ins.operands) == 2
                and ins.operands[0].type == cs_x86.X86_OP_MEM
                and ins.operands[0].size == 8
                and ins.operands[0].mem.disp == 0
                and ins.operands[0].mem.index == 0
                and ins.operands[1].type == cs_x86.X86_OP_IMM):
            base_reg = ins.operands[0].mem.base
            val = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
            if val == stream_err_tag:
                continue
            writes = sum(
                1 for k in range(max(0, i - 6), i)
                if insns[k].mnemonic.startswith("mov")
                and insns[k].operands
                and insns[k].operands[0].type == cs_x86.X86_OP_MEM
                and insns[k].operands[0].mem.base == base_reg
                and insns[k].operands[0].mem.disp in (8, 16, 24)
            )
            if writes >= 1:
                success_candidates.append(val)
        # Pattern B: `mov [res+8/+16/+24], ...; mov rax, imm; jmp -> mov [res], rax`
        elif (ins.mnemonic == "mov" and len(ins.operands) == 2
              and ins.operands[0].type == cs_x86.X86_OP_REG
              and ins.operands[1].type == cs_x86.X86_OP_IMM
              and i + 1 < len(insns)
              and insns[i + 1].mnemonic == "jmp"):
            val = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
            if val == stream_err_tag:
                continue
            writes = sum(
                1 for k in range(max(0, i - 6), i)
                if insns[k].mnemonic.startswith("mov")
                and insns[k].operands
                and insns[k].operands[0].type == cs_x86.X86_OP_MEM
                and insns[k].operands[0].mem.disp in (8, 16, 24)
            )
            if writes >= 2:
                success_candidates.append(val)

    if not success_candidates:
        return None
    return success_candidates[-1], stream_err_tag


def _codex_err_tag_in_block(block_insns: Sequence) -> tuple[str, int] | None:
    """Identify the CodexErr discriminant emitted by a mapping arm.

    Observed representations across Codex Rust builds:
      - 64-bit tagged discriminant: ``movabs reg, 0x80000000000000XX``
      - Compact byte discriminant:  ``mov byte ptr [rsi + 0x10], 0xXX``
    """
    from capstone import x86 as cs_x86

    for ins in block_insns:
        if ins.mnemonic == "movabs" and len(ins.operands) == 2 and ins.operands[1].type == cs_x86.X86_OP_IMM:
            val = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
            if (val >> 56) == 0x80 and (val & 0xFFFFFFFFFFFF00) == 0:
                return ("qword", val)
        if (ins.mnemonic == "mov" and len(ins.operands) == 2
                and ins.operands[0].type == cs_x86.X86_OP_MEM
                and ins.operands[0].size == 1
                and ins.operands[0].mem.disp == 0x10
                and ins.operands[1].type == cs_x86.X86_OP_IMM):
            val = ins.operands[1].imm & 0xFF
            return ("byte10", val)
    return None


def _extract_api_error_abi(
    exe: Path,
    pe: PeInfo,
    text_bytes: bytes,
    text_rva: int,
    func_map: dict[int, int],
    api_rva: int,
) -> tuple[int, list[int]] | None:
    """Extract ``(api_error_denied_tag, [candidate_api_error_build_tags])`` from ``api_error_map``.

    1. Follows the ``"invalid_prompt"`` handler (``0x74706d6f72705f64``) to read the exact
       non-retryable ``CodexErr::InvalidPrompt`` discriminant, then finds the outer
       ``ApiError`` jump-table slot that copies a 3-word ``String`` (``+8/+16/+24``) and
       emits that identical discriminant -> ``api_error_denied_tag`` (also ``wss_denied_tag``).
    2. Decodes the inner ``TransportError`` jump table (second table in ``api_error_map``)
       to locate the paired ``Network(String)`` / ``Build(String)`` slots jumping to the
       same 3-word String-copy arm -> ``api_error_build_tag`` candidates (higher tag first).
    """
    import capstone
    from capstone import x86 as cs_x86

    fn_end = func_map[api_rva]
    code = text_bytes[api_rva - text_rva:fn_end - text_rva]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(code, pe.image_base + api_rva))

    # Step 1: read CodexErr::InvalidPrompt tag from the "invalid_prompt" check branch
    invalid_prompt_codex_tag: tuple[str, int] | None = None
    for i, ins in enumerate(insns):
        if not any(op.type == cs_x86.X86_OP_IMM and (op.imm & 0xFFFFFFFFFFFFFFFF) == _INVALID_PROMPT_TAIL_IMM
                   for op in ins.operands):
            continue
        for j in range(i + 1, min(len(insns), i + 8)):
            if insns[j].mnemonic == "je" and insns[j].operands[0].type == cs_x86.X86_OP_IMM:
                je_tgt = insns[j].operands[0].imm - pe.image_base
                if api_rva <= je_tgt < fn_end:
                    arm = list(md.disasm(code[je_tgt - api_rva:je_tgt - api_rva + 96],
                                         pe.image_base + je_tgt))[:12]
                    tag = _codex_err_tag_in_block(arm)
                    if tag is not None:
                        invalid_prompt_codex_tag = tag
                        break
        if invalid_prompt_codex_tag is not None:
            break
    if invalid_prompt_codex_tag is None:
        return None

    # Locate RIP-relative jump tables in api_error_map
    jt_specs: list[tuple[int, int]] = []
    for idx in range(len(insns) - 2):
        a, b = insns[idx], insns[idx + 1]
        if (a.mnemonic == "lea" and len(a.operands) == 2
                and a.operands[1].type == cs_x86.X86_OP_MEM
                and a.operands[1].mem.base == cs_x86.X86_REG_RIP
                and b.mnemonic == "movsxd" and "*4]" in b.op_str):
            jt_rva = (a.address + a.size + a.operands[1].mem.disp) - pe.image_base
            bias = 0
            for prev in insns[max(0, idx - 8):idx]:
                if prev.mnemonic == "sub" and len(prev.operands) == 2 and prev.operands[1].type == cs_x86.X86_OP_IMM:
                    bias = prev.operands[1].imm
                elif prev.mnemonic == "add" and len(prev.operands) == 2 and prev.operands[1].type == cs_x86.X86_OP_IMM:
                    bias = -prev.operands[1].imm
            jt_specs.append((jt_rva, bias))
    if len(jt_specs) < 2:
        return None

    def read_jt(jt_rva: int, bias: int, max_slots: int) -> list[tuple[int, int]]:
        raw = read_rva(exe, pe, jt_rva, 4 * max_slots)
        rows = []
        for slot in range(max_slots):
            rel = struct.unpack_from("<i", raw, slot * 4)[0]
            tgt = jt_rva + rel
            if not (api_rva <= tgt < fn_end):
                break
            rows.append((slot + bias, tgt))
        return rows

    # Step 2: match outer jump table slot -> api_error_denied_tag
    outer_rows = read_jt(*jt_specs[0], max_slots=36)
    denied_tag: int | None = None
    for tag, tgt in outer_rows:
        if tag <= 0 or tag > 255:
            continue
        arm = list(md.disasm(code[tgt - api_rva:tgt - api_rva + 72],
                             pe.image_base + tgt))[:10]
        # Must read a 3-word String from [src+8] and [src+0x18] (no extra word at +0x20)
        reads_8 = any(ins.mnemonic.startswith("mov") and len(ins.operands) == 2
                      and ins.operands[1].type == cs_x86.X86_OP_MEM
                      and ins.operands[1].mem.disp == 8 for ins in arm[:6])
        reads_18 = any(ins.mnemonic.startswith("mov") and len(ins.operands) == 2
                       and ins.operands[1].type == cs_x86.X86_OP_MEM
                       and ins.operands[1].mem.disp == 0x18 for ins in arm[:6])
        reads_20 = any(ins.mnemonic.startswith("mov") and len(ins.operands) == 2
                       and ins.operands[1].type == cs_x86.X86_OP_MEM
                       and ins.operands[1].mem.disp == 0x20 for ins in arm[:6])
        if reads_8 and reads_18 and not reads_20:
            if _codex_err_tag_in_block(arm[:8]) == invalid_prompt_codex_tag:
                denied_tag = tag
                break
    if denied_tag is None:
        return None

    # Step 3: decode inner TransportError jump table -> api_error_build_tag candidates
    inner_rows = read_jt(*jt_specs[1], max_slots=12)
    by_target: dict[int, list[int]] = {}
    for tag, tgt in inner_rows:
        if 0 <= tag <= 255:
            by_target.setdefault(tgt, []).append(tag)
    build_candidates: list[int] = []
    # Network(String) & Build(String) share the exact same String-to-Stream(2) arm.
    for tgt, tags in by_target.items():
        if len(tags) == 2 and tags[1] == tags[0] + 1:
            arm = list(md.disasm(code[tgt - api_rva:tgt - api_rva + 64],
                                 pe.image_base + tgt))[:10]
            emits_stream2 = _codex_err_tag_in_block(arm) in (("qword", 0x8000000000000002), ("byte10", 2))
            copies_f = any(ins.mnemonic == "mov" and len(ins.operands) == 2
                           and ins.operands[1].type == cs_x86.X86_OP_MEM
                           and ins.operands[1].mem.disp == 0xF for ins in arm[:4])
            if emits_stream2 or copies_f:
                # Higher tag is Build(String), lower tag is Network(String) backup.
                build_candidates.extend([tags[1], tags[0]])
                break
    if not build_candidates:
        # Fallback: outer_bias - 1 (historically 10 on 0.167, 9 on 26.1120)
        outer_bias = jt_specs[0][1]
        if outer_bias >= 2:
            build_candidates = [outer_bias - 1, outer_bias - 2]
    return denied_tag, build_candidates


def locate_desktop_candidates(
    binary: Path,
    baselines: Sequence[dict],
    *,
    log: Callable[[str], None] = lambda _m: None,
) -> list[DesktopCandidate]:
    """Locate Codex desktop hook RVAs & Rust ABI tags across versions."""
    binary = Path(binary).resolve(strict=True)
    pe = parse_pe(binary)
    text_sec = pe.section(".text")
    rdata_sec = pe.section(".rdata")
    if text_sec is None or rdata_sec is None:
        raise ValueError(f"required PE sections missing in {binary}")

    text_bytes = section_bytes(binary, text_sec)
    rdata_bytes = section_bytes(binary, rdata_sec)
    funcs = pdata_functions(binary, pe)
    func_map = dict(funcs)
    starts = set(func_map)

    # Optional drop_headers fingerprint hits from baselines for cross-check priority
    drop_fp_hits: set[int] = set()
    for base in baselines:
        for spec in (base.get("adapt") or {}).get("drop_headers_signatures") or ():
            sig = bytes.fromhex(spec["sig_hex"])
            mask = bytes.fromhex(spec["mask_hex"])
            for hit in scan_masked_signature(text_bytes, text_sec.virtual_address, sig, mask):
                if hit in starts:
                    drop_fp_hits.add(hit)

    log("[Codex adapt] Tier 1: 扫描多锚点字符串引用与 .pdata 函数边界…")
    by_fn = _scan_anchor_functions(
        text_bytes, text_sec.virtual_address, rdata_bytes, rdata_sec.virtual_address, funcs,
    )

    def pick_fn(required: set[str], fallback: set[str] | None = None,
                min_size: int = 0) -> int | None:
        matches = [(fn, func_map[fn] - fn) for fn, keys in by_fn.items()
                   if required <= keys and (func_map[fn] - fn) >= min_size]
        if not matches and fallback:
            matches = [(fn, func_map[fn] - fn) for fn, keys in by_fn.items()
                       if len(keys & fallback) >= 2 and (func_map[fn] - fn) >= min_size]
        if not matches:
            return None
        matches.sort(key=lambda item: item[1])
        return matches[0][0]

    http_rva = pick_fn({"zstd", "zstd_err"}) or pick_fn({"zstd_err"}) or pick_fn({"zstd"}, min_size=1200)
    wss_rva = pick_fn({"wss_enc"})
    api_rva = pick_fn({"cf", "cyber", "bio"}) or pick_fn(
        {"cyber", "bio"}, fallback={"cf", "cyber", "bio", "org_limit", "bad_img"},
    )
    if http_rva is None or wss_rva is None or api_rva is None:
        log(f"[Codex adapt] 锚点不完整: http={http_rva and hex(http_rva)} "
            f"wss={wss_rva and hex(wss_rva)} api_error_map={api_rva and hex(api_rva)}")
        return []

    log(f"[Codex adapt] 定位核心函数: http={hex(http_rva)} wss={hex(wss_rva)} api_error_map={hex(api_rva)}")

    http_res = _extract_http_drop_and_tag(
        text_bytes, text_sec.virtual_address, pe, func_map, http_rva, drop_fp_hits,
    )
    if http_res is None:
        log("[Codex adapt] 无法从 http CFG 提取 drop_headers / http_denied_tag")
        return []
    drop_rva, http_denied_tag = http_res

    wss_res = _extract_wss_success_tag(
        text_bytes, text_sec.virtual_address, pe, func_map,
        rdata_bytes, rdata_sec.virtual_address, wss_rva,
    )
    if wss_res is None:
        log("[Codex adapt] 无法从 wss CFG 提取 wss_success_tag")
        return []
    wss_success_tag, wss_stream_tag = wss_res

    api_res = _extract_api_error_abi(
        binary, pe, text_bytes, text_sec.virtual_address, func_map, api_rva,
    )
    if api_res is None:
        log("[Codex adapt] 无法从 api_error_map 跳转表提取 Rust ABI tag")
        return []
    denied_tag, build_tags = api_res

    hooks = {
        "http": {"rva": hex(http_rva), "prefix_hex": read_rva(binary, pe, http_rva, 16).hex()},
        "wss": {"rva": hex(wss_rva), "prefix_hex": read_rva(binary, pe, wss_rva, 16).hex()},
        "drop_headers": {"rva": hex(drop_rva), "prefix_hex": read_rva(binary, pe, drop_rva, 8).hex()},
        "api_error_map": {"rva": hex(api_rva), "prefix_hex": read_rva(binary, pe, api_rva, 12).hex()},
    }
    candidates = []
    for build_tag in build_tags:
        abi = {
            "http_denied_tag": http_denied_tag,
            "wss_success_tag": wss_success_tag,
            "wss_denied_tag": denied_tag,
            "api_error_denied_tag": denied_tag,
            "api_error_build_tag": build_tag,
        }
        candidates.append(DesktopCandidate(
            hooks=hooks,
            abi=abi,
            tier="tier1",
            method="anchor_cfg_abi_analysis",
            detail={"wss_stream_tag": wss_stream_tag,
                    "drop_fp_confirmed": drop_rva in drop_fp_hits},
        ))
    return candidates


# --------------------------------------------------------------------------
# Real-DLL isolated 7-phase HTTP + WSS zero-egress self-verification
# --------------------------------------------------------------------------

def _run_production_lab(
    binary: Path, pin_path: Path, out_dir: Path, *, root: Path,
    timeout_s: float = 180.0,
) -> dict:
    script = root / "scripts" / "probe_desktop_guard_production_lab.py"
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    last_error = ""
    for attempt in range(2):
        run_out = out_dir / f"attempt-{attempt}"
        run_out.mkdir(parents=True, exist_ok=True)
        attempt_cmd = [
            sys.executable, str(script),
            "--backend", str(binary),
            "--pin", str(pin_path),
            "--output", str(run_out),
            "--transports", ",".join(VERIFY_TRANSPORTS),
        ]
        began = time.monotonic()
        try:
            proc = subprocess.run(attempt_cmd, cwd=root, env=env, capture_output=True,
                                  text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout_s, creationflags=flags)
        except subprocess.TimeoutExpired:
            return {"passed": False, "error": "timeout", "reports": {}}
        elapsed = round(time.monotonic() - began, 2)
        reports = {}
        all_ok = proc.returncode == 0
        for transport in VERIFY_TRANSPORTS:
            report_path = run_out / transport / "report.json"
            if not report_path.is_file():
                all_ok = False
                continue
            row = json.loads(report_path.read_text(encoding="utf-8"))
            # Confirm non-retry denial: each deny phase (attach_deny, reconnect_deny)
            # must stay cleanly bounded rather than hitting a multi-retry storm.
            deny_lines = [line for line in row.get("controller_log", []) if "拒绝" in line]
            row["nonretry_bounded"] = len(deny_lines) <= 4
            reports[transport] = row
            if not (row.get("validated") and row.get("nonretry_bounded")):
                all_ok = False
        if all_ok and set(reports) == set(VERIFY_TRANSPORTS):
            return {"passed": True, "elapsed_s": elapsed, "reports": reports}
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        tail = [line.strip() for line in combined.splitlines() if line.strip()][-8:]
        last_error = "; ".join(tail)
        if attempt == 0 and any(marker in combined for marker in _TRANSIENT_ERRORS):
            time.sleep(1.0)
            continue
        return {"passed": False, "elapsed_s": elapsed, "error": last_error, "reports": reports}
    return {"passed": False, "error": last_error, "reports": {}}


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def adapt_desktop_binary(
    binary: Path,
    *,
    package_full_name: str | None = None,
    root: Path | None = None,
    local_pins_dir: Path | None = None,
    force: bool = False,
    log: Callable[[str], None] = lambda _m: None,
) -> DesktopAdaptResult:
    """End-to-end auto-adapt one Codex ``codex.exe``: locate -> compile DLL -> HTTP+WSS self-verify -> stamp pin."""
    from . import desktop_service as svc

    root = Path(root or svc.ROOT)
    local_pins_dir = Path(local_pins_dir or (svc.STATE_DIR / "pins"))
    binary = Path(binary).resolve(strict=True)
    sha = svc.file_sha256(binary)
    code_sha = svc.code_sha256(binary)
    backend_version = detect_backend_version(binary)

    if package_full_name is None:
        for pkg_name, pkg_root in svc.installed_packages().items():
            candidate_img = pkg_root / "app" / "resources" / "codex.exe"
            try:
                if candidate_img.is_file() and svc.file_sha256(candidate_img) == sha:
                    package_full_name = pkg_name
                    break
            except OSError:
                continue
    version = (svc.package_version(package_full_name) if package_full_name
               else f"0.0.0+{sha[:8]}")

    existing_pins = svc.load_pins(svc.PIN_DIR, local_pins_dir)
    if not force and sha in existing_pins:
        pin = existing_pins[sha]
        dll = svc.ensure_dll(pin, binary, root=root)
        return DesktopAdaptResult(
            success=True, binary_sha256=sha, code_sha256=code_sha,
            version=pin["codex_desktop_version"], backend_version=pin["backend"]["version"],
            tier="cached", method="existing_pin", pin=pin, pin_path=pin.get("_path"), dll_path=dll,
        )

    # Tier 0: identical code_sha256 re-signed build (instant, no reverse engineering needed)
    if not force:
        same_code = next((p for p in existing_pins.values()
                          if p["backend"].get("code_sha256") == code_sha), None)
        if same_code is not None:
            pin = svc.derive_pin(same_code, sha, code_sha, version, local_pins_dir, package_full_name)
            dll = svc.ensure_dll(pin, binary, root=root)
            return DesktopAdaptResult(
                success=True, binary_sha256=sha, code_sha256=code_sha,
                version=version, backend_version=same_code["backend"]["version"],
                tier="tier0", method="identical_code_resigned",
                pin=pin, pin_path=pin.get("_path"), dll_path=dll,
            )

    log(f"[Codex adapt] 开始自动逆向适配 {version} ({backend_version}, SHA {sha[:12]}…)…")
    candidates = locate_desktop_candidates(binary, list(existing_pins.values()), log=log)
    if not candidates:
        return DesktopAdaptResult(
            success=False, binary_sha256=sha, code_sha256=code_sha,
            version=version, backend_version=backend_version,
            error="多级静态逆向定位未找到完整的 4 Hook + Rust ABI 候选",
        )

    evidence_dir = local_pins_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    attempts: list[dict] = []

    for candidate in candidates:
        log(f"[Codex adapt] 验证候选 hooks={ {k: v['rva'] for k, v in candidate.hooks.items()} } "
            f"abi={ {k: hex(v) if v > 255 else v for k, v in candidate.abi.items()} }")
        adapt_meta = extract_desktop_adapt_metadata(binary, candidate.hooks)
        raw_pin = {
            "schema": svc.PIN_SCHEMA,
            "codex_desktop_version": version,
            "package_full_name": package_full_name,
            "backend": {"version": backend_version, "sha256": sha, "code_sha256": code_sha},
            "hooks": candidate.hooks,
            "abi": candidate.abi,
            "adapt": adapt_meta,
            "derived_from": {
                "method": candidate.method,
                "tier": candidate.tier,
                "derived_at": datetime.now().isoformat(timespec="seconds"),
            },
        }
        with tempfile.TemporaryDirectory(prefix="ttrace-dx-adapt-", ignore_cleanup_errors=True) as temp:
            temp_dir = Path(temp)
            temp_pin = temp_dir / f"{version}-{sha[:12]}.json"
            temp_pin.write_text(json.dumps(raw_pin, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            loaded = {**svc._validate_pin(raw_pin, temp_pin), "_path": temp_pin,
                      "_sha256": svc.normalized_sha256(temp_pin)}
            try:
                dll = svc.ensure_dll(loaded, binary, root=root)
            except Exception as error:
                attempts.append({"hooks": candidate.hooks, "abi": candidate.abi,
                                 "error": f"ensure_dll failed: {type(error).__name__}: {error}"})
                continue

            log(f"[Codex adapt] 已编译专用 DLL {dll.name}，正在运行 HTTP + WSS 双通道 7 阶段隔离自验…")
            lab_result = _run_production_lab(binary, temp_pin, temp_dir / "lab", root=root)
            stamp_ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            evidence_path = evidence_dir / f"{sha[:12]}-{stamp_ts}.json"
            evidence_payload = {
                "schema": DESKTOP_AUTO_ADAPT_SCHEMA,
                "suite_version": DESKTOP_AUTO_ADAPT_SUITE_VERSION,
                "binary_sha256": sha,
                "code_sha256": code_sha,
                "version": version,
                "backend_version": backend_version,
                "dll": dll.name,
                "dll_sha256": svc.file_sha256(dll),
                "hooks": candidate.hooks,
                "abi": candidate.abi,
                "passed": lab_result["passed"],
                "elapsed_s": lab_result.get("elapsed_s"),
                "transports": {
                    t: {
                        "validated": r.get("validated"),
                        "same_pid_alive_throughout": r.get("same_pid_alive_throughout"),
                        "modes": r.get("modes"),
                        "phases": r.get("phases"),
                        "nonretry_bounded": r.get("nonretry_bounded"),
                        "errors": r.get("errors"),
                    }
                    for t, r in (lab_result.get("reports") or {}).items()
                },
            }
            _atomic_write_json(evidence_path, evidence_payload)

            if not lab_result["passed"]:
                attempts.append({"abi": candidate.abi, "error": lab_result.get("error", ""),
                                 "evidence": str(evidence_path)})
                log(f"[Codex adapt] 候选未通过隔离自验：{lab_result.get('error', '')[:240]}")
                continue

            final_payload = {
                **raw_pin,
                "auto_adapted": {
                    "schema": DESKTOP_AUTO_ADAPT_SCHEMA,
                    "suite_version": DESKTOP_AUTO_ADAPT_SUITE_VERSION,
                    "adapted_at": datetime.now().isoformat(timespec="seconds"),
                    "tier": candidate.tier,
                    "method": candidate.method,
                    "transports": list(VERIFY_TRANSPORTS),
                    "dll": dll.name,
                    "dll_sha256": svc.file_sha256(dll),
                    "sources": svc.native_digest(root),
                    "evidence": evidence_path.name,
                    "evidence_sha256": svc.file_sha256(evidence_path),
                    "binary_sha256": sha,
                },
            }
            pin_path = local_pins_dir / f"{version}-{sha[:12]}.json"
            _atomic_write_json(pin_path, final_payload)
            final_pin = {**svc._validate_pin(final_payload, pin_path),
                         "_path": pin_path, "_sha256": svc.normalized_sha256(pin_path)}
            log(f"[Codex adapt] 自动适配完成并生效：{version} ({backend_version}) "
                f"[{candidate.tier}/{candidate.method}] pin={pin_path}")
            return DesktopAdaptResult(
                success=True, binary_sha256=sha, code_sha256=code_sha,
                version=version, backend_version=backend_version,
                tier=candidate.tier, method=candidate.method,
                pin=final_pin, pin_path=pin_path, dll_path=dll,
                evidence_path=evidence_path, attempts=tuple(attempts),
            )

    return DesktopAdaptResult(
        success=False, binary_sha256=sha, code_sha256=code_sha,
        version=version, backend_version=backend_version,
        error=f"所有候选均未通过 HTTP+WSS 隔离自验：{attempts[-1] if attempts else ''}",
        attempts=tuple(attempts),
    )
