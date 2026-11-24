"""Unit tests for the 4-tier Claude Code CLI local auto-adaptation closed loop."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import threading
import time

import pytest

from transpect_trace.guard import claude_adapt as adapt
from transpect_trace.guard import claude_service as svc
from transpect_trace.guard import hub


def _synthetic_pe(path: Path, text: bytes, funcs: list[tuple[int, int]], *,
                  image_base: int = 0x140000000, size_of_image: int = 0x20000000) -> Path:
    """Build a minimal valid PE32+ file with .text and .pdata sections."""
    pe_off = 0x80
    num_sections = 2
    opt_size = 0xF0
    text_rva = 0x1000
    text_raw_off = 0x400
    text_padded = text + b"\x00" * ((0x200 - len(text) % 0x200) % 0x200)
    pdata_raw = b"".join(struct.pack("<III", b, e, 0) for b, e in funcs)
    pdata_padded = pdata_raw + b"\x00" * ((0x200 - len(pdata_raw) % 0x200) % 0x200)
    pdata_rva = text_rva + ((len(text_padded) + 0xFFF) // 0x1000) * 0x1000
    pdata_raw_off = text_raw_off + len(text_padded)

    head = bytearray(text_raw_off)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, pe_off)
    head[pe_off:pe_off + 4] = b"PE\x00\x00"
    coff = pe_off + 4
    struct.pack_into("<H", head, coff + 2, num_sections)
    struct.pack_into("<H", head, coff + 16, opt_size)
    opt = coff + 20
    struct.pack_into("<H", head, opt, 0x20B)
    struct.pack_into("<Q", head, opt + 24, image_base)
    struct.pack_into("<I", head, opt + 56, size_of_image)
    sec = opt + opt_size
    # Section 0: .text
    head[sec:sec + 5] = b".text"
    struct.pack_into("<IIII", head, sec + 8, len(text), text_rva, len(text_padded), text_raw_off)
    # Section 1: .pdata
    sec2 = sec + 40
    head[sec2:sec2 + 6] = b".pdata"
    struct.pack_into("<IIII", head, sec2 + 8, len(pdata_raw), pdata_rva, len(pdata_padded), pdata_raw_off)

    path.write_bytes(bytes(head) + text_padded + pdata_padded)
    return path


def test_pe_parsing_and_pdata_binary_search(tmp_path: Path):
    code = b"\x90" * 0x100
    exe = _synthetic_pe(tmp_path / "claude.exe", code, [(0x1010, 0x1040), (0x1050, 0x1080)])
    pe = adapt.parse_pe(exe)
    assert pe.image_base == 0x140000000
    assert pe.size_of_image == 0x20000000
    funcs = adapt.pdata_functions(exe, pe)
    assert funcs == [(0x1010, 0x1040), (0x1050, 0x1080)]
    assert adapt.pdata_function_start(funcs, 0x1010) == 0x1010
    assert adapt.pdata_function_start(funcs, 0x103F) == 0x1010
    assert adapt.pdata_function_start(funcs, 0x1040) is None
    assert adapt.pdata_function_start(funcs, 0x1065) == 0x1050


def test_masked_fingerprint_relocates_across_large_rip_displacement(tmp_path: Path):
    # push rbp; sub rsp, 0x20; lea rbp, [rsp+0x20]; mov rax, [rcx]; lea r9, [rip + disp32]
    # Use a large disp32 (> 0xA000000) to verify masking works on >300MB PE images.
    base_fn = bytes.fromhex("554883ec20488d6c2420488b014c8d0d" + "1020300d" + "496304814c01c8ffe0")
    moved_fn = bytes.fromhex("554883ec20488d6c2420488b014c8d0d" + "9988770e" + "496304814c01c8ffe0")
    old_exe = _synthetic_pe(tmp_path / "old.exe", b"\xcc" * 0x20 + base_fn + b"\xcc" * 0x40,
                            [(0x1020, 0x1020 + len(base_fn))])
    new_exe = _synthetic_pe(tmp_path / "new.exe", b"\xcc" * 0x80 + moved_fn + b"\xcc" * 0x40,
                            [(0x1080, 0x1080 + len(moved_fn))])

    old_pe = adapt.parse_pe(old_exe)
    mask = adapt.mask_signature(base_fn, 0x1020, old_pe)
    # Bytes 16..19 are the RIP-relative disp32 operand and must be masked.
    assert mask[16:20] == b"\x01\x01\x01\x01"
    assert mask[0:13] == b"\x00" * 13

    baseline = {
        "schema": svc.PIN_SCHEMA,
        "claude_code_version": "2.1.317",
        "binary": {"name": "claude.exe", "sha256": "a" * 64},
        "hooks": {"request": {"rva": "0x1020", "prefix_hex": base_fn[:16].hex()}},
        "adapt": {
            "text_sha256": adapt.text_section_sha256(old_exe),
            "request_signatures": [{
                "length": len(base_fn),
                "sig_hex": base_fn.hex(),
                "mask_hex": mask.hex(),
            }],
        },
    }
    candidates = adapt.locate_request_candidates(
        new_exe, [baseline], cache_dir=tmp_path / "cache",
        allow_profile_download=False, allow_dynamic_tier3=False,
    )
    assert len(candidates) == 1
    assert candidates[0].rva == 0x1080
    assert candidates[0].tier == "tier1"
    assert candidates[0].method == "masked_fingerprint"


def test_tier0_text_reuse_matches_identical_code_immediately(tmp_path: Path):
    fn = bytes.fromhex("554883ec20488d6c2420488b014c8d0d1020300d496304814c01c8ffe0")
    exe = _synthetic_pe(tmp_path / "claude.exe", b"\xcc" * 0x20 + fn + b"\xcc" * 0x20,
                        [(0x1020, 0x1020 + len(fn))])
    baseline = {
        "schema": svc.PIN_SCHEMA,
        "claude_code_version": "2.1.317",
        "binary": {"name": "claude.exe", "sha256": "a" * 64},
        "hooks": {"request": {"rva": "0x1020", "prefix_hex": fn[:16].hex()}},
        "adapt": {"text_sha256": adapt.text_section_sha256(exe), "request_signatures": []},
    }
    candidates = adapt.locate_request_candidates(
        exe, [baseline], cache_dir=tmp_path / "cache",
        allow_profile_download=False, allow_dynamic_tier3=False,
    )
    assert len(candidates) == 1
    assert candidates[0].tier == "tier0"
    assert candidates[0].rva == 0x1020


def _make_auto_pin(tmp_path: Path, version: str = "2.1.331", sha: str = "b" * 64) -> tuple[Path, dict]:
    ev_dir = tmp_path / "pins" / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    ev_path = ev_dir / f"{sha[:12]}-20261124-110000.jsonl"
    rows = [{"name": name, "result": "PASS"} for name, _, _ in adapt.VERIFY_CASES]
    ev_path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    ev_sha = hashlib.sha256(ev_path.read_bytes()).hexdigest()

    pin_path = tmp_path / "pins" / f"{version}-{sha[:12]}.json"
    raw = {
        "schema": svc.PIN_SCHEMA,
        "claude_code_version": version,
        "binary": {"name": "claude.exe", "sha256": sha},
        "hooks": {"request": {"rva": "0x24b84d0", "prefix_hex": "554883ec20488d6c2420488b014c8d0d"}},
    }
    pin_path.write_text(json.dumps(raw), encoding="utf-8")
    core_sha = svc.load_pin(pin_path)["_sha256"]
    raw["auto_adapted"] = {
        "schema": adapt.AUTO_ADAPT_SCHEMA,
        "suite_version": adapt.AUTO_ADAPT_SUITE_VERSION,
        "adapted_at": "2026-11-24T11:00:00",
        "tier": "tier1",
        "method": "masked_fingerprint",
        "passed": adapt.AUTO_ADAPT_CASE_COUNT,
        "failed": 0,
        "cases": [name for name, _, _ in adapt.VERIFY_CASES],
        "evidence": ev_path.name,
        "evidence_sha256": ev_sha,
        "dll": "ttrace-guard-claude-123456789abc.dll",
        "dll_sha256": "c" * 64,
        "pin_core_sha256": core_sha,
        "binary_sha256": sha,
        "sources": svc.auto_adapt_source_hashes(svc.ROOT),
    }
    pin_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    return pin_path, svc.load_pin(pin_path)


def test_auto_adapted_pin_validation_and_multi_version_lookup(tmp_path: Path):
    pin_path, pin = _make_auto_pin(tmp_path, version="2.1.331", sha="d" * 64)
    assert svc.auto_adapted_pin_valid(pin)
    found = svc.pin_for_binary("d" * 64, local_directory=tmp_path / "pins")
    assert found is not None and found["claude_code_version"] == "2.1.331"

    # Tampering with evidence invalidates the pin (fail-closed)
    ev = tmp_path / "pins" / "evidence" / pin["auto_adapted"]["evidence"]
    ev.write_text('{"name":"short_bearer_allow","result":"FAIL"}\n', encoding="utf-8")
    assert not svc.auto_adapted_pin_valid(svc.load_pin(pin_path))
    assert svc.pin_for_binary("d" * 64, local_directory=tmp_path / "pins") is None


def test_is_own_descendant_excludes_probe_children():
    parents = {100: 1, 200: 100, 300: 200, 400: 50}
    assert svc._is_own_descendant(100, parents, own_pid=100)
    assert svc._is_own_descendant(200, parents, own_pid=100)
    assert svc._is_own_descendant(300, parents, own_pid=100)
    assert not svc._is_own_descendant(400, parents, own_pid=100)


def test_supervisor_transitions_adapting_to_attached_and_hub_snapshot(tmp_path: Path, monkeypatch):
    exe = tmp_path / "claude.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 128)
    new_sha = hashlib.sha256(exe.read_bytes()).hexdigest()
    monkeypatch.setattr(svc.common, "_kernel", lambda: object())
    supervisor = svc.ClaudeSupervisor(
        state_dir=tmp_path, log=lambda _m: None,
        boundary_check=lambda: (False, "vm boundary pending"),
        auto_adapt=True,
    )
    supervisor.pin = svc.load_pin()
    supervisor.user_sid = "S-1-5-21-1"
    supervisor.target_path = exe
    supervisor.engine = object()
    supervisor.run_dir = tmp_path / "run"

    release_gate = threading.Event()
    pin_path, valid_pin = _make_auto_pin(tmp_path, version="2.1.331", sha=new_sha)
    # Remove the pin until our fake adapt completes so initial _consider sees unknown SHA
    saved_text = pin_path.read_text(encoding="utf-8")
    pin_path.unlink()

    def fake_adapt(binary, *, local_pin_dir, cache_dir, log):
        release_gate.wait(5)
        pin_path.write_text(saved_text, encoding="utf-8")
        return adapt.AdaptResult(
            success=True, binary_sha256=new_sha, version="2.1.331",
            tier="tier1", method="masked_fingerprint", rva="0x24b84d0",
            pin=svc.load_pin(pin_path), pin_path=pin_path, dll_path=tmp_path / "fake.dll",
        )

    monkeypatch.setattr(adapt, "adapt_claude_binary", fake_adapt)
    monkeypatch.setattr(svc, "check_binary", lambda p, b: None)
    monkeypatch.setattr(svc, "ensure_dll", lambda p, b: tmp_path / "fake.dll")

    started = []

    class FakeController:
        def __init__(self, details, dll, engine, run_dir, status, log):
            self.status = status

        def start(self):
            started.append(self.status.pid)
            self.status.state = "HOOK_READY_LIMITED"

    monkeypatch.setattr(svc, "ClaudeController", FakeController)

    details = {"pid": 77, "creation_filetime": 9, "image_path": str(exe),
               "command_line": f'"{exe}"', "user_sid": "S-1-5-21-1"}
    supervisor._refresh_readiness()
    supervisor._consider(77, details)
    assert supervisor.processes[(77, 9)].state == "ADAPTING"
    snap = hub.service_snapshot("claude", supervisor.state(), running=True)
    assert snap["status"] == "ADAPTING"

    # Let background adapt finish, then next poll immediately hot-attaches
    release_gate.set()
    deadline = time.monotonic() + 5
    while supervisor._adapting and time.monotonic() < deadline:
        time.sleep(0.02)
    supervisor._refresh_readiness()
    assert supervisor.coverage_ready is True
    supervisor._consider(77, details)
    assert started == [77]
    assert supervisor.processes[(77, 9)].state == "HOOK_READY_LIMITED"
    snap2 = hub.service_snapshot("claude", supervisor.state(), running=True)
    assert snap2["status"] == "HOOK_READY_LIMITED"
