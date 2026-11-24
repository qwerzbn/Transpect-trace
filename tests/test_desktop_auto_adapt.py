"""Unit tests for Codex Desktop multi-tier auto-adaptation & resident hot-switch."""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import threading
import time
from types import SimpleNamespace

import pytest

from transpect_trace.guard import desktop_adapt as da
from transpect_trace.guard import desktop_service as svc
from transpect_trace.guard import hub


ROOT = Path(__file__).resolve().parents[1]


def _base_pin() -> dict:
    return json.loads((ROOT / "deploy/desktop-guard/26.1103.3517.0.json").read_text("utf-8"))


def _build_synthetic_codex_pe(path: Path) -> tuple[Path, dict[str, int]]:
    """Build a synthetic PE32+ image exercising Tier-1 anchor xrefs + Capstone ABI extraction."""
    image_base = 0x140000000
    text_rva, text_raw, text_size = 0x1000, 0x400, 0x2000
    rdata_rva, rdata_raw, rdata_size = 0x3000, 0x2400, 0x2000
    pdata_rva, pdata_raw, pdata_size = 0x5000, 0x4400, 0x200

    rdata = bytearray(rdata_size)
    r_off = 0x10
    strings = {
        "zstd": b"Compressed request body with zstd\0",
        "zstd_err": b"request compression was requested but content-encoding\0",
        "wss_enc": b"failed to encode websocket request\0",
        "cf": b"Access blocked by Cloudflare\0",
        "cyber": b"This request has been flagged for possible cybersecurity risk.\0",
        "bio": b"This content was flagged for possible biological risk.\0",
    }
    str_rvas: dict[str, int] = {}
    for key, val in strings.items():
        str_rvas[key] = rdata_rva + r_off
        rdata[r_off:r_off + len(val)] = val
        r_off = (r_off + len(val) + 15) & ~15

    jt0_rva = rdata_rva + 0x400
    jt1_rva = rdata_rva + 0x500

    text = bytearray(text_size)

    def lea_rip(reg_modrm: int, ins_rva: int, target_rva: int) -> bytes:
        disp = target_rva - (ins_rva + 7)
        return bytes([0x48, 0x8D, reg_modrm]) + struct.pack("<i", disp)

    def call_rel32(ins_rva: int, target_rva: int) -> bytes:
        return b"\xE8" + struct.pack("<i", target_rva - (ins_rva + 5))

    def jmp_rel32(ins_rva: int, target_rva: int) -> bytes:
        return b"\xE9" + struct.pack("<i", target_rva - (ins_rva + 5))

    def je_rel32(ins_rva: int, target_rva: int) -> bytes:
        return b"\x0F\x84" + struct.pack("<i", target_rva - (ins_rva + 6))

    # 1. drop_headers leaf function (size >= 160 bytes, no direct calls)
    drop_rva = text_rva + 0x100
    drop_body = bytes.fromhex("555657534883ec58") + b"\x90" * 170 + b"\xC3"
    text[drop_rva - text_rva:drop_rva - text_rva + len(drop_body)] = drop_body
    drop_end = drop_rva + len(drop_body)

    # 2. http function: references zstd & zstd_err, writes [rsi+8], [rsi+0x18],
    #    `mov qword ptr [rsi], -1` (0xffffffffffffffff), then `call drop_headers`
    http_rva = text_rva + 0x300
    cur = http_rva
    buf = bytearray(bytes.fromhex("5541574156415541545657534881ec28010000"))
    cur = http_rva + len(buf)
    buf += lea_rip(0x05, cur, str_rvas["zstd"]); cur = http_rva + len(buf)
    buf += lea_rip(0x15, cur, str_rvas["zstd_err"]); cur = http_rva + len(buf)
    # mov [rsi+8], rax; mov [rsi+0x18], rdx; mov qword ptr [rsi], -1; call drop_headers
    buf += bytes.fromhex("488946084889561848c706ffffffff")
    cur = http_rva + len(buf)
    buf += call_rel32(cur, drop_rva)
    buf += b"\xC3"
    text[http_rva - text_rva:http_rva - text_rva + len(buf)] = buf
    http_end = http_rva + len(buf)

    # 3. wss function: references wss_enc, Ok(String) writes [rsi+8/+0x10/+0x18] +
    #    `mov rax, 0xfffffffffffffffe; jmp epilogue`, error writes `mov eax, 0xc; mov [rsi], rax`
    wss_rva = text_rva + 0x500
    buf = bytearray(bytes.fromhex("555657534883ec58488d6c2450"))
    # Ok(String) path
    buf += bytes.fromhex("4889460848897e1048894e18")  # mov [rsi+8/+10/+18]
    buf += bytes.fromhex("48c7c0feffffff")  # mov rax, -2 (0xfffffffffffffffe)
    ok_jmp_rva = wss_rva + len(buf)
    buf += b"\xEB\x00"  # placeholder jmp to epilogue
    # Err path referencing wss_enc
    cur = wss_rva + len(buf)
    buf += lea_rip(0x15, cur, str_rvas["wss_enc"])
    buf += bytes.fromhex("b80c000000")  # mov eax, 0xc
    epilogue_off = len(buf)
    buf[ok_jmp_rva - wss_rva + 1] = epilogue_off - (ok_jmp_rva - wss_rva + 2)
    buf += bytes.fromhex("4889064883c4585b5f5e5dc3")  # mov [rsi], rax; ret
    text[wss_rva - text_rva:wss_rva - text_rva + len(buf)] = buf
    wss_end = wss_rva + len(buf)

    # 4. api_error_map function:
    #    - references cf, cyber, bio
    #    - outer JT0 with bias=10 (sub rax, 10; lea rcx, [rip+jt0]; movsxd rax, [rcx+rax*4])
    #    - inner JT1 with bias=3  (sub r9, 3; lea r9, [rip+jt1]; movsxd r10, [r9+r10*4])
    #    - "invalid_prompt" check (movabs rax, 0x74706d6f72705f64; je invalid_prompt_arm)
    #      where invalid_prompt_arm emits `mov byte ptr [rsi+0x10], 0x15`
    #    - outer slot tag=27 copies [rdx+8] & [rdx+0x18] and emits `mov byte ptr [rsi+0x10], 0x15`
    #    - inner slots tag=8 and tag=9 jump to arm emitting `mov byte ptr [rsi+0x10], 2`
    api_rva = text_rva + 0x700
    buf = bytearray(bytes.fromhex("554157415641554154565753"))
    for key in ("cf", "cyber", "bio"):
        buf += lea_rip(0x15, api_rva + len(buf), str_rvas[key])
    # Outer JT0 dispatch: sub rax, 10; lea rcx, [rip+jt0]; movsxd rax, dword ptr [rcx+rax*4]; add rax, rcx; jmp rax
    buf += bytes.fromhex("4883e80a")  # sub rax, 10
    buf += lea_rip(0x0D, api_rva + len(buf), jt0_rva)
    buf += bytes.fromhex("486304814801c8ffe0")
    # Inner JT1 dispatch: sub r9, 3; lea r9, [rip+jt1]; movsxd r10, dword ptr [r9+r10*4]; add r10, r9; jmp r10
    buf += bytes.fromhex("4983e903")  # sub r9, 3
    buf += bytes([0x4C, 0x8D, 0x0D]) + struct.pack("<i", jt1_rva - (api_rva + len(buf) + 7))
    buf += bytes.fromhex("4d6314914d01ca41ffe2")
    # Reserve invalid_prompt check -> je invalid_arm
    buf += b"\x48\xB8" + struct.pack("<Q", da._INVALID_PROMPT_TAIL_IMM)  # movabs rax, "d_prompt"
    buf += bytes.fromhex("4839c1")  # cmp rcx, rax
    je_pos = len(buf)
    buf += b"\x90" * 6  # placeholder je_rel32
    # Generic arm (other tags)
    generic_arm_rva = api_rva + len(buf)
    buf += bytes.fromhex("c6461003c3")  # mov byte ptr [rsi+0x10], 3; ret
    # InvalidPrompt reference arm (target of je)
    invalid_arm_rva = api_rva + len(buf)
    buf[je_pos:je_pos + 6] = je_rel32(api_rva + je_pos, invalid_arm_rva)
    buf += bytes.fromhex("c6461015c3")  # mov byte ptr [rsi+0x10], 0x15; ret
    # Outer slot 27 arm: reads [rdx+0x18] and [rdx+8] (3-word String, no +0x20), emits byte 0x15
    denied_arm_rva = api_rva + len(buf)
    buf += bytes.fromhex("488b4218f30f6f4208c6461015c3")
    # Inner paired arm (tags 8 & 9): emits byte 2
    stream2_arm_rva = api_rva + len(buf)
    buf += bytes.fromhex("488b410fc6461002c3")
    text[api_rva - text_rva:api_rva - text_rva + len(buf)] = buf
    api_end = api_rva + len(buf)

    # Populate JT0 (20 slots, tags 10..29; slot 17 => tag 27 points to denied_arm_rva)
    for slot in range(20):
        tgt = denied_arm_rva if (slot + 10) == 27 else generic_arm_rva
        struct.pack_into("<i", rdata, (jt0_rva - rdata_rva) + slot * 4, tgt - jt0_rva)
    # Populate JT1 (8 slots, tags 3..10; slots 5 & 6 => tags 8 & 9 point to stream2_arm_rva)
    for slot in range(8):
        tgt = stream2_arm_rva if (slot + 3) in (8, 9) else generic_arm_rva
        struct.pack_into("<i", rdata, (jt1_rva - rdata_rva) + slot * 4, tgt - jt1_rva)

    # Populate .pdata RUNTIME_FUNCTION entries
    pdata = bytearray(pdata_size)
    entries = sorted([
        (drop_rva, drop_end),
        (http_rva, http_end),
        (wss_rva, wss_end),
        (api_rva, api_end),
    ])
    for idx, (s, e) in enumerate(entries):
        struct.pack_into("<III", pdata, idx * 12, s, e, 0)

    # Assemble PE32+ header
    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    pe = 0x80
    hdr[0x3C:0x40] = struct.pack("<I", pe)
    hdr[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", hdr, pe + 4, 0x8664, 3)  # AMD64, 3 sections
    struct.pack_into("<H", hdr, pe + 20, 0xF0)       # OptionalHeader size
    opt = pe + 24
    struct.pack_into("<H", hdr, opt, 0x20B)          # PE32+
    struct.pack_into("<Q", hdr, opt + 24, image_base)
    # Data directory entry 3 (Exception Table -> .pdata)
    struct.pack_into("<II", hdr, opt + 112 + 3 * 8, pdata_rva, len(entries) * 12)

    sec_off = opt + 0xF0
    for idx, (name, vsize, va, rsize, rptr) in enumerate([
        (b".text\0\0\0", text_size, text_rva, text_size, text_raw),
        (b".rdata\0\0", rdata_size, rdata_rva, rdata_size, rdata_raw),
        (b".pdata\0\0", pdata_size, pdata_rva, pdata_size, pdata_raw),
    ]):
        off = sec_off + idx * 40
        hdr[off:off + 8] = name
        struct.pack_into("<IIII", hdr, off + 8, vsize, va, rsize, rptr)

    path.write_bytes(bytes(hdr) + bytes(text) + bytes(rdata) + bytes(pdata))
    return path, {"http": http_rva, "wss": wss_rva, "drop_headers": drop_rva, "api_error_map": api_rva}


def test_compile_defines_formats_64bit_niche_tags_and_build_tag():
    pin = _base_pin()
    pin["abi"] = {
        "http_denied_tag": 0xFFFFFFFFFFFFFFFF,
        "wss_success_tag": 0xFFFFFFFFFFFFFFFE,
        "wss_denied_tag": 27,
        "api_error_denied_tag": 27,
        "api_error_build_tag": 9,
    }
    defines = svc.compile_defines(pin)
    assert "-DHTTP_DENIED_TAG=0xffffffffffffffffULL" in defines
    assert "-DWSS_SUCCESS_TAG=0xfffffffffffffffeULL" in defines
    assert "-DWSS_DENIED_TAG=27" in defines
    assert "-DAPI_ERROR_DENIED_TAG=27" in defines
    assert "-DAPI_ERROR_BUILD_TAG=9" in defines


@pytest.mark.parametrize("bad_build_tag", ["9", -1, 256, True])
def test_validate_pin_rejects_invalid_build_tag_and_accepts_u64_tags(tmp_path, bad_build_tag):
    good = _base_pin()
    good["abi"] = {
        "http_denied_tag": 0xFFFFFFFFFFFFFFFF,
        "wss_success_tag": 0xFFFFFFFFFFFFFFFE,
        "wss_denied_tag": 27,
        "api_error_denied_tag": 27,
        "api_error_build_tag": 9,
    }
    good_path = tmp_path / "good.json"
    good_path.write_text(json.dumps(good), encoding="utf-8")
    assert svc._validate_pin(good, good_path)["abi"]["api_error_build_tag"] == 9

    bad = _base_pin()
    bad["abi"]["api_error_build_tag"] = bad_build_tag
    with pytest.raises(ValueError, match="invalid desktop guard pin"):
        svc._validate_pin(bad, tmp_path / "bad.json")


def test_auto_adapted_pin_validation_rejects_tampered_evidence_or_stale_sources(tmp_path):
    local_pins = tmp_path / "pins"
    ev_dir = local_pins / "evidence"
    ev_dir.mkdir(parents=True)
    sha = "a" * 64
    ev_path = ev_dir / "ev.json"
    ev_path.write_text(json.dumps({"passed": True, "binary_sha256": sha}), encoding="utf-8")
    pin = _base_pin()
    pin["codex_desktop_version"] = "26.1120.5083.0"
    pin["backend"]["sha256"] = sha
    pin["auto_adapted"] = {
        "schema": da.DESKTOP_AUTO_ADAPT_SCHEMA,
        "binary_sha256": sha,
        "sources": svc.native_digest(ROOT),
        "evidence": "ev.json",
        "evidence_sha256": svc.file_sha256(ev_path),
    }
    pin_path = local_pins / "26.1120.5083.0-aaaaaaaaaaaa.json"
    pin_path.write_text(json.dumps(pin), encoding="utf-8")

    loaded = svc.load_pins(svc.PIN_DIR, local_pins, root=ROOT)
    assert sha in loaded

    # Tamper evidence -> pin is silently skipped by load_pins
    ev_path.write_text(json.dumps({"passed": False, "binary_sha256": sha}), encoding="utf-8")
    assert sha not in svc.load_pins(svc.PIN_DIR, local_pins, root=ROOT)

    # Restore evidence, tamper source digest -> skipped
    ev_path.write_text(json.dumps({"passed": True, "binary_sha256": sha}), encoding="utf-8")
    pin["auto_adapted"]["sources"] = {"native/guard/desktop_guard.c": "0" * 64}
    pin_path.write_text(json.dumps(pin), encoding="utf-8")
    assert sha not in svc.load_pins(svc.PIN_DIR, local_pins, root=ROOT)


def test_synthetic_pe_tier1_locator_extracts_all_hooks_and_rust_abi_tags(tmp_path):
    exe, expected = _build_synthetic_codex_pe(tmp_path / "codex.exe")
    candidates = da.locate_desktop_candidates(exe, [_base_pin()])
    assert len(candidates) == 2
    first = candidates[0]
    assert first.tier == "tier1"
    for name, rva in expected.items():
        assert int(first.hooks[name]["rva"], 16) == rva
    assert first.abi == {
        "http_denied_tag": 0xFFFFFFFFFFFFFFFF,
        "wss_success_tag": 0xFFFFFFFFFFFFFFFE,
        "wss_denied_tag": 27,
        "api_error_denied_tag": 27,
        "api_error_build_tag": 9,
    }
    assert candidates[1].abi["api_error_build_tag"] == 8


def test_is_own_descendant_filters_supervisor_probe_children():
    me = os.getpid()
    pmap = {100: me, 200: 100, 300: 999999, 400: 400}
    assert svc._is_own_descendant(100, pmap) is True
    assert svc._is_own_descendant(200, pmap) is True
    assert svc._is_own_descendant(300, pmap) is False
    assert svc._is_own_descendant(400, pmap) is False


def test_supervisor_adapting_to_hot_attach_and_hub_snapshot(tmp_path, monkeypatch):
    fake_exe = tmp_path / "codex.exe"
    fake_exe.write_bytes(b"MZ" + b"\x00" * 64)
    sha = svc.file_sha256(fake_exe)
    dll_path = tmp_path / "ttrace-guard-desktop-test.dll"
    dll_path.write_bytes(b"MZ-dll")
    new_pin = {**_base_pin(), "codex_desktop_version": "26.1120.5083.0",
               "backend": {"version": "codex-cli 0.168.0", "sha256": sha, "code_sha256": "c" * 64},
               "derived_from": {"method": "anchor_cfg_abi_analysis", "tier": "tier1"}}

    gate = threading.Event()
    done = threading.Event()

    def fake_adapt(binary, **kwargs):
        gate.wait(timeout=5)
        done.set()
        return da.DesktopAdaptResult(
            success=True, binary_sha256=sha, code_sha256="c" * 64,
            version="26.1120.5083.0", backend_version="codex-cli 0.168.0",
            tier="tier1", method="anchor_cfg_abi_analysis",
            pin=new_pin, dll_path=dll_path,
        )

    started_controllers = []

    class FakeController:
        def __init__(self, details, dll, engine, results, run_dir, status, log):
            self.details, self.dll, self.status = details, dll, status
            self.stop_requested = threading.Event()
            self.finished = threading.Event()

        def start(self):
            started_controllers.append(self)
            self.status.state = "PROTECTED"

    supervisor = svc.Supervisor(state_dir=tmp_path / "state", log=lambda _m: None, deep_adapt=True)
    supervisor.user_sid = "S-1-5-21-1"
    supervisor.engine = object()
    supervisor.results = {}
    monkeypatch.setattr(da, "adapt_desktop_binary", fake_adapt)
    monkeypatch.setattr(svc, "BackendController", FakeController)
    monkeypatch.setattr(svc, "installed_packages", lambda: {})
    monkeypatch.setattr(supervisor, "_backup", lambda pin, img: None)
    monkeypatch.setattr(svc, "process_details", lambda pid: {
        "pid": pid, "creation_filetime": 123, "image_path": str(fake_exe),
        "command_line": r"C:\x\codex.exe app-server", "user_sid": "S-1-5-21-1"})
    monkeypatch.setattr(supervisor.hashes, "code_sha256", lambda _p: "c" * 64)

    # First observation enters ADAPTING without attaching yet
    supervisor._consider(501)
    assert supervisor.backends[(501, 123)].state == "ADAPTING"
    assert not started_controllers
    snap = hub.service_snapshot("codex", supervisor.state(), running=True)
    assert snap["status"] == "ADAPTING"

    # Let background adapt finish, wait for thread cleanup, then re-consider -> hot-attach!
    gate.set()
    assert done.wait(timeout=5)
    for _ in range(50):
        if not supervisor._adapting:
            break
        time.sleep(0.02)
    supervisor._consider(501)
    assert len(started_controllers) == 1
    assert started_controllers[0].dll == dll_path
    assert supervisor.backends[(501, 123)].state == "PROTECTED"
    assert "26.1120.5083.0" in supervisor.state()["adapted_versions"]


def test_build_key_is_deterministic_across_pin_metadata_changes():
    base = _base_pin()
    digest = svc.native_digest(ROOT)
    pin_a = {**base, "_sha256": "1" * 64}
    pin_b = {**base, "_sha256": "2" * 64, "auto_adapted": {"adapted_at": "2026-11-24T12:00:00"}}
    assert svc.build_key(pin_a, digest) == svc.build_key(pin_b, digest)
    pin_c = {**base, "_sha256": "1" * 64, "abi": {**base["abi"], "api_error_build_tag": 9}}
    assert svc.build_key(pin_a, digest) != svc.build_key(pin_c, digest)


def test_supervisor_adapting_transition_does_not_double_spawn_controller(tmp_path, monkeypatch):
    fake_exe = tmp_path / "codex.exe"
    fake_exe.write_bytes(b"MZ" + b"\x00" * 64)
    sha = svc.file_sha256(fake_exe)
    dll_path = tmp_path / "ttrace-guard-desktop-test.dll"
    dll_path.write_bytes(b"MZ-dll")
    new_pin = {**_base_pin(), "codex_desktop_version": "26.1120.5083.0",
               "backend": {"version": "codex-cli 0.171.0", "sha256": sha, "code_sha256": "c" * 64}}

    started = []

    class SlowController:
        def __init__(self, details, dll, engine, results, run_dir, status, log):
            self.status = status
            self.stop_requested = threading.Event()
            self.finished = threading.Event()

        def start(self):
            # Simulate async thread startup: does NOT set status.state="PROTECTED" yet
            started.append(self)

    supervisor = svc.Supervisor(state_dir=tmp_path / "state", log=lambda _m: None, deep_adapt=True)
    supervisor.user_sid = "S-1-5-21-1"
    supervisor.engine = object()
    supervisor.results = {}
    supervisor.pins[sha] = new_pin
    supervisor.dlls[sha] = dll_path
    supervisor.backends[(777, 999)] = svc.BackendStatus(777, 999, state="ADAPTING")
    monkeypatch.setattr(svc, "BackendController", SlowController)
    monkeypatch.setattr(svc, "process_details", lambda pid: {
        "pid": pid, "creation_filetime": 999, "image_path": str(fake_exe),
        "command_line": r"C:\x\codex.exe app-server", "user_sid": "S-1-5-21-1"})

    supervisor._consider(777)
    supervisor._consider(777)
    supervisor._consider(777)
    assert len(started) == 1
    assert supervisor.backends[(777, 999)].state == "STARTING"


def test_supervisor_deep_adapt_failure_sets_cooldown(tmp_path, monkeypatch):
    fake_exe = tmp_path / "codex.exe"
    fake_exe.write_bytes(b"MZ" + b"\x00" * 64)
    sha = svc.file_sha256(fake_exe)
    calls = []

    def fake_adapt(binary, **kwargs):
        calls.append(binary)
        return da.DesktopAdaptResult(
            success=False, binary_sha256=sha, code_sha256="d" * 64,
            version="26.9999.0.0", error="mock failure",
        )

    supervisor = svc.Supervisor(state_dir=tmp_path / "state", log=lambda _m: None, deep_adapt=True)
    supervisor.user_sid = "S-1-5-21-1"
    monkeypatch.setattr(da, "adapt_desktop_binary", fake_adapt)
    monkeypatch.setattr(svc, "installed_packages", lambda: {})
    monkeypatch.setattr(svc, "process_details", lambda pid: {
        "pid": pid, "creation_filetime": 456, "image_path": str(fake_exe),
        "command_line": r"C:\x\codex.exe app-server", "user_sid": "S-1-5-21-1"})
    monkeypatch.setattr(supervisor.hashes, "code_sha256", lambda _p: "d" * 64)

    supervisor._consider(601)
    assert supervisor.backends[(601, 456)].state == "ADAPTING"
    for _ in range(50):
        if not supervisor._adapting:
            break
        time.sleep(0.02)
    supervisor._consider(601)
    assert supervisor.backends[(601, 456)].state == "UNSUPPORTED_VERSION"
    assert "mock failure" in supervisor.backends[(601, 456)].detail
    assert len(calls) == 1
