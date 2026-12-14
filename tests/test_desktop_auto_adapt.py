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


def _build_synthetic_codex_pe(
    path: Path, *, body_layouts: tuple[tuple[int, int], ...] = ((8, 16),),
) -> tuple[Path, dict[str, int]]:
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
    # Real Body clone/slice uses from the old and new backend ABIs. The body
    # enters in R9; RDI survives the clone call, while R9 becomes the length.
    buf += bytes.fromhex("4c89cf")  # mov rdi, r9
    for ptr_offset, len_offset in body_layouts:
        buf += bytes.fromhex("488b47") + bytes([ptr_offset - 8])  # vtable
        buf += bytes.fromhex("4c8b47") + bytes([ptr_offset])      # r8 = ptr
        buf += bytes.fromhex("4c8b4f") + bytes([len_offset])      # r9 = len
        buf += bytes.fromhex("488d57") + bytes([len_offset + 8]) # rdx = owner
        buf += bytes.fromhex("ff10")                           # call [rax]
        buf += bytes.fromhex("0f1047") + bytes([ptr_offset])    # slice witness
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


def _report(transport, dll):
    stages = [
        ("attach_deny", False), ("attach_allow", True), ("stopped_pass", True),
        ("reconnect_deny", False), ("reconnect_allow", True),
        ("lost_deny_benign", False), ("recover_allow", True),
    ]
    return {
        "schema": "transpect.desktop-guard-production-lab/1.0",
        "transport": transport, "dll": dll, "synthetic_only": True, "local_origin_only": True,
        "modes": {"attach": "已注入", "reconnect": "已重连", "recover": "已重连"},
        "phases": [{"phase": name, "expect_reach_origin": allowed,
                    "origin_target_requests": int(allowed),
                    "turn_status": "completed" if allowed else "failed", "ok": True}
                   for name, allowed in stages],
        "same_pid_alive_throughout": True, "errors": [], "validated": True,
        "denial_count": 2, "nonretry_bounded": True,
    }


def test_evidence_summary_counts_real_decisions_and_discards_logs(tmp_path):
    binary = tmp_path / "synthetic"
    summary = _report("http", "fixture.dll")
    raw = {k: v for k, v in summary.items() if k not in {"denial_count", "nonretry_bounded"}}
    raw.update(backend=str(binary.resolve()), controller_log=["[Codex 42] 拒绝  http"] * 2)
    assert da._lab_summary(raw, "http", binary) == summary
    assert not da._lab_summary(raw, "http", tmp_path / "different")
    for logs in ([], ["伪造拒绝", "拒绝"], raw["controller_log"] * 3,
                 ["[Codex 42] 拒绝  wss"] * 2, ["[Codex 42] 拒绝  http", "[Codex 43] 拒绝  http"]):
        assert not da._lab_summary({**raw, "controller_log": logs}, "http", binary)
    with pytest.raises(ValueError, match="duplicate"):
        svc.read_evidence_json(b'{"phases":[{"ok":false,"ok":true}]}')


def test_evidence_covers_native_policy_and_probe_sources():
    hashes = svc.auto_adapt_source_hashes(ROOT)
    assert {svc.GUARD_SOURCE, "src/transpect_trace/protect/window_cache.py",
            "src/transpect_trace/protect/semantic_verifier.py",
            "scripts/probe_desktop_guard_production_lab.py"}.issubset(hashes)
    assert all(len(value) == 64 for value in hashes.values())


@pytest.mark.parametrize("outcome", ["valid", "missing", "duplicate", "bad_exit", "boolean_exit", "stale"])
def test_evidence_collection_needs_fresh_complete_outputs(tmp_path, monkeypatch, outcome):
    binary = tmp_path / "inert"
    if outcome == "stale":
        (tmp_path / "lab" / "attempt-0").mkdir(parents=True)

    def fake_runner(args, **_kwargs):
        assert outcome != "stale"
        out = Path(args[args.index("--output") + 1])
        for transport in ("http", "wss"):
            if outcome == "missing" and transport == "wss":
                continue
            raw = _report(transport, "fixture.dll")
            del raw["denial_count"], raw["nonretry_bounded"]
            raw.update(backend=str(binary.resolve()), controller_log=[f"[Codex 42] 拒绝  {transport}"] * 2)
            data = json.dumps(raw)
            if outcome == "duplicate":
                data = '{"validated":false,' + data[1:]
            (out / transport).mkdir()
            (out / transport / "report.json").write_text(data, encoding="utf-8")
        return SimpleNamespace(returncode=False if outcome == "boolean_exit" else int(outcome == "bad_exit"),
                               stdout="", stderr="PRIVATE DIAGNOSTIC")

    monkeypatch.setattr(da, "subprocess", SimpleNamespace(run=fake_runner))
    result = da._run_production_lab(binary, tmp_path / "fixture.json", tmp_path / "lab", root=tmp_path)
    assert result["passed"] is (outcome == "valid")
    assert "controller_log" not in json.dumps(result)
    assert "PRIVATE DIAGNOSTIC" not in json.dumps(result)


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    # No client, compiler, controller or listener is involved. The DLL is inert data.
    pin = _base_pin()
    pin["codex_desktop_version"] = "26.1120.5083.0"
    pin["backend"].update(sha256="a" * 64, code_sha256="b" * 64)
    pin["derived_from"] = {"method": "fixture", "tier": "tier1"}
    local = tmp_path / "pins"
    path = local / "evidence" / "ev.json"
    path.parent.mkdir(parents=True)
    source = tmp_path / "source.txt"
    source.write_bytes(b"fixture")
    monkeypatch.setattr(svc, "native_digest", lambda root: {"native/test.c": "c" * 64})
    monkeypatch.setattr(svc, "normalized_sha256", lambda _path: svc.file_sha256(source))
    name = f"{svc.DLL_PREFIX}{svc.build_key(pin, svc.native_digest(tmp_path))}.dll"
    dll = tmp_path / "build" / "desktop-guard" / pin["codex_desktop_version"] / name
    dll.parent.mkdir(parents=True)
    dll.write_bytes(b"fixture")
    identity = svc.auto_adapt_identity(pin, root=tmp_path)
    doc = {**identity, "passed": True, "elapsed_s": 8.2,
           "transports": {t: _report(t, name) for t in ("http", "wss")}}
    pin["auto_adapted"] = {**identity, "method": "fixture", "tier": "tier1",
                           "transports": ["http", "wss"], "evidence": path.name}

    def save():
        path.write_text(json.dumps(doc), encoding="utf-8")
        if "auto_adapted" in pin:
            pin["auto_adapted"]["evidence_sha256"] = svc.file_sha256(path)
        (local / "fixture.json").write_text(json.dumps(pin), encoding="utf-8")

    def load():
        return svc.load_pins(svc.PIN_DIR, local, root=tmp_path)

    save()
    return SimpleNamespace(pin=pin, sha=identity["binary_sha256"], doc=doc, local=local,
                           save=save, load=load, source=source, path=path, dll=dll)


@pytest.mark.parametrize("field", ["binary_sha256", "code_sha256", "pin_core_sha256", "version",
                                   "backend_version", "suite_version", "dll_sha256", "schema",
                                   "passed", "transports", "sources", "elapsed_s"])
def test_evidence_rejects_mismatched_identity_even_with_fresh_digest(evidence, field):
    evidence.doc[field] = 1 if field == "passed" else "stale"
    evidence.save()
    assert evidence.sha not in evidence.load()


@pytest.mark.parametrize("change", [
    lambda d: d.pop("http"),
    lambda d: d.update(extra=d["http"]),
    lambda d: d.update(wss=d["http"]),
    lambda d: d["wss"].update(validated=1),
    lambda d: d["wss"].update(synthetic_only=False),
    lambda d: d["wss"].update(local_origin_only=False),
    lambda d: d["wss"].update(same_pid_alive_throughout=False),
    lambda d: d["wss"].update(denial_count=0),
    lambda d: d["wss"].update(nonretry_bounded=False),
    lambda d: d["wss"].update(errors=["timeout"]),
    lambda d: d["wss"].update(dll="other.dll"),
    lambda d: d["wss"]["modes"].pop("recover"),
    lambda d: d["wss"]["phases"].pop(),
    lambda d: d["http"]["phases"][0].update(phase="reconnect_deny"),
    lambda d: d["http"]["phases"][0].update(ok=1),
    lambda d: d["http"]["phases"][0].update(skipped=True),
    lambda d: d["http"]["phases"][0].update(turn_status=None),
    lambda d: d["http"]["phases"][0].update(turn_status="interrupted"),
    lambda d: d["http"]["phases"][0].update(origin_target_requests=1),
    lambda d: d["http"]["phases"][1].update(origin_target_requests=0),
    lambda d: d["http"]["phases"][1].update(origin_target_requests=True),
    lambda d: d["http"]["phases"][1].update(turn_status="failed"),
    lambda d: d["http"]["phases"][1].update(expect_reach_origin=False),
])
def test_evidence_recomputes_both_transports_with_fresh_digest(evidence, change):
    change(evidence.doc["transports"])
    evidence.save()
    assert evidence.sha not in evidence.load()


def test_evidence_rejects_legacy_flags_and_unstamped_local_pin(evidence):
    evidence.doc.clear()
    evidence.doc.update(passed=True, binary_sha256=evidence.sha)
    evidence.save()
    assert evidence.sha not in evidence.load()
    del evidence.pin["auto_adapted"]
    evidence.save()
    assert evidence.sha not in evidence.load()


def test_evidence_rechecks_files_and_candidate(evidence):
    assert evidence.sha in evidence.load()
    for file in (evidence.path, evidence.source, evidence.dll):
        raw = file.read_bytes()
        file.write_bytes(raw + b" ")
        assert evidence.sha not in evidence.load()
        file.write_bytes(raw)
    evidence.pin["package_full_name"] = "changed"
    evidence.save()
    assert evidence.sha not in evidence.load()


@pytest.mark.parametrize("change", [
    {"evidence": "../evidence/ev.json"}, {"tier": "other"}, {"method": "other"},
    {"transports": ["wss", "wss"]}, {"suite_version": "desktop-auto-adapt/1"},
])
def test_evidence_rejects_wrong_stamp(evidence, change):
    evidence.pin["auto_adapted"].update(change)
    evidence.save()
    assert evidence.sha not in evidence.load()


def test_evidence_unreadable_local_pin_does_not_break_trusted_pins(evidence):
    damaged = _base_pin()
    damaged["backend"]["sha256"] = ["a"] * 64
    (evidence.local / "bad.json").write_text(json.dumps(damaged), encoding="utf-8")
    (evidence.local / "partial.json").write_bytes(b"{")
    assert {evidence.sha, _base_pin()["backend"]["sha256"]}.issubset(evidence.load())


def test_evidence_resigned_chain_requires_valid_parent_and_unchanged_settings(evidence):
    pin = evidence.load()[evidence.sha]
    child = svc.derive_pin(pin, "f" * 64, "b" * 64, "1.2.3", evidence.local)
    svc.derive_pin(child, "e" * 64, "b" * 64, "1.2.2", evidence.local)
    shas = {"f" * 64, "e" * 64}
    assert shas.issubset(evidence.load())
    data = child["_path"].read_bytes()
    different = json.loads(data)
    different["abi"]["http_denied_tag"] += 1
    child["_path"].write_text(json.dumps(different), encoding="utf-8")
    assert not shas.intersection(evidence.load())
    child["_path"].write_bytes(data)
    evidence.path.write_bytes(b"corrupt")
    assert not shas.intersection(evidence.load())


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
        "http_body_ptr_offset": 8,
        "http_body_len_offset": 16,
    }
    assert candidates[1].abi["api_error_build_tag"] == 8


def test_locator_handles_relocated_http_body_fields(tmp_path):
    exe, _ = _build_synthetic_codex_pe(tmp_path / "codex.exe", body_layouts=((40, 48),))
    candidates = da.locate_desktop_candidates(exe, [_base_pin()])
    assert candidates
    assert all(candidate.abi["http_body_ptr_offset"] == 40
               and candidate.abi["http_body_len_offset"] == 48 for candidate in candidates)


@pytest.mark.parametrize("layouts", [(), ((8, 24),), ((8, 16), (40, 48))])
def test_locator_rejects_missing_inconsistent_or_ambiguous_http_body_layout(tmp_path, layouts):
    exe, _ = _build_synthetic_codex_pe(tmp_path / "codex.exe", body_layouts=layouts)
    assert da.locate_desktop_candidates(exe, [_base_pin()]) == []


@pytest.mark.parametrize("offsets", [
    {"http_body_ptr_offset": 40},
    {"http_body_len_offset": 48},
    {"http_body_ptr_offset": True, "http_body_len_offset": 16},
    {"http_body_ptr_offset": "40", "http_body_len_offset": 48},
    {"http_body_ptr_offset": 9, "http_body_len_offset": 17},
    {"http_body_ptr_offset": 0, "http_body_len_offset": 8},
    {"http_body_ptr_offset": 40, "http_body_len_offset": 40},
    {"http_body_ptr_offset": 40, "http_body_len_offset": 56},
    {"http_body_ptr_offset": 256, "http_body_len_offset": 264},
    {"http_body_ptr_offset": -8, "http_body_len_offset": 0},
])
def test_pin_rejects_unsafe_http_body_offsets(tmp_path, offsets):
    pin = _base_pin()
    pin["abi"].update(offsets)
    with pytest.raises(ValueError, match="invalid desktop guard pin"):
        svc._validate_pin(pin, tmp_path / "bad.json")


def test_http_body_offsets_preserve_legacy_pins_and_invalidate_build_cache(tmp_path):
    old = _base_pin()
    svc._validate_pin(old, tmp_path / "old.json")
    assert "-DHTTP_BODY_PTR_OFFSET=8" in svc.compile_defines(old)
    assert "-DHTTP_BODY_LEN_OFFSET=16" in svc.compile_defines(old)
    new = {**old, "abi": {**old["abi"], "http_body_ptr_offset": 40,
                         "http_body_len_offset": 48}}
    svc._validate_pin(new, tmp_path / "new.json")
    assert "-DHTTP_BODY_PTR_OFFSET=40" in svc.compile_defines(new)
    assert "-DHTTP_BODY_LEN_OFFSET=48" in svc.compile_defines(new)
    assert svc.build_key(old, {}) != svc.build_key(new, {})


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
