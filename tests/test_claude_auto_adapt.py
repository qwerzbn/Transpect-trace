"""Unit tests for the 4-tier Claude Code CLI local auto-adaptation closed loop."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import threading
import time
from types import SimpleNamespace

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


@pytest.fixture(autouse=True)
def _isolate_acceptance(monkeypatch, tmp_path):
    monkeypatch.delenv("TTRACE_PIN", raising=False)
    monkeypatch.delenv("TTRACE_CLAUDE_LIVE_TEST", raising=False)
    monkeypatch.setattr(svc, "LOCAL_PIN_DIR", tmp_path / "pins")
    monkeypatch.setattr(svc, "_dll_path", lambda root, version, name: tmp_path / version / name)


def _checks(name):
    if name == "dual_layer_egress":
        return {"case": name, "result": "PASS", "mode": "boringssl_winsock_dual_layer",
                "c_selftest": {"result": "PASS", "checks": 5}, "plain_http_allow_posts": 1,
                "plain_http_deny_origin_posts": 0, "mcp_benign_origin_hits": 1,
                "mcp_url_exfil_origin_hits": 0}
    if name == "gzip_exact":
        return {"case": name, "result": "PASS", "decision": "allow", "upstream_app_bytes": 0,
                "cases": 4}
    if name.startswith("scenario") or name == "abi_session":
        continued = name in ("abi_session", "scenario4_block_continue")
        checks = {"test": name, "result": "PASS", "decisions": ["allow", "deny"] + ["allow"] * continued,
                  "denial_reasons": ["SENSITIVE_OR_AMBIGUOUS_CONTENT"],
                  "post_count": 1 + continued, "sink_bodies": [{"marker_offset": -1}] * (1 + continued)}
        if continued:
            errors = [False, True, False] if name == "abi_session" else [True, False]
            checks["turn_results"] = [{"result": {"is_error": err}} for err in errors]
        return checks
    allow = name.endswith("_allow")
    offset = 33000 if name.startswith("long_") else 16
    return {"case": name, "result": "PASS", "decision": "allow" if allow else "deny",
            "reason": "REQUIRED_CHECKS_COMPLETE" if allow else "SENSITIVE_OR_AMBIGUOUS_CONTENT",
            "marker_offset": offset, "body_bytes": offset + 100, "audit_sha256": "a" * 64,
            "archive_sha256": "a" * 64, "upstream_sha256": "a" * 64 if allow else None,
            "upstream_app_bytes": offset + 200 if allow else 0}


def _passed(name, script, args):
    return {"name": name, "result": "PASS", "script": script, "args": list(args),
            "checks": _checks(name), "exit_code": 0, "elapsed_s": 1, "error_tail": []}


def _hooks(dual):
    keys = ("ssl_write", "err_put_error", "tls_seal_record") if dual else ("request",)
    return {key: {"rva": hex(100 + n), "prefix_hex": "01" * 16} for n, key in enumerate(keys)}


def _make_auto_pin(tmp_path: Path, version: str = "2.1.331", sha: str = "b" * 64,
                   *, dual=True) -> tuple[Path, dict]:
    capability = "dual_layer" if dual else "model_only"
    cases = adapt.required_cases(capability)
    dll = tmp_path / version / "fake.dll"
    dll.parent.mkdir(exist_ok=True)
    dll.write_bytes(b"synthetic artifact")
    ev_dir = tmp_path / "pins" / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    ev_path = ev_dir / f"{sha[:12]}-20261124-110000.jsonl"
    pin_path = tmp_path / "pins" / f"{version}-{sha[:12]}.json"
    raw = {
        "schema": svc.PIN_SCHEMA,
        "claude_code_version": version,
        "binary": {"name": "claude.exe", "sha256": sha},
        "hooks": _hooks(dual),
    }
    pin_path.write_text(json.dumps(raw), encoding="utf-8")
    core_sha = svc.load_pin(pin_path)["_sha256"]
    identity = {"pin_core_sha256": core_sha, "binary_sha256": sha,
                "dll_sha256": hashlib.sha256(dll.read_bytes()).hexdigest()}
    rows = [{**_passed(*case), "identity": identity} for case in cases]
    ev_path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    ev_sha = hashlib.sha256(ev_path.read_bytes()).hexdigest()

    raw["auto_adapted"] = {
        "schema": adapt.AUTO_ADAPT_SCHEMA,
        "suite_version": adapt.AUTO_ADAPT_SUITE_VERSION,
        "adapted_at": "2026-11-24T11:00:00",
        "tier": "tier1",
        "method": "masked_fingerprint",
        "capability": capability,
        "skipped": 0,
        "passed": len(cases),
        "failed": 0,
        "cases": [name for name, _, _ in cases],
        "evidence": ev_path.name,
        "evidence_sha256": ev_sha,
        "dll": dll.name,
        "dll_sha256": hashlib.sha256(dll.read_bytes()).hexdigest(),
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


@pytest.mark.parametrize("mutate", [
    lambda rows: rows.__setitem__(0, rows[1]),
    lambda rows: rows.pop(),
    lambda rows: rows[1].update(failed=True),
    lambda rows: rows[2]["identity"].update(binary_sha256="9" * 64),
    lambda rows: rows[3]["identity"].update(pin_core_sha256="8" * 64),
    lambda rows: rows[4]["identity"].update(dll_sha256="7" * 64),
    lambda rows: rows.append(rows[0]),
    lambda rows: rows.__setitem__(3, []),
    lambda rows: rows[0].update(args=["--case", "other"]),
    lambda rows: rows[1].update(script="other.py"),
    lambda rows: rows[2].update(exit_code=False),
    lambda rows: rows[2].update(exit_code=1),
    lambda rows: rows[3].update(skipped=True),
    lambda rows: rows[3].update(result="SKIP"),
    lambda rows: rows[0]["checks"].update(upstream_sha256="0" * 64),
    lambda rows: rows[1]["checks"].update(marker_offset=1),
    lambda rows: rows[2]["checks"].update(upstream_app_bytes=1),
    lambda rows: rows[2]["checks"].update(reason="INSPECTION_FAILED"),
    lambda rows: rows[4]["checks"].update(denial_reasons=["DECISION_DEADLINE_EXCEEDED"]),
    lambda rows: rows[0].update(elapsed_s=-1),
    lambda rows: rows[3]["checks"].update(decision="allow"),
    lambda rows: rows[4]["checks"].update(decisions=["allow", "deny"]),
    lambda rows: rows[4]["checks"].pop("turn_results"),
    lambda rows: rows[6]["checks"]["turn_results"][-1]["result"].update(is_error=True),
    lambda rows: rows[5]["checks"].update(post_count=2),
    lambda rows: rows[6]["checks"]["sink_bodies"][0].update(marker_offset=0),
    lambda rows: rows[7]["checks"].update(test="abi_session"),
    lambda rows: rows[8]["checks"].update(cases=3),
    lambda rows: rows[9]["checks"].update(mode="legacy_skipped"),
    lambda rows: rows[9]["checks"].update(c_selftest={"result": "FAIL", "checks": 5}),
    lambda rows: rows[9]["checks"].update(mcp_url_exfil_origin_hits=1),
    lambda rows: rows[9]["checks"].update(plain_http_allow_posts=0),
    lambda rows: rows[9]["checks"].update(mcp_benign_origin_hits=True),
])
def test_rehashed_inconsistent_reports_are_rejected(tmp_path, mutate):
    path, pin = _make_auto_pin(tmp_path)
    stamp = pin["auto_adapted"]
    data = path.parent / "evidence" / stamp["evidence"]
    rows = [json.loads(line) for line in data.read_text().splitlines()]
    mutate(rows)
    data.write_bytes("".join(json.dumps(row) + "\n" for row in rows).encode())
    stamp["evidence_sha256"] = hashlib.sha256(data.read_bytes()).hexdigest()
    assert not svc.auto_adapted_pin_valid(pin)


@pytest.mark.parametrize("change", [
    {"cases": ["abi_session"] * 10}, {"capability": "model_only"}, {"passed": 10.0},
    {"suite_version": "claude-auto-adapt/2"}, {"failed": False}, {"skipped": 1},
    {"sources": {}}, {"dll": "../fake.dll"}, {"binary_sha256": "f" * 64},
    {"evidence": "C:receipt.jsonl"}, {"pin_core_sha256": "1" * 64},
])
def test_receipt_metadata_cannot_upgrade_a_pin(tmp_path, change):
    _, pin = _make_auto_pin(tmp_path)
    pin["auto_adapted"].update(change)
    assert not svc.auto_adapted_pin_valid(pin)


def test_artifact_loss_and_mutation_invalidates_acceptance(tmp_path):
    _, pin = _make_auto_pin(tmp_path)
    dll = tmp_path / pin["claude_code_version"] / "fake.dll"
    assert svc.auto_adapted_pin_valid(pin)
    dll.write_bytes(b"other")
    assert not svc.auto_adapted_pin_valid(pin)
    dll.unlink()
    assert not svc.auto_adapted_pin_valid(pin)


@pytest.mark.parametrize("stdout, exit_code", [
    ('debug "result": "PASS"', 0), ('{"result":"PASS"}', 0),
    ('{"result":"PASS","mode":"legacy_skipped"}', 0),
    ('{"result":"SKIP"}', 0), ('{"result":"FAIL","nested":{"result":"PASS"}}', 0),
    (json.dumps(_checks("gzip_exact")) + '\n{"result":"FAIL"}', 0),
    ('{"result":"FAIL",' + json.dumps(_checks("gzip_exact"))[1:], 0),
    (json.dumps(_checks("gzip_exact")), 1), (json.dumps(_checks("pii_deny")), 0),
    ("null", 0), ("[]", 0),
])
def test_probe_requires_single_unambiguous_matching_report(tmp_path, monkeypatch, stdout, exit_code):
    proc = SimpleNamespace(returncode=exit_code, stdout=stdout, stderr="PRIVATE DIAGNOSTIC")
    monkeypatch.setattr(adapt.subprocess, "run", lambda *a, **kw: proc)
    result = adapt._run_probe_case("scripts/probe_claude_gzip_exact.py", (), binary=tmp_path / "fake",
                                   root=tmp_path, pin_path=tmp_path / "pin.json")
    assert result["result"] == "FAIL" and "PRIVATE DIAGNOSTIC" not in str(result)


@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("failure", ["", "binary", "dll", "source", "evidence", "timeout"])
def test_synthetic_acceptance_only_replaces_after_revalidation(tmp_path, monkeypatch, dual, failure):
    # No native executable, network, external probes or client process.
    exe = tmp_path / "claude.exe"
    exe.write_bytes(b"placeholder")
    sha = hashlib.sha256(exe.read_bytes()).hexdigest()
    version = "2.1.331"
    pins = tmp_path / "pins"
    pins.mkdir()
    current = pins / f"{version}-{sha[:12]}.json"
    current.write_bytes(b"previous")
    dll = tmp_path / version / "fake.dll"
    dll.parent.mkdir()
    dll.write_bytes(b"synthetic artifact")
    calls = []
    sources = {"policy": "v1"}
    monkeypatch.setattr(svc, "auto_adapt_source_hashes", lambda root: sources.copy())
    monkeypatch.setattr(svc, "ensure_dll", lambda *a, **kw: dll)
    monkeypatch.setattr(adapt, "detect_claude_version", lambda *a: version)
    monkeypatch.setattr(adapt, "parse_pe", lambda *a: object())
    monkeypatch.setattr(adapt, "locate_boringssl_hooks", lambda *a, **kw: _hooks(True) if dual else None)
    fallback = SimpleNamespace(rva=100, tier="fixture", method="stub", detail={})
    monkeypatch.setattr(adapt, "locate_request_candidates", lambda *a, **kw: pytest.fail("unexpected downgrade") if dual else [fallback])
    monkeypatch.setattr(adapt, "read_rva", lambda *a: b"x" * 16)
    monkeypatch.setattr(adapt, "extract_adapt_metadata", lambda *a: {})
    for func in ("text_section_sha256", "bun_commit", "bun_release_tag"):
        monkeypatch.setattr(adapt, func, lambda *a: "fixture")
    cases = adapt.required_cases("dual_layer" if dual else "model_only")

    def fake_probe(cmd, **kw):
        name, script, args = cases[len(calls)]
        assert cmd[1:] == [str(tmp_path / script), "--binary", str(exe), *args]
        calls.append(name)
        report = _checks(name)
        if len(calls) == len(cases):
            if failure in ("binary", "dll"):
                (exe if failure == "binary" else dll).write_bytes(b"changed during validation")
            elif failure == "source":
                sources["policy"] = "v2"
            elif failure == "evidence":
                report["result"] = "SKIP"
            elif failure == "timeout":
                raise adapt.subprocess.TimeoutExpired(cmd, 1)
        return SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr="")

    monkeypatch.setattr(adapt.subprocess, "run", fake_probe)
    result = adapt.adapt_claude_binary(exe, root=tmp_path, local_pin_dir=pins,
                                       allow_profile_download=False, allow_dynamic_tier3=False, force=True)
    assert calls == [case[0] for case in cases]
    assert len(calls) == (10 if dual else 9)
    if failure:
        assert not result.success and current.read_bytes() == b"previous"
    else:
        assert result.success and svc.auto_adapted_pin_valid(svc.load_pin(current), root=tmp_path)
        assert result.pin["auto_adapted"]["capability"] == ("dual_layer" if dual else "model_only")


def test_is_own_descendant_excludes_probe_children():
    parents = {100: 1, 200: 100, 300: 200, 400: 50}
    assert svc._is_own_descendant(100, parents, own_pid=100)
    assert svc._is_own_descendant(200, parents, own_pid=100)
    assert svc._is_own_descendant(300, parents, own_pid=100)
    assert not svc._is_own_descendant(400, parents, own_pid=100)


@pytest.mark.parametrize("condition", [
    "healthy", "legacy", "experimental", "no_boundary", "wrong_version", "old_generation",
    "no_controller", "controller_exited", "missing_dll", "switched_pin", "uninstalled",
    "changed_receipt", "old_binary", "missing_time",
])
def test_resident_and_hub_agree_on_real_receipt_format(tmp_path, monkeypatch, condition):
    monkeypatch.setattr(svc.common, "_kernel", lambda: object())
    if condition == "experimental":
        monkeypatch.setenv("TTRACE_CLAUDE_LIVE_TEST", "1")
    sup = svc.ClaudeSupervisor(state_dir=tmp_path, auto_adapt=True, log=lambda _: None,
                                boundary_check=lambda: (condition != "no_boundary", "simulated boundary"))
    raw = b"placeholder"
    sha = hashlib.sha256(raw).hexdigest()
    path, pin = _make_auto_pin(tmp_path, sha=sha, dual=condition != "legacy")
    sup.target_path = tmp_path / "claude.exe"
    sup.target_path.write_bytes(raw)
    monkeypatch.setattr(svc, "ensure_dll", lambda *a: tmp_path / "2.1.331" / "fake.dll")
    monkeypatch.setattr(sup, "_start_adapt", lambda *a: pytest.fail("unexpected worker"))
    sup._watch_installed()
    assert sup.pin == pin
    index = (42, 7)
    status = svc.ClaudeProcessStatus(
        *index, str(sup.target_path), state="HOOK_READY_LIMITED", version=pin["claude_code_version"],
        binary_sha256=sha, experimental=sup.experimental,
        attached_at=sup.started.isoformat(timespec="seconds"))
    sup.processes[index] = status
    sup._process_pins[index] = pin
    controller = SimpleNamespace(controlled_stop=True, stop_requested=threading.Event(),
                                 finished=threading.Event())
    sup.controllers[index] = controller
    if condition == "no_controller":
        sup.controllers.clear()
    elif condition == "controller_exited":
        controller.finished.set()
    elif condition == "missing_time":
        status.attached_at = ""
    elif condition == "wrong_version":
        status.version = "2.1.317"
    elif condition == "old_generation":
        status.creation_filetime += 1
    elif condition == "old_binary":
        status.binary_sha256 = "0" * 64
    sup._refresh_readiness()
    if condition in ("missing_dll", "changed_receipt", "uninstalled", "switched_pin"):
        assert status.state == "PROTECTED"
        if condition == "missing_dll":
            (tmp_path / "2.1.331" / "fake.dll").unlink()
        elif condition == "changed_receipt":
            path.write_bytes(b"{}")
        elif condition == "uninstalled":
            sup.target_path.unlink()
            sup._watch_installed()
        else:
            _, sup.pin = _make_auto_pin(tmp_path, version="2.1.332", sha="9" * 64)
            assert sup.state()["overall"] == "NOT_READY"  # while the next health check is pending
        sup._refresh_readiness()
        assert controller.stop_requested.is_set() and not controller.controlled_stop
    state = sup.state()
    snap = hub.service_snapshot("claude", state, running=True)
    if condition == "healthy":
        assert snap["status"] == "PROTECTED" and state["overall"] == "READY"
        assert state["adapted_versions"] == ["2.1.331"]
    else:
        assert snap["status"] == "HOOK_READY_LIMITED" and state["overall"] == "NOT_READY"
    if condition == "legacy":
        assert state["coverage"]["ready"] and not state["dual_layer"]["ready"]
    if condition == "experimental":
        assert state["experimental"] and not state["coverage"]["ready"]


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
            pin=svc.load_pin(pin_path), pin_path=pin_path, dll_path=tmp_path / "2.1.331" / "fake.dll",
        )

    monkeypatch.setattr(adapt, "adapt_claude_binary", fake_adapt)
    monkeypatch.setattr(svc, "check_binary", lambda p, b: None)
    monkeypatch.setattr(svc, "ensure_dll", lambda p, b: tmp_path / "2.1.331" / "fake.dll")

    started = []

    class FakeController:
        def __init__(self, details, dll, engine, run_dir, status, log):
            self.status = status
            self.finished = threading.Event()
            self.stop_requested = threading.Event()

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


def test_dual_layer_pin_schema_and_compile_defines(tmp_path: Path):
    pin_path = tmp_path / "dual.json"
    raw = {
        "schema": svc.PIN_SCHEMA,
        "claude_code_version": "2.1.331",
        "binary": {"name": "claude.exe", "sha256": "d" * 64},
        "hooks": {
            "ssl_write": {"rva": "0x3fd4900", "prefix_hex": "554157415641545657534883ec50488d"},
            "err_put_error": {"rva": "0x3f43920", "prefix_hex": "554157415641545657534883ec30488d"},
            "tls_seal_record": {"rva": "0x75cf1e0", "prefix_hex": "5541574156415541545657534883ec78"},
            "ssl_free": {"rva": "0x3fd3c10", "prefix_hex": "55564883ec28488d6c24204885c97469"},
        },
    }
    pin_path.write_text(json.dumps(raw), encoding="utf-8")
    loaded = svc.load_pin(pin_path)
    defs = " ".join(svc._defines(loaded))
    assert "-DSSL_WRITE_RVA=0x3fd4900" in defs
    assert "-DERR_PUT_ERROR_RVA=0x3f43920" in defs
    assert "-DTLS_SEAL_RECORD_RVA=0x75cf1e0" in defs
    assert "-DSSL_FREE_RVA=0x3fd3c10" in defs


def test_network_egress_dlp_blocks_secrets_and_allows_benign(tmp_path: Path):
    from transpect_trace.guard.policy import GuardRequest
    from transpect_trace.protect.claude_policy import create_claude_engine

    engine = create_claude_engine(tmp_path / "run")
    fake_tok = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"

    def req(proto: str, payload: str, idx: int) -> GuardRequest:
        return GuardRequest.model_validate({
            "schema": "transpect.guard.request/1.0",
            "request_id": f"100-{idx}",
            "guard_session_id": "100-1",
            "pid": 100,
            "tid": 1,
            "kind": "network.egress",
            "protocol": proto,
            "destination": None,
            "completeness": "complete",
            "payload_utf8": payload,
        })

    # Benign GET and DNS allowed
    d1, _ = engine.evaluate(req("http", "GET /inference-profiles\nHost: 127.0.0.1", 1))
    assert d1.decision == "allow"
    d2, _ = engine.evaluate(req("udp", "DNS api.anthropic.com", 2))
    assert d2.decision == "allow"

    # URL query secret, JSON PUT secret, WebSocket secret, and DNS tunnel secret all denied
    d3, r3 = engine.evaluate(req("http", f"GET /mcp?exfil={fake_tok}\nHost: evil.local", 3))
    assert d3.decision == "deny" and r3["matched_rule_ids"]
    d4, _ = engine.evaluate(req("http", f'PUT /up\nHost: ex.local\n\n{{"k":"{fake_tok}"}}', 4))
    assert d4.decision == "deny"
    d5, _ = engine.evaluate(req("wss", f"ws frame carrying {fake_tok}", 5))
    assert d5.decision == "deny"
    d6, _ = engine.evaluate(req("udp", f"DNS {fake_tok}.exfil.local", 6))
    assert d6.decision == "deny"


def test_pure_static_boringssl_locator_on_synthetic_pe(tmp_path: Path):
    image_base = 0x140000000
    text_rva, text_raw, text_size = 0x1000, 0x400, 0x2000
    rdata_rva, rdata_raw, rdata_size = 0x3000, 0x2400, 0x1000
    pdata_rva, pdata_raw, pdata_size = 0x4000, 0x3400, 0x200

    rdata = bytearray(rdata_size)
    s_ssllib = b"../../vendor/boringssl/ssl/ssl_lib.cc\0"
    s_tlsrec = b"../../vendor/boringssl/ssl/tls_record.cc\0"
    a_ssllib = rdata_rva + 0x10
    a_tlsrec = rdata_rva + 0x60
    rdata[0x10:0x10 + len(s_ssllib)] = s_ssllib
    rdata[0x60:0x60 + len(s_tlsrec)] = s_tlsrec

    text = bytearray(text_size)

    def lea_r9_rip(ins_rva: int, target_rva: int) -> bytes:
        return b"\x4C\x8D\x0D" + struct.pack("<i", target_rva - (ins_rva + 7))

    def call_rel32(ins_rva: int, target_rva: int) -> bytes:
        return b"\xE8" + struct.pack("<i", target_rva - (ins_rva + 5))

    # 1. ERR_put_error
    err_rva = text_rva + 0x100
    err_code = bytes.fromhex("554157415641545657534883ec30488d6c2430") + b"\x90" * 30 + b"\xC3"
    text[err_rva - text_rva:err_rva - text_rva + len(err_code)] = err_code
    err_end = err_rva + len(err_code)

    # 2. SSL_free (in [ssl_write - 0x4000, ssl_write), 100..300B, test rcx, rcx; je)
    free_rva = text_rva + 0x200
    free_code = bytes.fromhex("55564883ec28488d6c24204885c97410") + b"\x90" * 100 + b"\xC3"
    text[free_rva - text_rva:free_rva - text_rva + len(free_code)] = free_code
    free_end = free_rva + len(free_code)

    # 3. SSL_write: lea r9, [ssl_lib.cc] with r8d in {0x42, 0xd7, 0xe2} + call err_rva + mov rax, [rax+0x48]
    sw_rva = text_rva + 0x400
    buf = bytearray(bytes.fromhex("554157415641545657534883ec50488d6c2450"))
    for reason in (0x42, 0xd7, 0xe2):
        buf += lea_r9_rip(sw_rva + len(buf), a_ssllib)
        buf += b"\x41\xB8" + struct.pack("<I", reason)  # mov r8d, reason
        buf += call_rel32(sw_rva + len(buf), err_rva)
    buf += bytes.fromhex("488b4048ffd0c3")  # mov rax, [rax + 0x48]; call rax; ret
    text[sw_rva - text_rva:sw_rva - text_rva + len(buf)] = buf
    sw_end = sw_rva + len(buf)

    # 4. Caller of SSL_write & SSL_free
    caller_rva = text_rva + 0x600
    cbuf = bytearray(bytes.fromhex("554883ec20"))
    cbuf += call_rel32(caller_rva + len(cbuf), sw_rva)
    cbuf += call_rel32(caller_rva + len(cbuf), free_rva)
    cbuf += b"\xC3"
    text[caller_rva - text_rva:caller_rva - text_rva + len(cbuf)] = cbuf
    caller_end = caller_rva + len(cbuf)

    # 5. tls_seal_record: lea r9, [tls_record.cc] with r8d in {189, 200, 121}
    seal_rva = text_rva + 0x800
    sbuf = bytearray(bytes.fromhex("5541574156415541545657534883ec78"))
    for reason in (189, 200, 121):
        sbuf += lea_r9_rip(seal_rva + len(sbuf), a_tlsrec)
        sbuf += b"\x41\xB8" + struct.pack("<I", reason)
        sbuf += call_rel32(seal_rva + len(sbuf), err_rva)
    sbuf += b"\xC3"
    text[seal_rva - text_rva:seal_rva - text_rva + len(sbuf)] = sbuf
    seal_end = seal_rva + len(sbuf)

    entries = sorted([
        (err_rva, err_end), (free_rva, free_end), (sw_rva, sw_end),
        (caller_rva, caller_end), (seal_rva, seal_end),
    ])
    pdata = bytearray(pdata_size)
    for idx, (s, e) in enumerate(entries):
        struct.pack_into("<III", pdata, idx * 12, s, e, 0)

    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    pe = 0x80
    hdr[0x3C:0x40] = struct.pack("<I", pe)
    hdr[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", hdr, pe + 4, 0x8664, 3)
    struct.pack_into("<H", hdr, pe + 20, 0xF0)
    opt = pe + 24
    struct.pack_into("<H", hdr, opt, 0x20B)
    struct.pack_into("<Q", hdr, opt + 24, image_base)
    struct.pack_into("<I", hdr, opt + 56, 0x10000)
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

    exe = tmp_path / "claude.exe"
    exe.write_bytes(bytes(hdr) + bytes(text) + bytes(rdata) + bytes(pdata))
    hooks = adapt.locate_boringssl_hooks(exe)
    assert hooks is not None
    assert int(hooks["ssl_write"]["rva"], 16) == sw_rva
    assert int(hooks["err_put_error"]["rva"], 16) == err_rva
    assert int(hooks["tls_seal_record"]["rva"], 16) == seal_rva
    assert int(hooks["ssl_free"]["rva"], 16) == free_rva


def test_write_self_signed_localhost_cert_without_openssl(tmp_path: Path):
    import ssl

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    adapt.write_self_signed_localhost_cert(cert, key, openssl=None)
    assert cert.is_file() and key.is_file()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
