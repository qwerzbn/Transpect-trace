"""Tests for multi-runtime hook discovery, pin verification and agent supervisor state."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil

import pytest

from transpect_trace.guard import agent_adapt, agent_service, clients, desktop_service as common, hub


@pytest.fixture(autouse=True)
def isolated_hub_state(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path / "guard-hub")


def test_openssl_export_locator_finds_real_node_symbols():
    node = shutil.which("node.exe") or shutil.which("node")
    if not node or not Path(node).suffix.lower() == ".exe":
        pytest.skip("node.exe not installed on PATH")
    hooks = agent_adapt.locate_openssl_exports(Path(node))
    assert hooks is not None
    for key in ("ssl_write", "ssl_free", "ssl_get_wbio", "ssl_set_bio", "ssl_do_handshake", "bio_write"):
        assert key in hooks
        assert int(hooks[key]["rva"], 16) > 0
        assert len(bytes.fromhex(hooks[key]["prefix_hex"])) == 16
    assert ({"err_new", "err_set_error"} <= set(hooks)) or ("err_put_error" in hooks)


def test_agent_pin_validation_rejects_tampered_evidence_or_sources(tmp_path):
    client = "pi"
    version = "24.22.0"
    sha = "a" * 64
    dll_dir = tmp_path / "build" / "agent-guard" / client / version
    dll_dir.mkdir(parents=True)
    dll = dll_dir / "ttrace-guard-agent-deadbeef1234.dll"
    dll.write_bytes(b"MZ-synthetic-dll")
    dll_sha = common.file_sha256(dll)

    pin_raw = {
        "schema": agent_adapt.AGENT_PIN_SCHEMA,
        "client": client,
        "runtime_version": version,
        "backend": "openssl",
        "binary": {"name": "node.exe", "sha256": sha},
        "hooks": {
            key: {"rva": hex(0x1000 + i * 0x20), "prefix_hex": "90" * 16}
            for i, key in enumerate((
                "ssl_write", "ssl_free", "ssl_get_wbio", "ssl_set_bio",
                "ssl_connect", "ssl_do_handshake", "ssl_read", "ssl_shutdown",
                "bio_write", "err_new", "err_set_error",
            ))
        },
    }
    pin_dir = tmp_path / "pins"
    ev_dir = pin_dir / "evidence"
    ev_dir.mkdir(parents=True)
    pin_path = pin_dir / "pi.json"
    pin_path.write_text(json.dumps(pin_raw), encoding="utf-8")
    loaded = agent_adapt.load_agent_pin(pin_path)

    identity = {"binary_sha256": sha, "pin_core_sha256": loaded["_sha256"], "dll_sha256": dll_sha}
    report = {
        "result": "PASS",
        "mode": "openssl_winsock_dual_layer",
        "identity": identity,
        "c_selftest": {"result": "PASS", "checks": 5},
        "checks": {k: True for k in (
            "https_chat_allow", "https_chat_deny_zero_bytes",
            "https_anthropic_allow", "https_anthropic_deny_zero_bytes",
            "https_gemini_allow", "https_gemini_deny_zero_bytes",
            "https_large_allow", "https_large_deny_zero_bytes",
            "fetch_responses_allow", "fetch_responses_deny_zero_bytes",
            "plain_http_allow", "plain_http_deny_zero_bytes",
            "forged_tls_rejected", "tool_exec_denied", "controlled_stop_pass",
        )},
    }
    ev_bytes = json.dumps(report).encode("utf-8")
    ev_path = ev_dir / "ev.json"
    ev_path.write_bytes(ev_bytes)
    sources = {"native/guard/agent_guard.c": "c" * 64}
    pin_raw["auto_adapted"] = {
        "schema": agent_adapt.AGENT_AUTO_ADAPT_SCHEMA,
        "suite_version": agent_adapt.AGENT_AUTO_ADAPT_SUITE_VERSION,
        "adapted_at": "2026-12-25T17:00:00",
        "backend": "openssl",
        "capability": "dual_layer",
        "evidence": ev_path.name,
        "evidence_sha256": hashlib.sha256(ev_bytes).hexdigest(),
        "dll": dll.name,
        "dll_sha256": dll_sha,
        "pin_core_sha256": loaded["_sha256"],
        "binary_sha256": sha,
        "sources": sources,
    }
    pin_path.write_text(json.dumps(pin_raw), encoding="utf-8")
    full_pin = agent_adapt.load_agent_pin(pin_path)

    orig_hashes = agent_adapt.agent_adapt_source_hashes
    try:
        agent_adapt.agent_adapt_source_hashes = lambda root=agent_adapt.ROOT: dict(sources)
        assert agent_adapt.auto_adapted_agent_pin_valid(full_pin, root=tmp_path, evidence_dir=ev_dir) is True

        # Tampering one check fails validation
        bad_report = {**report, "checks": {**report["checks"], "forged_tls_rejected": False}}
        ev_path.write_bytes(json.dumps(bad_report).encode("utf-8"))
        assert agent_adapt.auto_adapted_agent_pin_valid(full_pin, root=tmp_path, evidence_dir=ev_dir) is False
    finally:
        agent_adapt.agent_adapt_source_hashes = orig_hashes


def test_go_tls_pclntab_locator_finds_real_antigravity_language_server():
    ls_path = (
        Path.home() / "AppData" / "Local" / "Programs" / "antigravity"
        / "resources" / "bin" / "language_server.exe"
    )
    if not ls_path.is_file():
        pytest.skip("Antigravity language_server.exe not installed locally")
    hooks = agent_adapt.locate_go_tls_hooks(ls_path)
    assert hooks is not None
    for key in ("go_tls_write", "go_tls_raw_write", "go_tls_close"):
        assert key in hooks
        assert int(hooks[key]["rva"], 16) > 0
        assert len(bytes.fromhex(hooks[key]["prefix_hex"])) == 16


def test_bunx_launcher_shim_detection(tmp_path):
    shim = tmp_path / "omp.exe"
    shim.write_bytes(b"MZ" + b"\x00" * 4096)
    (tmp_path / "omp.bunx").write_bytes(b"bunx-wrapper")
    assert agent_service._is_bunx_launcher_shim(shim) is True

    real_bun = tmp_path / "bun.exe"
    real_bun.write_bytes(b"MZ" + b"\x00" * (2 * 1024 * 1024))
    assert agent_service._is_bunx_launcher_shim(real_bun) is False


def test_go_tls_pin_validation_and_tamper_rejection(tmp_path):
    client = "antigravity"
    version = "1.28.0+deadbeef"
    sha = "b" * 64
    dll_dir = tmp_path / "build" / "agent-guard" / client / version
    dll_dir.mkdir(parents=True)
    dll = dll_dir / "ttrace-guard-agent-feedface1234.dll"
    dll.write_bytes(b"MZ-synthetic-go-dll")
    dll_sha = common.file_sha256(dll)

    pin_raw = {
        "schema": agent_adapt.AGENT_PIN_SCHEMA,
        "client": client,
        "runtime_version": version,
        "backend": "go_tls",
        "binary": {"name": "language_server.exe", "sha256": sha},
        "hooks": {
            key: {"rva": hex(0x2000 + i * 0x40), "prefix_hex": "49" * 16}
            for i, key in enumerate(("go_tls_write", "go_tls_raw_write", "go_tls_close"))
        },
    }
    pin_dir = tmp_path / "pins"
    ev_dir = pin_dir / "evidence"
    ev_dir.mkdir(parents=True)
    pin_path = pin_dir / "antigravity.json"
    pin_path.write_text(json.dumps(pin_raw), encoding="utf-8")
    loaded = agent_adapt.load_agent_pin(pin_path)

    identity = {"binary_sha256": sha, "pin_core_sha256": loaded["_sha256"], "dll_sha256": dll_sha}
    report = {
        "result": "PASS",
        "mode": "go_tls_winsock_dual_layer",
        "identity": identity,
        "target_dll_verified": True,
        "c_selftest": {"result": "PASS", "checks": 6},
        "checks": {k: True for k in (
            "h2_json_chat_allow", "h2_json_chat_deny_zero_bytes",
            "h2_json_gemini_allow", "h2_json_gemini_deny_zero_bytes",
            "h2_grpc_protobuf_allow", "h2_grpc_protobuf_deny_zero_bytes",
            "h2_large_allow", "h2_large_deny_zero_bytes",
            "h1_https_allow", "h1_https_deny_zero_bytes",
            "plain_http_allow", "plain_http_deny_zero_bytes",
            "forged_tls_rejected", "tool_exec_denied", "controlled_stop_pass",
        )},
    }
    ev_bytes = json.dumps(report).encode("utf-8")
    ev_path = ev_dir / "ev-go.json"
    ev_path.write_bytes(ev_bytes)
    sources = {"native/guard/agent_guard.c": "c" * 64}
    pin_raw["auto_adapted"] = {
        "schema": agent_adapt.AGENT_AUTO_ADAPT_SCHEMA,
        "suite_version": agent_adapt.AGENT_AUTO_ADAPT_SUITE_VERSION,
        "adapted_at": "2026-12-28T15:00:00",
        "backend": "go_tls",
        "capability": "dual_layer",
        "evidence": ev_path.name,
        "evidence_sha256": hashlib.sha256(ev_bytes).hexdigest(),
        "dll": dll.name,
        "dll_sha256": dll_sha,
        "pin_core_sha256": loaded["_sha256"],
        "binary_sha256": sha,
        "sources": sources,
    }
    pin_path.write_text(json.dumps(pin_raw), encoding="utf-8")
    full_pin = agent_adapt.load_agent_pin(pin_path)

    orig_hashes = agent_adapt.agent_adapt_source_hashes
    try:
        agent_adapt.agent_adapt_source_hashes = lambda root=agent_adapt.ROOT: dict(sources)
        assert agent_adapt.auto_adapted_agent_pin_valid(full_pin, root=tmp_path, evidence_dir=ev_dir) is True

        bad_report = {**report, "checks": {**report["checks"], "h2_grpc_protobuf_deny_zero_bytes": False}}
        ev_path.write_bytes(json.dumps(bad_report).encode("utf-8"))
        assert agent_adapt.auto_adapted_agent_pin_valid(full_pin, root=tmp_path, evidence_dir=ev_dir) is False
    finally:
        agent_adapt.agent_adapt_source_hashes = orig_hashes


def test_supervisor_reports_honest_coverage_gap_for_unsupported_client_without_injecting(tmp_path, monkeypatch):
    gap_spec = clients.ClientSpec(
        name="customgap",
        display_name="CustomGap",
        subtitle="Unadapted runtime",
        state_dir_name="customgap-guard",
        mutex="Local\\ttrace-customgap-test",
        stop_event="Local\\ttrace-customgap-stop",
        script="agent_guard.py",
        script_args=("--client", "customgap"),
        runtime_kind="electron_grpc",
        supported_hook_backends=(),
        process_matchers=(clients.ProcessMatcher(exe_names=("CustomGap.exe",)),),
        coverage_gap_reason="覆盖缺口：该客户端尚未完成本地原生 Hook 适配",
    )
    monkeypatch.setattr(clients, "get_client", lambda name, **_kw: gap_spec)
    monkeypatch.setattr(hub, "registered_clients", lambda *_a, **_kw: {**clients.BUILTIN_CLIENT_MAP, "customgap": gap_spec})
    sup = agent_service.AgentSupervisor(
        "customgap",
        state_dir=tmp_path / "customgap-guard",
        artifacts_dir=tmp_path / "artifacts",
        auto_adapt=False,
        log=lambda _m: None,
    )
    sup.user_sid = "S-1-5-21-test"
    fake_exe = tmp_path / "customgap" / "CustomGap.exe"
    fake_exe.parent.mkdir(parents=True)
    fake_exe.write_bytes(b"MZ-synthetic")

    monkeypatch.setattr(common, "list_processes", lambda: [(4321, 1, "CustomGap.exe")])
    monkeypatch.setattr(common, "process_details", lambda pid: {
        "pid": pid, "creation_filetime": 999, "image_path": str(fake_exe),
        "command_line": f'"{fake_exe}"', "user_sid": "S-1-5-21-test",
    })
    sup.scan()
    st = sup.state()
    assert st["schema"] == "transpect.customgap-guard.state/1.0"
    assert st["coverage"]["ready"] is False
    assert st["dual_layer"]["ready"] is False
    assert st["overall"] == "LIMITED"
    assert st["processes"][0]["state"] == "UNSUPPORTED_VERSION"
    assert not sup.controllers
    snap = hub.service_snapshot("customgap", st, running=True, enabled=True)
    assert snap["status"] == "ATTENTION"
    assert "覆盖缺口" in snap["coverage"]["reason"]
