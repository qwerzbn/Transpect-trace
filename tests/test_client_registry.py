"""Multi-client registry, safe process scoping, custom profiles and hub projection."""
from datetime import datetime, timedelta
import json

import pytest

from transpect_trace.guard import clients, hub, monitor_web


@pytest.fixture(autouse=True)
def isolated_hub_state(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path / "guard-hub")


def test_builtin_clients_and_opt_in_defaults():
    specs = clients.all_clients()
    assert {"codex", "claude", "pi", "omp", "antigravity"} <= set(specs)
    assert hub.service_enabled("codex") is True
    assert hub.service_enabled("claude") is True
    for opt_in in ("pi", "omp", "antigravity"):
        assert hub.service_enabled(opt_in) is False
        hub.set_service_enabled(opt_in, True)
        assert hub.service_enabled(opt_in) is True
        hub.set_service_enabled(opt_in, False)
        assert hub.service_enabled(opt_in) is False


@pytest.mark.parametrize("image, cmd, expected", [
    (r"D:\nodejs\node.exe", r'"D:\nodejs\node.exe" "C:\Users\u\AppData\Roaming\npm\node_modules\@mariozechner\pi-coding-agent\dist\cli.js"', ["pi"]),
    (r"C:\Users\u\.bun\bin\bun.exe", r'bun "C:\Users\u\.bun\install\global\node_modules\@oh-my-pi\pi-coding-agent\dist\cli.js"', ["omp"]),
    (r"C:\Users\u\.bun\bin\bun.exe", r'bun "C:\Users\u\.bun\install\global\node_modules\@mariozechner\pi-coding-agent\dist\cli.js"', ["pi"]),
    (r"C:\tools\pi.exe", r"pi.exe --print hi", ["pi"]),
    (r"C:\tools\omp.exe", r"omp.exe -p hi", ["omp"]),
    # Unrelated node/bun processes MUST NEVER match any AI client.
    (r"D:\nodejs\node.exe", r'"D:\nodejs\node.exe" "D:\proj\vite.js" dev', []),
    (r"D:\nodejs\node.exe", "", []),
    (r"C:\Users\u\.bun\bin\bun.exe", r"bun run next dev", []),
    # Antigravity matches only language_server binaries inside Antigravity paths, never Electron UI or unrelated language servers.
    (r"C:\Users\u\AppData\Local\Programs\antigravity\Antigravity.exe", r"Antigravity.exe", []),
    (r"C:\Users\u\AppData\Local\Programs\antigravity\resources\bin\language_server.exe", r"language_server.exe", ["antigravity"]),
    (r"C:\Users\u\AppData\Local\Programs\antigravity\resources\app\language_server_windows_x64.exe", r"language_server_windows_x64.exe", ["antigravity"]),
    (r"C:\other\ide\language_server_windows_x64.exe", r"language_server_windows_x64.exe", []),
])
def test_process_scoping_never_cross_matches_or_blanket_injects_shared_runtimes(image, cmd, expected):
    matched = [spec.name for spec in clients.match_process_clients(image, cmd)]
    assert matched == expected


def test_custom_client_profiles_validate_strictly_and_integrate_with_hub(tmp_path):
    cfg = hub.STATE_DIR / "clients.json"
    hub.atomic_json(cfg, {
        "schema": clients.CUSTOM_CLIENTS_SCHEMA,
        "clients": [
            {
                "name": "gemini",
                "display_name": "Gemini CLI",
                "subtitle": "Google Gemini CLI",
                "runtime_kind": "node_openssl",
                "matchers": [{"exe_names": ["node.exe"], "argv_any_tokens": ["@google/gemini-cli"]}],
            },
            {
                "name": "go_agent",
                "display_name": "Go Agent",
                "subtitle": "Go gRPC Agent",
                "runtime_kind": "go_grpc",
                "matchers": [{"exe_names": ["go_agent.exe"]}],
            },
            # Unsafe shared runtime matcher without argv_any_tokens must be ignored.
            {
                "name": "unsafe_node",
                "display_name": "Unsafe",
                "runtime_kind": "node_openssl",
                "matchers": [{"exe_names": ["node.exe"]}],
            },
            # Proxy-named or reserved clients must be rejected.
            {
                "name": "my_proxy",
                "display_name": "Forbidden",
                "runtime_kind": "node_openssl",
                "matchers": [{"exe_names": ["foo.exe"]}],
            },
            {
                "name": "claude",
                "display_name": "Override Attempt",
                "runtime_kind": "bun_boringssl",
                "matchers": [{"exe_names": ["claude.exe"]}],
            },
        ],
    })
    specs = hub.registered_clients()
    assert "gemini" in specs
    assert "unsafe_node" not in specs
    assert "my_proxy" not in specs
    assert specs["claude"].custom is False
    gemini = specs["gemini"]
    assert gemini.custom is True
    assert gemini.supported_hook_backends == ("openssl",)
    assert specs["go_agent"].supported_hook_backends == ("go_tls",)
    assert clients.BUILTIN_CLIENT_MAP["antigravity"].runtime_kind == "go_grpc"
    assert clients.BUILTIN_CLIENT_MAP["antigravity"].supported_hook_backends == ("go_tls",)
    assert gemini.matches_process(r"D:\nodejs\node.exe", r"node C:\npm\node_modules\@google\gemini-cli\dist\index.js")
    assert not gemini.matches_process(r"D:\nodejs\node.exe", r"node app.js")
    assert hub.service_enabled("gemini") is False
    hub.set_service_enabled("gemini", True)
    assert hub.service_enabled("gemini") is True


def test_hub_and_monitor_project_multi_client_dual_layer_and_coverage_gaps():
    now = datetime(2026, 12, 25, 17, 0, 0)
    pi_state = {
        "schema": "transpect.pi-guard.state/1.0",
        "supervisor_pid": 9001,
        "started_at": (now - timedelta(seconds=5)).isoformat(),
        "updated_at": now.isoformat(),
        "experimental": False,
        "overall": "READY",
        "coverage": {"ready": True, "reason": "Pi 本地 Hook 已通过零外发隔离自验"},
        "dual_layer": {"ready": True, "reason": "Pi 进程内双层检查已通过隔离自验"},
        "egress": {"ready": True, "reason": "工具出口已验收"},
        "processes": [{
            "pid": 4141,
            "creation_filetime": 123456789,
            "version": "24.22.0",
            "binary_sha256": "a" * 64,
            "attached_at": (now - timedelta(seconds=2)).isoformat(),
            "state": "PROTECTED",
            "model_verified": True,
            "dual_layer_verified": True,
            "experimental": False,
            "requests": 4,
            "allowed": 3,
            "denied": 1,
        }],
    }
    snap = hub.service_snapshot("pi", pi_state, running=True, now=now, enabled=True)
    assert snap["status"] == "PROTECTED"
    assert snap["display_name"] == "Pi"
    assert snap["dual_layer"]["ready"] is True
    assert "chat_upload" not in snap

    hub_state = {
        "schema": "transpect.guard-hub.state/1.0",
        "pid": 100,
        "status": "RUNNING",
        "updated_at": now.isoformat(),
        "services": {
            "codex": hub.service_snapshot("codex", {}, running=False, enabled=False),
            "claude": hub.service_snapshot("claude", {}, running=False, enabled=False),
            "pi": snap,
            "omp": hub.service_snapshot("omp", {}, running=False, enabled=False),
            "antigravity": hub.service_snapshot("antigravity", {
                "schema": "transpect.antigravity-guard.state/1.0",
                "supervisor_pid": 9002,
                "started_at": (now - timedelta(seconds=5)).isoformat(),
                "updated_at": now.isoformat(),
                "experimental": False,
                "overall": "LIMITED",
                "coverage": {"ready": False, "reason": "当前二进制尚未完成 Go TLS 自动适配"},
                "dual_layer": {"ready": False, "reason": "当前二进制尚未完成 Go TLS 自动适配"},
                "egress": {"ready": False, "reason": "工具出口未验收"},
                "processes": [{"pid": 5252, "state": "UNSUPPORTED_VERSION",
                               "detail": "当前二进制尚未完成 Go TLS 自动适配"}],
            }, running=True, now=now, enabled=True),
        },
    }
    public = monitor_web.public_snapshot(hub_state, now=now)
    assert public["services"]["pi"]["status"] == "PROTECTED"
    assert public["services"]["pi"]["display_name"] == "Pi"
    assert public["services"]["pi"]["processes"][0]["dual_layer_verified"] is True
    assert public["services"]["omp"]["status"] == "DISABLED"
    assert public["services"]["antigravity"]["status"] == "ATTENTION"
    assert public["services"]["antigravity"]["coverage"]["ready"] is False
    assert "Go TLS" in public["services"]["antigravity"]["coverage"]["reason"]
