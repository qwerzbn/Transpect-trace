"""The browser can read a narrow status view, never files or control APIs."""
from datetime import datetime, timedelta
from http.client import HTTPConnection
import json
from threading import Thread

import pytest

from transpect_trace.guard import hub, monitor_web


NOW = datetime(2026, 11, 30, 12)


def snapshot(now=NOW):
    at = now.isoformat()
    process = {"pid": 41, "creation_filetime": 52, "binary_sha256": "b" * 64,
               "version": "1.2.3", "state": "PROTECTED", "attached_at": at,
               "model_verified": True, "chat_upload_verified": True,
               "requests": 7, "allowed": 5, "denied": 2}
    raw = {"schema": "transpect.desktop-guard.state/1.0", "started_at": at,
           "updated_at": at, "supervisor_pid": 23, "backends": [process],
           "coverage": {"ready": True}, "egress": {"ready": True}, "chat_upload": {"ready": True}}
    return {"schema": "transpect.guard-hub.state/1.0", "pid": 42, "status": "RUNNING",
            "updated_at": at, "services": {
                "codex": hub.service_snapshot("codex", raw, running=True, now=now),
                "claude": hub.service_snapshot("claude", {}, running=False, enabled=False)}}


def test_snapshot_projects_only_monitor_fields():
    state = snapshot()
    state["secret"] = "DO_NOT_SHARE"
    codex = state["services"]["codex"]
    codex.update(run_dir="DO_NOT_SHARE", recovery_error="OSError: DO_NOT_SHARE")
    codex["processes"][0].update(detail=r"C:\Users\DO_NOT_SHARE", mode="DO_NOT_SHARE")
    codex["coverage"].update(reason="token=DO_NOT_SHARE", debug="DO_NOT_SHARE")
    data = monitor_web.public_snapshot(state, now=NOW)
    client = data["services"]["codex"]
    assert client["status"] == "PROTECTED"
    assert client["coverage"]["ready"]
    assert client["chat_upload"]["ready"]
    assert client["recovery_error"] and "DO_NOT_SHARE" not in json.dumps(data)
    assert "dual_layer" not in client
    assert "run_dir" not in client
    row, = client["processes"]
    assert "binary_sha256" not in row and "creation_filetime" not in row
    assert row["attached"] and row["state"] == "PROTECTED"
    assert row["chat_upload_verified"]
    assert (row["requests"], row["allowed"], row["denied"]) == (7, 5, 2)
    assert row["tools_allowed"] is row["tools_denied"] is None
    claude = data["services"]["claude"]
    assert not claude["enabled"] and claude["status"] == "DISABLED"
    assert claude["dual_layer"] == {"ready": False, "reason": "已手动关闭"}
    assert "chat_upload" not in claude


@pytest.mark.parametrize("missing", ["chat_upload", "chat_upload_verified"])
def test_old_hub_snapshot_cannot_certify_chat_upload(missing):
    state = snapshot()
    client = state["services"]["codex"]
    del (client if missing == "chat_upload" else client["processes"][0])[missing]
    service = monitor_web.public_snapshot(state, now=NOW)["services"]["codex"]
    assert service["status"] != "PROTECTED"
    assert not service["chat_upload"]["ready"]
    assert not service["processes"][0]["chat_upload_verified"]


@pytest.mark.parametrize("code, detail", [
    ("FAILED", "进程内已有其他版本的 DLL，请重启 Codex"),
    ("RESTART_REQUIRED", "DO_NOT_SHARE"),
])
def test_monitor_projects_codex_restart_as_a_problem_only_when_live(code, detail):
    state = snapshot()
    raw = state["services"]["codex"]
    raw["processes"][0].update(state=code, detail=detail)
    live = monitor_web.public_snapshot(state, now=NOW)["services"]["codex"]
    process, = live["processes"]
    assert live["status"] == "ATTENTION" and process["state"] == "RESTART_REQUIRED"
    assert "重启 Codex" in process["detail"] and "DO_NOT_SHARE" not in json.dumps(live)
    assert not process["attached"] and not process["model_verified"] and not process["chat_upload_verified"]
    assert not live["coverage"]["ready"] and not live["chat_upload"]["ready"]

    raw.update(status="OFFLINE", running=False)
    raw["processes"][0].update(source_state="RESTART_REQUIRED", state="OFFLINE", detail="DO_NOT_SHARE")
    offline = monitor_web.public_snapshot(state, now=NOW)["services"]["codex"]
    historical, = offline["processes"]
    assert offline["status"] == historical["state"] == "OFFLINE"
    assert "上次" in historical["detail"] and "请重启" not in historical["detail"]
    assert "DO_NOT_SHARE" not in json.dumps(offline)


@pytest.mark.parametrize("age, status, expected", [
    (11, "RUNNING", "STALE"), (-1, "RUNNING", "STALE"), (0, "STOPPED", "STOPPED"),
    (0, "STOPPING", "STOPPING"), (0, "STOP_INCOMPLETE", "STOP_INCOMPLETE"),
    (0, "PROTECTED", "UNKNOWN"),
])
def test_no_nested_protection_when_hub_is_not_live(age, status, expected):
    state = dict(snapshot(), status=status)
    state["services"]["codex"]["processes"][0].update(tools_allowed=4, tools_denied=0)
    data = monitor_web.public_snapshot(state, now=NOW + timedelta(seconds=age))
    assert data["status"] == expected
    assert "PROTECTED" not in json.dumps(data)
    codex = data["services"]["codex"]
    assert not codex["running"] and not codex["coverage"]["ready"]
    assert not codex["chat_upload"]["ready"]
    row, = codex["processes"]
    assert not row["attached"] and not row["model_verified"] and not row["attached_at"]
    assert row["requests"] == 7
    assert (row["tools_allowed"], row["tools_denied"]) == (4, 0)


def test_bad_fields_do_not_promote_or_leak():
    state = snapshot()
    state["services"]["claude"] = ["PRIVATE"]
    codex = state["services"]["codex"]
    codex["processes"][0].update(state="PRIVATE", requests=True, allowed=-1, denied=float("inf"),
                                  tools_allowed=2**53, tools_denied="PRIVATE",
                                  pid="PRIVATE", version="PRIVATE")
    codex["coverage"] = {"ready": "true", "reason": ["PRIVATE"]}
    data = monitor_web.public_snapshot(state, now=NOW)
    assert "PRIVATE" not in json.dumps(data, allow_nan=False)
    assert data["services"]["claude"]["status"] == "UNKNOWN"
    client = data["services"]["codex"]
    assert not client["coverage"]["ready"] and client["status"] != "PROTECTED"
    row, = client["processes"]
    assert row["state"] == "UNKNOWN"
    assert row["requests"] is row["allowed"] is row["denied"] is row["pid"] is None
    assert row["tools_allowed"] is row["tools_denied"] is None


@pytest.mark.parametrize("version", ["2.1.317-beta", "2.1.317+build", "26.1023.1009.0+8f35ab2f"])
def test_valid_guard_build_suffix_does_not_hide_verified_attachment(version):
    state = snapshot()
    state["services"]["codex"]["processes"][0]["version"] = version
    service = monitor_web.public_snapshot(state, now=NOW)["services"]["codex"]
    row, = service["processes"]
    assert service["status"] == row["state"] == "PROTECTED"
    assert row["version"] == version and row["attached"]


def test_limited_claude_keeps_verification_and_filters_dynamic_diagnostics():
    state = snapshot()
    client = state["services"]["claude"]
    client.update(status="HOOK_READY_LIMITED", running=True, enabled=True,
                  supervisor_pid=53, updated_at=state["updated_at"],
                  coverage={"ready": True, "reason": "自动适配版 2.1.317 已通过本地零外发隔离自验（LOCAL/METHOD）"},
                  dual_layer={"ready": True, "reason": "本版本双层检查已通过隔离自验"},
                  egress={"ready": False, "reason": "WFP_NOT_ATTESTED:PrivateError"},
                  processes=[dict(state["services"]["codex"]["processes"][0],
                                  tools_allowed=9, tools_denied=2,
                                  state="HOOK_READY_LIMITED", dual_layer_verified=True)])
    data = monitor_web.public_snapshot(state, now=NOW + timedelta(seconds=10))
    assert data["status"] == "RUNNING"
    claude = data["services"]["claude"]
    assert claude["status"] == "HOOK_READY_LIMITED"
    assert claude["coverage"]["reason"] == "自动适配版 2.1.317 已通过本地零外发隔离自验"
    assert claude["egress"] == {"ready": False, "reason": "WFP_NOT_ATTESTED"}
    assert claude["dual_layer"] == client["dual_layer"]
    assert claude["processes"][0]["dual_layer_verified"]
    row, = claude["processes"]
    assert (row["tools_allowed"], row["tools_denied"], row["requests"]) == (9, 2, 7)


@pytest.fixture
def get(tmp_path):
    static = tmp_path / "static"
    static.mkdir()
    for name in ("index.html", "app.css", "app.js", "mark.svg", "private.txt"):
        (static / name).write_text(name, encoding="utf-8")
    with monitor_web.create_server(tmp_path / "state.json", static_dir=static) as server:
        assert server.server_address[0] == "127.0.0.1"

        def request(path, method="GET", **headers):
            connection = HTTPConnection(*server.server_address, timeout=3)
            try:
                connection.request(method, path, headers=headers)
                response = connection.getresponse()
                return response.status, response.headers, response.read()
            finally:
                connection.close()

        worker = Thread(target=server.serve_forever, args=(0.05,))
        worker.start()
        try:
            yield request
        finally:
            server.shutdown()
            worker.join(timeout=3)


def test_live_read_and_missing_snapshots(get, tmp_path):
    status, headers, body = get("/api/snapshot", method="HEAD")
    assert status == 200 and not body and headers["X-Transpect-Monitor"] == "1"
    assert headers["Content-Type"].startswith("application/json")
    assert json.loads(get("/api/snapshot")[2])["status"] == "UNKNOWN"
    path = tmp_path / "state.json"
    hub.atomic_json(path, snapshot(datetime.now()))
    status, headers, body = get("/api/snapshot")
    assert status == 200 and json.loads(body)["status"] == "RUNNING"
    assert headers["Cache-Control"] == "no-store"
    assert "Access-Control-Allow-Origin" not in headers
    path.write_text("{", encoding="utf-8")
    assert json.loads(get("/api/snapshot")[2])["status"] == "UNKNOWN"


def test_only_static_manifest_is_exposed(get):
    for path, mime in [("/", "text/html"), ("/app.js", "text/javascript"),
                       ("/app.css", "text/css"), ("/mark.svg", "image/svg+xml")]:
        status, headers, body = get(path)
        assert status == 200 and headers["Content-Type"].startswith(mime)
        assert body.decode() == (path[1:] or "index.html")
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"
    for path in ("/private.txt", "/state.json", "/../state.json", "/%2e%2e/state.json",
                 "/api/snapshot?path=private.txt", "/api/stop"):
        assert get(path)[0] == 404


def test_no_cross_origin_or_write_access(get):
    for headers in ({"Host": "localhost"}, {"Origin": "https://example.org"},
                    {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
        assert get("/api/snapshot", **headers)[0] == 403
    for method in ("POST", "OPTIONS", "DELETE", "PUT", "PATCH"):
        assert get("/api/snapshot", method=method)[0] in {405, 501}
