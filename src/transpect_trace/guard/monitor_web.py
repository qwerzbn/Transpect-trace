"""Read-only, same-origin browser view of the hub's payload-free snapshots."""
from __future__ import annotations

from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re

from . import hub

_ASSETS = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/app.css": ("app.css", "text/css"),
    "/mark.svg": ("mark.svg", "image/svg+xml"),
}
_ACTIVE = {"PROTECTED", "WATCHING", "HOOK_READY_LIMITED", "ATTENTION", "ATTACHING", "ADAPTING"}
_INACTIVE = {
    "STALE": "心跳过期，当前状态未确认", "UNKNOWN": "当前状态未确认", "DISABLED": "已手动关闭",
    "OFFLINE": "守护未运行", "STOPPING": "正在停止，尚未确认退出", "STARTING": "等待守护状态",
}
# Include Claude prereleases and the desktop adapter's version+short-hash.
_VERSION = re.compile(r"v?[0-9]{1,8}(?:\.[0-9]{1,8}){1,4}(?:[-.+][0-9A-Za-z]{1,32})?")
# Diagnostics may also contain arbitrary exception messages or paths. Only
# transport ordinary status text and known product/health terms to the browser.
_DIAGNOSTIC = re.compile(
    r"(?:[\u3400-\u9fff ，。、；（）…()0-9./-]|Claude|Codex|Desktop|Code|VS|CLI|npm|DLL|pin|"
    r"Guard|Hook|Native|Messages|HTTPS|HTTP|gRPC|Protobuf|TLS|Go|Electron|OpenSSL|BoringSSL|WinSock|"
    r"Node|Bun|Pi|OMP|Antigravity|Agent|OpenAI|Gemini|Chat|VM_CONFIG_MISSING|"
    r"VM_ACCEPTANCE_PENDING)+"
)


def _diagnostic(value: object) -> str:
    if not value:
        return ""
    if isinstance(value, str):
        if value.startswith("WFP_NOT_ATTESTED:"):
            return "WFP_NOT_ATTESTED"
        if value.startswith("自动适配版 "):
            value = value.partition("（")[0]
        if len(value) <= 200 and _DIAGNOSTIC.fullmatch(value):
            return value
    return "详细原因请在本机查看守护状态"


def _timestamp(value: object) -> str:
    if isinstance(value, str) and "T" in value:
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is None:  # The hub writes local wall-clock time.
                return parsed.isoformat()
        except ValueError:
            pass
    return ""


def _process(row: dict, *, spec: hub.clients.ClientSpec, inactive: str, experimental: bool,
             checks_ready: bool, upload_ready: bool) -> dict:
    source = hub.normalize_process_state(row.get("state"), row.get("detail"),
                                         codex=spec.legacy_dll_conflict)
    state = inactive or source
    pid = hub.snapshot_number(row.get("pid"), 1)
    version = row.get("version")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        version = ""
    at = _timestamp(row.get("attached_at"))
    attached = bool(pid and version and at and row.get("attached") is True and state in hub._ATTACHED)
    experimental = experimental or row.get("experimental", False) is not False
    model = attached and not experimental and row.get("model_verified") is True
    dual = model and row.get("dual_layer_verified") is True
    upload = attached and not experimental and upload_ready and row.get("chat_upload_verified") is True
    if spec.legacy_dll_conflict and (source == "RESTART_REQUIRED" or (inactive and row.get("source_state") == "RESTART_REQUIRED")):
        detail = hub.restart_detail(_INACTIVE.get(inactive, ""))
    else:
        detail = _INACTIVE[inactive] if inactive else _diagnostic(row.get("detail"))
    extra_ok = (dual if spec.has_dual_layer else True) and (upload if spec.has_chat_upload else True)
    if state == "PROTECTED" and not (checks_ready and model and extra_ok):
        state = "HOOK_READY_LIMITED"
        detail = "进程验收信息不足"
    flags = {}
    if spec.has_dual_layer:
        flags["dual_layer_verified"] = dual
    if spec.has_chat_upload:
        flags["chat_upload_verified"] = upload
    return {
        "pid": pid, "state": state, "experimental": experimental,
        "version": version, "attached": attached, "attached_at": at if attached else "",
        "model_verified": model, **flags,
        "detail": detail,
        **hub.process_counters(row),
    }


def _service(spec: hub.clients.ClientSpec, data: object, override: str) -> dict:
    data = data if isinstance(data, dict) else {}
    status = override or data.get("status")
    if not isinstance(status, str) or (status not in _ACTIVE and status not in _INACTIVE):
        status = "UNKNOWN"
    enabled = data.get("enabled") is True
    running = not override and data.get("running") is True
    if status in _ACTIVE and not (enabled and running):
        status = "UNKNOWN"
    inactive = status if status in _INACTIVE else ""
    experimental = data.get("experimental", False) is not False
    checks = {}
    reason = _INACTIVE.get(inactive) or ("实验采证模式，不能作为正式验收" if experimental else "")
    for key in spec.capability_keys:
        check = data.get(key)
        check = check if isinstance(check, dict) else {}
        checks[key] = {"ready": not reason and check.get("ready") is True,
                       "reason": reason or _diagnostic(check.get("reason"))}
    supervisor = hub.snapshot_number(data.get("supervisor_pid"), 1)
    checks_ready = supervisor is not None and all(check["ready"] for check in checks.values())
    rows = data.get("processes")
    processes = [
        _process(row if isinstance(row, dict) else {}, spec=spec, inactive=inactive,
                 experimental=experimental, checks_ready=checks_ready,
                 upload_ready=spec.has_chat_upload and checks["chat_upload"]["ready"])
        for row in (rows if isinstance(rows, list) else [])
    ]
    if spec.has_chat_upload:
        checks["chat_upload"] = hub.reconcile_chat_upload(checks["chat_upload"], processes)
    if spec.legacy_dll_conflict and any(row["state"] == "RESTART_REQUIRED" for row in processes):
        status = "ATTENTION"
        checks["coverage"] = {"ready": False, "reason": hub.CODEX_RESTART_DETAIL}
    if status == "PROTECTED":
        states = {row["state"] for row in processes} - {"OUT_OF_SCOPE"}
        if states != {"PROTECTED"}:
            status = "ATTENTION"
    return {
        "name": spec.name, "display_name": spec.display_name, "subtitle": spec.subtitle,
        "runtime_kind": spec.runtime_kind,
        "status": status, "enabled": enabled, "running": running,
        "supervisor_pid": supervisor, "experimental": experimental,
        "updated_at": _timestamp(data.get("updated_at")), "processes": processes,
        "restart_attempts": hub.snapshot_number(data.get("restart_attempts")) or 0,
        "retry_in_seconds": hub.snapshot_number(data.get("retry_in_seconds")) or 0,
        "recovery_error": _diagnostic(data.get("recovery_error")), **checks,
    }


def public_snapshot(state: dict, *, now: datetime | None = None) -> dict:
    """Keep historical counters but never present an old attachment as live."""
    status = state.get("status")
    at = _timestamp(state.get("updated_at"))
    pid = hub.snapshot_number(state.get("pid"), 1)
    if state.get("schema") != "transpect.guard-hub.state/1.0":
        status = "UNKNOWN"
    elif status == "RUNNING" and pid and at:
        age = ((now or datetime.now()) - datetime.fromisoformat(at)).total_seconds()
        if not 0 <= age <= hub.HUB_HEARTBEAT_SECONDS:
            status = "STALE"
    elif status not in ("STOPPING", "STOPPED", "STOP_INCOMPLETE"):
        status = "UNKNOWN"
    override = "" if status == "RUNNING" else "STALE" if status == "STALE" else "UNKNOWN"
    services = state.get("services")
    services = services if isinstance(services, dict) else {}
    specs = hub.registered_clients()
    return {"status": status, "updated_at": at, "pid": pid,
            "services": {name: _service(spec, services.get(name), override)
                         for name, spec in specs.items()}}


def create_server(state_path: Path, port: int = 0, *,
                  static_dir: Path = hub.ROOT / "web" / "static") -> ThreadingHTTPServer:
    """Bind only to loopback. No URL value is ever interpreted as a file path."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, *args):
            pass  # Neither log incoming URLs nor flood the watchdog log with polls.

        def do_GET(self):
            host = f"127.0.0.1:{self.server.server_port}"
            if (self.headers.get_all("Host") != [host]
                    or self.headers.get_all("Origin", []) not in ([], ["http://" + host])
                    or self.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none")):
                self.send_error(403)
                return
            if self.path == "/api/snapshot":
                mime = "application/json"
                payload = public_snapshot(hub.read_json(state_path))
                body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
            elif self.path in _ASSETS:
                filename, mime = _ASSETS[self.path]
                try:
                    body = (static_dir / filename).read_bytes()
                except OSError:
                    self.send_error(404)
                    return
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Transpect-Monitor", "1")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; object-src 'none'; frame-ancestors 'none'; "
                             "base-uri 'none'; form-action 'none'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
