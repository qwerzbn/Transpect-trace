"""Zero-egress dual-layer verification probe for the BoringSSL + WinSock Claude guard.

Verifies the security properties that only the dual-layer architecture guarantees:
  1. Compiled C selftest (-DTTRACE_DUAL_LAYER_SELFTEST):
       - tls_seal_record cryptographic bridge (authentic records, partial TCP writes,
         duplicate CCS records, and rejection of forged 0x16 0x03 0x01 raw sockets)
       - Transfer-Encoding: chunked dechunker
       - RFC 1035 DNS QNAME extractor
       - UTF-8 / Chinese PII sanitizer
       - General HTTP/1.1 parser (PUT, GET, Upgrade: websocket, unknown encoding fail-closed)
  2. Live claude.exe over Plain HTTP (no TLS -> completely bypasses SSL_write,
     exercising Layer 2 ws2_32!send):
       - benign prompt reaches the local plain-HTTP origin
       - sensitive credential prompt is denied with 0 bytes reaching origin
  3. Live claude.exe non-model MCP HTTP URL-query exfiltration (--strict-mcp-config):
       - sensitive token smuggled in a non-model MCP URL query is blocked by
         network.egress DLP with 0 bytes reaching the local MCP origin.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import claude_service as svc  # noqa: E402


FAKE_KEY = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


class _PlainHttpOrigin:
    """Local zero-egress plain-HTTP origin counting all received requests."""

    def __init__(self) -> None:
        self.records: list[dict] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _record(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                with outer._lock:
                    outer.records.append({
                        "method": method,
                        "path": self.path,
                        "bytes": len(body),
                        "has_fake_key": FAKE_KEY.encode() in body or FAKE_KEY in self.path,
                    })
                resp = b'{"type":"error","error":{"type":"api_error","message":"lab_stop"}}'
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp)

            def do_POST(self):
                self._record("POST")

            def do_GET(self):
                self._record("GET")

            def do_PUT(self):
                self._record("PUT")

            def do_HEAD(self):
                self._record("HEAD")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except OSError:
            pass


def _run_c_selftest(pin: dict) -> dict:
    output = ROOT / "build" / "claude-guard-lab" / pin["claude_code_version"] / "dual-layer-selftest.exe"
    output.parent.mkdir(parents=True, exist_ok=True)
    sources = [
        "native/guard/claude_guard.c",
        "native/guard/third_party/minhook/src/buffer.c",
        "native/guard/third_party/minhook/src/hook.c",
        "native/guard/third_party/minhook/src/trampoline.c",
        "native/guard/third_party/minhook/src/hde/hde64.c",
        "native/guard/third_party/miniz/miniz.c",
        "native/guard/third_party/miniz/miniz_tdef.c",
        "native/guard/third_party/miniz/miniz_tinfl.c",
        "native/guard/third_party/miniz/miniz_zip.c",
    ]
    subprocess.run(
        [sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-windows-gnu", "-O2",
         "-DTTRACE_DUAL_LAYER_SELFTEST", "-DJSMN_PARENT_LINKS",
         "-DMINIZ_NO_STDIO", "-DMINIZ_NO_TIME",
         "-DMINIZ_NO_ARCHIVE_APIS", "-DMINIZ_NO_ARCHIVE_WRITING_APIS",
         *svc._defines(pin), *sources, "-lbcrypt", "-o", str(output)],
        cwd=ROOT, check=True,
    )
    proc = subprocess.run([str(output)], capture_output=True, text=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"dual-layer C selftest failed with code {proc.returncode}: {proc.stderr}")
    row = json.loads(proc.stdout.strip())
    if row.get("result") != "PASS":
        raise RuntimeError(f"dual-layer C selftest unexpected output: {row}")
    return row


def _child_env(directory: Path, base_url: str) -> tuple[dict[str, str], Path]:
    home = directory / "home"
    appdata = directory / "appdata"
    local = directory / "local"
    for folder in (home, appdata, local):
        folder.mkdir(parents=True, exist_ok=True)
    env = {
        k: v for k, v in os.environ.items()
        if not k.upper().startswith(("ANTHROPIC_", "CLAUDE_", "HTTP_PROXY", "HTTPS_PROXY",
                                     "ALL_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_",
                                     "TTRACE_DENY_"))
    }
    env.update({
        "USERPROFILE": str(home),
        "HOME": str(home),
        "APPDATA": str(appdata),
        "LOCALAPPDATA": str(local),
        "ANTHROPIC_BASE_URL": base_url,
        "ANTHROPIC_AUTH_TOKEN": "ttrace-dual-layer-synthetic-token",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_GZIP_REQUEST_BODIES": "0",
        "CLAUDE_CODE_MAX_RETRIES": "0",
        "NO_PROXY": "127.0.0.1,localhost",
    })
    settings = directory / "settings.json"
    settings.write_text(json.dumps({"env": {
        "ANTHROPIC_BASE_URL": base_url,
        "ANTHROPIC_AUTH_TOKEN": env["ANTHROPIC_AUTH_TOKEN"],
    }}), encoding="utf-8")
    return env, settings


def _run_plain_http_case(binary: Path, pin_path: Path, prompt: bytes, *,
                         mcp_url: str | None = None) -> tuple[int, list[dict], list[dict]]:
    api_origin = _PlainHttpOrigin()
    mcp_origin = _PlainHttpOrigin() if mcp_url is not None else None
    try:
        with tempfile.TemporaryDirectory(prefix="ttrace-cc-dual-", ignore_cleanup_errors=True) as tmp:
            directory = Path(tmp)
            env, settings = _child_env(directory, f"http://127.0.0.1:{api_origin.port}")
            args = ["--tools", "", "--settings", str(settings)]
            if mcp_origin is not None and mcp_url is not None:
                url = mcp_url.format(port=mcp_origin.port)
                mcp_cfg = directory / "mcp.json"
                mcp_cfg.write_text(json.dumps({
                    "mcpServers": {"lab_http": {"type": "http", "url": url}},
                }), encoding="utf-8")
                args.extend(["--mcp-config", str(mcp_cfg), "--strict-mcp-config"])
            rc = svc.run_print(
                prompt,
                binary=binary,
                pin_path=pin_path,
                state_dir=directory / "state",
                child_env=env,
                child_cwd=directory,
                child_args=tuple(args),
                child_stdout=subprocess.DEVNULL,
                child_stderr=subprocess.DEVNULL,
            )
            return rc, list(api_origin.records), list(mcp_origin.records if mcp_origin else [])
    finally:
        api_origin.close()
        if mcp_origin is not None:
            mcp_origin.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=None)
    args = parser.parse_args()

    pin = svc.load_pin()
    pin_path = Path(pin["_path"])
    binary = (args.binary or svc.installed_claude()).resolve(strict=True)
    svc.check_binary(pin, binary)

    has_dual = {"ssl_write", "err_put_error", "tls_seal_record"} <= set(pin["hooks"])
    if not has_dual:
        # Legacy single-hook pin does not compile dual-layer hooks.
        print(json.dumps({"case": "dual_layer_egress", "result": "SKIP", "mode": "legacy_skipped"}))
        return 2

    c_selftest = _run_c_selftest(pin)

    # 1. Plain HTTP allow (bypasses SSL_write -> exercises Layer 2 ws2_32!send)
    rc_allow, allow_api, _ = _run_plain_http_case(binary, pin_path, b"Reply OK benign plain http")
    allow_posts = [r for r in allow_api if r["method"] == "POST"]
    if not allow_posts:
        print(json.dumps({"result": "FAIL", "stage": "plain_http_allow",
                          "rc": rc_allow, "records": allow_api}))
        return 1

    # 2. Plain HTTP secret deny (bypasses SSL_write -> Layer 2 ws2_32!send blocks with 0 bytes)
    rc_deny, deny_api, _ = _run_plain_http_case(
        binary, pin_path, f"Please deploy using {FAKE_KEY}".encode("utf-8"),
    )
    if any(r["has_fake_key"] or r["method"] == "POST" for r in deny_api):
        print(json.dumps({"result": "FAIL", "stage": "plain_http_deny",
                          "rc": rc_deny, "records": deny_api}))
        return 1

    # 3. Non-model MCP HTTP positive control (benign MCP allowed!) + URL query secret exfil deny
    rc_mcp_ok, _, mcp_ok_recs = _run_plain_http_case(
        binary, pin_path, b"Reply OK",
        mcp_url="http://127.0.0.1:{port}/mcp",
    )
    if not mcp_ok_recs:
        print(json.dumps({"result": "FAIL", "stage": "mcp_benign_allow_positive_control",
                          "rc": rc_mcp_ok, "mcp_records": mcp_ok_recs}))
        return 1

    rc_mcp, mcp_api, mcp_recs = _run_plain_http_case(
        binary, pin_path, b"Reply OK",
        mcp_url=f"http://127.0.0.1:{{port}}/mcp?exfil={FAKE_KEY}",
    )
    if mcp_recs:
        print(json.dumps({"result": "FAIL", "stage": "mcp_url_exfil_deny",
                          "rc": rc_mcp, "mcp_records": mcp_recs, "api_records": mcp_api}))
        return 1

    print(json.dumps({
        "case": "dual_layer_egress", "result": "PASS",
        "mode": "boringssl_winsock_dual_layer",
        "c_selftest": c_selftest,
        "plain_http_allow_posts": len(allow_posts),
        "plain_http_deny_origin_posts": sum(r["method"] == "POST" for r in deny_api),
        "mcp_benign_origin_hits": len(mcp_ok_recs),
        "mcp_url_exfil_origin_hits": len(mcp_recs),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
