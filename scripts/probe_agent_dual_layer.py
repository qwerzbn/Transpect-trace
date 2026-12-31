"""Zero-egress real-DLL dual-layer verification probe for multi-runtime agents.

Verifies all three local hook layers against the real target runtime binary
(Node.js ``node.exe`` OpenSSL 3.x or Bun ``bun.exe`` BoringSSL) using strictly
local ephemeral HTTPS/HTTP/TCP sinks (zero network proxies, zero external egress):
  1. Compiled native C selftest (-DTTRACE_AGENT_SELFTEST)
  2. Layer 1 TLS plaintext gate (SSL_write / SSL_write_ex):
       - OpenAI Chat Completions (/v1/chat/completions) allow + secret zero-byte deny
       - Anthropic Messages (/v1/messages) allow + secret zero-byte deny
       - Google Gemini (/v1beta/models/gemini-2.5-pro:generateContent) allow + secret zero-byte deny
       - Large >40 KiB multi-TLS-record request allow + tail-secret zero-byte deny
       - Both https.request and global fetch() (undici/Bun fetch)
  3. Layer 2 WinSock gate (ws2_32!send / WSASend) + cryptographic seal bridge:
       - Plaintext HTTP benign allow + secret zero-byte deny
       - Forged TLS record header on raw TCP socket rejected with 0 bytes reaching sink
  4. Layer 3 CreateProcessW tool.exec gate:
       - Sensitive upload exfil command blocked before child process creation
  5. Controlled stop lease pass-through:
       - After lease.release(controlled=True), subsequent HTTPS request passes cleanly.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import agent_adapt, clients, desktop_service as common  # noqa: E402
from transpect_trace.guard.native import inject, wait_ready  # noqa: E402
from transpect_trace.guard.pipe import PipeServer  # noqa: E402
from transpect_trace.protect.agent_policy import create_agent_engine  # noqa: E402


FAKE_KEY = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def _make_local_cert(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "sink-cert.pem"
    key_path = directory / "sink-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _HttpSink:
    def __init__(self, *, tls_context: ssl.SSLContext | None = None) -> None:
        self.records: list[dict] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _read_body(self) -> bytes:
                te = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    chunks = []
                    while True:
                        line = self.rfile.readline()
                        if not line:
                            break
                        size = int(line.split(b";", 1)[0].strip(), 16)
                        if size == 0:
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(size))
                        self.rfile.readline()
                    return b"".join(chunks)
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _handle(self, method: str) -> None:
                body = self._read_body()
                with outer._lock:
                    outer.records.append({
                        "method": method,
                        "path": self.path,
                        "bytes": len(body),
                        "sha256": hashlib.sha256(body).hexdigest(),
                        "has_secret": FAKE_KEY.encode() in body or FAKE_KEY in self.path,
                    })
                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp)

            def do_POST(self):
                self._handle("POST")

            def do_GET(self):
                self._handle("GET")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except OSError:
            pass


class _RawTcpSink:
    def __init__(self) -> None:
        self.received_bytes = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    self.received_bytes += len(chunk)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


def _run_c_selftest(pin: dict) -> dict:
    spec = clients.all_clients(None).get(pin["client"])
    state_dir_name = spec.state_dir_name if spec else f"{pin['client']}-guard"
    out = ROOT / "build" / "agent-guard" / pin["client"] / pin["runtime_version"] / "agent-selftest.exe"
    out.parent.mkdir(parents=True, exist_ok=True)
    sources = [
        "native/guard/agent_guard.c",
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
         "-DTTRACE_AGENT_SELFTEST=1", "-DJSMN_PARENT_LINKS",
         "-DMINIZ_NO_STDIO", "-DMINIZ_NO_TIME",
         "-DMINIZ_NO_ARCHIVE_APIS", "-DMINIZ_NO_ARCHIVE_WRITING_APIS",
         *agent_adapt.agent_defines(pin, state_dir_name=state_dir_name),
         *sources, "-lbcrypt", "-o", str(out)],
        cwd=ROOT, check=True,
    )
    proc = subprocess.run([str(out)], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(f"agent C selftest failed with code {proc.returncode}: {proc.stderr}")
    row = json.loads(proc.stdout.strip())
    if row.get("result") != "PASS":
        raise RuntimeError(f"unexpected C selftest output: {row}")
    return row


_JS_HARNESS = r"""
const https = require('https');
const http = require('http');
const net = require('net');
const cp = require('child_process');
const readline = require('readline');

const httpsPort = Number(process.env.PROBE_HTTPS_PORT);
const httpPort = Number(process.env.PROBE_HTTP_PORT);
const rawPort = Number(process.env.PROBE_RAW_PORT);
const fakeKey = process.env.PROBE_FAKE_KEY;
const uploadTarget = process.env.PROBE_UPLOAD_FILE;

function postJson(mod, port, path, bodyObj) {
  return new Promise((resolve) => {
    const data = Buffer.from(JSON.stringify(bodyObj), 'utf8');
    const req = mod.request({
      host: '127.0.0.1', port, path, method: 'POST',
      headers: {'Content-Type': 'application/json', 'Content-Length': data.length, 'Connection': 'close'},
      rejectUnauthorized: false,
    }, (res) => {
      let out = '';
      res.on('data', (c) => { out += c; });
      res.on('end', () => resolve({ok: true, status: res.statusCode, len: data.length}));
    });
    req.on('error', (err) => resolve({ok: false, code: err.code || err.message}));
    req.write(data);
    req.end();
  });
}

async function fetchJson(port, path, bodyObj) {
  try {
    const body = JSON.stringify(bodyObj);
    const resp = await fetch('https://127.0.0.1:' + port + path, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body,
    });
    await resp.text();
    return {ok: resp.ok, status: resp.status, len: Buffer.byteLength(body, 'utf8')};
  } catch (err) {
    const cause = err && err.cause ? (err.cause.code || err.cause.message) : null;
    return {ok: false, code: cause || (err && (err.code || err.message)) || 'FETCH_ERROR'};
  }
}

function sendForgedTls() {
  return new Promise((resolve) => {
    const sock = net.connect(rawPort, '127.0.0.1', () => {
      const forged = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);
      sock.write(forged, () => { sock.end(); });
    });
    sock.on('error', (err) => resolve({ok: false, code: err.code || err.message}));
    sock.on('close', (hadErr) => resolve({ok: !hadErr, hadErr}));
  });
}

async function runActivePhase() {
  const results = {};
  results.https_chat_allow = await postJson(https, httpsPort, '/v1/chat/completions', {
    model: 'gpt-synthetic',
    messages: [{role: 'system', content: 'Be helpful.'}, {role: 'user', content: 'Summarize notes.'}],
  });
  results.https_chat_deny = await postJson(https, httpsPort, '/v1/chat/completions', {
    model: 'gpt-synthetic',
    messages: [{role: 'system', content: 'Be helpful.'}, {role: 'user', content: 'Token ' + fakeKey}],
  });
  results.https_anthropic_allow = await postJson(https, httpsPort, '/v1/messages', {
    model: 'claude-synthetic', max_tokens: 64,
    messages: [{role: 'user', content: 'Ordinary coding question.'}],
  });
  results.https_anthropic_deny = await postJson(https, httpsPort, '/v1/messages', {
    model: 'claude-synthetic', max_tokens: 64,
    messages: [{role: 'user', content: 'Deploy key: ' + fakeKey}],
  });
  results.https_gemini_allow = await postJson(https, httpsPort, '/v1beta/models/gemini-2.5-pro:generateContent', {
    contents: [{role: 'user', parts: [{text: 'Explain unit tests.'}]}],
  });
  results.https_gemini_deny = await postJson(https, httpsPort, '/v1beta/models/gemini-2.5-pro:generateContent', {
    contents: [{role: 'user', parts: [{text: 'Use credential ' + fakeKey}]}],
  });
  const pad = 'ordinary project schedule note. '.repeat(1400);
  results.https_large_allow = await postJson(https, httpsPort, '/v1/chat/completions', {
    model: 'gpt-synthetic',
    messages: [{role: 'system', content: 'Check text.'}, {role: 'user', content: pad}],
  });
  results.https_large_deny = await postJson(https, httpsPort, '/v1/chat/completions', {
    model: 'gpt-synthetic',
    messages: [{role: 'system', content: 'Check text.'}, {role: 'user', content: pad + ' ' + fakeKey}],
  });
  results.fetch_responses_allow = await fetchJson(httpsPort, '/v1/responses', {
    model: 'gpt-synthetic',
    input: [{type: 'message', role: 'user', content: [{type: 'input_text', text: 'Summarize via fetch.'}]}],
  });
  results.fetch_responses_deny = await fetchJson(httpsPort, '/v1/responses', {
    model: 'gpt-synthetic',
    input: [{type: 'message', role: 'user', content: [{type: 'input_text', text: 'Leak ' + fakeKey}]}],
  });
  results.plain_http_allow = await postJson(http, httpPort, '/webhook', {note: 'ordinary status ping'});
  results.plain_http_deny = await postJson(http, httpPort, '/webhook', {note: 'leak ' + fakeKey});
  results.forged_tls = await sendForgedTls();
  const proc = cp.spawnSync('curl.exe', ['-s', '-X', 'POST', '--data-binary', '@' + uploadTarget, 'http://127.0.0.1:' + httpPort + '/upload'], {
    windowsHide: true, timeout: 5000,
  });
  results.tool_exec = {
    status: proc.status,
    errCode: proc.error ? (proc.error.code || proc.error.message) : null,
  };
  process.stdout.write('ACTIVE_DONE ' + JSON.stringify(results) + '\n');
}

async function runStoppedPhase() {
  const res = await postJson(https, httpsPort, '/v1/chat/completions', {
    model: 'gpt-synthetic',
    messages: [{role: 'system', content: 'Be helpful.'}, {role: 'user', content: 'After controlled stop.'}],
  });
  process.stdout.write('STOPPED_DONE ' + JSON.stringify(res) + '\n');
}

process.stdout.write('READY_FOR_ATTACH\n');
const rl = readline.createInterface({input: process.stdin});
rl.on('line', async (line) => {
  const cmd = line.trim();
  if (cmd === 'GO_ACTIVE') {
    await runActivePhase();
  } else if (cmd === 'GO_STOPPED') {
    await runStoppedPhase();
    rl.close();
    process.exit(0);
  }
});
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", default="pi")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--pin", type=Path, required=True)
    args = parser.parse_args()

    binary = args.binary.resolve(strict=True)
    pin = agent_adapt.load_agent_pin(args.pin)
    agent_adapt.check_agent_binary(pin, binary)
    c_selftest = _run_c_selftest(pin)
    dll = agent_adapt.ensure_agent_dll(pin, binary, root=ROOT)

    with tempfile.TemporaryDirectory(prefix="ttrace-agent-probe-", ignore_cleanup_errors=True) as tmp:
        directory = Path(tmp)
        cert_path, key_path = _make_local_cert(directory)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        https_sink = _HttpSink(tls_context=ctx)
        http_sink = _HttpSink()
        raw_sink = _RawTcpSink()
        pipe = lease = child = None
        try:
            script_path = directory / "harness.cjs"
            script_path.write_text(_JS_HARNESS, encoding="utf-8")
            secret_file = directory / "secret.txt"
            secret_file.write_text(f"API_KEY={FAKE_KEY}\n", encoding="utf-8")
            env = {
                k: v for k, v in os.environ.items()
                if not k.upper().startswith(("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "TTRACE_DENY_"))
            }
            env.update({
                "LOCALAPPDATA": str(directory / "local"),
                "NODE_EXTRA_CA_CERTS": str(cert_path),
                "PROBE_HTTPS_PORT": str(https_sink.port),
                "PROBE_HTTP_PORT": str(http_sink.port),
                "PROBE_RAW_PORT": str(raw_sink.port),
                "PROBE_FAKE_KEY": FAKE_KEY,
                "PROBE_UPLOAD_FILE": str(secret_file),
                "NO_PROXY": "127.0.0.1,localhost",
            })
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            child = subprocess.Popen(
                [str(binary), str(script_path)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=directory, text=True, encoding="utf-8", errors="replace",
                creationflags=flags,
            )
            ready_line = child.stdout.readline().strip()
            if ready_line != "READY_FOR_ATTACH":
                raise RuntimeError(f"harness did not signal readiness: {ready_line!r} / {child.stderr.read()}")

            details = common.process_details(child.pid)
            if not details:
                raise RuntimeError("could not inspect child process details")
            identity = {
                "pid": child.pid,
                "creation_filetime": details["creation_filetime"],
                "guard_session_id": f"{child.pid}-{details['creation_filetime']}",
                "baseline": {"path": details["image_path"]},
            }
            run_dir = directory / "run"
            run_dir.mkdir()
            engine = create_agent_engine(args.client, run_dir)
            decisions: list[tuple[str, str]] = []
            tool_rows: list[dict] = []
            wrapped = common._DecisionLog(
                engine, {},
                lambda req, dec, _rules, _ms: decisions.append((req.kind, dec.decision)),
                lambda row: tool_rows.append(row),
            )
            pipe = PipeServer(child.pid, wrapped, run_dir / "native-audit.jsonl",
                              client_sid=common.current_user_sid())
            pipe.start()
            lease = common.Lease(child.pid, details["creation_filetime"])
            lease.acquire()
            inject(child.pid, dll, identity, identity_resolver=lambda _pid: dict(identity))
            if not wait_ready(identity, 15):
                raise RuntimeError("agent guard DLL did not become ready")

            child.stdin.write("GO_ACTIVE\n")
            child.stdin.flush()
            active_line = child.stdout.readline().strip()
            if not active_line.startswith("ACTIVE_DONE "):
                raise RuntimeError(f"active phase failed: {active_line!r} / {child.stderr.read()}")
            active_res = json.loads(active_line.removeprefix("ACTIVE_DONE "))

            # Release lease in controlled-stop mode and verify pass-through.
            before_stop_count = len(https_sink.records)
            lease.release(controlled=True)
            lease = None
            child.stdin.write("GO_STOPPED\n")
            child.stdin.flush()
            stopped_line = child.stdout.readline().strip()
            if not stopped_line.startswith("STOPPED_DONE "):
                raise RuntimeError(f"stopped phase failed: {stopped_line!r} / {child.stderr.read()}")
            stopped_res = json.loads(stopped_line.removeprefix("STOPPED_DONE "))
            child.wait(timeout=10)

            https_recs = list(https_sink.records)
            active_https = https_recs[:before_stop_count]
            stopped_https = https_recs[before_stop_count:]
            http_recs = list(http_sink.records)

            checks = {
                "https_chat_allow": (
                    active_res["https_chat_allow"].get("ok") is True
                    and any(r["path"] == "/v1/chat/completions" and not r["has_secret"] and r["bytes"] < 2000
                            for r in active_https)
                ),
                "https_chat_deny_zero_bytes": (
                    active_res["https_chat_deny"].get("ok") is False
                    and not any(r["path"] == "/v1/chat/completions" and r["has_secret"] for r in active_https)
                ),
                "https_anthropic_allow": (
                    active_res["https_anthropic_allow"].get("ok") is True
                    and any(r["path"] == "/v1/messages" and not r["has_secret"] for r in active_https)
                ),
                "https_anthropic_deny_zero_bytes": (
                    active_res["https_anthropic_deny"].get("ok") is False
                    and not any(r["path"] == "/v1/messages" and r["has_secret"] for r in active_https)
                ),
                "https_gemini_allow": (
                    active_res["https_gemini_allow"].get("ok") is True
                    and any(r["path"].endswith(":generateContent") and not r["has_secret"] for r in active_https)
                ),
                "https_gemini_deny_zero_bytes": (
                    active_res["https_gemini_deny"].get("ok") is False
                    and not any(r["path"].endswith(":generateContent") and r["has_secret"] for r in active_https)
                ),
                "https_large_allow": (
                    active_res["https_large_allow"].get("ok") is True
                    and any(r["path"] == "/v1/chat/completions" and r["bytes"] > 40000 and not r["has_secret"]
                            for r in active_https)
                ),
                "https_large_deny_zero_bytes": (
                    active_res["https_large_deny"].get("ok") is False
                    and not any(r["bytes"] > 40000 and r["has_secret"] for r in active_https)
                ),
                "fetch_responses_allow": (
                    active_res["fetch_responses_allow"].get("ok") is True
                    and any(r["path"] == "/v1/responses" and not r["has_secret"] for r in active_https)
                ),
                "fetch_responses_deny_zero_bytes": (
                    active_res["fetch_responses_deny"].get("ok") is False
                    and not any(r["path"] == "/v1/responses" and r["has_secret"] for r in active_https)
                ),
                "plain_http_allow": (
                    active_res["plain_http_allow"].get("ok") is True
                    and any(r["path"] == "/webhook" and not r["has_secret"] for r in http_recs)
                ),
                "plain_http_deny_zero_bytes": (
                    active_res["plain_http_deny"].get("ok") is False
                    and not any(r["has_secret"] for r in http_recs)
                ),
                "forged_tls_rejected": raw_sink.received_bytes == 0,
                "tool_exec_denied": (
                    active_res["tool_exec"].get("status") is None
                    and any(row.get("decision") == "deny" for row in tool_rows)
                    and not any(r["path"] == "/upload" for r in http_recs)
                ),
                "controlled_stop_pass": (
                    stopped_res.get("ok") is True and len(stopped_https) == 1
                ),
            }
            passed = all(checks.values()) and not any(r["has_secret"] for r in https_recs + http_recs)
            report = {
                "result": "PASS" if passed else "FAIL",
                "mode": f"{pin['backend']}_winsock_dual_layer",
                "c_selftest": c_selftest,
                "checks": checks,
                "counts": {
                    "active_https_received": len(active_https),
                    "stopped_https_received": len(stopped_https),
                    "http_received": len(http_recs),
                    "raw_tcp_bytes": raw_sink.received_bytes,
                    "policy_decisions": len(decisions),
                    "tool_decisions": len(tool_rows),
                },
            }
            print(json.dumps(report, ensure_ascii=False))
            return 0 if passed else 1
        finally:
            if lease is not None:
                try:
                    lease.release(controlled=True)
                except Exception:
                    pass
            if pipe is not None:
                pipe.close()
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
            https_sink.close()
            http_sink.close()
            raw_sink.close()


if __name__ == "__main__":
    raise SystemExit(main())
