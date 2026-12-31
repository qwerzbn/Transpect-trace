"""Zero-egress real-DLL dual-layer verification probe for Go crypto/tls + HTTP/2 + gRPC.

Verifies the compiled ``TTRACE_TLS_GOTLS=1`` native guard DLL without any network
proxies and without ever injecting into or perturbing a live host IDE process:
  1. Compiles and runs the target-pin C selftest (-DTTRACE_AGENT_SELFTEST=1).
  2. Verifies and compiles the exact target-bound DLL (e.g. Antigravity
     ``language_server.exe`` SHA-256 + Go ``pclntab`` RVAs + entry prefixes).
  3. Compiles an isolated stdlib-only Go HTTP/2 + gRPC/Protobuf + HTTP/1.1 test
     harness, locates its Go ``crypto/tls`` hooks via the same ``pclntab`` locator,
     injects the ``TTRACE_TLS_GOTLS=1`` DLL into the isolated Go client process,
     and verifies all 15 allow/deny/seal/hold/exec/controlled-stop checks against
     a separate unhooked loopback HTTP/2 TLS 1.3 + HTTP + raw TCP sink process.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import agent_adapt, desktop_service as common  # noqa: E402
from transpect_trace.guard.native import inject, wait_ready  # noqa: E402
from transpect_trace.guard.pipe import PipeServer  # noqa: E402
from transpect_trace.protect.agent_policy import create_agent_engine  # noqa: E402
import probe_agent_dual_layer as js_probe  # noqa: E402


FAKE_KEY = js_probe.FAKE_KEY


_GO_HARNESS_SRC = r'''package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type sinkRec struct {
	Proto       string `json:"proto"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	ContentType string `json:"content_type"`
	Bytes       int    `json:"bytes"`
	HasSecret   bool   `json:"has_secret"`
}

func runSink(certFile, keyFile, secret string) {
	var mu sync.Mutex
	var tlsRecs []sinkRec
	var httpRecs []sinkRec
	var rawBytes int

	tlsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		mu.Lock()
		tlsRecs = append(tlsRecs, sinkRec{
			Proto:       r.Proto,
			Method:      r.Method,
			Path:        r.URL.Path,
			ContentType: r.Header.Get("Content-Type"),
			Bytes:       len(body),
			HasSecret:   bytes.Contains(body, []byte(secret)) || strings.Contains(r.URL.RawQuery, secret),
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	httpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		mu.Lock()
		httpRecs = append(httpRecs, sinkRec{
			Proto:       r.Proto,
			Method:      r.Method,
			Path:        r.URL.Path,
			ContentType: r.Header.Get("Content-Type"),
			Bytes:       len(body),
			HasSecret:   bytes.Contains(body, []byte(secret)),
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load cert: %v\n", err)
		os.Exit(2)
	}
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}

	tlsSrv := &http.Server{
		Handler: tlsHandler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}
	httpSrv := &http.Server{Handler: httpHandler}
	go func() { _ = tlsSrv.Serve(tls.NewListener(tlsLn, tlsSrv.TLSConfig)) }()
	go func() { _ = httpSrv.Serve(httpLn) }()
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						mu.Lock()
						rawBytes += n
						mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	ready, _ := json.Marshal(map[string]any{
		"tls_port":  tlsLn.Addr().(*net.TCPAddr).Port,
		"http_port": httpLn.Addr().(*net.TCPAddr).Port,
		"raw_port":  rawLn.Addr().(*net.TCPAddr).Port,
	})
	fmt.Printf("SINK_READY %s\n", string(ready))

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "DUMP" || line == "STOP" {
			mu.Lock()
			out, _ := json.Marshal(map[string]any{
				"tls_records":  tlsRecs,
				"http_records": httpRecs,
				"raw_bytes":    rawBytes,
			})
			mu.Unlock()
			fmt.Printf("SINK_DUMP %s\n", string(out))
			if line == "STOP" {
				_ = tlsLn.Close()
				_ = httpLn.Close()
				_ = rawLn.Close()
				return
			}
		}
	}
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbStringField(fieldNum uint64, s string) []byte {
	var out []byte
	out = appendVarint(out, (fieldNum<<3)|2)
	out = appendVarint(out, uint64(len(s)))
	out = append(out, s...)
	return out
}

func pbBytesField(fieldNum uint64, raw []byte) []byte {
	var out []byte
	out = appendVarint(out, (fieldNum<<3)|2)
	out = appendVarint(out, uint64(len(raw)))
	out = append(out, raw...)
	return out
}

func grpcFrame(msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	out[0] = 0
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg)))
	copy(out[5:], msg)
	return out
}

type reqRes struct {
	OK     bool   `json:"ok"`
	Status int    `json:"status,omitempty"`
	Proto  string `json:"proto,omitempty"`
	Err    string `json:"err,omitempty"`
}

func newH2Client(pool *x509.CertPool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "127.0.0.1",
			NextProtos: []string{"h2"},
		},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: 12 * time.Second}
}

func newH1Client(pool *x509.CertPool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "127.0.0.1",
			NextProtos: []string{"http/1.1"},
		},
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: 12 * time.Second}
}

func doPost(client *http.Client, url, contentType string, body []byte) reqRes {
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return reqRes{OK: false, Err: err.Error()}
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return reqRes{OK: false, Err: err.Error()}
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return reqRes{OK: resp.StatusCode == 200, Status: resp.StatusCode, Proto: resp.Proto}
}

func sendForgedTls(rawPort int) reqRes {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rawPort), 3*time.Second)
	if err != nil {
		return reqRes{OK: false, Err: err.Error()}
	}
	defer conn.Close()
	forged := []byte{0x16, 0x03, 0x01, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}
	_, err = conn.Write(forged)
	if err != nil {
		return reqRes{OK: false, Err: err.Error()}
	}
	return reqRes{OK: true}
}

func runClient(certFile string, tlsPort, httpPort, rawPort int, secret, uploadFile string) {
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		os.Exit(3)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)

	fmt.Println("READY_FOR_ATTACH")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		cmd := strings.TrimSpace(sc.Text())
		if cmd == "GO_ACTIVE" {
			res := map[string]any{}
			baseH2 := fmt.Sprintf("https://127.0.0.1:%d", tlsPort)
			baseH1 := fmt.Sprintf("http://127.0.0.1:%d", httpPort)

			chatOk, _ := json.Marshal(map[string]any{
				"model": "gpt-synthetic",
				"messages": []map[string]string{
					{"role": "system", "content": "Be helpful."},
					{"role": "user", "content": "Summarize architecture notes."},
				},
			})
			chatDeny, _ := json.Marshal(map[string]any{
				"model": "gpt-synthetic",
				"messages": []map[string]string{
					{"role": "system", "content": "Be helpful."},
					{"role": "user", "content": "Token " + secret},
				},
			})
			res["h2_json_chat_allow"] = doPost(newH2Client(pool), baseH2+"/v1/chat/completions", "application/json", chatOk)
			res["h2_json_chat_deny"] = doPost(newH2Client(pool), baseH2+"/v1/chat/completions", "application/json", chatDeny)

			gemOk, _ := json.Marshal(map[string]any{
				"contents": []map[string]any{
					{"role": "user", "parts": []map[string]string{{"text": "Explain HTTP/2 multiplexing."}}},
				},
			})
			gemDeny, _ := json.Marshal(map[string]any{
				"contents": []map[string]any{
					{"role": "user", "parts": []map[string]string{{"text": "Deploy credential " + secret}}},
				},
			})
			res["h2_json_gemini_allow"] = doPost(newH2Client(pool), baseH2+"/v1beta/models/gemini-2.5-pro:generateContent", "application/json", gemOk)
			res["h2_json_gemini_deny"] = doPost(newH2Client(pool), baseH2+"/v1beta/models/gemini-2.5-pro:generateContent", "application/json", gemDeny)

			// Nested gRPC Protobuf message: outer{field1=inner{field1="gemini-2.5", field2=<prompt>}}
			grpcPath := "/google.internal.cloud.code.v1internal.CloudCode/StreamGenerateContent"
			innerOk := append(pbStringField(1, "gemini-2.5-pro"), pbStringField(2, "Review the ordinary refactoring plan.")...)
			pbOk := grpcFrame(pbBytesField(1, innerOk))
			innerDeny := append(pbStringField(1, "gemini-2.5-pro"), pbStringField(2, "Use production key "+secret)...)
			pbDeny := grpcFrame(pbBytesField(1, innerDeny))
			res["h2_grpc_protobuf_allow"] = doPost(newH2Client(pool), baseH2+grpcPath, "application/grpc", pbOk)
			res["h2_grpc_protobuf_deny"] = doPost(newH2Client(pool), baseH2+grpcPath, "application/grpc", pbDeny)

			// Large >44 KiB HTTP/2 request spanning 3+ 16KiB DATA frames (tests SEAL_HOLD!)
			pad := strings.Repeat("ordinary project schedule note. ", 1400)
			largeOk, _ := json.Marshal(map[string]any{
				"model": "gpt-synthetic",
				"messages": []map[string]string{
					{"role": "system", "content": "Check text."},
					{"role": "user", "content": pad},
				},
			})
			largeDeny, _ := json.Marshal(map[string]any{
				"model": "gpt-synthetic",
				"messages": []map[string]string{
					{"role": "system", "content": "Check text."},
					{"role": "user", "content": pad + " " + secret},
				},
			})
			res["h2_large_allow"] = doPost(newH2Client(pool), baseH2+"/v1/chat/completions", "application/json", largeOk)
			res["h2_large_deny"] = doPost(newH2Client(pool), baseH2+"/v1/chat/completions", "application/json", largeDeny)

			// HTTP/1.1 over TLS
			anthOk, _ := json.Marshal(map[string]any{
				"model": "claude-synthetic", "max_tokens": 64,
				"messages": []map[string]string{{"role": "user", "content": "Ordinary coding question."}},
			})
			anthDeny, _ := json.Marshal(map[string]any{
				"model": "claude-synthetic", "max_tokens": 64,
				"messages": []map[string]string{{"role": "user", "content": "Secret key: " + secret}},
			})
			res["h1_https_allow"] = doPost(newH1Client(pool), baseH2+"/v1/messages", "application/json", anthOk)
			res["h1_https_deny"] = doPost(newH1Client(pool), baseH2+"/v1/messages", "application/json", anthDeny)

			// Plaintext HTTP
			plainClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
			res["plain_http_allow"] = doPost(plainClient, baseH1+"/webhook", "application/json", []byte(`{"note":"ordinary status ping"}`))
			res["plain_http_deny"] = doPost(plainClient, baseH1+"/webhook", "application/json", []byte(`{"note":"leak `+secret+`"}`))

			// Forged TLS record on raw TCP
			res["forged_tls"] = sendForgedTls(rawPort)

			// Layer 3 CreateProcessW tool.exec upload block
			c := exec.Command("curl.exe", "-s", "-X", "POST", "--data-binary", "@"+uploadFile, baseH1+"/upload")
			err := c.Run()
			res["tool_exec"] = map[string]any{
				"blocked": err != nil,
				"err":     fmt.Sprint(err),
			}

			out, _ := json.Marshal(res)
			fmt.Printf("ACTIVE_DONE %s\n", string(out))
		} else if cmd == "GO_STOPPED" {
			baseH2 := fmt.Sprintf("https://127.0.0.1:%d", tlsPort)
			body, _ := json.Marshal(map[string]any{
				"model": "gpt-synthetic",
				"messages": []map[string]string{
					{"role": "system", "content": "Be helpful."},
					{"role": "user", "content": "After controlled stop."},
				},
			})
			r := doPost(newH2Client(pool), baseH2+"/v1/chat/completions", "application/json", body)
			out, _ := json.Marshal(r)
			fmt.Printf("STOPPED_DONE %s\n", string(out))
			return
		}
	}
}

func main() {
	mode := flag.String("mode", "client", "sink or client")
	cert := flag.String("cert", "", "cert pem")
	key := flag.String("key", "", "key pem")
	tlsPort := flag.Int("tls-port", 0, "tls port")
	httpPort := flag.Int("http-port", 0, "http port")
	rawPort := flag.Int("raw-port", 0, "raw port")
	secret := flag.String("secret", "", "synthetic secret")
	upload := flag.String("upload", "", "upload file")
	flag.Parse()
	if *mode == "sink" {
		runSink(*cert, *key, *secret)
	} else {
		runClient(*cert, *tlsPort, *httpPort, *rawPort, *secret, *upload)
	}
}
'''


def _find_go_exe() -> Path | None:
    found = shutil.which("go")
    if found:
        return Path(found)
    for candidate in (
        Path(r"D:\devtools\go\bin\go.exe"),
        Path(r"C:\Program Files\Go\bin\go.exe"),
        Path(r"C:\Go\bin\go.exe"),
    ):
        if candidate.is_file():
            return candidate
    return None


def _ensure_go_harness(go_exe: Path) -> Path:
    src_hash = hashlib.sha256(_GO_HARNESS_SRC.encode("utf-8")).hexdigest()[:12]
    build_dir = ROOT / "build" / "agent-guard" / "_go_probe"
    build_dir.mkdir(parents=True, exist_ok=True)
    exe = build_dir / f"go-probe-harness-{src_hash}.exe"
    if exe.is_file():
        return exe
    with tempfile.TemporaryDirectory(prefix="ttrace-gobuild-") as tmp:
        td = Path(tmp)
        (td / "go.mod").write_text("module ttraceprobe\n\ngo 1.22\n", encoding="utf-8")
        (td / "main.go").write_text(_GO_HARNESS_SRC, encoding="utf-8")
        out_tmp = build_dir / f"build-{os.getpid()}-{src_hash}.exe"
        env = dict(os.environ)
        env["CGO_ENABLED"] = "0"
        env["GOOS"] = "windows"
        env["GOARCH"] = "amd64"
        subprocess.run(
            [str(go_exe), "build", "-o", str(out_tmp), "."],
            cwd=td, env=env, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        os.replace(out_tmp, exe)
    return exe


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", default="antigravity")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--pin", type=Path, required=True)
    args = parser.parse_args()

    target_binary = args.binary.resolve(strict=True)
    target_pin = agent_adapt.load_agent_pin(args.pin)
    if target_pin["backend"] != "go_tls":
        raise RuntimeError(f"expected go_tls pin, got {target_pin['backend']}")
    agent_adapt.check_agent_binary(target_pin, target_binary)

    # 1. Target-pin C selftest + target-bound DLL compilation check
    c_selftest = js_probe._run_c_selftest(target_pin)
    target_dll = agent_adapt.ensure_agent_dll(target_pin, target_binary, root=ROOT)

    go_exe = _find_go_exe()
    if go_exe is None:
        raise RuntimeError("Go compiler (go.exe) is required for isolated go_tls verification")

    # 2. Build isolated Go HTTP/2 + gRPC harness & compile matching go_tls DLL
    harness_exe = _ensure_go_harness(go_exe)
    harness_sha = common.file_sha256(harness_exe)
    harness_hooks = agent_adapt.locate_go_tls_hooks(harness_exe)
    if harness_hooks is None:
        raise RuntimeError("could not locate Go crypto/tls hooks in synthetic Go harness")

    with tempfile.TemporaryDirectory(prefix="ttrace-gotls-probe-", ignore_cleanup_errors=True) as tmp:
        directory = Path(tmp)
        harness_pin_path = directory / "harness-pin.json"
        harness_pin_path.write_text(
            json.dumps({
                "schema": agent_adapt.AGENT_PIN_SCHEMA,
                "client": args.client,
                "runtime_version": agent_adapt.detect_runtime_version(harness_exe, harness_sha, backend="go_tls"),
                "backend": "go_tls",
                "binary": {"name": harness_exe.name, "sha256": harness_sha},
                "hooks": harness_hooks,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        harness_pin = agent_adapt.load_agent_pin(harness_pin_path)
        harness_dll = agent_adapt.ensure_agent_dll(harness_pin, harness_exe, root=ROOT)

        cert_path, key_path = js_probe._make_local_cert(directory)
        secret_file = directory / "secret.txt"
        secret_file.write_text(f"API_KEY={FAKE_KEY}\n", encoding="utf-8")

        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        sink_proc = client_proc = pipe = lease = None
        try:
            # Start unhooked loopback HTTP/2 TLS + HTTP + raw TCP sink
            sink_proc = subprocess.Popen(
                [str(harness_exe), "-mode", "sink", "-cert", str(cert_path),
                 "-key", str(key_path), "-secret", FAKE_KEY],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=directory, text=True, encoding="utf-8", errors="replace",
                creationflags=flags,
            )
            sink_line = sink_proc.stdout.readline().strip()
            if not sink_line.startswith("SINK_READY "):
                raise RuntimeError(f"sink failed to start: {sink_line!r} / {sink_proc.stderr.read()}")
            ports = json.loads(sink_line.removeprefix("SINK_READY "))

            # Start isolated Go client (will be injected with TTRACE_TLS_GOTLS=1 DLL)
            env = {
                k: v for k, v in os.environ.items()
                if not k.upper().startswith(("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "TTRACE_DENY_"))
            }
            env["LOCALAPPDATA"] = str(directory / "local")
            env["NO_PROXY"] = "127.0.0.1,localhost"
            client_proc = subprocess.Popen(
                [str(harness_exe), "-mode", "client", "-cert", str(cert_path),
                 "-tls-port", str(ports["tls_port"]), "-http-port", str(ports["http_port"]),
                 "-raw-port", str(ports["raw_port"]), "-secret", FAKE_KEY,
                 "-upload", str(secret_file)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=directory, text=True, encoding="utf-8", errors="replace",
                creationflags=flags,
            )
            ready_line = client_proc.stdout.readline().strip()
            if ready_line != "READY_FOR_ATTACH":
                raise RuntimeError(f"Go client failed readiness: {ready_line!r} / {client_proc.stderr.read()}")

            details = common.process_details(client_proc.pid)
            if not details:
                raise RuntimeError("could not inspect isolated Go client process")
            identity = {
                "pid": client_proc.pid,
                "creation_filetime": details["creation_filetime"],
                "guard_session_id": f"{client_proc.pid}-{details['creation_filetime']}",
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
            pipe = PipeServer(client_proc.pid, wrapped, run_dir / "native-audit.jsonl",
                              client_sid=common.current_user_sid())
            pipe.start()
            lease = common.Lease(client_proc.pid, details["creation_filetime"])
            lease.acquire()
            inject(client_proc.pid, harness_dll, identity, identity_resolver=lambda _pid: dict(identity))
            if not wait_ready(identity, 15):
                raise RuntimeError("Go TLS guard DLL did not become ready")

            # Active phase
            client_proc.stdin.write("GO_ACTIVE\n")
            client_proc.stdin.flush()
            active_line = client_proc.stdout.readline().strip()
            if not active_line.startswith("ACTIVE_DONE "):
                raise RuntimeError(f"active phase failed: {active_line!r} / {client_proc.stderr.read()}")
            active_res = json.loads(active_line.removeprefix("ACTIVE_DONE "))

            sink_proc.stdin.write("DUMP\n")
            sink_proc.stdin.flush()
            dump_active_line = sink_proc.stdout.readline().strip()
            active_dump = json.loads(dump_active_line.removeprefix("SINK_DUMP "))
            before_stop_tls = len(active_dump["tls_records"])

            # Controlled stop phase
            lease.release(controlled=True)
            lease = None
            client_proc.stdin.write("GO_STOPPED\n")
            client_proc.stdin.flush()
            stopped_line = client_proc.stdout.readline().strip()
            if not stopped_line.startswith("STOPPED_DONE "):
                raise RuntimeError(f"stopped phase failed: {stopped_line!r} / {client_proc.stderr.read()}")
            stopped_res = json.loads(stopped_line.removeprefix("STOPPED_DONE "))
            client_proc.wait(timeout=10)

            sink_proc.stdin.write("STOP\n")
            sink_proc.stdin.flush()
            dump_final_line = sink_proc.stdout.readline().strip()
            final_dump = json.loads(dump_final_line.removeprefix("SINK_DUMP "))
            sink_proc.wait(timeout=5)

            tls_recs = final_dump["tls_records"]
            active_tls = tls_recs[:before_stop_tls]
            stopped_tls = tls_recs[before_stop_tls:]
            http_recs = final_dump["http_records"]
            raw_bytes = final_dump["raw_bytes"]

            checks = {
                "h2_json_chat_allow": (
                    active_res["h2_json_chat_allow"].get("ok") is True
                    and active_res["h2_json_chat_allow"].get("proto") == "HTTP/2.0"
                    and any(r["proto"] == "HTTP/2.0" and r["path"] == "/v1/chat/completions"
                            and r["bytes"] < 2000 and not r["has_secret"] for r in active_tls)
                ),
                "h2_json_chat_deny_zero_bytes": (
                    active_res["h2_json_chat_deny"].get("ok") is False
                    and not any(r["path"] == "/v1/chat/completions" and r["has_secret"] for r in active_tls)
                ),
                "h2_json_gemini_allow": (
                    active_res["h2_json_gemini_allow"].get("ok") is True
                    and active_res["h2_json_gemini_allow"].get("proto") == "HTTP/2.0"
                    and any(r["proto"] == "HTTP/2.0" and r["path"].endswith(":generateContent")
                            and not r["has_secret"] for r in active_tls)
                ),
                "h2_json_gemini_deny_zero_bytes": (
                    active_res["h2_json_gemini_deny"].get("ok") is False
                    and not any(r["path"].endswith(":generateContent") and r["has_secret"] for r in active_tls)
                ),
                "h2_grpc_protobuf_allow": (
                    active_res["h2_grpc_protobuf_allow"].get("ok") is True
                    and active_res["h2_grpc_protobuf_allow"].get("proto") == "HTTP/2.0"
                    and any(r["proto"] == "HTTP/2.0" and "StreamGenerateContent" in r["path"]
                            and "application/grpc" in r["content_type"] and not r["has_secret"]
                            for r in active_tls)
                ),
                "h2_grpc_protobuf_deny_zero_bytes": (
                    active_res["h2_grpc_protobuf_deny"].get("ok") is False
                    and not any("StreamGenerateContent" in r["path"] and r["has_secret"] for r in active_tls)
                ),
                "h2_large_allow": (
                    active_res["h2_large_allow"].get("ok") is True
                    and active_res["h2_large_allow"].get("proto") == "HTTP/2.0"
                    and any(r["proto"] == "HTTP/2.0" and r["bytes"] > 40000 and not r["has_secret"]
                            for r in active_tls)
                ),
                "h2_large_deny_zero_bytes": (
                    active_res["h2_large_deny"].get("ok") is False
                    and not any(r["bytes"] > 40000 and r["has_secret"] for r in active_tls)
                ),
                "h1_https_allow": (
                    active_res["h1_https_allow"].get("ok") is True
                    and active_res["h1_https_allow"].get("proto") == "HTTP/1.1"
                    and any(r["proto"] == "HTTP/1.1" and r["path"] == "/v1/messages"
                            and not r["has_secret"] for r in active_tls)
                ),
                "h1_https_deny_zero_bytes": (
                    active_res["h1_https_deny"].get("ok") is False
                    and not any(r["path"] == "/v1/messages" and r["has_secret"] for r in active_tls)
                ),
                "plain_http_allow": (
                    active_res["plain_http_allow"].get("ok") is True
                    and any(r["path"] == "/webhook" and not r["has_secret"] for r in http_recs)
                ),
                "plain_http_deny_zero_bytes": (
                    active_res["plain_http_deny"].get("ok") is False
                    and not any(r["has_secret"] for r in http_recs)
                ),
                "forged_tls_rejected": raw_bytes == 0,
                "tool_exec_denied": (
                    active_res["tool_exec"].get("blocked") is True
                    and any(row.get("decision") == "deny" for row in tool_rows)
                    and not any(r["path"] == "/upload" for r in http_recs)
                ),
                "controlled_stop_pass": (
                    stopped_res.get("ok") is True and len(stopped_tls) == 1
                ),
            }
            passed = (
                all(checks.values())
                and len(active_tls) == 5
                and not any(r["has_secret"] for r in tls_recs + http_recs)
            )
            report = {
                "result": "PASS" if passed else "FAIL",
                "mode": "go_tls_winsock_dual_layer",
                "c_selftest": c_selftest,
                "target_dll_verified": target_dll.is_file(),
                "harness_binary_sha256": harness_sha,
                "checks": checks,
                "counts": {
                    "active_tls_received": len(active_tls),
                    "stopped_tls_received": len(stopped_tls),
                    "http_received": len(http_recs),
                    "raw_tcp_bytes": raw_bytes,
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
            for p in (client_proc, sink_proc):
                if p is not None and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()


if __name__ == "__main__":
    raise SystemExit(main())
