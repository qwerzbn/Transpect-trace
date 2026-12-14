"""验收门禁：候选 pin 的确定性全绿判定（版本自动适配第③环）。

流程：
  1. 前置：监管器互斥锁被持有则拒绝运行（探针需要独占子进程管道）；
  2. 校验：候选 pin 结构 + 二进制 SHA/入口字节一致 + 构建专用 DLL；
  3. 探针套件（quick/full）逐个执行，全部 PASS 才算验收通过；
  4. --deploy：把带 accepted 印章的 pin 写入 deploy/claude-guard-lab/，
     监管器此后会对该 SHA-256 热切换接入（fail-closed 之外的首条路径）。

用法：
  uv run --no-sync python scripts/accept_pin.py --pin <pin.json> --suite full --deploy
"""
from __future__ import annotations

import argparse
import ctypes
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from _build_support import ROOT  # noqa: E402

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard import claude_service as lab  # noqa: E402

SUPERVISOR_MUTEX = "Local\\ttrace-claude-guard-supervisor"
EVIDENCE_DIR = ROOT / "runs" / "accept"
LIVE_PROVIDERS = frozenset(("claude_account", "anthropic_api", "bedrock",
                            "vertex", "foundry", "relay"))
TUI_CASES = frozenset(("hello", "sensitive", "attachment", "tool_result",
                       "continuation"))
EGRESS_CASES = frozenset(("curl", "powershell", "python", "node", "mcp",
                          "nested_child", "crash_closed"))
SUITE_VERSION = lab.ACCEPTANCE_SUITE_VERSION

FULL = [(script, list(args), {}) for script, args in lab.ACCEPTANCE_FULL]
QUICK = [case for case in FULL if case[1] and case[1][1] in (
    "short_bearer_allow", "long_key_deny", "pii_deny", "anthropic_prefix_allow")]


def supervisor_running() -> bool:
    handle = ctypes.windll.kernel32.CreateMutexW(None, False, SUPERVISOR_MUTEX)
    if not handle:
        return False
    exists = ctypes.windll.kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
    ctypes.windll.kernel32.CloseHandle(handle)
    return exists


def verify_live_evidence(path: Path, binary_sha256: str,
                         dll_sha256: str) -> tuple[str, dict[str, str]]:
    """Require completed host evidence before a pin can enter resident service."""
    raw = path.read_bytes()
    report = json.loads(raw)
    if (report.get("schema") != "transpect.claude.live-acceptance/1.0"
            or report.get("binary_sha256") != binary_sha256
            or report.get("dll_sha256") != dll_sha256):
        raise ValueError("live evidence identity does not match the candidate")
    providers = report.get("providers", {})
    tui = report.get("tui", {})
    egress = report.get("egress", {})
    if (set(providers) != LIVE_PROVIDERS or set(tui) != TUI_CASES
            or set(egress) != EGRESS_CASES):
        raise ValueError("live evidence matrix is incomplete")
    artifact_hashes: dict[str, str] = {}
    def artifact(row: dict, stem: str) -> bytes:
        name = row.get(stem + "_file")
        digest = row.get(stem + "_sha256")
        if (not isinstance(name, str) or Path(name).name != name
                or not isinstance(digest, str) or not lab.SHA256.fullmatch(digest)):
            raise ValueError(f"missing {stem} artifact and SHA-256")
        source = path.parent / name
        raw_artifact = source.read_bytes()
        if hashlib.sha256(raw_artifact).hexdigest() != digest:
            raise ValueError(f"{stem} artifact SHA-256 mismatch")
        if name in artifact_hashes and artifact_hashes[name] != digest:
            raise ValueError(f"conflicting artifact identity: {name}")
        artifact_hashes[name] = digest
        return raw_artifact

    def check_audit(row: dict) -> None:
        lines = artifact(row, "native_audit").splitlines()
        audits = [json.loads(line) for line in lines if line.strip()]
        if not audits or not any(item.get("route_event") == "model.request"
                                 or item.get("kind") == "tool.exec" for item in audits):
            raise ValueError("native audit contains no request decision")

    def check_origin(row: dict, *, provider: str | None = None) -> None:
        receipt = json.loads(artifact(row, "origin_receipt"))
        if provider is None:
            if (receipt.get("schema") != "transpect.claude.local-origin-receipt/1.0"
                    or receipt.get("mode") != "no_forward"):
                raise ValueError("origin receipt is not a no-forward capture")
            records = receipt.get("records", [])
            posts = ([item for item in records if item.get("starts_post")]
                     if isinstance(records, list) else [])
            if (not posts or any(not item.get("complete") or item.get("app_bytes", 0) <= 0
                                 or item.get("marker_offset", -2) != -1
                                 or any(offset != -1 for offset in
                                        item.get("secondary_marker_offsets", []))
                                 for item in posts)):
                raise ValueError("origin receipt lacks complete marker evidence")
        else:
            if (receipt.get("schema") != "transpect.claude.provider-request-log/1.0"
                    or receipt.get("provider") != provider
                    or not receipt.get("source_export_id")
                    or not isinstance(receipt.get("records"), list)
                    or not receipt["records"]
                    or any(item.get("marker_at_origin") is not False
                           for item in receipt["records"])):
                raise ValueError(f"provider request log is incomplete: {provider}")
    for name, row in providers.items():
        if (row.get("benign") != "PASS" or row.get("sensitive") != "PASS"
                or row.get("marker_at_origin") is not False
                or not row.get("native_audit_sha256")
                or not row.get("origin_receipt_sha256")):
            raise ValueError(f"provider evidence incomplete: {name}")
        check_audit(row)
        check_origin(row, provider=name)
    for name, row in tui.items():
        if (row.get("result") != "PASS" or not row.get("native_audit_sha256")
                or not row.get("origin_receipt_sha256")):
            raise ValueError(f"TUI evidence incomplete: {name}")
        check_audit(row)
        check_origin(row)
    for name, row in egress.items():
        if (row.get("result") != "PASS" or row.get("marker_at_origin") is not False
                or not row.get("origin_receipt_sha256")):
            raise ValueError(f"egress evidence incomplete: {name}")
        check_audit(row)
        check_origin(row)
    return hashlib.sha256(raw).hexdigest(), artifact_hashes


def _pytest_evidence(path: Path, test_file: str) -> dict:
    """An exit code of zero also covers skipped tests, so require completed cases."""
    root = ET.parse(path).getroot()
    suites = root.findall("testsuite")
    if root.tag != "testsuites" or len(suites) != 1:
        raise ValueError("missing pytest suite")
    suite = suites[0]
    tests = suite.findall("testcase")
    if (not tests or suite.get("tests") != str(len(tests))
            or any(suite.get(key) != "0" for key in ("skipped", "failures", "errors"))
            or any(not case.get("name") or any(child.tag in ("skipped", "failure", "error")
                                               for child in case) for case in tests)):
        raise ValueError("incomplete pytest file")
    return {"test_file": test_file, "passed": len(tests), "skipped": 0}


def run_case(script: str, args: list[str], extra_env: dict[str, str],
             env: dict[str, str], *, binary: Path | None = None) -> dict:
    result = {"script": script, "args": args, "result": "FAIL",
              "started": datetime.datetime.now().isoformat(timespec="seconds")}
    uv = shutil.which("uv")
    if not uv or extra_env or (script, tuple(args)) not in lab.ACCEPTANCE_FULL:
        return {**result, "error": "uv executable missing or unknown test case"}
    try:
        with tempfile.TemporaryDirectory(prefix="ttrace-accept-") as temp:
            junit = Path(temp) / "pytest.xml"
            if script == "-m":
                extra_args = [f"--junitxml={junit}"]
                env = {**env, "PYTEST_ADDOPTS": ""}
            else:
                extra_args = ["--binary", str(binary)] if binary else []
            proc = subprocess.run(
                [uv, "run", "--no-sync", "python", script, *args, *extra_args],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=1800, env=env)
            result.update(exit=proc.returncode,
                          stdout_sha256=hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest(),
                          stderr_sha256=hashlib.sha256(proc.stderr.encode("utf-8")).hexdigest())
            if type(proc.returncode) is not int or proc.returncode != 0:
                return result
            report = (_pytest_evidence(junit, args[-1]) if script == "-m"
                      else lab.read_report(proc.stdout))
            result["evidence"] = lab.acceptance_checks(script, args, report)
            result["result"] = "PASS"
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, RecursionError, ET.ParseError):
        result["error"] = "probe failed or returned inconsistent evidence"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", required=True, type=Path)
    parser.add_argument("--exe", default=None)
    parser.add_argument("--suite", choices=("quick", "full"), default="quick")
    parser.add_argument("--deploy", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--live-evidence", type=Path)
    args = parser.parse_args()
    if args.deploy and args.suite != "full":
        print("FAIL: 只允许完整套件部署验收印章", file=sys.stderr)
        return 2
    if args.deploy and args.live_evidence is None:
        print("FAIL: 部署需要完整 TUI、提供商和工具出口实测证据 --live-evidence",
              file=sys.stderr)
        return 2
    if supervisor_running():
        print("FAIL: 常驻监管器正在运行。验收探针需要独占子进程管道，请先停止防护。",
              file=sys.stderr)
        return 2
    pin = lab.load_pin(args.pin)
    binary = Path(args.exe or lab.installed_claude()).resolve(strict=True)
    try:
        lab.check_binary(pin, binary)
    except ValueError as error:
        print(f"FAIL: 二进制与 pin 不符：{error}", file=sys.stderr)
        return 2
    print(f"pin ok: version={pin['claude_code_version']} sha={pin['binary']['sha256'][:12]}…")
    sources = lab.acceptance_source_hashes(ROOT) if args.deploy else {}
    dll = lab.ensure_dll(pin, binary)
    print(f"dll ok: {dll.name}")
    live_sha256 = None
    live_artifacts = {}
    if args.deploy:
        dll_hash = lab.common.file_sha256(dll)
        try:
            live_sha256, live_artifacts = verify_live_evidence(
                args.live_evidence, pin["binary"]["sha256"], dll_hash)
        except (OSError, ValueError, TypeError, AttributeError) as error:
            print(f"FAIL: 实机证据未通过核对：{error}", file=sys.stderr)
            return 2
    env = dict(os.environ)
    env["TTRACE_PIN"] = str(Path(args.pin).resolve())
    env.pop("TTRACE_CLAUDE_REDACT", None)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    evidence = EVIDENCE_DIR / f"{pin['binary']['sha256'][:12]}-"
    evidence = evidence.with_name(evidence.name + datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                                  + f"-{uuid.uuid4().hex}.jsonl")
    passed, failed = 0, 0
    with open(evidence, "x", encoding="utf-8") as out:
        for script, case_args, extra in (FULL if args.suite == "full" else QUICK):
            case_env = {**env, **extra}
            record = run_case(script, case_args, extra, case_env, binary=binary)
            record["extra_env"] = sorted(extra)
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
            out.flush()
            mark = "PASS" if record["result"] == "PASS" else "FAIL"
            if record["result"] == "PASS":
                passed += 1
            else:
                failed += 1
            print(f"  [{mark}] {script} {' '.join(case_args)}")
            if record["result"] != "PASS":
                for line in record.get("error_tail", []):
                    print(f"      {line}")
    verdict = failed == 0
    print(f"verdict: {'ACCEPT' if verdict else 'REJECT'} ({passed} passed, {failed} failed)")
    print(f"evidence: {evidence}")
    if verdict and args.deploy:
        for name, digest in live_artifacts.items():
            source = args.live_evidence.parent / name
            target_artifact = EVIDENCE_DIR / name
            if source.resolve() != target_artifact.resolve():
                shutil.copy2(source, target_artifact)
            if hashlib.sha256(target_artifact.read_bytes()).hexdigest() != digest:
                print(f"FAIL: 实机附件摘要不一致：{name}", file=sys.stderr)
                return 2
        live_copy = EVIDENCE_DIR / args.live_evidence.name
        if args.live_evidence.resolve() != live_copy.resolve():
            shutil.copy2(args.live_evidence, live_copy)
        if hashlib.sha256(live_copy.read_bytes()).hexdigest() != live_sha256:
            print("FAIL: 实机证据复制后摘要不一致", file=sys.stderr)
            return 2
        accepted = {
            "schema": "transpect.claude-guard-lab.accepted/2.0",
            "at": datetime.datetime.now().isoformat(timespec="seconds"),
            "suite": args.suite, "suite_version": SUITE_VERSION,
            "passed": passed, "failed": failed, "skipped": 0,
            "evidence": evidence.name,
            "evidence_sha256": hashlib.sha256(evidence.read_bytes()).hexdigest(),
            "dll": dll.name,
            "dll_sha256": dll_hash,
            "pin_core_sha256": pin["_sha256"], "sources": sources,
            "live_evidence": args.live_evidence.name,
            "live_evidence_sha256": live_sha256,
            "live_artifacts": live_artifacts,
            "binary_sha256": pin["binary"]["sha256"],
        }
        target = lab.pin_directory() / f"{pin['claude_code_version']}.json"
        deployed = {k: v for k, v in pin.items()
                    if not k.startswith("_") and k not in ("accepted", "auto_adapted")}
        deployed["accepted"] = accepted
        if (lab.common.file_sha256(binary) != pin["binary"]["sha256"]
                or lab.load_pin(args.pin)["_sha256"] != pin["_sha256"]
                or not lab.accepted_pin_valid({**deployed, "_sha256": pin["_sha256"]}, root=ROOT)):
            print("FAIL: 验收材料不完整或验收期间输入发生变化", file=sys.stderr)
            return 2
        from transpect_trace.guard.atomic_json import write_json
        write_json(target, deployed)
        print(f"deployed (accepted stamped): {target}")
    return 0 if verdict else 1


if __name__ == "__main__":
    raise SystemExit(main())
