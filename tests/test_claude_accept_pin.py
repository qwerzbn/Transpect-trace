"""The deployment gate must require artifacts, not self asserted PASS rows."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import accept_pin  # noqa: E402


def test_acceptance_binds_the_shared_claude_policy():
    from transpect_trace.guard import claude_service
    from transpect_trace.protect.claude_policy import create_claude_engine

    assert claude_service._engine is create_claude_engine
    bindings = claude_service.acceptance_source_hashes(ROOT)
    for name in ("claude_policy.py", "codex_hook_gate.py"):
        path = f"src/transpect_trace/protect/{name}"
        assert bindings[path] == claude_service.common.normalized_sha256(ROOT / path)
    assert "src/transpect_trace/guard/claude_adapt.py" in bindings
    cases = tuple((script, tuple(args)) for script, args, _ in accept_pin.FULL)
    assert cases == claude_service.ACCEPTANCE_FULL
    assert len(set(cases)) == len(cases) == 17
    assert len(accept_pin.QUICK) == 4
    for script, args in cases:
        assert (args[-1] if script == "-m" else script) in bindings


def _report(path: Path, digest: str) -> Path:
    row = {"benign": "PASS", "sensitive": "PASS", "marker_at_origin": False,
           "native_audit_file": "audit.jsonl", "native_audit_sha256": digest,
           "origin_receipt_file": "receipt.json", "origin_receipt_sha256": digest}
    tui_row = {"result": "PASS", **row}
    egress_row = {"result": "PASS", **row}
    report = {"schema": "transpect.claude.live-acceptance/1.0",
              "binary_sha256": "a" * 64, "dll_sha256": "b" * 64,
              "providers": {name: row for name in accept_pin.LIVE_PROVIDERS},
              "tui": {name: tui_row for name in accept_pin.TUI_CASES},
              "egress": {name: egress_row for name in accept_pin.EGRESS_CASES}}
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_live_gate_rejects_missing_artifacts(tmp_path: Path):
    report = _report(tmp_path / "live.json", "0" * 64)
    with pytest.raises(FileNotFoundError):
        accept_pin.verify_live_evidence(report, "a" * 64, "b" * 64)


def test_live_gate_rejects_artifact_hash_mismatch(tmp_path: Path):
    raw = b'{"route_event":"model.request","decision":"allow"}\n'
    (tmp_path / "audit.jsonl").write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    (tmp_path / "receipt.json").write_bytes(b"{}")
    report = _report(tmp_path / "live.json", digest)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        accept_pin.verify_live_evidence(report, "a" * 64, "b" * 64)


def _probe_report(args: list[str]) -> dict:
    if not args:
        return {"case": "gzip_exact", "result": "PASS", "decision": "allow",
                "upstream_app_bytes": 0, "cases": 4}
    name = args[1]
    if args[0] == "--test":
        decisions = ["allow"]
        if not name.endswith("_allow"):
            decisions.append("deny")
        if name in ("abi_session", "scenario4_block_continue"):
            decisions.append("allow")
        prefix = "/anthropic" if name == "anthropic_prefix_allow" else ""
        body = {"marker_offset": 7 if name.endswith("_allow") else -1,
                "request_line": f"POST {prefix}/v1/messages?beta=true HTTP/1.1"}
        errors = [False, True, False] if name == "abi_session" else [True, False]
        return {"test": name, "result": "PASS", "decisions": decisions,
                "denial_reasons": ["SENSITIVE_OR_AMBIGUOUS_CONTENT"] if "deny" in decisions else [],
                "turn_results": [{"result": {"is_error": err}} for err in errors],
                "post_count": decisions.count("allow"), "sink_bodies": [body] * decisions.count("allow")}
    allow = name.endswith("_allow")
    long = name.startswith("long_")
    return {"case": name, "result": "PASS", "decision": "allow" if allow else "deny",
            "reason": "REQUIRED_CHECKS_COMPLETE" if allow else "SENSITIVE_OR_AMBIGUOUS_CONTENT",
            "body_bytes": 40000 if long else 100, "marker_offset": 39000 if long else 7,
            "upstream_app_bytes": 42000 if allow else 0, "audit_sha256": "a" * 64,
            "archive_sha256": "a" * 64, "upstream_sha256": "a" * 64 if allow else None}


def _write_rows(path: Path, stamp: dict, rows: list) -> None:
    raw = "".join(json.dumps(row) + "\n" for row in rows).encode()
    path.write_bytes(raw)
    stamp["evidence_sha256"] = hashlib.sha256(raw).hexdigest()


@pytest.fixture
def fixed_pin(tmp_path, monkeypatch):
    """Build records from synthetic subprocess output. No probes or clients run."""
    lab = accept_pin.lab
    binary = tmp_path / "fake-client"
    monkeypatch.setattr(accept_pin.shutil, "which", lambda name: "fake-uv")
    monkeypatch.setattr(lab, "acceptance_source_hashes", lambda root: {"source": "b" * 64})

    def fake_run(cmd, **kwargs):
        if cmd[4] == "-m":
            report = Path(cmd[-1].removeprefix("--junitxml="))
            report.write_text('<testsuites><testsuite tests="1" errors="0" failures="0" skipped="0">'
                              '<testcase name="test_synthetic"/></testsuite></testsuites>')
            output = ""
        else:
            assert cmd[-2:] == ["--binary", str(binary)]
            output = json.dumps(_probe_report(cmd[5:-2]))
        return SimpleNamespace(returncode=0, stdout=output, stderr="")

    monkeypatch.setattr(accept_pin.subprocess, "run", fake_run)
    rows = []
    for script, args, extra in accept_pin.FULL:
        row = accept_pin.run_case(script, args.copy(), extra, {}, binary=binary)
        assert row["result"] == "PASS", args
        rows.append({**row, "extra_env": []})
    folder = tmp_path / "runs" / "accept"
    folder.mkdir(parents=True)
    dll = tmp_path / "build" / "claude-guard-lab" / "1.2.3" / "synthetic.dll"
    dll.parent.mkdir(parents=True)
    for path in (dll, folder / "live.json", folder / "audit.jsonl"):
        path.write_bytes(path.name.encode())
    digest = lab.common.file_sha256
    pin = {"schema": lab.PIN_SCHEMA, "claude_code_version": "1.2.3",
           "binary": {"sha256": "b" * 64, "name": "claude.exe"},
           "hooks": {"request": {"rva": "0x1", "prefix_hex": "11" * 8}}}
    pin["_sha256"] = lab._core_hash(pin)
    stamp = pin["accepted"] = {
        "schema": "transpect.claude-guard-lab.accepted/2.0", "suite": "full",
        "suite_version": accept_pin.SUITE_VERSION, "passed": len(rows), "failed": 0, "skipped": 0,
        "evidence": "fixed.jsonl", "binary_sha256": pin["binary"]["sha256"],
        "dll": dll.name, "dll_sha256": digest(dll), "pin_core_sha256": pin["_sha256"],
        "sources": lab.acceptance_source_hashes(tmp_path),
        "live_evidence": "live.json", "live_evidence_sha256": digest(folder / "live.json"),
        "live_artifacts": {"audit.jsonl": digest(folder / "audit.jsonl")}}
    evidence = folder / stamp["evidence"]
    _write_rows(evidence, stamp, rows)
    assert lab.accepted_pin_valid(pin, root=tmp_path)
    return pin, rows, evidence


@pytest.mark.parametrize("change", [
    lambda rows: rows.pop(),
    lambda rows: rows.insert(0, rows[0]),
    lambda rows: rows.__setitem__(1, rows[0]),
    lambda rows: rows.__setitem__(3, []),
    lambda rows: rows[0].update(script="other.py"),
    lambda rows: rows[8]["args"].pop(),
    lambda rows: rows[2].update(exit=2),
    lambda rows: rows[3].update(exit=False),
    lambda rows: rows[4].update(skipped=True),
    lambda rows: rows[5].update(stdout_sha256=None),
    lambda rows: rows[6]["evidence"].update(upstream_app_bytes=1),
    lambda rows: rows[8]["evidence"].update(test="abi_session"),
    lambda rows: rows[9]["evidence"].update(decisions=["allow", "deny"]),
    lambda rows: rows[11]["evidence"].update(post_count=True),
    lambda rows: rows[12].update(evidence=rows[11]["evidence"]),
    lambda rows: rows[13]["evidence"].update(cases=3),
    lambda rows: rows[-1]["evidence"].update(skipped=1),
    lambda rows: rows[-1]["evidence"].update(passed=0),
    lambda rows: rows[-1].update(evidence=rows[-2]["evidence"]),
])
def test_fixed_pin_rejects_inconsistent_records_even_if_rehashed(fixed_pin, tmp_path, change):
    pin, rows, path = fixed_pin
    change(rows)
    _write_rows(path, pin["accepted"], rows)
    assert not accept_pin.lab.accepted_pin_valid(pin, root=tmp_path)


def test_fixed_pin_rejects_duplicate_keys(fixed_pin, tmp_path):
    pin, _, path = fixed_pin
    data = path.read_bytes().replace(b'{', b'{"result":"FAIL",', 1)
    path.write_bytes(data)
    pin["accepted"]["evidence_sha256"] = hashlib.sha256(data).hexdigest()
    assert not accept_pin.lab.accepted_pin_valid(pin, root=tmp_path)


@pytest.mark.parametrize("change", [
    {"passed": 17.0}, {"failed": False}, {"skipped": 1}, {"suite_version": "old"},
    {"sources": {}}, {"live_artifacts": {}}, {"live_evidence_sha256": "0" * 64},
    {"dll": "../synthetic.dll"}, {"dll_sha256": "0" * 64},
])
def test_fixed_pin_rejects_broken_stamp(fixed_pin, tmp_path, change):
    pin, _, _ = fixed_pin
    pin["accepted"].update(change)
    assert not accept_pin.lab.accepted_pin_valid(pin, root=tmp_path)


@pytest.mark.parametrize("stdout,exit_code", [
    ('{"result":"PASS"}', 0), ('[]', 0), ('{', 0), ('{"result":"PASS","skipped":true}', 0),
    (json.dumps(_probe_report([])) + "\n" + json.dumps(_probe_report([])), 0),
    (json.dumps(_probe_report([])), 1),
])
def test_fixed_pin_runner_fails_closed(monkeypatch, stdout, exit_code):
    monkeypatch.setattr(accept_pin.shutil, "which", lambda name: "fake-uv")
    monkeypatch.setattr(accept_pin.subprocess, "run", lambda *a, **kw: SimpleNamespace(
        returncode=exit_code, stdout=stdout, stderr=""))
    row = accept_pin.run_case("scripts/probe_claude_gzip_exact.py", [], {}, {})
    assert row["result"] == "FAIL"


def test_fixed_pin_runner_rejects_pytest_skip_despite_zero_exit(monkeypatch):
    def fake_run(cmd, **kwargs):
        Path(cmd[-1].removeprefix("--junitxml=")).write_text(
            '<testsuites><testsuite tests="1" errors="0" failures="0" skipped="1">'
            '<testcase name="test_skip"><skipped/></testcase></testsuite></testsuites>')
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(accept_pin.shutil, "which", lambda name: "fake-uv")
    monkeypatch.setattr(accept_pin.subprocess, "run", fake_run)
    assert accept_pin.run_case(*accept_pin.FULL[-1], {})["result"] == "FAIL"
