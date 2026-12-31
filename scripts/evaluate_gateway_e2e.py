"""Compatibility entry point for the local Hook catalog replay.

The CLI delegates to evaluate_gateway_hook. The standalone helpers below
exercise isolated file decisions, encrypted snapshots and durable local audit.
No client injection or delivery is measured.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import time
from uuid import uuid4

from transpect_trace.protect.archive import EncryptedRequestArchive
from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig
from transpect_trace.protect.content_dlp import ContentDLPEngine, inspect_safely
from transpect_trace.protect.desktop_bridge import DesktopDLPBridge
from transpect_trace.protect.file_limits import file_inspection_seconds
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine

if __package__:
    from . import evaluate_gateway_files as fixed, evaluate_gateway_hook as hook
else:
    import evaluate_gateway_files as fixed
    import evaluate_gateway_hook as hook


class LocalHook:
    """Use the Hook engine and policy on immutable, locally supplied attachments."""

    def __init__(self, directory: Path, *, ocr_mode: str, rule: dict | None = None):
        self.audit_file = directory / "audit.jsonl"
        config = GateConfig(mode="enforce", archive_directory=directory / "archive", audit_file=self.audit_file,
                            registration_directory=None, ocr_mode=ocr_mode, isolated_file_worker=True)
        if rule is not None:
            config = replace(config, enforced_categories=frozenset({GatewayAcceptanceEngine.CATEGORY}),
                             advisory_rule_ids=frozenset())
        self.gate = CodexHookGate(config)
        if rule is None:
            self.archive, self.engine = self.gate._prepare()
        else:
            self.archive = EncryptedRequestArchive(config.archive_directory)
            self.engine = GatewayAcceptanceEngine(rule, ocr_mode=ocr_mode, isolated_file_worker=True)

    def __enter__(self):
        try:
            self.engine._ensure_file_worker().warm()
            return self
        except BaseException:
            self.engine.close()
            raise

    def __exit__(self, *exc):
        self.engine.close()

    def inspect_attachment(self, name: str, data: bytes, *, deadline_ms: float | None = None,
                           inject_delay_ms: float = 0.0, password: str | None = None) -> dict:
        timings = {}
        seconds = file_inspection_seconds(name, len(data), data=data)
        if deadline_ms is not None:
            seconds = min(seconds, deadline_ms / 1000)

        def check(*, deadline):
            verdict = inspect_safely(self.engine.inspect_file_bytes, name, data, deadline=deadline,
                                     source_category="user_attachment", timings=timings, password=password,
                                     _inject_delay_ms=inject_delay_ms)
            return self.gate.evaluate_policy(verdict)

        started = time.perf_counter()
        decision, timings["inspection_ms"] = fixed._timed_check(check, seconds)
        # Persist the exact bytes before returning any approval. The archive
        # requires nonempty snapshots, so an empty TXT gets a digest only.
        receipt = self.archive.save("attachment", data, filename=name) if data else None
        row = {
            "schema": "transpect.local-hook-probe/1.0", "request_id": uuid4().hex,
            "body_sha256": receipt.body_sha256 if receipt else hashlib.sha256(data).hexdigest(),
            "body_bytes": len(data), "archive_record_id": receipt.record_id if receipt else None,
            "released": decision.released, "error_code": decision.inspection_failure, **decision.audit(),
            **{k: timings[k] for k in ("detected_format", "format_mismatch", "archive_format_mismatches",
                                       "cancelled", "timeout_stage") if k in timings},
        }
        before_write = time.perf_counter()
        self.gate.append_audit(row)
        ended = time.perf_counter()
        timings["audit_ms"] = round((ended - before_write) * 1000, 4)
        timings["total_ms"] = round((ended - started) * 1000, 4)
        return {**row, "timings": timings}


def _run_desktop_bridge_spotchecks(root, catalog: list[dict], rule: dict, ocr_mode: str) -> list[dict]:
    """Verify DesktopDLPBridge shares the exact same file parsing, OCR, and limits."""
    by_id = {c["case_id"]: c for c in catalog}
    spot_ids = [
        ("GW2-0061", "exact", "ALLOW"),      # 100 MiB TXT
        ("GW2-0202", "exact", "BLOCK"),      # 500p PDF tail marker
        ("GW2-0092", "exact", "BLOCK"),      # XLSX comment VML
        ("GW2-0090", "exact", "BLOCK"),      # ZIP -> DOCX
        ("GW2-0078", "exact", "BLOCK"),      # PNG OCR
        ("GW2-0184", "exact", "ALLOW"),      # Scanned PDF white
        ("GW2-0112", "exact", "REJECT"),     # Encrypted PDF no password
        ("GW2-0220", "business", "BLOCK"),   # 31.3 MiB JSONL business
        ("GW2-0044", "business", "ALLOW"),   # Masked ZIP (anonymous@example.invalid)
        ("GW2-0082", "business", "BLOCK"),   # .env config with AUTH_TOKEN
    ]
    rows: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="ttrace-hook-desktop-") as tmp:
        tmp_path = Path(tmp)
        archive = EncryptedRequestArchive(tmp_path / "archive")
        exact_engine = GatewayAcceptanceEngine(rule, ocr_mode=ocr_mode, isolated_file_worker=True)
        prod_engine = ContentDLPEngine(ocr_mode=ocr_mode, isolated_file_worker=True)
        try:
            exact_engine._ensure_file_worker().warm()
            prod_engine._ensure_file_worker().warm()
            for cid, profile, expected in spot_ids:
                case = by_id[cid]
                name, data, _ = fixed._read_sample(root, case)
                engine = exact_engine if profile == "exact" else prod_engine
                bridge = DesktopDLPBridge(
                    {"pid": 1, "creation_filetime": 1, "desktop_pid": 1, "desktop_creation_filetime": 1},
                    archive,
                    engine,
                )
                t0 = time.perf_counter()
                try:
                    approval = bridge.evaluate_attachment(name, data)
                except TimeoutError:
                    # A timed-out Hook cannot authorize a send. Preserve the
                    # failed case and continue checking the remaining controls.
                    rows.append({
                        "case_id": cid, "profile": profile, "filename": name,
                        "size_bytes": len(data), "expected": expected,
                        "actual": "TIMEOUT", "reason": "DECISION_DEADLINE_EXCEEDED",
                        "rules": "", "archive_round_trip": False,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
                        "result": "FAIL",
                    })
                    continue
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
                stored_receipt, stored_bytes = archive.read(approval.receipt.record_id)
                round_trip_ok = (
                    stored_receipt.body_sha256 == case["sha256"]
                    and stored_bytes == data
                )
                actual = (
                    "ALLOW"
                    if approval.decision == "ALLOW"
                    else "TIMEOUT"
                    if approval.reason == "DECISION_DEADLINE_EXCEEDED"
                    else "REJECT"
                    if approval.reason in {"FILE_UNINSPECTABLE", "INSPECTION_FAILED"}
                    else "BLOCK"
                )
                passed = actual == expected and round_trip_ok and (
                    (approval.decision == "ALLOW") == (approval.approval_id in bridge._pending)
                )
                rows.append({
                    "case_id": cid,
                    "profile": profile,
                    "filename": name,
                    "size_bytes": len(data),
                    "expected": expected,
                    "actual": actual,
                    "reason": approval.reason,
                    "rules": ",".join(approval.rule_ids),
                    "archive_round_trip": round_trip_ok,
                    "elapsed_ms": elapsed_ms,
                    "result": "PASS" if passed else "FAIL",
                })
        finally:
            exact_engine.close()
            prod_engine.close()
    return rows


def run_supplemental_checks(source: Path, *, ocr_mode: str = "auto") -> dict:
    """Run optional desktop and password controls separately from catalog scoring."""
    def execute(root):
        _, catalog = fixed._load_catalog(root)
        rule = json.loads(fixed._read(root, "catalog/test_policy.json", fixed.MIB))["required_rule"]
        passwords = []
        with tempfile.TemporaryDirectory(prefix="ttrace-hook-password-") as tmp:
            with LocalHook(Path(tmp), rule=rule, ocr_mode=ocr_mode) as local:
                for case in catalog:
                    if case["expected_action"] != "REJECT_ENCRYPTED":
                        continue
                    if not case.get("password"):
                        raise ValueError("Missing password for encrypted subcase")
                    name, data, timeout = fixed._read_sample(root, case)
                    obs = local.inspect_attachment(name, data, password=case["password"], deadline_ms=timeout)
                    audit = local.audit_file.read_text(encoding="utf-8")
                    verified = (json.loads(audit.splitlines()[-1]) == {k: v for k, v in obs.items() if k != "timings"}
                                and case["password"] not in audit)
                    passed = (verified and not obs["released"] and obs["actual_action"] == "BLOCK"
                              and GatewayAcceptanceEngine.RULE_ID in obs["acted_rule_ids"])
                    passwords.append({
                        "case_id": case["case_id"], "scenario": "with_password",
                        "catalog_expected_action": case["expected_action"], "expected_action": "BLOCK",
                        "actual_action": obs["actual_action"], "acted_rule_ids": ",".join(obs["acted_rule_ids"]),
                        "match_locations": "|".join(obs["timings"].get("match_locations", [])),
                        "audit_request_id": obs["request_id"], "audit_verified": verified,
                        "total_ms": obs["timings"]["total_ms"],
                        "peak_memory_bytes": obs["timings"].get("peak_memory_bytes"),
                        "result": "PASS" if passed else "FAIL",
                    })
        return {"password_scenarios": passwords,
                "desktop_bridge": _run_desktop_bridge_spotchecks(root, catalog, rule, ocr_mode)}
    return fixed._from_source(source, execute)


run_e2e = hook.run_hook


def main(argv=None) -> int:
    return hook.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
