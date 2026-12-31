"""Replay all 249 catalog attachments at the local Hook's shared DLP and policy boundary.

No client injection, network transport, or delivery claim. The fixed and
transformed parser controls each have their own worker and enforcement scope.
Only the default Hook policy handles business samples. The deployment plan
must already be bound to this catalog and the current policy/rule versions.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from uuid import uuid4
import zipfile

from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig
from transpect_trace.protect.content_dlp import RULE_VERSION, inspect_safely
from transpect_trace.protect.decision_policy import POLICY_VERSION
from transpect_trace.protect.file_limits import STANDARD_FILE_BYTES, file_inspection_seconds
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine
from transpect_trace.protect.request_budget import CLAUDE_REQUEST_LIMITS

if __package__:
    from . import evaluate_gateway_files as fixed
    from .gateway_business_expectations import load_expectations
else:
    import evaluate_gateway_files as fixed
    from gateway_business_expectations import load_expectations


def _validate_catalog(catalog: list[dict]) -> None:
    counts = Counter(c["expected_action"] for c in catalog)
    if (len(catalog) != 249 or any(counts[k] != n for k, n in fixed.COUNTS.items())
            or sum(counts[k] for k in fixed.OPTIONAL.keys() | fixed.EITHER) != 29
            or sum(counts[k] for k in fixed.REJECTIONS) != 11
            or counts["POLICY_DEPENDENT"] != 113):
        raise ValueError("Expected the complete 249-case catalog (96 fixed, 29 conditional, "
                         "11 rejections and 113 business cases)")


def _replay(root, catalog: list[dict], rule: dict, expectations: dict[str, str],
            *, audit_file: Path, ocr_mode: str,
            rule_scopes: dict[str, frozenset[str]] | None = None) -> list[dict]:
    rows, audits = [], []
    with ExitStack() as stack:
        directory = Path(stack.enter_context(TemporaryDirectory(prefix="ttrace-hook-replay-")))
        config = GateConfig(mode="enforce", archive_directory=directory, audit_file=audit_file,
                            registration_directory=None, ocr_mode=ocr_mode, isolated_file_worker=True)
        business = CodexHookGate(config)
        _, engine = business._prepare()
        stack.callback(engine.close)
        control = CodexHookGate(replace(config, enforced_categories=frozenset({GatewayAcceptanceEngine.CATEGORY}),
                                        advisory_rule_ids=frozenset()))
        profiles = {"business": (business, engine)}
        for profile in ("fixed", "conditional"):
            exact = GatewayAcceptanceEngine(rule, transforms=profile == "conditional",
                                            ocr_mode=ocr_mode, isolated_file_worker=True)
            stack.callback(exact.close)
            profiles[profile] = control, exact
        for _, detector in profiles.values():
            detector._ensure_file_worker().warm()

        for case in catalog:
            expected = case["expected_action"]
            profile = ("business" if expected == "POLICY_DEPENDENT" else
                       "fixed" if expected in fixed.COUNTS else "conditional")
            gate, detector = profiles[profile]
            read_start = time.perf_counter()
            name, data, timeout_ms = fixed._read_sample(root, case)
            read_ms = round((time.perf_counter() - read_start) * 1000, 3)
            # Match the ordinary local request ceiling and the larger, explicitly
            # named text exception. Catalog limits may only shorten the budget.
            if len(data) > STANDARD_FILE_BYTES:
                outer = file_inspection_seconds(name, len(data))
                inspect_cap = outer - .25
            else:
                outer = CLAUDE_REQUEST_LIMITS.seconds
                inspect_cap = CLAUDE_REQUEST_LIMITS.inspection_seconds
            budget = min(timeout_ms / 1000, outer)
            metrics = {}

            def check(*, deadline):
                # Same immutable attachment call and policy as NativeRequestCollector.
                # No catalog answer, password or case ID enters the detector.
                verdict = inspect_safely(detector.inspect_file_bytes, name, data, deadline=deadline,
                                         source_category="user_attachment", timings=metrics)
                return gate.evaluate_policy(verdict)

            started = time.perf_counter()
            decision, inspection_ms = fixed._timed_check(check, min(budget, inspect_cap))
            audit = {
                "schema": "transpect.local-hook-replay/1.0", "request_id": uuid4().hex,
                "profile": profile, "body_sha256": case["sha256"], "body_bytes": len(data),
                "rule_version": RULE_VERSION if profile == "business" else GatewayAcceptanceEngine.RULE_ID,
                **decision.audit(),
                **{k: metrics[k] for k in ("detected_format", "format_mismatch", "archive_format_mismatches",
                                            "error_code", "cancelled", "timeout_stage") if k in metrics},
            }
            before_write = time.perf_counter()
            gate.append_audit(audit)
            ended = time.perf_counter()
            audits.append(audit)
            total_ms = round((ended - started) * 1000, 3)
            row = fixed._result_row(case, decision, name, data, total_ms, metrics,
                                    expectations.get(case["case_id"], ""),
                                    expected_rules=(rule_scopes or {}).get(case["case_id"], frozenset()))
            row.update(profile=profile, audit_request_id=audit["request_id"],
                       upload_read_ms=read_ms, inspection_ms=inspection_ms,
                       audit_ms=round((ended - before_write) * 1000, 3), total_ms=total_ms,
                       **{k: metrics.get(k, "") for k in ("worker_elapsed_ms", "decode_ms",
                                                            "archive_format_mismatches")})
            if ended - started > budget and row["result"] == "PASS":
                row.update(result="FAIL", reason_group="TIMEOUT", detail="审计完成时已超出本次时限")
            rows.append(row)

    # Read back the durable log rather than trusting the in-memory decision.
    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    complete = len(records) == len(rows) == len({a["request_id"] for a in audits})
    for i, (row, audit) in enumerate(zip(rows, audits, strict=True)):
        verified = (complete and records[i] == audit and audit["actual_action"] == row["actual_action"]
                    and audit["route_decision"] == ("allow" if row["actual_action"] == "ALLOW" else "deny")
                    and ",".join(audit["acted_rule_ids"]) == row["acted_rule_ids"]
                    and audit["rule_version"] == row["rule_version"] and audit["decision_policy"] == POLICY_VERSION)
        row["audit_verified"] = verified
        if not verified:
            row.update(result="FAIL", reason_group="AUDIT_MISMATCH", detail="落盘审计与本地判定不一致")
    return rows


def run_hook(source: Path, *, output_dir: Path, expectations_path: Path, ocr_mode: str = "auto") -> dict:
    audit = output_dir / "hook_audit.jsonl"
    csv_path = output_dir / "hook_test_cases_run.csv"
    summary_path = output_dir / "hook_summary.json"
    for target in (audit, csv_path, summary_path):
        if target.exists():
            raise FileExistsError(f"Choose a fresh output directory to preserve {target}")

    def execute(root):
        _, catalog = fixed._load_catalog(root)
        _validate_catalog(catalog)
        rule_scopes = {}
        expectations = load_expectations(expectations_path, catalog, rule_scopes=rule_scopes)
        rule = json.loads(fixed._read(root, "catalog/test_policy.json", fixed.MIB))["required_rule"]
        output_dir.mkdir(parents=True, exist_ok=True)
        audit.touch(exist_ok=False)
        return _replay(root, catalog, rule, expectations, audit_file=audit, ocr_mode=ocr_mode,
                       rule_scopes=rule_scopes)

    rows = fixed._from_source(source, execute)
    summary = {
        "scope": "local_hook_attachment_policy_replay", "client_injection_tested": False,
        "network_delivery_tested": False, "isolated_file_worker": True, "ocr_mode": ocr_mode,
        "policy_version": POLICY_VERSION, "rule_version": RULE_VERSION,
        "total": len(rows), "profile_counts": dict(Counter(r["profile"] for r in rows)),
        "result_counts": dict(Counter(r["result"] for r in rows)),
        "action_counts": dict(Counter(r["actual_action"] for r in rows)),
        "all_audit_verified": all(r["audit_verified"] for r in rows),
        "failed_cases": [r["case_id"] for r in rows if r["result"] != "PASS"],
    }
    fixed._write_csv(csv_path, rows)
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=fixed.ROOT / fixed.SUITE)
    parser.add_argument("--expectations", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--ocr-mode", default="auto", choices=("auto", "on", "off"))
    args = parser.parse_args(argv)
    try:
        summary = run_hook(args.input, output_dir=args.output_dir, expectations_path=args.expectations,
                           ocr_mode=args.ocr_mode)
    except (ImportError, KeyError, OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return int(bool(summary["failed_cases"]))


if __name__ == "__main__":
    raise SystemExit(main())
