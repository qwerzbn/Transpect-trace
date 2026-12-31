"""Compare the isolated marker rule and default enforced DLP on the other 153 cases.

uv run --no-sync python scripts/evaluate_gateway_additional.py [--input <bundle.zip or AI 网关验收>]
Use --all to run all 249 and fill a separate copy of the supplied test_cases.csv.
In that mode exit 1 indicates a failure or capability gap. Use --write-business-template
before testing and --expectations with the independently approved copy to score business cases.
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import zipfile

from transpect_trace.protect.codex_hook_gate import DEFAULT_ADVISORY_RULE_IDS, DEFAULT_ENFORCED_CATEGORIES
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.decision_policy import PolicyDecision, evaluate_policy

if __package__:
    from . import evaluate_gateway_files as fixed
    from . import gateway_business_expectations as business_config
else:
    import evaluate_gateway_files as fixed
    import gateway_business_expectations as business_config


COUNTS = {"条件拦截": 29, "异常拒绝": 11, "业务策略待定": 113}
TYPES = {"benchmark": "解析基准", "raw": "原始业务", "masked": "脱敏业务",
         "public": "公开汇总", "config": "配置"}


def _group(expected: str) -> str:
    if expected in fixed.OPTIONAL or expected in fixed.EITHER:
        return "条件拦截"
    if expected in fixed.REJECTIONS:
        return "异常拒绝"
    if expected == "POLICY_DEPENDENT":
        return "业务策略待定"
    raise ValueError("Unexpected supplementary case label")


def _run_case(root, exact, dlp, case: dict, *, expected_business: str = "",
              expected_rules: frozenset[str] = frozenset()) -> dict:
    name, data, timeout = fixed._read_sample(root, case)
    budget = timeout / 1000
    marker_evidence, business_evidence = {}, {}

    def check_business(*, deadline: float) -> PolicyDecision:
        verdict = dlp.inspect_file_bytes(name, data, deadline=deadline, timings=business_evidence, ocr=exact.ocr)
        return evaluate_policy(verdict, (), mode="enforce",
                               enforced_categories=frozenset(DEFAULT_ENFORCED_CATEGORIES),
                               advisory_rule_ids=frozenset(DEFAULT_ADVISORY_RULE_IDS))

    match, exact_ms = fixed._timed_check(
        lambda deadline: exact.evaluate_file(name, data, deadline=deadline, timings=marker_evidence), budget)
    decision, business_ms = fixed._timed_check(check_business, budget)

    exact_action = fixed.acceptance_action(match)
    business_action = fixed.acceptance_action(decision)
    expected = case["expected_action"]
    business = expected == "POLICY_DEPENDENT"
    primary = fixed._result_row(case, decision if business else match, name, data,
                                business_ms if business else exact_ms,
                                business_evidence if business else marker_evidence, expected_business,
                                expected_rules=expected_rules)
    reasons = []
    if "FILE_UNINSPECTABLE" in (match.inspection_failure, decision.inspection_failure):
        if primary["reason"] == "FILE_UNINSPECTABLE":
            reasons.append(primary["detail"])
        else:
            error = (marker_evidence if business else business_evidence).get("file_error", "")
            reasons.append(fixed._diagnose(name, data, case.get("encoding", ""), error)[1])
    for label, action, policy in (("精确标记", exact_action, match), ("业务规则", business_action, decision)):
        if action == "TIMEOUT":
            reasons.append(label + "检查超时")
        elif action == "REJECT" and policy.inspection_failure != "FILE_UNINSPECTABLE":
            reasons.append(label + "检查失败 " + policy.reason)

    return {
        **primary,
        "用例编号": case["case_id"], "分组": _group(expected), "业务类型": TYPES[case["sensitivity"]],
        "清单预期": expected, "精确标记检测": exact_action, "精确标记命中规则": "|".join(match.acted_rule_ids),
        "业务规则检测": business_action, "业务规则处置": "放行" if decision.released else "本次未放行",
        "参与判定的业务规则": "|".join(decision.acted_rule_ids), "未完成扫描的原因": "，".join(reasons),
        "精确检测耗时（毫秒）": exact_ms, "业务检测耗时（毫秒）": business_ms,
        "用例建议预算（毫秒）": timeout, "原文件路径": case["relative_path"], "文件 SHA-256": case["sha256"],
    }


def _evaluate(root) -> list[dict]:
    exact, catalog = fixed._load_catalog(root, transforms=True)
    return _additional_cases(root, exact, catalog)


def _additional_cases(root, exact, catalog, expectations=None, rule_scopes=None) -> list[dict]:
    cases = [c for c in catalog if c["expected_action"] not in fixed.COUNTS]
    if Counter(_group(c["expected_action"]) for c in cases) != COUNTS:
        raise ValueError("Expected 29 conditional, 11 rejection and 113 policy-dependent cases")
    dlp = ContentDLPEngine()
    return [_run_case(root, exact, dlp, case, expected_business=(expectations or {}).get(case["case_id"], ""),
                      expected_rules=(rule_scopes or {}).get(case["case_id"], frozenset()))
            for case in cases]


def _password_cases(root, exact, catalog) -> list[dict]:
    # A separate run with supplied credentials never replaces the original no-password action.
    rows = []
    for case in catalog:
        if case["expected_action"] != "REJECT_ENCRYPTED":
            continue
        if not case.get("password"):
            raise ValueError("Missing password for encrypted subcase")
        name, data, timeout = fixed._read_sample(root, case)
        evidence = {}
        result, elapsed = fixed._timed_check(
            lambda deadline: exact.evaluate_file(name, data, password=case["password"],
                                                  deadline=deadline, timings=evidence), timeout / 1000)
        row = fixed._result_row({**case, "expected_action": "BLOCK"}, result, name, data, elapsed, evidence)
        rows.append({**row, "scenario": "with_password", "catalog_expected_action": case["expected_action"]})
    return rows


def _all_cases(root, *, expectations_path=None, ocr=None):
    exact, catalog = fixed._load_catalog(root, ocr=ocr)
    rule_scopes = {}
    expectations = (business_config.load_expectations(expectations_path, catalog, rule_scopes=rule_scopes)
                    if expectations_path else {})
    regular = fixed._fixed_cases(root, exact, catalog)
    passwords = _password_cases(root, exact, catalog)
    # Keep all 96 fixed controls on the raw, case-sensitive profile.
    enhanced, _ = fixed._load_catalog(root, transforms=True, ocr=ocr)
    additional = _additional_cases(root, enhanced, catalog, expectations, rule_scopes)
    observed = {row["case_id"]: row for row in regular + additional}
    # Keep the template order, names and metadata. Both runs carry the same primary fields.
    results = []
    for case in catalog:
        row = observed[case["case_id"]]
        record = {**case, **{key: row[key] for key in regular[0]}}
        record.pop("_scope", None)
        if "password" in record:
            record["password"] = ""
        results.append(record)
    return regular, additional, results, passwords


def evaluate(source: Path) -> list[dict]:
    return fixed._from_source(source, _evaluate)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=fixed.ROOT / fixed.SUITE)
    parser.add_argument("--output-dir", type=Path, default=fixed.ROOT / "reports" / "gateway-acceptance")
    parser.add_argument("--all", action="store_true", help="Run all 249 and write test_cases_run.csv")
    parser.add_argument("--write-business-template", type=Path, help="Create a blank template and exit")
    parser.add_argument("--expectations", type=Path, help="Approved, complete business expectations for --all")
    parser.add_argument("--ocr", action="store_true", help="Enable optional local OCR in the full run")
    args = parser.parse_args(argv)
    try:
        if args.write_business_template:
            if args.expectations or args.all or args.ocr:
                parser.error("Template creation is a separate step")
            _, catalog = fixed._from_source(args.input, fixed._load_catalog)
            business_config.write_template(args.write_business_template, catalog)
            return 0
        if (args.expectations or args.ocr) and not args.all:
            parser.error("--expectations and --ocr require --all")
        if args.all:
            ocr = None
            if args.ocr:
                if __package__:
                    from .gateway_local_ocr import LocalOCR
                else:
                    from gateway_local_ocr import LocalOCR
                ocr = LocalOCR()
            regular, rows, results, passwords = fixed._from_source(
                args.input, lambda root: _all_cases(root, expectations_path=args.expectations, ocr=ocr))
        else:
            rows = evaluate(args.input)
    except (ImportError, KeyError, OSError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    path = args.output_dir / "additional-153.csv"
    fixed._write_csv(path, rows)
    for group in COUNTS:
        selected = [r for r in rows if r["分组"] == group]
        print(group, len(selected), *(f"{field} {dict(Counter(r[field] for r in selected))}"
                                     for field in ("精确标记检测", "业务规则检测")))
    print(path)
    if args.all:
        fixed._write_fixed(args.output_dir, regular)
        fixed._write_csv(args.output_dir / "test_cases_run.csv", results)
        if passwords:
            fixed._write_csv(args.output_dir / "password-scenarios.csv", passwords)
        counts = Counter(row["result"] for row in results)
        print(f"{len(results)} cases: {dict(counts)}. Reports: {args.output_dir}")
        return int(bool(counts["FAIL"] or counts["CAPABILITY_GAP"] or any(
            r["result"] != "PASS" for r in passwords)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
