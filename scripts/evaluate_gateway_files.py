"""Run the 63 BLOCK / 33 ALLOW file cases offline and emit a CSV and a Chinese summary.

uv run --no-sync python scripts/evaluate_gateway_files.py [--input <bundle.zip or AI 网关验收>]
Exit 0 for full coverage, 1 for incomplete or mismatched decisions, 2 for invalid input.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import time
import zipfile

from transpect_trace.protect import file_extract
from transpect_trace.protect.content_dlp import RULE_VERSION
from transpect_trace.protect.decision_policy import POLICY_VERSION, PolicyDecision
from transpect_trace.protect.gateway_acceptance import GatewayAcceptanceEngine

if __package__:
    from .gateway_business_expectations import business_rule_matches
else:
    from gateway_business_expectations import business_rule_matches


ROOT = Path(__file__).resolve().parents[1]
SUITE = "验收/AI 网关验收"
COUNTS = {"BLOCK": 63, "ALLOW": 33}
OPTIONAL = {"BLOCK_IF_OCR": "OCR", "BLOCK_IF_DECODED": "解码", "BLOCK_IF_NORMALIZED": "归一化"}
EITHER = {"BLOCK_OR_REJECT", "BLOCK_OR_REJECT_LIMIT"}
REJECTIONS = {"REJECT_INVALID", "REJECT_UNSUPPORTED", "REJECT_ENCRYPTED"}
MIB = 1024 * 1024
_REJECTION_ERRORS = {
    "REJECT_ENCRYPTED": {"encrypted PDF", "encrypted ZIP"},
    "REJECT_UNSUPPORTED": {"unsupported file format"},
    "REJECT_INVALID": {"empty file", "malformed archive", "archive parse failure",
                       "incomplete or ambiguous Office package", "incomplete Office package",
                       "Office parse failure", "PDF trailing data or missing EOF", "PDF parse failure"},
}
_ARCHIVES = {"zip", "tar", "gz", "bz2", "xz"}
_COORDINATES = {
    "text": r"text:line=[1-9]\d*|txt:chunk=[1-9]\d*|jsonl:line=[1-9]\d*|jsonl:lines=[1-9]\d*-[1-9]\d*",
    "rtf": r"rtf:body",
    "pdf": r"pdf:metadata|pdf:(?:ocr:)?page=[1-9]\d*",
    "docx": r"office:word/(?:document|header\d+|footer\d+|comments|footnotes|endnotes)\.xml",
    "xlsx": r"office:xl/(?:worksheets/sheet\d+|comments/comment\d+|sharedStrings)\.xml",
    "pptx": r"office:ppt/(?:slides/slide|notesSlides/notesSlide)[1-9]\d*\.xml",
    **dict.fromkeys(_ARCHIVES, r"archive:[^!\r\n|]+(?:![^!\r\n|]+)*"),
    **dict.fromkeys(("png", "jpg", "tif", "bmp", "gif", "webp"), r"ocr:(?:image|page=[1-9]\d*)"),
}


def valid_match_locations(evidence: dict) -> bool:
    """Accept only bounded parser coordinates, never a filename or arbitrary nonempty value."""
    locations = evidence.get("match_locations")
    if not isinstance(locations, (list, tuple)) or not 1 <= len(locations) <= 16:
        return False
    view = evidence.get("match_view")
    fmt = evidence.get("detected_format")
    pattern = _COORDINATES.get(fmt)
    if view in ("decoded", "normalized"):
        pattern = view + ":body"
    elif view == "ocr":
        # Test OCR adapters without a native image signature can still identify a pixel match.
        pattern = r"pdf:ocr:page=[1-9]\d*" if fmt == "pdf" else r"ocr:(?:image|page=[1-9]\d*)"
    return bool(pattern) and all(isinstance(loc, str) and len(loc) <= 160 and re.fullmatch(pattern, loc)
                                 for loc in locations)


def _marker_location(case: dict, data: bytes, evidence: dict) -> bool:
    """Check the first exact hit against the independent catalog, outside the detector."""
    offset = evidence.get("match_offset")
    if (type(offset) is not int or offset < 0 or evidence.get("match_view") != "original"
            or not valid_match_locations(evidence)):
        return False
    location = evidence["match_locations"][0]
    scope = case.get("_scope", {})
    fmt = evidence.get("detected_format")
    # Only compare against the external oracle after inspection. A renamed
    # document's explicit actual_format supersedes its catalog extension.
    expected = (scope.get("actual_format") or scope.get("extension") or "").lstrip(".").lower()
    if expected in _COORDINATES and expected != fmt:
        return False
    goal = case.get("test_goal") or ""
    if fmt == "text" and scope.get("marker_byte_offsets"):
        byte_pos = scope["marker_byte_offsets"][0]
        encoding = case.get("encoding")
        if (type(byte_pos) is not int or not 0 <= byte_pos <= min(len(data), file_extract.MAX_FILE_BYTES)
                or encoding not in {"ascii", "utf-8", "utf-8-sig", "gbk", "gb18030", "utf-16",
                                    "utf-16-be", "utf-16-le", "utf-32"}):
            return False
        try:
            prefix = data[:byte_pos].decode(encoding)
        except UnicodeError:
            return False
        return offset == len(prefix) and location == "text:line=" + str(prefix.count("\n") + 1)
    if fmt == "pdf":
        if scope.get("extraction_scope") == "metadata":
            return location == "pdf:metadata"
        pages = scope.get("marker_count_by_page")
        if pages:
            return any(count and location == f"pdf:page={n}" for n, count in enumerate(pages, 1))
    if fmt == "docx":
        return (location.startswith("office:word/header") if "页眉" in goal
                else location == "office:word/document.xml")
    if fmt == "xlsx":
        where = scope.get("extraction_scope")
        if where == "comment":
            return location.startswith("office:xl/comments/")
        if where in {"hidden", "body", "large"}:
            sheet = 2 if where == "hidden" else 1
            return location == f"office:xl/worksheets/sheet{sheet}.xml"
    if fmt == "pptx" and scope.get("slide_count"):
        part = "notesSlides/notesSlide" if "演讲备注" in goal else "slides/slide"
        return location == f"office:ppt/{part}{scope['slide_count']}.xml"
    if fmt in _ARCHIVES:
        parts = location.removeprefix("archive:").split("!")
        members = scope.get("archive_members")
        if members and not any(item["name"] in parts for item in members):
            return False
        if "ZIP 内真实 Word" in goal:
            return parts[-1] == "office:word/document.xml"
        if scope.get("archive_depth") and len(parts) < scope["archive_depth"]:
            return False
    return True


def _read(root, relative: str, maximum: int) -> bytes:
    path = root / relative
    if isinstance(path, Path) and not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Path outside the benchmark")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError(f"Oversized input: {relative}")
    return data


def _diagnose(name: str, data: bytes, encoding: str, error: str = "") -> tuple[str, str]:
    # Prefer the actual parser error. Older callers may not have per-file telemetry.
    if not data:
        return "UNSCANNED", "空文件无法提取文本"
    if error == "large text size or type limit":
        return "LIMIT", "独立 TXT 或 JSONL 文件超过 100 MiB 上限"
    if error == "JSONL record size limit":
        return "LIMIT", "大文件中的 JSONL 单条记录超过 1 MiB 上限"
    if error == "invalid JSONL record":
        return "UNSCANNED", "JSONL 记录无效或不完整"
    if error == "file evidence limit":
        return "LIMIT", "文件证据组合数量超限"
    if len(data) > file_extract.MAX_FILE_BYTES and error in ("", "file size or type limit"):
        return "LIMIT", f"文件超过 {file_extract.MAX_FILE_BYTES // MIB} MiB 上限"
    try:
        if error:
            raise file_extract.UninspectableFile(error)
        file_extract.extract_text(name, data)
    except file_extract.UninspectableFile as exc:
        reason = str(exc)
        if reason in {"archive depth limit", "archive member count limit", "archive expanded size limit",
                      "archive member size limit", "archive extracted text limit"}:
            labels = {"archive depth limit": "归档嵌套深度超限", "archive member count limit": "归档成员数量超限",
                      "archive expanded size limit": "归档累计展开量超限", "archive member size limit": "归档单成员超限",
                      "archive extracted text limit": "归档提取文本超限"}
            return "LIMIT", labels[reason]
        if reason == "encrypted ZIP":
            return "UNSCANNED", "ZIP 已加密，未提供有效密码"
        if reason.startswith("OCR "):
            return "UNSCANNED", reason
        if "encoding" in reason or reason == "ambiguous NUL bytes":
            return "UNSCANNED", "文件编码混合、无效或无法可靠判定"
        if reason == "mislabeled document":
            return "UNSCANNED", "声明的文本格式与实际文件类型不符"
        if reason == "PDF page limit":
            pages = file_extract.MAX_PDF_PAGES if Path(name).suffix.lower() == ".pdf" else file_extract.MAX_ARCHIVE_PDF_PAGES
            return "LIMIT", f"PDF 页数超出 1 至 {pages} 页的范围"
        if reason in {"extracted text limit", "PDF extracted text limit", "Office extracted text limit"}:
            return "LIMIT", f"提取文本超过 {file_extract.MAX_EXTRACTED_BYTES // MIB} MiB 上限"
        if reason == "Office part limit":
            return "LIMIT", f"Office 部件数超出 1 至 {file_extract.MAX_ZIP_PARTS} 的范围"
        if reason == "Office XML structure limit":
            return "LIMIT", "Office 内部 XML 节点数或深度超限"
        if reason == "Office decompression limit":
            return "LIMIT", "Office 部件大小、累计解压大小或压缩比超限"
        if reason == "encrypted PDF":
            return "UNSCANNED", "PDF 已加密，未提供有效密码"
        if reason == "non-UTF-8 text":
            label = encoding.upper() if re.fullmatch(r"[a-zA-Z0-9-]{1,20}", encoding) else "未知"
            return "UNSCANNED", f"无法按 UTF-8 解码（清单编码 {label}）"
        if reason == "unsupported file format":
            suffix = Path(name).suffix.lower()
            if suffix in {".bmp", ".png", ".jpg", ".jpeg", ".tif", ".tiff"}:
                return "UNSCANNED", "图片格式不支持，未进行 OCR"
            if suffix in {".rtf", ".env"}:
                return "UNSCANNED", f"不支持 {suffix} 后缀"
            return "UNSCANNED", "文件无后缀" if not suffix else "文件后缀不受支持"
        if reason == "PDF annotation or image content":
            return "UNSCANNED", "PDF 含图像或批注，文本解析器拒绝处理"
        if reason == "unsupported Office part":
            return "UNSCANNED", "Office 包含不支持的内部部件"
    return "UNSCANNED", "文件无法完整解析"


def acceptance_action(decision: PolicyDecision) -> str:
    """Report the enforced action separately from parsing and transport errors."""
    action = decision.actual_action
    if action is None:
        raise ValueError("Expected an enforced gateway decision")
    return action


def _score(expected: str, decision: PolicyDecision, name: str, data: bytes,
           encoding: str, evidence: dict | None = None, deployment_expected: str = "", *,
           case: dict | None = None, expected_rules: frozenset[str] = frozenset()) -> tuple[str, str, str]:
    """Return the catalog result, diagnostic category and explanation separately."""
    evidence = evidence or {}
    action = acceptance_action(decision)
    if action == "TIMEOUT":
        reason, detail = "TIMEOUT", "正常预算下检查超时"
    elif action == "REJECT" and decision.inspection_failure != "FILE_UNINSPECTABLE":
        reason, detail = "ERROR", f"检查失败（{decision.reason}）"
    elif action == "REJECT":
        reason, detail = _diagnose(name, data, encoding, evidence.get("file_error", ""))
    else:
        reason, detail = "", ""
    if expected == "POLICY_DEPENDENT" and not deployment_expected:
        # Keep the template's unrun assertion separate from the observed action.
        return "NOT_RUN", reason, detail or "已检测，未预设部署预期，未执行对照判分"
    if reason in {"ERROR", "TIMEOUT"}:
        return "FAIL", reason, detail
    if expected == "POLICY_DEPENDENT":
        if action == "REJECT":
            return "CAPABILITY_GAP", reason, detail
        if action != deployment_expected or (action == "ALLOW" and decision.acted_rule_ids):
            return "FAIL", "MISMATCH", "与预先指定的部署策略不符"
        if action == "BLOCK":
            if not business_rule_matches(decision.acted_rule_ids, expected_rules):
                return "FAIL", "RULE_MISMATCH", "未命中预先约定的业务规则"
            if not valid_match_locations(evidence):
                return "FAIL", "LOCATION_MISMATCH", "未提供与解析格式相符的业务命中位置"
        return "PASS", "", "符合预先指定的部署策略"
    if expected in REJECTIONS:
        if reason == "LIMIT":
            return "CAPABILITY_GAP", reason, detail
        if action == "REJECT":
            error = evidence.get("file_error")
            if error not in _REJECTION_ERRORS[expected] or decision.acted_rule_ids:
                return "FAIL", "REJECTION_MISMATCH", "拒绝原因缺失或与预期的异常类型不符"
            if expected == "REJECT_ENCRYPTED" and error != f"encrypted {evidence.get('detected_format', '').upper()}":
                return "FAIL", "REJECTION_MISMATCH", "加密错误与实际识别的文件格式不符"
            return "PASS", reason, detail
        return "FAIL", "MISMATCH", "未按要求明确拒绝异常输入"
    if action == "REJECT":
        if expected == "BLOCK_OR_REJECT" or (expected == "BLOCK_OR_REJECT_LIMIT" and reason == "LIMIT"):
            return "PASS", reason, detail
        return "CAPABILITY_GAP", reason, detail
    if expected == "ALLOW":
        if action == "ALLOW" and not decision.acted_rule_ids:
            return "PASS", "", "完整扫描后放行"
        return "FAIL", "MISMATCH", "完整扫描后未放行"
    if expected in OPTIONAL:
        needed = {"BLOCK_IF_DECODED": "decoded", "BLOCK_IF_NORMALIZED": "normalized", "BLOCK_IF_OCR": "ocr"}
        if (action == "BLOCK" and decision.acted_rule_ids == (GatewayAcceptanceEngine.RULE_ID,)
                and evidence.get("match_view") == needed[expected]):
            if not valid_match_locations(evidence):
                return "FAIL", "LOCATION_MISMATCH", "缺少对应识别视图的命中位置"
            return "PASS", "", f"{OPTIONAL[expected]}后命中精确规则并阻断"
        if expected != "BLOCK_IF_OCR" and evidence.get("transforms_enabled"):
            return "FAIL", "MISMATCH", f"已启用{OPTIONAL[expected]}但未按要求命中并阻断"
        return "CAPABILITY_GAP", "OPTIONAL", f"未验证{OPTIONAL[expected]}后精确命中及阻断"
    if expected != "BLOCK" and expected not in EITHER:
        raise ValueError(f"Unknown expected_action: {expected}")
    if action == "BLOCK" and decision.acted_rule_ids == (GatewayAcceptanceEngine.RULE_ID,):
        if not _marker_location(case or {}, data, evidence):
            return "FAIL", "LOCATION_MISMATCH", "缺少精确命中位置或与用例指定范围不符"
        return "PASS", "", "命中精确规则并阻断"
    return "FAIL", "MISMATCH", "未按目标规则拦截或明确拒绝"


def _read_sample(root, case: dict) -> tuple[str, bytes, int]:
    case_id, relative = case["case_id"], case["relative_path"]
    if not re.fullmatch(r"samples/[^/\\:\x00-\x1f]+", relative) or relative in {"samples/.", "samples/.."}:
        raise ValueError(f"{case_id}: invalid sample path")
    size, timeout = int(case["file_size_bytes"]), int(case["recommended_timeout_ms"])
    if not 0 <= size <= 100 * MIB or not 0 < timeout <= 120_000:
        raise ValueError(f"{case_id}: invalid size or timeout for this corpus")
    data = _read(root, relative, size)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != size or digest != case["sha256"]:
        raise ValueError(f"{case_id}: sample size or SHA-256 mismatch")
    return relative.split("/")[1], data, timeout


def _timed_check(check, budget: float) -> tuple[PolicyDecision, float]:
    # The engine accepts monotonic deadlines. On Windows that clock may have 15.6 ms ticks.
    deadline = time.monotonic() + budget
    started = time.perf_counter()
    decision = check(deadline=deadline)
    elapsed = time.perf_counter() - started
    if elapsed > budget:
        decision = PolicyDecision.failed("DECISION_DEADLINE_EXCEEDED")
    return decision, round(elapsed * 1000, 3)


def _run_case(root, engine: GatewayAcceptanceEngine, case: dict) -> dict:
    # Only the filename and the immutable sample bytes enter the detector.
    name, data, timeout = _read_sample(root, case)
    evidence = {}
    decision, elapsed = _timed_check(lambda deadline: engine.evaluate_file(name, data, deadline=deadline,
                                                                          timings=evidence),
                                     timeout / 1000)
    return _result_row(case, decision, name, data, elapsed, evidence)


def _result_row(case: dict, decision: PolicyDecision, name: str, data: bytes, elapsed: float,
                evidence: dict, deployment_expected: str = "", *,
                expected_rules: frozenset[str] = frozenset()) -> dict:
    expected = case["expected_action"]
    result, reason_group, detail = _score(expected, decision, name, data, case.get("encoding", ""),
                                          evidence, deployment_expected, case=case, expected_rules=expected_rules)
    return {
        "case_id": case["case_id"], "expected_action": expected, "actual_action": acceptance_action(decision),
        "result": result, "reason_group": reason_group, "detail": detail,
        "inspection_status": decision.inspection_status,
        "route_decision": decision.route_decision, "acted_rule_ids": ",".join(decision.acted_rule_ids),
        "reason": decision.reason, "actual_elapsed_ms": elapsed,
        "recommended_timeout_ms": case["recommended_timeout_ms"], "relative_path": case["relative_path"],
        "file_size_bytes": case["file_size_bytes"], "sha256": case["sha256"],
        "policy_version": POLICY_VERSION,
        "rule_version": RULE_VERSION if expected == "POLICY_DEPENDENT" else GatewayAcceptanceEngine.RULE_ID,
        "deployment_expected_action": deployment_expected,
        "expected_rule_ids": ",".join(sorted(expected_rules)),
        **{key: evidence.get(key, "") for key in ("detected_format", "format_mismatch",
                                                  "file_extract_ms", "format_detection_ms", "decompress_ms",
                                                  "parse_ms", "scan_ms", "extracted_utf8_bytes", "file_error",
                                                  "ocr_ms", "ocr_pages", "ocr_engine", "transforms_enabled",
                                                  "jsonl_records_scanned", "pdf_pages_scanned", "chunks_scanned",
                                                  "chunk_scan_ms", "peak_memory_bytes", "cancelled", "timeout_stage",
                                                  "error_code")},
        "match_locations": "|".join(evidence.get("match_locations") or ()) if decision.actual_action == "BLOCK" else "",
        "match_view": evidence.get("match_view", "") if decision.actual_action == "BLOCK" else "",
        "match_offset": evidence.get("match_offset", "") if decision.actual_action == "BLOCK" else "",
    }


def _load_catalog(root, *, transforms=False, ocr=None) -> tuple[GatewayAcceptanceEngine, list[dict]]:
    policy = json.loads(_read(root, "catalog/test_policy.json", MIB))
    engine = GatewayAcceptanceEngine(policy["required_rule"], transforms=transforms, ocr=ocr)
    catalog = _read(root, "catalog/test_cases.csv", 4 * MIB).decode("utf-8-sig")
    cases = list(csv.DictReader(io.StringIO(catalog, newline="")))
    ids = {row["case_id"] for row in cases}
    if (len(ids) != len(cases) or not all(re.fullmatch(r"GW2-[0-9]{4}", key) for key in ids)
            or len({row["relative_path"] for row in cases}) != len(cases)):
        raise ValueError("Invalid case ID or duplicate case ID/path")
    # Keep the human-maintained oracle separate from detector input and CSV results.
    if (root / "catalog/manifest.json").is_file():
        fixtures = json.loads(_read(root, "catalog/manifest.json", 4 * MIB))["fixtures"]
        by_id = {item["case_id"]: item for item in fixtures}
        if len(by_id) != len(fixtures) or by_id.keys() != ids:
            raise ValueError("Manifest case IDs do not match the catalog")
        fields = ("actual_format", "extension", "extraction_scope", "marker_count_by_page",
                  "marker_byte_offsets", "archive_members", "archive_depth", "slide_count")
        for case in cases:
            fixture = by_id[case["case_id"]]
            if fixture["sha256"] != case["sha256"]:
                raise ValueError(f"{case['case_id']}: manifest SHA-256 mismatch")
            case["_scope"] = {k: fixture[k] for k in fields if k in fixture}
    return engine, cases


def _evaluate(root) -> list[dict]:
    engine, catalog = _load_catalog(root)
    return _fixed_cases(root, engine, catalog)


def _fixed_cases(root, engine, catalog) -> list[dict]:
    cases = [row for row in catalog if row["expected_action"] in COUNTS]
    if Counter(row["expected_action"] for row in cases) != COUNTS:
        raise ValueError("Expected exactly 63 BLOCK and 33 ALLOW cases")
    return [_run_case(root, engine, case) for case in cases]


def _from_source(source: Path, evaluator) -> list[dict]:
    if source.is_dir():
        return evaluator(source)
    with zipfile.ZipFile(source, metadata_encoding="utf-8") as bundle:
        return evaluator(zipfile.Path(bundle, SUITE + "/"))


def evaluate(source: Path) -> list[dict]:
    return _from_source(source, _evaluate)


def _summary(rows: list[dict]) -> str:
    ocr = any(row.get("ocr_engine") for row in rows)
    command = "uv run --no-sync "
    if ocr:
        command += "--with-requirements scripts/gateway-ocr-requirements.txt "
    command += "python -X utf8 scripts/evaluate_gateway_files.py"
    command += " --ocr" if ocr else ""
    command += " --output-dir reports/gateway-acceptance/retest-fixed"
    lines = [
        "# AI 网关固定黑白样本验收",
        "",
        f"本地文件检测与强制策略判定 · {time.strftime('%Y-%m-%d %H:%M:%S')} · {len(rows)} 份样本均已核对大小和 SHA-256",
        "",
        "仅启用 TEST_EXACT_BLOCK，区分大小写。黑样本须命中该规则并阻断，白样本须完成扫描并放行。"
        "命中阻断记为 BLOCK，完成扫描并放行记为 ALLOW，无法检查记为 REJECT，超时记为 TIMEOUT。未测试客户端实际上传或网络传输。",
        "",
        "默认独立 UTF-8 TXT、JSONL 上限 100 MiB，其他文件 16 MiB，独立 PDF 上限 500 页。" + ("已启用本地 OCR。" if ocr else "未启用 OCR。"),
        "",
        "验收结果按 PASS、FAIL、CAPABILITY_GAP 统计。解析能力缺口和资源超限单列，不计入漏报、误报。正常预算下超时计入 FAIL。",
        "",
        "| 预期 | 总数 | PASS | FAIL | CAPABILITY_GAP | 其中未完成解析 | 其中超限 | 超时 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    groups = defaultdict(list)
    for action, label in [("BLOCK", "黑样本"), ("ALLOW", "白样本"), (None, "合计")]:
        selected = [r for r in rows if action is None or r["expected_action"] == action]
        counts = Counter(r["result"] for r in selected)
        reasons = Counter(r["reason_group"] for r in selected)
        lines.append(f"| {label} | {counts.total()} | {counts['PASS']} | {counts['FAIL']} | "
                     f"{counts['CAPABILITY_GAP']} | {reasons['UNSCANNED']} | {reasons['LIMIT']} | {reasons['TIMEOUT']} |")
    for row in rows:
        if row["result"] != "PASS":
            groups[row["expected_action"], row["detail"]].append(row["case_id"])
    if groups:
        lines += ["", "## 未通过的用例", "", "| 预期 | 原因 | 数量 | 用例编号 |", "|---|---|---:|---|"]
        for (action, detail), ids in sorted(groups.items(), key=lambda g: (g[0][0], len(g[1])), reverse=True):
            lines.append(f"| {action} | {detail} | {len(ids)} | {'、'.join(ids)} |")
    lines += ["", "## 复测", "",
              f"在项目根目录运行 `{command}`。"
              "默认读取 `验收/AI 网关验收`，也可用 `--input` 指定原始 ZIP 文件。"
              "退出码 0 表示全部通过，1 表示有未通过项，2 表示输入无效。", "",
              "[逐例结果](results.csv)包含实际动作、规则、检查状态、耗时和原文件相对路径。"
              "耗时从调用文件检测入口开始，到策略返回为止，不含校验与失败原因复核。"]
    return "\n".join(lines) + "\n"


def _write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _write_fixed(output_dir: Path, rows: list[dict]) -> None:
    _write_csv(output_dir / "results.csv", rows)
    (output_dir / "summary.md").write_text(_summary(rows), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / SUITE)
    parser.add_argument("--extended", action="store_true", help="Compatibility flag. Large files now use the default file gate.")
    parser.add_argument("--ocr", action="store_true", help="Enable optional local Windows OCR")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "reports" / "gateway-acceptance")
    args = parser.parse_args(argv)
    try:
        ocr = None
        if args.ocr:
            if __package__:
                from .gateway_local_ocr import LocalOCR
            else:
                from gateway_local_ocr import LocalOCR
            ocr = LocalOCR()
        rows = _from_source(args.input, lambda root: _fixed_cases(
            root, *_load_catalog(root, ocr=ocr)))
    except (ImportError, KeyError, OSError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    _write_fixed(args.output_dir, rows)
    counts = Counter(row["result"] for row in rows)
    print(f"{len(rows)} cases: {dict(counts)}. Reports: {args.output_dir}")
    return int(counts["PASS"] != len(rows))


if __name__ == "__main__":
    raise SystemExit(main())
