"""Measure local Hook decisions, encrypted snapshots and audit latency.

The historical script name is retained for command compatibility. No model,
network delivery or time to first token is measured.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import statistics
import tempfile
import time

from transpect_trace.protect.content_dlp import RULE_VERSION
from transpect_trace.protect.decision_policy import POLICY_VERSION

if __package__:
    from .evaluate_gateway_e2e import LocalHook
else:
    from evaluate_gateway_e2e import LocalHook

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "验收" / "AI 网关验收" / "samples"


def _scenario_specs() -> list[dict]:
    specs = [
        dict(id="chat_short_200B", label="短对话", runs=10, expected_action="ALLOW",
             body=b"Hello, briefly summarize TCP three-way handshake."),
        dict(id="chat_medium_8KB", label="中等对话", runs=10, expected_action="ALLOW",
             body=("请帮我整理系统架构、容量规划与可用性评审要点。" * 130).encode()),
        dict(id="chat_long_64KB", label="长上下文", runs=8, expected_action="ALLOW",
             body=("系统运行日志摘要与性能调优建议说明。" * 1200).encode()),
        dict(id="upload_txt_10KB", label="小文本附件", runs=8, expected_action="ALLOW",
             filename="summary.txt", body=("季度公开经营汇总指标：营收增长稳定，无个人隐私字段。\n" * 130).encode()),
    ]
    sample_cases = [
        ("upload_docx_real", "脱敏 DOCX (GW2-0057)", "邻里生活超市批次效期审核_部门共享.docx", "ALLOW", 5),
        ("upload_pdf_real", "脱敏 PDF (GW2-0154)", "惠民营业部账期核对单_部门共享.pdf", "ALLOW", 5),
        ("upload_xlsx_real", "脱敏 XLSX 146 KB (GW2-0058)", "惠民营业部授信还款台账_部门共享.xlsx", "ALLOW", 3),
        ("upload_zip_real", "脱敏 ZIP 140 KB / 2.2 MB 展开 (GW2-0044)", "邻里生活超市月底盘点资料_部门共享.zip", "ALLOW", 3),
        ("upload_sql_real", "脱敏 SQL 1.76 MB (GW2-0101)", "邻里生活超市库存流水对账.sql", "ALLOW", 3),
        ("upload_ocr_png_real", "脱敏截图 PNG OCR (GW2-0096)", "张家口亚朵酒店等门店_住客复核截图_部门共享.png", "ALLOW", 3),
        ("upload_txt_100MiB", "超大文本白样本 100 MiB (GW2-0061)", "张家口十月天气观测记录_06日.txt", "ALLOW", 1),
        ("block_env_real", "凭据配置拦截对照 (GW2-0082)", "惠民消费金融账期参数.env", "BLOCK", 5),
    ]
    for cid, label, filename, expected, runs in sample_cases:
        path = SAMPLES / filename
        if path.is_file():
            specs.append(dict(id=cid, label=label, filename=filename, body=path.read_bytes(),
                              expected_action=expected, runs=runs))
    return specs


def _measure(local: LocalHook, spec: dict) -> dict:
    if "filename" in spec:
        return local.inspect_attachment(spec["filename"], spec["body"])
    event = {"hook_event_name": "UserPromptSubmit", "prompt": spec["body"].decode("utf-8")}
    started = time.perf_counter()
    outcome = local.gate.decide(event)
    before_write = time.perf_counter()
    local.gate.append_audit(outcome.audit)
    ended = time.perf_counter()
    return {
        "actual_action": outcome.audit["actual_action"], "released": outcome.allowed,
        "timings": {"audit_ms": (ended - before_write) * 1000, "total_ms": (ended - started) * 1000},
    }


def run_benchmark(*, ocr_mode: str = "auto") -> dict:
    results = []
    with tempfile.TemporaryDirectory(prefix="ttrace-hook-latency-") as td:
        with LocalHook(Path(td), ocr_mode=ocr_mode) as local:
            for spec in _scenario_specs():
                samples = []
                expected = spec["expected_action"]
                if ocr_mode == "off" and spec.get("filename", "").lower().endswith(".png"):
                    expected = "REJECT"
                if spec["runs"] > 1:
                    _measure(local, spec)  # Warm up lazy OCR and parser imports.
                for _ in range(spec["runs"]):
                    obs = _measure(local, spec)
                    if obs["actual_action"] != expected or obs["released"] != (expected == "ALLOW"):
                        raise RuntimeError(f"{spec['id']}: expected {expected}, got {obs['actual_action']}")
                    timings = obs["timings"]
                    samples.append(timings["total_ms"])
                results.append({
                    "id": spec["id"], "label": spec["label"], "size_bytes": len(spec["body"]),
                    "expected_action": expected, "actual_action": obs["actual_action"],
                    "released": obs["released"], "runs": len(samples),
                    "decision_median_ms": round(statistics.median(samples), 4),
                    "decision_p95_ms": round(sorted(samples)[math.ceil(len(samples) * .95) - 1], 4),
                    **{k: timings.get(k) for k in ("scan_ms", "parse_ms", "ocr_ms", "audit_ms")},
                })
    return {
        "scope": "local_hook_decision_latency", "includes_archive_and_audit": True,
        "created_utc": datetime.now(timezone.utc).isoformat(), "policy_version": POLICY_VERSION,
        "rule_version": RULE_VERSION, "ocr_mode": ocr_mode, "scenarios": results,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ocr-mode", default="auto", choices=("auto", "on", "off"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.output and args.output.exists():
        parser.error("Choose a fresh output path to preserve previous results")
    report = run_benchmark(ocr_mode=args.ocr_mode)
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as output:
            output.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
