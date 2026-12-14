"""Measure local policy calls with synthetic Messages bodies. No client or listener."""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
from statistics import median
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bench_content_dlp import _anthropic_body, _claude_request
from bench_stage4_fingerprints import _serialized_index, _TEXT
from validate_semantic_cpu import process_memory
from transpect_trace.protect.claude_policy import create_claude_engine


def summarize(samples: list[float]) -> dict:
    return {"n": len(samples), "p50_ms": round(median(samples), 3),
            "p95_ms": round(sorted(samples)[math.ceil(len(samples) * 0.95) - 1], 3),
            "max_ms": round(max(samples), 3)}


def benchmark() -> dict:
    with tempfile.TemporaryDirectory(prefix="synthetic-policy-") as directory:
        root = Path(directory)
        path = root / "index.json"
        path.write_text(_serialized_index(100), encoding="utf-8")
        start = time.perf_counter()
        engine = create_claude_engine(root / "run", content_index_file=path, semantic_mode="off")
        engine.gate._prepare()
        report = {"schema": "transpect.policy-benchmark/1", "model": "off", "registrations": 100,
                  "tool_bytes": len(_TEXT), "setup_ms": round((time.perf_counter() - start) * 1000, 3),
                  "before": process_memory()}
        fresh, repeat, changed = [], [], []
        for n in range(20):
            session = f"fixture-{n}"
            text = _TEXT[:-6] + f"{n:06d}"
            for output, values in ((text, fresh), (text, repeat), (text[:-1] + "x", changed)):
                body = _anthropic_body(output)
                request = _claude_request(body, f"fixture-{n}-{len(fresh)+len(repeat)+len(changed)}", session)
                start = time.perf_counter()
                decision, _ = engine.evaluate(request)
                values.append((time.perf_counter() - start) * 1000)
                if decision.decision != "allow":
                    raise RuntimeError(f"synthetic normal body denied: {decision.reason}")
        marker = "registered 0001 ".ljust(128, "Z")
        decision, _ = engine.evaluate(_claude_request(_anthropic_body(_TEXT + marker), "hit", "hit"))
        if (decision.decision, decision.reason) != ("deny", "SENSITIVE_OR_AMBIGUOUS_CONTENT"):
            raise RuntimeError("positive control failed")
        report.update(fresh_session=summarize(fresh), duplicate=summarize(repeat),
                      changed_tail=summarize(changed), positive_control="deny", after=process_memory())
        return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    for key in list(os.environ):
        if key.upper().startswith(("TTRACE_", "TRANSPECT_")):
            os.environ.pop(key)
    data = json.dumps(benchmark(), indent=2)
    if args.output:
        args.output.parent.mkdir(exist_ok=True, parents=True)
        args.output.write_text(data + "\n", encoding="utf-8")
    print(data)
