"""Offline semantic DLP benchmark harness with strict document-level split validation.

Evaluates verbatim_copy, paraphrase, summary, and same_topic_benign cases
against an explicit SQLite semantic index snapshot and outputs recall, FPR,
P50/P95/P99 latency, and timeout rate.

Run via:
    uv run python scripts/eval_semantic_dlp.py --dataset path/to/eval.json --index-dir path/to/index --model-dir path/to/bge-onnx
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from transpect_trace.protect.semantic import evaluate_semantic_benchmark
from transpect_trace.protect.semantic_index import SemanticIndexStore
from transpect_trace.protect.semantic_runtime import (
    DEFAULT_EMBEDDING_MODEL,
    OnnxLocalEmbedder,
    SemanticRuntime,
    SentenceTransformerLocalEmbedder,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate local semantic DLP pipeline offline.")
    parser.add_argument("--dataset", type=Path, required=True, help="JSON list of benchmark cases.")
    parser.add_argument("--index-dir", type=Path, default=None, help="Semantic index snapshot directory.")
    parser.add_argument("--model-dir", type=Path, default=None, help="Local ONNX/ST model directory.")
    parser.add_argument("--model-id", default=DEFAULT_EMBEDDING_MODEL)
    parser.add_argument("--backend", choices=("onnxruntime", "openvino", "sentence_transformers"), default="onnxruntime")
    parser.add_argument("--timeout-seconds", type=float, default=1.5)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    dataset = json.loads(args.dataset.read_text(encoding="utf-8"))
    runtime = None
    if args.index_dir is not None:
        if args.model_dir is None:
            raise SystemExit('--model-dir is required; evaluation never downloads models')
        if args.backend == "sentence_transformers":
            embedder = SentenceTransformerLocalEmbedder(
                str(args.model_dir) if args.model_dir else args.model_id
            )
        else:
            if args.model_dir is None:
                raise SystemExit("--model-dir is required for onnxruntime/openvino backends")
            provider = "OpenVINOExecutionProvider" if args.backend == "openvino" else "CPUExecutionProvider"
            embedder = OnnxLocalEmbedder(args.model_dir, model_id=args.model_id, provider=provider)
        store = SemanticIndexStore(args.index_dir)
        runtime = SemanticRuntime(store, embedder, mode="observe")
        runtime.warmup()

    report = evaluate_semantic_benchmark(
        dataset,
        runtime,
        timeout_seconds=args.timeout_seconds,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
