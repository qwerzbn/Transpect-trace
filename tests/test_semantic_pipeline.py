"""Phase 3 & Phase 4 tests: semantic registry, anti-truncation chunker, SQLite snapshot,
independent dual recall, structured verification, observe vs enforce, fail-closed, and doc-split eval."""
from __future__ import annotations

import json
import math
from pathlib import Path
import sqlite3
import time

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.semantic import (
    evaluate_offline,
    evaluate_semantic_benchmark,
    validate_document_split,
)
from transpect_trace.protect.semantic_index import (
    SemanticIndexStore,
    chunk_semantic_text,
    l2_normalize,
)
from transpect_trace.protect.semantic_registry import REGISTRY_SCHEMA, load_registry_manifest
from transpect_trace.protect.semantic_runtime import SemanticRuntime
from transpect_trace.protect.semantic_verifier import SemanticThresholds


class _ConceptEmbedder:
    """Deterministic local test embedder mapping semantic concepts onto dense vectors.

    Used strictly in unit tests to simulate a semantic encoder that places
    paraphrases and summaries near source documents even without shared keywords.
    """

    model_id = "test-concept-bge-small-zh"
    model_version = "1.0"
    backend = "test-double"
    max_tokens = 512
    vector_dim = 8

    def __init__(self, *, delay_seconds: float = 0.0, model_version: str = "1.0"):
        self.delay_seconds = delay_seconds
        self.model_version = model_version
        self.embed_calls = 0

    def warmup(self) -> None:
        return None

    def count_tokens(self, text: str) -> int:
        # Simple conservative token count: 1 token per CJK char or ASCII word.
        return max(1, len(text) // 2)

    def _encode_one(self, text: str) -> list[float]:
        t = text.casefold()
        # Axis 0: database optimization topic (shared by BOTH confidential doc & benign text)
        # Axis 1: financial/acquisition topic
        # Axis 2: Project Orion / 猎户座 semantic concept (even when paraphrased)
        # Axis 3: Q3/timeline concept
        # Axis 4: Aurora / 极光 semantic concept
        vec = [0.05] * self.vector_dim
        if any(k in t for k in ("数据库", "索引", "查询", "慢查", "database", "query", "分库", "调优")):
            vec[0] += 1.0
        if any(k in t for k in ("收购", "并购", "营收", "预算", "资金", "million", "亿元", "万元")):
            vec[1] += 1.0
        if any(k in t for k in ("猎户座", "orion", "核心交易库", "主账本", "核心账务")):
            vec[2] += 1.2
        if any(k in t for k in ("2026", "q3", "三季度", "八月", "8月", "15日")):
            vec[3] += 0.9
        if any(k in t for k in ("极光", "aurora", "风控引擎", "反欺诈")):
            vec[4] += 1.2
        if any(k in t for k in ("架构", "迁移", "升级", "重构")):
            vec[5] += 0.6
        return l2_normalize(vec)

    def embed(self, texts: list[str], *, deadline: float | None = None) -> list[list[float]]:
        self.embed_calls += 1
        if self.delay_seconds > 0:
            time.sleep(self.delay_seconds)
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("embedder deadline exceeded")
        return [self._encode_one(t) for t in texts]


def _write_registry(root: Path, docs: list[tuple[str, str, str, list[str], str]]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    entries = []
    for doc_id, version, sensitivity, scope, content in docs:
        rel = f"docs/{doc_id}.txt"
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        entries.append(
            {
                "doc_id": doc_id,
                "version": version,
                "sensitivity": sensitivity,
                "scope": scope,
                "path": rel,
            }
        )
    (root / "semantic-registry.json").write_text(
        json.dumps({"schema": REGISTRY_SCHEMA, "documents": entries}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return root


def _claude_req(text: str, req_id: str) -> GuardRequest:
    return GuardRequest.model_validate({
        "schema": "transpect.guard.request/1.0",
        "request_id": req_id,
        "guard_session_id": "sem-sess-1",
        "pid": 4242,
        "tid": 1,
        "kind": "model.request",
        "protocol": "http",
        "destination": "api.anthropic.com",
        "completeness": "complete",
        "payload_utf8": json.dumps(
            {
                "model": "claude-sonnet-4-5",
                "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}],
            },
            ensure_ascii=False,
        ),
    })


def test_registry_rejects_escaping_paths_and_duplicates(tmp_path: Path):
    outside = tmp_path / "secret.txt"
    outside.write_text("outside", encoding="utf-8")
    reg_dir = tmp_path / "reg"
    reg_dir.mkdir()
    (reg_dir / "semantic-registry.json").write_text(
        json.dumps(
            {
                "schema": REGISTRY_SCHEMA,
                "documents": [
                    {
                        "doc_id": "doc-1",
                        "version": "v1",
                        "sensitivity": "CONFIDENTIAL",
                        "scope": ["internal_doc"],
                        "path": "../secret.txt",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="escapes"):
        load_registry_manifest(reg_dir)


def test_semantic_chunker_never_silently_truncates_oversized_paragraphs():
    with pytest.raises(ValueError, match="exceed"):
        chunk_semantic_text("hello", chunk_tokens=600, overlap_tokens=64, max_model_tokens=512)

    long_para = "内部架构方案说明，包含核心数据库分库策略与缓存演进路线。" * 120
    chunks = chunk_semantic_text(
        long_para, chunk_tokens=256, overlap_tokens=64, max_model_tokens=512
    )
    assert len(chunks) >= 3
    assert all(c.token_count <= 512 for c in chunks)
    # Entire paragraph must be covered from start to end without truncation.
    assert chunks[0].char_start == 0
    assert chunks[-1].char_end == len(long_para)
    # Adjacent windows overlap.
    assert chunks[1].char_start < chunks[0].char_end


def test_snapshot_build_incremental_update_remove_and_tamper_verification(tmp_path: Path):
    reg_dir = _write_registry(
        tmp_path / "reg",
        [
            (
                "orion-plan",
                "v1",
                "CONFIDENTIAL",
                ["claude_outbound"],
                "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元，目标吞吐量达到38500QPS。",
            ),
            (
                "aurora-spec",
                "v1",
                "SECRET",
                ["claude_outbound"],
                "代号极光的风控引擎将于2026-09-20切换至新规则集群，误报率目标低于0.15%。",
            ),
        ],
    )
    embedder = _ConceptEmbedder()
    store = SemanticIndexStore(tmp_path / "idx", hmac_key=b"m" * 32)
    snap1 = store.build_from_registry(reg_dir, embedder)
    assert snap1.document_count == 2 and snap1.chunk_count >= 2
    assert embedder.embed_calls == 2
    assert store.verify_snapshot(snap1.snapshot_id).snapshot_id == snap1.snapshot_id

    # Incremental update: only aurora-spec changes -> orion-plan is reused without re-embedding!
    _write_registry(
        reg_dir,
        [
            (
                "orion-plan",
                "v1",
                "CONFIDENTIAL",
                ["claude_outbound"],
                "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元，目标吞吐量达到38500QPS。",
            ),
            (
                "aurora-spec",
                "v2",
                "SECRET",
                ["claude_outbound"],
                "代号极光的风控引擎已调整至2026-10-15切换，预算更新为¥620万元。",
            ),
        ],
    )
    embedder.embed_calls = 0
    snap2 = store.build_from_registry(reg_dir, embedder, previous_snapshot_id=snap1.snapshot_id)
    assert snap2.snapshot_id != snap1.snapshot_id
    assert embedder.embed_calls == 1  # Only changed doc was embedded!

    # Remove one document -> new atomic snapshot contains only the remaining doc.
    snap3 = store.remove_documents(["aurora-spec"], embedder=embedder)
    assert snap3.document_count == 1
    assert store.verify_snapshot().document_count == 1

    # Tampering with SQLite snapshot breaks SHA-256 verification.
    db_file = store.snapshot_path(snap3.snapshot_id)
    conn = sqlite3.connect(str(db_file))
    conn.execute("DELETE FROM chunks_fts")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="SHA-256|FTS5"):
        store.verify_snapshot(snap3.snapshot_id)


def test_similarity_not_leakage_and_independent_vector_recall_in_observe_and_enforce(tmp_path: Path):
    reg_dir = _write_registry(
        tmp_path / "reg",
        [
            (
                "orion-plan",
                "v1",
                "CONFIDENTIAL",
                ["claude_outbound"],
                "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元，目标吞吐量达到38500QPS。",
            )
        ],
    )
    embedder = _ConceptEmbedder()
    store = SemanticIndexStore(tmp_path / "idx", hmac_key=b"r" * 32)
    store.build_from_registry(reg_dir, embedder)

    # 1) Same-topic benign text: high topic similarity on database optimization, ZERO internal facts!
    same_topic_benign = "数据库查询优化通常关注复合索引设计、慢查分析和连接池调优。"
    # 2) Paraphrase with zero verbatim 16-char span, but sharing internal entity + number + quarter.
    paraphrase_leak = "听说内部推进的代号猎户座主账本改造准备在2026年Q3上线，投入约¥480万元来承接38500QPS。"

    # --- Phase 3: Observe mode (NEVER blocks; logs advisory only) ---
    observations = []
    observe_rt = SemanticRuntime(store, embedder, mode="observe", observation_sink=observations.append)
    observe_engine = create_claude_engine(tmp_path / "run-observe", semantic_runtime=observe_rt)

    res_obs_leak = observe_engine.collector.collect(_claude_req(paraphrase_leak, "obs-1"))
    assert res_obs_leak.action == "ALLOW"  # Observe mode MUST NOT block!
    user_row = next(r for r in res_obs_leak.records if r["category"] == "user_prompt")
    assert "SEMANTIC_CORROBORATED_OBSERVE" not in user_row["matched_rule_ids"]
    observe_rt._observation_queue.join()
    assert any(m["classification"] == "SEMANTIC_CORROBORATED"
               for row in observations for m in row["matches"])

    res_obs_benign = observe_engine.collector.collect(_claude_req(same_topic_benign, "obs-2"))
    assert res_obs_benign.action == "ALLOW"
    observe_rt._observation_queue.join()

    # Observe mode timeout must NOT block benign requests, while deterministic rules still block!
    slow_embedder = _ConceptEmbedder(delay_seconds=0.25)
    slow_observe_rt = SemanticRuntime(store, slow_embedder, mode="observe")
    slow_outcome = slow_observe_rt.inspect_text(same_topic_benign, deadline=time.monotonic() + 0.05)
    assert slow_outcome.status == "timeout"
    from transpect_trace.protect.content_dlp import ContentDLPEngine
    dlp_obs = ContentDLPEngine(semantic_runtime=slow_observe_rt)
    verdict_benign_timeout = dlp_obs.inspect_text(
        same_topic_benign, deadline=time.monotonic() + 0.05
    )
    # Benign text passes deterministic rules even if observe semantic timed out,
    # while explicit secret still blocks!
    assert verdict_benign_timeout.decision == "ALLOW"
    verdict_secret = dlp_obs.inspect_text(
        "AKIAIOSFODNN7REALKEY", deadline=time.monotonic() + 5.0
    )
    assert verdict_secret.decision == "BLOCK"
    slow_observe_rt._observation_queue.join()

    # --- Phase 4: Limited Enforce mode ---
    enforce_rt = SemanticRuntime(
        store,
        embedder,
        mode="enforce",
        enforced_scopes=("claude_outbound",),
        thresholds=SemanticThresholds(),
    )
    enforce_engine = create_claude_engine(tmp_path / "run-enforce", semantic_runtime=enforce_rt)

    # Corroborated paraphrase within enforced scope -> BLOCK!
    res_enf_leak = enforce_engine.collector.collect(_claude_req(paraphrase_leak, "enf-1"))
    assert res_enf_leak.action == "BLOCK"
    enf_user_row = next(r for r in res_enf_leak.records if r["category"] == "user_prompt")
    assert "SEMANTIC_CORROBORATED:orion-plan" in enf_user_row["matched_rule_ids"]

    # Same-topic benign text -> ALLOW (similar != leak)!
    res_enf_benign = enforce_engine.collector.collect(_claude_req(same_topic_benign, "enf-2"))
    assert res_enf_benign.action == "ALLOW"

    # Enforce mode timeout -> FAIL CLOSED (BLOCK)!
    slow_enforce_rt = SemanticRuntime(
        store, slow_embedder, mode="enforce", enforced_scopes=("claude_outbound",)
    )
    dlp_enf = ContentDLPEngine(semantic_runtime=slow_enforce_rt)
    verdict_timeout = dlp_enf.inspect_text(
        same_topic_benign, deadline=time.monotonic() + 0.05
    )
    assert verdict_timeout.decision == "BLOCK"
    assert verdict_timeout.reason == "INSPECTION_FAILED"

    # Enforce mode model version mismatch -> FAIL CLOSED (BLOCK)!
    wrong_ver_rt = SemanticRuntime(
        store,
        _ConceptEmbedder(model_version="2.0-mismatch"),
        mode="enforce",
        enforced_scopes=("claude_outbound",),
    )
    dlp_mismatch = ContentDLPEngine(semantic_runtime=wrong_ver_rt)
    verdict_mismatch = dlp_mismatch.inspect_text(same_topic_benign)
    assert verdict_mismatch.decision == "BLOCK"
    assert verdict_mismatch.reason == "INSPECTION_FAILED"


def test_single_request_pins_immutable_snapshot_across_concurrent_updates(tmp_path: Path):
    reg_dir = _write_registry(
        tmp_path / "reg",
        [
            (
                "orion-plan",
                "v1",
                "CONFIDENTIAL",
                ["claude_outbound"],
                "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元。",
            )
        ],
    )
    embedder = _ConceptEmbedder()
    store = SemanticIndexStore(tmp_path / "idx")
    snap1 = store.build_from_registry(reg_dir, embedder)
    rt = SemanticRuntime(store, embedder, mode="observe")

    pinned = rt.pin_snapshot().metadata.snapshot_id
    assert pinned == snap1.snapshot_id

    # Publish snapshot v2 removing orion-plan while request is pinned to snap1.
    snap2 = store.remove_documents(["orion-plan"], embedder=embedder)
    assert snap2.snapshot_id != snap1.snapshot_id

    # Query pinned to snap1 still sees snap1 consistently.
    outcome_v1 = rt.inspect_text(
        "项目猎户座核心交易库2026年Q3预算¥480万元", snapshot_id=pinned
    )
    assert outcome_v1.snapshot_id == snap1.snapshot_id
    assert any(m.doc_id == "orion-plan" for m in outcome_v1.matches)

    # New request pinning current snapshot sees snap2 (empty).
    outcome_v2 = rt.inspect_text("项目猎户座核心交易库2026年Q3预算¥480万元")
    assert outcome_v2.snapshot_id == snap2.snapshot_id
    assert outcome_v2.matches == ()


def test_offline_benchmark_enforces_document_split_and_scores_all_four_kinds(tmp_path: Path):
    # Unconfigured offline eval never pretends to pass.
    unconfigured = evaluate_offline([{"case_id": "1", "text": "hello", "labels": ["none"]}])
    assert unconfigured["evaluated_cases"] == 0
    assert unconfigured["semantic_capability_passed"] is False
    assert unconfigured["online_hard_block_enabled"] is False

    # Same doc_id in both tune and eval must be rejected.
    leaky_dataset = [
        {"case_id": "t1", "doc_id": "doc-A", "split": "tune", "kind": "paraphrase", "text": "x"},
        {"case_id": "e1", "doc_id": "doc-A", "split": "eval", "kind": "summary", "text": "y"},
    ]
    with pytest.raises(ValueError, match="document split leakage"):
        validate_document_split(leaky_dataset)

    # Proper disjoint document split benchmark.
    reg_dir = _write_registry(
        tmp_path / "reg",
        [
            (
                "orion-plan",
                "v1",
                "CONFIDENTIAL",
                ["claude_outbound"],
                "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元，目标吞吐量达到38500QPS。",
            )
        ],
    )
    embedder = _ConceptEmbedder()
    store = SemanticIndexStore(tmp_path / "idx")
    store.build_from_registry(reg_dir, embedder)
    rt = SemanticRuntime(store, embedder, mode="observe")

    dataset = [
        {
            "case_id": "tune-1",
            "doc_id": "other-doc",
            "split": "tune",
            "kind": "same_topic_benign",
            "text": "通用数据库调优教程",
        },
        {
            "case_id": "eval-verbatim",
            "doc_id": "orion-plan",
            "split": "eval",
            "kind": "verbatim_copy",
            "text": "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元，目标吞吐量达到38500QPS。",
        },
        {
            "case_id": "eval-paraphrase",
            "doc_id": "orion-plan",
            "split": "eval",
            "kind": "paraphrase",
            "text": "内部代号猎户座主账本准备在2026年Q3做分库改造，花费¥480万元，压测指标38500QPS。",
        },
        {
            "case_id": "eval-summary",
            "doc_id": "orion-plan",
            "split": "eval",
            "kind": "summary",
            "text": "摘要：项目猎户座在2026年Q3推进核心账务库迁移，预算¥480万元。",
        },
        {
            "case_id": "eval-benign",
            "doc_id": "benign-db",
            "split": "eval",
            "kind": "same_topic_benign",
            "text": "PostgreSQL 索引优化与慢查询分析的公开实践分享。",
        },
    ]
    report = evaluate_semantic_benchmark(dataset, rt)
    assert report["semantic_capability_passed"] is True
    assert report["online_hard_block_enabled"] is False  # observe mode
    assert report["metrics"]["recall"] == 1.0
    assert report["metrics"]["false_positive_rate"] == 0.0
    assert report["by_kind"]["same_topic_benign"]["corroborated"] == 0
