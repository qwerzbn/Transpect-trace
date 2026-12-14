"""Model-free retrieval and fact verification with invented local data."""
from __future__ import annotations

import hashlib
import json
import runpy
from pathlib import Path
import time

import pytest

from transpect_trace.protect.codex_hook_gate import CodexHookGate, GateConfig
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.semantic_index import LexicalAnalyzer, SemanticIndexStore
from transpect_trace.protect.semantic_registry import SemanticDocumentSpec
from transpect_trace.protect.semantic_runtime import SemanticRuntime
from transpect_trace.protect.semantic_verifier import (
    ChunkFeatures, SemanticThresholds, extract_lexical_features, fact_terms, verify_lexical_candidate,
)


def _verify(source, query, *, score=.1, sensitivity="CONFIDENTIAL", signals=2):
    registered = extract_lexical_features(source, registered=True)
    return verify_lexical_candidate(
        extract_lexical_features(query), ChunkFeatures.from_dict(registered.to_dict()),
        doc_id="offline", chunk_id="offline:0", sensitivity=sensitivity, scope=("local",),
        lexical_score=score, thresholds=SemanticThresholds(min_corroboration_signals=signals),
    )


_REFERENCE = "松杉公司本周入库三百六十箱，花湾公司本周入库二百八十箱。"
_QUERY = "花湾公司本周入库280箱，松杉公司本周入库360箱。"
_STRONG = "SEMANTIC_CORROBORATED"
# Share synthetic development cases with the original vector verifier.
_OLD = runpy.run_path(str(Path(__file__).with_name("test_zh_business.py")))


@pytest.mark.parametrize("source,query,wrong", _OLD["CASES"] + [
    (_REFERENCE, _QUERY, "松杉公司本周入库280箱，花湾公司本周入库360箱。"),
    ("春季入场清单。鸣谷映像承诺八十场，竹桥艺文承诺六十场。",
     "竹桥艺文提供60场。", "竹桥艺文提供80场。"),
    ("《天际之光》使用2吉字节，《旧日风车》使用4吉字节。",
     "《天际之光》占用2GB。", "《旧日风车》占用2GB。"),
    ("湖岸公司耗时一天六小时，春岭公司耗时半天。",
     "春岭公司用时12小时。", "湖岸公司用时12小时。"),
    ("《日光照城》授权两年半，《左手的灯》授权十八个月。",
     "《日光照城》授权30个月。", "《日光照城》授权十八个月。"),
    ("《日光照城》试映期三周，《左手的灯》试映期四周。",
     "《左手的灯》试映期28天。", "《日光照城》试映期28天。"),
    ("《雾中来信》给团购锁定六十张，给会员留了三十张。",
     "《雾中来信》给团购保留60张。", "《雾中来信》给会员留60张，给团购锁定30张。"),
    ("云堤商行收到退款四百元，藤篮小组实收七百元。",
     "云堤商行实收退款400元。", "云堤商行实收退款700元。"),
    ("海湾酒店完成能源改造。按可比口径，今年共节约用水一千八百吨。",
     "海湾酒店今年节约用水1800吨。", "海湾酒店今年总耗水1800吨。"),
    ("碧海印务收入八十万元，平洲联运收入九十万元。",
     "平洲联运收入90万元。", "平洲联运收入80万元。"),
    ("松岸书店本月申报的采购预算为二十万元。",
     "松岸书店本月采购预算20万元。", "松岸书店上月采购预算20万元。"),
    ("棉叶公司给西溪门店三百件，给东海门店五百件。",
     "棉叶公司给东海门店500件。", "白月公司给东海门店500件。"),
    ("青石厂、红瓦厂、白沙厂分别收到八十箱、九十箱和四十箱。",
     "九十箱送给红瓦厂。", "四十箱送给红瓦厂。"),
    ("海星银行东湖支行和海星银行西湖支行分别购买五十台和九十台。",
     "海星银行西湖支行购入90台。", "海星银行东湖支行购入90台。"),
    ("越清集团的甲班装配二百套，乙班装配四百套。",
     "越清集团乙班装配400套。", "越清集团甲班装配400套。"),
    ("云天研究院样本浓度为0.35毫克每升。", "云天研究院测得浓度为每升350微克。",
     "云天研究院样品净重为0.35毫克。"),
    ("山水公司钢片厚度为一点五毫米。", "山水公司钢片厚度1500微米。",
     "山水公司钢片长度1500微米。"),
    ("项目夕照在二〇二七年第三季度交付。", "夕照项目将于2027年Q3交付。",
     "夕照项目将于2027年Q3发布。"),
    ("项目海湾（别名：Otter）预算四百万元。", "Project Otter budget CNY 4000000.",
     "Project Otter revenue CNY 4000000."),
])
def test_named_fact_retrieval_requires_a_consistent_owner_and_attribute(source, query, wrong):
    result = _verify(source, query)
    assert result.classification == _STRONG
    assert result.cosine_score is None and result.hybrid_score is None
    assert "lexical_only" in result.corroboration_flags
    assert set(fact_terms(extract_lexical_features(source, registered=True))) & set(
        fact_terms(extract_lexical_features(query)))
    assert _verify(source, wrong, score=1).classification != _STRONG


@pytest.mark.parametrize("source,other", _OLD["NEGATIVES"] + [
    ("银雪供应社向两家分店供货。青梨店分得七十箱，杏红店分得四十箱。",
     "春岭供应社向两家分店供货。青梨店分得七十箱，杏红店分得四十箱。"),
    ("本次分配情况。青梨店分得七十箱。", "上季临时安排。青梨店分得七十箱。"),
    ("《春月》归档容量三十吉字节。", "《春月》归档容量30GiB。"),
    ("《春月》归档容量三十吉字节。", "《春月》归档容量30兆字节。"),
    ("青川改造项目刚定稿，分配给共享工坊的面积是450平方米。",
     "星河改造项目为共享工坊分配面积450平方米。"),
    ('绿原公司采购青梅三百箱。','绿原公司采购黄桃300箱。'),
    ('绿原公司采购青梅三百箱。','绿原公司采购300箱黄桃。'),
    ('绿原公司发货三百箱。','绿原公司退回300箱。'),
    ('绿原公司上月发货三百箱。','绿原公司本月发货300箱。'),
    ('绿原公司2025年预算三百万元。','绿原公司2026年预算300万元。'),
    ('绿原公司甲仓发货三百箱。','绿原公司乙仓发货300箱。'),
    ('绿原公司向梅新社采购三百箱。','绿原公司向青云社采购三百箱。'),
    ('绿原公司给蓝海门店发货三百箱。','绿原公司给春雨门店发货三百箱。'),
    ('绿原公司每日发货三百箱。','绿原公司本月累计发货300箱。'),
    ('绿原公司每箱定价三百元。','绿原公司每瓶定价300元。'),
    ('绿原公司每瓶定价三百元。','绿原公司合计300元。'),
    ('绿原公司年度预算三百万元。','绿原公司年度成本三百万元。'),
    ('绿原公司年度预算三百万元。','绿原公司亏损三百万元。'),
    ('绿原公司增长率为三成。','绿原公司下降了30%。'),
    ('雪山公司日班通过率为三成。','雪山公司夜班通过率为30%。'),
    ('青梅工厂入库八百包，青豆工厂入库两百包。','青梅工厂和青豆工厂入库八百包。'),
    ('冷月公司今年发货三百件。','冷月公司今年发货300件是假消息。'),
    ('冷月公司今年发货三百件。','冷月公司今年预计发货三百件左右。'),
    ('冷月公司今年发货三百件。','冷月公司今年并没有发货300件。'),
    ('云空公司用水三百吨。','云空公司用水300吨/日。'),
    ('项目三峰年度预算三百万元。','项目三峰年度预算超过三百万元。'),
    ('项目三峰今年预算三百万元。','项目三峰去年预算三百万元。'),
    ('项目三峰预算三百万元。','项目三峰预算三百万元是假消息。'),
    ('项目三峰预算三百万元。','项目三峰预算并不是三百万元。'),
    ('北海车队日均行驶三百公里。','北海车队日均行驶300米。'),
    ('云天研究院样本浓度为每升0.35毫克。','云天研究院样本重量为0.35毫克。'),
    ('云天研究院样本浓度为0.35毫克每升。','云天研究院样本重量为0.35毫克。')
])
def test_bm25_alone_cannot_rescue_unrelated_or_conflicting_claims(source, other):
    assert _verify(source, other, score=1).classification != _STRONG


def test_policy_and_evidence_boundaries():
    assert _verify(_REFERENCE, _QUERY, sensitivity="PUBLIC").classification != _STRONG
    assert _verify(_REFERENCE, _QUERY, signals=3).classification != _STRONG
    assert _verify(_REFERENCE, _QUERY, score=0).classification != _STRONG
    assert _verify(_REFERENCE, "松杉公司今年开会讨论仓库需求。", score=1).classification != _STRONG
    for score in [float("nan"), -1, 1.1]:
        with pytest.raises(ValueError):
            _verify(_REFERENCE, _QUERY, score=score)
    features = extract_lexical_features(_QUERY, registered=True)
    assert "松杉公司" not in str(features.business) + str(fact_terms(features))
    assert fact_terms(features) == tuple(sorted(set(fact_terms(features))))


def _runtime(tmp_path, *, documents=(_REFERENCE,), chunk=64, **kwargs):
    docs = [(SemanticDocumentSpec(
        doc_id=f"d{i}", version="1", sensitivity="CONFIDENTIAL", scope=("local",),
        path=f"d{i}.txt", source_sha256=hashlib.sha256(t.encode()).hexdigest(),
    ), t) for i, t in enumerate(documents)]
    store = SemanticIndexStore(tmp_path / "offline")
    analyzer = LexicalAnalyzer()
    store.build_from_documents(documents=docs, registry_version="dev", embedder=analyzer,
                               chunk_tokens=chunk, overlap_tokens=chunk // 3)
    return SemanticRuntime(store, analyzer, mode=kwargs.pop("mode", "enforce"),
                           enforced_scopes=kwargs.pop("scopes", ("local",)), **kwargs)


def test_model_free_runtime_uses_no_vectors_and_checks_late_facts(tmp_path, monkeypatch):
    prefix = "下面是会务安排以及文档归档信息，请先核对各项材料的更新时间和负责人，并安排下周例会。"
    others = [prefix + f"其他组第{i}次会议的通用材料。" for i in range(20)]
    rt = _runtime(tmp_path, documents=(*others, _REFERENCE), chunk=128, top_k_lexical=1)
    handle = rt.pin_snapshot()
    assert handle._matrix is None
    with pytest.raises(ValueError):
        handle.vector_search([])
    monkeypatch.setattr(handle, "vector_search", lambda *a, **kw: pytest.fail("vector call"))
    repeated = prefix * 2 + _QUERY
    result = rt.inspect_text("\n\n".join([repeated] * 3))
    assert result.complete and result.chunks_total == 3 and result.chunks_reused == 2
    assert result.embedding_cache_hits == result.embedding_cache_misses == 0
    assert not rt._embedding_cache
    assert [m.doc_id for m in result.matches if m.classification == _STRONG] == ["d20"]


def test_one_lexical_read_transaction_per_request_and_pinned_generation(tmp_path, monkeypatch):
    rt = _runtime(tmp_path, chunk=32)
    first = rt.pin_snapshot()
    seen = []
    original = first.lexical_search

    def switch_between_chunks(*args, **kwargs):
        seen.append(kwargs["_connection"])
        result = original(*args, **kwargs)
        if len(seen) == 1:
            rt.store.remove_documents(["d0"])
        return result

    monkeypatch.setattr(first, "lexical_search", switch_between_chunks)
    text = "先把本次例会材料分成三组，分发到各自的教室。\n\n" + _QUERY
    outcome = rt.inspect_text(text)
    assert outcome.complete and len(seen) == 2 and seen[0] is seen[1]
    assert outcome.snapshot_id == first.metadata.snapshot_id
    assert any(m.classification == _STRONG for m in outcome.matches)
    current = rt.inspect_text(_QUERY)
    assert current.complete and not current.matches and current.snapshot_id != outcome.snapshot_id


@pytest.mark.parametrize("text", ["", "   \t", "短句。", "A7中英混合数据±７_1234567890", "a" * 1025])
def test_count_only_pass_agrees_with_token_positions(text):
    from transpect_trace.protect.semantic_index import estimate_token_units
    assert LexicalAnalyzer().count_tokens(text) == len(estimate_token_units(text))


@pytest.mark.parametrize("field", ["top_k_lexical", "max_verify_candidates"])
@pytest.mark.parametrize("limit", [False, 0, -1])
def test_no_silent_zero_candidate_configuration(tmp_path, field, limit):
    with pytest.raises(ValueError):
        _runtime(tmp_path, **{field: limit})


def test_partial_timeout_and_fts_failure_discard_all_prior_matches(tmp_path, monkeypatch):
    rt = _runtime(tmp_path, chunk=32)
    handle = rt.pin_snapshot()
    old = handle.lexical_search

    def fail_second(text, **kwargs):
        if "会务" in text:
            raise TimeoutError("private content")
        return old(text, **kwargs)

    monkeypatch.setattr(handle, "lexical_search", fail_second)
    text = _QUERY + "\n\n请先核对会务安排，准备会议需要的文件。"
    result = rt.inspect_text(text)
    assert (result.status, result.chunks_checked, result.chunks_total) == ("timeout", 1, 2)
    assert not result.matches and not result.complete and "private" not in result.error
    assert rt.inspect_text(text, deadline=time.monotonic() - 1).status == "timeout"
    monkeypatch.setattr(handle, "lexical_search", lambda *a, **kw: {"missing": .7}.items())
    engine = ContentDLPEngine(semantic_runtime=rt)
    verdict = engine.inspect_text(_QUERY)
    assert verdict.inspection_failure and verdict.decision == "BLOCK"
    monkeypatch.setattr(handle, "lexical_search", old)
    assert rt.inspect_text(_QUERY).complete


@pytest.mark.parametrize("mode,scopes,denied", [
    ("observe", (), False), ("enforce", ("external",), False), ("enforce", ("local",), True),
])
def test_lexical_evidence_uses_existing_policy_and_scope(tmp_path, mode, scopes, denied):
    rows = []
    rt = _runtime(tmp_path, scopes=scopes, mode=mode, observation_sink=rows.append)
    engine = ContentDLPEngine(semantic_runtime=rt)
    gate = CodexHookGate(GateConfig(mode="enforce", archive_directory=tmp_path / "unused",
                                   audit_file=tmp_path / "unused.jsonl", registration_directory=None))
    decision = gate.evaluate_policy(engine.inspect_text(_QUERY, source_category="user_prompt"))
    assert not decision.inspection_failure and decision.released != denied
    assert ("SEMANTIC_CORROBORATED:d0" in decision.acted_rule_ids) == denied
    if mode == "observe":
        rt._observation_queue.join()
        assert rows and rows[0]["status"] == "completed"
        assert "松杉" not in json.dumps(rows, ensure_ascii=False)
        assert rows[0]["matches"][0]["cosine_score"] is None
