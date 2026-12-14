"""Synthetic tests of local fact binding. Scores here do not measure a model."""
from __future__ import annotations

import pytest

from transpect_trace.protect.semantic_verifier import (
    FEATURE_VERSION, ChunkFeatures, SemanticThresholds, extract_chunk_features, verify_candidate,
)


def _check(query, source, **options):
    source = extract_chunk_features(source) if isinstance(source, str) else source
    return verify_candidate(extract_chunk_features(query), source,
                            doc_id="local", chunk_id="local:0", scope=("example",),
                            sensitivity=options.pop("sensitivity", "CONFIDENTIAL"),
                            cosine_score=options.pop("cosine_score", .94),
                            lexical_score=options.pop("lexical_score", .82), **options)


@pytest.mark.parametrize("query,source", [
    ("柳岸项目拟于二〇二七年五月九日发布。", "项目柳岸在2027-05-09上线。"),
    ("项目柳岸在2027年第三季度交付。", "项目柳岸于Q3 2027交付。"),
    ("项目柳岸的预算为人民币380万元。", "柳岸项目资金3,800,000元。"),
    ("项目谷岸今年营收为980万美元。", "项目谷岸收入$9.8M。"),
    ("Project Windmill budget: CNY 120 million.", "项目北桥（别名：Windmill）预算人民币1.2亿元。"),
    ("Project Birch cost $1.25M.", "Project Sparrow (alias Birch) budget USD 1250000."),
    ("项目柳岸服务时延P95为85毫秒。", "项目柳岸的P95延迟为85ms。"),
])
def test_normalized_facts_require_shared_subject_and_attribute(query, source):
    result = _check(query, source)
    assert result.classification == "SEMANTIC_CORROBORATED"
    assert "bound_attributes:1" in result.corroboration_flags
    assert _check(query, source, cosine_score=.3, lexical_score=.1).classification == "NONE"
    assert _check(query, source, sensitivity="PUBLIC").classification != "SEMANTIC_CORROBORATED"
    assert _check(query, source, thresholds=SemanticThresholds(
        min_corroboration_signals=3)).classification == "SEMANTIC_SIMILAR_ONLY"


@pytest.mark.parametrize("query,source", [
    ("项目柳岸在2027年5月9日上线。", "项目谷岸在2027年5月9日上线。"),
    ("项目柳岸在2027年5月9日上线。", "项目柳岸在2027年5月9日交付。"),
    ("项目柳岸于2027年第二季度交付。", "项目柳岸于2027年3月交付。"),
    ("项目柳岸于2027年2月31日交付。", "项目柳岸于2027年2月28日交付。"),
    ("项目柳岸预算250万美元。", "项目柳岸预算250万元。"),
    ("项目柳岸收入300万元。", "项目柳岸预算300万元。"),
    ("项目柳岸预算300万元，收入500万元。", "项目柳岸预算500万元，收入300万元。"),
    ("项目柳岸时延P99为85毫秒。", "项目柳岸P95延迟为85ms。"),
    ("Project Birch budget USD 2M.", "Project Sparrow budget USD 2M."),
    ("Project Birch (alias Sparrow) budget $2M.", "Project Sparrow budget $2M."),
    ("Project Birch cost $2M.", "Project Sparrow budget $2M (alias Birch)."),
    ("Project Birch budget is not $2M.", "Project Birch budget $2M."),
    ("项目柳岸估值900万元，计划2027年3月上线。", "项目柳岸估值1900万元，计划2027年3月上线。"),
    ("项目柳岸和项目谷岸的预算380万元。", "项目谷岸的预算380万元。"),
    ("公开课程示例说明常见预算和营业收入的区别。", "项目雪松的预算为150万元。"),
])
def test_conflict_or_ambiguity_is_advisory_even_at_high_similarity(query, source):
    assert _check(query, source).classification == "SEMANTIC_SIMILAR_ONLY"


def test_copied_introduction_cannot_mask_contradictory_values():
    shared = "For the upcoming quarterly report document a planned infrastructure improvement. "
    result = _check(shared + "Project Ember budget $15M.", shared + "Project Ember budget $18M.")
    assert "attribute_conflict" in result.corroboration_flags
    assert result.classification == "SEMANTIC_SIMILAR_ONLY"


def test_new_feature_format_and_conservative_legacy_loading():
    source = "项目柳岸计划于2027年5月9日上线。"
    features = extract_chunk_features(source)
    serialized = features.to_dict()
    assert serialized["feature_version"] == FEATURE_VERSION == 3
    assert ChunkFeatures.from_dict(serialized) == features
    assert "柳岸" not in str(serialized["bound_facts"])
    for changed in ({"feature_version": 4}, {"feature_version": 2.0}, {"bound_facts": ["garbage"]}):
        with pytest.raises(ValueError):
            ChunkFeatures.from_dict({**serialized, **changed})
    old = {k: v for k, v in serialized.items() if k not in ("feature_version", "bound_facts", "business")}
    restored = ChunkFeatures.from_dict(old)
    assert restored.to_dict() == old
    result = _check("柳岸项目于2027-05-09发布。", restored)
    assert result.classification == "SEMANTIC_SIMILAR_ONLY"
    assert "legacy_features" in result.corroboration_flags
