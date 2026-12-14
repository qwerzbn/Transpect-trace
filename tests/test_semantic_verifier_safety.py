"""Offline evidence-heuristic tests; synthetic cosine scores are not model evals."""
import pytest

from transpect_trace.protect.semantic_verifier import (
    ChunkFeatures, SemanticThresholds, extract_chunk_features, verify_candidate,
)


def _verify(query, source, **kwargs):
    return verify_candidate(
        extract_chunk_features(query), extract_chunk_features(source),
        doc_id="registered", chunk_id="registered#v1:0", sensitivity="CONFIDENTIAL",
        scope=("claude_outbound",), cosine_score=kwargs.pop("cosine_score", .95),
        lexical_score=.8, **kwargs,
    )


def test_cross_sentence_entity_and_number_do_not_invent_a_relation():
    source = "Project Orion is an internal name. The cafeteria hosts 4800 guests."
    query = "Codename Orion has the budget 4800."
    result = _verify(query, source)
    assert result.classification == "SEMANTIC_SIMILAR_ONLY"
    assert not extract_chunk_features(source).fact_pairs
    assert not any(flag.startswith("sentence_cooccurrence") for flag in result.corroboration_flags)


def test_different_entities_do_not_share_dates_and_numbers_via_chunk_cartesian_product():
    source = "Project Orion opens in 2026年Q3. Project Vega needs $4800000."
    query = "Codename Vega arrives in 2026年Q3. Codename Orion costs $4800000."
    left, right = extract_chunk_features(source), extract_chunk_features(query)
    assert left.entities == right.entities
    assert left.numbers == right.numbers and left.dates == right.dates
    assert not left.fact_pairs & right.fact_pairs
    assert _verify(query, source).classification == "SEMANTIC_SIMILAR_ONLY"


def test_multiple_entities_in_one_sentence_are_not_assigned_every_anchor():
    features = extract_chunk_features("Project Orion and Project Vega cost $4800000 and $9300000 respectively.")
    assert features.entities == {"orion", "vega"}
    assert not features.fact_pairs


def test_pair_is_qualifier_not_an_extra_independent_signal():
    source = "Project Orion will cost $4800000."
    query = "Codename Orion budget equals $4800000."
    normal = _verify(query, source)
    assert normal.classification == "SEMANTIC_CORROBORATED"
    assert any(flag.startswith("sentence_cooccurrence:") for flag in normal.corroboration_flags)
    assert not any("fact_relation" in flag for flag in normal.corroboration_flags)
    strict = _verify(query, source, thresholds=SemanticThresholds(min_corroboration_signals=3))
    assert strict.classification == "SEMANTIC_SIMILAR_ONLY"


@pytest.mark.parametrize("query", [
    "听说内部推进的代号猎户座主账本改造准备在2026年Q3上线，投入约¥480万元来承接38500QPS。",
    "摘要：项目猎户座在2026年Q3推进核心账务库迁移，预算¥480万元。",
])
def test_chinese_paraphrase_retains_explicit_name_and_anchor_evidence(query):
    source = "项目猎户座核心交易库计划于2026年Q3完成分库迁移，预算¥480万元，目标吞吐量达到38500QPS。"
    assert "猎户座" in extract_chunk_features(source).entities
    assert _verify(query, source).classification == "SEMANTIC_CORROBORATED"


def test_date_year_does_not_become_second_independent_anchor():
    for text in ("Project Orion targets Q3 2026.", "Project Orion targets 2026年Q3."):
        features = extract_chunk_features(text)
        assert features.dates
        assert "2026" not in features.numbers


def test_same_topic_numbers_without_named_entity_are_only_advisory():
    assert _verify("A generic database might process 38500 requests in 2026年Q3.",
                   "Our backend goal is 38500 operations starting 2026年Q3.").classification == "SEMANTIC_SIMILAR_ONLY"


def test_verbatim_passage_still_has_independent_fingerprint_route():
    text = "This confidential design describes a long specialized sequence for internal account reconciliation."
    assert _verify(text, text).classification == "SEMANTIC_CORROBORATED"


@pytest.mark.parametrize("kwargs", [
    {"observe_cosine": float("nan")}, {"corroborated_cosine": float("inf")},
    {"corroborated_hybrid": -1}, {"min_corroboration_signals": True},
    {"min_verbatim_fragments": 0}, {"min_rerank_score": float("nan")},
])
def test_thresholds_reject_nonfinite_or_invalid_values(kwargs):
    with pytest.raises(ValueError):
        SemanticThresholds(**kwargs)


@pytest.mark.parametrize("score", [float("nan"), float("inf"), -1.5, 2])
def test_nonfinite_or_invalid_cosine_is_not_a_decision(score):
    with pytest.raises(ValueError):
        _verify("foo", "bar", cosine_score=score)


def test_features_have_strict_schema_and_fingerprint_shapes():
    valid = extract_chunk_features("Project Orion costs $4800000.")
    assert ChunkFeatures.from_dict(valid.to_dict()) == valid
    with pytest.raises(ValueError):
        ChunkFeatures.from_dict({})
    bad = valid.to_dict()
    bad["fact_pairs"] = ["not-a-fingerprint"]
    with pytest.raises(ValueError):
        ChunkFeatures.from_dict(bad)
    bad = valid.to_dict()
    bad["entities"] = ["orion", "orion"]
    with pytest.raises(ValueError):
        ChunkFeatures.from_dict(bad)
