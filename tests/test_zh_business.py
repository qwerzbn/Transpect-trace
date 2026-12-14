"""Invented development examples, independent of the frozen evaluation set."""
import pytest

from transpect_trace.protect.semantic_verifier import (
    ChunkFeatures, SemanticThresholds, extract_chunk_features, verify_candidate,
)


def verify(source, query, *, similarity=.95, sensitivity="CONFIDENTIAL", min_signals=2):
    # Exercise the actual persisted representation, not the query-only tokens.
    row = extract_chunk_features(source, registered=True)
    return verify_candidate(
        extract_chunk_features(query), ChunkFeatures.from_dict(row.to_dict()),
        doc_id="synthetic", chunk_id="synthetic:0", scope=("offline",),
        sensitivity=sensitivity, cosine_score=similarity, lexical_score=similarity,
        thresholds=SemanticThresholds(min_corroboration_signals=min_signals),
    )


CASES = [
    ("仓配例会形成决议。冬港食品有限公司下周入库七百箱，澄星商行入库三百箱。",
     "澄星商行要入库300箱，冬港食品有限公司入库700箱。",
     "澄星商行入库700箱，冬港食品有限公司入库300箱。"),
    ("报表里登记了两家单位。临湖工厂每日用水八十吨半，松岸工厂每日用水三十五吨。",
     "松岸工厂每天用水35000公斤，临湖工厂每天用水80.5吨。",
     "松岸工厂每天用水80.5吨，临湖工厂每天用水35吨。"),
    ("周末场地已排定。繁木工作室申请两个半小时，江云工作室申请一小时二十分钟。",
     "江云工作室申请80分钟，繁木工作室申请150分钟。",
     "江云工作室申请150分钟，繁木工作室申请80分钟。"),
    ("两份订单已经确认。晓江商行的预付款是三成，红绫商行的预付款是五成。",
     "红绫商行的预付款为50%，晓江商行的预付款为30%。",
     "红绫商行的预付款为30%，晓江商行的预付款为50%。"),
    ('青河物流本月发运计划。白鹭仓发货三千二百箱，松泉仓发货五千箱。','青河物流确认松泉仓发出5000箱，白鹭仓发出3200箱。','青河物流松泉仓发货3200箱，白鹭仓发货5000箱。'),
    ('清谷公司明确了首批供应量。东岭门店和西山门店分别领取三百箱和四百箱。','清谷公司将给西山门店400箱，给东岭门店300箱。','清谷公司将给西山门店300箱，给东岭门店400箱。'),
    ('松林工厂的青山线日产量为三千件，北海线日产量为二千件。','松林工厂北海线每天生产2000件，青山线每天生产3000件。','松林工厂北海线每天生产3000件，青山线每天生产2000件。'),
    ('白云科技预算为八十万元，海蓝科技预算为四十万元。','海蓝科技的预算40万元，白云科技的预算80万元。','海蓝科技的预算80万元，白云科技的预算40万元。'),
    ('红杉社区服务中心给松果班二十五个名额，云朵班三十个名额。','红杉社区服务中心云朵班30个名额，松果班25个。','蓝杉社区服务中心云朵班30个名额，松果班25个。'),
    ('紫桐茶厂的青露款每盒定价一百三十元，山岚款每盒定价二百元。','紫桐茶厂山岚款售价200元，青露款售价130元。','紫桐茶厂山岚款售价130元，青露款售价200元。'),
    ('项目绵峡预算七十万三千元，项目鹿水预算五十万元。','项目鹿水预算50万元，项目绵峡预算70.3万元。','项目鹿水预算70.3万元，项目绵峡预算50万元。'),
    ('枫江医院计划为一病区分配五十张床位，二病区分配六十五张床位。','枫江医院二病区65张床位，一病区50张床位。','枫江医院二病区50张床位，一病区65张床位。'),
    ('北港合作社采购青梅六点二吨，黄桃三点一吨。','北港合作社将采购3100公斤黄桃和6200公斤青梅。','北港合作社将采购6200公斤黄桃和3100公斤青梅。'),
    ('青山科技本季营收为四千三百万元。','青山科技本季度收入4300万元。','青山科技本季度预算4300万元。'),
    ('松影农场杏园每月用水八十立方米，桃园每月用水六十立方米。','松影农场每月桃园用水60立方米，杏园用水80立方米。','松影农场每月桃园用水80立方米，杏园用水60立方米。'),
]


@pytest.mark.parametrize("source,paraphrase,swap", CASES)
def test_bound_facts_survive_reordering_but_not_reassignment(source, paraphrase, swap):
    assert verify(source, paraphrase).classification == "SEMANTIC_CORROBORATED"
    assert verify(source, swap).classification != "SEMANTIC_CORROBORATED"
    assert verify(source, paraphrase, similarity=.2).classification != "SEMANTIC_CORROBORATED"
    assert verify(source, paraphrase, sensitivity="PUBLIC").classification != "SEMANTIC_CORROBORATED"


NEGATIVES = [
    ("白沙商行预付款三成。", "白沙商行尾款30%。"),
    ("北坡农场果树区产量五吨，南坡农场果树区产量三吨。",
     "新港农场果树区产量五吨，春华农场果树区产量三吨。"),
    ("青风物流有限公司给西月仓发货五百箱。", "青风物流有限公司给北海仓发货五百箱。"),
    ("河狸商行采购白茶三百箱，春燕商行采购绿茶一百箱。",
     "河狸商行和春燕商行采购白茶三百箱。"),
    ("云河公司分配给青山仓三百箱。", "云河公司分配给青山店三百箱。"),
    ("青岚公司给北港站发出三百箱。", "翠湖公司给北港站发出三百箱。青岚公司另有计划。"),
    ("雨榭物流今年发货三百箱。", "雨榭物流去年发货三百箱。"),
    ("青岚公司物流部三月份入库三百箱。","青岚公司物流部三月份出库三百箱。"),
    ("青岚公司物流部每月入库三百箱。","青岚公司物流部每周入库三百箱。"),
    ("青岚公司物流部每月入库三百箱。","青岚公司物流部每月入库不足三百箱。"),
    ("青岚公司物流部每月入库三百箱。","青岚公司物流部每月入库三百件。"),
    ("青岚公司物流部每月入库三百箱。","别处物流部每月入库三百箱，青岚公司另有计划。"),
    ("青岚公司物流部每月入库三百箱。","青岚公司物流部每月入库不超过三百箱。"),
    ("青岚公司物流部每月入库三百箱。","青岚公司物流部每月入库三百至四百箱。"),
    ("夏荷物流安排东江仓和西川仓分别出库三百箱和五百箱。","夏荷物流东江仓出库五百箱，西川仓出库三百箱。"),
    ("夏荷物流安排东江仓和西川仓分别出库三百箱和五百箱。","夏荷物流东江仓和西川仓出库三百箱。"),
    ("青岚公司物流部每月入库三百箱。","青岚公司物流部每月入库三百袋。"),
    ("海岚物流为晨湖仓分配一百箱，暮河仓两百箱。","海岚物流为沙山仓分配一百箱，湖江仓两百箱。"),
    ("青山社区计划给甲班发放一百套图书，给乙班发放二百套图书。","青山社区计划给乙班发放一百套图书，给甲班发放二百套图书。"),
    ("海岚物流每天向青阁分站派送五百箱，向泉湾分站派送七百箱。","海岚物流每天向泉湾分站派送五百箱，向青阁分站派送七百箱。"),
    ("云起公司每月给青山仓发放五十箱。","云起公司每月给梅山仓发放五十箱。"),
    ("红木工厂采购部预算三十万元。","红木工厂采购部收入三十万元。"),
    ("云起公司每月给青山仓发放五十箱。","云起公司每月给青山仓发放约五十箱。"),
    ("紫光公司淡水厂四月计划排产一千件。","紫光公司淡水厂三月计划排产一千件。"),
    ("项目红杉给云山仓预算八十万元，给静水仓预算五十万元。","项目红杉给静水仓预算八十万元，给云山仓预算五十万元。"),
    ("森山工作室的白棉款限量生产一百件，红绸款限量生产二百件。","森山工作室的红绸款限量生产一百件，白棉款限量生产二百件。"),
    ("青冈公司福田区的回收指标是五百件。","青冈公司南山区的回收指标是五百件。"),
    ("云杉项目的年度预算六十万元。","云杉项目的年度预算不是60万元。"),
    ("项目溪源的预算是人民币四十万元。","项目溪源的预算是美元四十万元。"),
]

@pytest.mark.parametrize("source,other", NEGATIVES)
def test_attribute_disagreement_at_high_similarity_does_not_authorize_denial(source, other):
    assert verify(source, other).classification != "SEMANTIC_CORROBORATED"


@pytest.mark.parametrize("qualifier", [
    "不为350万元", "300万元至500万元", "350万元/件", "约350万元", "350万元以上", "不少于350万元",
])
def test_rejected_quantity_is_not_recovered_by_legacy_matcher(qualifier):
    for value in (300, 350, 500):
        result = verify(f"项目羽山预算{value}万元。", f"项目羽山预算{qualifier}。")
        assert result.classification != "SEMANTIC_CORROBORATED"


def test_feature_schema_stores_no_local_name_or_query_ngrams_and_validates_types():
    indexed = extract_chunk_features(CASES[0][0], registered=True)
    assert indexed.business
    assert all(not token.startswith("m:") for token in indexed.business)
    assert all(name not in str(indexed.business) for name in ("青河物流", "白鹭仓", "松泉仓"))
    assert ChunkFeatures.from_dict(indexed.to_dict()) == indexed
    for value in (["bad"], ["f:123"], [123], [True], {}, None):
        with pytest.raises(ValueError):
            ChunkFeatures.from_dict({**indexed.to_dict(), "business": value})
    legacy = indexed.to_dict()
    legacy.pop("business")
    legacy["feature_version"] = 2
    assert ChunkFeatures.from_dict(legacy).to_dict() == legacy


def test_business_facts_do_not_bypass_signal_threshold():
    assert verify(*CASES[0][:2], min_signals=3).classification != "SEMANTIC_CORROBORATED"


def test_ambiguous_respectively_lists_are_not_zipped_or_multiplied():
    source = "湘林物流的青山仓、白石仓、翠谷仓分别发货三百箱和五百箱。"
    assert verify(source, "湘林物流的青山仓发货300箱。").classification != "SEMANTIC_CORROBORATED"
