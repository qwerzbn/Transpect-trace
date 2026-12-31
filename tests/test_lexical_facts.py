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


@pytest.mark.parametrize("prefix", ["", "请检查缓冲材料。\n\n", "花湾公司。\n\n"])
def test_unrelated_prefix_does_not_reassign_a_quantity_to_another_metric(prefix):
    source = "春山公司上月入库三百箱，出库二百箱。"
    for item in ("", "零食", "周转商品"):
        wrong = f"春山公司上月处理售后三百箱，{item}入库二百箱。"
        assert _verify(source, prefix + wrong, score=1).classification != _STRONG
    assert _verify(source, prefix + "春山公司上月入库300箱。").classification == _STRONG
    # An independent company can report another quantity in the same units.
    assert _verify(source, prefix + "春山公司收到300箱，花湾公司入库200箱。").classification == _STRONG


def test_unrelated_sentence_does_not_cancel_a_sensitive_receipt():
    source = "春山公司上月入库三百箱。"
    query = "春山公司收到300箱。花湾公司。周转商品入库200箱。"
    assert _verify(source, query).classification == _STRONG


_FEES = "摊位租金实收28000元，物料押金实收5600元。"
_MARKET = "月湾市集闭市后，" + _FEES


@pytest.mark.parametrize("prefix", ["", "简报正文。", "花湾公司。\n\n", "月湾市集本期无业务。", "夏日展会本期无业务，",
                                    "月湾市集本期无业务，"])
def test_event_fees_require_the_same_owner_even_when_both_amounts_match(prefix):
    assert _verify(_MARKET, prefix + "夏日展会本期" + _FEES, score=1).classification != _STRONG
    assert _verify(_MARKET, prefix + "月湾市集本期" + _FEES).classification == _STRONG
    assert _verify(_MARKET, prefix + "月湾市集闭市后，出纳核对了账目。摊位租金实收28000元。").classification == _STRONG
    assert _verify(_MARKET, prefix + "月湾市集本期物料押金实收28000元，摊位租金实收5600元。",
                   score=1).classification != _STRONG


@pytest.mark.parametrize("separator", ["", "。", "。\n\n", "\n", "本期核算了费用。"])
def test_fee_owner_can_be_an_adjacent_heading(separator):
    receipt = separator + _FEES
    assert _verify(_MARKET, "月湾市集" + receipt).classification == _STRONG
    assert _verify(_MARKET, "月湾市集。夏日展会" + receipt, score=1).classification != _STRONG


def test_fee_in_another_clause_does_not_change_the_owner_of_inventory():
    source = "月湾公司本期周转商品入库300箱。"
    query = "月湾公司。周转商品入库300箱，物料押金实收5600元。"
    assert _verify(source, query).classification == _STRONG


def test_fee_excerpt_without_a_heading_retains_registered_evidence():
    assert _verify(_MARKET, _FEES).classification == _STRONG
    assert _verify(_MARKET, "物料押金实收5600元。").classification == _STRONG
    assert _verify(_MARKET, "物料押金实收28000元。", score=1).classification != _STRONG


def test_a_shared_event_name_is_not_a_fee_category():
    source = "月湾市集本期" + _FEES
    assert _verify(source, "月湾市集本期物料押金实收5600元。").classification == _STRONG
    assert _verify(source, "月湾市集本期场地押金实收28000元。", score=1).classification != _STRONG


def test_an_explicit_period_or_subdivision_cannot_match_a_shorter_event_name():
    for prefix in ("月湾市集开市前，", "月湾市集东区本期"):
        assert _verify(_MARKET, prefix + _FEES, score=1).classification != _STRONG


def test_preexisting_index_still_identifies_fees_by_event_and_category():
    # The existing index stores the heading including the time of closing.
    from transpect_trace.protect.zh_business import digest

    saved = extract_lexical_features(_MARKET, registered=True).to_dict()
    saved["business"] = [
        f"f:{digest(owner + chr(0) + label)}:{digest('cny')}:unit:any:{digest(amount)}:{kind}"
        for owner, kind in (("月湾市集闭市后", "s"), ("peer", "l"))
        for label, amount in (("摊位租金", "28000"), ("物料押金", "5600"))
    ]
    candidate = ChunkFeatures.from_dict(saved)
    for text, sensitive in ((_MARKET, True), ("月湾市集本期物料押金实收5600元。", True),
                            ("夏日展会本期物料押金实收5600元。", False)):
        result = verify_lexical_candidate(
            extract_lexical_features(text), candidate, doc_id="event", chunk_id="event:0",
            sensitivity="CONFIDENTIAL", scope=("local",), lexical_score=1,
        )
        assert (result.classification == _STRONG) == sensitive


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


@pytest.mark.parametrize("source,query,wrong", [
    ("施工进度已确认。玉川基建完成840米，元江路桥完成320米。",
     "玉川基建本月有0.84公里路面验收完毕。", "元江路桥本月有840米路面验收完毕。"),
    ("本批留货记录。南湖木业承诺保留36立方米，松星木行承诺保留29立方米。",
     "南湖木业本季承诺保留36立方米。", "南湖木业本季承诺保留29立方米。"),
    ("核算本次风电上网电量。春山风场本期结算电量为52万千瓦时，柳湾风场为71万千瓦时。",
     "柳湾风场记七十一万度电，春山风场记五十二万度电。", "柳湾风场记52万度电。"),
    ("路段验收报告。松花步道为780米，望江径为560米。",
     "松花步道铺了0.78公里。", "松花步道铺了560米。"),
    ("项目完工时间已经记录。野竹地质馆借用了五周，星海博物馆借用了两周。",
     "本次巡展野竹地质馆实际借用展品35天。", "本次巡展星海博物馆实际借用展品35天。"),
    ("枫岭云盘上月处理的问题中，登录咨询有360次，文件恢复有240次。",
     "上个月枫岭云盘的登录咨询有360次。", "上个月枫岭云盘的文件恢复有360次。"),
    ("交接单上，南湖水产那批净重是3.6吨，净重1.8吨的归平谷渔贸。",
     "平谷渔贸昨晚卸下的鲜鱼净重1800千克。", "南湖水产昨晚卸下的鲜鱼净重1800千克。"),
    ("清风营地本月的车辆安排。晨雾款的成品宽度为30厘米，浅绿款的成品宽度为22厘米。",
     "清风营地浅绿色的宽度为220毫米。", "清风营地浅绿色的宽度为30厘米。"),
    ("秋苗苗圃养护手册。放在温控棚静置48小时，随后在缓冲间静置24小时。",
     "秋苗苗圃在温控棚里放两天。", "秋苗苗圃在温控棚里放一天。"),
    ("交易结算记录。新月电台渠道新客最终付费买课的占16%，南风电台付费比例为23%。",
     "新月电台试听后的买课转化率为百分之十六。", "新月电台试听后的注册转化率为16%。"),
    ("转写评估。白沙引擎的平均等待时间为1.2秒，青谷引擎为850毫秒。",
     "白沙引擎平均用1200毫秒显示首行文字。", "白沙引擎平均用1200毫秒处理全文。"),
    ("银杏市集闭市后，场地租金实收6300元，设备押金实收3700元。",
     "银杏市集这期设备押金收了0.37万元。", "香樟市集这期设备押金收了0.37万元。"),
])
def test_paraphrase_keeps_the_registered_party_measure_and_value(source, query, wrong):
    assert _verify(source, query).classification == _STRONG
    assert _verify(source, wrong, score=1).classification != _STRONG


@pytest.mark.parametrize("source,query,wrong", [
    ("上周听书渠道统计。景岚听书进来的新客有14%最终付费买课，帆桥电台渠道有6%付费。",
     "景岚听书上周买课转化率14%。", ["景岚听书本周买课转化率14%。", "景岚听书上周注册转化率14%。",
                              "上周买课转化率仍在核对，景岚听书的好评率14%。", "景岚听书上周买课转化率同比下降14%。"]),
    ("上周检索记录。首个结果中位耗时，松柏检索服务测得380毫秒，春晓检索服务测得620毫秒。",
     "松柏检索服务上周首个结果中位耗时0.38秒。",
     ["松柏检索服务上周首个结果平均耗时380毫秒。", "松柏检索服务本周首个结果中位耗时380毫秒。",
      "松柏检索服务上周首个结果中位耗时缩短了380毫秒。"]),
    ("浅海风场2025年结算电量为82万千瓦时，青崖风场2025年结算电量为91万千瓦时。",
     "浅海风场2025年结算电量为82万千瓦时。", ["浅海风场2026年结算电量为82万千瓦时。"]),
    ("本期并网记录。浅海风场本期结算电量为82万千瓦时，青崖风场本期结算电量为91万千瓦时。",
     "本期并网结算，浅海风场记八十二万度电。",
     ["本期站内自用电，浅海风场记八十二万度电。", "浅海风场与青崖风场合计记82万度电。"]),
    ("各门店的夏季押金退款准备金已经核定。松湾店留存4.2万元，丰木店留存5.6万元。",
     "松湾店夏季押金退款准备金4.2万元。", ["松湾店秋季押金退款准备金4.2万元。", "松湾店夏季实际退款4.2万元。"]),
    ("上周生产用电，松岭生产线消耗17400千瓦时，云杉生产线消耗26700千瓦时。",
     "松岭生产线上周生产用电量为1.74万度电。", ["云杉生产线上周消耗17400千瓦时。", "松岭生产线上周节省用电17400千瓦时。",
                                      "松岭生产线本周生产用电量为17400千瓦时。", "松岭生产线甲班上周生产用电量17400千瓦时。"]),
    ("暑期延时开放。秋叶阅览室额外开放21小时，清源阅览室额外开放17小时。",
     "秋叶阅览室暑假多开了1260分钟。", ["秋叶阅览室寒假多开了1260分钟。", "清源阅览室暑期额外开放21小时。",
                                    "秋叶阅览室暑假减少开放21小时。", "秋叶阅览室附楼暑假多开了21小时。"]),
    ("交接本已核对。昨夜湖畔中转仓发出的苹果净重3.2吨，花坞中转仓发出的苹果净重5.1吨。",
     "花坞中转仓昨晚发出苹果净重5100公斤。", ["花坞中转仓昨晚收到苹果净重5100公斤。", "花坞中转仓发出苹果毛重5100公斤。",
                                     "花坞中转仓发出玉米净重5100公斤。", "湖畔中转仓昨晚发出苹果净重5100公斤。"]),
])
def test_report_context_cannot_override_a_conflicting_claim(source, query, wrong):
    for negative in wrong:
        assert _verify(source, negative, score=1).classification != _STRONG, negative
    assert _verify(source, query).classification == _STRONG


@pytest.mark.parametrize("source,query,wrong", [
    ("交货复核。西川印务晚了19小时，浅溪彩印晚了26小时。",
     "浅溪彩印超过合同期限一天两小时。", "浅溪彩印提前26小时交货。"),
    ("录音抽查中，平湖客服的一次解决率为73%，墨林服务为57%。",
     "平湖客服一次解决率百分之七十三。", "平湖客服投诉率为73%。"),
    ("配料清单。雨露糕用了2700毫升，春桥酥用了3200毫升。",
     "春桥酥本批消耗糖浆3.2升。", "雨露糕本批消耗糖浆3200毫升。"),
    ("银叶工作室和江北工作室的回复已收到，前一家需要31席，后一家续租42席。",
     "江北工作室续租42个席位。", "银叶工作室续租42个席位。"),
    ("蓝沙影像项目发布进度。消除杂音的音频共计180分钟，校完字幕的音频共计90分钟。",
     "蓝沙影像项目的音频，去掉杂音的有3小时。", "蓝沙影像项目去掉杂音的有1.5小时。"),
    ("逐项核定。江北渡线假期累计运送旅客13500人次，南港渡线运送8100人次。",
     "南港渡线送了0.81万人次。", "南港渡线送了13500人次。"),
    ("雁峰温度计的低温复测已完成。冷启动到屏幕亮起平均耗时720毫秒，关机耗时290毫秒。",
     "雁峰温度计低温复测时冷启动亮屏平均耗时0.72秒。", "雁峰温度计低温复测时热启动亮屏平均耗时0.72秒。"),
])
def test_paraphrase_preserves_direction_order_and_scope(source, query, wrong):
    assert _verify(source, query).classification == _STRONG
    assert _verify(source, wrong, score=1).classification != _STRONG


def test_reference_requires_exactly_two_explicit_parties_and_two_unambiguous_amounts():
    query = "江北工作室续租42席。"
    alternate = "银叶工作室和江北工作室在讨论基础版和专业版，前者需要31席，后者续租42席。"
    assert _verify(query, alternate, score=1).classification != _STRONG
    for text in ("银叶工作室和江北工作室的回复，前一家需要31席。",
                 "银叶工作室和江北工作室的回复，前一家需要31席，后一家并没有续租42席。",
                 "银叶工作室和江北工作室和南港工作室的回复，前一家需要31席，后一家续租42席。"):
        assert _verify(text, query, score=1).classification != _STRONG


def test_device_measurement_cannot_inherit_an_unrelated_name():
    source = "雁峰温度计的低温复测已完成。冷启动到屏幕亮起平均耗时720毫秒，关机耗时290毫秒。"
    wrong = "雁峰温度计低温复测已完成。松月温度计冷启动亮屏平均耗时720毫秒。"
    assert _verify(source, wrong, score=1).classification != _STRONG


def test_rate_headings_only_apply_to_their_own_rows():
    source = "上周渠道数据。茗山电台渠道新客最终付费买课的占13%，秋石电台付费比例为17%。"
    for text in ("上周茗山电台渠道是13%，买课转化率另行统计。",
                 "上周买课转化率仍未公布，茗山电台渠道是13%。",
                 "上周买课转化率，茗山电台渠道同比下降13%。"):
        assert _verify(source, text, score=1).classification != _STRONG


@pytest.mark.parametrize("source,query,wrong", [
    ("雾湾档案馆通过验收6300页，西岭文史馆通过验收4700页。", "雾湾档案馆有6300页通过验收。",
     ["雾湾档案馆有6300页未通过验收。", "雾湾档案馆有6300页待验收。"]),
    ("这场雨里松湾花园收集了7.8立方米雨水，秋水花园收集了3.2立方米雨水。", "松湾花园收集雨水7800升。",
     ["秋水花园总消耗雨水3.2立方米。", "松湾花园收集雨水3200升。"]),
    ("春雨面馆每位顾客38元，三川面馆每位顾客49元。", "春雨面馆每位顾客38元。",
     ["春雨面馆每桌38元。", "春雨面馆总价38元。"]),
    ("车次清单。工作日早高峰，浦杉线的发车间隔为18分钟，梨叶线为12分钟。", "梨叶线每十二分钟发一班。",
     ["梨叶线周末晚高峰每十二分钟发一班。"]),
    ("岚林展务本轮预算已核定，搭建舞台获批16万元，租用音响获批6万元。", "岚林展务这次舞台搭建预算为16万元。",
     ["岚林展务舞台搭建收入为16万元。", "岚林展务舞台搭建预算为6万元。", "岚林展务展台搭建预算为16万元。"]),
    ("桐桥鲜配已确认，本批草莓中有3.1吨需要更换外箱，另有420公斤要退运。", "桐桥鲜配有3100公斤草莓待换箱。",
     ["桐桥鲜配有3100公斤苹果待换箱。", "桐桥鲜配有3100公斤草莓需要退运。", "桐桥鲜配有420公斤草莓待换箱。"]),
])
def test_rephrasing_needs_consistent_item_status_and_basis(source, query, wrong):
    for negative in wrong:
        assert _verify(source, negative, score=1).classification != _STRONG, negative
    assert _verify(source, query).classification == _STRONG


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
