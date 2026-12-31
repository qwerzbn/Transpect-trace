"""Standalone synthetic inputs. This parser has no model/index dependency."""
from decimal import localcontext

import pytest

from transpect_trace.protect.zh_quantity import iter_quantities, normalize_number


@pytest.mark.parametrize("source,expected", [
    ("十五", "15"), ("两百零四", "204"), ("三千零七十六", "3076"),
    ("四万零三", "40003"), ("三千零六万零五百二十", "30060520"),
    ("一亿三千六百二十万零三", "136200003"), ("一万亿", "1000000000000"),
    ("壹佰贰拾叁萬肆仟伍佰陆拾柒", "1234567"), ("九點零五", "9.05"),
    ("三点零七五亿", "307500000"), ("十二点六万", "126000"),
    ("零点零五零", "0.05"), ("三万零五点四", "30005.4"),
    ("１２，３４５．５００", "12345.5"), ("6万5千", "65000"), ("3.2百万", "3200000"),
    ("12亿3500万", "1235000000"), ("10.0100", "10.01"), ("0.00", "0"),
])
def test_exact_numerals(source, expected):
    assert normalize_number(source) == expected


@pytest.mark.parametrize("source", [
    "", "  ", "十十", "百百", "十万一万", "千万零", "三四百", "一两千", "一千二",
    "两万四", "八百零", "一百百", "百零七", "零三", "1.2.3", "9..9", "6,34", "1,00,000",
    "3e5", "005", "3四", "-15", "+20", "一万亿亿", pytest.param("1" * 5000, id="long"), "3.123456789012345",
])
def test_ambiguous_or_invalid_number_has_no_numeric_value(source):
    assert normalize_number(source) is None


def _values(text):
    return [(q.unit, q.value) for q in iter_quantities(text)]


@pytest.mark.parametrize("forms,unit,number", [
    (("人民币四万八千元", "四点八万元", "48000元", "４．８ 万元", "￥48,000", "CNY 48000"), "cny", "48000"),
    (("四点六万美元", "USD 46,000", "$46000"), "usd", "46000"),
    (("增长百分之二点三", "增幅2.30%", "增长千分之二十三", "万分之二百三十"), "%", "2.3"),
    (("十二名学员", "12人", "十二位职员"), "人", "12"),
    (("六十五本", "65册"), "册", "65"),
    (("九吨", "9,000公斤", "九千千克", "九百万克", "9000 kg"), "kg", "9000"),
    (("十五市斤", "7.5千克", "七千五百克"), "kg", "7.5"),
    (("零点四五米", "45 公分", "450mm", "四十五厘米"), "m", "0.45"),
    (("十五公顷", "0.15平方公里", "150000平方米", "15万m²"), "m2", "150000"),
    (("六百毫升", "0.6L", "0.0006立方米"), "L", "0.6"),
    (("三千瓦时", "3度电", "3000Wh"), "kWh", "3"),
    (("一小时", "六十分钟", "3600秒"), "ms", "3600000"),
    (("一百五十毫秒", "0.15 秒", "150ms"), "ms", "150"),
])
def test_equivalents_and_offsets(forms, unit, number):
    for form in forms:
        text = f"🌾青莲：{form}。"
        q, = iter_quantities(text)
        assert (q.unit, q.value) == (unit, number)
        assert q.raw == text[q.start:q.end]
        assert q.raw in form


def test_unit_boundaries_and_repeating_context():
    text = "甲厂每月装一千六百箱，乙厂每月装2.3万箱。从业18人，月客流1,200人次。"
    assert _values(text) == [("箱", "1600"), ("箱", "23000"), ("人", "18"), ("人次", "1200")]
    assert _values("分配10万元、10万美元，增幅10%或提升10个百分点") == [
        ("cny", "100000"), ("usd", "100000"), ("%", "10"), ("pp", "10"),
    ]


@pytest.mark.parametrize("rate,value", [
    ("百分之九", "9"), ("百分之六点五", "6.5"), ("千分之二十五", "2.5"), ("万分之五十", "0.5"),
])
def test_lexical_share_preserves_rate_and_leaves_metric_outside_span(rate, value):
    for gap in ("", " "):
        text = f"甲方按{rate}{gap}分成。"
        quantity, = iter_quantities(text, lexical=True)
        assert (quantity.unit, quantity.value) == ("%", value)
        assert quantity.raw == text[quantity.start:quantity.end] == rate
        assert text[quantity.end:].lstrip() == "分成。"
        assert not _values(text)


def test_lexical_share_keeps_currency_and_inexact_quantities_distinct():
    for text in ("按百分之九分钱", "按百分之九角", "约百分之九分成", "不超过百分之九分成", "百分之九%分成"):
        assert not list(iter_quantities(text, lexical=True))
    money, rate = iter_quantities("每笔人民币九分，另按9%分成。", lexical=True)
    assert (money.unit, money.value) == ("cny", "0.09")
    assert (rate.unit, rate.value) == ("%", "9")


def test_decimal_context_cannot_round_an_identifier_or_quantity():
    with localcontext() as ctx:
        ctx.prec = 3
        assert _values("预算人民币4321.6789万元，容量1234.005毫升") == [
            ("cny", "43216789"), ("L", "1.234005"),
        ]


@pytest.mark.parametrize("text", [
    "不是一百台", "未达到20件", "不超过五百元", "至少两台", "低于¥30万", "约为九十位",
    "百分之十左右", "大约十二件", "十多箱", "负三十元", "-3套", "三百余人",
    "第一批材料", "编号为35台", "订单号:214件", "型号A350台", "版本v3.2.1件",
    "1.2.3台", "二十至三十吨", "10吨至15吨", "15台到18台", "5件-8件", "12~34场",
    "2027年12月24日", "9:15:12秒", "七月六日上午九点十分", "2025-03-21", "5时8分15秒",
    "人民币一百美元", "$3万元", "百分之十%", "30microsoft", "零件统一处理",
    "三分之一吨", "10元/件", "150元起", "12mW", "三百元以上", "12%-30%",
    pytest.param("九" * 50000 + "件", id="no-long-tail-recovery"),
])
def test_non_exact_context_does_not_create_an_anchor(text):
    assert list(iter_quantities(text)) == []


@pytest.mark.parametrize("form,reference", [
    ("人民币玖圆肆角贰分", "9.42元"), ("2元零5分", "2.05元"), ("十八元五角", "18.5元"),
    ("十九块六毛钱", "19.6元"), ("人民币一角五分", "0.15元"), ("六分钱", "0.06元"),
    ("半吨", "500公斤"), ("两斤半", "1.25千克"), ("一吨半", "1.5吨"),
    ("一吨五百千克", "1500公斤"), ("半个小时", "30分钟"), ("半小时", "1800秒"),
    ("两个半小时", "150分钟"), ("一小时半", "90分钟"), ("一个半钟头", "90分钟"),
    ("一小时二十分", "80分钟"), ("1 小时 05 分钟", "65分钟"),
    ("一小时又二十分钟三十秒", "4830秒"), ("两分钟零八秒", "128秒"),
    ("7秒500毫秒", "7500毫秒"), ("三成", "30%"), ("七成半", "75%"),
    ("八成五", "85%"), ("7.5成", "75%"), ("半成", "5%"), ("十成", "100%"),
])
def test_compound_forms_are_exactly_one_anchor(form, reference):
    text = f"🌾北站为{form}。"
    q, = iter_quantities(text)
    assert q.raw == text[q.start:q.end] == form
    assert [(q.unit, q.value)] == _values(reference)


@pytest.mark.parametrize("text", [
    "约二小时三十分钟", "差不多半小时左右", "不足三元四角", "五元一角到八元两角",
    "单价五角钱至八角钱", "半小时至一小时", "一斤半到两斤半", "4成至6成",
    "七成以上", "六七成", "十成半", "半成品", "一成不变", "八成会迟到", "三成四成",
    "两个半小时又五分钟", "1.5小时20分钟", "1小时60分钟", "五分钟七十秒",
    "四元十一角", "三元五", "四元二分三角", "三元五角十二分", "半个员工",
    "上午九点三十分钟", "下午四点八分钟", "人民币五美元", "$2元五角", "未达到45分钟30秒",
    "八分之一", "三角形", "五角星", "九点一刻", "10时50分25秒",
])
def test_rejected_compound_cannot_yield_a_partial_value(text):
    assert not _values(text)


def test_adjacent_compounds_keep_separate_spans_in_low_decimal_precision():
    with localcontext() as ctx:
        ctx.prec = 2
        text = "东店价格两百七十一元五角八分，西店价格九十三元零六分。"
        assert _values(text) == [("cny", "271.58"), ("cny", "93.06")]
