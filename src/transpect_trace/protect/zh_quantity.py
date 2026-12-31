"""Conservative Chinese business quantities with offsets into the input.

Only explicit units can produce evidence. Currency, headcount, visits, rates
and absolute changes stay distinct. Ambiguous shorthand is left unparsed.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
import re


@dataclass(frozen=True, slots=True)
class Quantity:
    start: int
    end: int
    unit: str
    value: str
    raw: str


_MAX_TOKEN = 48
# One-to-one translations preserve Python string offsets even in fullwidth text.
_WIDTH = str.maketrans("０１２３４５６７８９．，％￥", "0123456789.,%¥")
_DIGITS = "零〇一二两兩三四五六七八九壹贰貳叁參肆伍陆陸柒捌玖"
_NUMERIC = str.maketrans(_DIGITS + "拾佰仟萬億点點", "0012223456789122334566789十百千万亿..")
_CHARS = _DIGITS + "0123456789十百千万亿拾佰仟萬億"
_TOKEN = re.compile(rf"[{_CHARS}](?:[{_CHARS}]|[.,点點](?=[{_CHARS}]))*")
_START = re.compile(rf"半|{_TOKEN.pattern}")
_ADJACENT_DIGITS = re.compile(rf"[{_DIGITS}][0-9]|[0-9][{_DIGITS}]|[一二两三四五六七八九]{{2}}")
_PLACE = {"十": 1, "百": 2, "千": 3, "万": 4, "亿": 8}
_SCALE = {"": 0, **_PLACE, "十万": 5, "百万": 6, "千万": 7, "万亿": 12}


def _integer(s: str) -> int | None:
    """Parse descending 亿 / 万 sections, then 千 / 百 / 十 within each."""
    if not s:
        return None
    if s.isascii() and s.isdigit():
        if len(s) <= 18 and (s == "0" or not s.startswith("0")):
            return int(s)
        return None
    for marker in ("亿", "万"):
        upper, sep, lower = s.partition(marker)
        if not sep:
            continue
        if not upper or marker in lower:
            return None
        head = _integer(upper)
        if not head or head > 10**12:
            return None
        # 一万三 could mean 10,003 or 13,000. Do not guess.
        if len(lower) == 1:
            return None
        tail = _integer(lower.removeprefix("0")) if lower else 0
        scale = 10 ** _PLACE[marker]
        if tail is None or tail >= scale or (lower and not tail):
            return None
        return head * scale + tail
    value, prev, start = 0, 10000, 0
    for i, char in enumerate(s):
        if char.isdigit():
            continue
        place = 10 ** _PLACE[char]
        if place >= prev:
            return None
        part = s[start:i]
        if not part and i == 0 and char == "十":
            part = "1"
        if value and place * 10 < prev:
            part = part.removeprefix("0")
        if not part or part.startswith("0") or (value and len(part) > 1):
            return None
        value += int(part) * place
        prev, start = place, i + 1
    tail = s[start:]
    if tail:
        if prev > 10 and tail.startswith("0"):
            tail = tail[1:]
        elif prev > 10 and len(tail) == 1:
            return None
        if not tail or tail.startswith("0") or int(tail) >= prev:
            return None
        value += int(tail)
    return value


def _shift(value: str, power: int, coefficient: int = 1) -> str:
    # Shifting the decimal exponent is exact, even if the caller has changed
    # the Decimal context precision. Avoid normalize(), which can round.
    integer, _, fraction = value.partition(".")
    digits = int(integer + fraction) * coefficient
    result = format(Decimal(f"{digits}e{power - len(fraction)}"), "f")
    return result.rstrip("0").rstrip(".") if "." in result else result


def normalize_number(s: str) -> str | None:
    """Return a nonnegative decimal string without a unit, or None if ambiguous."""
    if not 0 < len(s) <= _MAX_TOKEN:
        return None
    raw = s.strip().translate(_WIDTH)
    if raw == "半":
        return "0.5"
    if not _TOKEN.fullmatch(raw):
        return None
    before = re.split(r"[点點.]", raw, maxsplit=1)[0]
    if _ADJACENT_DIGITS.search(before):
        # 三五件, 一两百 and similar colloquial ranges are not exact values.
        return None
    number = raw.translate(_NUMERIC)
    if "," in number:
        if not re.fullmatch(r"[0-9]{1,3}(?:,[0-9]{3}){1,5}(?:\.[0-9]{1,12})?[十百千万亿]{0,2}", number):
            return None
        number = number.replace(",", "")
    whole, dot, rest = number.partition(".")
    if dot:
        match = re.fullmatch(r"([0-9]{1,12})([十百千万亿]{0,2})", rest)
        if not match or match[2] not in _SCALE or match[2] == "十":
            return None
        integer = _integer(whole)
        if integer is None or integer >= 10**18:
            return None
        return _shift(f"{integer}.{match[1]}", _SCALE[match[2]])
    integer = _integer(whole)
    return str(integer) if integer is not None and integer < 10**18 else None


# Canonical unit and decimal exponent. Keep count classifiers distinct unless
# the two expressions have an unambiguous business equivalence.
_UNITS: dict[str, tuple[str, int]] = {
    unit: (unit, 0) for unit in (
        "人 人次 人天 人月 户 家 台 台套 辆 架 艘 张 项 条 件 单 份 册 场 批 "
        "瓶 包 袋 箱 盒 罐 桶 卷 只 株 棵 个 处 座 间 栋 席 名额 位次 组 套 对 双 "
        "次 趟 班 笔 支 片 块 辆次 节 站 所 亩 天 倍 票 点位 工位 床位 "
        "颗 头 把 页 栏 捆 筐 股 盏 根"
    ).split()
}
_CURRENCIES = {
    "cny": "人民币 元人民币 元 圆 圓 块钱 cny rmb ¥",
    "usd": "美元 美金 usd $", "gbp": "英镑 gbp £", "eur": "欧元 eur €",
    "hkd": "港币 港元 hkd", "jpy": "日元 日币 jpy",
}
_PREFIXES = {token: (unit, 0) for unit, names in _CURRENCIES.items() for token in names.split()
             if token not in ("元", "圆", "圓", "元人民币", "块钱")}
_PREFIXES.update({"百分之": ("%", 0), "千分之": ("%", -1), "万分之": ("%", -2)})
_UNITS.update({name: (unit, 0) for unit, names in _CURRENCIES.items() for name in names.split()
               if name not in ("¥", "$", "£", "€")})
for _unit, _changes in {
    "人": {0: "名 位"}, "册": {0: "本"}, "批": {0: "批次"},
    "%": {0: "% ﹪", -1: "‰", 1: "成"}, "pp": {0: "个百分点"},
    "kg": {0: "千克 公斤 kg", 3: "吨 公吨 t", -3: "克 g", -6: "毫克 mg", -1: "斤 市斤"},
    "m": {0: "米 m", 3: "千米 公里 km", -1: "分米 dm", -2: "厘米 公分 cm", -3: "毫米 mm"},
    "m2": {0: "平米 平方米 m² m2", 4: "公顷", 6: "平方千米 平方公里 km² km2",
           -4: "平方厘米 cm² cm2", -6: "平方毫米 mm² mm2"},
    "L": {0: "升 l", -3: "毫升 ml", 3: "立方米 立方公尺 m³ m3"},
    "kWh": {0: "度电 千瓦时 千瓦小时 kwh", 3: "兆瓦时 mwh", -3: "瓦时 wh"},
    "kW": {0: "千瓦 kw", 3: "兆瓦 mw", -3: "瓦 w"},
    "ms": {0: "毫秒 ms", 3: "秒 秒钟 s 分钟 小时 个小时 个半小时 钟头 个钟头 个半钟头", -3: "微秒 μs"},
    "qps": {0: "qps 次/秒"}, "tps": {0: "tps 笔/秒"},
}.items():
    for _exponent, _terms in _changes.items():
        _UNITS.update({name: (_unit, _exponent) for name in _terms.split()})
_COEFFICIENT = {"分钟": 60, "小时": 3600, "市斤": 5, "斤": 5}


def _choices(entries: dict) -> str:
    return "|".join(map(re.escape, sorted(entries, key=len, reverse=True)))


_PREFIX = re.compile(rf"({_choices(_PREFIXES)})[ \t]{{0,4}}$", re.I | re.ASCII)
_SUFFIX = re.compile(rf"[ \t]{{0,4}}({_choices(_UNITS)})", re.I | re.ASCII)
# Keep additions that change stored facts specific to the lexical index.
_LEX_UNITS = {
    **_UNITS, "微米": ("m", -6), "μm": ("m", -6), "微克": ("kg", -9),
    "微升": ("L", -6), "毫升每秒": ("L/s", -3),
    "升每秒": ("L/s", 0), "吨公里": ("t_km", 0), "车次": ("车次", 0),
    "班次": ("班", 0), "课时": ("课时", 0), "公里每小时": ("km/h", 0),
    "千米每小时": ("km/h", 0), "千瓦时每吨": ("kWh/t", 0),
    "个席位": ("席", 0), "席位": ("席", 0), "个名额": ("名额", 0),
    "周": ("ms", 3), "星期": ("ms", 3), "个星期": ("ms", 3),
    "个月": ("months", 0), "年": ("months", 0),
    **{word: (word, 0) for word in (
        "盘 排 艘次 段 托盘 扇 套次 包件 标准箱 人日 车厢 工时 工日 课次 版 期 宗 例 帧 首 部 章 轴 缸 床"
    ).split()},
    **{word: (unit, 0) for unit, words in {
        "GB": ("gb", "吉字节"), "MB": ("mb", "兆字节"), "TB": ("tb", "太字节"),
        "GiB": ("gib",), "MiB": ("mib",), "TiB": ("tib",),
    }.items() for word in words},
}
_LEX_SUFFIX = re.compile(rf"[ \t]{{0,4}}({_choices(_LEX_UNITS)})", re.I | re.ASCII)
_SPACED_SCALE = re.compile(r"[ \t]{1,4}(十万|百万|千万|万亿|百|千|万|亿)")
_LEFT = re.compile(
    r"(?:[A-Za-z0-9_.\-/~～—–−负第近超<>≤≥≈±]|"
    r"(?:编号|型号|单号|版本|不是|并非|不为|未达到?|低于|高于|超过|至少|至多|大概|不足|不到|"
    r"大于|小于|少于|多于|约|不满|不超|不及|不止|否认|假设|示例|分之)(?:为|是)?[:：]?"
    rf"|[0-9][:：]|[{_CHARS}](?:[时点]钟?|分)"
    rf"|[{_CHARS}半][ \t]*(?:{_choices(_UNITS)}|[角毛分]钱?)?[ \t]*[到至])$"
)
_RIGHT = re.compile(
    rf"左右|上下|以内|以上|以下|以外|开外|附近|起|多|余|[~～—–\-±/／]|[至到]\s*[{_CHARS}半]"
)

# The second component always has a smaller place value. Use integer fen,
# milliseconds and grams, so addition never depends on decimal context.
_MONEY = {"元": (100, 0), "角": (10, 10), "毛": (10, 10), "分": (1, 10)}
_DURATION = {"天": (86400000, 0), "小时": (3600000, 24), "分钟": (60000, 60), "分": (60000, 60),
             "秒": (1000, 60), "毫秒": (1, 1000)}
_MASS = {"吨": (1000000, 0), "公斤": (1000, 1000), "克": (1, 1000)}
_COMPOSITES = {"cny": (_MONEY, -2), "ms": (_DURATION, 0), "kg": (_MASS, -3)}
_ALIAS = {"个半小时": "小时", "个小时": "小时", "个半钟头": "小时",
          "个钟头": "小时", "钟头": "小时", "秒钟": "秒", "千克": "公斤",
          "圆": "元", "圓": "元", "块钱": "元"}
_NEXT = re.compile(
    rf"[ \t]{{0,4}}又?[ \t]{{0,4}}(?P<n>[{_CHARS}半.点]{{1,{_MAX_TOKEN}}}?)"
    r"[ \t]{0,4}(?P<u>角|毛|分钟|分|秒钟|秒|毫秒|个小时|小时|吨|千克|公斤|克|元)"
)
_BARE_TAIL = re.compile(rf"[ \t]{{0,4}}(?:又|零)?[{_CHARS}半]")
_TENTHS = re.compile(rf"半|[{_DIGITS}0-9]")
_MINOR = re.compile(r"[ \t]{0,4}([角毛分])(钱?)")
_PRICE = re.compile(r"(?:定价|单价|价格|售价|费用|收费|成本|运费|金额|票价|折合|合计)(?:为|是)?[:：]?\s*$")
_HALF_UNITS = frozenset(("kg", "ms", "m", "L", "天", "cny", "months"))


def _compound(source: str, end: int, term: str, token: str,
              unit: str, exponent: int) -> tuple[int, str | None]:
    """Consume every part before deciding whether the whole quantity is usable."""
    number = normalize_number(token)
    middle_half = term in ("个半小时", "个半钟头")
    term = _ALIAS.get(term, term)
    if term == "成":
        # 七成五 and 七成半 both mean 75 percent. 成本/半成品 are words.
        if tail := _TENTHS.match(source, end):
            end = tail.end()
            digit = "5" if tail[0] == "半" else tail[0].translate(_NUMERIC)
            number = f"{number}.{digit}" if number and number.isdigit() else None
            if _SUFFIX.match(source, end):
                return end, None
        if (not number or Decimal(number) > 10 or _BARE_TAIL.match(source, end)
                or source.startswith(("本", "绩", "品", "果", "分", "功", "立", "长",
                                      "员", "交", "熟", "为", "会", "是", "不变", "%"), end)):
            return end, None
    elif middle_half or source.startswith("半", end):
        if not middle_half:
            end += 1
        if (unit not in _HALF_UNITS or not number or not number.isdigit()
                or source.startswith(("角", "毛", "分", "克", "秒", "半"), end)):
            return end, None
        number += ".5"
    elif token == "半" and unit not in _HALF_UNITS:
        return end, None
    if unit in _COMPOSITES:
        places, scale = _COMPOSITES[unit]
        if term in places and _BARE_TAIL.match(source, end):
            previous = places[term][0]
            total = int(number) * previous if number and number.isdigit() else None
            while part := _NEXT.match(source, end):
                end = part.end()
                if total is None:
                    continue
                factor, limit = places.get(_ALIAS.get(part["u"], part["u"]), (0, 0))
                digits = part["n"]
                if len(digits) > 1 and digits.startswith(("零", "0")):
                    digits = digits[1:]
                val = normalize_number(digits)
                if (not val or not val.isdigit()
                        or factor >= previous or int(val) >= limit):
                    total = None
                else:
                    total += int(val) * factor
                previous = factor
            if _BARE_TAIL.match(source, end):
                return end, None
            if unit == "cny" and source.startswith("钱", end):
                end += 1
            return end, _shift(str(total), scale) if total is not None else None
    factor = _COEFFICIENT.get(term, 1)
    if unit == "ms" and term in ("天", "周", "星期", "个星期"):
        factor = 86_400 if term == "天" else 604_800
    if unit == "months" and term == "年":
        if number is None or Decimal(number) >= 100:
            return end, None
        factor = 12
    return end, _shift(number, exponent, factor) if number else None


def iter_quantities(text: str, *, lexical: bool = False) -> Iterator[Quantity]:
    """Yield exact quantities, with half-open positions in the original text."""
    source = text.translate(_WIDTH)
    suffix_pattern = _LEX_SUFFIX if lexical else _SUFFIX
    consumed = 0
    for match in _START.finditer(source):
        start, stop = match.span()
        if start < consumed or stop - start > _MAX_TOKEN:
            continue
        # 千 is part of the unit in 二万千克 or 2.4千瓦时.
        if source[stop - 1] == "千" and source.startswith(("克", "米", "瓦"), stop):
            stop -= 1
        left = source[max(0, start - 24):start]
        prefix = _PREFIX.search(left)
        suffix = suffix_pattern.match(source, stop)
        token = source[start:stop]
        if not suffix and (scale := _SPACED_SCALE.match(source, stop)):
            token += scale[1]
            stop = scale.end()
            suffix = suffix_pattern.match(source, stop)
        initial = _PREFIXES[prefix[1].lower()] if prefix else None
        term = suffix[1].lower() if suffix else ""
        end = suffix.end() if suffix else stop
        if term in ("mw", "mwh") and not suffix[1].startswith("M"):
            continue  # mW is a milliwatt, not a megawatt.
        final = (_LEX_UNITS if lexical else _UNITS).get(term)
        # 分 can be a score or clock reading. 角 can be part of 三角形.
        # Require currency context or a second, smaller money unit.
        # In 百分之九分成, 分 belongs to the metric, not a currency suffix.
        if not suffix and (minor := _MINOR.match(source, stop)) and not (
                lexical and initial and initial[0] == "%" and source.startswith("分成", minor.start(1))):
            part = _NEXT.match(source, minor.end())
            if (not prefix and not minor[2] and not _PRICE.search(left)
                    and not (minor[1] in "角毛" and part and part["u"] == "分")):
                continue
            term, end = minor[1], minor.end()
            final = ("cny", -2 if term == "分" else -1)
        if term == "块" and (part := _NEXT.match(source, end)) and part["u"] in "角毛分":
            term, final = "元", ("cny", 0)
        if not final and not initial:
            continue
        if prefix:
            start -= len(prefix[0])
            left = left[:prefix.start()]
        unit, exponent = final or initial
        if lexical and unit == "天":
            unit, exponent = "ms", 3
        end, value = _compound(source, end, term, token, unit, exponent)
        consumed = end
        if value is None or (initial and final and (initial[0] != final[0] or initial[0] == "%")):
            continue
        trailing_spaces = len(left) - len(left.rstrip())
        left = left.rstrip()
        if lexical and unit == "kg":
            # A concentration and a mass are not interchangeable.
            if left.endswith("每升"):
                start -= 2 + trailing_spaces
                left = left[:-2]
                unit = "kg/L"
            elif source.startswith("每升", end):
                end += 2
                unit = "kg/L"
            elif source.startswith(("/升", "/L", "/l"), end):
                end += 2
                unit = "kg/L"
        right = source[end:end + 12].lstrip()
        if (_LEFT.search(left) or _RIGHT.match(right)
                or ("点" in token and left.endswith(("上午", "下午", "晚上", "早上", "凌晨", "午后")))
                or (term == "处" and right.startswith("理")) or (token == "零" and term == "件")
                or (term.isascii() and term and re.match(r"[A-Za-z0-9_]", source[end:end + 1]))):
            continue
        yield Quantity(start, end, unit, value, text[start:end])
