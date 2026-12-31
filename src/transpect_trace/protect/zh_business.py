"""Conservative Chinese business facts. No dictionaries from a customer or model.

An organization is context, not automatically the recipient of every quantity.
Subordinate names stay local to their clause. All new identifiers persisted in
the semantic index are fixed-width digests, never excerpts.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import re

from .zh_quantity import Quantity, iter_quantities, normalize_number


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:24]


_HAN = re.compile(r"[\u3400-\u9fff]+")
_ORG = re.compile(
    r"[\u3400-\u9fff]{2,8}?(?:集团|公司|商行|银行|物流|科技|制造|实业|食品|商贸|"
    r"供应链|工作室|实验室|合作社|研究院|中心|书店|书局|工厂|车间|分部|门店|"
    r"剧场|礼堂|基地|仓库|园区|酒店|医院|学校|分店|分站|分厂|展馆|分馆|"
    r"茶厂|工坊|农场|牧场|餐厅|书院|团队|门诊部|基金会|协会|场馆|工地|项目)"
)
_START = re.compile(r"^(?:据|关于|本次|针对|根据|按照|来自|在|由|给|为|对|把|从|向|将|按|请|已|共)+")
_HEAD_END = re.compile(
    r"的|在|将|把|给|为|已|由|向|要|自|于|从|准备|决定|计划|正在|确认|公布|"
    r"安排|预计|本周|本月|今年|明年|本季|本年|通过|获得|获批|启动|要求|分配|"
    r"新增|每天|每月|每周|分别|核定|本次|本轮|本期|预算|试|拟|覆盖|签订|本季度|"
    r"营收|收入|利润|成本|估值|限额|合计|共计|接待|承接|分配|日均|月均|每季|每年|每批|采购"
)
_GENERIC = re.compile(
    r"^(?:目前|为了|公开|根据|公司|各地|最新|内部|按照|这次|我们|关于|计划|某|企业|"
    r"本次|本轮|通知|预算|年度|业务|项目|产品|此次|今年|明年|本月|本周|每天|每周|"
    r"每月|第一|第二|双方|相关|当地|客户|示例|现有|集团|调整|合同|生产|本项目)"
)
_TITLE = re.compile(r"[「『“《\x22]([\u3400-\u9fff]{2,12})[」』”》\x22]")
_PROJECT_NAME = re.compile(r"([\u3400-\u9fff]{2,10})项目(?!名称|组|经理|管理|部)")
# Organization and branch names can be introduced well after a generic
# opening. Match the legal / business suffix first, then bound its stem.
_ORG_BASE = (
    r"(?:股份有限公司|有限责任公司|有限公司|集团公司|公司|集团|商行|银行|合作社|基金会|"
    r"工作室|实验室|研究院|研究所|事务所|供应站|服务站|出版社|设计院|生产基地|"
    r"培训中心|服务中心|配送中心|仓储中心|医院|学院|大学|学校|小学|幼儿园|书店|"
    r"书局|药店|商场|商店|酒店|餐厅|商社|影城|剧院|工坊|工厂|农场|牧场|林场|"
    r"种植园|物流园|园区|基地|茶厂|制造厂|苗圃|陶瓷厂|车间|分厂|分部|"
    r"门店|分店|分站|支行|分行|分校|分院|分馆|[社馆厂园])"
)
_BRANCH_END = r"[\u3400-\u9fff]{2,5}?(?:分店|门店|支行|分公司|分校|分厂|店)"
_ORG_END = re.compile(_ORG_BASE + "(?:" + _BRANCH_END + ")?")
_BEFORE_NAME = re.compile(
    r"下列|其中|第一家|第二家|第三家|来自|负责|包括|交给|本次|本期|分别|"
    r"确认|安排|通过|收到|提交|发给|发往|提供|供给|委托|"
    r"[为给与和及向由按从在是有将到对把至让的则了]"
)
_BRANCH = re.compile(r"[\u3400-\u9fff]{2,8}(?:分站|仓库|门店|车间|分店|分厂|仓|站|区|班|线|组|(?<![付货尾借贷汇])款|店|部|厂)")


_LEX_END = re.compile(
    r"图书馆|博物馆|展览馆|美术馆|音乐厅|剧场|会堂|客栈|宾馆|旅社|中心|"
    r"风电场|电站|水厂|车队|船队|餐馆|门诊部|卫生院|书院|码头|机场|车站|"
    r"礼堂|营地|庭院|影院|戏院|大厦|学堂|职校|学校|店铺|车铺|书铺|工场|工区|货场|厂区|冷库|水库|"
    r"养殖场|苗场|茶场|港口|驿站|事务局|事务中心|车行|药局|公寓|写字楼|庄园|"
    r"维修站|配送站|服务处|发电厂|电台|食堂|餐馆|车行|茶楼|剧团|分队|工作站|研究中心|"
    r"餐饮店|超市|票务处|酒楼|诊所|剧社|报社|协会|(?<!街)坊|铺(?!设|好|路|开|装|了)|"
    r"店(?=的|本|每|上|有|为|是|收|留|共|$)|"
    r"社区(?!卫生|服务)|支队|剧团|俱乐部|中学|农庄|分局|总局|花店|药房|"
    + _ORG_BASE + r"(?:(?!将|给|发给|分给|分配给|向|对|为|的|与|和|及)" + _BRANCH_END + ")?"
)
_LEX_START = re.compile(
    r"测得|测出|算出|查明|得出|列明|列有|显示|核定|复核|核实|统计|录入|"
    r"本届|本轮|本季|本周|上周|本月|上月|[上这下]个月(?!处理|办理|受理|完成)|本次巡展|这场雨[里中]|今年|去年|暑假|暑期|期间|"
    r"退回|退给|返还|收回|分给|发至|分至|来自|送至|送往|交付给|拨给|"
    r"采用|选用|选取|购自|源自|出自|涉及|截至|之后|随后|交由|送达|参考|参照|请|另有|"
    r"还有|分给|分别|前往|归属|收到|交回|计入|还给|核算|测量|走访|调研|核对|核查|领用|"
    r"那家叫|名叫|名称|合约方|预留给|发到|客户|委托给|听说|你问|问过|归|经由|"
    r"(?:音乐|文化|艺术)节|" + _BEFORE_NAME.pattern
)
_SHORT_ORG = re.compile(
    r"([\u3400-\u9fff]{2,10}?)(科技|物流|商贸|实业|食品|制造|工业|能源|航空|电子|电器|电力|"
    r"农业|服饰|广告|教育|印务|彩印|机械|建筑|纸业|货运|运输|联运|旅运|客运|航运|"
    r"材料|家具|家居|工程|建材|咨询|设计|文化|传媒|数码|数据|网络|纺织|织造|布业|"
    r"水产|餐饮|饮品|咖啡|烘焙|茶业|果业|印刷|服装|园艺|环保|客服|服务|电商|快递|"
    r"家纺|灯饰|布艺|木业|文化|软装|化工|贸易|渔贸|建筑|装备|基建|路桥|制药|医药|"
    r"云盘|云端|鲜配|电台|出版|听书|影像|广告|影业|保洁|包装|机电|数智|门店)"
    r"(?=分别|本[年月周季]|上[年月周季]|每[年月周日天]|实际|平均|预计|确认|含税|实收|"
    r"可用|晚了|逾期|应收|应付|成交|入库|出库|发货|预算|营收|收入|利润|成本|库存|采购|第一|首次|送来|要|"
    r"上个|下个|这[次批回家]|那[批份边家]|代[工管]|垫付|缴纳|委托|签约|宣布|支付|一次解决率|超过合同期限|"
    r"已|还|向|从|给|把|由|将|预留|认领|今天|昨日|昨天|昨晚|昨夜|当日|渠道|进来|送到|下单|交了|申请|"
    r"[一二三四五六七八九十]{1,3}月|的|为|是|有|共|$)"
)
_NON_PARTY = re.compile(
    r"^(?:本地|某家|当月|上月|每家|此次|本批|目前|现场|各场|通过|部门|他人|全体|下次|上次|"
    r"车间|开会|附近|该批|已经|内部|大家|这些|长期|生产|其他|沿街|没算|未计入|不含)|(?:进|入|出|返|回|全|闭|到|离|总|各)$")


def _organizations(span: str, *, lexical: bool = False) -> list[str]:
    names = []
    for word in _HAN.findall(span):
        start = 0
        for suffix in (_LEX_END if lexical else _ORG_END).finditer(word):
            if suffix[0] in {"园", "社", "厂", "馆"} and word[suffix.end():].startswith(("区", "团", "房", "内", "员", "家")):
                continue
            stem = (_LEX_START if lexical else _BEFORE_NAME).split(word[start:suffix.start()])[-1]
            if not 2 <= len(stem) <= 10 or _GENERIC.match(stem):
                continue
            if lexical and _NON_PARTY.search(stem):
                continue
            if stem in {"两家", "三家", "这家", "另一家", "每家", "一个", "两所", "学校", "大型"}:
                continue
            names.append(stem + suffix[0])
            start = suffix.end()
        if lexical and not start and (short := _SHORT_ORG.match(word)):
            stem = _LEX_START.split(short[1])[-1]
            if short[2] == "咨询" and stem in {"登录", "续费", "售后", "退款"}:
                continue
            if len(stem) >= 2 and not (_GENERIC.match(stem) or _NON_PARTY.search(stem)):
                names.append(stem + short[2])
    return names


_BREAK = re.compile(r"[。；;！？!?\n、]|(?<![0-9]),|,(?![0-9])")
_AMBIGUOUS = re.compile(
    r"并非|不是|并不|不再|否认|没有|尚未|未达|取消|错误|作废|假设|假如|"
    r"示例|举例|不含|不得|预计约|至少|大约|大概|约为|不少于|不超过|至多|左右|"
    r"不足|超过|高于|低于|多于|少于|上下|接近|将近|余下|仅供参考|[<>≈~～]"
)
_STOP = re.compile(
    r"分配给|分配|分到|获得|获批|拨给|发给|拨付|分给|用于|投入|下达|收到|安排|拿到|"
    r"检查|检测|调拨|供应|补上|送到|连演|演出|上演|供给|领取|发放|设定|配置|"
    r"首批|本季度|本季|划出|发出|限收|排了|新设|发至|调至|运抵|获准|接受|"
    r"只能|只需|准许|用量|申领|领用|领料|订购|订货|订了|消耗|用掉|"
    r"每个|分别|相应|定为|批准|保留|改为|包括|负责|完成|达到|使用|需要|提供|"
    r"可容纳|接待|接收|承接|容纳|最多|可以|新增|确认|配送|交付|"
    r"每天|每周|每日|每月|每季|每年|当天|本次|本周|本月|本年|今年|明年|"
    r"本期|年度|每星期|一共|合计|总计|其中|共有|计划|预计|实际|本批|"
    r"当日|规定|核定|上限|下限|标准|额度|目标|名额|指标|拟定|要求|"
    r"收入|产量|金额|定价|价格|数量|配额|单价|应当|部分|成品|时长|"
    r"项目|分公司|[把将为给各共计可向从至由供每约在与和及或是按应于的有对让能则用达占需限补演]"
)
_NOUN_END = re.compile(
    r"(?:分别|部分|标准|数量|总量|数据|方案|计划|试点|资金|项目|录音|产品|仓库|"
    r"门店|分店|车间|场地|中心|色|款|站|组|店|区|班|线|场|厂|课|部|仓|队)$"
)
_NOISE = frozenset((
    "额度", "额度上限", "工作", "设计", "数据", "配额", "地区", "公司", "合同",
    "每日", "数量", "单位", "售价", "费用", "任务", "修复", "物资", "定额",
    "累计", "执行", "样品", "余量", "容量", "学员", "员工", "人员", "同学",
    "客户", "课程", "服务", "活动", "采购", "产能", "供货", "仓库", "成品",
    "培训", "部门", "渠道", "订单", "产品", "增加", "增长", "门店", "人数",
    "库存", "定价", "总额", "品种", "发放", "订单量", "第一批", "第二批",
))
_MEASURES = {
    "inbound": "入库|收货|到货|进货|采购(?!部|组|处|科)|购入|进仓",
    "outbound": "出库|发运|发货|发出|配送|发往|出货|出仓|运送|补送|补货|补给",
    "stock": "库存|存量|存货|结余",
    "sales": "销量|售出|卖出|销售量",
    "production": "产能|产量|生产|排产|日产|月产|年产|加工",
    "capacity": "名额|接待|容纳|席位|接收|容量|限额|限收|招生|学位",
    "price": "定价|售价|单价|票价|周价|月费|标价|报价|零售价",
    "width": "宽度|宽", "length": "长度|长为|全长", "height": "高度|高为",
    "area": "面积|占地", "weight": "净重|重量|称重",
    "rate": "合格率|达标率", "defect": "不良率|次品率|故障率",
    "loss": "损耗|损失", "returns": "退货|返还|回收",
    "advance": "预付款?|首付款?|定金|订金|先付", "balance": "尾款|余款",
    "water": "用水|耗水", "power": "用电|耗电",
}
_MEASURE = re.compile("|".join(f"(?P<{k}>{v})" for k, v in _MEASURES.items()))
_PERIOD = re.compile(r"每(?:(?:一|个)?(星期|周|天|日|月|季|年))|([日月年])均")
_MONTH = re.compile(r"([一二三四五六七八九十0-9]{1,3})月份?")
_HASH = r"[a-f0-9]{24}"
_TOKEN = re.compile(rf"(?:[hm]:{_HASH}|f:{_HASH}:{_HASH}:[a-z0-9_]{{1,32}}:"
                    rf"(?:day|week|month|qtr|year|any|prev|curr|next|m[1-9]|m1[0-2]|t{_HASH}):{_HASH}:[slao])")


def valid_token(token: str) -> bool:
    return _TOKEN.fullmatch(token) is not None


def _heading(text: str) -> str:
    # Only a bounded opening label can act as an implicit business context.
    # An explicit quoted name is preferable to a guessed prefix.
    title = _TITLE.search(text[:24])
    if title:
        return title[1]
    introduction = re.split(r"[。；;！？!?\n]", text[:64], 1)[0]
    parties = _organizations(introduction)
    if len(parties) == 1:
        return parties[0]
    if len(parties) > 1:
        return ""
    start = _START.sub("", text[:32].strip())
    first = _HAN.match(start)
    if first is None:
        return ""
    raw = first[0]
    org = _ORG.match(raw)
    prefix = _HEAD_END.split(raw, 1)[0]
    action = _MEASURE.search(prefix)
    if action and action.start() >= 2:
        prefix = prefix[:action.start()]
    name = org[0] if org and len(org[0]) <= len(prefix) else prefix
    if (not 3 <= len(name) <= 10 or _GENERIC.match(name)
            or re.search(r"[和与及]|[十百千万亿零两一二三四五六七八九]+.$", name)):
        return ""
    return name


def _local_names(span: str, heading: str, metric_pattern: re.Pattern) -> dict[str, str]:
    """Find the closest noun phrase. Each key remains tied to one quantity."""
    clean = span.replace(heading, " ") if heading else span
    clean = _MONTH.sub(" ", _MEASURE.sub(" ", metric_pattern.sub(" ", clean)))
    parts = _HAN.findall(_STOP.sub(" ", clean))
    names = {}
    for term in reversed(parts):
        if (len(term) < 2 or len(term) > 12 or term in _NOISE or _GENERIC.match(term)
                or re.fullmatch(r"[〇零一二三四五六七八九十百千万两]+", term)):
            continue
        root = _NOUN_END.sub("", term)
        specific = bool(_ORG.fullmatch(term) or _NOUN_END.search(term)) and len(term) >= 3
        names[term] = "s" if specific else "l"
        for name in _ORG.finditer(term):
            names[name[0]] = "s"
        if re.match(r"[东南西北][院区]", term):
            names[term[:2]] = "l"
        if 2 <= len(root) < len(term) and root not in _NOISE:
            # Only one side can drop a location suffix. 青山仓 and 青山店
            # cannot match each other just because they both start with 青山.
            names[root] = "l" if term.endswith(("色", "款")) else "a"
        # At most two adjacent nouns, so a separate organization or an
        # earlier sentence cannot inherit an unrelated value.
        if len(names) >= 2:
            break
    return names


def _paired_clause(clause: str, values: list[Quantity]):
    """Map an explicit ordered list only if cardinality and units are clear."""
    pair = re.search(r"分别(?:为|是|达到|有|获批|安排|分配|接收|获得)?", clause)
    if not pair or not 2 <= len(values) <= 8 or values[0].start < pair.end():
        return None
    names = re.split(r"[、和与及]", clause[:pair.start()])
    if (len(names) != len(values) or len({q.unit for q in values}) != 1
            or any(not s.strip() for s in names)):
        return None
    return names


# Subject resolution for the lexical index. A local label is always stored
# with its parent. Independent sibling values must not turn into a claim
# about the parent as a whole.
_RECIPIENT = re.compile(r"^[\u3400-\u9fff]{0,8}?"
                        r"(?:退回|退给|交给|拨给|送往|送至|分给|分配给|来自|源自|出自|归|给|由|是)")
_ROLE_BREAK = re.compile(
    r"春季|夏季|秋季|冬季|本轮|暑期|暑假|本次|本期|这期|本批|本月|本周|本季|本年|首批|当日|"
    r"试产|试运行|新品|核定|实际|累计|合计|实到|到场|共计|验收|复测|确认|平均|"
    r"净重|浓度|数量|含量|时长|成片|可租|租用|出租|可供|提供|采用|选用|安排|订了|"
    r"备货|供应|采购|消耗|耗用|用去|用了|耗时|使用|容量|分配|申领|申报|领用|"
    r"增加|新增|补织|补做|列明|排产|发放|允许|实收|领取|拨付|拿到|里放|"
    r"部分|获批|修复|只能|只领|拟放映|放映|天然气|耗气|可用|检查|接待|检修|补书|补上|"
    r"合格|达标|做成|控制|定在|定为|调为|设为|约定|执行|静置|适应|放置|需要|准备|接着|"
    r"提前|锁定|留给|剩余|剩下|保留|仅有|用了|只有|锁了|暂留|上月|上周|"
    r"预留|备下|需要|更换|换掉|替换|新增|已经|本来|暂定|暂时|留了|仍有|还有|最后|在线|线下|"
    r"通过率|通过|合格率|达标率|单价|总价|金额|费用|结算|占比|列入|分装|"
    r"每星期|每[日天周月年]|[的是为将给从在有和与及、把按由占应]")
_ROLE_EXCLUDE = _NOISE | {"到场", "投入", "进场", "人数", "接受", "首批", "本次", "每天", "指标",
                           "中位数", "平均数", "平均值", "均值", "最大值", "最小值", "比例", "总量",
                           "其中", "共计", "发出", "完成", "第一", "第二", "核算", "以后"}
_LOCAL_END = re.compile(r"[一二三四五六七八九十东西南北日夜早晚甲乙丙丁][院区仓站班组线队店馆厂场园款]|[上下]游")
_PER_UNIT = re.compile(r"每(?:一|个)?(位学员|人|桌|户|台|份|件|张|箱|瓶|袋|包|盒|套|间|晚|班|批|公斤|千克|吨|升|立方米)")
_VENUE = ("礼堂", "剧场", "音乐厅", "剧院", "场馆", "门店", "分店", "分站", "分厂", "车间")
_PRODUCT = re.compile(r"(?:采购|订购|购入|订了|申领|发货|发出|分装|订货|调拨)(?:了)?([\u3400-\u9fff]{2,8})$")
# Unlisted brands can occupy the same grammatical slot on parallel lines.
# Keep the full noun. A shared suffix, topic or institution type is too weak.
_PREDICATE = re.compile(
    r"的|为|是|有|已|将|向|把|于|以|共|在|按|每|各|要|需|可|应|拟|"
    r"本[轮期次月年周季批]|[上下][周月季]|这个[月周]|这[次轮期批]|今年|去年|明年|"
    r"完成|通过|核定|收到|领取|承诺|答应|达到|提供|实收|实付|申领|记为|记作|记录|"
    r"送[来交出达]|交[来付货]|交了|提交|退[回还]|接收|调[入出]|"
    r"实际|平均|累计|合计|预[计算留定]|计划|确认|目前|总计|留[出存]|"
    r"售出|拿出|备下|分[得配]|安排|复核|验收|占[用比]|库存|交付|产量|"
    r"营业|投入|销售|购[入买]|发[货放]|出库|入库|收入|营收|利润|"
    r"年[产度]|供应|同比|单价|报价|合同|月均|日均|分成|报[送价]|使用|"
    r"获[准批得]|获利|增长|减少|需要|新增|要求|位于|截至|决定|承担|"
    r"工作日|周末|首批|启用|公布|设定|测得|试[产做点用订]|控制|离线|在线|冬季|春季|夏季|秋季|"
    r"铺了|退了|收了")
_NOUN_PREFIX = re.compile(
    r"^(?:其中|截至|来自|按照|确认|另外|根据|此次|交给|分别|还有|本期|本次|本月|"
    r"上月|本周|上周|通过|按|在|为|给|由|将|和|与|向|从|是|及|请|到|对|据)+")
_GENERIC_ROLE = re.compile(
    r"^(?:[零一二三四五六七八九十两]|用户|客户|本|共|其中|其他|全部|另|每|各|所有|"
    r"新|剩余|这|那|现场|最终|平均|首批|实际|累计|合计|总计|按|当天|如果|完成|还有|"
    r"采购|运营|数量|记录|同类|须|预计|目标|验收|当前|实际)|"
    r"(?:数量|时间|总量|平均|累计|工作|额度|合计|最高|最低|单价|总价|日期|比例|金额|"
    r"面积|价格|库存|验收|销售|产量|收入|费用|合同|成本|报告|需要|人员|员工|数据|统计)$")
_FEE_LABELS = ("租金", "押金")
_EVENT_NAME = re.compile(r"[\u3400-\u9fff]{2,6}?(?:市集|集市|展会|博览会|交易会|展销会|手作节|音乐节|美食节)")
_EVENT_TIMES = ("开市前", "开市后", "闭市前", "闭市后", "开业前", "开业后", "停业前", "停业后")


def _unlisted_name(label: str) -> str:
    """One explicitly delimited noun, never a bag of arbitrary substrings."""
    text = _NOUN_PREFIX.sub("", label.strip())
    match = _HAN.match(text)
    if not match:
        return ""
    noun = _PREDICATE.split(match[0], 1)[0]
    if (not 3 <= len(noun) <= 8 or noun in _NOISE or _GENERIC.match(noun)
            or _GENERIC_ROLE.search(noun) or re.search("[和与及或]", noun)):
        return ""
    return noun
_CONTRARY = re.compile(r"假消息|不属实|不成立|不准确|不正确|不是真的|有误|虚构|谣言|并未|未曾|未能|不应|如果|假定")
_CALENDAR = re.compile(
    r"(?:20\d{2}|二[〇零][〇零一二三四五六七八九]{2})年|[上本下这](?:个)?(?:月|季度?|周|星期)|"
    r"[去今明]年|第?[一二三四1-4]季度")
_EXACT_METRIC = {
    "returns": "退回|退给|收回|退货|返还", "cost": "成本|支出|开销",
    "loss": "亏损|亏空", "decrease": "下降|降幅|降低|下跌",
    "rate": "通过率|合格率|达标率", "defect": "不合格率|不良率|次品率|故障率",
    "price": "单价|定价|售价|报价|零售价|协议价", "revenue": "票房|销售额|营收|净收|收入",
    "total": "总价|总金额|合计金额",
    "duration": "用时|时长|耗时", "thickness": "厚度", "concentration": "浓度",
    "savings": "节省|节约|节能量|少用|减少了", "length": "长度|全长|壳长|体长",
    "height": "壳高|高度|身高", "expiry": "逾期|晚了|超期|延误|超过合同期限",
    "resolution": "一次解决率", "pending": "待验收|尚未验收", "rejected": "未通过验收",
    "refund": "退款|退费|退还|返款", "paid": "付费(?!票)|花钱购买|付钱|付款购买",
    "total_time": "全程时间|总时长", "redeem": "兑换|用券|核销",
    "share": "分成|提成|分红", "rewind": "回放|回退|倒回", "advance_time": "快进|跳过|略过",
}
_SPECIFIC = re.compile("|".join(f"(?P<{k}>{pattern})" for k, pattern in _EXACT_METRIC.items()))
_NO_IMPLICIT_METRIC = frozenset(("budget", "revenue", "cost", "profit", "loss", "growth", "decrease",
                                "savings", "paid", "redeem", "length", "height", "returns", "waiting",
                                "contract", "valuation", "availability", "latency", "defect", "resolution",
                                "pending", "rejected", "consumption", "total"))
_STANDALONE = frozenset(("budget", "revenue", "cost", "valuation", "contract", "profit", "savings",
                         "length", "thickness", "height", "concentration", "growth", "paid", "redeem",
                         "waiting", "rewind", "advance_time"))


def ambiguous_claim(clause: str) -> bool:
    # A measured delay relative to a deadline is distinct from a lower
    # bound on the quantity. Retain negation and all other range markers.
    if "超过合同期限" in clause and not re.search(r"[未没不]|没有", clause):
        clause = clause.replace("超过合同期限", "逾期")
    return bool(_AMBIGUOUS.search(clause) or _CONTRARY.search(clause))


def lexical_qualifiers(context: str, attribute: str) -> tuple[str, str, str]:
    """Keep measure, reporting period and per-item basis separate."""
    specific = list(_SPECIFIC.finditer(context))
    if specific:
        attribute = specific[-1].lastgroup
    periods = [m[0].replace("个", "").replace("星期", "周").replace("这", "本").replace("季度", "季")
               .replace("第", "").translate(str.maketrans("零〇一二三四五六七八九", "00123456789"))
               for m in _CALENDAR.finditer(context)]
    basis = _price_basis(context)
    return attribute, "_".join(periods), basis


def _price_basis(text: str) -> str:
    text = text.replace("每间住一晚", "每间每晚")
    return ",".join(m[1].replace("公斤", "千克").replace("位学员", "人") for m in _PER_UNIT.finditer(text))


def _lexical_measure(q: Quantity, context: str, right: str, attribute: str, cadence: str,
                     basis_prefix: str) -> tuple[str, str, str]:
    """Resolve the closest metric, time and denominator of this quantity."""
    attribute, period_key, basis = lexical_qualifiers(context, attribute)
    currency = q.unit in ("cny", "usd", "gbp", "eur", "jpy", "hkd")
    if attribute == "budget" and "投入" in context and not currency:
        attribute = "unit"
    if attribute == "unit":
        after_metric = _SPECIFIC.search(right[:12] if q.unit == "%" else right[:6])
        if after_metric:
            attribute = after_metric.lastgroup
    if q.unit == "ms" and re.search(r"等候|等待|候车|排队", context):
        attribute = "waiting"
    if (q.unit == "ms" and attribute == "unit" and context.endswith(("平均用", "平均需"))
            and right.startswith(("显示首", "返回首", "出现首"))):
        attribute = "waiting"
    if attribute == "returns" and "回收活动" in context and "收到" in context:
        attribute = "unit"
    if q.unit == "L" and attribute == "unit" and "消耗" in context and "水" in context + right:
        attribute = "consumption"
    if currency:
        basis = basis or basis_prefix
        if attribute == "returns":
            attribute = "refund"
        if basis and attribute == "unit":
            attribute = "price"
    if period_key:
        cadence = "t" + digest(period_key + ":" + cadence)
    if basis and attribute == "price":
        cadence = "t" + digest(cadence + ":" + basis)
        basis = ""
    unit = q.unit + ("/" + basis if basis else "")
    return attribute, cadence, unit


def _lexical_names(label: str, right: str, *, actors: list[str], heading: str,
                   inherited: str | None, metric_pattern: re.Pattern, attribute: str,
                   fee_owner: str) -> dict[str, str]:
    heading = fee_owner or heading
    titles = _TITLE.findall(label)
    if len(titles) > 1:
        return {}
    # Resolve a quantity-first recipient only when direction is explicit.
    recipient = re.split("[和与及或、]", right, 1)[0]
    parties = _organizations(label, lexical=True)
    if _RECIPIENT.match(recipient):
        targets = _organizations(recipient, lexical=True)
        if targets:
            parties = targets
            label, recipient = recipient, ""
    if len(parties) > 1:
        if len(parties) == 2 and parties[0] == heading:
            parties = parties[1:]
        else:
            return {}
    explicit = parties[0] if parties else inherited if not actors else None
    owner = explicit or heading
    if titles or (not explicit and heading.startswith("title\0")):
        # A work can have multiple ticket pools, products or rights. Keep
        # its title as context, and also bind the local object of the claim.
        if titles:
            owner = "title\0" + titles[0]
            label = _TITLE.split(label)[-1]
        explicit = owner
    if not owner:
        return {}
    before = label.partition(owner)[2] if owner in label else label
    # Never infer an implicit parent if a different party is mentioned.
    if not explicit and actors and owner not in actors:
        return {}
    if heading and owner != heading and owner.endswith(_VENUE):
        owner = heading + "\0" + owner
    out = {}
    branch = (_BRANCH.search(re.sub("退款|全厂|在线|下线|上线|航线|离线", " ", before)) or _BRANCH.match(recipient)
              or re.search(r"[\u3400-\u9fff]园(?!区)", before)
              or _LOCAL_END.search(before) or _LOCAL_END.match(recipient))
    product = _PRODUCT.search(before)
    item = product[1].rstrip("为是共计") if product else ""
    specific_item = (len(item) >= 2 and item not in _NOISE and not metric_pattern.search(item)
                     and not _MEASURE.search(item))
    if (explicit or attribute in _STANDALONE) and not (branch or specific_item):
        out[owner] = "o"
    for is_left, span in ((True, before), (False, recipient)):
        if not span:
            continue
        clean = _MONTH.sub(" ", _MEASURE.sub(" ", metric_pattern.sub(" ", span)))
        clean = _ROLE_BREAK.sub(" ", _PER_UNIT.sub(" ", _SPECIFIC.sub(" ", clean)))
        words = _HAN.findall(clean)
        labels = set()
        for word in (words[-3:] if is_left else words[:2]):
            word = word.strip("共总可计到去需应了要各约已才用则达")
            if 2 <= len(word) <= 12 and word not in _ROLE_EXCLUDE and (
                    not _GENERIC.match(word) or word.endswith(("团购", "会员", "专席"))):
                labels.add(word)
                labels.update(m[0] for m in _LOCAL_END.finditer(word)
                              if not m.start() or word[m.start()-1] in "班仓" or m[0] in {"日班", "夜班"})
                if len(word) >= 5 and word[-4] in "仓库":
                    labels.add(word[-3:])
        for term in labels:
            # A department or product shared by two issuers is not a match.
            out[owner + "\0" + term] = "s"
            if re.fullmatch(r"[\u3400-\u9fff]{1,3}[红黄蓝绿白黑紫灰橙粉青]色", term):
                out[owner + "\0" + term[:-1] + "款"] = "s"
            if owner == fee_owner and not explicit and term.endswith(_FEE_LABELS):
                # Older indexes can include the opening/closing time in the
                # heading. A shortened query still needs both owner and fee.
                if owner.endswith(_EVENT_TIMES):
                    out[owner[:-3] + "\0" + term] = "s"
                else:
                    for suffix in _EVENT_TIMES:
                        out[owner + suffix + "\0" + term] = "s"
    return out


def _unique_subjects(tokens: set[str], *, registered: bool, heading: str,
                     local_metrics: set[tuple[str, str]] | None = None) -> frozenset[str]:
    """Discard ambiguous assignments to one subject, never zip competing values."""
    values = defaultdict(set)
    parallel = defaultdict(set)
    unit_values = defaultdict(set)
    owner = digest(heading) if heading else None
    for unit, value in local_metrics or ():
        unit_values[digest(unit)].add(digest(value))
    for token in tokens:
        _, name, unit, attr, cadence, value, detail = token.split(":")
        values[name, unit, attr, cadence].add(value)
        unit_values[unit].add(value)
        if detail == "l":
            parallel[unit].add(name)
    result = set()
    for token in tokens:
        _, name, unit, attr, cadence, _, detail = token.split(":")
        if registered and detail == "l" and len(parallel[unit]) < 2:
            continue
        # One named parent and two totals with the same unit need distinct
        # metrics or local object labels, even when the period is elided.
        if detail == "o" and name == owner and attr == "unit" and len(unit_values[unit]) > 1:
            continue
        if len(values[name, unit, attr, cadence]) == 1:
            result.add(token)
    return frozenset(result)


def _lexical_heading(text: str) -> tuple[str, bool]:
    """Return the context and whether a named organization owns the labels."""
    titles = set(_TITLE.findall(text))
    if len(titles) == 1:
        return "title\0" + next(iter(titles)), True
    parties = set(_organizations(text, lexical=True))
    if not parties:
        return _unlisted_name(text[:32]) or _heading(text), False
    if len(parties) == 1:
        return next(iter(parties)), True
    # A presenter and several venues are different levels of ownership.
    hosts = [p for p in parties if not p.endswith(_VENUE)]
    if len(hosts) == 1 and text.startswith(hosts[0]):
        return hosts[0], True
    return "", False


def _fee_owner(clause: str) -> str:
    """Recognize an event heading, including one directly before a fee."""
    noun = _unlisted_name(clause[:32])
    if noun.endswith(_FEE_LABELS):
        event = _EVENT_NAME.match(noun)
        return event[0] if event else ""
    if _EVENT_NAME.fullmatch(noun) or noun.endswith(_EVENT_TIMES) or any(fee in clause for fee in _FEE_LABELS):
        return noun
    return ""


def _project_scope(text: str) -> str:
    """An allocation under one explicitly named project cannot prove another."""
    roots = set()
    for match in _PROJECT_NAME.finditer(text):
        stem = _LEX_START.split(match[1])[-1]
        if len(stem) >= 2 and not _GENERIC.match(stem):
            roots.add(stem)
    return next(iter(roots)) if len(roots) == 1 else ""


_REPORT_PERIOD = re.compile(_CALENDAR.pattern + r"|[春夏秋冬]季|暑假|暑期|寒假|寒期|昨晚|昨夜|今晚|"
                           r"[上下]期|[0-9零一二三四五六七八九十]{1,3}月份?(?:[0-9一二三四五六七八九十]{1,3}日)?")
_SITE = re.compile(r"^(?:昨晚|昨夜|上周|本周|这个长假|本次长假)?"
                   r"([\u3400-\u9fff]{2,8}?(?:中转仓|阅览室|生产线|渡线|风场|店))"
                   r"(?=本期|本次|[上下本这](?:个)?[月周季]|\d{4}年|[春夏秋冬]季|暑期|暑假|寒假|寒期|昨晚|昨夜|"
                   r"发出|发运|运出|留存|用电|消耗|生产用电|就用|用了|记|结算|假期|累计|一共|运送|运载|送了|"
                   r"额外开放|整个暑假|延长开放|多开)")
_PAID_RATE = re.compile(r"付费(?:买课|购买|比例)|(?:买课|购买|付费)的?转化率")
_REPORT_EXCLUDE = re.compile(
    r"合计|总计|分别|[和与及、]|未通过|待验收|计划|目标|预测|预计|差额|同比|环比|"
    r"增[加长]|提高|提升|下降|减少|降低|节省|节约|缩短|超出|多出|低于|高于")
_TEST_SUBJECT = re.compile(r"^([\u3400-\u9fff]{3,10}?)(?:的|本次|这次)?([低高常]温)(?:复测|测试)")


def _report_period(sentence: str, previous: str) -> str | None:
    """Do not merge figures from different reporting periods."""
    raw = _REPORT_PERIOD.findall(sentence) or _REPORT_PERIOD.findall(previous)
    periods = {p.replace("个", "").replace("这", "本").replace("暑假", "暑期")
               .replace("寒假", "寒期").replace("昨夜", "昨晚") for p in raw}
    return next(iter(periods), "") if len(periods) <= 1 else None


_BUILD_COST = re.compile(r"(?:搭建([\u3400-\u9fff]{2,5})|([\u3400-\u9fff]{2,5})搭建)(?:获批|另批了?|预算为?)$")


def _item_measure(q: Quantity, owner: str, left: str, right: str) -> str:
    """Retain the object of the action across verb-first and noun-first forms."""
    description = left.removeprefix(owner)
    if q.unit == "cny":
        description = re.sub(r"^(?:本轮|本次|这次|巡展|的)+", "", description)
        cost = _BUILD_COST.fullmatch(description)
        if cost:
            return "build_budget\0" + (cost[1] or cost[2])
    if q.unit == "kg" and re.search("换箱|更换外箱|重新装箱", right):
        product = re.fullmatch(r"(?:本批|这批)([\u3400-\u9fff]{2,6})中有", description)
        if not product:
            product = re.match(r"([\u3400-\u9fff]{2,6}?)(?:待|需|需要|要)(?:换箱|更换外箱|重新装箱)", right)
        if product:
            return "repack\0" + product[1]
    return ""


def _reported_measure(q: Quantity, clause: str, sentence: str, previous: str,
                      actor: str | None, heading: str) -> str:
    """Bind a shared report heading to a named row, without loosening unit matches."""
    left = clause[:q.start].strip()
    if not left or _REPORT_EXCLUDE.search(clause):
        return ""
    site = _SITE.match(left)
    if site and _BRANCH.search(left[site.end():].replace("退款", "")):
        return ""
    subject = site[1] if site else actor
    metric = ""
    if q.unit == "ms" and "冷启动" in left and "平均" in clause and re.search(r"屏幕亮起|亮屏", clause):
        device = _TEST_SUBJECT.match(sentence)
        if not device and left.startswith("冷启动"):
            device = _TEST_SUBJECT.match(previous)
        if device:
            subject = device[1]
            metric = "cold_start_display\0" + device[2]
    elif q.unit == "%":
        # An introductory rate can govern simple rows ("甲渠道是…")
        # but cannot override a second, explicitly named measure.
        title = sentence.partition(",")[0]
        if (_PAID_RATE.search(clause) or (subject and left.startswith(subject)
                and title.endswith("转化率") and _PAID_RATE.search(title) and not ambiguous_claim(title)
                and left[len(subject):] in {"", "渠道", "渠道是", "渠道为", "渠道达到", "渠道录得"})):
            metric = "paid_rate"
    elif q.unit == "ms" and "中位" in sentence and "平均" not in clause and re.search(r"首[个条次]结果", sentence):
        metric = "median_first_result"
    elif not site:
        if not heading or (actor and actor != heading):
            return ""
        subject = heading
        metric = _item_measure(q, heading, left, clause[q.end:])
    elif q.unit == "kWh" and subject.endswith("生产线") and re.search(r"用电|消耗|用了|记了", left):
        if not re.search(r"节省|节约|节能|少用|减少|下降|发电|照明", sentence):
            metric = "power_usage"
    elif q.unit == "kWh" and subject.endswith("风场"):
        if "结算" in sentence or re.fullmatch(r"[^,]+风场记[^,]+(?:,[^,]+风场记[^,]+)+", sentence):
            metric = "settled_energy"
    elif q.unit == "ms" and subject.endswith("阅览室") and re.search(r"额外开放|延长开放|多开了", left):
        metric = "extra_opening"
    elif q.unit == "人次" and subject.endswith("渡线") and re.search(r"运送|送了|运载", left):
        metric = "passengers"
    elif q.unit == "cny" and subject.endswith("店") and (
            "退款准备金" in left or ("留存" in left and "退款准备金" in previous)):
        metric = "refund_reserve"
    elif q.unit == "kg" and subject.endswith("中转仓"):
        item = re.search(r"(?:发出|运出|发运)的?([\u3400-\u9fff]{2,8})净重(?:为|是)?$", left)
        if not item and re.search(r"(?:筐|箱|包装)的重量扣了|扣除(?:筐|箱|包装)重", sentence):
            item = re.search(r"(?:发出|运出去|发运)的([\u3400-\u9fff]{2,8})有$", left)
        if item:
            metric = "outbound_net\0" + item[1]
    if not metric or not subject or _GENERIC.match(subject):
        return ""
    period = _report_period(sentence, previous)
    if period is None:
        return ""
    # Keep the period in the subject hash: a missing or incompatible time
    # must never satisfy this extra route through the generic 'any' cadence.
    return digest("\0".join(("report", subject, metric, period)))


def _resolve_pair(clauses: list[str]) -> None:
    """Resolve adjacent 'former/latter' rows only for an explicit pair."""
    for i in range(2, len(clauses)):
        first, last = clauses[i - 1:i + 1]
        if not first.startswith(("前一家", "前者")) or not last.startswith(("后一家", "后者")):
            continue
        lead = clauses[i - 2]
        parties = _organizations(lead, lexical=True)
        if (len(parties) != 2 or parties[0] == parties[1]
                or len(re.findall("[和与及]", lead)) != 1
                or not any(parties[0] + sep + parties[1] in lead for sep in "和与及")
                or any(ambiguous_claim(c) for c in (lead, first, last))
                or _organizations(first + "," + last, lexical=True)):
            continue
        first = re.sub("^前(?:一家|者)", "", first)
        last = re.sub("^后(?:一家|者)", "", last)
        a, b = (list(iter_quantities(c, lexical=True)) for c in (first, last))
        if len(a) == len(b) == 1 and a[0].unit == b[0].unit:
            clauses[i - 1] = parties[0] + first
            clauses[i] = parties[1] + last


def business_tokens(text: str, metric_pattern: re.Pattern, *, registered: bool,
                    lexical: bool = False) -> frozenset[str]:
    """Extract compact metadata for local relationships from one bounded chunk."""
    if not _HAN.search(text):
        return frozenset()
    heading = None if lexical else _heading(text)
    scoped = False
    project = _project_scope(text) if lexical else ""
    tokens = set()
    if heading and not lexical:
        tokens.add("h:" + digest(heading))
    check_fees = lexical and not registered and any(fee in text for fee in _FEE_LABELS)
    previous_owner = ""
    last_sentence = ""
    for sentence in re.split(r"[。；;！？!?\n]", text):
        if not sentence.strip():
            continue
        fee_owner, previous_owner = previous_owner, ""
        previous, last_sentence = last_sentence, sentence
        sentence_tokens = set()
        local_metrics = set()
        ordered = "分别" in sentence and (not lexical or bool(re.search(r"[、和与及][^,]{1,24}分别", sentence)))
        clauses = [sentence] if ordered else _BREAK.split(sentence)
        if lexical and ("后一家" in sentence or "后者" in sentence):
            _resolve_pair(clauses)
        basis_prefix = ""
        if lexical and len(clauses) > 1 and "每" in clauses[0] and not _organizations(clauses[0], lexical=True):
            basis_prefix = _price_basis(clauses[0])
        # Only a directly adjacent clause in the same sentence can inherit
        # an unambiguous organization. A new name resets the binding.
        previous_clause = ""
        previous_units = set()
        previous_title = ""
        for clause in clauses:
            if not clause or (ambiguous_claim(clause) if lexical else _AMBIGUOUS.search(clause)):
                previous_clause = ""
                previous_title = ""
                continue
            if check_fees and (issuer := _fee_owner(clause)):
                # The heading can introduce a list of receipts in the next
                # sentence. A nearer issuer supersedes it immediately.
                fee_owner = previous_owner = issuer
            values = list(iter_quantities(clause, lexical=lexical))
            if lexical and "一次解决率" in clause:
                values = [q for q in values if not clause.startswith("一次解决率", q.start)]
            # Keep a unit price attached to a preceding quantity, but never
            # assign an unknown peer's amount to the previous recipient.
            prior, previous_clause = previous_clause, clause
            inherited_title, previous_title = previous_title, ""
            if lexical and not values and len(titles := _TITLE.findall(clause)) == 1:
                previous_title = titles[0]
            if lexical and previous_units and not (
                    _PER_UNIT.match(clause) and not previous_units.intersection(q.unit for q in values)):
                prior = ""
            previous_units = {q.unit for q in values}
            if not values:
                continue
            if heading is None:
                heading, scoped = _lexical_heading(text)
            actors = _organizations(clause, lexical=lexical)
            prior_parties = _organizations(prior, lexical=lexical) if prior and not actors else []
            inherited = prior_parties[0] if len(prior_parties) == 1 else None
            paired = _paired_clause(clause, values)
            if "分别" in clause and not paired:
                continue
            for index, q in enumerate(values):
                left = clause[values[index - 1].end if index else 0:q.start][-28:]
                right = clause[q.end:values[index + 1].start if index + 1 < len(values) else None][:18]
                after_conjunction = lexical and index and left.endswith(("和", "与", "及"))
                if not paired and re.search(r"[与和及、]|[至到]$|约$|不$|未$", left) and not (
                        after_conjunction or lexical and left.endswith(("实到", "收到", "达到", "分到", "送到"))):
                    continue
                if q.value in {"0", "1", "2"} and q.unit in {"份", "个", "组", "套", "次", "天", "处", "站"}:
                    continue
                label = paired[index] if paired else left
                context = clause[:values[0].start] if paired else left
                if lexical and not paired and index == 0 and inherited_title and not actors and not _TITLE.search(label):
                    label = "《" + inherited_title + "》" + label
                if lexical and not paired and index > 0:
                    prior_q = values[index - 1]
                    if (prior_q.value == "1" and prior_q.unit in {"件", "台", "份", "箱", "人"}
                            and q.unit in {"ms", "cny"} and not _organizations(left, lexical=True)):
                        # "修一台设备平均耗时…" carries a per-item denominator.
                        label = clause[:prior_q.start][-28:] + left
                        context = label + "每" + prior_q.unit
                metric = [m.lastgroup for m in metric_pattern.finditer(context)]
                if not metric:
                    metric = [m.lastgroup for m in _MEASURE.finditer(context)]
                if not metric and right:
                    metric = [m.lastgroup for m in _MEASURE.finditer(right[:5])]
                attribute = metric[-1] if metric else "unit"
                # Existing date/price/latency rules keep their own qualification.
                if attribute in ("launch", "delivery", "start", "deadline", "latency"):
                    if not lexical or attribute == "latency":
                        continue
                    attribute = "unit"
                period = _PERIOD.search(context)
                cadence = (period[1] or period[2]) if period else ""
                cadence = {"日": "day", "天": "day", "星期": "week", "周": "week",
                           "月": "month", "季": "qtr", "年": "year"}.get(cadence, "any")
                month = _MONTH.search(context)
                if month and (number := normalize_number(month[1])) and 1 <= int(number) <= 12:
                    cadence = "m" + number
                for word, key in (("去年", "prev"), ("今年", "curr"), ("明年", "next")):
                    if word in context:
                        cadence = key
                        break
                if lexical:
                    attribute, cadence, unit = _lexical_measure(
                        q, context, right, attribute, cadence, basis_prefix)
                    if len(values) == 1 and len(actors) <= 1 and not paired:
                        actor = actors[0] if actors else inherited
                        if not actor and q.unit == "ms":
                            actor = _unlisted_name(label)
                        subject = _reported_measure(q, clause, sentence, previous, actor, heading)
                        if subject:
                            sentence_tokens.add(f"f:{subject}:{digest(unit)}:report:any:{digest(q.value)}:s")
                    if unit == "ms" and ("发车间隔" in sentence or "一班" in sentence):
                        peak = re.search(r"(工作日|周末)(早高峰|晚高峰)", sentence)
                        if peak:
                            cadence = "t" + digest(peak[0] + ":" + cadence)
                    # A short label can still rule out a competing generic
                    # total even when it cannot provide evidence on its own.
                    if not registered and not actors and attribute != "unit":
                        local_metrics.add((unit, q.value))
                    is_fee = check_fees and any(fee in label for fee in _FEE_LABELS)
                    if is_fee and label.endswith("收了"):
                        label = label[:-2] + "实收"
                    if not registered and "去掉" in label:
                        label = label.replace("去掉", "消除")
                    names = _lexical_names(
                        "" if after_conjunction and not paired else label,
                        "" if paired else right, actors=actors, heading=heading,
                        inherited=inherited if not (index or paired) else None,
                        metric_pattern=metric_pattern, attribute=attribute,
                        fee_owner=fee_owner if is_fee else "")
                    # A period can disambiguate a company's suffix in a
                    # summary. Older lists store the same name as a peer.
                    if not registered and not is_fee and attribute == "unit" and len(actors) == 1:
                        actor = actors[0]
                        if names.get(actor) == "o" and not _BRANCH.search(actor) and _unlisted_name(actor) == actor:
                            names["peer\0" + actor] = "l"
                    # A local descriptor must stay with its explicit parent.
                    # Unknown peer labels additionally require parallel
                    # assignments in the enrolled document (see below).
                    if not scoped and not actors and not _TITLE.search(label) and not after_conjunction:
                        noun = _unlisted_name(label)
                        # Keep bare excerpts searchable. With an issuer, a
                        # fee label alone must never override that binding.
                        if is_fee and (fee_owner or noun != heading):
                            noun = ""
                        if noun and (not _BRANCH.search(noun) or noun.endswith(("店", "线", "站"))):
                            names["peer\0" + noun] = "l"
                            if not registered and "消耗" in label and not noun.endswith("用了"):
                                names["peer\0" + noun + "用了"] = "l"
                else:
                    unit = q.unit
                    names = _local_names(label, heading, metric_pattern)
                    # Postposed recipients/products stop at conjunctions. Never
                    # let the next recipient inherit the previous number.
                    if not paired and (not names or re.search(r"给|拨|分发|用于|送往", right[:6])
                                       or re.search(r"包括|清单|[有共]$", left)):
                        recipient = re.split("[和与及或、]", right, 1)[0]
                        names = _local_names(recipient, heading, metric_pattern) or names
                    if heading and not names and heading in label and (
                            attribute != "unit" or _ORG.fullmatch(heading) or _NOUN_END.search(heading)):
                        names[heading] = "s"
                    # Keep issuer/recipient evidence independent of loose local
                    # text. Never collapse two different branches to a parent.
                    local_actors = _organizations(label)
                    if not local_actors and not paired and not actors and not index and inherited:
                        local_actors = [inherited]
                    if len(local_actors) == 1:
                        actor = local_actors[0]
                        rest = label.partition(actor)[2] if actor in label else label
                        if not _BRANCH.search(rest) and not _BRANCH.search(right[:8]):
                            names[actor] = "o"
                for name, detail in names.items():
                    sentence_tokens.add(":".join(("f", digest(name), digest(unit), attribute, cadence,
                                                  digest(q.value), detail)))
        # Another paragraph can make the chunk heading ambiguous. Apply the
        # same single-owner check locally before merging independent sentences.
        if local_metrics and sentence_tokens:
            owner, named = (heading, scoped) if scoped else _lexical_heading(sentence)
            if named:
                sentence_tokens = _unique_subjects(sentence_tokens, registered=False, heading=owner,
                                                   local_metrics=local_metrics)
        tokens.update(sentence_tokens)
    if lexical:
        result = _unique_subjects(tokens, registered=registered, heading=heading or "")
        if project and result:
            result |= {"h:" + digest(project)}
        return result
    if not any(token.startswith("f:") for token in tokens):
        return frozenset()
    # Only live queries need possible owner hashes. Index rows keep one
    # registered heading, never a large bag of every possible substring.
    if not registered:
        lead = re.split(r"[。；;！？!?\n]", text[:48], 1)[0]
        for word in _HAN.findall(lead):
            for size in range(3, min(len(word), 10) + 1):
                for offset in range(len(word) - size + 1):
                    tokens.add("m:" + digest(word[offset:offset + size]))
        for match in _TITLE.finditer(lead):
            tokens.add("m:" + digest(match[1]))
    return frozenset(tokens)


@dataclass(frozen=True)
class BusinessMatch:
    matches: int = 0
    conflict: bool = False
    different_owner: bool = False


def compare_business(query: frozenset[str], source: frozenset[str], *,
                     strict: bool = False) -> BusinessMatch:
    if not query or not source:
        return BusinessMatch()
    owners = [s[2:] for s in source if s.startswith("h:")]
    if strict:
        live = {s[2:] for s in query if s.startswith("h:")}
        if owners and live and live.isdisjoint(owners):
            return BusinessMatch(different_owner=True)
        owners = []
    same_owner = any("m:" + h in query or "h:" + h in query for h in owners)

    def index(tokens):
        result = defaultdict(set)
        for token in tokens:
            if token.startswith("f:"):
                _, subject, unit, attr, cadence, value, detail = token.split(":")
                result[subject, unit].add((attr, cadence, value, detail))
        return result

    a, b = index(query), index(source)
    # An initial peer in a side-by-side list is not a parent organization.
    different_owner = bool(owners and not same_owner and not any(subject in owners for subject, _ in b))
    hits = set()
    conflict = False
    for key in a.keys() & b.keys():
        for attr, cadence, value, specificity in a[key]:
            compatible = set()
            for m, p, v, s in b[key]:
                direct = specificity == s == "o"
                parallel = strict and specificity == s == "l"
                if strict and not (direct or parallel or specificity == s == "s"):
                    continue
                if strict and m != attr and (m in _NO_IMPLICIT_METRIC or attr in _NO_IMPLICIT_METRIC):
                    continue
                if strict and m != attr and "price" in (m, attr) and "unit" in (m, attr):
                    continue
                if not (direct or parallel) and (different_owner or specificity == s == "a"
                                   or not (same_owner or specificity == s == "s")):
                    continue
                if m != attr and not ("unit" in (attr, m) and (same_owner or direct or strict)):
                    continue
                if p == cadence or "any" in (p, cadence):
                    compatible.add(v)
            if compatible == {value}:
                hits.add((key[1], value))
            elif compatible and value not in compatible:
                conflict = True
    return BusinessMatch(len(hits), conflict, different_owner and not hits)
