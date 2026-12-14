"""Structured corroboration verifier for semantic retrieval candidates.

Similarity alone is NOT leakage (e.g., two unrelated passages both discussing
database optimization). This module extracts structured evidence features from
both registered chunks and candidate query text, and verifies whether high
semantic similarity is corroborated by entity/number/date overlaps within a
sentence or verbatim fragment fingerprints. These are evidence heuristics,
not proof that a factual relationship or confidentiality was established.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from decimal import Decimal
import math
import re
import unicodedata

from .zh_business import (
    ambiguous_claim, business_tokens, compare_business, digest as _digest, lexical_qualifiers, valid_token,
)
from .zh_quantity import iter_quantities

FEATURE_VERSION = 3

# Structured feature extractors (Chinese + English).
_CODENAME_EN = re.compile(
    r"\b(?i:Project|Codename|Initiative|Milestone|System|Cluster|Tenant|Client)\s+([A-Z][A-Za-z0-9_-]{2,32})\b"
)
_CODENAME_ZH = re.compile(
    r"(?:项目(?:代号|名称)?|代号|计划|客户|系统|方案|型号|集群|版本)(?:为|是)?[:\s]*"
    r"([A-Za-z][A-Za-z0-9_-]{1,23}|[\u4e00-\u9fff]{2,12})"
)
_POSTFIX_NAME = re.compile(
    r"(?:^|[\s,，:：])([A-Z][A-Za-z0-9_-]{1,23}|[\u4e00-\u9fff]{2,6})\s*(?:项目|计划)(?!代号|名称)"
)
_ALIAS = re.compile(
    r"\(\s*(?:别名|又称|简称|英文名|代号|alias|also known as|aka)\s*[:为]?\s*"
    r"[\"“「]?([A-Za-z\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff_-]{1,23})[\"”」]?\s*\)", re.I
)
_IDENT_CODE = re.compile(r"\b[A-Z]{2,8}-\d{2,8}\b|\b[A-Z][a-z]+[A-Z][A-Za-z0-9]{2,24}\b")
_QUOTED_TERM = re.compile(r"[《「『\"]([A-Za-z0-9\u4e00-\u9fff_-]{2,24})[》」』\"]")

_YEAR = r"(?:20[0-9]{2}|二[零〇][零〇一二三四五六七八九]{2})"
_PART = r"(?:[0-9]{1,2}|[一二三四五六七八九十]{1,3})"
_DATE_TIME = re.compile(
    rf"(?<![0-9])(?:Q(?P<qfirst>[1-4])\s*(?P<qyear>{_YEAR})|(?P<year>{_YEAR})\s*"
    rf"(?:年?\s*(?:Q|第?)(?P<q>[一二三四1-4])\s*季度|年?\s*Q(?P<quarter>[1-4])|"
    rf"[-/年]\s*(?P<month>{_PART})(?:\s*[-/月]\s*(?P<day>{_PART})[日号]?|月)?))(?![0-9])",
    re.I,
)
_VALUE = re.compile(
    r"(?<![0-9.])(?P<prefix>人民币|美元|USD|RMB|CNY|[$¥€£])?\s*"
    r"(?P<num>[0-9]{1,3}(?:,[0-9]{3}){1,4}|[0-9]{1,15})(?:\.(?P<frac>[0-9]{1,8}))?(?![0-9])"
    r"\s*(?P<scale>千万|百万|十万|万|亿|千|thousand|million|billion|[kmb](?![a-z]))?"
    r"\s*(?P<unit>美元|人民币|欧元|英镑|元|USD|CNY|RMB|%|‰|毫秒|ms|qps|tps|TB|GB|PB|"
    r"次/秒|笔/秒|人|台|笔|条|次)?", re.I,
)
_CURRENCY = {"$": "usd", "美元": "usd", "usd": "usd", "¥": "cny", "元": "cny",
             "人民币": "cny", "rmb": "cny", "cny": "cny", "£": "gbp", "英镑": "gbp",
             "€": "eur", "欧元": "eur"}
_SCALE = {"千": 1000, "k": 1000, "thousand": 1000, "万": 10_000, "十万": 100_000,
          "百万": 1_000_000, "million": 1_000_000, "m": 1_000_000,
          "千万": 10_000_000, "亿": 100_000_000, "b": 1_000_000_000, "billion": 1_000_000_000}
_METRICS = {
    "budget": r"预算|投入|经费|资金|成本|支出|\b(?:budget|costs?|expenditure|spend(?:ing)?)\b",
    "revenue": r"营收|收入|销售额|\brevenue\b",
    "profit": r"利润|盈利|\bprofit\b",
    "valuation": r"估值|市值|\bvaluation\b",
    "contract": r"合同额|合同金额|签约金额|\bcontract value\b",
    "acquisition": r"收购价|收购款|交易金额|并购价|\bacquisition price\b",
    "throughput": r"吞吐|每秒请求|峰值请求|并发量|\bthroughput\b",
    "latency": r"延迟|时延|响应时间|\blatency\b",
    "availability": r"可用性|可用率|\bavailability\b",
    "growth": r"增长率|增幅|增长|\bgrowth\b",
    "users": r"用户数|用户量|\busers\b",
    "staff": r"员工数|人数|编制|\bheadcount\b",
    "launch": r"上线|发布|投产|启用|\b(?:launch|release|go live)\b",
    "delivery": r"交付|交货|\bdelivery\b",
    "start": r"启动|开工|开始|\bstart\b",
    "deadline": r"截止|到期|到期日|\bdeadline\b",
}
_METRIC = re.compile("|".join(f"(?P<{k}>{v})" for k, v in _METRICS.items()), re.I)
_DATE_METRICS = {"launch", "delivery", "start", "deadline"}
_FRAGMENT_SPAN = 16
_FRAGMENT_STEP = 4
_SENTENCE_BREAK = re.compile(r"[。！？!?;；\n]+|(?<!\d)\.(?!\d)")
# Chinese has no mandatory whitespace around names. Strip common following
# predicates/noun phrases, rather than treating the first eight characters as
# part of the name (e.g. 猎户座核心交易库 / 猎户座主账本).
_ZH_NAME_SUFFIX = re.compile(
    r"核心|主账|计划|准备|目标|预计|将于|于|在|的|预算|投入|成本|收入|营收|利润|估值|"
    r"吞吐|峰值|延迟|交付|上线|发布|启动|截止|定于|拟于|拟定|经费|销售额|人员|用户|合同|"
    r"今年|明年|去年|年度|时延|响应时间|服务|可用性|可用率|资金|增长率"
)

_COMMON_STOP_ENTITIES = frozenset({
    "project", "system", "version", "database", "service", "model",
    "项目", "系统", "方案", "版本", "服务", "数据库", "优化",
})


def normalize_for_features(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).split())


def _compact_for_fragments(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return re.sub(r"[\s\u3000,.;:!?，。；：！？、()（）\[\]【】\"'“”‘’]+", "", normalized)


@dataclass(frozen=True)
class ChunkFeatures:
    """Structured evidence extracted from a text chunk (no raw prose persisted)."""

    entities: frozenset[str]
    numbers: frozenset[str]
    dates: frozenset[str]
    fact_pairs: frozenset[str]  # Wire name retained; sentence cooccurrence only.
    fragment_hashes: frozenset[str]
    # Marker, subject hash, attribute, anchor type, canonical value hash.
    # None denotes legacy features. New chunks always serialize this field.
    bound_facts: frozenset[str] | None = None
    business: frozenset[str] | None = None

    def to_dict(self) -> dict[str, list[str] | int]:
        data: dict[str, list[str] | int] = {
            "entities": sorted(self.entities),
            "numbers": sorted(self.numbers),
            "dates": sorted(self.dates),
            "fact_pairs": sorted(self.fact_pairs),
            "fragment_hashes": sorted(self.fragment_hashes),
        }
        if self.bound_facts is not None:
            data["bound_facts"] = sorted(self.bound_facts)
            data["feature_version"] = 2
        if self.business is not None:
            data["feature_version"] = FEATURE_VERSION
            data["business"] = sorted(self.business)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ChunkFeatures":
        keys = {"entities", "numbers", "dates", "fact_pairs", "fragment_hashes"}
        if isinstance(data, dict) and "feature_version" in data:
            if type(data["feature_version"]) is not int or data["feature_version"] not in (2, FEATURE_VERSION):
                raise ValueError("unknown semantic feature version")
            keys.update(("feature_version", "bound_facts"))
            if data["feature_version"] == FEATURE_VERSION:
                keys.add("business")
        if not isinstance(data, dict) or set(data) != keys:
            raise ValueError("invalid semantic feature fields")
        for key in keys - {"feature_version"}:
            values = data[key]
            if (not isinstance(values, list)
                    or any(not isinstance(v, str) or not 1 <= len(v) <= 256 for v in values)
                    or len(set(values)) != len(values)):
                raise ValueError("invalid semantic feature values")
            width = {"fact_pairs": 16, "fragment_hashes": 24}.get(key)
            if width and any(not re.fullmatch(rf"[0-9a-f]{{{width}}}", v) for v in values):
                raise ValueError("invalid semantic feature fingerprint")
            if key == "bound_facts" and any(
                    not re.fullmatch(r"[pa]:[0-9a-f]{24}:[a-z0-9_]{1,32}:[nd]:[0-9a-f]{24}", v)
                    for v in values):
                raise ValueError("invalid semantic binding")
            if key == "business" and any(not valid_token(v) for v in values):
                raise ValueError("invalid business feature")
        return cls(
            entities=frozenset(data["entities"]),
            numbers=frozenset(data["numbers"]),
            dates=frozenset(data["dates"]),
            fact_pairs=frozenset(data["fact_pairs"]),
            fragment_hashes=frozenset(data["fragment_hashes"]),
            bound_facts=frozenset(data["bound_facts"]) if "bound_facts" in data else None,
            business=frozenset(data["business"]) if "business" in data else None,
        )


def _extract_entities(norm: str) -> set[str]:
    entities: set[str] = set()
    for match in _CODENAME_EN.finditer(norm):
        token = match.group(1).strip().casefold()
        if token not in _COMMON_STOP_ENTITIES:
            entities.add(token)
    for match in _CODENAME_ZH.finditer(norm):
        term = _ZH_NAME_SUFFIX.split(match.group(1), maxsplit=1)[0].strip().casefold()
        if len(term) >= 2 and term not in _COMMON_STOP_ENTITIES:
            entities.add(term)
    for match in _POSTFIX_NAME.finditer(norm):
        term = match.group(1).strip().casefold()
        if term not in _COMMON_STOP_ENTITIES and not term.startswith(("项目", "代号", "计划")):
            entities.add(term)
    for match in _IDENT_CODE.finditer(norm):
        token = match.group(0).strip().casefold()
        if token not in _COMMON_STOP_ENTITIES:
            entities.add(token)
    for match in _QUOTED_TERM.finditer(norm):
        term = match.group(1).strip().casefold()
        if len(term) >= 2 and term not in _COMMON_STOP_ENTITIES:
            entities.add(term)
    return entities


_DIGITS = str.maketrans("零〇一二三四五六七八九", "00123456789")
_CLAUSE = re.compile(r"(?<![0-9]),|,(?![0-9])|、")
_NEGATION = re.compile(r"不是|并非|未达到|不超过|低于|高于|至少|至多|否认|假设|示例|\b(?:not|under|over|example)\b", re.I)


def _integer(value: str) -> int:
    digits = value.translate(_DIGITS)
    if "十" in digits:
        left, right = digits.split("十", 1)
        return int(left or "1") * 10 + int(right or "0")
    return int(digits)


def _date_anchor(match: re.Match) -> str:
    year = _integer(match["year"] or match["qyear"])
    quarter = match["qfirst"] or match["quarter"] or match["q"]
    if quarter:
        return f"{year}-q{_integer(quarter)}"
    day = match["day"]
    parsed = date(year, _integer(match["month"]), _integer(day) if day else 1)
    return parsed.isoformat() if day else parsed.isoformat()[:7]


def _value_anchor(match: re.Match) -> str | None:
    prefix = (match["prefix"] or "").casefold()
    suffix = (match["unit"] or "").casefold()
    scale = (match["scale"] or "").casefold()
    if prefix and suffix and _CURRENCY.get(prefix) != _CURRENCY.get(suffix):
        return None
    unit = _CURRENCY.get(prefix or suffix, suffix)
    if not unit and not scale and len(match["num"]) < 4:
        return None
    if unit == "毫秒":
        unit = "ms"
    amount = Decimal(match["num"].replace(",", "") + "." + (match["frac"] or "0"))
    amount *= _SCALE.get(scale, 1)
    return f"{unit or 'count'}:{format(amount.normalize(), 'f')}"


def _anchors(sentence: str):
    # Exclude the entire date span, including its year, from numeric evidence.
    start = 0
    for match in _DATE_TIME.finditer(sentence):
        yield from _values(sentence, start, match.start())
        try:
            yield match.start(), match.end(), "d", _date_anchor(match)
        except ValueError:
            pass  # malformed calendar values cannot become anchors
        start = match.end()
    yield from _values(sentence, start, len(sentence))


def _values(text: str, start: int, end: int):
    # Prefer a fully parsed quantity over substrings such as the trailing
    # digits of a mixed Chinese / Arabic amount. Keep legacy English scales.
    cursor = start
    for q in iter_quantities(text[start:end]):
        lo, hi = start + q.start, start + q.end
        if re.match(r"\s*(?:million|billion|thousand|[kmb]\b)", text[hi:], re.I):
            continue
        yield from _legacy_values(text, cursor, lo)
        yield lo, hi, "n", f"{q.unit}:{q.value}"
        cursor = hi
    yield from _legacy_values(text, cursor, end)


def _legacy_values(text: str, start: int, end: int):
    for match in _VALUE.finditer(text, start, end):
        # Only English magnitudes / legacy storage units and bare counts
        # remain here. Never resurrect a rejected Chinese quantity as exact.
        if not text.isascii() and (match["prefix"] or match["unit"] or match["scale"]) and (
                (match["scale"] or "").casefold() not in {"k", "m", "b", "thousand", "million", "billion"}
                and (match["unit"] or "").casefold() not in {"gb", "tb", "pb"}):
            continue
        if re.search(r"约|左右|不超过|不为|上下|以上|以下|[~～/]", text[max(start, match.start()-3):match.end()+2]):
            continue
        value = _value_anchor(match)
        if value is not None:
            yield match.start(), match.end(), "n", value


def _attribute(left: str, right: str, kind: str, value: str) -> str | None:
    # Stop before the adjacent value. A date applies to the named event in
    # its clause. A quantity applies to the nearest preceding named metric.
    if _NEGATION.search(left) or left.rstrip().endswith(("-", "−", ">", "<")):
        return None
    before = [m.lastgroup for m in _METRIC.finditer(left[-48:])]
    after = [m.lastgroup for m in _METRIC.finditer(right[:24])]
    if kind == "d":
        named = set(before + after) & _DATE_METRICS
        return next(iter(named)) if len(named) == 1 else None
    unit = value.partition(":")[0]
    if unit in ("qps", "tps", "次/秒", "笔/秒"):
        return "throughput"
    metric = next((m for m in reversed(before) if m not in _DATE_METRICS), None)
    if not metric and right.lstrip().startswith("的"):
        metric = next((m for m in after if m not in _DATE_METRICS), None)
    if metric == "latency":
        percentile = re.search(r"(?i)p(50|90|95|99)(?!\d)", left)
        if percentile:
            metric += "_p" + percentile[1]
    return metric


_THROUGHPUT_UNIT = re.compile(r"qps|tps|[次笔]/秒", re.I)


def extract_chunk_features(text: str, *, registered: bool = False) -> ChunkFeatures:
    """Keep explicitly named subjects and local business roles distinct."""
    return _extract(text, registered=registered, lexical=False)


def extract_lexical_features(text: str, *, registered: bool = False) -> ChunkFeatures:
    """Use the lexical backend's relation rules on both sides of the index."""
    return _extract(text, registered=registered, lexical=True)


def _extract(text: str, *, registered: bool, lexical: bool) -> ChunkFeatures:
    entities, numbers, dates = set(), set(), set()
    fact_pairs: set[str] = set()
    bindings: set[str] = set()
    normalized = unicodedata.normalize("NFKC", text)
    for raw in _SENTENCE_BREAK.split(normalized):
        if lexical and not (_METRIC.search(raw) or _THROUGHPUT_UNIT.search(raw)):
            # _attribute cannot bind any named claim here. Local business
            # facts still run below on the full normalized input.
            continue
        sentence = normalize_for_features(raw)
        declarations = [(sentence[max(0, m.start() - 48):m.start()].rstrip().casefold(), m[1].casefold())
                        for m in _ALIAS.finditer(sentence)]
        sentence = _ALIAS.sub(" ", sentence)
        subjects = _extract_entities(sentence)
        entities.update(subjects)
        subject = next(iter(subjects)) if len(subjects) == 1 else None
        aliases = {name for prefix, name in declarations if subject
                   and prefix.rstrip('」”"').endswith((subject, subject + "项目"))
                   and name not in _COMMON_STOP_ENTITIES}
        if len(aliases) > 8:
            aliases.clear()
        if subject:
            entities.update(aliases)
        if lexical and not subjects:
            # Local business roles are handled below. Unbound counts cannot
            # contribute evidence in a lexical-only decision.
            continue
        for clause in _CLAUSE.split(sentence):
            local = _extract_entities(clause)
            owner = next(iter(local)) if len(local) == 1 else subject if not local else None
            if (re.search(r"(?:和|与|及)(?:项目|代号|客户|系统)|分别|各自|并非|假设|不是", clause)
                    or lexical and ambiguous_claim(clause)):
                owner = None
            if owner:
                entities.add(owner)
            elif lexical:
                continue
            anchors = list(_anchors(clause))
            for i, (start, end, kind, anchor) in enumerate(anchors):
                (dates if kind == "d" else numbers).add(anchor)
                if not owner:
                    continue
                left = clause[anchors[i-1][1] if i else 0:start]
                right = clause[end:anchors[i+1][0] if i+1 < len(anchors) else None]
                attr = _attribute(left, right, kind, anchor)
                if attr is None:
                    continue
                if lexical and kind == "n":
                    attr, period, basis = lexical_qualifiers(clause[:start], attr)
                    anchor += ":" + period + ":" + basis
                # Only a registered document's explicit alias is trusted in
                # verification. The query cannot introduce its own alias.
                for name in {owner, *(aliases if owner == subject else ())}:
                    marker = "p" if name == owner else "a"
                    token = f"{_digest(name)}:{attr}:{kind}:{_digest(anchor)}"
                    bindings.add(f"{marker}:{token}")
                    fact_pairs.add(_digest(token)[:16])

    # Continuous fragment SHA-256 fingerprints over punctuation-stripped text.
    compact = _compact_for_fragments(text)
    fragment_hashes: set[str] = set()
    if len(compact) >= _FRAGMENT_SPAN:
        for offset in range(0, len(compact) - _FRAGMENT_SPAN + 1, _FRAGMENT_STEP):
            span = compact[offset:offset + _FRAGMENT_SPAN]
            fragment_hashes.add(_digest(span))

    return ChunkFeatures(
        entities=frozenset(entities),
        numbers=frozenset(numbers),
        dates=frozenset(dates),
        fact_pairs=frozenset(fact_pairs),
        fragment_hashes=frozenset(fragment_hashes),
        bound_facts=frozenset(bindings),
        business=business_tokens(normalized, _METRIC, registered=registered, lexical=lexical),
    )


def fact_terms(features: ChunkFeatures) -> tuple[str, ...]:
    """FTS hints for an explicit relation, including normalized units and amounts.

    The hash only retrieves a candidate. Attribute, ownership, polarity and
    competing values are checked against its structured features afterwards.
    """
    terms = {"rel" + _digest(item[2:]) for item in features.bound_facts or ()}
    for item in features.business or ():
        if item.startswith("f:"):
            _, subject, unit, _, _, value, _ = item.split(":")
            terms.add("biz" + _digest(subject + unit + value))
    return tuple(sorted(terms))


@dataclass(frozen=True)
class SemanticThresholds:
    """Calibrated thresholds separating observation from corroborated leakage.

    Thresholds must be calibrated against a document-split evaluation dataset,
    not assumed to be a universal constant like 0.8.
    """

    # Minimum vector cosine similarity to consider a candidate in observe logs.
    observe_cosine: float = 0.55
    # Minimum cosine similarity for corroborated leakage (requires corroboration).
    corroborated_cosine: float = 0.65
    # Minimum combined score when lexical + vector both recall the chunk.
    corroborated_hybrid: float = 0.60
    # Minimum number of independent corroboration signals (or verbatim fragments).
    min_corroboration_signals: int = 2
    # Minimum continuous fragment overlaps that alone corroborate verbatim reuse.
    min_verbatim_fragments: int = 3
    # Optional reranker score floor if a reranker is attached.
    min_rerank_score: float | None = None

    def __post_init__(self) -> None:
        for value in (self.observe_cosine, self.corroborated_cosine, self.corroborated_hybrid):
            if isinstance(value, bool) or not math.isfinite(value) or not 0 <= value <= 1:
                raise ValueError("semantic thresholds must be finite values between zero and one")
        for value in (self.min_corroboration_signals, self.min_verbatim_fragments):
            if type(value) is not int or value < 1:
                raise ValueError("semantic signal thresholds must be positive integers")
        if self.min_rerank_score is not None and not math.isfinite(self.min_rerank_score):
            raise ValueError("reranker threshold must be finite")


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of structured verification for one retrieved candidate chunk."""

    doc_id: str
    chunk_id: str
    sensitivity: str
    scope: tuple[str, ...]
    cosine_score: float | None
    lexical_score: float
    rerank_score: float | None
    hybrid_score: float | None
    classification: str  # SEMANTIC_CORROBORATED | SEMANTIC_SIMILAR_ONLY | NONE
    corroboration_flags: tuple[str, ...]
    corroboration_score: float


def _relations(query: ChunkFeatures, candidate: ChunkFeatures) -> tuple[int, int, bool]:
    """Count compatible anchor types per subject, discarding conflicting claims."""
    def group(features: ChunkFeatures, allow_alias: bool):
        result: dict[tuple[str, str, str], set[str]] = {}
        for item in features.bound_facts or ():
            marker, subject, attribute, kind, value = item.split(":")
            if marker == "p" or allow_alias:
                result.setdefault((subject, attribute, kind), set()).add(value)
        return result

    left, right = group(query, False), group(candidate, True)
    conflicts = set()
    matched = set()
    for key in left.keys() & right.keys():
        if len(left[key]) == 1 and left[key] == right[key]:
            matched.add(key)
        else:
            conflicts.add(key[0])
    signals: dict[str, set[str]] = {}
    for subject, _, kind in matched:
        if subject not in conflicts:
            signals.setdefault(subject, set()).add(kind)
    # Entity, date and quantity each count at most once for one subject.
    return (sum(key[0] not in conflicts for key in matched),
            max((1 + len(kinds) for kinds in signals.values()), default=0), bool(conflicts))


def verify_lexical_candidate(
    query_features: ChunkFeatures, candidate_features: ChunkFeatures, *,
    doc_id: str, chunk_id: str, sensitivity: str, scope: tuple[str, ...],
    lexical_score: float, thresholds: SemanticThresholds = SemanticThresholds(),
) -> VerificationResult:
    """BM25 ranks documents. Only a locally bound, consistent fact can act."""
    if not math.isfinite(lexical_score) or not 0 <= lexical_score <= 1:
        raise ValueError("invalid lexical retrieval score")
    if candidate_features.business is None or query_features.business is None:
        raise ValueError("lexical verification requires current features")
    count, independent, conflict = _relations(query_features, candidate_features)
    business = compare_business(query_features.business, candidate_features.business, strict=True)
    flags = ["lexical_only"]
    if count:
        flags.append(f"bound_attributes:{count}")
    if business.matches:
        flags.append(f"business_attributes:{business.matches}")
    if business.different_owner:
        flags.append("business_owner_mismatch")
    if conflict or business.conflict:
        flags.append("attribute_conflict")
    signals = max(independent if query_features.entities & candidate_features.entities else 0,
                  2 if business.matches else 0)
    strong = (
        lexical_score > 0 and sensitivity in {"SECRET", "CONFIDENTIAL", "INTERNAL"}
        and not (conflict or business.conflict or business.different_owner)
        and signals >= thresholds.min_corroboration_signals
        and thresholds.min_rerank_score is None
    )
    # Suppress unrelated BM25 hits. A weak match is informational only.
    related = bool(count or business.matches or query_features.entities & candidate_features.entities
                   or query_features.fragment_hashes & candidate_features.fragment_hashes)
    classification = ("SEMANTIC_CORROBORATED" if strong else
                      "SEMANTIC_SIMILAR_ONLY" if related else "NONE")
    return VerificationResult(
        doc_id=doc_id, chunk_id=chunk_id, sensitivity=sensitivity, scope=scope,
        cosine_score=None, lexical_score=round(lexical_score, 8), hybrid_score=None,
        rerank_score=None, classification=classification, corroboration_flags=tuple(flags),
        corroboration_score=0.90 if strong else 0.40 if related else 0.0,
    )


def verify_candidate(
    query_features: ChunkFeatures,
    candidate_features: ChunkFeatures,
    *,
    doc_id: str,
    chunk_id: str,
    sensitivity: str,
    scope: tuple[str, ...],
    cosine_score: float,
    lexical_score: float,
    thresholds: SemanticThresholds = SemanticThresholds(),
    rerank_score: float | None = None,
) -> VerificationResult:
    """Apply corroboration heuristics to a retrieved candidate, not fact proof."""
    if (not math.isfinite(cosine_score) or not -1.0001 <= cosine_score <= 1.0001
            or not math.isfinite(lexical_score)
            or (rerank_score is not None and not math.isfinite(rerank_score))):
        raise ValueError("invalid semantic retrieval score")
    flags: list[str] = []
    signals = 0

    entity_overlap = query_features.entities & candidate_features.entities
    if entity_overlap:
        flags.append(f"entity_overlap:{len(entity_overlap)}")
        signals += 1

    number_overlap = query_features.numbers & candidate_features.numbers
    if number_overlap:
        flags.append(f"number_overlap:{len(number_overlap)}")
        signals += 1

    date_overlap = query_features.dates & candidate_features.dates
    if date_overlap:
        flags.append(f"date_overlap:{len(date_overlap)}")
        signals += 1

    matched, independent, conflict = _relations(query_features, candidate_features)
    if matched:
        flags.append(f"sentence_cooccurrence:{matched}")
        flags.append(f"bound_attributes:{matched}")
    business = compare_business(query_features.business or frozenset(), candidate_features.business or frozenset())
    conflict |= business.conflict
    if business.matches:
        flags.append(f"business_attributes:{business.matches}")
    if business.different_owner:
        flags.append("business_owner_mismatch")
    if conflict:
        flags.append("attribute_conflict")
    if candidate_features.business is None:
        flags.append("legacy_features")

    fragment_overlap = query_features.fragment_hashes & candidate_features.fragment_hashes
    if fragment_overlap:
        flags.append(f"verbatim_fragments:{len(fragment_overlap)}")
    # Re-used introductory text does not resolve contradictory or swapped
    # facts. A legacy chunk cannot infer relationships from co-occurrence.
    subjects_differ = bool(query_features.entities and candidate_features.entities
                           and not entity_overlap)
    unbound_values = bool(not matched and (
        query_features.bound_facts and candidate_features.bound_facts
        or query_features.numbers and candidate_features.numbers and not number_overlap
        or query_features.dates and candidate_features.dates and not date_overlap))

    # Blend normalized cosine and bounded lexical recall signal.
    lex_norm = min(1.0, max(0.0, lexical_score))
    hybrid_score = round(0.75 * max(0.0, cosine_score) + 0.25 * lex_norm, 4)

    rerank_ok = (
        thresholds.min_rerank_score is None
        or (rerank_score is not None and rerank_score >= thresholds.min_rerank_score)
    )

    corroborated = (
        rerank_ok
        and sensitivity in {"SECRET", "CONFIDENTIAL", "INTERNAL"}
        and (
            (
                (cosine_score >= thresholds.corroborated_cosine
                 or hybrid_score >= thresholds.corroborated_hybrid)
                and not conflict
                and ((independent >= thresholds.min_corroboration_signals and bool(entity_overlap))
                     or (business.matches and thresholds.min_corroboration_signals <= 2))
            )
            or (
                len(fragment_overlap) >= thresholds.min_verbatim_fragments
                and cosine_score >= thresholds.observe_cosine
                and not (conflict or subjects_differ or unbound_values or business.different_owner)
            )
        )
    )

    if corroborated:
        classification = "SEMANTIC_CORROBORATED"
        corroboration_score = min(0.96, round(0.82 + 0.04 * min(independent, 3)
                                              + 0.05 * max(0.0, cosine_score - 0.65), 4))
    elif cosine_score >= thresholds.observe_cosine or (lex_norm >= 0.5 and signals >= 1):
        classification = "SEMANTIC_SIMILAR_ONLY"
        corroboration_score = min(0.75, round(0.40 + 0.25 * max(0.0, cosine_score), 4))
    else:
        classification = "NONE"
        corroboration_score = 0.0

    return VerificationResult(
        doc_id=doc_id,
        chunk_id=chunk_id,
        sensitivity=sensitivity,
        scope=scope,
        cosine_score=round(cosine_score, 4),
        lexical_score=round(lex_norm, 4),
        rerank_score=round(rerank_score, 4) if rerank_score is not None else None,
        hybrid_score=hybrid_score,
        classification=classification,
        corroboration_flags=tuple(flags),
        corroboration_score=corroboration_score,
    )
