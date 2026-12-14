"""Local four-layer content recognition for synchronous outbound gates.

The returned verdict contains rule IDs and category scores, never matched
content.  Scores are deterministic decision weights, not leak probabilities.
"""
from __future__ import annotations

import base64
from bisect import bisect_right
import binascii
import hashlib
import hmac
import math
import re
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from io import StringIO
from typing import TYPE_CHECKING, Callable, Iterable, Mapping
from urllib.parse import unquote

from .request_budget import clamp_deadline

if TYPE_CHECKING:
    from .detection import ContentIndex
    from .semantic_runtime import SemanticRuntime
    from .window_cache import TextChunk, WindowEvidenceCache


MAX_TEXT_BYTES = 16 * 1024 * 1024
INSPECTION_SECONDS = 1.25
BLOCK_THRESHOLD = 0.80
REVIEW_THRESHOLD = 0.50
RULE_VERSION = "content-dlp-rules/6"
NORM_VERSION = "content-dlp-norm/2"
_HAS_NORM_DIFF = "__HAS_NORM_DIFF__"
_ASSIGN_DELIM = "__ASSIGN_DELIM__"
_ASSIGN_KEYWORD = "__ASSIGN_KEYWORD__"
_ASSIGN_KEYWORDS = ("key", "secret", "token", "password", "passwd", "credential")
_VERDICT_REASONS = {
    "ALLOW": "REQUIRED_CHECKS_COMPLETE",
    "REVIEW": "AMBIGUOUS_CONTENT",
    "BLOCK": "MATCHED_SENSITIVE_CONTENT",
}

# Rules that cannot match across a newline boundary. Safe to evaluate and cache
# per newline-aligned window with +/-128-char context halos.
_BOUNDED_LOCAL_RULES = frozenset({
    "AWS_ACCESS_KEY",
    "PRIVATE_KEY",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "SK_API_KEY",
    "SLACK_TOKEN",
    "GOOGLE_API_KEY",
    "ALIYUN_ACCESS_KEY",
    "TENCENT_SECRET_ID",
    "STRIPE_SECRET_KEY",
    "JWT",
    "URL_PASSWORD",
})

# Cross-line rules containing `\s` that may span newline boundaries. Always
# evaluated against complete views (gated by the union of cached witnesses).
_FULL_TEXT_RULES = frozenset({
    # PII carries row/column provenance. A cached window has no stable row
    # number after edits to preceding paragraphs. Use the full witness view.
    "US_SSN", "CN_ID", "PAYMENT_CARD", "CN_PASSPORT", "CN_PHONE", "EMAIL",
    "BEARER_TOKEN",
    "ASSIGNED_SECRET",
    "CN_NAME",
    "CN_ADDRESS",
})

_EDM_TOKEN = re.compile(r"[A-Za-z0-9_@.+-]{2,128}|[㐀-鿿]{2,128}")
_CHINESE_RUN = re.compile(r"[㐀-鿿]+")
_WORD = re.compile(r"\w+")


@dataclass(frozen=True)
class DLPVerdict:
    decision: str
    reason: str
    rule_ids: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    category_scores: Mapping[str, float] = field(default_factory=dict)
    # Deduplicated (category, rule_id, score) triples, so a caller can apply a
    # per-category or per-rule action without re-running inspection. Metadata
    # only: no matched content appears here.
    evidence: tuple[tuple[str, str, float], ...] = ()
    timed_out: bool = False
    record_signals: tuple[_Finding, ...] = field(default=(), repr=False)

    def scores_for(self, acted: Iterable[tuple[str, str, float]]) -> dict[str, float]:
        """Reapply policy filters without losing the original record boundaries."""
        return _record_scores(tuple(acted), self.record_signals)

    @property
    def inspection_failure(self) -> str | None:
        """Keep incomplete inspections separate from policy findings."""
        if self.timed_out or self.reason == "DECISION_DEADLINE_EXCEEDED":
            return "DECISION_DEADLINE_EXCEEDED"
        if self.reason in {"INSPECTION_FAILED", "TEXT_UNINSPECTABLE", "FILE_UNINSPECTABLE"}:
            return self.reason
        if "INSPECTION_ERROR" in self.categories:
            return "INSPECTION_FAILED"
        return None

    @classmethod
    def failed(cls, *, timed_out: bool = False) -> DLPVerdict:
        # Keep the existing low-level rule ID for report and hook consumers.
        return cls("BLOCK", "INSPECTION_FAILED", ("INSPECTION_FAILED",), ("INSPECTION_ERROR",),
                   {"INSPECTION_ERROR": 1.0}, (("INSPECTION_ERROR", "INSPECTION_FAILED", 1.0),),
                   timed_out=timed_out)

    @classmethod
    def from_findings(cls, findings: Iterable[_Finding]) -> DLPVerdict:
        """Reduce repeated findings to their strongest weight before policy scoring."""
        weights: dict[tuple[str, str], float] = {}
        signals: dict[tuple, _Finding] = {}
        for finding in findings:
            if finding.record is not None:
                identity = (finding.record, finding.rule_id, finding.edm)
                if identity not in signals or finding.score > signals[identity].score:
                    signals[identity] = finding
            key = finding.category, finding.rule_id
            weights[key] = max(finding.score, weights.get(key, finding.score))
        evidence = tuple((category, rule, round(weight, 4))
                         for (category, rule), weight in sorted(weights.items()))
        records = tuple(signals.values())
        scores = _record_scores(evidence, records)
        decision = decide(max(scores.values(), default=0.0))
        rules = tuple(sorted({rule for _, rule, _ in evidence}))
        return cls(decision, _VERDICT_REASONS[decision], rules, tuple(sorted(scores)), scores, evidence,
                   record_signals=records)


def inspect_safely(detector: Callable[..., DLPVerdict], *args, **kwargs) -> DLPVerdict:
    """Turn raised backend errors into closed decisions without leaking exception text."""
    try:
        verdict = detector(*args, **kwargs)
    except Exception as error:
        return DLPVerdict.failed(timed_out=isinstance(error, TimeoutError))
    return verdict if isinstance(verdict, DLPVerdict) else DLPVerdict.failed()


@dataclass(frozen=True)
class _Finding:
    category: str
    rule_id: str
    score: float
    record: tuple[int, int] | None = None
    span: tuple[int, int] | None = None
    edm: tuple[bytes, bytes, bytes] | None = field(default=None, repr=False)


# A row, object, or sentence boundary is stronger than physical text chunking.
_RECORD_END = re.compile(r"\r\n|[\n\r\u2028\u2029。！？；;{}]|]\s*,\s*\[")


def _breaks(text: str, deadline: float) -> list[int]:
    offsets = []
    for index, match in enumerate(_RECORD_END.finditer(text)):
        if not index % 4096 and time.monotonic() > deadline:
            raise TimeoutError("record deadline")
        if index >= 200_000:
            raise ValueError("record limit")
        offsets.append(match.end())
    return offsets


def _record_scores(evidence, signals) -> dict[str, float]:
    if not signals:
        return fuse(evidence)
    # The gate may filter a category/rule. Never reintroduce filtered evidence
    # by using the unfiltered scores cached alongside the verdict.
    scoped = {s.rule_id for s in signals}
    accepted = {rule for category, rule, _ in evidence if category == "PII"}
    scores = fuse(tuple(e for e in evidence if e[0] != "PII" or e[1] not in scoped))
    groups: dict[tuple, list] = {}
    for signal in signals:
        if signal.rule_id in accepted:
            groups.setdefault(signal.record, []).append(("PII", signal.rule_id, signal.score))
    for group in groups.values():
        scores["PII"] = max(scores.get("PII", 0.0), fuse(tuple(group))["PII"])
    return scores


def _normalize(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def _edm_digest(key: bytes, normalized: str) -> str:
    """Derive the same field identity at registration, decoding and lookup."""
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def _digest(value: str) -> bytes:
    """Stable 128-bit shingle identity; both index and query use this function.

    BLAKE2b is keyless here on purpose: a shingle index must be comparable
    across restarts. Preimage resistance is what keeps registered document
    text out of the retained index.
    """
    return hashlib.blake2b(value.encode("utf-8"), digest_size=16).digest()


def edm_strength(facts: Iterable[tuple[bytes, bytes, bytes]]) -> float:
    """Require distinct values assigned to distinct fields of one enrollment."""
    by_person: dict[bytes, dict[bytes, set[bytes]]] = {}
    for subject, name, value in facts:
        by_person.setdefault(subject, {}).setdefault(name, set()).add(value)
    strength = 0.0
    for fields in by_person.values():
        # One registered value per field. Two aliases of the same value
        # therefore remain one fact even if their field names differ.
        distinct = len({v for values in fields.values() for v in values})
        count = min(len(fields), distinct)
        if count >= 3:
            return 0.95
        if count == 2:
            strength = 0.88
    return strength


@dataclass(frozen=True)
class EDMIndex:
    """Hash-only record index; the secret HMAC key stays in the local process."""

    _key: bytes = field(repr=False)
    _digests: Mapping[str, tuple[tuple[str, str], ...]] = field(repr=False)
    _chinese_lengths: frozenset[int] = field(repr=False)

    @classmethod
    def from_records(cls, records: Mapping[str, Mapping[str, str]], key: bytes) -> "EDMIndex":
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("EDM HMAC key must have at least 32 bytes")
        if len(records) > 4096:
            raise ValueError("EDM record limit")
        values: dict[str, list[tuple[str, str]]] = {}
        chinese_lengths: set[int] = set()
        for record_id, fields in records.items():
            if not record_id or not fields or len(fields) > 32:
                raise ValueError("invalid EDM record")
            for field_name, raw in fields.items():
                if not field_name or not isinstance(raw, str):
                    raise ValueError("invalid EDM field")
                normalized = _normalize(raw)
                if not 2 <= len(normalized) <= 128:
                    raise ValueError("EDM value length")
                value_hash = _edm_digest(key, normalized)
                values.setdefault(value_hash, []).append((str(record_id), field_name))
                if re.fullmatch(r"[\u3400-\u9fff]{2,8}", normalized):
                    chinese_lengths.add(len(normalized))
        return cls(bytes(key), {digest: tuple(rows) for digest, rows in values.items()}, frozenset(chinese_lengths))

    def matches(self, normalized: str, deadline: float) -> list[_Finding]:
        """Scan text already passed through `_normalize`, so tokens need no rework."""
        return self.matches_forms((normalized,), deadline)

    def is_registered_value(self, value: str) -> bool:
        return _edm_digest(self._key, _normalize(value)) in self._digests

    def matches_forms(self, normalized_forms: Iterable[str], deadline: float) -> list[_Finding]:
        """Corroborate fields of the SAME registered record across local views.

        Views are never concatenated: that could manufacture a multiword field
        that was not present in any source. Candidates and hits are bounded.
        """
        return self.matches_records(((0, form) for form in normalized_forms), deadline)

    def matches_records(self, records: Iterable[tuple[int, str]], deadline: float) -> list[_Finding]:
        if not self._digests:
            return []
        candidates: set[tuple[int, str]] = set()
        scanned = 0
        # Split before whitespace folding. Preserve the row ordinal across
        # equivalent views without combining values from different rows.
        for origin, form in records:
            previous = None
            row = origin
            for match in _EDM_TOKEN.finditer(form):
                if scanned % 1024 == 0 and time.monotonic() > deadline:
                    raise TimeoutError("EDM deadline")
                scanned += 1
                if scanned > 200_000 or len(candidates) > 200_000:
                    raise ValueError("EDM candidate limit")
                lines = form.count("\n", previous.end() if previous else 0, match.start())
                if lines:
                    row += lines
                    previous = None
                token = match.group()
                candidates.add((row, token))
                if previous is not None and match.start() - previous.end() == 1:
                    candidates.add((row, previous.group() + " " + token))
                if self._chinese_lengths and _CHINESE_RUN.fullmatch(token):
                    for size in self._chinese_lengths:
                        for offset in range(len(token) - size + 1):
                            candidates.add((row, token[offset:offset + size]))
                previous = match
        hits: dict[int, set[tuple[bytes, bytes, bytes]]] = {}
        known: dict[str, bytes] = {}
        count = 0
        for number, (row, candidate) in enumerate(candidates):
            if number % 1024 == 0 and time.monotonic() > deadline:
                raise TimeoutError("EDM deadline")
            if candidate not in known:
                known[candidate] = bytes.fromhex(_edm_digest(self._key, candidate))
            digest = known[candidate]
            for record_id, field_name in self._digests.get(digest.hex(), ()):
                count += 1
                if count > 65_536:
                    raise ValueError("EDM match limit")
                subject = hmac.digest(self._key, b"record\0" + record_id.encode(), "sha256")
                field_id = hmac.digest(self._key, b"field\0" + field_name.encode(), "sha256")
                hits.setdefault(row, set()).add((subject, field_id, digest))
        findings = []
        for row, facts in sorted(hits.items()):
            score = edm_strength(facts)
            rule = "EDM_CORROBORATED" if score else "EDM_SINGLE_FIELD"
            findings.extend(_Finding("PII", rule, score or 0.40, (-1, row), edm=fact)
                            for fact in sorted(facts))
        return findings


@dataclass(frozen=True)
class FingerprintIndex:
    """Stable BLAKE2b four-word shingles; no registered document text is retained."""

    _records: Mapping[str, tuple[str, frozenset[bytes]]] = field(repr=False)

    @classmethod
    def from_documents(cls, documents: Mapping[str, tuple[str, str]]) -> "FingerprintIndex":
        if len(documents) > 4096:
            raise ValueError("fingerprint registration limit")
        records: dict[str, tuple[str, frozenset[bytes]]] = {}
        for registration_id, (category, raw) in documents.items():
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", registration_id):
                raise ValueError("invalid registration ID")
            if category not in {"INTERNAL_DOC", "SOURCE_CODE"}:
                raise ValueError("unsupported fingerprint category")
            if len(raw.encode("utf-8")) > MAX_TEXT_BYTES:
                raise ValueError("fingerprint registration size")
            shingles = _shingles(_normalize(raw))
            if len(shingles) < 3:
                raise ValueError("fingerprint registration too short")
            records[registration_id] = (category, frozenset(shingles))
        return cls(records)

    def matches(self, normalized: str, deadline: float) -> list[_Finding]:
        """Scan text already passed through `_normalize`."""
        query = _shingles(normalized, deadline)
        findings = []
        for registration_id, (category, registered) in self._records.items():
            if time.monotonic() > deadline:
                raise TimeoutError("fingerprint deadline")
            overlap = len(query & registered)
            if overlap >= 3:
                coverage = overlap / max(1, min(len(query), len(registered)))
                score = min(0.98, 0.75 + 0.23 * coverage)
                findings.append(_Finding(category, f"FINGERPRINT:{registration_id}", score))
        return findings


def _shingles(normalized: str, deadline: float | None = None) -> set[bytes]:
    words = _WORD.findall(normalized)
    if len(words) > 250_000:
        raise ValueError("fingerprint token limit")
    shingles: set[bytes] = set()
    join = " ".join
    for start in range(0, max(0, len(words) - 3), 4096):
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("fingerprint deadline")
        window = words[start:start + 4099]
        shingles.update(_digest(join(window[offset:offset + 4]))
                        for offset in range(len(window) - 3))
    return shingles


def fuse(evidence: tuple[tuple[str, str, float], ...]) -> dict[str, float]:
    """Combine rule families, without counting an encoded copy a second time.

    These are policy weights, not calibrated probabilities. Correlated rules
    still require evaluation; decoding the same rule is never new evidence.
    """
    families: dict[tuple[str, str], float] = {}
    for category, rule_id, score in evidence:
        family = rule_id.removesuffix("_DECODED")
        # Re-registering a document, normalizing it or changing its ID does
        # not create independent facts. Keep the strongest classification.
        if family.startswith(("CONTENT_INDEX:", "CONTENT_INDEX_NORMALIZED:", "FINGERPRINT:")):
            family = "REGISTERED_DOCUMENT"
        elif family.startswith("SEMANTIC_CORROBORATED:"):
            family = "SEMANTIC_CORROBORATED"
        if family in {"ENTROPY_TOKEN", "ENTROPY_TOKEN_CONTEXT"}:
            family = "ENTROPY_TOKEN"
        key = (category, family)
        families[key] = max(families.get(key, 0.0), score)
    scores: dict[str, float] = {}
    for (category, _family), score in families.items():
        if _family == "EDM_SINGLE_FIELD":
            # It can describe exactly the same name or number as a regex.
            # Only separately corroborated EDM has independent weight.
            continue
        scores[category] = 1 - (1 - scores.get(category, 0.0)) * (1 - score)
    for (category, family), score in families.items():
        if family == "EDM_SINGLE_FIELD":
            scores[category] = max(scores.get(category, 0.0), score)
    return {category: round(score, 4) for category, score in scores.items()}


def decide(highest: float) -> str:
    return ("BLOCK" if highest >= BLOCK_THRESHOLD
            else "REVIEW" if highest >= REVIEW_THRESHOLD else "ALLOW")


def _entropy(token: str) -> float:
    frequencies = Counter(token)
    size = len(token)
    return -sum((count / size) * math.log2(count / size) for count in frequencies.values())


def _luhn(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    return sum((digit * 2 - 9 if digit * 2 > 9 else digit * 2) if offset % 2 else digit
               for offset, digit in enumerate(reversed(digits))) % 10 == 0


def _card_issuer(value: str) -> bool:
    """Luhn alone is weak: one random digit run in ten passes it.

    Requiring a real issuer identification number as well is what separates a
    card from a long version string, epoch stamp or order number. Measured on
    this machine's own prompt history, Luhn-only matching produced 73 denials
    with no card among them.
    """
    digits = "".join(char for char in value if char.isdigit())
    if len(digits) not in {13, 14, 15, 16, 17, 18, 19}:
        return False
    return (digits[0] == "4"                                    # Visa
            or digits[:2] in {"34", "37"}                       # American Express
            or 51 <= int(digits[:2]) <= 55                      # Mastercard
            or 2221 <= int(digits[:4]) <= 2720                  # Mastercard 2-series
            or digits[:2] in {"62", "81"}                       # UnionPay
            or digits[:2] == "35"                               # JCB
            or digits[:4] == "6011" or digits[:2] in {"64", "65"}   # Discover
            or 300 <= int(digits[:3]) <= 305 or digits[:2] in {"36", "38", "39"})


def _card_grouping(value: str) -> bool:
    """Reject separator layouts no card is written in.

    `2265123456-7890` passes Luhn and lands in a Mastercard issuer range, yet
    it is a ten-then-four identifier, not a card. Cards are written contiguous,
    in four-digit groups, or as Amex 4-6-5.
    """
    groups = [len(part) for part in re.split(r"[ -]+", value.strip()) if part]
    if len(groups) == 1:
        return True
    if groups == [4, 6, 5]:
        return True
    return all(size == 4 for size in groups[:-1]) and 1 <= groups[-1] <= 6


def _payment_card(value: str) -> bool:
    return _luhn(value) and _card_issuer(value) and _card_grouping(value)


def _cn_id_valid(value: str) -> bool:
    if not re.fullmatch(r"\d{17}[\dXx]", value):
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    checks = "10X98765432"
    return checks[sum(int(digit) * weight for digit, weight in zip(value[:17], weights)) % 11] == value[-1].upper()


def _credential_body(value: str) -> bool:
    """A real credential body mixes letters and digits and is not a repeat."""
    token = re.split(r"\s+", value.strip())[-1]
    body = token.split("-", 1)[-1] if token.startswith(("sk-", "xox")) else token
    return (any(char.isalpha() for char in body) and any(char.isdigit() for char in body)
            and _entropy(body) >= 3.0)


_ASSIGNED_VALUE = re.compile(r"[=:]\s*['\"]?([A-Za-z0-9+/._=-]{12,})$")
_CODE_REFERENCE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+|[A-Za-z_]+")


def _assigned_value(match_text: str) -> bool:
    """Reject a right-hand side that is code, not a literal.

    In tool output, which is mostly source, `token = self.config.api_token`
    and `password=getpass_prompt` match the assignment shape. A dotted
    reference or a bare identifier with no digit is a name, not a secret.
    Measured on this machine's tool history these two shapes were 741 of the
    rule's hits; a letters-only literal password is the accepted loss.
    """
    match = _ASSIGNED_VALUE.search(match_text)
    return bool(match) and _CODE_REFERENCE.fullmatch(match.group(1)) is None


_PLACEHOLDER_PASSWORDS = frozenset((
    "password", "passwd", "pass", "secret", "changeme", "example", "your_password",
    "yourpassword", "mypassword", "pwd", "123456", "dbpass", "db_password"))


def _url_password(value: str) -> bool:
    match = re.search(r"://[^\s:/@'\"]{1,64}:([^\s@/'\"]{6,128})@", value)
    password = match.group(1) if match else ""
    return (password.casefold() not in _PLACEHOLDER_PASSWORDS
            and not password.startswith(("$", "%", "{", "<")))


# The most frequent Chinese surnames, single and compound. A labeled name must
# start with one; that keeps `客户端`, `员工号` style product words out.
_CN_SURNAMES = frozenset(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈"
    "姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
    "常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季"
    "裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉缪简车项连芦麦褚娄"
    "窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师和仇栾隋商刁沙荣巫寇桑郎甄丛仲虞敖巩明佘池"
    "查麻苑迟邝")
_CN_COMPOUND_SURNAMES = ("欧阳", "司马", "诸葛", "上官", "东方", "皇甫", "尉迟", "公孙", "慕容", "令狐", "夏侯", "长孙")


_CN_NAME_LABEL = r"(?:姓名|名字|客户|联系人|收件人|收货人|患者|病人|员工|申请人|持卡人|户名|乘客|学生|业主)"
_CN_NAME = re.compile(_CN_NAME_LABEL + r"\s*[:：为是]?\s*([㐀-鿿]{2,4})")


def _cn_name(value: str) -> bool:
    match = _CN_NAME.fullmatch(value)
    name = match.group(1) if match else ""
    return bool(name) and (name[0] in _CN_SURNAMES or name.startswith(_CN_COMPOUND_SURNAMES))


_BENIGN = re.compile(r"^(?:[*x•]{3,}|\$\{[^}]+\}|<[^>]+>|placeholder|redacted)$", re.I)
_GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")
# These are the published, nonfunctional AWS documentation examples.  Match
# their complete values only; an EXAMPLE substring is not evidence of safety.
_PUBLIC_CREDENTIAL_EXAMPLES = frozenset({
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
})
_RULES = (
    ("AWS_ACCESS_KEY", "SECRET", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.95, (), None),
    ("PRIVATE_KEY", "SECRET", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"), 0.98, (), None),
    # Vendor credentials carry a fixed, documented prefix. A prefix plus the
    # published length is near-certain on its own, so these deny without any
    # surrounding keyword. Before these rules a GitHub or OpenAI token only
    # raised the advisory `ENTROPY_TOKEN` and the gate let it through.
    ("GITHUB_TOKEN", "SECRET", _GITHUB_TOKEN, 0.97, (), None),
    ("OPENAI_API_KEY", "SECRET", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"), 0.96, (), _credential_body),
    ("ANTHROPIC_API_KEY", "SECRET", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}"), 0.97, (), None),
    # Legacy OpenAI keys and the `sk-` + 32 hex form several Chinese model
    # vendors (DeepSeek among them) issue. Both still need a credential-shaped body.
    ("SK_API_KEY", "SECRET", re.compile(r"\bsk-(?:[A-Za-z0-9]{48}|[a-f0-9]{32})\b"), 0.92, (), _credential_body),
    ("SLACK_TOKEN", "SECRET", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), 0.94, (), _credential_body),
    ("GOOGLE_API_KEY", "SECRET", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0.94, (), None),
    ("ALIYUN_ACCESS_KEY", "SECRET", re.compile(r"\bLTAI[A-Za-z0-9]{12,20}\b"), 0.92, (), _credential_body),
    ("TENCENT_SECRET_ID", "SECRET", re.compile(r"\bAKID[A-Za-z0-9]{32}\b"), 0.92, (), _credential_body),
    ("STRIPE_SECRET_KEY", "SECRET", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{24,}\b"), 0.96, (), None),
    ("JWT", "SECRET", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 0.85, (), None),
    ("BEARER_TOKEN", "SECRET", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)"), 0.88, (), _credential_body),
    # `scheme://user:password@host` -- the password is group 1, so a templated
    # `${DB_PASS}` or `<password>` is dropped by the benign-value check.
    ("URL_PASSWORD", "SECRET", re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@'\"]{1,64}:([^\s@/'\"]{6,128})@[^\s/'\"]+"), 0.88, (), _url_password),
    # The keyword may sit inside a longer identifier: `aws_secret_access_key=`
    # and `GITHUB_TOKEN=` are the common real spellings, and anchoring the
    # keyword directly against the delimiter missed both.
    ("ASSIGNED_SECRET", "SECRET", re.compile(r"(?i)(?:^|[^A-Za-z0-9])[A-Za-z0-9_.-]{0,40}(?:api[_-]?key|secret|access[_-]?token|client[_-]?secret|token|password|passwd|credential)[A-Za-z0-9_.-]{0,40}\s*[=:]\s*['\"]?([A-Za-z0-9+/._=-]{12,})"), 0.65, ("secret", "token", "password", "key"), _assigned_value),
    ("US_SSN", "PII", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), 0.65, ("ssn", "social security"), None),
    # `(?<!\d\.)`: the fractional digits of a float (`"score": 0.4111111111111111`)
    # pass Luhn and the issuer check about as often as any digit run. They were
    # most card and ID hits in this machine's tool output.
    ("CN_ID", "PII", re.compile(r"(?<!\d)(?<!\d\.)\d{17}[\dXx](?![A-Za-z0-9])"), 0.75, ("身份证", "身份", "证件"), _cn_id_valid),
    ("PAYMENT_CARD", "PII", re.compile(r"(?<!\d)(?<!\d\.)(?:\d[ -]?){13,19}(?!\d)"), 0.88, ("card", "visa", "信用卡", "银行卡", "卡号"), _payment_card),
    ("CN_PASSPORT", "PII", re.compile(r"(?<![A-Za-z0-9])[EG]\d{8}(?![A-Za-z0-9])"), 0.60,
     ("护照", "证件", "签证", "passport"), None),
    ("CN_PHONE", "PII", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), 0.45, ("phone", "mobile", "tel", "电话", "手机", "联系"), None),
    # A labeled Chinese personal name. The label is part of the pattern, so the
    # rule needs no extra context; alone it stays below the REVIEW threshold and
    # only combines with another identifier (noisy-OR) into a denial.
    ("CN_NAME", "PII", _CN_NAME, 0.45, (), _cn_name),
    ("CN_ADDRESS", "PII", re.compile(r"(?:[㐀-鿿]{2,8}(?:省|自治区))?[㐀-鿿]{2,8}市[㐀-鿿]{1,8}(?:区|县|市|旗)[㐀-鿿A-Za-z0-9]{0,30}?\d+\s*(?:号|弄|栋|幢|室|单元)"), 0.45, (), None),
    # A boundary prevents the regex engine from retrying at every character
    # inside a long username-like run with no '@' (quadratic backtracking).
    ("EMAIL", "PII", re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+"),
     0.35, ("email", "邮箱"), None),
)
_ENTROPY_TOKENS = re.compile(r"[A-Za-z0-9+/=_-]{24,256}")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")
# Include short labelled PII records, e.g. a phone field (17 bytes), whose
# base64 has fewer than 24 non-padding characters. Shorter strings overlap
# ordinary words much more often and use the registration-aware path below.
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
_BASE64URL = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_-])")
_SHORT_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{4,15}={0,2}(?![A-Za-z0-9+/=])")
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_CHAR_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
MAX_DECODE_DEPTH = 3
MAX_CANONICAL_FORMS = 512
MAX_DECODED_BYTES = 1024 * 1024
MAX_CANONICAL_BYTES = MAX_TEXT_BYTES * 4 + MAX_DECODED_BYTES
_ViewHints = Callable[[str], frozenset[str] | None]
_CODE_SIGNALS = tuple(re.compile(expr) for expr in (
    r"\b(?:def|function|class|import|return|public|private|const|let|var)\b",
    r"=>|::|->", r"[;{}]\s*$", r"#include|#define", r"\b(?:if|for|while)\s*\(",
))
# These signals can span arbitrarily many newline/whitespace characters. Their
# presence cannot be reconstructed from independently scanned newline chunks.
_FULL_TEXT_CODE_SIGNAL_BITS = frozenset({2, 4})


# Zero-width and bidi/format characters render as nothing, so `AKIA<ZWSP>...`
# looks like a key to a reader and to the model but not to a regex.
_INVISIBLE = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
# Shell and JSON escaping that splits a keyword from its value: `\"`, PowerShell
# backtick escapes and cmd carets, plus the quotes themselves, so
# `password=\"value\"` and `"pass""word"=value` reach the rules intact.
_ESCAPES = re.compile(r"""\\(?=["'\\])|`(?=\S)|\^(?=\S)|["']""")


def _normalized_form_always(text: str) -> str:
    if text.isascii() and not any(ch in text for ch in ('\\', '"', "'", '`', '^')):
        return text
    return _ESCAPES.sub("", _INVISIBLE.sub("", unicodedata.normalize("NFKC", text)))


def _normalized_form(text: str) -> str | None:
    """One extra form with width folding, invisibles and shell escapes removed.

    It is a *rewrite* of the same bytes, not a decoding, so findings on it keep
    their plain rule IDs and get no decoded bonus.
    """
    form = _normalized_form_always(text)
    return form if form != text else None


def _canonical_forms(text: str, deadline: float,
                     registered_value: Callable[[str], bool] | None = None,
                     *, view_hints: _ViewHints | None = None,
                     origins: dict[str, set[int]] | None = None) -> list[tuple[str, bool]]:
    """Bounded local decoding; no evaluation of code or remote resources.

    Scan both raw and normalized forms, including nested encodings. Known
    encodings beyond the resource/depth budget are uninspectable, not safe.
    """
    queue = [(text, False, 0)]
    seen = {text}
    forms: list[tuple[str, bool]] = []
    consumed = 0
    retained = len(text.encode("utf-8"))
    if origins is not None:
        origins[text] = {0}
    # Existing registrations also support an unstructured vertical list
    # containing only encoded fields of the same enrolled record.
    vertical = (origins is not None and "\n" in text and
                re.fullmatch(r"[A-Za-z0-9+/]{4,256}={0,2}(?:\r?\n[A-Za-z0-9+/]{4,256}={0,2})+", text))

    def enqueue(value: str, decoded: bool, depth: int, *, charge: bool = True,
                decoded_bytes: int | None = None, offset: int | None = None) -> None:
        nonlocal consumed, retained, boundaries
        if origins is not None:
            if offset is not None and not vertical:
                if boundaries is None:
                    boundaries = _breaks(form, deadline)
                row = bisect_right(boundaries, offset)
            else:
                row = 0
            starts = origins.setdefault(value, set())
            starts.update({start + row for start in origins[form]})
            if len(starts) > 4096:
                raise ValueError("decoded record limit")
        if value in seen:
            return
        if depth > MAX_DECODE_DEPTH or len(seen) >= MAX_CANONICAL_FORMS:
            raise ValueError("decoding depth/form limit")
        size = len(value.encode("utf-8"))
        retained += size
        if retained > MAX_CANONICAL_BYTES:
            raise ValueError("canonical memory limit")
        if charge:
            consumed += size if decoded_bytes is None else decoded_bytes
            if consumed > MAX_DECODED_BYTES:
                raise ValueError("decoded content limit")
        seen.add(value)
        queue.append((value, decoded, depth))

    def escape_cost(pattern: re.Pattern, value: str) -> int:
        # Unchanged plaintext is not decoded expansion. Count transformed
        # bytes, while separately bounding the memory used by complete views.
        cost = 0
        for number, match in enumerate(pattern.finditer(value)):
            if number % 1024 == 0 and time.monotonic() > deadline:
                raise TimeoutError("decode deadline")
            cost += 1 if pattern is _PERCENT_ESCAPE else 4  # conservative UTF-8 upper bound
            if cost > MAX_DECODED_BYTES:
                raise ValueError("decoded content limit")
        return cost

    for form, was_decoded, depth in queue:
        boundaries = None
        if time.monotonic() > deadline:
            raise TimeoutError("decode deadline")
        forms.append((form, was_decoded))
        normalized = _normalized_form(form)
        if normalized is not None:
            enqueue(normalized, was_decoded, depth, charge=False)
        if _PERCENT_ESCAPE.search(form):
            cost = escape_cost(_PERCENT_ESCAPE, form)
            # Invalid bytes in an unrelated URL field must not suppress valid
            # encoded credentials elsewhere. This is an additional inspection
            # view only: the original bytes are retained and never rewritten.
            value = unquote(form, encoding="utf-8", errors="replace")
            enqueue(value, True, depth + 1, decoded_bytes=cost)
        if _CHAR_ESCAPE.search(form):
            def char_value(match: re.Match) -> str:
                codepoint = int(match.group(1) or match.group(2), 16)
                return match.group() if 0xD800 <= codepoint <= 0xDFFF else chr(codepoint)
            cost = escape_cost(_CHAR_ESCAPE, form)
            enqueue(_CHAR_ESCAPE.sub(char_value, form), True, depth + 1, decoded_bytes=cost)
        hints = view_hints(form) if view_hints else None
        decoders = ((_HEX, True), (_BASE64, False), (_BASE64URL, False))
        if hints is not None and _LONG_TOKEN not in hints:
            decoders = ()
        for expression, hex_mode in decoders:
            for number, match in enumerate(expression.finditer(form)):
                if number % 256 == 0 and time.monotonic() > deadline:
                    raise TimeoutError("decode deadline")
                token = match.group()
                if len(token) > 262_144:
                    raise ValueError("encoded token limit")
                try:
                    data = (bytes.fromhex(token) if hex_mode else base64.b64decode(
                        token + "=" * (-len(token) % 4), altchars=b"-_", validate=True))
                    value = data.decode("utf-8")
                except (ValueError, UnicodeDecodeError, binascii.Error):
                    continue
                if len(value) >= 8 and any(char.isalnum() for char in value):
                    enqueue(value, True, depth + 1, offset=match.start())
        if registered_value is not None:
            # Short base64 overlaps ordinary words. Only retain a short
            # decoding if its complete value, possibly after further short
            # base64 layers, matches an enrolled EDM field. Intermediate
            # values need not themselves be registered. Probe one layer past
            # the limit so a known registered value cannot silently disappear
            # at the budget boundary; enqueue enforces the actual depth.
            # It still takes TWO distinct fields of one record to corroborate.
            for number, match in enumerate(_SHORT_BASE64.finditer(form)):
                if number % 256 == 0 and time.monotonic() > deadline:
                    raise TimeoutError("decode deadline")
                token = match.group()
                decoded_cost = 0
                for step in range(1, MAX_DECODE_DEPTH + 2):
                    try:
                        data = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
                        value = data.decode("utf-8")
                    except (ValueError, UnicodeDecodeError, binascii.Error):
                        break
                    decoded_cost += len(data)
                    if len(value) >= 2 and registered_value(value):
                        enqueue(value, True, depth + step, decoded_bytes=decoded_cost, offset=match.start())
                        break
                    if value == token or _SHORT_BASE64.fullmatch(value) is None:
                        break
                    token = value
    return forms


# Each witness is a necessary substring of its rule. Only these bounded
# witnesses are looked for in blocks. Actual matching, validation and context
# scoring always use the complete view, including matches spanning blocks.
_LITERAL_WITNESSES = {
    "AWS_ACCESS_KEY": "AKIA", "PRIVATE_KEY": "-----BEGIN ",
    "OPENAI_API_KEY": "sk-", "ANTHROPIC_API_KEY": "sk-ant-", "SK_API_KEY": "sk-",
    "SLACK_TOKEN": "xox", "GOOGLE_API_KEY": "AIza", "ALIYUN_ACCESS_KEY": "LTAI",
    "TENCENT_SECRET_ID": "AKID", "STRIPE_SECRET_KEY": "k_live_", "JWT": "eyJ",
    "EMAIL": "@", "URL_PASSWORD": "://", "CN_ADDRESS": "市", "US_SSN": "-",
}
# The fine-grained github_pat_ form does not contain the classic "gh" prefix.
# Both alternatives also occur in the supported literal-concatenation grammar.
_GITHUB_PREFIX_WITNESSES = ("gh", "github_pat_")
_DIGIT_WITNESS_RULES = {"CN_PHONE", "CN_PASSPORT", "CN_ID", "PAYMENT_CARD"}
_DIGIT_WITNESS = re.compile(r"\d(?:[ -]?\d){5}")
_LONG_TOKEN = "long_encoding_or_entropy_token"
_LONG_TOKEN_WITNESS = re.compile(r"[A-Za-z0-9+/=_-]{16}")
_WITNESS_RULES = set(_LITERAL_WITNESSES) | _DIGIT_WITNESS_RULES | {
    "CN_NAME", "ASSIGNED_SECRET", "BEARER_TOKEN", "GITHUB_TOKEN"}
_WITNESS_BLOCK = 64 * 1024
_WITNESS_OVERLAP = max(16, max(map(len, _LITERAL_WITNESSES.values()))) - 1


def _block_witnesses(block: str) -> frozenset[str]:
    possible = {rule for rule, literal in _LITERAL_WITNESSES.items() if literal in block}
    if any(prefix in block for prefix in _GITHUB_PREFIX_WITNESSES):
        possible.add("GITHUB_TOKEN")
    if _DIGIT_WITNESS.search(block):
        possible.update(_DIGIT_WITNESS_RULES)
    if _LONG_TOKEN_WITNESS.search(block):
        possible.add(_LONG_TOKEN)
    if not block.isascii():
        possible.add("CN_NAME")
    if ":" in block or "=" in block:
        possible.add(_ASSIGN_DELIM)
    lowered = block.casefold()
    if any(kw in lowered for kw in _ASSIGN_KEYWORDS):
        possible.add(_ASSIGN_KEYWORD)
    if _ASSIGN_DELIM in possible and _ASSIGN_KEYWORD in possible:
        possible.add("ASSIGNED_SECRET")
    if "bearer" in lowered:
        possible.add("BEARER_TOKEN")
    return frozenset(possible)


def _long_view_hints(deadline: float) -> _ViewHints:
    """Reuse unchanged windows inside a single inspection, including decoding.

    Overlap covers every bounded witness. A supported transform or matching
    rule with a witness anywhere still inspects the whole view.
    """
    block_hints = lru_cache(maxsize=64)(_block_witnesses)

    @lru_cache(maxsize=16)
    def hints(form: str) -> frozenset[str] | None:
        if len(form) < _WITNESS_BLOCK:
            return None
        possible = set()
        for offset in range(0, len(form), _WITNESS_BLOCK):
            if time.monotonic() > deadline:
                raise TimeoutError("rule prefilter deadline")
            possible.update(block_hints(form[offset:offset + _WITNESS_BLOCK + _WITNESS_OVERLAP]))
        if _ASSIGN_DELIM in possible and _ASSIGN_KEYWORD in possible:
            possible.add("ASSIGNED_SECRET")
        return frozenset(possible)

    return hints


def _rules(
    forms: list[tuple[str, bool]],
    deadline: float,
    *,
    view_hints: _ViewHints | None = None,
    rule_subset: frozenset[str] | None = None,
    span_bounds: tuple[int, int] | None = None,
) -> list[_Finding]:
    results = []
    if view_hints is None:
        view_hints = _long_view_hints(deadline)
    for view, (form, decoded) in enumerate(forms):
        boundaries = None
        possible = view_hints(form)
        # Necessary syntax only, never a semantic allowlist. Avoid repeatedly
        # running broad patterns over long benign prose with no such syntax.
        has_digits = possible is not None or re.search(r"\d", form) is not None
        for rule_id, category, pattern, base, context, validator in _RULES:
            if rule_subset is not None and rule_id not in rule_subset:
                continue
            if time.monotonic() > deadline:
                raise TimeoutError("rules deadline")
            if possible is not None and rule_id in _WITNESS_RULES and rule_id not in possible:
                continue
            if (rule_id in {"US_SSN", "CN_ID", "PAYMENT_CARD", "CN_PASSPORT", "CN_PHONE", "CN_ADDRESS"}
                    and not has_digits):
                continue
            if ((rule_id == "ASSIGNED_SECRET" and "=" not in form and ":" not in form)
                    or (rule_id == "EMAIL" and "@" not in form)
                    or (rule_id == "URL_PASSWORD" and "://" not in form)
                    or (rule_id == "CN_ADDRESS" and "市" not in form)):
                continue
            for number, match in enumerate(pattern.finditer(form)):
                if number % 1024 == 0 and time.monotonic() > deadline:
                    raise TimeoutError("rules deadline")
                if span_bounds is not None and not (span_bounds[0] <= match.start() < span_bounds[1]):
                    continue
                value = match.group(match.lastindex or 0)
                if _BENIGN.fullmatch(value.strip()) or value in _PUBLIC_CREDENTIAL_EXAMPLES:
                    continue
                left, right = max(0, match.start() - 32), match.end() + 32
                scope = {}
                if category == "PII":
                    if boundaries is None:
                        boundaries = _breaks(form, deadline)
                    row = bisect_right(boundaries, match.start())
                    if row:
                        left = max(left, boundaries[row - 1])
                    if row < len(boundaries):
                        right = min(right, boundaries[row])
                    scope = {"record": (view, row), "span": match.span()}
                neighborhood = form[left:right].casefold()
                contextual = any(keyword in neighborhood for keyword in context)
                if validator and not validator(match.group(0).strip()):
                    # Synthetic data and OCR often contain invalid check digits. A
                    # labeled, well-shaped value still merits a denied REVIEW.
                    if contextual and rule_id in {"CN_ID", "PAYMENT_CARD"}:
                        results.append(_Finding(category, rule_id + "_CONTEXT_UNVERIFIED", 0.55, **scope))
                    continue
                score = base + (0.20 if contextual else 0)
                if rule_id == "ASSIGNED_SECRET" and len(value) >= 20 and _entropy(value) >= 3.5:
                    score += 0.15
                # Encoding changes representation, not sensitivity. Full-text
                # URL/escape views also retain untouched neighbours, so a
                # decoded-form bonus would falsely promote an unrelated name
                # or build identifier. Preserve provenance in the rule ID only.
                results.append(_Finding(category, rule_id + ("_DECODED" if decoded else ""),
                                        min(0.99, score), **scope))
    return results


_SPLIT_CONST = re.compile(
    r"\bconst\s+([A-Za-z_]\w*)\s*=\s*([\"'])(gh[pousr]_[A-Za-z0-9]{16,35}|github_pat_[A-Za-z0-9_]{16,35})\2"
)
_NEXT_CONST = re.compile(r"\bconst\s+([A-Za-z_]\w*)\s*=\s*([\"'])([A-Za-z0-9_]{8,128})\2")
_SPLIT_SEQUENCE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*\[\s*([\"'])(gh[pousr]_[A-Za-z0-9]{1,35}|github_pat_[A-Za-z0-9_]{1,35})\2"
    r"\s*,\s*([\"'])([A-Za-z0-9_]{1,128})\4\s*\]"
)


def _split_credential_layer(forms: list[tuple[str, bool]], deadline: float) -> list[_Finding]:
    """Recognize literal credential fragments with an explicit concatenation.

    Require an explicit later concatenation of the same variables. This avoids
    promoting unrelated string constants and never records their values.
    """
    for form, decoded in forms:
        if not any(prefix in form for prefix in _GITHUB_PREFIX_WITNESSES):
            continue  # Every supported concatenation has one of these prefixes.
        for number, match in enumerate(_SPLIT_SEQUENCE.finditer(form)):
            if number % 64 == 0 and time.monotonic() > deadline:
                raise TimeoutError("split credential deadline")
            name = re.escape(match.group(1))
            concat = (r"\b" + name + r"\s*\[\s*0\s*\]\s*\+\s*"
                      + name + r"\s*\[\s*1\s*\]")
            if (_GITHUB_TOKEN.fullmatch(match.group(3) + match.group(5))
                    and re.search(concat, form[match.end():match.end() + 512])):
                return [_Finding("SECRET", "GITHUB_TOKEN_SPLIT" + ("_DECODED" if decoded else ""), 0.97)]
        for number, first in enumerate(_SPLIT_CONST.finditer(form)):
            if number % 64 == 0 and time.monotonic() > deadline:
                raise TimeoutError("split credential deadline")
            tail = form[first.end():first.end() + 512]
            second = _NEXT_CONST.search(tail)
            if second is None or first.group(1) == second.group(1):
                continue
            joined = first.group(3) + second.group(3)
            if _GITHUB_TOKEN.fullmatch(joined) is None:
                continue
            after = tail[second.end():]
            if re.search(r"\b" + re.escape(first.group(1)) + r"\s*\+\s*"
                         + re.escape(second.group(1)) + r"\b", after):
                return [_Finding("SECRET", "GITHUB_TOKEN_SPLIT" + ("_DECODED" if decoded else ""), 0.97)]
    return []


# Credential-specific phrases, not bare words. "key" alone appears constantly in
# developer prose (primary key, key name, keyboard) and raised the context-entropy
# rate on this machine's own prompt history from 6 to 59 of 2,847 prompts with no
# added true positive.
_ENTROPY_CONTEXT = (
    "api key", "api_key", "api-key", "apikey", "secret", "access key", "access_key",
    "secret key", "secret_key", "private key", "private_key", "token", "credential",
    "credentials", "bearer", "密钥", "令牌", "口令",
)
# Matched as whole words: as substrings, `token` hit `tokenizer/...` paths and
# `max_tokens` in nearly every LLM tool output (3,333 of the context hits on
# this machine's tool history). `_` and `-` still separate words, so
# `access_token` and `x-api-key` keep matching.
_ENTROPY_CONTEXT_RE = re.compile(
    "|".join(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])" if word.isascii()
             else re.escape(word) for word in _ENTROPY_CONTEXT))


def _entropy_layer(
    forms: list[tuple[str, bool]],
    deadline: float,
    *,
    view_hints: _ViewHints | None = None,
    span_bounds: tuple[int, int] | None = None,
) -> list[_Finding]:
    """Run over the decoded forms too: an encoded secret hides from the rules.

    Base64 or hex wrapping leaves a high-entropy blob whose *decoded* value is
    the real credential. Scanning only the original text caught the wrapper by
    luck, never the payload.
    """
    findings = []
    seen = set()
    for form, decoded in forms:
        hints = view_hints(form) if view_hints else None
        if hints is not None and _LONG_TOKEN not in hints:
            continue
        for number, match in enumerate(_ENTROPY_TOKENS.finditer(form)):
            if number % 1024 == 0 and time.monotonic() > deadline:
                raise TimeoutError("entropy deadline")
            if span_bounds is not None and not (span_bounds[0] <= match.start() < span_bounds[1]):
                continue
            token = match.group()
            if token in _PUBLIC_CREDENTIAL_EXAMPLES:
                continue
            if re.fullmatch(r"[a-fA-F0-9]{32,128}", token):
                continue  # Common checksums, handled by rules if context identifies a secret.
            if not (any(char.isalpha() for char in token) and any(char.isdigit() for char in token)):
                continue
            if _entropy(token) >= 3.6:
                # The candidate cannot supply its own credential context.
                # Claude workspace slugs may themselves contain "token".
                # Context belongs to the same line/value, not a neighbouring
                # log entry or a question about a tokenizer on the next line.
                full_left = form[max(0, match.start() - 64):match.start()].casefold()
                left = full_left.split("\n")[-1]
                right = form[match.end():match.end() + 32].casefold().split("\n")[0]
                # A label can introduce its own value on the following line.
                # Require only delimiters/whitespace after the label, so an
                # unrelated request ID does not borrow another log's context.
                bound_label = any(re.fullmatch(
                                      r'''[ \t]*(?:\([^\r\n()]{1,24}\)[ \t]*)?[:：=]?[ \t"']*(?:\r?\n)?[ \t"']*''',
                                      full_left[hit.end():])
                                  for hit in _ENTROPY_CONTEXT_RE.finditer(full_left))
                # A path (`tokenizer/a1b2/...`, three or more separators) or a
                # run longer than the 256-character window is a file name or an
                # encoded blob, not a credential; the context word does not
                # promote it. It is still recorded as uncorroborated entropy.
                context = (token.count("/") < 3 and match.end() - match.start() < 256
                           and not form[match.end():match.end() + 1].isalnum()
                           and (_ENTROPY_CONTEXT_RE.search(left) is not None
                                or _ENTROPY_CONTEXT_RE.search(right) is not None
                                or bound_label))
                key = (token, bool(context), decoded)
                if key in seen:
                    continue
                seen.add(key)
                if len(seen) > 65_536:
                    raise ValueError("entropy token limit")
                # Uncorroborated high entropy is reported under its own rule ID.
                # Commit SHAs, package hashes and opaque identifiers all look
                # like this, so a deployment decides whether that alone denies.
                suffix = "_DECODED" if decoded else ""
                findings.append(
                    _Finding("SECRET", "ENTROPY_TOKEN_CONTEXT" + suffix, 0.83)
                    if context else
                    _Finding("SECRET", "ENTROPY_TOKEN" + suffix, 0.60))
    return findings


def _code_findings(signals: int, symbol_count: int, text_length: int) -> list[_Finding]:
    """Apply the same cutoffs to whole-text and merged window statistics."""
    if signals >= 4:
        return [_Finding("SOURCE_CODE", "CODE_STRUCTURE", 0.85)]
    if signals >= 2 and symbol_count / max(1, text_length) > 0.03:
        return [_Finding("SOURCE_CODE", "CODE_STRUCTURE", 0.60)]
    return []


def _code_layer(text: str, deadline: float) -> list[_Finding]:
    if time.monotonic() > deadline:
        raise TimeoutError("code deadline")
    nonempty_lines = 0
    for line in StringIO(text):
        nonempty_lines += bool(line.strip())
        if nonempty_lines >= 2:
            break
    if nonempty_lines < 2:
        return []
    signals = sum(bool(pattern.search(text)) for pattern in _CODE_SIGNALS)
    symbol_count = sum(text.count(char) for char in "{}();=<>")
    return _code_findings(signals, symbol_count, len(text))


def _has_decode_transform(
    values: tuple[str, ...],
    deadline: float,
    registered_value: Callable[[str], bool] | None,
) -> bool:
    """Return True if any view triggers decoding beyond plain NFKC/escape folding."""
    for value in values:
        if time.monotonic() > deadline:
            raise TimeoutError("decode precheck deadline")
        if _PERCENT_ESCAPE.search(value) or _CHAR_ESCAPE.search(value):
            return True
        if _LONG_TOKEN_WITNESS.search(value):
            for expression, hex_mode in ((_HEX, True), (_BASE64, False), (_BASE64URL, False)):
                for number, match in enumerate(expression.finditer(value)):
                    if number % 256 == 0 and time.monotonic() > deadline:
                        raise TimeoutError("decode precheck deadline")
                    token = match.group()
                    if len(token) > 262_144:
                        return True
                    try:
                        data = (bytes.fromhex(token) if hex_mode else base64.b64decode(
                            token + "=" * (-len(token) % 4), altchars=b"-_", validate=True))
                        decoded = data.decode("utf-8")
                    except (ValueError, UnicodeDecodeError, binascii.Error):
                        continue
                    if len(decoded) >= 8 and any(char.isalnum() for char in decoded):
                        return True
        if registered_value is not None:
            for number, match in enumerate(_SHORT_BASE64.finditer(value)):
                if number % 256 == 0 and time.monotonic() > deadline:
                    raise TimeoutError("decode precheck deadline")
                token = match.group()
                for _step in range(1, MAX_DECODE_DEPTH + 2):
                    try:
                        data = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
                        decoded = data.decode("utf-8")
                    except (ValueError, UnicodeDecodeError, binascii.Error):
                        break
                    if len(decoded) >= 2 and registered_value(decoded):
                        return True
                    if decoded == token or _SHORT_BASE64.fullmatch(decoded) is None:
                        break
                    token = decoded
    return False


class ContentDLPEngine:
    """Inspect immutable text or file bytes with bounded local recognition layers."""

    def __init__(
        self,
        index: FingerprintIndex | None = None,
        edm_index: EDMIndex | None = None,
        *,
        content_index: ContentIndex | None = None,
        window_cache: WindowEvidenceCache | None = None,
        semantic_runtime: SemanticRuntime | None = None,
        window_target_chars: int = 32 * 1024,
    ):
        self.index = index
        self.edm_index = edm_index
        self.content_index = content_index
        self.window_cache = window_cache
        self.semantic_runtime = semantic_runtime
        self.window_target_chars = window_target_chars

    def pin_semantic_snapshot(self) -> str | None:
        """Pin one immutable semantic snapshot ID for the duration of a request."""
        if self.semantic_runtime is None:
            return None
        try:
            if self.semantic_runtime.mode == "observe":
                # Snapshot loading and integrity/model checks belong to the
                # background observer, never the request's blocking path.
                pointer = self.semantic_runtime.store.read_current_pointer()
                snapshot_id = pointer.get("snapshot_id") if pointer else None
                # This identifier can reach a validated audit field. A corrupt
                # observer pointer must never make the required audit fail.
                return (snapshot_id if isinstance(snapshot_id, str)
                        and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", snapshot_id) else None)
            return self.semantic_runtime.pin_snapshot().metadata.snapshot_id
        except Exception:
            if self.semantic_runtime.mode == "enforce":
                raise
            return None

    def decision_snapshot(self) -> str | None:
        """Only a required index may perform pointer I/O on the decision path.

        An observer receives None and resolves the active snapshot on its worker.
        Its observation row records the actual snapshot used for that task.
        """
        if self.semantic_runtime is None or self.semantic_runtime.mode == "observe":
            return None
        return self.pin_semantic_snapshot()

    def _inspect_chunk_local(
        self,
        chunk: TextChunk,
        total_len: int,
        deadline: float,
        *,
        source_category: str,
        rule_scope: str,
    ):
        from .window_cache import WindowEvidence

        assert self.window_cache is not None
        key = self.window_cache.make_key(
            chunk,
            rule_version=RULE_VERSION,
            norm_version=NORM_VERSION,
            source_category=source_category,
            rule_scope=rule_scope,
        )
        cached = self.window_cache.get(key, rolling_tag=chunk.rolling_tag)
        if cached is not None:
            return cached, True

        if time.monotonic() > deadline:
            raise TimeoutError("window inspection deadline")

        norm_left = _normalized_form_always(chunk.left_ctx)
        norm_chunk = _normalized_form_always(chunk.text)
        norm_right = _normalized_form_always(chunk.right_ctx)
        boundary_touched = (
            (chunk.start > 0 and len(norm_left) < 64)
            or (chunk.end < total_len and len(norm_right) < 64)
        )

        witnesses = set(_block_witnesses(chunk.text))
        if norm_chunk != chunk.text:
            witnesses.add(_HAS_NORM_DIFF)
            witnesses.update(_block_witnesses(norm_chunk))

        views = (chunk.text,) if norm_chunk == chunk.text else (chunk.text, norm_chunk)
        has_transforms = _has_decode_transform(
            views,
            deadline,
            self.edm_index.is_registered_value if self.edm_index else None,
        )

        local_findings: list[_Finding] = []
        if not boundary_touched and not has_transforms:
            raw_halo = chunk.left_ctx + chunk.text + chunk.right_ctx
            raw_bounds = (len(chunk.left_ctx), len(chunk.left_ctx) + len(chunk.text))
            raw_witnesses = _block_witnesses(raw_halo)
            raw_hints = lambda _f, w=raw_witnesses: w
            local_findings.extend(
                _rules(
                    [(raw_halo, False)],
                    deadline,
                    view_hints=raw_hints,
                    rule_subset=_BOUNDED_LOCAL_RULES,
                    span_bounds=raw_bounds,
                )
            )
            local_findings.extend(
                _entropy_layer(
                    [(raw_halo, False)],
                    deadline,
                    view_hints=raw_hints,
                    span_bounds=raw_bounds,
                )
            )
            if norm_left != chunk.left_ctx or norm_chunk != chunk.text or norm_right != chunk.right_ctx:
                norm_halo = norm_left + norm_chunk + norm_right
                norm_bounds = (len(norm_left), len(norm_left) + len(norm_chunk))
                norm_witnesses = _block_witnesses(norm_halo)
                norm_hints = lambda _f, w=norm_witnesses: w
                local_findings.extend(
                    _rules(
                        [(norm_halo, False)],
                        deadline,
                        view_hints=norm_hints,
                        rule_subset=_BOUNDED_LOCAL_RULES,
                        span_bounds=norm_bounds,
                    )
                )
                local_findings.extend(
                    _entropy_layer(
                        [(norm_halo, False)],
                        deadline,
                        view_hints=norm_hints,
                        span_bounds=norm_bounds,
                    )
                )

        dedup: dict[tuple[str, str], float] = {}
        for item in local_findings:
            pair = (item.category, item.rule_id)
            dedup[pair] = max(item.score, dedup.get(pair, item.score))
        evidence_tuples = tuple(
            (cat, rule, round(score, 4)) for (cat, rule), score in sorted(dedup.items())
        )
        # Only newline-local code signals are additive. Cross-line signals are
        # checked against the complete text after cached evidence is merged.
        code_mask = 0
        for bit, pattern in enumerate(_CODE_SIGNALS):
            if bit in _FULL_TEXT_CODE_SIGNAL_BITS:
                continue
            if pattern.search(chunk.text):
                code_mask |= 1 << bit
        code_symbols = sum(chunk.text.count(ch) for ch in "{}();=<>")
        nonempty = 0
        for line in StringIO(chunk.text):
            if line.strip():
                nonempty += 1
                if nonempty >= 2:
                    break
        entry = WindowEvidence(
            key=key,
            rolling_tag=chunk.rolling_tag,
            completed=True,
            evidence=evidence_tuples,
            witnesses=frozenset(witnesses),
            has_transforms=has_transforms,
            covered_families=_BOUNDED_LOCAL_RULES | {"ENTROPY_TOKEN", "CODE_STRUCTURE"},
            boundary_touched=boundary_touched,
            code_signal_mask=code_mask,
            code_symbol_count=code_symbols,
            nonempty_lines=nonempty,
        )
        self.window_cache.put(entry)
        return entry, False

    def _run_content_index(self, forms: list[tuple[str, bool]], deadline: float) -> list[_Finding]:
        if self.content_index is None:
            return []
        findings: list[_Finding] = []
        for form, decoded in forms:
            if time.monotonic() > deadline:
                raise TimeoutError("content index deadline")
            for row, method in self.content_index.matches_with_methods(form, deadline=deadline):
                category = "SOURCE_CODE" if "source_code" in row.data_types else "INTERNAL_DOC"
                prefix = "CONTENT_INDEX" if method == "exact" else "CONTENT_INDEX_NORMALIZED"
                suffix = "_DECODED" if decoded else ""
                score = {"SECRET": 0.95, "CONFIDENTIAL": 0.95, "PUBLIC": 0.0}.get(row.sensitivity, 0.45)
                findings.append(_Finding(category, f"{prefix}:{row.registration_id}{suffix}"[:128], score))
        return findings

    def _run_semantic(
        self,
        text: str,
        deadline: float,
        *,
        semantic_snapshot_id: str | None,
        timings: dict[str, float | int | str] | None,
    ) -> list[_Finding]:
        if self.semantic_runtime is None:
            return []
        outcome = self.semantic_runtime.inspect_text(
            text, deadline=deadline, snapshot_id=semantic_snapshot_id
        )
        if timings is not None:
            timings["semantic_ms"] = outcome.elapsed_ms
            timings["semantic_status"] = outcome.status
            timings["semantic_chunks_total"] = outcome.chunks_total
            timings["semantic_chunks_checked"] = outcome.chunks_checked
            timings["semantic_embed_hits"] = outcome.embedding_cache_hits
            timings["semantic_embed_misses"] = outcome.embedding_cache_misses
            if outcome.snapshot_id:
                timings["semantic_snapshot_id"] = outcome.snapshot_id

        if self.semantic_runtime.mode == "enforce":
            if not outcome.complete:
                if outcome.status == "timeout":
                    raise TimeoutError(outcome.error or "semantic inspection timeout")
                raise RuntimeError(outcome.error or f"semantic inspection incomplete: {outcome.status}")

        findings: list[_Finding] = []
        for match in outcome.matches:
            if match.classification == "SEMANTIC_CORROBORATED":
                if self.semantic_runtime.scope_enforced(match.scope):
                    findings.append(
                        _Finding("INTERNAL_DOC", f"SEMANTIC_CORROBORATED:{match.doc_id}"[:128], match.corroboration_score)
                    )
                else:
                    findings.append(
                        _Finding("INTERNAL_DOC", "SEMANTIC_CORROBORATED_OBSERVE", match.corroboration_score)
                    )
            elif match.classification == "SEMANTIC_SIMILAR_ONLY":
                findings.append(
                    _Finding("INTERNAL_DOC", "SEMANTIC_SIMILAR_ONLY", match.corroboration_score)
                )
        return findings

    def inspect_text(
        self,
        text: str,
        *,
        deadline: float | None = None,
        source_category: str = "generic",
        timings: dict[str, float | int | str] | None = None,
        semantic_snapshot_id: str | None = None,
    ) -> DLPVerdict:
        began = time.perf_counter()
        deadline = clamp_deadline(deadline)
        if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            return DLPVerdict("BLOCK", "TEXT_UNINSPECTABLE", ("TEXT_UNINSPECTABLE",), ("INSPECTION_ERROR",))
        active_deadline = (
            deadline if deadline is not None else time.monotonic() + INSPECTION_SECONDS
        )
        try:
            if time.monotonic() > active_deadline:
                raise TimeoutError("inspection deadline")

            used_window_fast_path = False
            window_hits = 0
            window_misses = 0
            forms: list[tuple[str, bool]] = []
            findings: list[_Finding] = []

            if self.window_cache is not None and len(text) >= self.window_target_chars:
                from .window_cache import segment_text

                t_win = time.perf_counter()
                chunks = segment_text(
                    text,
                    target_chars=self.window_target_chars,
                    hmac_key=self.window_cache.hmac_key,
                )
                all_clean = all(
                    c.clean_left_boundary and c.clean_right_boundary for c in chunks
                )
                if all_clean and len(chunks) >= 2:
                    rule_scope = "edm" if self.edm_index is not None else "base"
                    chunk_entries = []
                    fallback = False
                    for chunk in chunks:
                        entry, hit = self._inspect_chunk_local(
                            chunk,
                            len(text),
                            active_deadline,
                            source_category=source_category,
                            rule_scope=rule_scope,
                        )
                        if hit:
                            window_hits += 1
                        else:
                            window_misses += 1
                        if entry.boundary_touched or entry.has_transforms:
                            fallback = True
                            break
                        chunk_entries.append(entry)
                    if not fallback:
                        used_window_fast_path = True
                        union_witnesses: set[str] = set()
                        code_mask_union = 0
                        code_symbol_total = 0
                        nonempty_total = 0
                        for entry in chunk_entries:
                            union_witnesses.update(entry.witnesses)
                            code_mask_union |= entry.code_signal_mask
                            code_symbol_total += entry.code_symbol_count
                            nonempty_total += entry.nonempty_lines
                            for cat, rule, score in entry.evidence:
                                findings.append(_Finding(cat, rule, score))
                        if _ASSIGN_DELIM in union_witnesses and _ASSIGN_KEYWORD in union_witnesses:
                            union_witnesses.add("ASSIGNED_SECRET")
                        has_norm_diff = _HAS_NORM_DIFF in union_witnesses
                        union_witnesses.discard(_HAS_NORM_DIFF)
                        cached_w = frozenset(union_witnesses)
                        forms = [(text, False)]
                        if has_norm_diff:
                            norm_text = _normalized_form(text)
                            if norm_text is not None:
                                forms.append((norm_text, False))
                        if timings is not None:
                            timings["window_ms"] = round((time.perf_counter() - t_win) * 1000, 3)
                            timings["decode_ms"] = 0.0
                            timings["entropy_ms"] = 0.0
                        t_rules = time.perf_counter()
                        cached_hints = lambda _f, w=cached_w: w
                        findings.extend(
                            _rules(
                                forms,
                                active_deadline,
                                view_hints=cached_hints,
                                rule_subset=_FULL_TEXT_RULES,
                            )
                        )
                        if timings is not None:
                            timings["rules_ms"] = round((time.perf_counter() - t_rules) * 1000, 3)
                        t_split = time.perf_counter()
                        if "GITHUB_TOKEN" in cached_w:
                            findings.extend(_split_credential_layer(forms, active_deadline))
                        if timings is not None:
                            timings["split_ms"] = round((time.perf_counter() - t_split) * 1000, 3)

            origins = {} if self.edm_index else None
            if not used_window_fast_path:
                view_hints = _long_view_hints(active_deadline)
                t0 = time.perf_counter()
                forms = _canonical_forms(
                    text,
                    active_deadline,
                    self.edm_index.is_registered_value if self.edm_index else None,
                    view_hints=view_hints,
                    origins=origins,
                )
                t1 = time.perf_counter()
                findings = _rules(forms, active_deadline, view_hints=view_hints)
                t2 = time.perf_counter()
                findings.extend(_split_credential_layer(forms, active_deadline))
                t3 = time.perf_counter()
                findings.extend(_entropy_layer(forms, active_deadline, view_hints=view_hints))
                t4 = time.perf_counter()
                if timings is not None:
                    timings["decode_ms"] = round((t1 - t0) * 1000, 3)
                    timings["rules_ms"] = round((t2 - t1) * 1000, 3)
                    timings["split_ms"] = round((t3 - t2) * 1000, 3)
                    timings["entropy_ms"] = round((t4 - t3) * 1000, 3)

            if self.edm_index or self.index:
                t_norm = time.perf_counter()
                if self.edm_index:
                    t_edm = time.perf_counter()
                    rows = {}
                    for form, _ in forms:
                        normalized = "\n".join(_normalize(part) for part in _RECORD_END.split(form))
                        for origin in origins.get(form, (0,)):
                            rows[(origin, normalized)] = None
                    findings.extend(self.edm_index.matches_records(rows, active_deadline))
                    if timings is not None:
                        timings["edm_ms"] = round((time.perf_counter() - t_edm) * 1000, 3)
                if self.index:
                    t_fp = time.perf_counter()
                    for normalized in dict.fromkeys(_normalize(form) for form, _ in forms):
                        findings.extend(self.index.matches(normalized, active_deadline))
                    if timings is not None:
                        timings["fingerprint_ms"] = round((time.perf_counter() - t_fp) * 1000, 3)
                elif timings is not None and "edm_ms" not in timings:
                    timings["edm_ms"] = round((time.perf_counter() - t_norm) * 1000, 3)

            if self.content_index is not None:
                t_ci = time.perf_counter()
                findings.extend(self._run_content_index(forms, active_deadline))
                if timings is not None:
                    timings["content_index_ms"] = round((time.perf_counter() - t_ci) * 1000, 3)

            t_code = time.perf_counter()
            if used_window_fast_path:
                if nonempty_total >= 2:
                    for bit in _FULL_TEXT_CODE_SIGNAL_BITS:
                        if _CODE_SIGNALS[bit].search(text):
                            code_mask_union |= 1 << bit
                    findings.extend(_code_findings(code_mask_union.bit_count(), code_symbol_total, len(text)))
            else:
                findings.extend(_code_layer(text, active_deadline))
            if timings is not None:
                timings["code_ms"] = round((time.perf_counter() - t_code) * 1000, 3)

            # Enforce deadline for all required deterministic checks before optional
            # observe-mode semantic inspection runs.
            if time.monotonic() > active_deadline:
                raise TimeoutError("inspection deadline")

            if self.semantic_runtime is not None:
                if self.semantic_runtime.mode == "observe":
                    # The bounded queue rejects work immediately when full. No
                    # retrieval, model inference, or index loading runs here,
                    # and observation never changes the current verdict.
                    submitted_at = time.perf_counter()
                    try:
                        context = {"source_category": source_category}
                        if timings and "observation_id" in timings:
                            context.update(observation_id=timings["observation_id"],
                                           item_index=timings["item_index"])
                        queued = self.semantic_runtime.submit_observation(
                            text,
                            snapshot_id=semantic_snapshot_id,
                            context=context,
                        )
                    except Exception:
                        queued = False
                    if timings is not None:
                        timings["semantic_status"] = "queued" if queued else "dropped"
                        timings["semantic_queued"] = int(bool(queued))
                        timings["semantic_dropped"] = int(not queued)
                        timings["semantic_submit_ms"] = round(
                            (time.perf_counter() - submitted_at) * 1000, 3
                        )
                        if semantic_snapshot_id:
                            timings["semantic_snapshot_id"] = semantic_snapshot_id
                else:
                    findings.extend(
                        self._run_semantic(
                            text,
                            active_deadline,
                            semantic_snapshot_id=semantic_snapshot_id,
                            timings=timings,
                        )
                    )
                    if time.monotonic() > active_deadline:
                        raise TimeoutError("inspection deadline")

            if timings is not None:
                timings["window_cache_hits"] = window_hits
                timings["window_cache_misses"] = window_misses
                timings["window_fast_path"] = used_window_fast_path
                timings["total_ms"] = round((time.perf_counter() - began) * 1000, 3)

            return DLPVerdict.from_findings(findings)
        except Exception as error:
            if timings is not None:
                timings["total_ms"] = round((time.perf_counter() - began) * 1000, 3)
            return DLPVerdict.failed(timed_out=isinstance(error, TimeoutError))

    def inspect_file_bytes(
        self,
        name: str,
        data: bytes,
        *,
        deadline: float | None = None,
        source_category: str = "attachment",
        timings: dict[str, float | int | str] | None = None,
        semantic_snapshot_id: str | None = None,
    ) -> DLPVerdict:
        # Document parsers are imported on demand: a text-only gate must not pay
        # for a PDF/OOXML stack it never calls.
        from .file_extract import MAX_FILE_BYTES, UninspectableFile, extract_text

        deadline = clamp_deadline(deadline)
        if not isinstance(data, bytes) or len(data) > MAX_FILE_BYTES:
            return DLPVerdict("BLOCK", "FILE_UNINSPECTABLE", ("FILE_UNINSPECTABLE",), ("INSPECTION_ERROR",))
        if deadline is not None and time.monotonic() > deadline:
            return DLPVerdict.failed(timed_out=True)
        try:
            text = extract_text(name, data)
        except UninspectableFile:
            return DLPVerdict("BLOCK", "FILE_UNINSPECTABLE", ("FILE_UNINSPECTABLE",), ("INSPECTION_ERROR",))
        except Exception as error:
            return DLPVerdict.failed(timed_out=isinstance(error, TimeoutError))
        return self.inspect_text(
            text,
            deadline=deadline,
            source_category=source_category,
            timings=timings,
            semantic_snapshot_id=semantic_snapshot_id,
        )
