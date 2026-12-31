"""Local deterministic text detectors and versioned exact registration index."""
from __future__ import annotations
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
import hashlib
import hmac
import re
import secrets
import time
from typing import Literal, Self
from pydantic import Field,PrivateAttr,model_validator
from .models import Record,DetectionFinding
from transpect_trace.guard.detection import (checked_text, detect_rules, inspection_text,
                                            normalize_registered_text)
from transpect_trace.guard.detection import MAX_TEXT_BYTES as MAX_TEXT_BYTES

VERSION='text-detectors/2'

_MASK=(1<<64)-1
_BASE=257
_BLOCK_STARTS = 4096  # Check the deadline once per block, including cache hits.
_BLOCK_KEY = secrets.token_bytes(32)


def _rolling(text):
    value=0
    for char in text:value=(value*_BASE+ord(char))&_MASK
    return f'{value:016x}'


def _has_fingerprint(text,size,wanted,rolling=None,deadline=None):
    """SHA-256 remains authoritative; rolling hashes only reject candidates.

    Legacy hash-only indexes remain readable. Their explicitly bounded slower
    scan fails closed when it cannot finish within the legacy work budget.
    Newly generated indexes use a linear, constant-memory prefilter.
    """
    if len(text)<size:return False
    wanted=set(wanted)
    if rolling:
        candidates={int(value,16) for value in rolling}
        factor=pow(_BASE,size-1,1<<64)
        value=int(_rolling(text[:size]),16)
        for offset in range(len(text)-size+1):
            if not offset%16384 and deadline is not None and time.monotonic()>deadline:
                raise ValueError('fingerprint deadline exceeded')
            if value in candidates and hashlib.sha256(text[offset:offset+size].encode()).hexdigest() in wanted:
                return True
            end=offset+size
            if end<len(text):value=((value-ord(text[offset])*factor)*_BASE+ord(text[end]))&_MASK
        return False
    if len(text)*size>32*1024*1024:
        raise ValueError('legacy fingerprint work budget exceeded; rebuild the index for large fields')
    for offset in range(len(text)-size+1):
        if not offset%16384 and deadline is not None and time.monotonic()>deadline:
            raise ValueError('fingerprint deadline exceeded')
        if hashlib.sha256(text[offset:offset+size].encode()).hexdigest() in wanted:return True
    return False

class Registration(Record):
    registration_id: str=Field(min_length=1,max_length=128,pattern=r'^[A-Za-z0-9_.:-]+$')
    sensitivity: Literal['PUBLIC','INTERNAL','CONFIDENTIAL','SECRET','UNKNOWN']='CONFIDENTIAL'
    data_types: list[Literal['credential','private_key','source_code','personal_information','registered_text']]=Field(default_factory=lambda:['registered_text'])
    # Hash-only index. Chunk lengths allow exact matches without storing secrets.
    chunks: dict[int,list[str]]
    rolling: dict[int,list[str]]=Field(default_factory=dict)
    normalized_chunks: dict[int,list[str]]=Field(default_factory=dict)
    normalized_rolling: dict[int,list[str]]=Field(default_factory=dict)
    raw_sha256: str|None=Field(default=None,pattern=r'^[a-f0-9]{64}$')
    normalized_sha256: str|None=Field(default=None,pattern=r'^[a-f0-9]{64}$')

    @model_validator(mode='after')
    def valid_chunks(self):
        if not self.chunks:
            raise ValueError("invalid chunk length set")
        for chunks, label in ((self.chunks, ""), (self.normalized_chunks, "normalized ")):
            if len(chunks) > 32:
                raise ValueError(f"invalid {label}chunk length set")
            for size, hashes in chunks.items():
                if (not 32 <= size <= 4096 or not 1 <= len(hashes) <= 65536
                        or any(not re.fullmatch("[a-f0-9]{64}", digest) for digest in hashes)):
                    raise ValueError(f"invalid {label}fingerprint")
        for tags, chunks in ((self.rolling, self.chunks), (self.normalized_rolling, self.normalized_chunks)):
            if not tags:
                continue  # Legacy indexes contain only SHA-256 hashes.
            if tags.keys() != chunks.keys():
                raise ValueError("invalid rolling fingerprint prefilter")
            for size, values in tags.items():
                if len(values) != len(chunks[size]) or any(not re.fullmatch("[a-f0-9]{16}", v) for v in values):
                    raise ValueError("invalid rolling fingerprint prefilter")
        return self

class FingerprintDeadline(TimeoutError, ValueError):
    """Compatible with legacy ValueError handlers and the inspection deadline."""


def _check_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise FingerprintDeadline("fingerprint deadline exceeded")


@dataclass(slots=True)
class _Bucket:
    """Reverse maps for one window width. No request text or offsets retained."""
    sha: dict[str, set[int]] = field(default_factory=dict)
    tags: dict[int, set[int]] = field(default_factory=dict)
    legacy: set[int] = field(default_factory=set)
    owners: set[int] = field(default_factory=set)
    # Keep only the last two scans (typically raw and NFKC views). Publishing
    # immutable snapshots lets concurrent readers share evidence without locks.
    misses: tuple[frozenset[bytes], ...] = field(default=(), compare=False, repr=False)

    def add(self, index, hashes, rolling):
        self.owners.add(index)
        for digest in hashes:
            self.sha.setdefault(digest, set()).add(index)
        if rolling:
            for tag in rolling:
                self.tags.setdefault(int(tag, 16), set()).add(index)
        else:
            self.legacy.add(index)


def _compile(rows, normalized: bool) -> dict[int, _Bucket]:
    plan: dict[int, _Bucket] = {}
    count = 0
    for index, row in enumerate(rows):
        chunks = row.normalized_chunks if normalized else row.chunks
        rolling = row.normalized_rolling if normalized else row.rolling
        for size, hashes in chunks.items():
            count += len(hashes)
            if count > 1_048_576:
                raise ValueError("fingerprint capacity exceeded")
            plan.setdefault(size, _Bucket()).add(index, hashes, rolling.get(size))
    return plan


def _candidate_windows(text: str, size: int, bucket: _Bucket,
                       legacy: set[int], deadline: float) -> Iterator[tuple[int, int]]:
    """Yield possible hits. Only a complete absence of tags is reusable."""
    length = len(text)
    count = length - size + 1
    factor = pow(_BASE, size - 1, 1 << 64)
    reusable = not bucket.legacy and count >= _BLOCK_STARTS
    previous = bucket.misses
    misses = set()
    tags = bucket.tags
    rolling = None
    for start in range(0, count, _BLOCK_STARTS):
        _check_time(deadline)
        stop = min(start + _BLOCK_STARTS, count)
        if reusable:
            # Include the entire last window, even when it crosses the block.
            block = text[start:stop + size - 1].encode()
            key = hmac.digest(_BLOCK_KEY, block, "sha256")
            if any(key in scan for scan in previous):
                misses.add(key)
                rolling = None
                continue

        if rolling is None:
            rolling = int(_rolling(text[start:start + size]), 16)
        has_candidate = False
        for offset in range(start, stop):
            if legacy or rolling in tags:
                has_candidate = True
                yield offset, rolling
            end = offset + size
            if end < length:
                rolling = ((rolling - ord(text[offset]) * factor) * _BASE + ord(text[end])) & _MASK
        if reusable and not has_candidate:
            misses.add(key)
    if reusable:
        bucket.misses = (frozenset(misses), *previous[:1])


def _scan(text: str, plan: dict[int, _Bucket], eligible: set[int], deadline: float) -> set[int]:
    """Traverse each width once, confirming candidate windows with SHA-256."""
    found = set()
    length = len(text)
    if len(plan) > 32 or length * max(1, len(plan)) > 64 * 1024 * 1024:
        raise ValueError("fingerprint work budget exceeded")
    for size, bucket in plan.items():
        _check_time(deadline)
        remaining = (bucket.owners & eligible) - found
        if not remaining or length < size:
            continue
        legacy = bucket.legacy & remaining
        if legacy and length * size > 32 * 1024 * 1024:
            raise ValueError("legacy fingerprint work budget exceeded; rebuild the index for large fields")
        exhausted = set()
        confirmed_bytes = 0
        for offset, rolling in _candidate_windows(text, size, bucket, legacy, deadline):
            if not legacy and rolling in exhausted:
                continue
            confirmed_bytes += size
            if confirmed_bytes > 64 * 1024 * 1024:
                raise ValueError("fingerprint candidate budget exceeded")
            digest = hashlib.sha256(text[offset:offset + size].encode()).hexdigest()
            owners = bucket.sha.get(digest)
            if not owners:
                continue
            candidates = bucket.tags.get(rolling, set())
            matches = owners & (legacy | candidates) & remaining
            found.update(matches)
            remaining.difference_update(matches)
            legacy.difference_update(matches)
            if not remaining:
                break
            if candidates and candidates.isdisjoint(remaining):
                exhausted.add(rolling)
    _check_time(deadline)
    return found


class _Fingerprints:
    """Build the two lookup tables and the small-index snapshot from the same slices."""

    def __init__(self, text: str, chunk_size: int):
        self.sha256 = hashlib.sha256(text.encode()).hexdigest()
        self.hashes: dict[int, list[str]] = {}
        self.tags: dict[int, list[str]] = {}
        self.chunks: list[str] = []
        for start in range(0, len(text), chunk_size):
            chunk = text[start:start + chunk_size]
            if len(chunk) < 32:
                break
            self.hashes.setdefault(len(chunk), []).append(hashlib.sha256(chunk.encode()).hexdigest())
            self.tags.setdefault(len(chunk), []).append(_rolling(chunk))
            self.chunks.append(chunk)


class ContentIndex(Record):
    schema_version: Literal['transpect.protect.content-index/1.0']='transpect.protect.content-index/1.0'
    version: str=Field(min_length=1,max_length=127)
    registrations: list[Registration]=Field(default_factory=list,max_length=4096)
    # Optional registration-time snapshots stay in this process only. Serialized
    # hash-only indexes remain portable and use the bounded hash matcher instead.
    _runtime_chunks: dict[str,tuple[list[str],list[str]]]=PrivateAttr(default_factory=dict)
    _snapshot: tuple[Registration, ...] = PrivateAttr(default=())
    _raw: dict[int, _Bucket] = PrivateAttr(default_factory=dict)
    _normalized: dict[int, _Bucket] = PrivateAttr(default_factory=dict)
    _variants: set[int] = PrivateAttr(default_factory=set)
    _digest: str = PrivateAttr(default="")
    _version: str = PrivateAttr(default="")

    @property
    def cache_identity(self) -> str:
        # Replace the index as a unit. Do not use a plan after an in-place edit.
        if (self.version != self._version or len(self.registrations) != len(self._snapshot)
                or any(row != saved for row, saved in zip(self.registrations, self._snapshot))):
            raise ValueError("content index changed after publication")
        return self._digest

    @model_validator(mode='after')
    def unique_registration_ids(self):
        identifiers=[row.registration_id for row in self.registrations]
        if len(identifiers)!=len(set(identifiers)):raise ValueError('duplicate registration identity')
        self._snapshot = tuple(row.model_copy(deep=True) for row in self.registrations)
        self._raw = _compile(self._snapshot, False)
        self._variants = {i for i, row in enumerate(self._snapshot)
                          if row.normalized_chunks and row.normalized_chunks != row.chunks}
        self._normalized = (_compile(self._snapshot, True) if any(
            row.normalized_chunks != row.chunks or row.rolling != row.normalized_rolling
            for row in self._snapshot) else self._raw)
        self._version = self.version
        self._digest = hashlib.sha256(self.model_dump_json().encode("utf-8")).hexdigest()
        return self

    @classmethod
    def register(cls, version: str, items: Iterable[tuple[str, str, str, Iterable[str]]],
                 chunk_size: int = 128) -> Self:
        """Register (id, text, sensitivity, data types) rows in declaration order."""
        if not 32 <= chunk_size <= 4096:
            raise ValueError("chunk size out of bounds")
        rows = []
        runtime_chunks = {}
        for registration_id, text, sensitivity, data_types in items:
            if sensitivity not in {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET", "UNKNOWN"}:
                raise ValueError("invalid sensitivity")
            if len(text) < 32:
                raise ValueError("registration requires 32 characters")
            checked_text(text)
            normalized = normalize_registered_text(text)
            raw = _Fingerprints(text, chunk_size)
            norm = raw if normalized == text else _Fingerprints(normalized, chunk_size)
            rows.append(Registration(
                registration_id=registration_id, sensitivity=sensitivity, data_types=data_types,
                chunks=raw.hashes, rolling=raw.tags, raw_sha256=raw.sha256,
                normalized_chunks=norm.hashes, normalized_rolling=norm.tags, normalized_sha256=norm.sha256,
            ))
            runtime_chunks[registration_id] = raw.chunks, norm.chunks
        index = cls(version=version, registrations=rows)
        if sum(len(raw) for raw, _ in runtime_chunks.values()) <= 8:
            index._runtime_chunks = runtime_chunks
        return index

    def matches(self, text: str) -> Iterator[Registration]:
        for row, _ in self.matches_with_methods(text):
            yield row

    def matches_with_methods(
        self, text: str, *, deadline: float | None = None,
    ) -> Iterator[tuple[Registration, Literal["exact", "normalized_bom_crlf"]]]:
        """Return each registration once, preferring an exact match over a normalized one."""
        if deadline is None:
            deadline = time.monotonic() + 1.25
        _check_time(deadline)
        checked_text(text)
        self.cache_identity  # reject a mutated snapshot before returning any hit
        if not self._snapshot:
            return
        normalized = normalize_registered_text(text)
        exact, canonical = set(), set()
        if self._runtime_chunks:
            for index, row in enumerate(self._snapshot):
                _check_time(deadline)
                raw, norm = self._runtime_chunks[row.registration_id]
                if any(chunk in text for chunk in raw):
                    exact.add(index)
                elif (normalized != text or norm != raw) and any(chunk in normalized for chunk in norm):
                    canonical.add(index)
        else:
            eligible = set(range(len(self._snapshot)))
            exact = _scan(text, self._raw, eligible, deadline)
            pending = (eligible if normalized != text else self._variants) - exact
            if pending:
                canonical = _scan(normalized, self._normalized, pending, deadline)
        _check_time(deadline)
        for index in sorted(exact | canonical):
            yield self.registrations[index], "exact" if index in exact else "normalized_bom_crlf"


def detect(fields,index=None,*,pii_rules=False):
    findings=[]
    deadline=time.monotonic()+1.25
    def add(rule,field,strength,sensitivity,types,severity,registration_id=None,index_version=None):
        findings.append(DetectionFinding(detector_version=VERSION,rule_id=rule,location=field.location,
            severity=severity,strength=strength,sensitivity=sensitivity,data_types=types,evidence_sha256=field.sha256,
            registration_id=registration_id,index_version=index_version))
    for field in fields:
        if not field.inspected:continue
        if time.monotonic()>deadline:raise ValueError('detector deadline exceeded')
        text=inspection_text(field.value)
        for hit in detect_rules(text,pii_rules=pii_rules):
            add(hit,field,'exact' if hit=='PRIVATE_KEY_BLOCK' else 'contextual','SECRET',
                ['private_key'] if hit=='PRIVATE_KEY_BLOCK' else ['personal_information'] if hit=='CONTEXTUAL_PERSONAL_INFORMATION' else ['credential'],'critical')
        for rule,pattern,types in [
            ('JWT_SHAPE',r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b',['credential']),
            ('EMAIL_SHAPE',r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',['personal_information']),
            ('INTERNAL_IP',r'\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2})\b',[])]:
            sentinel={'JWT_SHAPE':'eyJ','EMAIL_SHAPE':'@','INTERNAL_IP':'.'}[rule]
            if sentinel in text and re.search(pattern,text):add(rule,field,'weak','UNKNOWN',types,'info')
        if index:
            for row,method in index.matches_with_methods(text,deadline=deadline):add('REGISTERED_EXACT' if method=='exact' else 'REGISTERED_NORMALIZED',field,'exact',row.sensitivity,row.data_types,
                'critical' if row.sensitivity in {'SECRET','CONFIDENTIAL'} else 'info',row.registration_id,index.version)
    return findings
