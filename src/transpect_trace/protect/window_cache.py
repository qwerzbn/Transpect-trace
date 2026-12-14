"""Chunk-level detection evidence cache with stable segmentation and rolling tags.

This module caches *detection evidence* (findings, witnesses, completion state,
and version provenance) per content window rather than caching a permanent
"safe" decision. Final allow/deny decisions are always recomputed by the policy
layer with the current request's position, role, and history-recovery rules.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import threading
from typing import Callable, Iterable

from .detection import _BASE, _MASK, _rolling

WINDOW_TARGET_CHARS = 32 * 1024
CONTEXT_HALO_CHARS = 128
BOUNDARY_STRIP_CHARS = 1024
CHUNKER_VERSION = "stable-paragraph-v1"


def _strong_digest(data: str, hmac_key: bytes | None = None) -> bytes:
    encoded = data.encode("utf-8", "surrogatepass")
    if hmac_key is not None:
        return hmac.new(hmac_key, encoded, hashlib.sha256).digest()
    return hashlib.sha256(encoded).digest()


def _rolling_head(text: str, sample_len: int = 128) -> str:
    """Bounded 64-bit rolling hash over the chunk prefix."""
    return _rolling(text[:sample_len])


@dataclass(frozen=True)
class TextChunk:
    """One segment of a single content item plus its adjacent context halos."""

    index: int
    start: int
    end: int
    text: str
    left_ctx: str
    right_ctx: str
    clean_left_boundary: bool
    clean_right_boundary: bool
    rolling_tag: str
    strong_digest: bytes
    left_ctx_digest: bytes
    right_ctx_digest: bytes

    @property
    def length(self) -> int:
        return self.end - self.start


def segment_text(
    text: str,
    *,
    target_chars: int = WINDOW_TARGET_CHARS,
    halo_chars: int = CONTEXT_HALO_CHARS,
    hmac_key: bytes | None = None,
) -> tuple[TextChunk, ...]:
    """Segment one content item along stable paragraph/line boundaries first.

    Long paragraphs exceeding ``target_chars`` fall back to line boundaries, and
    single oversized lines fall back to fixed-size windows (marked non-clean at
    internal boundaries so callers can trigger boundary-safe fallback checks).
    """
    if not text:
        return ()
    if target_chars < 256:
        raise ValueError("target_chars must be >= 256")

    spans: list[tuple[int, int]] = []
    n = len(text)
    pos = 0

    while pos < n:
        limit = min(n, pos + target_chars)
        if limit == n:
            spans.append((pos, n))
            break

        # 1) Prefer paragraph boundary (\n\n) in the second half of the window.
        min_split = pos + target_chars // 2
        para = text.rfind("\n\n", min_split, limit)
        if para != -1:
            end = para + 2
        else:
            # 2) Prefer line boundary (\n) in the second half of the window.
            nl = text.rfind("\n", min_split, limit)
            if nl != -1:
                end = nl + 1
            else:
                # 3) Try any earlier paragraph/line boundary before falling back to fixed step.
                para_early = text.rfind("\n\n", pos + 1, min_split)
                if para_early != -1:
                    end = para_early + 2
                else:
                    nl_early = text.rfind("\n", pos + 1, min_split)
                    end = (nl_early + 1) if nl_early != -1 else limit

        spans.append((pos, end))
        pos = end

    chunks: list[TextChunk] = []
    for index, (start, end) in enumerate(spans):
        segment = text[start:end]
        left_ctx = text[max(0, start - halo_chars):start]
        right_ctx = text[end:min(n, end + halo_chars)]
        clean_left = start == 0 or text[start - 1] == "\n"
        clean_right = end == n or text[end - 1] == "\n"
        chunks.append(
            TextChunk(
                index=index,
                start=start,
                end=end,
                text=segment,
                left_ctx=left_ctx,
                right_ctx=right_ctx,
                clean_left_boundary=clean_left,
                clean_right_boundary=clean_right,
                rolling_tag=_rolling_head(segment),
                strong_digest=_strong_digest(segment, hmac_key),
                left_ctx_digest=_strong_digest(left_ctx, hmac_key),
                right_ctx_digest=_strong_digest(right_ctx, hmac_key),
            )
        )
    return tuple(chunks)


@dataclass(frozen=True)
class WindowEvidenceKey:
    """Identity key for cached detection evidence.

    Includes rule version, normalization version, chunker version, source
    category, rule scope, strong content digest, length, and context digests.
    """

    rule_version: str
    norm_version: str
    chunker_version: str
    source_category: str
    rule_scope: str
    content_digest: bytes
    content_length: int
    left_ctx_digest: bytes
    right_ctx_digest: bytes


@dataclass(frozen=True)
class WindowEvidence:
    """Cached detection evidence for a single chunk (never an allow decision)."""

    key: WindowEvidenceKey
    rolling_tag: str
    completed: bool
    # Deduplicated (category, rule_id, score) tuples emitted by covered rules.
    evidence: tuple[tuple[str, str, float], ...]
    # Syntax witnesses present in this chunk (for skipping absent global rules).
    witnesses: frozenset[str]
    # Whether this chunk contains any encoding/escape/normalized transform trigger.
    has_transforms: bool
    # Rule families covered by this evidence entry.
    covered_families: frozenset[str]
    # True if a candidate pattern or transform touched a non-newline boundary.
    boundary_touched: bool = False
    # Additive code-layer statistics for exact full-text equivalence without rescanning.
    code_signal_mask: int = 0
    code_symbol_count: int = 0
    nonempty_lines: int = 0


class WindowEvidenceCache:
    """Thread-safe LRU cache of chunk-level detection evidence with optional rolling tag checks."""

    def __init__(
        self,
        *,
        max_entries: int = 32_768,
        hmac_key: bytes | None = None,
    ):
        if max_entries < 64:
            raise ValueError("max_entries must be >= 64")
        self.max_entries = max_entries
        self._hmac_key = bytes(hmac_key) if hmac_key is not None else None
        self._entries: OrderedDict[WindowEvidenceKey, WindowEvidence] = OrderedDict()
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0

    @property
    def keyed(self) -> bool:
        return self._hmac_key is not None

    @property
    def hmac_key(self) -> bytes | None:
        return self._hmac_key

    def make_key(
        self,
        chunk: TextChunk,
        *,
        rule_version: str,
        norm_version: str,
        source_category: str,
        rule_scope: str,
        chunker_version: str = CHUNKER_VERSION,
    ) -> WindowEvidenceKey:
        return WindowEvidenceKey(
            rule_version=rule_version,
            norm_version=norm_version,
            chunker_version=chunker_version,
            source_category=source_category,
            rule_scope=rule_scope,
            content_digest=chunk.strong_digest,
            content_length=chunk.length,
            left_ctx_digest=chunk.left_ctx_digest,
            right_ctx_digest=chunk.right_ctx_digest,
        )

    def get(
        self,
        key: WindowEvidenceKey,
        *,
        rolling_tag: str | None = None,
    ) -> WindowEvidence | None:
        with self._lock:
            # The key already contains the strong digest and both context
            # digests. A rolling tag alone must never identify a window.
            entry = self._entries.get(key)
            if (entry is None or not entry.completed or entry.key != key
                    or (rolling_tag is not None and entry.rolling_tag != rolling_tag)):
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            return entry

    def put(self, evidence: WindowEvidence) -> None:
        if not evidence.completed:
            return
        with self._lock:
            key = evidence.key
            self._entries[key] = evidence
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def invalidate_version(
        self,
        *,
        rule_version: str | None = None,
        norm_version: str | None = None,
        rule_scope: str | None = None,
    ) -> int:
        """Remove entries matching the specified version/scope filter."""
        with self._lock:
            to_remove = [
                key
                for key in self._entries
                if (rule_version is None or key.rule_version == rule_version)
                and (norm_version is None or key.norm_version == norm_version)
                and (rule_scope is None or key.rule_scope == rule_scope)
            ]
            for key in to_remove:
                del self._entries[key]
            return len(to_remove)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
            }


def rolling_candidate_offsets(
    text: str,
    window_size: int,
    wanted_rolling: Iterable[str],
    *,
    deadline_check: Callable[[], None] | None = None,
) -> list[int]:
    """Find candidate offsets in ``text`` matching a set of 64-bit rolling hashes."""
    if window_size <= 0 or len(text) < window_size:
        return []
    candidates = {int(value, 16) for value in wanted_rolling}
    if not candidates:
        return []
    factor = pow(_BASE, window_size - 1, 1 << 64)
    value = int(_rolling(text[:window_size]), 16)
    offsets: list[int] = []
    for offset in range(len(text) - window_size + 1):
        if not (offset & 0x3FFF) and deadline_check is not None:
            deadline_check()
        if value in candidates:
            offsets.append(offset)
        end = offset + window_size
        if end < len(text):
            value = ((value - ord(text[offset]) * factor) * _BASE + ord(text[end])) & _MASK
    return offsets
