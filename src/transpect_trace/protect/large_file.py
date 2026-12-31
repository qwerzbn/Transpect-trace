"""Bounded inspection of a complete, immutable UTF-8 TXT or JSONL attachment."""
from __future__ import annotations

import json
from pathlib import PurePath
import time
from typing import Iterator

from . import text_extract
from .content_dlp import DLPVerdict, _Finding
from .file_extract import UninspectableFile


_TEXT_CONTEXT = 8192
_MAX_RECORD_BYTES = 1024 * 1024
_MAX_SIGNAL_SETS = 16384


def _invalid_number(value):
    raise ValueError("non-JSON number")


def _validate_record(record: str) -> None:
    if len(record.encode("utf-8")) > _MAX_RECORD_BYTES:
        raise UninspectableFile("JSONL record size limit")
    try:
        # Validate records individually. Scan their *original* text, including
        # duplicate keys, escaping and whitespace, never a reserialized dict.
        json.loads(record, parse_constant=_invalid_number)
    except (ValueError, RecursionError):
        raise UninspectableFile("invalid JSONL record") from None


def _batches(data: bytes, json_lines: bool, deadline: float) -> Iterator[tuple[str, int]]:
    """Keep JSONL records intact and avoid splitting short TXT headings."""
    pending = ""
    for part in text_extract.iter_utf8_chunks(data, deadline=deadline):
        joined = pending + part
        if not json_lines:
            # A temporary end of input could turn the prefix of an ordinary
            # line into a standalone classification. Retain at most 127 chars.
            end = max(joined.rfind("\n", -128), joined.rfind("\r", -128)) + 1
            pending = joined[end:] if end else ""
            yield joined[:end] if end else joined, 0
            continue
        end = joined.rfind("\n") + 1
        pending = joined[end:]
        if len(pending.encode("utf-8")) > _MAX_RECORD_BYTES + 1:
            raise UninspectableFile("JSONL record size limit")
        if not end:
            continue
        batch = joined[:end]
        start = count = 0
        while start < end:
            if not count % 128 and time.monotonic() >= deadline:
                raise TimeoutError("JSONL inspection deadline")
            stop = batch.index("\n", start)
            _validate_record(batch[start:stop].removesuffix("\r"))
            start = stop + 1
            count += 1
        yield batch, count
    if pending:
        if json_lines:
            _validate_record(pending)
        yield pending, int(json_lines)


def _txt_overlap(view: str) -> tuple[str, bool]:
    """Keep the full lookback and, when possible, start at a real line boundary."""
    start = len(view) - _TEXT_CONTEXT
    if start <= 0:
        return view, False
    # Cutting after a negation can turn ordinary text into a new instruction.
    # Extend backwards by at most one more window, even on a multi-MiB line.
    floor = max(0, start - _TEXT_CONTEXT)
    boundary = max(view.rfind("\n", floor, start), view.rfind("\r", floor, start))
    offset = max(floor, boundary + 1)
    return view[offset:], offset > 0 and view[offset - 1] not in "\r\n"


class _Evidence:
    """Keep maxima and distinct same-record evidence, not all rows of the input.

    Policy can filter rule IDs after inspection. Two independent rows with
    identical rule/weight sets always score alike under that filtering. Never
    merge unrelated records just because their local indices were equal.
    """

    def __init__(self):
        self.weights = {}
        self.groups = set()

    def add(self, verdict: DLPVerdict) -> None:
        for category, rule, weight in verdict.evidence:
            key = category, rule
            self.weights[key] = max(weight, self.weights.get(key, 0.0))
        records = {}
        for signal in verdict.record_signals:
            if signal.category == "PII":
                records.setdefault(signal.record, set()).add((signal.rule_id, signal.score))
        for signals in records.values():
            self.groups.add(tuple(sorted(signals)))
            if len(self.groups) > _MAX_SIGNAL_SETS:
                raise UninspectableFile("file evidence limit")

    def finish(self) -> DLPVerdict:
        signals = [_Finding(category, rule, weight) for (category, rule), weight in self.weights.items()]
        for index, group in enumerate(sorted(self.groups)):
            signals.extend(_Finding("PII", rule, score, record=(0, index)) for rule, score in group)
        return DLPVerdict.from_findings(signals)


def inspect_large_text(engine, name: str, data: bytes, *, deadline: float, source_category: str,
                       timings: dict | None, semantic_snapshot_id: str | None) -> DLPVerdict:
    json_lines = PurePath(name).suffix.casefold() == ".jsonl"
    aggregate = _Evidence()
    first_match = None
    locations: list[str] = []
    tail = ""
    continued_line = False
    size = characters = batches = rows = 0
    started = time.perf_counter()
    scan_seconds = 0.0
    for part, count in _batches(data, json_lines, deadline):
        if time.monotonic() >= deadline:
            raise TimeoutError("file inspection deadline")
        # A JSON line is a complete record. For TXT, rescan boundary context
        # so tokens such as credentials split across two reads are visible.
        view = tail + part
        metrics = {}
        began = time.perf_counter()
        verdict = engine.inspect_text(view, deadline=deadline, source_category=source_category,
                                      timings=metrics, semantic_snapshot_id=semantic_snapshot_id,
                                      continued_line=continued_line)
        scan_seconds += time.perf_counter() - began
        if time.monotonic() >= deadline:
            raise TimeoutError("file inspection deadline")
        if verdict.inspection_failure:
            return verdict
        aggregate.add(verdict)
        if first_match is None and "match_offset" in metrics:
            first_match = dict(match_view=metrics["match_view"],
                               match_offset=characters - len(tail) + metrics["match_offset"])
        if verdict.decision == "BLOCK" and len(locations) < 16:
            if json_lines:
                line_start = rows + 1
                line_end = rows + count
                label = f"jsonl:lines={line_start}-{line_end}" if line_end > line_start else f"jsonl:line={line_start}"
            else:
                label = f"txt:chunk={batches + 1}"
            if label not in locations:
                locations.append(label)
        rows += count
        size += len(part.encode("utf-8"))
        characters += len(part)
        batches += 1
        if not json_lines:
            tail, continued_line = _txt_overlap(view)
    if not batches:
        raise UninspectableFile("empty or non-text content")
    result = aggregate.finish()
    if time.monotonic() >= deadline:
        raise TimeoutError("file inspection deadline")
    if timings is not None:
        extract_ms = round(max(0.0, (time.perf_counter() - started - scan_seconds) * 1000), 3)
        scan_ms = round(scan_seconds * 1000, 3)
        timings.update(
            detected_format="text",
            format_mismatch=0,
            extracted_utf8_bytes=size,
            chunks_scanned=batches,
            chunk_scan_ms=scan_ms,
            scan_ms=scan_ms,
            file_extract_ms=extract_ms,
            parse_ms=extract_ms if json_lines else 0.0,
            text_decode_ms=0.0 if json_lines else extract_ms,
        )
        if json_lines:
            timings["jsonl_records_scanned"] = rows
        if first_match is not None:
            timings.update(first_match)
        if locations and result.decision == "BLOCK":
            timings["match_locations"] = locations
    return result
