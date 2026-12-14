"""Offline CPU benchmark for a JSON-loaded registration index, using synthetic text only."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
from statistics import median
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from transpect_trace.guard.detection import checked_text, normalize_registered_text
from transpect_trace.protect.detection import ContentIndex, _has_fingerprint


_DEADLINE_SECONDS = 12.0
_LENGTH = 128
_ROUNDS = 3
_COUNTS = (1, 10, 50, 100)
_SIZE = 50 * 1024
_NOTE = "regular everyday meeting notes for testing purposes only. "
_TEXT = (_NOTE * (_SIZE // len(_NOTE) + 1))[:_SIZE]


def reference_matches(index: ContentIndex, text: str, *, deadline: float):
    """Original per-registration lookup on the portable hash-only representation."""
    checked_text(text)
    lengths = {size for row in index.registrations for size in row.chunks}
    if len(lengths) > 32 or len(text) * max(1, len(lengths)) > 64 * 1024 * 1024:
        raise ValueError("fingerprint work budget exceeded")
    normalized = None
    for row in index.registrations:
        if time.monotonic() > deadline:
            raise ValueError("fingerprint deadline exceeded")
        if any(_has_fingerprint(text, size, wanted, row.rolling.get(size), deadline)
               for size, wanted in row.chunks.items()):
            yield row, "exact"
            continue
        if row.normalized_chunks:
            if normalized is None:
                normalized = normalize_registered_text(text)
            if normalized == text and row.normalized_chunks == row.chunks:
                continue
            if any(_has_fingerprint(normalized, size, wanted, row.normalized_rolling.get(size), deadline)
                   for size, wanted in row.normalized_chunks.items()):
                yield row, "normalized_bom_crlf"


def _serialized_index(count: int) -> str:
    items = [
        (f"fixture.{i}", f"registered {i:04d} ".ljust(_LENGTH, "Z"), "CONFIDENTIAL", ["registered_text"])
        for i in range(count)
    ]
    return ContentIndex.register("stage4/fixture", items, chunk_size=_LENGTH).model_dump_json()


def _scan_ms(scan, index, text):
    deadline = time.monotonic() + _DEADLINE_SECONDS
    start = time.perf_counter_ns()
    hits = list(scan(index, text, deadline=deadline))
    elapsed = (time.perf_counter_ns() - start) / 1e6
    if hits:
        raise AssertionError("the synthetic no-match workload unexpectedly matched")
    return elapsed


def _measure(count: int) -> dict:
    serialized = _serialized_index(count)
    samples = []
    scans = [("reference", reference_matches), ("grouped", ContentIndex.matches_with_methods)]
    for trial in range(_ROUNDS):
        # Both readers see the same portable document. The reference reader
        # consults only serialized fields, never grouped lookup state.
        started = time.perf_counter_ns()
        loaded = ContentIndex.model_validate_json(serialized)
        sample = {"load_ms": (time.perf_counter_ns() - started) / 1e6}
        if getattr(loaded, "_runtime_chunks", None):
            raise AssertionError("benchmark requires a portable index without plaintext snapshots")
        for label, scan in (scans if trial % 2 == 0 else reversed(scans)):
            sample[label + "_first_ms"] = _scan_ms(scan, loaded, _TEXT)
            sample[label + "_repeat_ms"] = _scan_ms(scan, loaded, _TEXT)
        samples.append(sample)
    medians = {key: round(median(row[key] for row in samples), 4) for key in samples[0]}
    return {
        "registrations": count,
        "index_bytes": len(serialized.encode("utf-8")),
        "matches": 0,
        "median_ms": medians,
        "samples_ms": [{key: round(value, 4) for key, value in row.items()} for row in samples],
    }


def benchmark() -> dict:
    return {
        "schema": "transpect.fingerprint-scan/1",
        "python": platform.python_version(),
        "scope": "synthetic index scan only",
        "text_bytes": len(_TEXT.encode("ascii")),
        "chunk_characters": _LENGTH,
        "rounds": _ROUNDS,
        "scan_deadline_seconds": _DEADLINE_SECONDS,
        "load_scope": "current JSON loader, shared by both readers in each round",
        "cases": [_measure(count) for count in _COUNTS],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional local JSON summary file")
    args = parser.parse_args()
    report = benchmark()
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps([{"registrations": row["registrations"], **row["median_ms"]}
                      for row in report["cases"]], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
