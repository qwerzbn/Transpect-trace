"""Differential tests for portable registration indexes. All input is synthetic."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import sys
import time
from types import SimpleNamespace

import pytest

from transpect_trace.guard.detection import normalize_registered_text
from transpect_trace.protect import detection
from transpect_trace.protect.content_dlp import ContentDLPEngine
from transpect_trace.protect.detection import ContentIndex

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
try:
    import bench_stage4_fingerprints as benchmark
finally:
    sys.path.pop(0)


def _row(label, text, *, size=128, legacy=False):
    index = ContentIndex.register("test", [(label, text, "CONFIDENTIAL", ["registered_text"])],
                                  chunk_size=size)
    row = index.model_dump(mode="json")["registrations"][0]
    if legacy:
        del row["rolling"], row["normalized_rolling"]
    return row


def _index(*rows):
    return ContentIndex.model_validate_json(json.dumps({"version": "shared-label", "registrations": rows}))


def _compare(index, text, expected=None):
    """Compare ordered identities and selected methods, including duplicate suppression."""
    reference = [(row.registration_id, method) for row, method in benchmark.reference_matches(
        index, text, deadline=time.monotonic() + 10)]
    actual = [(row.registration_id, method) for row, method in index.matches_with_methods(
        text, deadline=time.monotonic() + 10)]
    assert actual == reference
    assert len({label for label, _ in actual}) == len(actual)
    if expected is not None:
        assert actual == expected
    return actual


@pytest.mark.parametrize("offset", [0, 1, 4093, 16379])
def test_multibyte_windows_match_at_first_last_and_cross_boundary_positions(offset):
    phrase = "批次甲的季度安排包括月度复盘、文档整理与例会记录📄。" * 2
    index = _index(_row("short", phrase[:32]), _row("long", phrase), _row("missing", "a" * 128))
    _compare(index, "文" * offset + phrase, [("short", "exact"), ("long", "exact")])
    _compare(index, "文" * offset + phrase[:-1], [("short", "exact")])


@pytest.mark.parametrize("legacy", [False, True])
def test_normalization_is_per_registration_and_exact_wins_even_if_found_late(legacy):
    original = "\ufeff" + "部门会议纪要" * 5 + "\r\n" + "讨论项目进度" * 4
    normalized = normalize_registered_text(original)
    index = _index(_row("win", original, legacy=legacy), _row("unix", normalized),
                   _row("second-win", original))
    normal = "normalized_bom_crlf"
    _compare(index, original, [("win", "exact"), ("unix", normal), ("second-win", "exact")])
    _compare(index, normalized, [("win", normal), ("unix", "exact"), ("second-win", normal)])
    _compare(index, normalized + " | " + original,
             [("win", "exact"), ("unix", "exact"), ("second-win", "exact")])
    _compare(index, normalized.replace("\n", " "), [])


def test_only_a_leading_bom_is_removed_and_only_crlf_is_folded():
    phrase = "标题示例" * 6 + "\ufeff" + "发布日期" * 6
    index = _index(_row("bom", phrase))
    _compare(index, phrase, [("bom", "exact")])
    _compare(index, phrase.replace("\ufeff", ""), [])
    index = _index(_row("line", phrase.replace("\ufeff", "\n")))
    _compare(index, phrase.replace("\ufeff", "\r"), [])


def test_rolling_collision_requires_sha256_and_maps_all_correct_identities():
    # With base 257, adding one to the penultimate character and subtracting
    # 257 from the last one preserves the rolling tag. The actual bytes differ.
    left = "z" * 30 + "bX"
    right = "z" * 30 + "a" + chr(ord("X") + 257)
    assert detection._rolling(left) == detection._rolling(right)
    assert hashlib.sha256(left.encode()).digest() != hashlib.sha256(right.encode()).digest()
    _compare(_index(_row("one", left)), right, [])
    index = _index(_row("one", left), _row("two", right), _row("three", left))
    _compare(index, "prefix " + left, [("one", "exact"), ("three", "exact")])
    _compare(index, right, [("two", "exact")])
    _compare(index, right + left, [("one", "exact"), ("two", "exact"), ("three", "exact")])


def test_dense_overlapping_hits_emit_each_registration_once_in_declared_order():
    phrase = "乙" * 64
    labels = [f"row.{number}" for number in range(48, 0, -1)]
    index = _index(*(_row(label, phrase * 5, size=64) for label in labels))
    _compare(index, phrase * 64, [(label, "exact") for label in labels])
    assert [row.registration_id for row in index.matches(phrase * 64)] == labels


def test_changed_tail_does_not_rescan_the_whole_prefix(monkeypatch):
    phrase = "每月项目记录📋" * 8
    index = _index(_row("memo", phrase))
    prefix = "".join(f"第{i:05d}次例会\n" for i in range(8000))
    snapshot = index.model_dump_json()
    assert not list(index.matches(prefix + "初稿"))

    # Count character work, independent of CPU speed or CI machine load.
    scanned = 0

    def counted_ord(char):
        nonlocal scanned
        scanned += 1
        return ord(char)

    monkeypatch.setattr(detection, "ord", counted_ord, raising=False)
    assert [row.registration_id for row in index.matches(prefix + phrase)] == ["memo"]
    assert scanned < len(prefix) // 2
    assert index.model_dump_json() == snapshot
    assert index == ContentIndex.model_validate_json(snapshot)


def test_change_in_last_character_of_overlapping_window_is_detected():
    phrase = "会" * 31 + "📄"
    index = _index(_row("memo", phrase))
    prefix = "甲" * 8191
    suffix = "乙" * 16384
    _compare(index, prefix + phrase[:-1] + "错" + suffix, [])
    _compare(index, prefix + phrase + suffix, [("memo", "exact")])
    _compare(index, prefix + phrase[:-1] + "错" + suffix, [])


def test_later_duplicate_still_matches_when_first_copy_is_removed():
    phrase = "A" * 32
    index = _index(_row("memo", phrase), _row("absent", "B" * 32))
    suffix = "x" * 16384 + phrase + "y" * 16384
    _compare(index, phrase + suffix, [("memo", "exact")])
    _compare(index, "x" * len(phrase) + suffix, [("memo", "exact")])


def test_repeated_edits_preserve_normalized_and_legacy_matches():
    phrase = "甲" * 16 + "\r\n" + "乙" * 16
    normalized = normalize_registered_text(phrase)
    legacy = "旧" * 32
    index = _index(_row("win", phrase), _row("unix", normalized), _row("old", legacy, legacy=True))
    prefix = "\ufeff" + "会务记录\r\n" * 2000
    for tail in ("", legacy, "", legacy):
        _compare(index, prefix + normalized + tail,
                 [("win", "normalized_bom_crlf"), ("unix", "exact")] + ([("old", "exact")] if tail else []))
        _compare(index, prefix + phrase, [("win", "exact"), ("unix", "normalized_bom_crlf")])


@pytest.mark.parametrize("tail", [0, 1, 31, 32, 33, 63])
def test_short_tail_cutoff_is_preserved(tail):
    index = _index(_row("memo", "A" * 64 + "B" * tail, size=64))
    _compare(index, "B" * tail, [("memo", "exact")] if tail >= 32 else [])
    _compare(index, "A" * 64, [("memo", "exact")])


def test_registration_fingerprints_an_unchanged_normalized_view_once(monkeypatch):
    phrase = "甲" * 64 + "乙" * 32 + "丙" * 2
    tagged = []
    rolling = detection._rolling

    def record_chunk(chunk):
        tagged.append(chunk)
        return rolling(chunk)

    monkeypatch.setattr(detection, "_rolling", record_chunk)
    row = _row("memo", phrase, size=64)
    assert tagged == [phrase[:64], phrase[64:]]
    assert row["chunks"] == row["normalized_chunks"]
    assert row["rolling"] == row["normalized_rolling"]
    _compare(_index(row), phrase[64:], [("memo", "exact")])


@pytest.mark.parametrize("prefix", ["", "normalized_"])
def test_invalid_fingerprints_keep_their_validation_errors(prefix):
    row = _row("memo", "A" * 32)
    row[prefix + "chunks"]["32"] = ["bad"]
    with pytest.raises(ValueError, match="invalid " + prefix.replace("_", " ") + "fingerprint"):
        _index(row)
    row = _row("memo", "A" * 32)
    row[prefix + "rolling"]["32"].append("0" * 16)
    with pytest.raises(ValueError, match="invalid rolling fingerprint prefilter"):
        _index(row)


def test_mixed_legacy_and_modern_rows_sharing_a_length_return_all_ids():
    phrase = "daily meeting plan " * 3
    legacy = {"registration_id": "oldest",
              "chunks": {str(len(phrase)): [hashlib.sha256(phrase.encode()).hexdigest()]}}
    index = _index(_row("new", phrase), legacy, _row("unrelated", "q" * len(phrase)),
                   _row("old", phrase, legacy=True))
    _compare(index, phrase, [("new", "exact"), ("oldest", "exact"), ("old", "exact")])
    _compare(index, "q" * len(phrase), [("unrelated", "exact")])
    _compare(index, "abc", [])
    _compare(_index(), phrase, [])


def test_legacy_work_limit_is_not_bypassed_by_a_modern_row_of_the_same_length():
    index = _index(_row("legacy", "z" * 4096, size=4096, legacy=True),
                   _row("fast", "a" * 4096, size=4096))
    text = "q" * 8193
    with pytest.raises(ValueError, match="legacy fingerprint work budget"):
        list(index.matches(text))
    verdict = ContentDLPEngine(content_index=index).inspect_text(text)
    assert verdict.decision == "BLOCK" and verdict.inspection_failure


def test_too_many_distinct_lengths_cannot_be_silently_truncated():
    rows = [_row(f"item.{i}", "Q" * i) for i in range(32, 65)]
    with pytest.raises(ValueError):
        list(_index(*rows).matches("A" * 100))


@pytest.mark.parametrize("legacy", [True, False])
def test_expired_deadline_is_checked_even_after_warming_the_index(legacy):
    phrase = "approved internal planning notes " * 2
    index = _index(_row("memo", phrase, legacy=legacy))
    _compare(index, phrase, [("memo", "exact")])
    with pytest.raises((TimeoutError, ValueError), match="deadline"):
        list(index.matches_with_methods(phrase, deadline=time.monotonic() - 1))
    verdict = ContentDLPEngine(content_index=index).inspect_text(phrase, deadline=time.monotonic() - 1)
    assert verdict.decision == "BLOCK" and verdict.timed_out


def test_incomplete_scan_never_returns_an_empty_success(monkeypatch):
    index = _index(_row("late", "n" * 128))
    ticks = iter((0.0, 0.0))
    monkeypatch.setattr(detection, "time", SimpleNamespace(monotonic=lambda: next(ticks, 2.0)))
    with pytest.raises((ValueError, TimeoutError), match="deadline"):
        list(index.matches_with_methods("m" * 65_536, deadline=1.0))


def test_index_tables_do_not_cross_same_version_labels_or_persist_query_bytes():
    first, second = "first draft of meeting minutes " * 3, "second draft of meeting minutes " * 3
    a, b = _index(_row("memo", first)), _index(_row("memo", second))
    assert a.version == b.version
    snapshot = a.model_dump_json()
    assert a.cache_identity != b.cache_identity
    assert ContentIndex.model_validate_json(snapshot).cache_identity == a.cache_identity
    for index, hit, miss in ((a, first, second), (b, second, first), (a, first, second)):
        _compare(index, hit, [("memo", "exact")])
        _compare(index, miss, [])
    assert first not in snapshot and a.model_dump_json() == snapshot


@pytest.mark.parametrize("change", ["chunk", "order", "sensitivity", "version"])
def test_mutating_a_published_index_cannot_reuse_an_old_lookup_plan(change):
    phrase = "A synthetic memo for the weekly planning call."
    index = _index(_row("a", phrase), _row("b", "q" * 32))
    _compare(index, phrase, [("a", "exact")])
    if change == "chunk":
        index.registrations[0].chunks[len(phrase)][0] = "0" * 64
    elif change == "order":
        index.registrations.reverse()
    elif change == "sensitivity":
        index.registrations[0].sensitivity = "PUBLIC"
    else:
        index.version = "changed"
    with pytest.raises(ValueError, match="content index changed"):
        list(index.matches(phrase))
    verdict = ContentDLPEngine(content_index=index).inspect_text(phrase)
    assert verdict.decision == "BLOCK" and verdict.inspection_failure


@pytest.mark.parametrize("seed", range(24))
def test_random_portable_indexes_match_old_per_registration_scans(seed):
    rng = random.Random(seed)
    alphabet = "ABC abcdefghijklmnopq01234567项目档案季度备忘录🧾"
    rows, selected = [], []
    for i in range(7):
        size = rng.choice([32, 40, 64, 97, 128])
        value = "".join(rng.choices(alphabet, k=rng.randint(34, size * 2 + 32)))
        if i % 2 == 0:
            value = "\ufeff" + value[:17] + "\r\n" + value[17:]
        rows.append(_row(f"r.{i}", value, size=size, legacy=i % 3 == 0))
        if i == 0 or rng.randrange(3):
            selected.append(value if rng.randrange(2) else normalize_registered_text(value))
    rng.shuffle(selected)
    index = _index(*rows)
    assert _compare(index, "\n".join(selected))
    _compare(index, "x" * 500, [])


def test_benchmark_reports_load_first_and_repeat_separately(monkeypatch):
    # A tiny fixture checks the measurement contract without timing the large sweep in CI.
    assert len(benchmark._TEXT.encode("ascii")) == 51_200
    monkeypatch.setattr(benchmark, "_TEXT", "abc " * 48)
    monkeypatch.setattr(benchmark, "_COUNTS", (1,))
    report = benchmark.benchmark()
    case, = report["cases"]
    assert case["registrations"] == 1 and case["matches"] == 0
    assert len(case["samples_ms"]) == 3
    assert set(case["median_ms"]) == {
        "load_ms", "reference_first_ms", "reference_repeat_ms",
        "grouped_first_ms", "grouped_repeat_ms",
    }
    assert all(ms >= 0 for ms in case["median_ms"].values())
