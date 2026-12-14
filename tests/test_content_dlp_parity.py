"""Guard the different view contracts and the single code score boundary."""

import pytest

from transpect_trace.protect.content_dlp import (
    ContentDLPEngine, _normalized_form, _normalized_form_always,
)
from transpect_trace.protect.window_cache import WindowEvidenceCache


@pytest.mark.parametrize("raw,normalized", [
    ("", ""), ("plain", "plain"), ("日程", "日程"), ("''", ""),
    ("\u200b", ""), ("Ａ\u200bＢ", "AB"), ('a\\"b', "ab"), ("ab^cd", "abcd"),
])
def test_optional_normalization_retains_empty_transformed_views(raw, normalized):
    assert _normalized_form_always(raw) == normalized
    assert _normalized_form(raw) == (None if raw == normalized else normalized)


@pytest.mark.parametrize("symbols,score", [(299, 0.0), (300, 0.0), (301, 0.60)])
def test_code_density_threshold_on_uncached_and_cached_paths(symbols, score):
    # Two distinct code signals, no terminal semicolon. 300 / 10,000 is
    # exactly the threshold and must not trigger the strictly greater rule.
    prefix = "def item\n#include notes\n" + ";" * symbols + " tail\n"
    text = prefix + ("routine item\n" * 800)[:10_000 - len(prefix)]
    expected = ContentDLPEngine().inspect_text(text)
    assert expected.category_scores.get("SOURCE_CODE", 0.0) == score
    cached = ContentDLPEngine(window_cache=WindowEvidenceCache(), window_target_chars=4096)
    for warm in (False, True):
        timings = {}
        assert cached.inspect_text(text, timings=timings) == expected
        assert timings["window_fast_path"] is True
        if warm:
            assert timings["window_cache_misses"] == 0
