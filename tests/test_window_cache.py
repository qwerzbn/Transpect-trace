"""Phase 2 tests: window evidence cache, differential parity, boundary recheck, ContentIndex."""
from __future__ import annotations

import base64
from dataclasses import replace
import json
from pathlib import Path

import pytest

from transpect_trace.guard.policy import GuardRequest
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.content_dlp import ContentDLPEngine, NORM_VERSION, RULE_VERSION
from transpect_trace.protect.detection import ContentIndex
from transpect_trace.protect.window_cache import (
    WindowEvidence,
    WindowEvidenceCache,
    rolling_candidate_offsets,
    segment_text,
)


def _shared_prefix_evidence(cache, number):
    # Same prefix, same length, different strong digests.
    chunk, = segment_text("x" * 128 + f"{number:04d}", hmac_key=cache.hmac_key)
    key = cache.make_key(chunk, rule_version=RULE_VERSION, norm_version=NORM_VERSION,
                         source_category="user_prompt", rule_scope="base")
    return WindowEvidence(key=key, rolling_tag=chunk.rolling_tag, completed=True,
                          evidence=(), witnesses=frozenset(), has_transforms=False,
                          covered_families=frozenset())


def test_shared_prefix_strong_key_and_optional_rolling_tag():
    cache = WindowEvidenceCache(hmac_key=b"test" * 8)
    a, b = (_shared_prefix_evidence(cache, n) for n in range(2))
    assert a.rolling_tag == b.rolling_tag and a.key.content_digest != b.key.content_digest
    cache.put(a)
    assert cache.get(b.key, rolling_tag=b.rolling_tag) is None
    assert cache.get(replace(a.key, left_ctx_digest=b"changed"), rolling_tag=a.rolling_tag) is None
    cache.put(b)
    assert cache.get(b.key, rolling_tag=a.rolling_tag) is b
    assert cache.get(a.key) is a
    updated = replace(a, rolling_tag="different")
    cache.put(updated)
    cache.put(replace(a, completed=False))
    assert cache.get(a.key, rolling_tag=a.rolling_tag) is None
    assert cache.get(a.key, rolling_tag=updated.rolling_tag) is updated
    assert cache.stats() == {"entries": 2, "hits": 3, "misses": 3}


def test_rolling_mismatch_does_not_promote_an_entry_or_invalidate_its_peers():
    cache = WindowEvidenceCache(max_entries=64)
    rows = [_shared_prefix_evidence(cache, i) for i in range(65)]
    for row in rows[:64]:
        cache.put(row)
    assert cache.get(rows[0].key, rolling_tag="wrong") is None
    cache.put(rows[-1])
    assert cache.get(rows[0].key) is None
    assert cache.get(rows[1].key, rolling_tag=rows[0].rolling_tag) is rows[1]
    assert cache.invalidate_version(rule_scope="other") == 0
    assert cache.invalidate_version(rule_version=RULE_VERSION) == 64
    cache.put(rows[0])
    cache.clear()
    assert cache.stats() == {"entries": 0, "hits": 1, "misses": 2}


def _large_benign_paragraphs(count: int = 120) -> list[str]:
    return [
        (
            f"Paragraph {i:04d}: Service worker pool completed routine health check "
            f"with latency 12.4 ms on shard {i % 8}. Configuration parameters remain "
            f"within normal bounds and all replicas reported healthy status.\n\n"
        )
        for i in range(count)
    ]


def _assert_parity(text: str, cache: WindowEvidenceCache, *, source_category: str = "tool_output") -> dict:
    full_engine = ContentDLPEngine(window_cache=None)
    cached_engine = ContentDLPEngine(window_cache=cache, window_target_chars=4096)
    expected = full_engine.inspect_text(text, source_category=source_category)
    timings: dict[str, float | int | str] = {}
    actual = cached_engine.inspect_text(text, source_category=source_category, timings=timings)
    assert actual.decision == expected.decision
    assert actual.rule_ids == expected.rule_ids
    assert actual.categories == expected.categories
    assert actual.category_scores == expected.category_scores
    assert actual.evidence == expected.evidence
    return timings


def test_differential_parity_across_edits_and_cache_reuse():
    cache = WindowEvidenceCache(hmac_key=b"k" * 32)
    paras = _large_benign_paragraphs(120)  # ~24 KiB -> 6 chunks at 4 KiB target
    base = "".join(paras)

    t1 = _assert_parity(base, cache)
    assert t1["window_fast_path"] is True
    assert t1["window_cache_misses"] >= 4
    assert t1["window_cache_hits"] == 0

    # Exact repeat -> 100% chunk cache hit.
    t2 = _assert_parity(base, cache)
    assert t2["window_fast_path"] is True
    assert t2["window_cache_hits"] == t1["window_cache_misses"]
    assert t2["window_cache_misses"] == 0

    # Tail append -> prefix chunks hit cache, only changed tail misses.
    appended = base + "Final appended line with benign diagnostics.\n\n"
    t3 = _assert_parity(appended, cache)
    assert t3["window_fast_path"] is True
    assert t3["window_cache_hits"] >= 3
    assert t3["window_cache_misses"] >= 1

    # Middle edit -> untouched head/tail chunks still reuse cache, parity preserved.
    edited_paras = list(paras)
    edited_paras[60] = "Edited middle paragraph with updated latency 18.2 ms.\n\n"
    t4 = _assert_parity("".join(edited_paras), cache)
    assert t4["window_fast_path"] is True
    assert t4["window_cache_hits"] >= 2

    # Head insert (allowed lower hit rate in v1, must preserve 100% parity).
    head_inserted = "Inserted header line at the very beginning.\n\n" + base
    _assert_parity(head_inserted, cache)


def test_boundary_context_changes_trigger_recheck_without_false_negatives():
    cache = WindowEvidenceCache(hmac_key=b"b" * 32)
    paras = _large_benign_paragraphs(80)
    # Place an opaque high-entropy value at the start of paragraph 40.
    secret_val = "Zx9Qp2Lm7Vk4Tn8Ws3Yr6Bf1Hj5Cd0"
    paras[40] = f"{secret_val}\nRoutine line follows.\n\n"
    base = "".join(paras)

    # First scan warms chunk cache: uncorroborated token is ENTROPY_TOKEN (advisory).
    _assert_parity(base, cache)

    # Prepend `password=` right before the unchanged paragraph 40 -> MUST detect ASSIGNED_SECRET / context!
    with_password = list(paras)
    with_password[39] = with_password[39].rstrip("\n") + "\npassword="
    _assert_parity("".join(with_password), cache)

    # Prepend `api_key:\n` right before the unchanged paragraph 40 -> left halo digest changes -> rechecks!
    with_label = list(paras)
    with_label[39] = with_label[39].rstrip("\n") + "\napi_key:\n"
    _assert_parity("".join(with_label), cache)

    # Confirm the engine actually caught ENTROPY_TOKEN_CONTEXT on with_label.
    verdict = ContentDLPEngine(window_cache=cache, window_target_chars=4096).inspect_text(
        "".join(with_label)
    )
    assert "ENTROPY_TOKEN_CONTEXT" in verdict.rule_ids


@pytest.mark.parametrize(
    "payload_snippet,expected_rule",
    [
        ("AKIAIOSFODNN7REALKEY", "AWS_ACCESS_KEY"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAn\n-----END RSA PRIVATE KEY-----", "PRIVATE_KEY"),
        (
            base64.b64encode(b"password=SuperSecretValue12345678").decode("ascii"),
            "ASSIGNED_SECRET_DECODED",
        ),
        (
            'const partA = "ghp_1234567890abcdefghij";\nconst partB = "klmnopqrstuvwxyz123456";\nconst out = partA + partB;',
            "GITHUB_TOKEN_SPLIT",
        ),
        ("db_url=postgres://admin:S3cr3tPass99@db.internal:5432/prod", "URL_PASSWORD"),
    ],
)
def test_differential_parity_with_secrets_and_encodings(payload_snippet: str, expected_rule: str):
    cache = WindowEvidenceCache(hmac_key=b"s" * 32)
    paras = _large_benign_paragraphs(90)
    # Warm cache on clean text first.
    _assert_parity("".join(paras), cache)

    # Inject secret in the middle of the large text and verify parity + detection.
    dirty = list(paras)
    dirty[45] = f"Note: {payload_snippet}\n\n"
    dirty_text = "".join(dirty)
    _assert_parity(dirty_text, cache)
    verdict = ContentDLPEngine(window_cache=cache, window_target_chars=4096).inspect_text(dirty_text)
    assert expected_rule in verdict.rule_ids
    assert verdict.decision == "BLOCK"


def test_single_oversized_line_falls_back_safely_without_missing_boundary_secret():
    cache = WindowEvidenceCache()
    # One 12 KiB single line with no newlines and a secret sitting right across the 4 KiB cut.
    secret = "AKIA9876543210ABCDEF"
    line = ("a" * 4088) + " " + secret + " " + ("b" * 8000)
    timings = _assert_parity(line, cache)
    assert timings["window_fast_path"] is False
    verdict = ContentDLPEngine(window_cache=cache, window_target_chars=4096).inspect_text(line)
    assert "AWS_ACCESS_KEY" in verdict.rule_ids


@pytest.mark.parametrize("boundary_signal", ["if", "for", "while", "trailing_whitespace"])
def test_default_window_cache_preserves_cross_line_code_signals(boundary_signal: str):
    # Each case supplies exactly four full-text code signals. Missing the one
    # spanning a chunk boundary would incorrectly turn the verdict into ALLOW.
    if boundary_signal == "trailing_whitespace":
        text = "def f -> #include\n" + "a " * 16300 + ";\n" + "\n" * 800
    else:
        text = (
            "def f -> #include " + "a " * 16300 + boundary_signal + "\n"
            + "(" + "z " * 200 + "end\n"
        )
    expected = ContentDLPEngine().inspect_text(text)
    assert expected.decision == "BLOCK"
    assert expected.rule_ids == ("CODE_STRUCTURE",)
    cached = ContentDLPEngine(window_cache=WindowEvidenceCache())
    for warm in (False, True):
        timings: dict = {}
        actual = cached.inspect_text(text, timings=timings)
        assert actual == expected
        assert timings["window_fast_path"] is True
        if warm:
            assert timings["window_cache_hits"] >= 2
            assert timings["window_cache_misses"] == 0


def test_window_cache_version_and_source_isolation_and_rolling_helper():
    cache = WindowEvidenceCache(hmac_key=b"v" * 32)
    text = "".join(_large_benign_paragraphs(60))
    chunks = segment_text(text, target_chars=4096, hmac_key=cache.hmac_key)
    assert len(chunks) >= 2

    engine = ContentDLPEngine(window_cache=cache, window_target_chars=4096)
    t_user: dict = {}
    engine.inspect_text(text, source_category="user_prompt", timings=t_user)
    assert t_user["window_cache_misses"] == len(chunks)

    # Different source_category must NOT reuse user_prompt cache entries.
    t_tool: dict = {}
    engine.inspect_text(text, source_category="tool_output", timings=t_tool)
    assert t_tool["window_cache_hits"] == 0
    assert t_tool["window_cache_misses"] == len(chunks)

    # Invalidating RULE_VERSION clears cached entries.
    removed = cache.invalidate_version(rule_version=RULE_VERSION, norm_version=NORM_VERSION)
    assert removed >= len(chunks) * 2
    assert cache.stats()["entries"] == 0

    # Rolling candidate offset finder locates exact substring offsets.
    needle = "shard 3. Configuration"
    from transpect_trace.protect.detection import _rolling
    offsets = rolling_candidate_offsets(text, len(needle), [_rolling(needle)])
    assert offsets and all(text[o:o + len(needle)] == needle for o in offsets)


def test_claude_engine_loads_explicit_content_index_and_reblocks_new_user_submission(tmp_path: Path):
    secret_code = (
        "def internal_settlement_engine(ledger_id, treasury_key):\n"
        "    return sign_settlement_batch(ledger_id, treasury_key, quorum=3)\n"
    )
    index = ContentIndex.register(
        "corp-code/1",
        [("settlement-core", secret_code, "CONFIDENTIAL", ["source_code"])],
        chunk_size=48,
    )
    index_path = tmp_path / "content-index.json"
    index_path.write_text(index.model_dump_json(), encoding="utf-8")

    engine = create_claude_engine(tmp_path / "run", content_index_file=index_path)

    def req(messages: list[dict], req_id: str) -> GuardRequest:
        return GuardRequest.model_validate({
            "schema": "transpect.guard.request/1.0",
            "request_id": req_id,
            "guard_session_id": "claude-sess-1",
            "pid": 4242,
            "tid": 1,
            "kind": "model.request",
            "protocol": "http",
            "destination": "api.anthropic.com",
            "completeness": "complete",
            "payload_utf8": json.dumps({"model": "claude-sonnet-4-5", "messages": messages}),
        })

    # Turn 1: registered source snippet submitted as user prompt -> BLOCK.
    turn1 = engine.collector.collect(
        req([{"role": "user", "content": [{"type": "text", "text": secret_code}]}], "r1")
    )
    assert turn1.action == "BLOCK"
    assert any(
        "CONTENT_INDEX:settlement-core" in r["matched_rule_ids"]
        for r in turn1.records
        if r["category"] == "user_prompt"
    )

    # Turn 2: same secret re-submitted at a NEW user message position MUST STILL BLOCK
    # (never misclassified as already-handled history even if window evidence is cached).
    turn2 = engine.collector.collect(
        req(
            [
                {"role": "user", "content": [{"type": "text", "text": "Benign opening turn."}]},
                {"role": "assistant", "content": [{"type": "text", "text": "Sure."}]},
                {"role": "user", "content": [{"type": "text", "text": secret_code}]},
            ],
            "r2",
        )
    )
    assert turn2.action == "BLOCK"
    assert turn2.redacted_payload is None
