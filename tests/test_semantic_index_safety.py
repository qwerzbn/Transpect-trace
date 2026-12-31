"""Offline index integrity and exact coverage regressions; no model downloads."""
from __future__ import annotations

from array import array
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import time

import pytest

from transpect_trace.protect.semantic_index import (
    INDEX_SCHEMA_VERSION, SEMANTIC_CHUNKER_VERSION, SemanticIndexStore,
    chunk_semantic_text, l2_normalize, pack_vector, unpack_vector,
)
from transpect_trace.protect.semantic_registry import SemanticDocumentSpec


class _OfflineEmbedder:
    model_id = "offline-index-test"
    model_version = "artifact-sha-a"
    backend = "test-double"
    vector_dim = 3
    max_tokens = 64

    def __init__(self):
        self.calls = 0

    def warmup(self):
        pass

    def count_tokens(self, text):
        return len(text) + 2  # Includes two special tokens.

    def embed(self, texts, *, deadline=None):
        self.calls += 1
        return [[1.0, 2.0, 3.0] for _ in texts]


def _doc(name="alpha", text="Project Orion has a budget of $4800000 in 2026年Q3."):
    return SemanticDocumentSpec(
        doc_id=name, version="v1", sensitivity="CONFIDENTIAL",
        scope=("claude_outbound",), path=f"{name}.txt",
        source_sha256=hashlib.sha256(text.encode()).hexdigest(),
    ), text


def _build(store, embedder=None, docs=None, previous=None):
    return store.build_from_documents(
        documents=docs if docs is not None else [_doc()],
        registry_version="registry-a", embedder=embedder or _OfflineEmbedder(),
        chunk_tokens=48, overlap_tokens=8, previous_snapshot_id=previous,
    )


def _refresh_digest(store, snapshot_id):
    """Re-sign deliberate corruptions to exercise validation beyond SHA-256."""
    path = store.snapshot_metadata_path(snapshot_id)
    meta = json.loads(path.read_text(encoding="utf-8"))
    meta["sqlite_sha256"] = hashlib.sha256(store.snapshot_path(snapshot_id).read_bytes()).hexdigest()
    path.write_text(json.dumps(meta), encoding="utf-8")
    current = store.read_current_pointer()
    if current and current["snapshot_id"] == snapshot_id:
        store.current_pointer_path().write_text(json.dumps(meta), encoding="utf-8")


def _covered(chunks):
    return {i for chunk in chunks for i in range(chunk.char_start, chunk.char_end)}


@pytest.mark.parametrize("text", [
    "机密" * 80, "abcdef0123456789" * 10,
    "Καλημέρα café Привет e\u0301 🙂\t秘密\n\n끝까지 검사" * 8,
])
def test_real_token_shrink_covers_every_nonwhitespace_character(text):
    counter = lambda part: len(part) * 4 + 2
    chunks = chunk_semantic_text(text, chunk_tokens=16, overlap_tokens=4,
                                 max_model_tokens=16, token_counter=counter)
    assert chunks
    assert all(chunk.token_count == counter(chunk.text) <= 16 for chunk in chunks)
    assert {i for i, ch in enumerate(text) if not ch.isspace()} <= _covered(chunks)
    assert all(chunk.text == text[chunk.char_start:chunk.char_end] for chunk in chunks)


def test_single_estimated_unit_is_split_without_losing_suffix():
    text = "abcdefghij"
    chunks = chunk_semantic_text(text, chunk_tokens=10, overlap_tokens=3,
                                 max_model_tokens=10, token_counter=lambda s: 8 * len(s) + 2)
    assert _covered(chunks) == set(range(len(text)))
    assert all(len(c.text) == 1 and c.token_count == 10 for c in chunks)
    with pytest.raises(ValueError, match="single character"):
        chunk_semantic_text("x", chunk_tokens=4, overlap_tokens=0,
                            max_model_tokens=4, token_counter=lambda s: 5)


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, float("nan")])
def test_invalid_counter_results_fail_explicitly(bad):
    with pytest.raises(ValueError, match="token count"):
        chunk_semantic_text("secret", token_counter=lambda text: bad)


def test_chunk_deadline_and_integer_parameters_are_checked():
    with pytest.raises(TimeoutError):
        chunk_semantic_text("secret", deadline=time.monotonic() - 1)
    with pytest.raises(ValueError, match="integers"):
        chunk_semantic_text("x", chunk_tokens=True, overlap_tokens=0)


@pytest.mark.parametrize("vector", [[], [0, 0], [float("nan"), 1], [float("inf"), 0]])
def test_embedding_normalization_rejects_nonfinite_or_zero_vectors(vector):
    with pytest.raises(ValueError):
        l2_normalize(vector)
    with pytest.raises(ValueError):
        pack_vector(vector)


@pytest.mark.parametrize("vector", [[float("nan"), 1], [float("inf"), 0], [0, 0], [2, 0]])
def test_snapshot_vector_validation_rejects_invalid_unit_vectors(vector):
    with pytest.raises(ValueError):
        unpack_vector(array("f", vector).tobytes(), 2)


def test_vector_dimension_is_strict():
    blob = pack_vector([1, 2, 3])
    assert len(unpack_vector(blob, 3)) == 3
    for invalid in (True, 0, 4, 3.0):
        with pytest.raises(ValueError):
            unpack_vector(blob, invalid)


def test_old_snapshot_integrity_is_checked_after_pointer_advances(tmp_path):
    store = SemanticIndexStore(tmp_path)
    first = _build(store)
    second = _build(store, docs=[_doc("beta")])
    assert store.verify_snapshot(first.snapshot_id) == first
    with store.snapshot_path(first.snapshot_id).open("ab") as stream:
        stream.write(b"tampered")
    with pytest.raises(ValueError, match="SHA-256"):
        store.verify_snapshot(first.snapshot_id)
    with pytest.raises(ValueError, match="SHA-256"):
        _build(store, previous=first.snapshot_id)
    assert store.verify_snapshot() == second


def test_snapshot_sidecar_is_mandatory_and_pointer_metadata_must_match(tmp_path):
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store)
    pointer = store.read_current_pointer()
    pointer["model_version"] = "different"
    store.current_pointer_path().write_text(json.dumps(pointer), encoding="utf-8")
    with pytest.raises(ValueError, match="pointer differs"):
        store.verify_snapshot()
    store.current_pointer_path().write_text(json.dumps(snapshot.__dict__), encoding="utf-8")
    store.snapshot_metadata_path(snapshot.snapshot_id).unlink()
    with pytest.raises(ValueError, match="metadata missing"):
        store.verify_snapshot()


@pytest.mark.parametrize("sql", [
    "UPDATE chunks_fts SET chunk_id = 'nonexistent'",
    "UPDATE chunks_fts SET doc_id = 'unrelated'",
    "UPDATE documents SET chunk_count = chunk_count + 1",
    "UPDATE chunks SET token_count = 0",
    "UPDATE chunks SET char_end = char_start",
    "UPDATE chunks SET chunk_index = chunk_index + 1",
    "UPDATE index_meta SET value = 'different' WHERE key = 'model_version'",
    "UPDATE index_meta SET value = '7' WHERE key = 'vector_dim'",
    "UPDATE chunks SET features_json = '{}'",
])
def test_invalid_index_rows_fail_even_with_updated_digest(tmp_path, sql):
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store)
    with sqlite3.connect(store.snapshot_path(snapshot.snapshot_id)) as conn:
        conn.execute(sql)
    _refresh_digest(store, snapshot.snapshot_id)
    with pytest.raises(ValueError):
        store.verify_snapshot()


def test_fts_duplicate_and_missing_chunk_are_rejected_with_equal_total_count(tmp_path):
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store, docs=[_doc("alpha"), _doc("beta")])
    with sqlite3.connect(store.snapshot_path(snapshot.snapshot_id)) as conn:
        alpha = conn.execute("SELECT chunk_id, doc_id, terms FROM chunks_fts WHERE doc_id='alpha'").fetchone()
        conn.execute("DELETE FROM chunks_fts WHERE doc_id='beta'")
        conn.execute("INSERT INTO chunks_fts(chunk_id,doc_id,terms) VALUES(?,?,?)", alpha)
    _refresh_digest(store, snapshot.snapshot_id)
    with pytest.raises(ValueError, match="duplicate chunk"):
        store.verify_snapshot()


@pytest.mark.parametrize("field,value", [
    ("schema_version", "transpect.protect.semantic-index/1.0"),
    ("chunker_version", "para-token-window/1"),
    ("vector_dim", 0), ("vector_dim", True), ("max_model_tokens", 0),
])
def test_incompatible_snapshot_versions_and_parameters_require_rebuild(tmp_path, field, value):
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store)
    meta = dict(snapshot.__dict__, **{field: value})
    store.snapshot_metadata_path(snapshot.snapshot_id).write_text(json.dumps(meta), encoding="utf-8")
    store.current_pointer_path().write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(ValueError):
        store.verify_snapshot()
    assert INDEX_SCHEMA_VERSION.endswith("/2.0")
    assert SEMANTIC_CHUNKER_VERSION.endswith("/2")


def test_incremental_reuse_requires_exact_model_identity_and_retains_vectors(tmp_path):
    store = SemanticIndexStore(tmp_path)
    embedder = _OfflineEmbedder()
    first = _build(store, embedder)
    assert embedder.calls == 1
    second = _build(store, embedder, previous=first.snapshot_id)
    assert embedder.calls == 1
    with sqlite3.connect(store.snapshot_path(first.snapshot_id)) as left, sqlite3.connect(store.snapshot_path(second.snapshot_id)) as right:
        assert left.execute("SELECT * FROM chunks").fetchall() == right.execute("SELECT * FROM chunks").fetchall()
    embedder.model_version = "artifact-sha-b"
    third = _build(store, embedder, previous=second.snapshot_id)
    assert embedder.calls == 2
    assert store.verify_snapshot().model_version == third.model_version


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy", "current"])
def test_lexical_incremental_build_refreshes_only_stale_features(tmp_path, monkeypatch, legacy):
    from transpect_trace.protect import semantic_index

    store = SemanticIndexStore(tmp_path)
    analyzer = semantic_index.LexicalAnalyzer()
    keep = _doc("alpha", "云杉工坊本月入库三百箱。")
    first = _build(store, analyzer, [keep, _doc("beta")])
    if legacy:
        with sqlite3.connect(store.snapshot_path(first.snapshot_id)) as conn:
            conn.execute("PRAGMA user_version = 0")
        _refresh_digest(store, first.snapshot_id)

    # Deletions only copy surviving rows, so they must not mark old features current.
    reduced = store.remove_documents(["beta"])
    assert store.verify_snapshot(first.snapshot_id).document_count == 2
    calls = []
    extract = semantic_index.extract_lexical_features

    def track(text, *, registered):
        calls.append(text)
        return extract(text, registered=registered)

    monkeypatch.setattr(semantic_index, "extract_lexical_features", track)
    rebuilt = _build(store, analyzer, [keep], reduced.snapshot_id)
    assert calls == ([keep[1]] if legacy else [])
    calls.clear()
    _build(store, analyzer, [keep], rebuilt.snapshot_id)
    assert not calls


def test_incremental_reuse_updates_scope_and_sensitivity(tmp_path):
    store = SemanticIndexStore(tmp_path)
    embedder = _OfflineEmbedder()
    spec, text = _doc()
    first = _build(store, embedder, [(spec, text)])
    second = _build(store, embedder, [(replace(spec, scope=("restricted",), sensitivity="SECRET"), text)], first.snapshot_id)
    assert embedder.calls == 1
    with sqlite3.connect(store.snapshot_path(second.snapshot_id)) as conn:
        assert conn.execute("SELECT sensitivity, scope_json FROM documents").fetchone() == ("SECRET", '["restricted"]')


def test_delete_changes_version_and_fts_without_mutating_pinned_snapshot(tmp_path):
    store = SemanticIndexStore(tmp_path)
    old = _build(store, docs=[_doc("alpha"), _doc("beta")])
    new = store.remove_documents(["alpha"])
    assert new.registry_version != old.registry_version
    assert store.verify_snapshot(old.snapshot_id) == old
    assert store.verify_snapshot() == new
    with sqlite3.connect(store.snapshot_path(new.snapshot_id)) as conn:
        for table in ("documents", "chunks", "chunks_fts"):
            assert {row[0] for row in conn.execute(f"SELECT doc_id FROM {table}")} == {"beta"}
    with store.snapshot_path(new.snapshot_id).open("ab") as stream:
        stream.write(b"bad")
    with pytest.raises(ValueError, match="SHA-256"):
        store.remove_documents(["beta"])
    assert store.read_current_pointer()["snapshot_id"] == new.snapshot_id


def test_nonfinite_new_embedding_cannot_replace_healthy_snapshot(tmp_path):
    store = SemanticIndexStore(tmp_path)
    first = _build(store)
    embedder = _OfflineEmbedder()
    embedder.embed = lambda texts: [[1, float("nan"), 0] for _ in texts]
    with pytest.raises(ValueError, match="finite"):
        _build(store, embedder)
    assert store.verify_snapshot() == first
