"""Offline lifecycle and integrity tests for the explicit model-free backend."""
from contextlib import closing
import hashlib
import json
import sqlite3

import pytest

from transpect_trace.protect import semantic_index as index
from transpect_trace.protect.semantic_index import LexicalAnalyzer, SemanticIndexStore
from transpect_trace.protect.semantic_registry import SemanticDocumentSpec
from transpect_trace.protect.semantic_verifier import extract_lexical_features, fact_terms


TEXT = "青岚项目的合同金额为三百万元。"


def _document(name="a", text=TEXT):
    return SemanticDocumentSpec(
        doc_id=name, version="v1", sensitivity="CONFIDENTIAL", scope=("claude_outbound",),
        path=f"{name}.txt", source_sha256=hashlib.sha256(text.encode()).hexdigest(),
    ), text


def _build(store, *docs, previous=None, analyzer=None):
    return store.build_from_documents(
        documents=docs or [_document()], registry_version="offline-1",
        embedder=analyzer or LexicalAnalyzer(), previous_snapshot_id=previous,
    )


def _modify(store, snapshot, sql, args=(), **fields):
    """Recompute the digest so integrity checks beyond SHA-256 are exercised."""
    db = store.snapshot_path(snapshot.snapshot_id)
    with closing(sqlite3.connect(db)) as conn:
        conn.execute(sql, args)
        conn.commit()
    data = dict(snapshot.__dict__, **fields, sqlite_sha256=hashlib.sha256(db.read_bytes()).hexdigest())
    for path in (store.snapshot_metadata_path(snapshot.snapshot_id), store.current_pointer_path()):
        path.write_text(json.dumps(data), encoding="utf-8")


class _Dense:
    backend = "offline"
    model_id = "tiny"
    model_version = "1"
    vector_dim = 2
    max_tokens = 512

    def warmup(self):
        pass

    def count_tokens(self, text):
        return len(text)

    def embed(self, texts):
        return [[3.0, 4.0] for _ in texts]


def test_lexical_snapshot_stores_only_empty_blob_and_searchable_terms(tmp_path, monkeypatch):
    analyzer = LexicalAnalyzer()
    assert not hasattr(analyzer, "embed")
    assert analyzer.count_tokens(TEXT) == len(index.estimate_token_units(TEXT))
    for name in ("pack_vector", "unpack_vector", "extract_chunk_features"):
        monkeypatch.setattr(index, name, lambda *a, **kw: pytest.fail("dense operation"))
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store, analyzer=analyzer)
    assert (snapshot.backend, snapshot.model_id, snapshot.model_version, snapshot.vector_dim,
            snapshot.max_model_tokens) == ("lexical", "lexical-zh", "1", 0, 512)
    assert store.verify_snapshot() == snapshot
    features = extract_lexical_features(TEXT, registered=True)
    hints = fact_terms(features)
    assert hints
    with closing(sqlite3.connect(store.snapshot_path(snapshot.snapshot_id))) as conn:
        blob_type, blob, data = conn.execute(
            "SELECT typeof(embedding_blob), embedding_blob, features_json FROM chunks"
        ).fetchone()
        assert blob_type == "blob" and blob == b""
        assert json.loads(data) == features.to_dict()
        assert conn.execute("SELECT terms FROM chunks_fts").fetchone()[0] == (
            index.lexical_terms(TEXT) + " " + " ".join(hints)
        )
        for term in hints:
            assert conn.execute("SELECT doc_id FROM chunks_fts WHERE chunks_fts MATCH ?",
                                (term,)).fetchall() == [("a",)]


def test_incremental_reuse_update_and_removal_keep_old_pins_readable(tmp_path, monkeypatch):
    store = SemanticIndexStore(tmp_path)
    first = _build(store, _document(), _document("b", "日程安排"))
    calls = []

    def track(text, *, registered):
        calls.append(text)
        return extract_lexical_features(text, registered=registered)

    monkeypatch.setattr(index, "extract_lexical_features", track)
    second = _build(store, _document(), _document("b", "变更后的日程"), previous=first.snapshot_id)
    assert calls == ["变更后的日程"]
    with pytest.raises(ValueError, match="mismatch"):
        store.remove_documents(["b"], embedder=_Dense())
    assert store.verify_snapshot() == second
    remaining = store.remove_documents(["b"], embedder=LexicalAnalyzer())
    assert remaining.document_count == remaining.chunk_count == 1
    empty = store.remove_documents(["a"])
    assert empty.document_count == empty.chunk_count == empty.vector_dim == 0
    for snapshot in (first, second, remaining, empty):
        assert store.verify_snapshot(snapshot.snapshot_id) == snapshot


def test_backend_changes_rebuild_instead_of_reusing_chunks(tmp_path):
    store = SemanticIndexStore(tmp_path)
    first = _build(store)
    dense = _build(store, analyzer=_Dense(), previous=first.snapshot_id)
    assert dense.vector_dim == 2
    with closing(sqlite3.connect(store.snapshot_path(dense.snapshot_id))) as conn:
        assert conn.execute("SELECT terms FROM chunks_fts").fetchone()[0] == index.lexical_terms(TEXT)
        blob = conn.execute("SELECT embedding_blob FROM chunks").fetchone()[0]
        assert index.unpack_vector(blob, 2) == pytest.approx((0.6, 0.8))
    third = _build(store, previous=dense.snapshot_id)
    assert store.verify_snapshot() == third and third.vector_dim == 0
    with pytest.raises(ValueError, match="dimension"):
        index.unpack_vector(b"", 0)


@pytest.mark.parametrize("fields", [
    {"vector_dim": 0}, {"vector_dim": False}, {"model_id": "lexical-zh"},
    {"backend": "lexical"},
    {"backend": "lexical", "model_id": "lexical-zh", "vector_dim": 0},
])
def test_zero_dimensions_and_reserved_identity_rejected_for_other_backends(tmp_path, fields):
    store = SemanticIndexStore(tmp_path)
    fake = _Dense()
    vars(fake).update(fields)
    with pytest.raises(ValueError):
        _build(store, analyzer=fake)
    assert store.read_current_pointer() is None


@pytest.mark.parametrize("field,value", [
    ("backend", "offline"), ("model_id", "other"), ("model_version", "2"),
    ("vector_dim", 2), ("max_model_tokens", 256),
])
def test_zero_vectors_require_exact_snapshot_identity(tmp_path, field, value):
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store)
    _modify(store, snapshot, "UPDATE index_meta SET value=? WHERE key=?",
            (str(value), field), **{field: value})
    with pytest.raises(ValueError, match="identity"):
        store.verify_snapshot()


@pytest.mark.parametrize("sql", [
    "UPDATE chunks SET embedding_blob=X'00'",
    "UPDATE chunks SET embedding_blob=''",
    "UPDATE chunks_fts SET terms='missing relation terms'",
])
def test_corrupt_lexical_snapshots_cannot_be_reused_or_republished(tmp_path, sql):
    store = SemanticIndexStore(tmp_path)
    snapshot = _build(store)
    _modify(store, snapshot, sql)
    with pytest.raises(ValueError):
        store.verify_snapshot()
    with pytest.raises(ValueError):
        _build(store, previous=snapshot.snapshot_id)
    with pytest.raises(ValueError):
        store.remove_documents(["a"])
    assert store.read_current_pointer()["snapshot_id"] == snapshot.snapshot_id
