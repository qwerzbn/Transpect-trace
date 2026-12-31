from datetime import datetime, timedelta, timezone
import json
import os

import pytest

from transpect_trace.protect.archive import (
    ArchiveIntegrityError,
    EncryptedRequestArchive,
    PlaintextRequestArchive,
)


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI archive")


def test_archive_encrypts_and_persists_before_receipt(tmp_path):
    payload = b"FAKE_SECRET_SENTINEL_9a1b2c3d"
    archive = EncryptedRequestArchive(tmp_path / "private")
    receipt = archive.save("model_request", payload)
    ciphertext = (archive.directory / f"{receipt.record_id}.enc").read_bytes()
    assert payload not in ciphertext
    assert receipt.body_sha256.encode("ascii") not in ciphertext
    assert receipt.saved_at.encode("ascii") not in ciphertext
    assert receipt.body_bytes == len(payload)
    reopened = EncryptedRequestArchive(archive.directory)
    restored_receipt, restored_payload = reopened.read(receipt.record_id)
    assert restored_receipt == receipt
    assert restored_payload == payload


def test_archive_tamper_and_expiration(tmp_path):
    archive = EncryptedRequestArchive(tmp_path / "private")
    receipt = archive.save("attachment", b"fake document")
    path = archive.directory / f"{receipt.record_id}.enc"
    frame = bytearray(path.read_bytes())
    frame[-1] ^= 1
    path.write_bytes(frame)
    with pytest.raises(Exception):
        archive.read(receipt.record_id)
    old = datetime.now(timezone.utc) - timedelta(days=8)
    os.utime(path, (old.timestamp(), old.timestamp()))
    for preview in (True, False):
        with pytest.raises(ArchiveIntegrityError) as blocked:
            archive.prune(dry_run=preview)
        assert blocked.value.invalid_records == 1
        assert path.read_bytes() == frame


def test_archive_rejects_invalid_or_empty_snapshot(tmp_path):
    archive = EncryptedRequestArchive(tmp_path / "private")
    with pytest.raises(ValueError):
        archive.save("model_request", b"")
    with pytest.raises(ValueError):
        archive.save("attachment", b"")
    with pytest.raises(ValueError):
        archive.save("tool_command", b"")
    with pytest.raises(ValueError):
        archive.save("other", b"content")


def test_expired_encrypted_record_cannot_authorize_a_reference(tmp_path):
    archive = EncryptedRequestArchive(tmp_path / "private")
    old = datetime.now(timezone.utc) - timedelta(days=8)
    receipt = archive.save("attachment", b"old synthetic file", now=old)
    with pytest.raises(ValueError, match="expired"):
        archive.read(receipt.record_id)
    # The encrypted record's authenticated timestamp governs retention even
    # when filesystem mtime was refreshed after creation.
    assert archive.prune() == 1
    assert (archive.directory / f"{receipt.record_id}.enc").exists()
    assert archive.prune(dry_run=False) == 1
    assert not (archive.directory / f"{receipt.record_id}.enc").exists()


def test_prune_dry_run_and_authenticated_timestamp_govern_retention(tmp_path):
    archive = EncryptedRequestArchive(tmp_path / "private")
    old = datetime.now(timezone.utc) - timedelta(days=8)
    expired = archive.save("model_request", b"old synthetic request", now=old)
    recent = archive.save("model_request", b"recent synthetic request")
    recent_path = archive.directory / f"{recent.record_id}.enc"
    os.utime(recent_path, (old.timestamp(), old.timestamp()))

    assert archive.prune(dry_run=True) == 1
    assert (archive.directory / f"{expired.record_id}.enc").exists()
    assert recent_path.exists()
    assert archive.prune(dry_run=False) == 1
    assert not (archive.directory / f"{expired.record_id}.enc").exists()
    assert recent_path.exists()
    assert archive.read(recent.record_id)[1] == b"recent synthetic request"


def test_prune_does_not_delete_unrecognized_enc_files(tmp_path):
    archive = EncryptedRequestArchive(tmp_path / "private")
    unrelated = archive.directory / "unrelated.enc"
    unrelated.write_bytes(b"not an archive record")
    old = datetime.now(timezone.utc) - timedelta(days=8)
    os.utime(unrelated, (old.timestamp(), old.timestamp()))

    with pytest.raises(ValueError, match="unexpected archive record filename"):
        archive.prune()
    assert unrelated.read_bytes() == b"not an archive record"


def test_plaintext_archive_stores_readable_files_and_validates_integrity(tmp_path):
    archive = PlaintextRequestArchive(tmp_path / "plain")
    body = json.dumps({"model": "fixture", "input": "你好明文记录"}, ensure_ascii=False).encode("utf-8")
    receipt = archive.save("model_request", body)
    payload_file = archive.directory / f"{receipt.record_id}.json"
    meta_file = archive.directory / f"{receipt.record_id}.meta.json"
    assert payload_file.read_bytes() == body
    assert "你好明文记录" in payload_file.read_text(encoding="utf-8")
    assert not (archive.directory / f"{receipt.record_id}.enc").exists()
    assert not (archive.directory / "archive-key.dpapi").exists()
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    assert meta["payload_file"] == payload_file.name
    reopened = PlaintextRequestArchive(archive.directory)
    assert reopened.read(receipt.record_id) == (receipt, body)

    att_receipt = archive.save("attachment", b"%PDF-1.4 sample", filename="report.pdf")
    att_file = archive.directory / f"{att_receipt.record_id}.pdf"
    assert att_file.read_bytes() == b"%PDF-1.4 sample"
    assert reopened.read(att_receipt.record_id) == (att_receipt, b"%PDF-1.4 sample")

    # Tampering breaks SHA-256 integrity check.
    payload_file.write_bytes(body + b" ")
    with pytest.raises(ValueError, match="mismatch"):
        reopened.read(receipt.record_id)


def test_resident_supervisors_default_to_project_artifacts_and_plaintext(tmp_path, monkeypatch):
    from transpect_trace.guard import claude_service, desktop_service
    from transpect_trace.guard.policy import GuardRequest
    from transpect_trace.protect.claude_policy import create_claude_engine
    from transpect_trace.protect.codex_hook_gate import GateConfig
    from transpect_trace.protect.native_collection import read_shared_request_item

    monkeypatch.setattr(desktop_service, "_kernel", lambda: object())
    codex_sup = desktop_service.Supervisor(log=lambda _: None)
    assert codex_sup.run_dir.parent == desktop_service.ARTIFACTS_DIR / "codex"
    codex_isolated = desktop_service.Supervisor(state_dir=tmp_path / "codex-state", log=lambda _: None)
    assert codex_isolated.run_dir.parent == tmp_path / "codex-state" / "runs"

    claude_sup = claude_service.ClaudeSupervisor(log=lambda _: None)
    assert claude_sup.run_dir.parent == claude_service.ARTIFACTS_DIR / "claude"
    claude_isolated = claude_service.ClaudeSupervisor(state_dir=tmp_path / "claude-state", log=lambda _: None)
    assert claude_isolated.run_dir.parent == tmp_path / "claude-state" / "runs"

    # End-to-end plaintext round-trip through desktop and claude engines.
    codex_run = tmp_path / "artifacts" / "codex" / "run1"
    codex_cfg = GateConfig(
        mode="enforce",
        archive_directory=codex_run / "archive",
        audit_file=codex_run / "audit.jsonl",
        registration_directory=None,
        collection_file=codex_run / "collection.jsonl",
        plaintext_archive=True,
    )
    codex_engine = desktop_service.create_desktop_engine(codex_cfg)
    payload = json.dumps({"model": "fixture", "input": [{"role": "user", "content": [{"type": "input_text", "text": "明文检查测试"}]}]}, ensure_ascii=False)
    req = GuardRequest.model_validate({
        "schema": "transpect.guard.request/1.0", "request_id": "r-plain-1",
        "guard_session_id": "s1", "pid": 1, "tid": 1, "kind": "model.request",
        "protocol": "http", "destination": None, "completeness": "complete",
        "payload_utf8": payload,
    })
    decision, _ = codex_engine.evaluate(req)
    assert decision.decision == "allow"
    json_files = [p for p in (codex_run / "archive").glob("*.json") if not p.name.endswith(".meta.json")]
    assert len(json_files) == 1
    assert "明文检查测试" in json_files[0].read_text(encoding="utf-8")
    rows = [json.loads(line) for line in (codex_run / "collection.jsonl").read_text(encoding="utf-8").splitlines()]
    item_row = next(r for r in rows if r["category"] == "user_prompt")
    archive, _ = codex_engine.gate._prepare()
    assert isinstance(archive, PlaintextRequestArchive)
    assert read_shared_request_item(archive, item_row) == "明文检查测试".encode("utf-8")

    claude_run = tmp_path / "artifacts" / "claude" / "run1"
    claude_engine = create_claude_engine(claude_run, plaintext_archive=True)
    claude_archive, _ = claude_engine.gate._prepare()
    assert isinstance(claude_archive, PlaintextRequestArchive)
