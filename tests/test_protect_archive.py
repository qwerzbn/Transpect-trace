from datetime import datetime, timedelta, timezone
import os

import pytest

from transpect_trace.protect.archive import ArchiveIntegrityError, EncryptedRequestArchive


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
