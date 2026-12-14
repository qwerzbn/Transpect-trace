"""Offline archive maintenance checks. Every path and record is temporary."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prune_desktop_dlp_archives as cleanup  # noqa: E402
from transpect_trace.protect.archive import EncryptedRequestArchive  # noqa: E402


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI archive")
NOW = datetime(2026, 11, 5, 9, tzinfo=timezone.utc)
OWNER = "S-1-5-21-synthetic"
PAYLOAD = b"synthetic-archive-test-value"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(cleanup, "current_user_sid", lambda: OWNER)


def _scan(tmp_path, **options):
    return cleanup.inspect_or_prune(expected_sid=OWNER, resident="all", local_appdata=tmp_path,
                                    now=NOW, **options)


def _fixture(tmp_path, client="claude", *, active=False, run="20261012-095739"):
    base = tmp_path / "TranspectTrace" / cleanup.SERVICES[client]
    folder = base / "runs" / run
    archive = EncryptedRequestArchive(folder / "archive")
    state = {"schema": f"transpect.{base.name}.state/1.0", "run_dir": str(folder)}
    if not active:
        state["stopped_at"] = "2026-11-03T12:00:00"
    (base / "state.json").write_text(json.dumps(state), encoding="utf-8")
    return archive


def _record(archive, days=8):
    receipt = archive.save("model_request", PAYLOAD, now=NOW - timedelta(days=days))
    return archive.directory / f"{receipt.record_id}.enc"


def test_registered_runs_aggregate_metrics_and_preview(tmp_path):
    first = _fixture(tmp_path)
    second = _fixture(tmp_path, "codex")
    expired = _record(first, 7)
    current = _record(second, 6.99)
    os.utime(current, (0, 0))
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    report = _scan(tmp_path, max_bytes=1, min_free_bytes=10**18)
    assert report["status"] == "inspection_only" and report["removed_count"] == 0
    assert report["archive_directories"] == report["record_count_before"] == 2
    assert report["total_bytes_before"] == sum(p.stat().st_size for p in (expired, current))
    assert report["expired_bytes_at_preflight"] == expired.stat().st_size
    assert report["oldest_inactive_age_seconds"] == 7 * 86400
    assert report["max_bytes_exceeded"] and report["low_disk_space"]
    assert report["disk_free_bytes_before"] > 0 and report["failed_count"] == 0
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    rendered = json.dumps(report)
    for private in (str(tmp_path), OWNER, expired.stem, current.stem, PAYLOAD.decode()):
        assert private not in rendered
    result = _scan(tmp_path, prune=True, max_bytes=1)
    assert result["removed_count"] == 1 and result["removed_bytes"] == len(before[expired])
    assert not expired.exists() and current.read_bytes() == before[current]
    assert _scan(tmp_path, prune=True)["removed_count"] == 0


@pytest.mark.parametrize("activity", ["running", "pending", "missing_state"])
def test_active_run_and_unknown_exit_not_removed(tmp_path, activity):
    archive = _fixture(tmp_path, active=activity == "running")
    path = _record(archive)
    if activity == "pending":
        (archive.directory / ("." + "c" * 32 + ".tmp")).write_bytes(b"writing")
    elif activity == "missing_state":
        (archive.directory.parents[2] / "state.json").unlink()
    result = _scan(tmp_path, prune=True)
    assert result["active_archives"] == result["skipped_active_records"] == 1
    assert result["expired_count_at_preflight"] == result["removed_count"] == 0
    assert result["oldest_inactive_age_seconds"] is None and path.exists()


def test_only_active_generation_skipped(tmp_path):
    older = _record(_fixture(tmp_path))
    active = _record(_fixture(tmp_path, active=True, run="20261103-095000"))
    result = _scan(tmp_path, prune=True)
    assert result["active_archives"] == result["removed_count"] == 1
    assert not older.exists() and active.exists()


def test_missing_directories_and_key_are_not_created(tmp_path):
    assert _scan(tmp_path)["archive_directories"] == 0
    assert not (tmp_path / "TranspectTrace").exists()
    archive = _fixture(tmp_path)
    key = archive.directory / cleanup.KEY_NAME
    key.unlink()
    with pytest.raises(ValueError, match="DPAPI key"):
        _scan(tmp_path)
    with pytest.raises(FileNotFoundError):
        EncryptedRequestArchive(archive.directory, create=False)
    assert not key.exists()


@pytest.mark.parametrize("fault", ["corrupt", "hardlink", "malformed", "extra_file",
                                    "wrong_state", "future", "wrong_run", "missing_key"])
def test_bad_later_archive_prevents_any_deletion(tmp_path, fault):
    earlier = _record(_fixture(tmp_path))
    second = _fixture(tmp_path, "codex")
    later = _record(second, -1 if fault == "future" else 8)
    if fault == "corrupt":
        later.write_bytes(b"bad")
        os.utime(later, (0, 0))
    elif fault == "hardlink":
        (tmp_path / "linked.enc").hardlink_to(later)
    elif fault == "malformed":
        (second.directory.parents[2] / "state.json").write_text("[]")
    elif fault == "extra_file":
        (second.directory / "unexpected.enc").write_bytes(b"unrelated file")
    elif fault == "wrong_state":
        (second.directory.parents[2] / "state.json").write_text(json.dumps({
            "schema": "transpect.desktop-guard.state/1.0", "run_dir": str(tmp_path)
        }))
    elif fault == "wrong_run":
        _fixture(tmp_path, "codex", run="20261301-131813")
    elif fault == "missing_key":
        (second.directory / cleanup.KEY_NAME).unlink()
    with pytest.raises(ValueError):
        _scan(tmp_path, prune=True)
    assert earlier.exists() and later.exists()


def test_target_substitution_after_preflight_preserves_new_record(tmp_path, monkeypatch):
    archive = _fixture(tmp_path)
    expired = _record(archive)
    apply = cleanup._apply

    def replaced(plan, now, stats):
        expired.write_bytes(b"different")
        return apply(plan, now, stats)

    monkeypatch.setattr(cleanup, "_apply", replaced)
    report = _scan(tmp_path, prune=True)
    assert report["status"] == "failed" and report["failed_count"] == 1
    assert not report["removed_count"] and expired.read_bytes() == b"different"


@pytest.mark.parametrize("mutation", ["state", "key", "write"])
def test_rechecks_activity_and_identity_during_apply(tmp_path, monkeypatch, mutation):
    archive = _fixture(tmp_path)
    path = _record(archive)
    authenticate = EncryptedRequestArchive.authenticated_time
    calls = 0

    def changed(self, record_id):
        nonlocal calls
        saved_at = authenticate(self, record_id)
        calls += 1
        if calls == 2:  # Between authenticated recheck and deletion.
            if mutation == "state":
                state = archive.directory.parents[2] / "state.json"
                doc = json.loads(state.read_text())
                doc.pop("stopped_at")
                state.write_text(json.dumps(doc))
            elif mutation == "key":
                (archive.directory / cleanup.KEY_NAME).write_bytes(b"changed key")
            else:
                (archive.directory / ("." + "d" * 32 + ".tmp")).write_bytes(b"writing")
        return saved_at

    monkeypatch.setattr(EncryptedRequestArchive, "authenticated_time", changed)
    result = _scan(tmp_path, prune=True)
    assert result["status"] == "failed" and result["removed_count"] == 0
    assert path.exists()


def test_many_expirations_do_not_change_eligibility_of_survivors(tmp_path):
    archive = _fixture(tmp_path)
    expired = [_record(archive, age) for age in range(7, 17)]
    retained = _record(archive, 6)
    result = _scan(tmp_path, prune=True)
    assert result["status"] == "pruned" and result["removed_count"] == len(expired)
    assert retained.exists() and all(not path.exists() for path in expired)


def test_failed_delete_reports_no_sensitive_details(tmp_path, monkeypatch):
    archive = _fixture(tmp_path)
    expired = _record(archive)
    unlink = Path.unlink

    def locked(path, *args, **kwargs):
        if path == expired:
            raise PermissionError(str(expired))
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", locked)
    result = _scan(tmp_path, prune=True)
    assert result["failed_count"] == 1 and result["error_type"] == "PermissionError"
    assert expired.exists() and expired.stem not in json.dumps(result)


def test_strict_limits_apply_before_removal(tmp_path, monkeypatch):
    first = _record(_fixture(tmp_path))
    second = _record(_fixture(tmp_path, "codex"))
    monkeypatch.setattr(cleanup, "MAX_RECORDS", 1)
    with pytest.raises(ValueError, match="record limit"):
        _scan(tmp_path, prune=True)
    assert first.exists() and second.exists()
    with pytest.raises(ValueError, match="thresholds"):
        _scan(tmp_path, max_bytes=-1)
    with pytest.raises(ValueError, match="one archive scope"):
        cleanup.inspect_or_prune(tmp_path, expected_sid=OWNER, resident="codex", local_appdata=tmp_path)
