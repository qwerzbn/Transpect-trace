"""Synthetic, isolated checks across the API, maintenance CLI and old bridge."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prune_desktop_dlp_archives as cleanup  # noqa: E402
from transpect_trace.protect import archive as storage, desktop_bridge  # noqa: E402
from transpect_trace.protect.archive import ArchiveIntegrityError, EncryptedRequestArchive  # noqa: E402


NOW = datetime(2026, 11, 23, 12, tzinfo=timezone.utc)
OWNER = "S-1-5-21-temporary"
PAYLOAD = b"synthetic sample only"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(cleanup, "current_user_sid", lambda: OWNER)
    # This suite also runs on non-Windows CI. AES-GCM protection remains real.
    if os.name != "nt":
        monkeypatch.setattr(storage, "_dpapi", lambda data, *, decrypt: data)


def _record(archive, age=timedelta(days=7)):
    receipt = archive.save("model_request", PAYLOAD, now=NOW - age)
    return archive.directory / f"{receipt.record_id}.enc"


def _resident(tmp_path, run="20261030-120000"):
    base = tmp_path / "TranspectTrace" / "claude-guard"
    folder = base / "runs" / run
    return EncryptedRequestArchive(folder / "archive"), base / "state.json"


def test_old_bridge_layouts_preview_and_exact_expiration(tmp_path):
    root = tmp_path / "runs"
    expired = []
    fresh = []
    for name in ("desktop-current", "desktop-backend-lab"):
        archive = EncryptedRequestArchive(root / name / "case" / "encrypted-archive")
        expired.append(_record(archive))
        fresh.append(_record(archive, timedelta(days=7, microseconds=-1)))
        assert archive.prune(now=NOW) == 1
    options = dict(allowed_root=root, expected_sid=OWNER, now=NOW)
    preview = cleanup.inspect_or_prune(root, **options)
    assert preview["archive_directories"] == preview["expired_count_at_preflight"] == 2
    assert all(p.exists() for p in fresh + expired)
    result = cleanup.inspect_or_prune(root, prune=True, **options)
    assert result["removed_count"] == 2
    assert all(p.exists() for p in fresh) and all(not p.exists() for p in expired)


def test_damaged_and_future_records_alert_without_moving_any_evidence(tmp_path):
    root = tmp_path / "runs"
    archive = EncryptedRequestArchive(root / "case" / "encrypted-archive")
    valid = _record(archive)
    damaged = _record(archive)
    damaged.write_bytes(b"invalid")
    os.utime(damaged, (0, 0))
    future = _record(archive, timedelta(days=-1))
    before = {p: p.read_bytes() for p in archive.directory.iterdir()}
    plan = archive.plan_retention(now=NOW)
    assert plan.invalid_records == plan.future_records == len(plan.expired) == 1
    with pytest.raises(ArchiveIntegrityError):
        archive.apply_retention(plan)
    with pytest.raises(ArchiveIntegrityError):
        archive.prune(now=NOW, dry_run=False)
    options = dict(allowed_root=root, expected_sid=OWNER, now=NOW)
    result = cleanup.inspect_or_prune(root, **options)
    assert result["status"] == "blocked" and result["failed_count"] == 2
    assert result["invalid_records"] == result["future_records"] == 1
    for sensitive in (valid.stem, damaged.stem, future.stem, str(root), OWNER, PAYLOAD.decode()):
        assert sensitive not in json.dumps(result)
    with pytest.raises(ArchiveIntegrityError):
        cleanup.inspect_or_prune(root, prune=True, **options)
    assert {p: p.read_bytes() for p in archive.directory.iterdir()} == before


@pytest.mark.parametrize("option", ["--p", "--pr", "--pru", "--prun"])
def test_archive_deletion_requires_the_full_option(monkeypatch, option):
    monkeypatch.setattr(sys, "argv", ["prune", "--resident", "claude", "--expected-sid", OWNER, option])
    monkeypatch.setattr(cleanup, "inspect_or_prune",
                        lambda *args, **kwargs: pytest.fail("abbreviations must not reach maintenance"))
    with pytest.raises(SystemExit) as exit_code:
        cleanup.main()
    assert exit_code.value.code == 2


@pytest.mark.parametrize("prune", [True, False])
def test_cli_reports_sanitized_alert_and_failure_exit(tmp_path, monkeypatch, capsys, prune):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(cleanup, "datetime", Clock)
    archive, state = _resident(tmp_path)
    state.write_text(json.dumps({"schema": "transpect.claude-guard.state/1.0",
                                 "run_dir": str(archive.directory.parent),
                                 "stopped_at": "2026-10-31T12:00:00"}))
    damaged = _record(archive)
    damaged.write_bytes(PAYLOAD)
    monkeypatch.setattr(sys, "argv", ["prune", "--resident", "claude", "--expected-sid", OWNER]
                       + (["--prune"] if prune else []))
    with pytest.raises(SystemExit) as exit_code:
        cleanup.main()
    assert exit_code.value.code == 2
    text = capsys.readouterr().out
    result = json.loads(text)
    assert result["invalid_records"] == result["failed_count"] == 1
    assert result["removed_count"] == result["future_records"] == 0
    assert damaged.read_bytes() == PAYLOAD
    for sensitive in (damaged.stem, str(tmp_path), OWNER, PAYLOAD.decode()):
        assert sensitive not in text


@pytest.mark.parametrize("activity", ["pending", "missing", "active", "newer_run"])
def test_library_cannot_bypass_activity_checks(tmp_path, activity):
    archive, state = _resident(tmp_path)
    candidate = _record(archive)
    doc = {"schema": "transpect.claude-guard.state/1.0", "run_dir": str(archive.directory.parent)}
    if activity == "pending":
        (archive.directory / ("." + "f" * 32 + ".tmp")).write_bytes(b"in flight")
        doc["stopped_at"] = "2026-11-02T12:00:00"
    if activity == "newer_run":
        doc["run_dir"] = str(archive.directory.parents[1] / "20261029-120000")
        doc["stopped_at"] = "2026-10-29T12:05:00"
    if activity != "missing":
        state.write_text(json.dumps(doc))
    assert archive.prune(now=NOW, dry_run=False) == 0
    assert candidate.exists()


@pytest.mark.parametrize("fault", ["duplicate_run", "duplicate_stop", "future_start"])
def test_untrusted_supervisor_state_never_authorizes_pruning(tmp_path, fault):
    archive, state = _resident(tmp_path)
    candidate = _record(archive)
    doc = {"schema": "transpect.claude-guard.state/1.0", "run_dir": str(archive.directory.parent)}
    if fault == "duplicate_run":
        newer = archive.directory.parents[1] / "20261101-090000"
        text = json.dumps(doc)[:-1] + r', "run_\u0064ir":' + json.dumps(str(newer)) + '}'
    elif fault == "duplicate_stop":
        text = (json.dumps(doc)[:-1] + ',"stopped_at":null,"stopped_at":"2026-10-31T12:00:00"}')
    else:
        doc["run_dir"] = str(archive.directory.parents[1] / "20990101-090000")
        text = json.dumps(doc)
    state.write_text(text, encoding="utf-8-sig")
    with pytest.raises(ValueError, match="supervisor"):
        archive.prune(now=NOW, dry_run=False)
    with pytest.raises(ValueError, match="supervisor"):
        cleanup.inspect_or_prune(resident="claude", expected_sid=OWNER, now=NOW, prune=True)
    assert candidate.exists()


@pytest.mark.parametrize("fixed_directory_time", [False, True])
def test_write_starting_between_removals_stops_the_remaining_plan(tmp_path, monkeypatch, fixed_directory_time):
    archive = EncryptedRequestArchive(tmp_path / "encrypted-archive")
    candidates = [_record(archive) for _ in range(2)]
    if fixed_directory_time:
        original = storage._identity

        def same_tick(info):
            identity = original(info)
            return (*identity[:2], 0, 0, 0) if stat.S_ISDIR(info.st_mode) else identity

        monkeypatch.setattr(storage, "_identity", same_tick)
    plan = archive.plan_retention(now=NOW)
    pending = archive.directory / ("." + "a" * 32 + ".tmp")
    removed = []

    def on_removed(size):
        removed.append(size)
        pending.write_bytes(b"new synthetic write")

    with pytest.raises(ValueError, match="changed|progress"):
        archive.apply_retention(plan, on_removed=on_removed)
    assert len(removed) == 1 and sum(file.exists() for file in candidates) == 1
    assert pending.read_bytes() == b"new synthetic write"


def test_pending_lookup_failure_preserves_the_candidate(tmp_path, monkeypatch):
    archive = EncryptedRequestArchive(tmp_path / "encrypted-archive")
    candidate = _record(archive)
    plan = archive.plan_retention(now=NOW)

    def unavailable():
        raise PermissionError("cannot establish inactivity")

    monkeypatch.setattr(storage, "_pending_write_check", lambda _: unavailable)
    with pytest.raises(PermissionError):
        archive.apply_retention(plan)
    assert candidate.exists()


def test_apply_does_not_enumerate_all_records_for_every_removal(tmp_path, monkeypatch):
    archive = EncryptedRequestArchive(tmp_path / "encrypted-archive")
    for _ in range(12):
        _record(archive)
    plan = archive.plan_retention(now=NOW)
    scans = 0
    original = Path.iterdir

    def counted(path):
        nonlocal scans
        if path == archive.directory:
            scans += 1
        return original(path)

    monkeypatch.setattr(Path, "iterdir", counted)
    assert archive.apply_retention(plan) == 12
    assert scans <= 1


@pytest.mark.parametrize("fault", ["key", "hardlink", "record", "pending"])
def test_library_rechecks_identity_and_writes_after_preflight(tmp_path, fault):
    archive = EncryptedRequestArchive(tmp_path / "encrypted-archive")
    candidate = _record(archive)
    plan = archive.plan_retention(now=NOW)
    if fault == "key":
        (archive.directory / cleanup.KEY_NAME).write_bytes(b"changed")
    elif fault == "hardlink":
        (tmp_path / "copy").hardlink_to(candidate)
    elif fault == "record":
        candidate.write_bytes(b"changed")
    else:
        (archive.directory / ("." + "1" * 32 + ".tmp")).write_bytes(b"pending")
    with pytest.raises(ValueError):
        archive.apply_retention(plan)
    assert candidate.exists()


def test_bridge_expiry_has_no_disk_maintenance_dependency(tmp_path, monkeypatch):
    archive = EncryptedRequestArchive(tmp_path / "encrypted-archive")
    damaged = _record(archive)
    damaged.write_bytes(b"damaged")
    monkeypatch.setattr(archive, "plan_retention", lambda **kw: pytest.fail("inline maintenance"))
    bridge = desktop_bridge.DesktopDLPBridge({"pid": 123}, archive)
    approval = bridge.evaluate_attachment("sample.txt", PAYLOAD)
    bridge.bind_reference(approval.approval_id, "file_example", "sample.txt", approval.receipt.body_sha256)
    expiry = datetime.fromisoformat(approval.receipt.saved_at) + archive.retention

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return expiry

    monkeypatch.setattr(desktop_bridge, "datetime", Clock)
    monkeypatch.setattr(storage, "datetime", Clock)
    bridge._retention_check()
    assert "file_example" not in bridge._references
    with pytest.raises(ValueError, match="expired"):
        archive.read(approval.receipt.record_id)
    assert (archive.directory / f"{approval.receipt.record_id}.enc").exists()
    assert damaged.read_bytes() == b"damaged"
    assert bridge.evaluate_attachment("other.txt", PAYLOAD).decision == "ALLOW"
