"""Housekeeping tests use only disposable inert files."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from transpect_trace.guard import build_cleanup as cleanup, hub


def artifact(project, number, *, version="26.1.2.3", backend="a", timestamp=None):
    folder = project / "build" / "desktop-guard" / version
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"ttrace-guard-desktop-{number:012x}.dll"
    data = f"dummy {number}".encode()
    path.write_bytes(data)
    sidecar = path.with_suffix(".json")
    sidecar.write_text(json.dumps({
        "schema": "transpect.desktop-guard.build/1.0", "dll": path.name,
        "codex_desktop_version": version, "backend_sha256": backend * 64,
        "dll_sha256": hashlib.sha256(data).hexdigest(), "pin_sha256": "b" * 64,
    }), encoding="utf8")
    stamp = timestamp or (1700000000 + number)
    for entry in (path, sidecar):
        os.utime(entry, (stamp, stamp))
    return path


def test_grouping_preview_and_idempotent_cleanup(tmp_path):
    old = artifact(tmp_path, 1)
    latest = artifact(tmp_path, 2)
    other = artifact(tmp_path, 3, backend="c")
    prior = artifact(tmp_path, 4, version="0.0.0+1234abcd")
    unmanaged = old.with_name("external.dll")
    unmanaged.write_bytes(b"leave alone")
    assert any(x["action"] == "would_remove" for x in cleanup.clean_desktop_builds(tmp_path))
    assert old.is_file() and old.with_suffix(".json").is_file()
    result = cleanup.clean_desktop_builds(tmp_path, apply=True)
    assert sum(x["action"] == "removed" for x in result) == 1
    assert not old.exists() and not old.with_suffix(".json").exists()
    assert all(f.is_file() for f in (latest, other, prior, unmanaged))
    assert all(x["action"] == "keep" for x in cleanup.clean_desktop_builds(tmp_path, apply=True))


def test_skip_busy_and_retry_only_after_release(tmp_path, monkeypatch):
    old, new = artifact(tmp_path, 1), artifact(tmp_path, 2)
    with monkeypatch.context() as patch:
        def busy(path):
            raise PermissionError
        patch.setattr(cleanup, "_check_unused", busy)
        rows = cleanup.clean_desktop_builds(tmp_path, apply=True)
        assert rows[0]["action"] == "skip_in_use_or_inaccessible"
        assert old.is_file() and old.with_suffix(".json").is_file()
    cleanup.clean_desktop_builds(tmp_path, apply=True)
    assert not old.exists() and new.exists()


@pytest.mark.parametrize("damage", ["hash", "missing", "foreign", "ambiguous", "hardlink", "wrong_backend"])
def test_never_clean_unverifiable_builds(tmp_path, damage):
    old, new = artifact(tmp_path, 1), artifact(tmp_path, 2)
    metadata = new.with_suffix(".json")
    if damage == "hash":
        new.write_bytes(b"changed")
    elif damage == "missing":
        metadata.unlink()
    elif damage == "foreign":
        record = json.loads(metadata.read_text(encoding="utf8"))
        record["dll"] = "../foreign.dll"
        metadata.write_text(json.dumps(record), encoding="utf8")
    elif damage == "ambiguous":
        os.utime(new, (1700000001, 1700000001))
    elif damage == "hardlink":
        os.link(new, tmp_path / "another-link")
    else:
        record = json.loads(metadata.read_text(encoding="utf8"))
        record["backend_sha256"] = None
        metadata.write_text(json.dumps(record), encoding="utf8")
    cleanup.clean_desktop_builds(tmp_path, apply=True)
    assert old.exists() and new.exists()


def test_change_after_scan_keeps_both(tmp_path, monkeypatch):
    old, new = artifact(tmp_path, 1), artifact(tmp_path, 2)
    inspect = cleanup._inspect
    calls = 0

    def changed(root: Path, path: Path):
        nonlocal calls
        calls += 1
        if calls == 3:
            new.write_bytes(b"being rebuilt")
        return inspect(root, path)

    monkeypatch.setattr(cleanup, "_inspect", changed)
    results = cleanup.clean_desktop_builds(tmp_path, apply=True)
    assert results[0]["action"] == "skip_changed"
    assert old.exists() and new.exists()


def test_automatic_cleanup_only_follows_a_successful_newer_build(tmp_path):
    first, last = artifact(tmp_path, 1), artifact(tmp_path, 2)
    other = artifact(tmp_path, 3, backend="d")
    artifact(tmp_path, 4, backend="d")
    assert not cleanup.clean_desktop_builds(tmp_path, apply=True, built=set())
    assert not cleanup.clean_desktop_builds(tmp_path, apply=True, built={first})
    assert first.exists() and last.exists()
    cleanup.clean_desktop_builds(tmp_path, apply=True, built={last})
    assert last.exists() and other.exists() and not first.exists()


def test_conflict_holds_recovery_without_duplicate_attempts(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path / "guard-hub")
    monkeypatch.setattr(hub, "ROOT", tmp_path)
    monkeypatch.setattr(hub, "mutex_running", lambda name: False)
    service_path = tmp_path / hub.SERVICE_DIRS["codex"] / "state.json"
    hub.atomic_json(service_path, {"backends": [{
        "version": "26.1.2.3", "state": "FAILED", "detail": "进程内已有其他版本的 DLL，请重启 Codex"
    }]})
    first, last = artifact(tmp_path, 1), artifact(tmp_path, 2)
    manager = hub.Hub()
    attempts = []
    monkeypatch.setattr(manager, "launch", lambda name: attempts.append(name))
    with monkeypatch.context() as patch:
        def busy(path):
            raise PermissionError
        patch.setattr(cleanup, "_check_unused", busy)
        for when in (0, 1, 30, 31):
            assert not manager.maintain("codex", when)
        assert "暂停重复启动" in manager.recovery["codex"].last_error
        assert not attempts
    assert not hub.desktop_update_blocker()
    assert first.exists() and last.exists()
    assert not manager.maintain("codex", 60)
    assert attempts == ["codex"]


def test_unrelated_prior_failure_does_not_assert_dll_conflict(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path / "guard-hub")
    service_path = tmp_path / hub.SERVICE_DIRS["codex"] / "state.json"
    hub.atomic_json(service_path, {"backends": [{"version": "26.1.2.3", "state": "FAILED"}]})
    monkeypatch.setattr(cleanup, "clean_desktop_builds", lambda *a: pytest.fail("unexpected cleanup"))
    assert not hub.desktop_update_blocker()
