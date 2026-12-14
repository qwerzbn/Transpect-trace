"""Read-only retention preview for repository and registered resident archives.

Use --root inside this checkout's runs directory or --resident claude|codex|all.
Only --prune may remove authenticated expired records from inactive archives.
Reports never contain paths, identifiers, digests, SIDs or request contents.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sys

from _build_support import ROOT

sys.path.insert(0, str(ROOT / "src"))
from transpect_trace.guard.desktop_service import current_user_sid  # noqa: E402
from transpect_trace.protect.archive import (  # noqa: E402
    ARCHIVE_KEY_FILE as KEY_NAME, MAX_RETENTION_RECORDS as MAX_RECORDS,
    RESIDENT_SERVICES as SERVICES, RETENTION_DAYS, ArchiveIntegrityError,
    EncryptedRequestArchive, RetentionPlan, archive_entry as _entry,
)


SCHEMA = "transpect.desktop-dlp.archive-prune/1.0"
MAX_ARCHIVES = 1024
ARCHIVE_NAME = "encrypted-archive"


def _directory(root: Path, allowed: Path) -> Path:
    root, allowed = root.absolute(), allowed.absolute()
    if ".." in root.parts or ".." in allowed.parts or not root.is_relative_to(allowed):
        raise ValueError("archive root is outside the allowed directory")
    current = allowed
    _entry(current, directory=True)
    for part in root.relative_to(allowed).parts:
        current /= part
        _entry(current, directory=True)
    if not root.resolve(strict=True).is_relative_to(allowed.resolve(strict=True)):
        raise ValueError("archive root resolved outside the allowed directory")
    return root


def _require_key(directory: Path) -> None:
    try:
        _entry(directory / KEY_NAME)
    except FileNotFoundError:
        raise ValueError("archive directory has no regular DPAPI key") from None


def _raise_walk_error(error: OSError):
    raise error


def discover_archives(root: Path, *, allowed_root: Path = ROOT / "runs") -> list[Path]:
    """Preserve the existing repository-only scope, including nested lab runs."""
    selected = _directory(root, allowed_root)
    archives: list[Path] = []
    for current, dirs, _ in os.walk(selected, topdown=True, followlinks=False, onerror=_raise_walk_error):
        directory = Path(current)
        for name in dirs:
            _entry(directory / name, directory=True)
        if directory.name == ARCHIVE_NAME:
            _require_key(directory)
            archives.append(directory)
            dirs.clear()
            if len(archives) > MAX_ARCHIVES:
                raise ValueError("archive directory limit exceeded")
    return archives


@dataclass(frozen=True)
class _Target:
    root: Path
    directory: Path


def _resident_targets(service: str, local: Path) -> list[_Target]:
    if service not in SERVICES and service != "all":
        raise ValueError("unknown resident service")
    targets = []
    for name in SERVICES if service == "all" else (service,):
        runs = local / "TranspectTrace" / SERVICES[name] / "runs"
        try:
            _directory(runs, local)
        except FileNotFoundError:
            continue  # A client that has never been started has no runs.
        for run in runs.iterdir():
            _entry(run, directory=True)
            directory = run / "archive"
            try:
                _entry(directory, directory=True)
            except FileNotFoundError:
                continue
            targets.append(_Target(local, directory))
            if len(targets) > MAX_ARCHIVES:
                raise ValueError("archive directory limit exceeded")
    return targets


@dataclass(frozen=True)
class _Plan:
    target: _Target
    retention: RetentionPlan


def _plan(target: _Target, now: datetime, stats: dict) -> _Plan:
    directory = _directory(target.directory, target.root)
    _require_key(directory)
    archive = EncryptedRequestArchive(directory, create=False)
    plan = archive.plan_retention(now=now, max_records=MAX_RECORDS - stats["record_count_before"])
    stats["active_archives"] += int(plan.active)
    stats["record_count_before"] += plan.record_count
    stats["total_bytes_before"] += plan.total_bytes
    if plan.active:
        stats["skipped_active_records"] += plan.record_count
    if plan.oldest_age_seconds is not None:
        stats["oldest_inactive_age_seconds"] = max(stats["oldest_inactive_age_seconds"] or 0,
                                                   plan.oldest_age_seconds)
    stats["expired_count_at_preflight"] += len(plan.expired)
    stats["expired_bytes_at_preflight"] += sum(info[2] for _, info in plan.expired)
    stats["invalid_records"] += plan.invalid_records
    stats["future_records"] += plan.future_records
    return _Plan(target, plan)


def _apply(plan: _Plan, now: datetime, stats: dict) -> None:
    if not plan.retention.expired:
        return
    if now != plan.retention.now:
        raise ValueError("preflight time changed")
    directory = _directory(plan.target.directory, plan.target.root)
    archive = EncryptedRequestArchive(directory, create=False)

    def check_scope() -> None:
        _directory(directory, plan.target.root)

    def removed(size: int) -> None:
        stats["removed_count"] += 1
        stats["removed_bytes"] += size

    archive.apply_retention(plan.retention, check_scope=check_scope, on_removed=removed)


def inspect_or_prune(root: Path | None = None, *, expected_sid: str, prune: bool = False,
                     now: datetime | None = None, allowed_root: Path = ROOT / "runs",
                     resident: str | None = None, local_appdata: Path | None = None,
                     max_bytes: int | None = None, min_free_bytes: int | None = None) -> dict:
    """Set exactly one scope. Capacity warnings never expand deletion eligibility."""
    if current_user_sid() != expected_sid:
        raise ValueError("current user SID does not match archive owner")
    if type(prune) is not bool:
        raise ValueError("prune must be boolean")
    if any(v is not None and (type(v) is not int or v < 0) for v in (max_bytes, min_free_bytes)):
        raise ValueError("capacity thresholds must be nonnegative integers")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("time must be timezone-aware")
    if (root is None) == (resident is None):
        raise ValueError("select one archive scope")
    if resident is not None:
        volume = local_appdata if local_appdata is not None else Path(os.environ["LOCALAPPDATA"])
        if not volume.is_absolute():
            raise ValueError("invalid local profile root")
        targets = _resident_targets(resident, volume)
    else:
        volume = _directory(root, allowed_root)
        targets = [_Target(allowed_root, directory) for directory in
                   discover_archives(root, allowed_root=allowed_root)]
    stats = {
        "schema": SCHEMA, "scope": resident or "repository",
        "status": "inspection_only", "contains_request_bodies": False,
        "retention_days": RETENTION_DAYS, "archive_directories": len(targets),
        "active_archives": 0, "skipped_active_records": 0,
        "record_count_before": 0, "total_bytes_before": 0, "oldest_inactive_age_seconds": None,
        "expired_count_at_preflight": 0, "expired_bytes_at_preflight": 0,
        "removed_count": 0, "removed_bytes": 0, "failed_count": 0,
        "invalid_records": 0, "future_records": 0,
        "disk_free_bytes_before": shutil.disk_usage(volume).free,
    }
    plans = [_plan(target, now, stats) for target in targets]
    stats["max_bytes_exceeded"] = max_bytes is not None and stats["total_bytes_before"] > max_bytes
    stats["low_disk_space"] = min_free_bytes is not None and stats["disk_free_bytes_before"] < min_free_bytes
    if stats["invalid_records"] or stats["future_records"]:
        error = ArchiveIntegrityError(stats["invalid_records"], stats["future_records"])
        if prune:
            raise error
        stats.update(status="blocked", failed_count=error.invalid_records + error.future_records,
                     error_type=type(error).__name__)
        return stats
    if prune:
        stats["status"] = "pruned"
        for plan in plans:
            try:
                _apply(plan, now, stats)
            except Exception as error:
                # Preserve counts if an OS error interrupted the deletion phase.
                stats.update(status="failed", failed_count=1, error_type=type(error).__name__)
                break
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--root", type=Path, help="Subdirectory inside the repository runs directory")
    scope.add_argument("--resident", choices=(*SERVICES, "all"))
    parser.add_argument("--expected-sid", required=True)
    parser.add_argument("--max-bytes", type=int, help="Warn when total encrypted record bytes exceed this value")
    parser.add_argument("--min-free-bytes", type=int, help="Warn when available disk space is below this value")
    parser.add_argument("--prune", action="store_true", help="Explicitly remove expired, inactive records")
    args = parser.parse_args()
    try:
        result = inspect_or_prune(args.root, expected_sid=args.expected_sid, prune=args.prune,
                                  resident=args.resident, max_bytes=args.max_bytes,
                                  min_free_bytes=args.min_free_bytes)
    except Exception as error:
        failure = {"schema": SCHEMA, "status": "failed", "failed_count": 1,
                   "error_type": type(error).__name__, "contains_request_bodies": False}
        if isinstance(error, ArchiveIntegrityError):
            failure.update(invalid_records=error.invalid_records, future_records=error.future_records,
                           failed_count=error.invalid_records + error.future_records, removed_count=0)
        print(json.dumps(failure))
        raise SystemExit(2) from None
    print(json.dumps(result, indent=2))
    if result["failed_count"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
