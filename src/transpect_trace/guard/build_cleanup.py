"""Offline housekeeping for local desktop build outputs. No process control."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat


_VERSION = re.compile(r"\d+(?:\.\d+){2,3}(?:\+[a-f0-9]{8,64})?")
_DLL = re.compile(r"ttrace-guard-desktop-[a-f0-9]{12}\.dll")
_SHA = re.compile(r"[a-f0-9]{64}")


def _safe(path: Path, *, directory=False):
    info = path.lstat()
    if (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
        if not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return info
    raise ValueError("unexpected file type or link")


@dataclass(frozen=True)
class _Build:
    file: Path
    backend: str
    digest: str
    modified: int
    manifest_stamp: int
    manifest_hash: str


def _inspect(root: Path, file: Path) -> _Build:
    folder = file.parent
    if (folder.parent != root or not _VERSION.fullmatch(folder.name)
            or not _DLL.fullmatch(file.name)):
        raise ValueError("outside the build layout")
    for directory in (root.parent, root, folder):
        _safe(directory, directory=True)
    manifest = file.with_suffix(".json")
    info, meta = _safe(file), _safe(manifest)
    if (file.resolve(strict=True) != file or manifest.resolve(strict=True) != manifest
            or info.st_size == 0 or meta.st_size > 1024 * 1024):
        raise ValueError("unexpected artifact")
    raw = manifest.read_bytes()
    doc = json.loads(raw)
    if (not isinstance(doc, dict) or doc.get("schema") != "transpect.desktop-guard.build/1.0"
            or doc.get("codex_desktop_version") != folder.name or doc.get("dll") != file.name
            or not all(isinstance(doc.get(k), str) and _SHA.fullmatch(doc[k])
                       for k in ("dll_sha256", "backend_sha256", "pin_sha256"))):
        raise ValueError("inconsistent manifest")
    with file.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    if digest != doc["dll_sha256"]:
        raise ValueError("artifact hash mismatch")
    return _Build(file, doc["backend_sha256"], digest, info.st_mtime_ns,
                  meta.st_mtime_ns, hashlib.sha256(raw).hexdigest())


def _check_unused(path: Path) -> None:
    # Mapped images normally deny write access on Windows. Never try to
    # unload a module, change permissions, or force deletion after failure.
    with path.open("r+b"):
        pass


def clean_desktop_builds(project: Path, *, apply: bool = False,
                         built: set[Path] | None = None) -> list[dict]:
    """Keep the newest verified pair per desktop version and backend identity.

    Both timestamps must agree on the order. An incomplete or changed pair
    disqualifies its version folder from cleanup until explicitly reviewed.
    """
    root = project.resolve(strict=True) / "build" / "desktop-guard"
    if not root.exists():
        return []
    for directory in (root.parent, root):
        _safe(directory, directory=True)
    results = []

    def record(path: Path, action: str) -> None:
        results.append({"path": path.relative_to(root).as_posix(), "action": action})

    for folder in sorted(root.iterdir()):
        if not _VERSION.fullmatch(folder.name):
            continue
        groups = {}
        try:
            _safe(folder, directory=True)
            for path in folder.iterdir():
                if _DLL.fullmatch(path.name):
                    build = _inspect(root, path)
                    groups.setdefault(build.backend, []).append(build)
        except (OSError, ValueError, RecursionError):
            record(folder, "skip_invalid")
            continue
        for group in groups.values():
            newest = max(group, key=lambda item: item.manifest_stamp)
            # Maintenance after a build must never prune a rollback selection
            # or another version that was not just built.
            if built is not None and {b.file for b in group if b.file in built} != {newest.file}:
                continue
            for old in sorted(group, key=lambda item: item.file.name):
                if old.modified >= newest.modified or old.manifest_stamp >= newest.manifest_stamp:
                    record(old.file, "keep")
                    continue
                try:
                    if _inspect(root, newest.file) != newest or _inspect(root, old.file) != old:
                        raise ValueError("build changed")
                    _check_unused(old.file)
                    _check_unused(old.file.with_suffix(".json"))
                    if not apply:
                        record(old.file, "would_remove")
                        continue
                    old.file.unlink()
                except OSError:
                    record(old.file, "skip_in_use_or_inaccessible")
                    continue
                except (ValueError, RecursionError):
                    record(old.file, "skip_changed")
                    continue
                try:
                    old.file.with_suffix(".json").unlink()
                    record(old.file, "removed")
                except OSError:
                    record(old.file, "removed_manifest_retained")
    return results
