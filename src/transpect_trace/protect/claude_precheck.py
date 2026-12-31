"""Optional local file preparation for Claude's existing semantic runtime.

Only exact content evidence can be reused later. No path, timestamp, or
preparation result grants permission to send a request.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import threading
import time

from .archive import archive_entry
from .request_budget import CLAUDE_REQUEST_LIMITS

_ENV = "TRANSPECT_CLAUDE_PRECHECK_FILES"
_MAX_FILES = 8
_MAX_FILE = 2 * 1024 * 1024
_MAX_TOTAL = 8 * 1024 * 1024
_MAX_PASSES = 3
_POLL_SECONDS = 1.0
_Stamp = tuple[int, int, int, int]


@dataclass(frozen=True)
class _Progress:
    version: _Stamp
    passes: int = 0
    checked: int = 0
    done: bool = False


def _configured_paths(raw: str) -> tuple[Path, ...]:
    if not raw or len(raw) > 32768:
        return ()
    values = json.loads(raw)
    if not isinstance(values, list) or not 1 <= len(values) <= _MAX_FILES:
        return ()
    from .file_extract import _TEXT_EXTENSIONS

    paths = []
    for value in values:
        if not isinstance(value, str) or "\x00" in value:
            return ()
        path = Path(value)
        if (not path.is_absolute() or value.startswith(("//", "\\"))
                or ".." in path.parts or path.suffix.casefold() not in _TEXT_EXTENSIONS):
            continue
        if os.name == "nt" and (
            not re.fullmatch("[a-zA-Z]:", path.drive)
            or any(":" in part or part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()
                   for part in path.parts[1:])
        ):
            continue
        paths.append(path)
    return tuple(dict.fromkeys(paths))


def _local_drive(root: str) -> bool:
    if os.name != "nt":
        return root == "/"
    import ctypes

    # Check before any filesystem probe, including when a drive is remapped.
    return ctypes.windll.kernel32.GetDriveTypeW(root) in (2, 3, 6)


def _stamp(info: os.stat_result) -> _Stamp:
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size


def _version(path: Path) -> _Stamp:
    if not _local_drive(path.anchor):
        raise ValueError("nonlocal drive")
    # Inspect from the root downward without resolving symlinks or junctions.
    for entry in (*reversed(path.parents), path):
        if os.name == "nt":
            import ctypes

            # Some cloud placeholders are not name-surrogate reparse points.
            # lstat alone can follow these and trigger a remote download.
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(entry))
            if attrs & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE):
                raise ValueError("nonlocal or redirected file")
        info = archive_entry(entry, directory=entry != path)
    if not 0 < info.st_size <= _MAX_FILE:
        raise ValueError("file size limit")
    return _stamp(info)


def _read_text(path: Path, version: _Stamp) -> str:
    from .text_extract import decode_text

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or _stamp(opened) != version or _version(path) != version):
            raise ValueError("file changed before reading")
        data = stream.read(opened.st_size + 1)
        if len(data) != opened.st_size or _version(path) != version:
            raise ValueError("file changed while reading")
    # Document parsing belongs to the bounded upload gate. This background
    # optimization is restricted to plain text even for a misleading suffix.
    text = decode_text(path.name, data)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise ValueError("non-text file")
    return text


class _FilePrechecks(threading.Thread):
    def __init__(self, runtime, paths: tuple[Path, ...]):
        super().__init__(name="claude-file-prechecks", daemon=True)
        self._runtime = runtime
        self._paths = paths
        self._closed = threading.Event()
        self._seen: dict[Path, _Progress] = {}

    def close(self) -> None:
        self._closed.set()

    def run(self) -> None:
        while not self._closed.is_set():
            self._poll()
            self._closed.wait(_POLL_SECONDS)

    def _poll(self) -> None:
        remaining = _MAX_TOTAL
        previous, self._seen = self._seen, {}
        for path in self._paths:
            if self._closed.is_set() or self._runtime.mode != "enforce":
                return
            try:
                version = _version(path)
                # Only process an unchanged version after two consecutive polls.
                # Charge the read budget once per attempted read. Deferred
                # versions remain eligible on the next pass.
                state = previous.get(path)
                if state is None or state.version != version:
                    self._seen[path] = _Progress(version)
                    continue
                if state.done or version[-1] > remaining:
                    self._seen[path] = state
                    continue
                self._seen[path] = _Progress(version, done=True)
                remaining -= version[-1]
                text = _read_text(path, version)
                if not self._closed.is_set() and self._runtime.mode == "enforce":
                    deadline = time.monotonic() + CLAUDE_REQUEST_LIMITS.inspection_seconds
                    result = self._runtime.precheck_text(text, deadline=deadline)
                    # Resume only a progressing background task on the next
                    # stable poll. Never extend or resubmit an actual request.
                    if (result is not None and result.status == "timeout"
                            and state.checked < result.chunks_checked < result.chunks_total
                            and state.passes + 1 < _MAX_PASSES):
                        self._seen[path] = _Progress(version, state.passes + 1, result.chunks_checked)
            except Exception:
                # Optional work must not log paths, plaintext or backend errors.
                # Do not keep retrying an unreadable or failed version.
                continue


def start_file_prechecks(engine) -> _FilePrechecks | None:
    """Watch explicitly configured files in the same process as the send gate."""
    try:
        raw = os.environ.get(_ENV, "")
        if not raw:
            return None
        runtime = engine.gate._prepare()[1].semantic_runtime
        if runtime is None or runtime.mode != "enforce":
            return None
        paths = _configured_paths(raw)
        if not paths:
            return None
        worker = _FilePrechecks(runtime, paths)
        worker.start()
        return worker
    except Exception:
        return None
