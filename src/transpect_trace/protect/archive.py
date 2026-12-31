"""Durable, encrypted snapshots for a before-send decision.

The gate process must run under a different Windows account from the agent.
Only the gate account can unwrap the archive key with user-scoped DPAPI.
"""
from __future__ import annotations

from collections.abc import Callable
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .file_limits import LARGE_TEXT_MAX_BYTES, MODEL_REQUEST_MAX_BYTES, STANDARD_FILE_BYTES, file_byte_limit


MAX_SNAPSHOT_BYTES = STANDARD_FILE_BYTES
RETENTION_DAYS = 7
MAX_RETENTION_RECORDS = 100_000
RESIDENT_SERVICES = {"claude": "claude-guard", "codex": "desktop-guard"}
ARCHIVE_KEY_FILE = "archive-key.dpapi"
PLAINTEXT_KEY_FILE = "hmac-key.hex"
_MAGIC = b"TTRACE-DLP-2\x00"
_RECORD = re.compile(r"[0-9a-f]{32}\.enc")
_PENDING = re.compile(r"\.[0-9a-f]{32}\.tmp")
_RUN = re.compile(r"[0-9]{8}-[0-9]{6}")
_SAFE_SUFFIX = re.compile(r"\.[a-z0-9]{1,12}\Z")
_Identity = tuple[int, int, int, int, int]


def archive_entry(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("reparse point in archive path")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("archive path is not a directory")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("archive file must be regular with a single link")
    return info


def _identity(info: os.stat_result) -> _Identity:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _key_identity(directory: Path) -> _Identity:
    info = archive_entry(directory / ARCHIVE_KEY_FILE)
    if not 0 < info.st_size <= 64 * 1024:
        raise ValueError("invalid archive key file")
    return _identity(info)


def _pending_write_check(directory: Path) -> Callable[[], bool]:
    """Look up pending writes independently of directory timestamp granularity."""
    if os.name != "nt":
        # Portable fallback for synthetic archives without Windows DPAPI.
        def pending() -> bool:
            with os.scandir(directory) as entries:
                return any(_PENDING.fullmatch(entry.name) for entry in entries)
        return pending

    # Filter by the leading dot and temporary suffix in the filesystem. Avoid
    # transferring every encrypted record into Python for every deletion.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    find = kernel.FindFirstFileW
    find.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.WIN32_FIND_DATAW)]
    find.restype = wintypes.HANDLE
    close = kernel.FindClose
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    pattern = str(directory / ".*.tmp")

    def pending_windows() -> bool:
        data = wintypes.WIN32_FIND_DATAW()
        handle = find(pattern, ctypes.byref(data))
        if handle == wintypes.HANDLE(-1).value:
            error = ctypes.get_last_error()
            if error == 2:  # ERROR_FILE_NOT_FOUND. Other lookup failures are unsafe.
                return False
            raise ctypes.WinError(error)
        if not close(handle):
            raise ctypes.WinError(ctypes.get_last_error())
        return True

    return pending_windows


def _supervisor_fields(pairs: list[tuple[str, object]]) -> dict:
    """An ambiguous run or stop marker cannot prove a generation inactive."""
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate supervisor state field")
        fields[key] = value
    return fields


def _resident_active(directory: Path, now: datetime) -> bool:
    """Missing state or a generation newer than the last known run is unsafe."""
    runs = directory.parent.parent
    service = runs.parent.name.casefold()
    if (directory.name.casefold() != "archive" or runs.name.casefold() != "runs"
            or service not in RESIDENT_SERVICES.values()):
        return False
    current = directory.parent
    if not _RUN.fullmatch(current.name):
        raise ValueError("unexpected resident archive location")
    datetime.strptime(current.name, "%Y%m%d-%H%M%S")
    state_file = runs.parent / "state.json"
    try:
        info = archive_entry(state_file)
    except FileNotFoundError:
        return True
    if info.st_size > 4 * 1024 * 1024:
        raise ValueError("oversized supervisor state")
    state = json.loads(state_file.read_text(encoding="utf-8-sig"),
                       object_pairs_hook=_supervisor_fields)
    if (not isinstance(state, dict)
            or state.get("schema") != f"transpect.{service}.state/1.0"
            or not isinstance(state.get("run_dir"), str)
            or _identity(archive_entry(state_file)) != _identity(info)):
        raise ValueError("invalid or changing supervisor state")
    run = Path(state["run_dir"])
    if run.parent != runs or not _RUN.fullmatch(run.name):
        raise ValueError("unexpected supervisor run directory")
    # The supervisor records local wall time without a UTC offset.
    local_now = now.astimezone().replace(tzinfo=None)
    started = datetime.strptime(run.name, "%Y%m%d-%H%M%S")
    if started > local_now:
        raise ValueError("invalid supervisor start time")
    if "stopped_at" in state:
        if not isinstance(state["stopped_at"], str):
            raise ValueError("invalid supervisor stop time")
        stopped = datetime.fromisoformat(state["stopped_at"])
        if stopped.tzinfo is not None or not started <= stopped <= local_now:
            raise ValueError("invalid supervisor stop time")
    return current.name > run.name or (current == run and "stopped_at" not in state)


class ArchiveIntegrityError(ValueError):
    """Aggregate alert only. Unverifiable records remain in place."""

    def __init__(self, invalid_records: int, future_records: int):
        self.invalid_records = invalid_records
        self.future_records = future_records
        super().__init__("archive retention blocked by invalid or future records")


@dataclass(frozen=True)
class RetentionPlan:
    directory: Path
    folder_id: _Identity
    key_id: _Identity
    now: datetime
    retention: timedelta
    active: bool
    record_count: int
    total_bytes: int
    oldest_age_seconds: int | None
    expired: tuple[tuple[str, _Identity], ...]
    invalid_records: int
    future_records: int

    def require_valid(self) -> None:
        if self.invalid_records or self.future_records:
            raise ArchiveIntegrityError(self.invalid_records, self.future_records)


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _blob(data: bytes) -> tuple[_DataBlob, object]:
    buffer = ctypes.create_string_buffer(data)
    return _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer


def _dpapi(data: bytes, *, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise OSError("encrypted archive requires Windows DPAPI")
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    crypt.CryptProtectData.argtypes = [ctypes.POINTER(_DataBlob), wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob), wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(_DataBlob)]
    crypt.CryptProtectData.restype = wintypes.BOOL
    crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(_DataBlob), wintypes.LPVOID,
        ctypes.POINTER(_DataBlob), wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(_DataBlob)]
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    source, keepalive = _blob(data)
    result = _DataBlob()
    operation = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    args = (ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result))
    if not operation(*args):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel.LocalFree.restype = wintypes.HLOCAL
        kernel.LocalFree(ctypes.cast(result.pbData, wintypes.HLOCAL))


@dataclass(frozen=True)
class ArchiveReceipt:
    record_id: str
    kind: str
    body_sha256: str
    body_bytes: int
    saved_at: str


class EncryptedRequestArchive:
    """Write ciphertext and flush it before returning a send authorization.

    A failed save raises; the caller must translate every exception into DENY.
    The directory must be private to the gate account and inaccessible to the
    lower-privilege Codex account. No raw request or file bytes enter metadata.
    """

    def __init__(self, directory: Path, *, retention_days: int = RETENTION_DAYS,
                 create: bool = True):
        if type(retention_days) is not int or not 1 <= retention_days <= 365:
            raise ValueError("invalid retention")
        if type(create) is not bool:
            raise ValueError("create must be boolean")
        self.directory = Path(directory)
        self.retention = timedelta(days=retention_days)
        if create:
            self.directory.mkdir(parents=True, exist_ok=True)
        archive_entry(self.directory, directory=True)
        self.key = self._load_key(create=create)

    def _load_key(self, *, create: bool) -> bytes:
        path = self.directory / ARCHIVE_KEY_FILE
        if not create or path.exists():
            # A maintenance pass may only open an existing key. In particular
            # it must not replace one that disappears during preflight.
            _key_identity(self.directory)
            key = _dpapi(path.read_bytes(), decrypt=True)
        else:
            candidate = secrets.token_bytes(32)
            protected = _dpapi(candidate, decrypt=False)
            try:
                with path.open("xb") as stream:
                    stream.write(protected)
                    stream.flush()
                    os.fsync(stream.fileno())
                key = candidate
            except FileExistsError:
                return self._load_key(create=False)
        if len(key) != 32:
            raise ValueError("invalid archive key")
        return key

    def keyed_digest(self, data: bytes) -> str:
        """HMAC of `data` under a key derived from the archive key.

        Collection records carry this instead of a plain digest, so a short
        prompt cannot be confirmed by hashing guesses offline.
        """
        subkey = hmac.new(self.key, b"transpect.codex-collection/1.0", hashlib.sha256).digest()
        return hmac.new(subkey, data, hashlib.sha256).hexdigest()

    def save(self, kind: str, payload: bytes, *, now: datetime | None = None,
             filename: str | None = None, allow_large_model_request: bool = False) -> ArchiveReceipt:
        if kind not in {"model_request", "attachment", "tool_command"}:
            raise ValueError("unsupported snapshot kind")
        if allow_large_model_request and kind != "model_request":
            raise ValueError("large model request flag requires model_request kind")
        limit = (MODEL_REQUEST_MAX_BYTES if kind == "model_request" and allow_large_model_request
                 else MAX_SNAPSHOT_BYTES)
        if filename is not None:
            if (kind != "attachment" or not isinstance(filename, str)
                    or not 1 <= len(filename) <= 255 or Path(filename).name != filename
                    or any(ch in filename for ch in ("/", "\\", "\0", ":"))):
                raise ValueError("invalid attachment snapshot filename")
            limit = file_byte_limit(filename)
        # Preserve a complete, named zero-byte attachment for inspection.
        # A missing request or an anonymous empty payload is still invalid.
        minimum = 0 if kind == "attachment" and filename is not None else 1
        if not isinstance(payload, bytes) or not minimum <= len(payload) <= limit:
            raise ValueError("invalid snapshot size")
        now = now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            raise ValueError("snapshot time must be timezone-aware")
        record_id = uuid.uuid4().hex
        receipt = ArchiveReceipt(record_id, kind, hashlib.sha256(payload).hexdigest(),
                                 len(payload), now.isoformat())
        fields = vars(receipt).copy()
        if len(payload) > MAX_SNAPSHOT_BYTES:
            # Authenticate the exception without retaining the original file name.
            if kind == "model_request":
                fields["large_model_request"] = True
            else:
                fields["large_text"] = True
        header = json.dumps(fields, separators=(",", ":")).encode("utf-8")
        nonce = secrets.token_bytes(12)
        # The digest and timestamp are sensitive metadata too: a plaintext
        # digest permits offline guesses of a short request or attachment.
        plaintext = len(header).to_bytes(2, "little") + header + payload
        ciphertext = AESGCM(self.key).encrypt(nonce, plaintext, _MAGIC)
        del plaintext
        final = self.directory / f"{record_id}.enc"
        temporary = self.directory / f".{record_id}.tmp"
        try:
            with temporary.open("xb") as stream:
                stream.write(_MAGIC + nonce)
                stream.write(ciphertext)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, final)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return receipt

    def _decode(self, record_id: str) -> tuple[ArchiveReceipt, bytes]:
        if len(record_id) != 32 or any(c not in "0123456789abcdef" for c in record_id):
            raise ValueError("invalid record id")
        path = self.directory / f"{record_id}.enc"
        frame_size = archive_entry(path).st_size
        if frame_size > LARGE_TEXT_MAX_BYTES + 8192:
            raise ValueError("oversized archive record")
        with path.open("rb") as stream:
            frame = stream.read(frame_size + 1)
        if not frame.startswith(_MAGIC) or len(frame) != frame_size:
            raise ValueError("invalid archive record")
        start = len(_MAGIC)
        nonce = frame[start:start + 12]
        ciphertext = frame[start + 12:]
        del frame
        if len(nonce) != 12 or len(ciphertext) < 18:
            raise ValueError("truncated archive record")
        plaintext = AESGCM(self.key).decrypt(nonce, ciphertext, _MAGIC)
        del ciphertext
        size = int.from_bytes(plaintext[:2], "little")
        if size > 4096:
            raise ValueError("invalid archive header")
        if len(plaintext) < 2 + size:
            raise ValueError("truncated archive record")
        header = plaintext[2:2 + size]
        fields = json.loads(header)
        if not isinstance(fields, dict):
            raise ValueError("invalid archive header")
        large_text = fields.pop("large_text", False)
        large_model_request = fields.pop("large_model_request", False)
        receipt = ArchiveReceipt(**fields)
        if receipt.record_id != record_id:
            raise ValueError("archive record mismatch")
        limit = (LARGE_TEXT_MAX_BYTES if large_text is True and receipt.kind == "attachment"
                 else MODEL_REQUEST_MAX_BYTES if large_model_request is True and receipt.kind == "model_request"
                 else MAX_SNAPSHOT_BYTES)
        minimum = 0 if receipt.kind == "attachment" else 1
        if not minimum <= len(plaintext) - (2 + size) <= limit:
            raise ValueError("invalid snapshot size")
        payload = plaintext[2 + size:]
        if len(payload) != receipt.body_bytes or hashlib.sha256(payload).hexdigest() != receipt.body_sha256:
            raise ValueError("archive body mismatch")
        return receipt, payload

    def read(self, record_id: str) -> tuple[ArchiveReceipt, bytes]:
        receipt, payload = self._decode(record_id)
        saved_at = datetime.fromisoformat(receipt.saved_at)
        now = datetime.now(timezone.utc)
        if saved_at.tzinfo is None or saved_at > now:
            raise ValueError("invalid archive record time")
        if saved_at <= now - self.retention:
            raise ValueError("archive record expired")
        return receipt, payload

    def authenticated_time(self, record_id: str) -> datetime:
        """Authenticate the encrypted timestamp without returning record content.

        Maintenance needs to check expired frames too. Unlike read(), this
        method never returns an expired payload to its caller.
        """
        receipt, _ = self._decode(record_id)
        saved_at = datetime.fromisoformat(receipt.saved_at)
        if saved_at.tzinfo is None:
            raise ValueError("archive record time missing timezone")
        return saved_at.astimezone(timezone.utc)

    def plan_retention(self, *, now: datetime | None = None,
                       max_records: int = MAX_RETENTION_RECORDS) -> RetentionPlan:
        """Inspect one directory without moving, deleting or repairing evidence."""
        now = now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            raise ValueError("prune time must be timezone-aware")
        now = now.astimezone(timezone.utc)
        directory = self.directory.absolute()
        folder_id = _identity(archive_entry(directory, directory=True))
        key_id = _key_identity(directory)
        if not hmac.compare_digest(self.key, self._load_key(create=False)):
            raise ValueError("archive key changed before preflight")
        active = _resident_active(directory, now)
        records = []
        total = 0
        for path in directory.iterdir():
            if path.name == ARCHIVE_KEY_FILE:
                continue
            info = archive_entry(path)
            if _PENDING.fullmatch(path.name):
                active = True
                continue
            if not _RECORD.fullmatch(path.name):
                raise ValueError("unexpected archive record filename")
            if len(records) >= max_records:
                raise ValueError("archive record limit exceeded")
            records.append((path.stem, _identity(info)))
            total += info.st_size

        oldest = None
        invalid = future = 0
        expired = []
        if not active:
            for record_id, expected in records:
                try:
                    saved_at = self.authenticated_time(record_id)
                except (InvalidTag, ValueError, TypeError, KeyError, OverflowError, RecursionError):
                    invalid += 1
                    continue
                if _identity(archive_entry(directory / f"{record_id}.enc")) != expected:
                    raise ValueError("archive record changed during preflight")
                if saved_at > now:
                    future += 1
                    continue
                oldest = max(oldest or 0, int((now - saved_at).total_seconds()))
                if saved_at <= now - self.retention:
                    expired.append((record_id, expected))
        if (_identity(archive_entry(directory, directory=True)) != folder_id
                or _key_identity(directory) != key_id):
            raise ValueError("archive changed during preflight")
        return RetentionPlan(directory, folder_id, key_id, now, self.retention, active,
                             len(records), total, oldest, tuple(expired), invalid, future)

    def apply_retention(self, plan: RetentionPlan, *,
                        check_scope: Callable[[], None] | None = None,
                        on_removed: Callable[[int], None] | None = None) -> int:
        """Reauthenticate each candidate and stop at the first change or error."""
        plan.require_valid()
        if plan.active or not plan.expired:
            return 0
        directory = self.directory.absolute()
        if directory != plan.directory or self.retention != plan.retention:
            raise ValueError("archive retention plan does not match target")
        folder_id = plan.folder_id
        has_pending_write = _pending_write_check(directory)

        def check_directory() -> None:
            if check_scope is not None:
                check_scope()
            if (_identity(archive_entry(directory, directory=True)) != folder_id
                    or _key_identity(directory) != plan.key_id
                    or _resident_active(directory, plan.now)):
                raise ValueError("archive changed or became active")

        check_directory()
        for record_id, expected in plan.expired:
            if not _RECORD.fullmatch(f"{record_id}.enc"):
                raise ValueError("unexpected archive record filename")
            path = directory / f"{record_id}.enc"
            if (_identity(archive_entry(path)) != expected
                    or self.authenticated_time(record_id) > plan.now - self.retention):
                raise ValueError("archive record changed after preflight")
            check_directory()
            if _identity(archive_entry(path)) != expected:
                raise ValueError("archive record changed during deletion")
            # Consecutive updates on Windows can share a directory timestamp.
            if has_pending_write():
                raise ValueError("archive write in progress")
            path.unlink()
            try:
                # Capture our own directory change immediately. Changes during
                # reporting (including a new pending write) must invalidate the
                # next deletion, not become part of its expected identity.
                updated = _identity(archive_entry(directory, directory=True))
                if updated[:2] != folder_id[:2]:
                    raise ValueError("archive directory replaced during deletion")
                folder_id = updated
            finally:
                if on_removed is not None:
                    on_removed(expected[2])
        return len(plan.expired)

    def prune(self, *, now: datetime | None = None, dry_run: bool = True) -> int:
        """Preview by default. Only explicit execution removes authenticated records."""
        if type(dry_run) is not bool:
            raise ValueError("dry_run must be boolean")
        plan = self.plan_retention(now=now)
        plan.require_valid()
        if dry_run:
            return len(plan.expired)
        return self.apply_retention(plan)


def _plaintext_suffix(kind: str, payload: bytes, filename: str | None) -> str:
    if filename is not None:
        suffix = Path(filename).suffix.lower()
        if _SAFE_SUFFIX.fullmatch(suffix) and suffix not in {".enc", ".tmp"}:
            return suffix
        return ".bin"
    if kind in {"model_request", "tool_command"}:
        if payload.lstrip()[:1] in (b"{", b"["):
            return ".json"
    if b"\x00" not in payload:
        try:
            payload.decode("utf-8")
            return ".txt"
        except UnicodeDecodeError:
            pass
    return ".bin"


class PlaintextRequestArchive:
    """Durable, unencrypted local snapshots stored directly as readable files.

    Each snapshot writes the exact raw bytes to ``<record_id><ext>`` alongside
    a UTF-8 JSON metadata sidecar ``<record_id>.meta.json``. No encryption or
    DPAPI wrapping is applied. Callers must keep the archive directory out of
    Git tracking and release artifacts.
    """

    def __init__(self, directory: Path, *, retention_days: int = RETENTION_DAYS,
                 create: bool = True):
        if type(retention_days) is not int or not 1 <= retention_days <= 365:
            raise ValueError("invalid retention")
        if type(create) is not bool:
            raise ValueError("create must be boolean")
        self.directory = Path(directory)
        self.retention = timedelta(days=retention_days)
        if create:
            self.directory.mkdir(parents=True, exist_ok=True)
        archive_entry(self.directory, directory=True)
        self.key = self._load_key(create=create)

    def _load_key(self, *, create: bool) -> bytes:
        path = self.directory / PLAINTEXT_KEY_FILE
        if not create or path.exists():
            info = archive_entry(path)
            if not 0 < info.st_size <= 256:
                raise ValueError("invalid plaintext archive key file")
            key = bytes.fromhex(path.read_text(encoding="ascii").strip())
        else:
            candidate = secrets.token_bytes(32)
            encoded = (candidate.hex() + "\n").encode("ascii")
            try:
                with path.open("xb") as stream:
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
                key = candidate
            except FileExistsError:
                return self._load_key(create=False)
        if len(key) != 32:
            raise ValueError("invalid archive key")
        return key

    def keyed_digest(self, data: bytes) -> str:
        subkey = hmac.new(self.key, b"transpect.codex-collection/1.0", hashlib.sha256).digest()
        return hmac.new(subkey, data, hashlib.sha256).hexdigest()

    def save(self, kind: str, payload: bytes, *, now: datetime | None = None,
             filename: str | None = None, allow_large_model_request: bool = False) -> ArchiveReceipt:
        if kind not in {"model_request", "attachment", "tool_command"}:
            raise ValueError("unsupported snapshot kind")
        if allow_large_model_request and kind != "model_request":
            raise ValueError("large model request flag requires model_request kind")
        limit = (MODEL_REQUEST_MAX_BYTES if kind == "model_request" and allow_large_model_request
                 else MAX_SNAPSHOT_BYTES)
        if filename is not None:
            if (kind != "attachment" or not isinstance(filename, str)
                    or not 1 <= len(filename) <= 255 or Path(filename).name != filename
                    or any(ch in filename for ch in ("/", "\\", "\0", ":"))):
                raise ValueError("invalid attachment snapshot filename")
            limit = file_byte_limit(filename)
        minimum = 0 if kind == "attachment" and filename is not None else 1
        if not isinstance(payload, bytes) or not minimum <= len(payload) <= limit:
            raise ValueError("invalid snapshot size")
        now = now or datetime.now(timezone.utc)
        if now.tzinfo is None:
            raise ValueError("snapshot time must be timezone-aware")
        record_id = uuid.uuid4().hex
        receipt = ArchiveReceipt(record_id, kind, hashlib.sha256(payload).hexdigest(),
                                 len(payload), now.isoformat())
        payload_name = f"{record_id}{_plaintext_suffix(kind, payload, filename)}"
        payload_final = self.directory / payload_name
        payload_tmp = self.directory / f".{record_id}.payload.tmp"
        meta = vars(receipt).copy()
        meta["payload_file"] = payload_name
        if filename is not None:
            meta["filename"] = filename
        if len(payload) > MAX_SNAPSHOT_BYTES:
            if kind == "model_request":
                meta["large_model_request"] = True
            else:
                meta["large_text"] = True
        meta_bytes = (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        meta_final = self.directory / f"{record_id}.meta.json"
        meta_tmp = self.directory / f".{record_id}.meta.tmp"
        payload_written = False
        try:
            with payload_tmp.open("xb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(payload_tmp, payload_final)
            payload_written = True
            with meta_tmp.open("xb") as stream:
                stream.write(meta_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(meta_tmp, meta_final)
        except Exception:
            payload_tmp.unlink(missing_ok=True)
            meta_tmp.unlink(missing_ok=True)
            if payload_written:
                payload_final.unlink(missing_ok=True)
            raise
        return receipt

    def _decode(self, record_id: str) -> tuple[ArchiveReceipt, bytes]:
        if len(record_id) != 32 or any(c not in "0123456789abcdef" for c in record_id):
            raise ValueError("invalid record id")
        meta_path = self.directory / f"{record_id}.meta.json"
        meta_size = archive_entry(meta_path).st_size
        if meta_size > 8192:
            raise ValueError("invalid archive header")
        fields = json.loads(meta_path.read_text(encoding="utf-8"))
        if not isinstance(fields, dict):
            raise ValueError("invalid archive header")
        payload_file = fields.pop("payload_file", None)
        fields.pop("filename", None)
        large_text = fields.pop("large_text", False)
        large_model_request = fields.pop("large_model_request", False)
        if (not isinstance(payload_file, str) or Path(payload_file).name != payload_file
                or not payload_file.startswith(f"{record_id}.")
                or payload_file == f"{record_id}.meta.json"
                or any(ch in payload_file for ch in ("/", "\\", "\0", ":"))):
            raise ValueError("invalid archive payload file")
        receipt = ArchiveReceipt(**fields)
        if receipt.record_id != record_id:
            raise ValueError("archive record mismatch")
        limit = (LARGE_TEXT_MAX_BYTES if large_text is True and receipt.kind == "attachment"
                 else MODEL_REQUEST_MAX_BYTES if large_model_request is True and receipt.kind == "model_request"
                 else MAX_SNAPSHOT_BYTES)
        minimum = 0 if receipt.kind == "attachment" else 1
        payload_path = self.directory / payload_file
        size = archive_entry(payload_path).st_size
        if not minimum <= size <= limit:
            raise ValueError("invalid snapshot size")
        with payload_path.open("rb") as stream:
            payload = stream.read(size + 1)
        if (len(payload) != size or len(payload) != receipt.body_bytes
                or hashlib.sha256(payload).hexdigest() != receipt.body_sha256):
            raise ValueError("archive body mismatch")
        return receipt, payload

    def read(self, record_id: str) -> tuple[ArchiveReceipt, bytes]:
        receipt, payload = self._decode(record_id)
        saved_at = datetime.fromisoformat(receipt.saved_at)
        now = datetime.now(timezone.utc)
        if saved_at.tzinfo is None or saved_at > now:
            raise ValueError("invalid archive record time")
        if saved_at <= now - self.retention:
            raise ValueError("archive record expired")
        return receipt, payload
