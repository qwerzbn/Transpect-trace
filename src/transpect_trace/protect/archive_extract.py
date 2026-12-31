"""Read supported archives entirely in memory. No member is executed or written.

One budget covers the whole tree. Only the gate's normal non-archive parser
interprets file content. A failed member invalidates the entire inspection.
"""
from __future__ import annotations

import bz2
from collections.abc import Callable
from copy import copy
from dataclasses import dataclass, field
from io import BytesIO
import lzma
from pathlib import PurePosixPath
import stat
import struct
import tarfile
import time
import zipfile
import zlib

from . import file_extract


MAX_DEPTH = 5
MAX_MEMBERS = 500
MAX_EXPANDED_BYTES = 32 * 1024 * 1024
_CHUNK = 64 * 1024
_XZ_MEMORY = 64 * 1024 * 1024
_TAR_ALIASES = {".tgz": ".gz", ".tbz2": ".bz2", ".txz": ".xz"}
_ARCHIVE_SUFFIXES = {".zip", ".tar", ".gz", ".bz2", ".xz", *_TAR_ALIASES}


def is_archive(name: str) -> bool:
    return PurePosixPath(name).suffix.casefold() in _ARCHIVE_SUFFIXES


def archive_signature(data: bytes) -> str | None:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return ".zip"
    if data.startswith(b"\x1f\x8b\x08"):
        return ".gz"
    if data.startswith(b"\xfd7zXZ\x00"):
        return ".xz"
    if data.startswith(b"BZh") and data[4:10] == b"1AY&SY":
        return ".bz2"
    if len(data) % 512 == 0 and data[257:263] in (b"ustar\0", b"ustar "):
        return ".tar"
    return None


def _require(condition: bool, reason: str = "malformed archive") -> None:
    if not condition:
        raise file_extract.UninspectableFile(reason)


def _safe_name(name: str, seen: set[str]) -> None:
    parts = name.removesuffix("/").split("/")
    key = name.casefold().removesuffix("/")
    _require("\\" not in name and ":" not in name and not any(ord(c) < 32 for c in name)
             and all(p and not p.endswith((".", " ")) for p in parts)
             and key not in seen, "unsafe or duplicate archive member")
    seen.add(key)


def _zip_directory(data: bytes, remaining: int, *, names: set[bytes] | None = None) -> int:
    """Bound the directory before ZipFile materializes an object per entry."""
    # This reader does not accept split volumes, comments, ZIP64 or prepended data.
    _require(data.startswith(b"PK\x03\x04") and data[-22:-18] == b"PK\x05\x06")
    _require(data[-42:-38] != b"PK\x06\x07", "unsupported ZIP64")
    disk, start_disk, local_count, count, size, offset, comment = struct.unpack_from("<4H2LH", data, -18)
    _require(disk == start_disk == comment == 0 and local_count == count and offset + size == len(data) - 22)
    _require(count <= remaining, "archive member count limit")
    cursor = offset
    for _ in range(count):
        _require(data[cursor:cursor + 4] == b"PK\x01\x02" and cursor + 46 <= len(data) - 22)
        name_len, extra_len, comment_len = struct.unpack_from("<3H", data, cursor + 28)
        _require(0 < name_len <= 4096 and extra_len <= 4096 and not comment_len)
        if names is not None:
            names.add(data[cursor + 46:cursor + 46 + name_len].lower())
        cursor += 46 + name_len + extra_len
    _require(cursor == len(data) - 22)
    return offset


def _zip_span(data: bytes, info: zipfile.ZipInfo, start: int) -> tuple[int, int]:
    """Require contiguous records and consistent local and directory headers."""
    kind = stat.S_IFMT(info.external_attr >> 16)
    _require(kind in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG), "special ZIP member")
    _require(info.header_offset == start and data[start:start + 4] == b"PK\x03\x04")
    flags, method, crc, packed, size, n, x = struct.unpack_from("<HH4xLLLHH", data, start + 6)
    _require(flags == info.flag_bits and method == info.compress_type and not flags & ~0x80F)
    _require(method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED), "unsupported ZIP method")
    if method == zipfile.ZIP_STORED:
        _require(info.compress_size == info.file_size + (12 if flags & 1 else 0))
    _require(info.filename == info.orig_filename and x <= 4096)
    encoding = "utf-8" if flags & 0x800 else "cp437"
    _require(data[start + 30:start + 30 + n].decode(encoding) == info.filename)
    begin = start + 30 + n + x
    end = begin + info.compress_size
    expected = (info.CRC, info.compress_size, info.file_size)
    if flags & 8:
        if data[end:end + 4] == b"PK\x07\x08":
            end += 4
        _require(struct.unpack_from("<3L", data, end) == expected)
        end += 12
    else:
        _require((crc, packed, size) == expected)
    return begin, end


def _zip_entries(data: bytes, archive: zipfile.ZipFile, directory: int):
    seen: set[str] = set()
    cursor = 0
    for item in sorted(archive.infolist(), key=lambda entry: entry.header_offset):
        _safe_name(item.filename, seen)
        begin, cursor = _zip_span(data, item, cursor)
        _require(cursor <= directory)
        yield item, begin
    _require(cursor == directory)


def _check_time(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("archive inspection deadline")


def _inflate(data: bytes, method: str, maximum: int, deadline: float | None) -> bytes:
    """Bound each read, including when the compressed size is very small."""
    if method == ".xz":
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=_XZ_MEMORY)
    elif method == ".bz2":
        decoder = bz2.BZ2Decompressor()
    else:
        decoder = zlib.decompressobj(31 if method == ".gz" else -15)
    cursor = 0
    out = BytesIO()
    pending = b""
    while not decoder.eof:
        _check_time(deadline)
        if not pending and getattr(decoder, "needs_input", True):
            pending = data[cursor:cursor + _CHUNK]
            _require(bool(pending), "truncated compressed stream")
            cursor += len(pending)
        chunk = decoder.decompress(pending, min(_CHUNK, maximum + 1 - out.tell()))
        pending = getattr(decoder, "unconsumed_tail", b"")
        out.write(chunk)
        if out.tell() > maximum:
            _require(method != "deflate", "archive member length mismatch")
            _require(out.tell() <= file_extract.MAX_FILE_BYTES, "archive member size limit")
            raise file_extract.UninspectableFile("archive expanded size limit")
    _require(not decoder.unused_data and cursor == len(data), "trailing compressed stream data")
    return out.getvalue()


def _zip_payload(data: bytes, item: zipfile.ZipInfo, begin: int, deadline: float | None) -> bytes:
    """Require the full unencrypted stream, even when Office handles the XML."""
    payload = data[begin:begin + item.compress_size]
    if item.compress_type == zipfile.ZIP_DEFLATED:
        # ZipExtFile silently truncates its view to the declared file_size.
        payload = _inflate(payload, "deflate", item.file_size, deadline)
    _require(len(payload) == item.file_size and zlib.crc32(payload) == item.CRC)
    return payload


@dataclass
class _Reader:
    extract_member: Callable[..., str]
    deadline: float | None
    password: bytes | None = field(repr=False)
    spans: list[tuple[int, int, str]] | None = None
    resolve_member: Callable[[str, bytes], str] | None = None
    members: int = 0
    format_mismatches: int = 0
    expanded: int = 0
    text_bytes: int = 0
    char_cursor: int = 0
    leaf_seconds: float = 0.0
    texts: list[str] = field(default_factory=list, repr=False)

    def check_time(self) -> None:
        _check_time(self.deadline)

    def reserve(self, size: int) -> None:
        self.check_time()
        self.members += 1
        _require(self.members <= MAX_MEMBERS, "archive member count limit")
        _require(size >= 0)
        _require(size <= file_extract.MAX_FILE_BYTES, "archive member size limit")
        self.expanded += size
        _require(self.expanded <= MAX_EXPANDED_BYTES, "archive expanded size limit")

    def read_zip(self, data: bytes, depth: int, trail: str = "") -> None:
        directory = _zip_directory(data, MAX_MEMBERS - self.members)
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for item, begin in _zip_entries(data, archive, directory):
                self.reserve(item.file_size)
                if item.flag_bits & 1:
                    _require(bool(self.password), "encrypted ZIP")
                    # Read at most one byte past the declared size to detect a
                    # truncated view. The original directory entry stays intact.
                    checked = copy(item)
                    checked.file_size += 1
                    with archive.open(checked, pwd=self.password) as stream:
                        out = BytesIO()
                        while block := stream.read(_CHUNK):
                            self.check_time()
                            out.write(block)
                        payload = out.getvalue()
                    _require(len(payload) == item.file_size and zlib.crc32(payload) == item.CRC)
                else:
                    payload = _zip_payload(data, item, begin, self.deadline)
                if item.is_dir():
                    _require(not payload)
                else:
                    self.visit(item.filename, payload, depth + 1, trail)

    def read_tar(self, data: bytes, depth: int, trail: str = "") -> None:
        seen: set[str] = set()
        cursor = 0
        _require(len(data) % 512 == 0)
        with tarfile.open(fileobj=BytesIO(data), mode="r:") as archive:
            for item in archive:
                self.reserve(item.size)
                _require(item.offset == cursor and item.offset_data >= cursor + 512)
                _require(item.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                         and item.sparse is None and not item.linkname, "special TAR member")
                _safe_name(item.name, seen)
                end = item.offset_data + item.size
                cursor = (end + 511) // 512 * 512
                _require(cursor <= len(data) and not any(data[end:cursor]))
                if item.isdir():
                    _require(not item.size)
                else:
                    self.visit(item.name, data[item.offset_data:end], depth + 1, trail)
        # tarfile can stop at a bad record after a valid first file.
        _require(len(data) - cursor >= 1024 and data.count(b"\0", cursor) == len(data) - cursor)

    def account_embedded_package(self, suffix: str, data: bytes, depth: int) -> None:
        if suffix in (".docx", ".xlsx", ".pptx"):
            # The normal Office parser handles XML semantics. Include its
            # expansion in the same cumulative budget as the parent archives.
            _require(depth <= MAX_DEPTH, "archive depth limit")
            _zip_directory(data, MAX_MEMBERS - self.members)
            with zipfile.ZipFile(BytesIO(data)) as package:
                for item in package.infolist():
                    self.reserve(item.file_size)
            return
        if archive_signature(data):
            raise file_extract.UninspectableFile("archive format mismatch")

    def visit(self, name: str, data: bytes, depth: int, trail: str = "") -> None:
        self.check_time()
        # Resolve before choosing a branch or reserving Office parts. Keep the
        # original member name for evidence, and the same reader for all layers.
        resolved = self.resolve_member(name, data) if depth > 1 and self.resolve_member else name
        if resolved != name:
            self.format_mismatches += 1
        path = PurePosixPath(resolved)
        suffix = path.suffix.casefold()
        member_label = f"{trail}!{name}" if trail else name
        if suffix not in _ARCHIVE_SUFFIXES:
            self.account_embedded_package(suffix, data, depth)
            leaf_spans: list[tuple[int, int, str]] | None = [] if self.spans is not None else None
            t0 = time.perf_counter()
            if leaf_spans is not None:
                try:
                    text = self.extract_member(path.name, data, leaf_spans)
                except TypeError:
                    text = self.extract_member(path.name, data)
            else:
                text = self.extract_member(path.name, data)
            self.leaf_seconds += time.perf_counter() - t0
            self.check_time()
            self.text_bytes += len(text.encode("utf-8")) + bool(self.texts)
            _require(self.text_bytes <= file_extract.MAX_EXTRACTED_BYTES, "archive extracted text limit")
            if self.texts:
                self.char_cursor += 1
            base = self.char_cursor
            self.char_cursor += len(text)
            if self.spans is not None and text:
                if leaf_spans:
                    for s, e, lbl in leaf_spans:
                        tag = f"archive:{member_label}" if lbl == "text:body" else f"archive:{member_label}!{lbl}"
                        self.spans.append((base + s, base + e, tag))
                else:
                    self.spans.append((base, self.char_cursor, f"archive:{member_label}"))
            self.texts.append(text)
            return
        _require(depth <= MAX_DEPTH, "archive depth limit")
        count = len(self.texts)
        next_trail = member_label if depth > 1 else ""
        if suffix == ".zip":
            self.read_zip(data, depth, next_trail)
        elif suffix == ".tar":
            self.read_tar(data, depth, next_trail)
        else:
            limit = min(MAX_EXPANDED_BYTES - self.expanded, file_extract.MAX_FILE_BYTES)
            payload = _inflate(data, _TAR_ALIASES.get(suffix, suffix), limit, self.deadline)
            self.reserve(len(payload))
            inner = path.stem + (".tar" if suffix in _TAR_ALIASES else "")
            self.visit(inner, payload, depth + 1, next_trail)
        self.check_time()
        _require(len(self.texts) > count, "empty archive")


def extract_archive(name: str, data: bytes, *, extract_member: Callable[..., str],
                    deadline: float | None = None, password: str | None = None,
                    timings: dict | None = None,
                    resolve_member: Callable[[str, bytes], str] | None = None,
                    spans: list[tuple[int, int, str]] | None = None) -> str:
    """Extract all regular members or raise. The callback handles non-archives only."""
    _require(is_archive(name) and isinstance(data, bytes) and bool(data))
    _require(len(data) <= file_extract.MAX_FILE_BYTES, "archive member size limit")
    started = time.perf_counter()
    reader = _Reader(extract_member, deadline, password.encode("utf-8") if password else None,
                     spans=spans, resolve_member=resolve_member)
    try:
        reader.visit(name, data, 1)
        result = "\n".join(reader.texts)
        reader.check_time()
        if timings is not None:
            decompress_ms = max(0.0, (time.perf_counter() - started - reader.leaf_seconds) * 1000)
            timings["decompress_ms"] = round(timings.get("decompress_ms", 0.0) + decompress_ms, 3)
            timings["archive_members_scanned"] = reader.members
            timings["archive_expanded_bytes"] = reader.expanded
        return result
    except (TimeoutError, file_extract.UninspectableFile):
        raise
    except (zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError, zlib.error, struct.error,
            EOFError, OSError, ValueError, RuntimeError, OverflowError) as error:
        raise file_extract.UninspectableFile("archive parse failure") from error
    finally:
        if timings is not None:
            # Count only members reached, even if a subsequent part is invalid.
            # Never overwrite the outer file's format or copy member names.
            timings["archive_format_mismatches"] = reader.format_mismatches
