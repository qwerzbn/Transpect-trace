"""Strict, bounded text decoding. The caller never supplies a guessed encoding."""
from __future__ import annotations

import codecs
from collections.abc import Iterator
from io import StringIO
from pathlib import PurePath
import re
import time

from . import file_extract
from .file_limits import LARGE_TEXT_MAX_BYTES


UTF8_CHUNK_BYTES = 1024 * 1024
_BINARY_PREFIXES = (
    b"%PDF-", b"PK\x03\x04", b"PK\x05\x06", b"\xd0\xcf\x11\xe0", b"\x89PNG",
    b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c",
)
_CONTROLS = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffe\uffff]")
_CJK_RUN = re.compile(r"[\u3400-\u9fff]{2}")
_UTF8_CJK_RUN = re.compile(rb"(?:[\xe4-\xe9][\x80-\xbf]{2}){2}")
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{16}")
_RTF_HEADER = r"{\rtf1\ansi"
_RTF_TOKEN = re.compile(r"\\([A-Za-z]+)(-?[0-9]+)? ?|\\([\\{}])|[{}]|[^{}\\]+")
_RTF_FORMAT = {"deff", "f", "fs", "b", "i", "ul", "ulnone", "plain", "pard"}
_RTF_SPACE = {"par": "\n", "line": "\n", "tab": "\t"}


def iter_utf8_chunks(data: bytes, *, deadline: float | None = None) -> Iterator[str]:
    """Yield disjoint text chunks. A decision requires successful exhaustion.

    Only standalone UTF-8 TXT and JSONL files use this limit. A partial read can
    still end in a decoding error, invalid header or expired deadline.
    """
    if not isinstance(data, bytes) or len(data) > LARGE_TEXT_MAX_BYTES:
        raise file_extract.UninspectableFile("large text size or type limit")
    if data.startswith(_BINARY_PREFIXES):
        raise file_extract.UninspectableFile("empty or non-text content")

    decoder = codecs.getincrementaldecoder("utf-8-sig")(errors="strict")
    prefix = ""
    # The final iteration supplies empty input to flush any pending UTF-8 bytes.
    for start in range(0, len(data) + UTF8_CHUNK_BYTES, UTF8_CHUNK_BYTES):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("large text inspection deadline")
        final = start >= len(data)
        try:
            text = decoder.decode(data[start:start + UTF8_CHUNK_BYTES], final=final)
        except UnicodeDecodeError:
            raise file_extract.UninspectableFile("invalid UTF-8 text") from None
        if final and decoder.getstate()[0]:
            raise file_extract.UninspectableFile("incomplete UTF-8 signature")
        if not text:
            continue
        if "\0" in text or _CONTROLS.search(text):
            raise file_extract.UninspectableFile("non-text control characters")
        # The first nonblank characters may span several chunks, including
        # leading whitespace larger than the window. Retain just the signature.
        if len(prefix) < 5:
            candidate = text if prefix else text.lstrip()
            prefix += candidate[:5 - len(prefix)]
            if prefix.startswith(("%PDF-", r"{\rtf", "BZh")):
                raise file_extract.UninspectableFile("mislabeled document")
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("large text inspection deadline")
        yield text
    if not prefix:
        raise file_extract.UninspectableFile("empty or non-text content")


def _decode_wide(data: bytes, encoding: str) -> str:
    text = data.decode(encoding)
    if "\0" in text or _ASCII_RUN.search(data):
        raise file_extract.UninspectableFile("invalid or mixed text encoding")
    return text


def _decode_plain(data: bytes) -> str:
    # UTF-32LE starts with the UTF-16LE signature. A broken declaration is final.
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return _decode_wide(data, "utf-32")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return _decode_wide(data, "utf-16")
    if data.startswith(codecs.BOM_UTF8):
        if b"\0" in data:
            raise file_extract.UninspectableFile("ambiguous NUL bytes")
        return data.decode("utf-8-sig")
    if b"\0" in data:
        # Require substantial, consistently aligned high-byte zeroes. A few
        # isolated NULs in UTF-8 must never truncate the remainder of the file.
        odd, even = data[1::2].count(0), data[::2].count(0)
        high, low = max(odd, even), min(odd, even)
        if high >= 4 and high * 8 >= len(data) and high > 16 * low:
            return _decode_wide(data, "utf-16-le" if odd > even else "utf-16-be")
        if (high + low > max(2, len(data) // 256) or b"\0\0" in data
                or data.startswith(b"\0") or data.endswith(b"\0")):
            raise file_extract.UninspectableFile("ambiguous NUL bytes")
        return data.decode("utf-8")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        # GB18030 covers GBK. Decline obvious mixtures and opaque byte strings,
        # even when the legacy codec happens to accept their byte pairs.
        if _UTF8_CJK_RUN.search(data) or codecs.BOM_UTF8 in data:
            raise file_extract.UninspectableFile("invalid or mixed text encoding") from None
        text = data.decode("gb18030")
        if not _CJK_RUN.search(text) or text.encode("gb18030") != data:
            raise file_extract.UninspectableFile("ambiguous text encoding")
        return text


def _decode_rtf(data: bytes) -> str:
    """Accept simple ASCII RTF with UTF-16 escapes and one '?' fallback only.

    Reject unsupported destinations, escapes and objects instead of skipping
    their payload. Keep the text of the font table separate from body runs.
    """
    raw = data.decode("ascii").rstrip(" \t\r\n")
    pos = len(_RTF_HEADER)
    if not raw.startswith(_RTF_HEADER) or not raw.startswith(("\\", "{", " "), pos):
        raise file_extract.UninspectableFile("invalid RTF header")
    out = StringIO()
    if raw[pos] == " ":
        pos += 1
    depth = 1
    in_fonts = False
    tokens = 0
    while pos < len(raw):
        tokens += 1
        if tokens > 262_144 or depth > 64:
            raise file_extract.UninspectableFile("RTF structure limit")
        token = _RTF_TOKEN.match(raw, pos)
        if not depth or not token:
            raise file_extract.UninspectableFile("invalid RTF structure")
        pos = token.end()
        word, arg, escaped = token.groups()
        if escaped:
            out.write(escaped)
        elif word == "u":
            if not arg or len(arg) > 6 or not -32768 <= int(arg) <= 32767 or raw[pos:pos + 1] != "?":
                raise file_extract.UninspectableFile("invalid RTF Unicode escape")
            out.write(chr(int(arg) & 0xffff))
            pos += 1
        elif word == "fonttbl" and depth == 2 and not arg:
            in_fonts = True
        elif word in _RTF_SPACE and not arg:
            out.write(_RTF_SPACE[word])
        elif word:
            if (word == "uc" and arg == "1") or (word in _RTF_FORMAT and len(arg or "") <= 6):
                continue
            raise file_extract.UninspectableFile("unsupported RTF control")
        elif token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth -= 1
            if in_fonts and depth == 1:
                out.write("\n")
                in_fonts = False
        else:
            out.write(token[0].replace("\r", "").replace("\n", ""))
    if depth:
        raise file_extract.UninspectableFile("unclosed RTF group")
    return out.getvalue()


def decode_text(name: str, data: bytes) -> str:
    """Decode a complete supported text snapshot or reject the entire file."""
    suffix = PurePath(name).suffix.lower()
    if not isinstance(data, bytes) or len(data) > file_extract.MAX_FILE_BYTES:
        raise file_extract.UninspectableFile("file size or type limit")
    if not data and suffix == ".txt":
        return ""
    if not data or data.startswith(_BINARY_PREFIXES):
        raise file_extract.UninspectableFile("empty or non-text content")
    try:
        text = _decode_rtf(data) if suffix == ".rtf" else _decode_plain(data)
        if _CONTROLS.search(text) or (suffix == ".rtf" and "\0" in text):
            raise file_extract.UninspectableFile("non-text control characters")
        if suffix != ".rtf" and text.lstrip().startswith(("%PDF-", r"{\rtf")):
            raise file_extract.UninspectableFile("mislabeled document")
        return file_extract._bounded_text(text)
    except UnicodeError:
        raise file_extract.UninspectableFile("invalid or unsupported text encoding") from None
