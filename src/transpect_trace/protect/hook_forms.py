"""Bounded form views of an already captured local HTTP event. No I/O."""
from __future__ import annotations

from collections.abc import Iterator
from email import policy
from email.errors import MessageError
from email.parser import HeaderParser
from pathlib import PureWindowsPath
import re
from urllib.parse import parse_qsl


_HEADERS = HeaderParser(policy=policy.default.clone(raise_on_defect=True))
_BOUNDARY = re.compile(r"[-A-Za-z0-9'()+_,./:=? ]{1,70}")


def _fields(encoded: str) -> Iterator[tuple[str | None, str]]:
    # Keep both the raw request (checked by the caller) and the decoded
    # values. The latter preserve sentence starts in individual fields.
    for key, value in parse_qsl(encoded, keep_blank_values=True, errors="strict",
                                max_num_fields=256):
        yield None, f"{key}={value}"
        if value:
            yield None, value


def _parts(body: str) -> Iterator[tuple[str | None, str]]:
    delimiter, sep, payload = body.partition("\r\n")
    if not sep or not _BOUNDARY.fullmatch(delimiter[2:]) or delimiter.endswith(" "):
        raise ValueError("Invalid form boundary")
    pieces = payload.split("\r\n" + delimiter, 33)
    if not 2 <= len(pieces) <= 33 or pieces[-1] not in {"--", "--\r\n"}:
        raise ValueError("Unbounded or incomplete form")
    for index, piece in enumerate(pieces[:-1]):
        if index:
            if not piece.startswith("\r\n"):
                raise ValueError("Ambiguous part separator")
            piece = piece[2:]
        header, sep, value = piece.partition("\r\n\r\n")
        if not sep or len(header) > 16384 or len(header.splitlines()) > 64:
            raise ValueError("Invalid form headers")
        part = _HEADERS.parsestr(header + "\r\n\r\n")
        if (part.get_content_disposition() != "form-data" or not part.get_param(
                "name", header="content-disposition")
                or len(part.get_all("Content-Disposition", [])) != 1
                or len(part.get_all("Content-Type", [])) > 1
                or part.get_content_maintype() == "multipart"
                or "Content-Transfer-Encoding" in part or "Content-Encoding" in part
                or part.defects or any(h.defects for h in part.values())):
            raise ValueError("Unsupported form part")
        filename = part.get_filename()
        if filename is not None:
            # Only a parser hint. Never resolve or open a path from a message.
            filename = PureWindowsPath(filename).name
            if not filename or len(filename) > 255 or "\x00" in filename:
                raise ValueError("Invalid form filename")
        yield filename, value


def form_views(target: str, body: str) -> Iterator[tuple[str | None, str]]:
    """The native event carries a target and body, without HTTP credentials."""
    query = target.partition("?")[2].partition(" ")[0]
    if query:
        yield from _fields(query)
    if body.startswith("--") and "content-disposition:" in body[:16500].lower():
        try:
            yield from _parts(body)
        except MessageError as exc:
            raise ValueError("Malformed form headers") from exc
    elif re.match(r"^[\w.+%~-]{1,256}=", body) and "\n" not in body:
        yield from _fields(body)
