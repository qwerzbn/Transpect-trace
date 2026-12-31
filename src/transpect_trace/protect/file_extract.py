"""Bounded extraction of text from supported outbound file bytes.

This module never follows a path from a request.  The caller supplies the exact
bytes that a send gate has captured, so inspection and authorization use the
same immutable snapshot.
"""
from __future__ import annotations

from io import BytesIO
from pathlib import PurePath
import time
from xml.parsers import expat
from zipfile import BadZipFile, ZipFile

from defusedxml import ElementTree as SafeET
from pypdf import PdfReader

from .file_limits import STANDARD_FILE_BYTES, has_pdf_signature

MAX_FILE_BYTES = STANDARD_FILE_BYTES
MAX_EXTRACTED_BYTES = 16 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_ZIP_PARTS = 1024
MAX_PDF_PAGES = 500
MAX_ARCHIVE_PDF_PAGES = 100
MAX_XML_DEPTH = 64
MAX_XML_NODES = 250_000


class UninspectableFile(ValueError):
    """The complete, supported textual content could not be established."""


_TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".jsonl",
    ".yaml", ".yml", ".toml", ".xml", ".html", ".htm", ".css",
    ".js", ".jsx", ".ts", ".tsx", ".py", ".rs", ".go", ".java",
    ".c", ".h", ".cpp", ".hpp", ".cs", ".sql", ".sh", ".ps1",
    ".log", ".ini", ".cfg",
}
_OOXML_ROOTS = {
    ".docx": "word/document.xml",
    ".xlsx": "xl/workbook.xml",
    ".pptx": "ppt/presentation.xml",
}
_OOXML_MAIN_TYPES = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
}
_IMAGE_EXTENSIONS = {".bmp", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".webp", ".gif"}
_FORMAT_ALIASES = {".jpeg": ".jpg", ".tiff": ".tif", ".tgz": ".gz", ".tbz2": ".bz2", ".txz": ".xz"}
_UNINSPECTABLE_PARTS = (
    "/media/", "/embeddings/", "/externallinks/", "/activex/",
    "/oleobjects/", "vbaproject", "customxml/",
)
_TEXT_NODES = frozenset(("t", "v", "f", "instrText", "delText"))
_TEXT_GROUPS = frozenset(("p", "si", "is", "c", "root"))
_TEXT_ATTRIBUTES = frozenset((
    "title", "description", "descr", "name", "tooltip", "keywords", "subject",
))


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _read_xml(payload: bytes, deadline: float | None):
    depth = count = 0
    parser = SafeET.iterparse(BytesIO(payload), events=("start", "end"), forbid_dtd=True)
    for event, _ in parser:
        if event == "start":
            count += 1
            depth += 1
            if depth > MAX_XML_DEPTH or count > MAX_XML_NODES:
                raise UninspectableFile("Office XML structure limit")
            if count % 256 == 0 and deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("Office XML deadline")
        else:
            depth -= 1
    return parser.root


def _ooxml_text(root, part_name: str, deadline: float | None = None) -> list[str]:
    """Extract independent fields and adjacent runs without joining XML IDs.

    Whole-part concatenation turns unrelated style numbers, colors and
    relationship IDs into apparent card numbers and high-entropy secrets.
    """
    values: list[str] = []
    metadata = part_name.startswith("docprops/")
    grouped_bytes = 0
    for index, element in enumerate(root.iter()):
        if index % 256 == 0 and deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Office text deadline")
        name = _local_name(element.tag)
        if (element.text and element.text.strip()
                and (name in _TEXT_NODES or metadata)):
            values.append(element.text)
        for key, value in element.attrib.items():
            field = _local_name(key).casefold()
            if (value and (field in _TEXT_ATTRIBUTES or
                           any(word in value.casefold() for word in
                               ("password=", "secret=", "api_key=", "token=")))):
                values.append(f"{field}={value}")
        if name in _TEXT_GROUPS:
            runs = [child.text for child in element.iter() if child is not element
                    and _local_name(child.tag) in _TEXT_NODES and child.text]
            if len(runs) > 1:
                grouped_bytes += sum(len(text.encode("utf-8")) for text in runs)
                if grouped_bytes > MAX_EXTRACTED_BYTES:
                    raise UninspectableFile("Office extracted text limit")
                values.append("".join(runs))
    return values


def _bounded_text(text: str) -> str:
    if len(text.encode("utf-8")) > MAX_EXTRACTED_BYTES:
        raise UninspectableFile("extracted text limit")
    if not text.strip():
        raise UninspectableFile("empty or image-only content")
    return text


_SECRET_ATTR_HINTS = ("password=", "secret=", "api_key=", "token=")


def _extract_ooxml_part_fast(
    payload: bytes,
    part_name: str,
    *,
    is_rels: bool,
    extension: str,
    deadline: float | None = None,
) -> list[str]:
    """Single-pass streaming pyexpat parser with strict DTD/entity rejection.

    Avoids building an ElementTree DOM and eliminates quadratic subtree walks
    while enforcing the exact same depth, node, size, and external-target bounds.
    """
    values: list[str] = []
    metadata = part_name.startswith("docprops/")
    manifest = part_name == "[content_types].xml"
    depth = count = grouped_bytes = 0
    stack: list[list] = []
    active_groups: list[list[str]] = []
    local_cache: dict[str, str] = {}
    attr_cache: dict[str, str] = {}
    text_nodes = _TEXT_NODES
    text_groups = _TEXT_GROUPS
    text_attrs = _TEXT_ATTRIBUTES
    secret_hints = _SECRET_ATTR_HINTS

    def forbid(*_args):
        raise UninspectableFile("Office XML DTD or entity forbidden")

    def start_element(tag: str, attrs: dict[str, str]) -> None:
        nonlocal depth, count
        count += 1
        depth += 1
        if depth > MAX_XML_DEPTH or count > MAX_XML_NODES:
            raise UninspectableFile("Office XML structure limit")
        if (count & 511) == 0 and deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Office XML deadline")
        if stack:
            stack[-1][1] = True
        local = local_cache.get(tag)
        if local is None:
            local = tag.rsplit("}", 1)[-1]
            local_cache[tag] = local
        if manifest:
            if depth == 1 and local != "Types":
                raise UninspectableFile("invalid Office manifest")
            if local == "Override":
                part = attrs.get("PartName", "").removeprefix("/")
                content_type = attrs.get("ContentType", "").casefold()
                if part in _OOXML_ROOTS.values() or content_type in _OOXML_MAIN_TYPES.values():
                    if part != _OOXML_ROOTS[extension] or content_type != _OOXML_MAIN_TYPES[extension]:
                        raise UninspectableFile("inconsistent Office manifest")
        if attrs:
            if is_rels and attrs.get("TargetMode", "").casefold() == "external":
                raise UninspectableFile("Office external relationship")
            for key, value in attrs.items():
                if not value:
                    continue
                field = attr_cache.get(key)
                if field is None:
                    field = key.rsplit("}", 1)[-1].casefold()
                    attr_cache[key] = field
                if field in text_attrs:
                    values.append(f"{field}={value}")
                elif "=" in value:
                    lowered = value.lower()
                    if any(word in lowered for word in secret_hints):
                        values.append(f"{field}={value}")
        want_text = metadata or (local in text_nodes)
        is_group = local in text_groups
        group_runs = [] if is_group else None
        stack.append([local, False, [] if want_text else None, group_runs])
        if group_runs is not None:
            active_groups.append(group_runs)

    def char_data(chunk: str) -> None:
        top = stack[-1]
        if not top[1] and top[2] is not None:
            top[2].append(chunk)

    def end_element(_tag: str) -> None:
        nonlocal depth, grouped_bytes
        depth -= 1
        local, _has_child, text_parts, group_runs = stack.pop()
        if text_parts:
            text = text_parts[0] if len(text_parts) == 1 else "".join(text_parts)
            if text.strip():
                values.append(text)
            if local in text_nodes and active_groups:
                for runs in active_groups:
                    if runs is not group_runs:
                        runs.append(text)
        if group_runs is not None:
            active_groups.pop()
            if len(group_runs) > 1:
                joined = "".join(group_runs)
                grouped_bytes += len(joined.encode("utf-8"))
                if grouped_bytes > MAX_EXTRACTED_BYTES:
                    raise UninspectableFile("Office extracted text limit")
                values.append(joined)

    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = forbid
    parser.EntityDeclHandler = forbid
    parser.UnparsedEntityDeclHandler = forbid
    parser.NotationDeclHandler = forbid
    parser.ExternalEntityRefHandler = forbid
    parser.StartElementHandler = start_element
    parser.CharacterDataHandler = char_data
    parser.EndElementHandler = end_element
    parser.Parse(payload, True)
    return values


def _pdf_needs_ocr(page) -> bool:
    # Inline images live in the page stream, outside the XObject dictionary.
    # Avoid parsing every content-stream operator unless the raw stream bytes
    # actually contain the `BI` inline-image operator prefix.
    stream = page.get_contents()
    image = False
    if stream is not None:
        raw = stream.get_data()
        if b"BI" in raw:
            image = any(op == b"INLINE IMAGE" for _, op in stream.operations)
    resources = page.get("/Resources")
    if not resources:
        return image
    resources = resources.get_object()
    xobjects = resources.get("/XObject")
    if not xobjects:
        return image
    for item in xobjects.get_object().values():
        obj = item.get_object()
        if obj.get("/Subtype") == "/Image":
            image = True
        else:
            raise UninspectableFile("unsupported PDF object")
    return image


def _call_ocr(ocr, ext: str, payload: bytes, *, deadline: float | None, timings: dict | None,
              spans: list[tuple[int, int, str]] | None) -> str:
    if spans is not None:
        try:
            return ocr(ext, payload, deadline=deadline, timings=timings, spans=spans)
        except TypeError:
            pass
    return ocr(ext, payload, deadline=deadline, timings=timings)


def _extract_pdf(data: bytes, *, password: str | None = None, deadline: float | None = None,
                 ocr=None, timings=None, archived: bool = False,
                 spans: list[tuple[int, int, str]] | None = None) -> str:
    started = time.perf_counter()
    try:
        reader = PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted and (not password or not reader.decrypt(password)):
            raise UninspectableFile("encrypted PDF")
        page_limit = MAX_ARCHIVE_PDF_PAGES if archived else MAX_PDF_PAGES
        if not 0 < len(reader.pages) <= page_limit:
            raise UninspectableFile("PDF page limit")
        root = reader.trailer.get("/Root")
        if root:
            catalog = root.get_object()
            if any(name in catalog for name in ("/EmbeddedFiles", "/AcroForm", "/JavaScript", "/Names")):
                raise UninspectableFile("PDF embedded or interactive content")
        pages: list[str] = []
        cursor = 0

        def append_chunk(chunk: str, label: str) -> None:
            nonlocal cursor
            if pages:
                cursor += 1
            start = cursor
            pages.append(chunk)
            cursor += len(chunk)
            if spans is not None and chunk:
                spans.append((start, cursor, label))

        if reader.metadata:
            append_chunk("\n".join(str(value) for value in reader.metadata.values() if value is not None),
                         "pdf:metadata")
        size = sum(len(value.encode("utf-8")) for value in pages)
        needs_ocr = False
        for page_index, page in enumerate(reader.pages, 1):
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("PDF inspection deadline")
            if page.get("/Annots"):
                raise UninspectableFile("PDF annotation or image content")
            image = _pdf_needs_ocr(page)
            if image and ocr is None:
                raise UninspectableFile("PDF annotation or image content")
            needs_ocr |= image
            text = page.extract_text()
            if not image and (not text or not text.strip()):
                raise UninspectableFile("PDF page without extractable text")
            append_chunk(text or "", f"pdf:page={page_index}")
            size += len(pages[-1].encode("utf-8"))
            if size > MAX_EXTRACTED_BYTES:
                raise UninspectableFile("PDF extracted text limit")
        if needs_ocr:
            if reader.is_encrypted:
                raise UninspectableFile("encrypted PDF with images")
            ocr_spans: list[tuple[int, int, str]] = []
            ocr_text = _call_ocr(ocr, ".pdf", data, deadline=deadline, timings=timings,
                                 spans=ocr_spans if spans is not None else None)
            if pages:
                cursor += 1
            base = cursor
            pages.append(ocr_text)
            cursor += len(ocr_text)
            if spans is not None and ocr_text:
                if ocr_spans:
                    spans.extend((base + s, base + e, lbl) for s, e, lbl in ocr_spans)
                else:
                    spans.append((base, cursor, "pdf:ocr"))
        result = _bounded_text("\n".join(pages))
        if timings is not None:
            timings["pdf_pages_scanned"] = timings.get("pdf_pages_scanned", 0) + len(reader.pages)
            ocr_ms = float(timings.get("ocr_ms", 0.0))
            total_ms = (time.perf_counter() - started) * 1000
            timings["parse_ms"] = round(timings.get("parse_ms", 0.0) + max(0.0, total_ms - ocr_ms), 3)
        return result
    except (UninspectableFile, TimeoutError):
        raise
    except Exception as error:
        raise UninspectableFile("PDF parse failure") from error


def _excel_note_values(root) -> list[str]:
    """Accept only note drawings. Read their strings as well as the actual comments XML."""
    allowed = {"xml", "shapelayout", "idmap", "shapetype", "stroke", "path", "shape", "fill",
               "shadow", "textbox", "div", "ClientData", "MoveWithCells", "SizeWithCells",
               "AutoFill", "Row", "Column", "Anchor", "Visible"}
    notes = 0
    values = []
    for element in root.iter():
        tag = _local_name(element.tag)
        if tag not in allowed:
            raise UninspectableFile("unsupported Office part")
        if tag == "ClientData":
            if element.get("ObjectType") != "Note":
                raise UninspectableFile("unsupported Office part")
            notes += 1
        for key, value in element.attrib.items():
            if _local_name(key).lower() in {"href", "src", "macro", "relid"} or "url(" in value.lower():
                raise UninspectableFile("unsupported Office part")
            values.append(value)
        values.extend(t for t in (element.text, element.tail) if t)
    if not notes:
        raise UninspectableFile("unsupported Office part")
    return values


def _extract_ooxml(data: bytes, extension: str, *, deadline: float | None = None,
                   timings=None, spans: list[tuple[int, int, str]] | None = None) -> str:
    from .archive_extract import _zip_directory, _zip_entries, _zip_payload

    started = time.perf_counter()
    try:
        directory = _zip_directory(data, MAX_ZIP_PARTS)
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if not 0 < len(entries) <= MAX_ZIP_PARTS:
                raise UninspectableFile("Office part limit")
            names = [entry.filename for entry in entries if not entry.is_dir()]
            if _OOXML_ROOTS[extension] not in names or "[Content_Types].xml" not in names:
                raise UninspectableFile("incomplete Office package")
            total_uncompressed = text_size = cursor = 0
            chunks: list[str] = []
            for entry, begin in _zip_entries(data, archive, directory):
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("Office inspection deadline")
                name = entry.filename
                lower = name.casefold()
                if entry.flag_bits & 1:
                    raise UninspectableFile("unsafe or encrypted Office part")
                if entry.is_dir():
                    if entry.file_size or _zip_payload(data, entry, begin, deadline):
                        raise UninspectableFile("nonempty Office directory")
                    continue
                notes = (extension == ".xlsx" and lower.startswith("xl/drawings/")
                         and lower.endswith(".vml") and any(n.startswith("xl/comments/") for n in names))
                if (any(marker in "/" + lower for marker in _UNINSPECTABLE_PARTS)
                        or not (notes or lower.endswith((".xml", ".rels")))):
                    raise UninspectableFile("unsupported Office part")
                total_uncompressed += entry.file_size
                if (entry.file_size > MAX_FILE_BYTES or total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES
                        or entry.file_size > max(1, entry.compress_size) * 200):
                    raise UninspectableFile("Office decompression limit")
                payload = _zip_payload(data, entry, begin, deadline)
                if notes:
                    root = _read_xml(payload, deadline)
                    values = _excel_note_values(root)
                else:
                    values = _extract_ooxml_part_fast(
                        payload, lower, is_rels=lower.endswith(".rels"), extension=extension, deadline=deadline
                    )
                if values:
                    # Each value remains delimited; only runs in one paragraph,
                    # cell or shared string are additionally joined above.
                    text_size += sum(len(value.encode("utf-8")) for value in values)
                    if text_size > MAX_EXTRACTED_BYTES:
                        raise UninspectableFile("Office extracted text limit")
                    if chunks:
                        cursor += 1
                    part_start = cursor
                    joined_part = "\n".join(values)
                    cursor += len(joined_part)
                    if spans is not None:
                        spans.append((part_start, cursor, f"office:{name}"))
                    chunks.extend(values)
            result = _bounded_text("\n".join(chunks))
            if timings is not None:
                timings["parse_ms"] = round(timings.get("parse_ms", 0.0) + (time.perf_counter() - started) * 1000, 3)
            return result
    except (UninspectableFile, TimeoutError):
        raise
    except (BadZipFile, RuntimeError, ValueError, KeyError, OSError) as error:
        raise UninspectableFile("Office parse failure") from error
    except Exception as error:
        raise UninspectableFile("Office parse failure") from error


def _signature_extension(data: bytes, declared: str) -> str | None:
    """Select one parser. A signature never substitutes for a successful parse."""
    from .archive_extract import MAX_MEMBERS, _zip_directory, archive_signature

    archive = archive_signature(data)
    if archive == ".zip":
        # Only inspect a bounded central directory, never search compressed
        # bytes for filenames or start decompressing during classification.
        names: set[bytes] = set()
        _zip_directory(data, max(MAX_ZIP_PARTS, MAX_MEMBERS), names=names)
        roots = [ext for ext, root in _OOXML_ROOTS.items() if root.encode("ascii") in names]
        manifest = b"[content_types].xml" in names
        if manifest and len(roots) == 1:
            return roots[0]
        if manifest or roots or declared in _OOXML_ROOTS:
            raise UninspectableFile("incomplete or ambiguous Office package")
        return ".zip"
    if data.startswith(b"%PDF-"):
        # A reader may accept a valid first document and silently skip a tail.
        if archive or not has_pdf_signature(data):
            raise UninspectableFile("PDF trailing data or missing EOF")
        return ".pdf"
    if archive:
        return archive
    if data.startswith(br"{\rtf"):
        return ".rtf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith((b"II*\0", b"MM\0*")):
        return ".tif"
    if data.startswith(b"BM") and data[6:10] == b"\0" * 4:
        return ".bmp"
    if data.startswith(b"RIFF") and len(data) >= 12 and data[8:12] == b"WEBP":
        return ".webp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    return None


def _parser_name(name: str, data: bytes, *, timings: dict | None = None) -> str:
    """Return an in-memory parser hint. Never change the original name or bytes."""
    declared = PurePath(name).suffix.casefold()
    detected = _signature_extension(data, declared)
    mismatch = detected is not None and detected != _FORMAT_ALIASES.get(declared, declared)
    if timings is not None:
        # Do not copy arbitrary extensions or member names into audit fields.
        timings["detected_format"] = detected[1:] if detected else "unknown"
        timings["format_mismatch"] = int(mismatch)
    return (name or "file") + detected if mismatch else name


def extract_text(name: str, data: bytes, *, deadline: float | None = None, password: str | None = None,
                 ocr=None, timings=None, spans: list[tuple[int, int, str]] | None = None) -> str:
    """Return fully inspected text, or reject the supplied file snapshot."""
    from .archive_extract import extract_archive, is_archive
    from .text_extract import decode_text

    detect_started = time.perf_counter()
    if not isinstance(data, bytes) or len(data) > MAX_FILE_BYTES:
        raise UninspectableFile("file size or type limit")
    if deadline is not None and time.monotonic() > deadline:
        raise TimeoutError("file inspection deadline")
    name = _parser_name(name, data, timings=timings)
    archived = is_archive(name)
    if timings is not None:
        timings["format_detection_ms"] = round(
            timings.get("format_detection_ms", 0.0) + (time.perf_counter() - detect_started) * 1000, 3
        )

    def leaf(member: str, payload: bytes, leaf_spans: list[tuple[int, int, str]] | None = None) -> str:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("file inspection deadline")
        ext = PurePath(member).suffix.casefold()
        if not payload and ext != ".txt":
            raise UninspectableFile("empty file")
        if ext in _TEXT_EXTENSIONS or ext in ("", ".env", ".rtf"):
            t0 = time.perf_counter()
            text = decode_text(member, payload)
            if timings is not None:
                if not archived and ext != ".rtf":
                    timings["detected_format"] = "text"
                key = "parse_ms" if ext == ".rtf" else "text_decode_ms"
                timings[key] = round(timings.get(key, 0.0) + (time.perf_counter() - t0) * 1000, 3)
            if leaf_spans is not None and text:
                leaf_spans.append((0, len(text), "rtf:body" if ext == ".rtf" else "text:body"))
            return text
        if ext == ".pdf":
            return _extract_pdf(payload, password=password, deadline=deadline, ocr=ocr, timings=timings,
                                archived=archived, spans=leaf_spans)
        if ext in _OOXML_ROOTS:
            return _extract_ooxml(payload, ext, deadline=deadline, timings=timings, spans=leaf_spans)
        if ocr is not None and ext in _IMAGE_EXTENSIONS:
            ocr_spans: list[tuple[int, int, str]] = []
            text = _bounded_text(_call_ocr(ocr, ext, payload, deadline=deadline, timings=timings,
                                           spans=ocr_spans if leaf_spans is not None else None))
            if leaf_spans is not None and text:
                if ocr_spans:
                    leaf_spans.extend(ocr_spans)
                else:
                    leaf_spans.append((0, len(text), "ocr:image"))
            return text
        raise UninspectableFile("unsupported file format")

    if archived:
        return extract_archive(name, data, extract_member=leaf, resolve_member=_parser_name,
                               deadline=deadline, password=password, timings=timings, spans=spans)
    return leaf(name, data, spans)
