"""File admission limits shared by the transports and content inspection."""
from pathlib import PurePath

STANDARD_FILE_BYTES = 16 * 1024 * 1024
LARGE_TEXT_MAX_BYTES = 100 * 1024 * 1024
# Accommodates a 16 MiB inline attachment after 4/3 base64 expansion plus context.
MODEL_REQUEST_MAX_BYTES = 32 * 1024 * 1024


_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".gif"})
_DESKTOP_FILE_MARKERS = ("# Files mentioned by the user:", "# Files pasted by the user:")
_DESKTOP_FILE_MARKERS_B = (b"# Files mentioned by the user:", b"# Files pasted by the user:")


def has_inline_attachment(payload: str | bytes | None) -> bool:
    """Cheap pre-parse hint that a model request carries an inline base64 data URL."""
    if isinstance(payload, str):
        lower = payload.casefold()
        pos = lower.find("data:")
        while pos >= 0:
            semi = lower.find(";base64,", pos + 5, pos + 160)
            if semi > pos + 5:
                return True
            pos = lower.find("data:", pos + 5)
        return False
    if isinstance(payload, (bytes, bytearray)):
        lower_b = bytes(payload).lower()
        pos = lower_b.find(b"data:")
        while pos >= 0:
            semi = lower_b.find(b";base64,", pos + 5, pos + 160)
            if semi > pos + 5:
                return True
            pos = lower_b.find(b"data:", pos + 5)
        return False
    return False


def has_desktop_attached_files(payload: str | bytes | None) -> bool:
    """True when a Codex Desktop prompt carries a Ctrl+U/pasted file section."""
    if isinstance(payload, str):
        return any(marker in payload for marker in _DESKTOP_FILE_MARKERS)
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
        return any(marker in raw for marker in _DESKTOP_FILE_MARKERS_B)
    return False


def has_model_attachment(payload: str | bytes | None) -> bool:
    return has_inline_attachment(payload) or has_desktop_attached_files(payload)


def is_large_text_name(name: str) -> bool:
    return isinstance(name, str) and PurePath(name).suffix.casefold() in {".txt", ".jsonl"}


def file_byte_limit(name: str) -> int:
    return LARGE_TEXT_MAX_BYTES if is_large_text_name(name) else STANDARD_FILE_BYTES


def has_pdf_signature(data: bytes) -> bool:
    """Recognize the same lightweight PDF envelope before loading any parser."""
    return data.startswith(b"%PDF-") and data[-1024:].rstrip(b" \t\r\n").endswith(b"%%EOF")


def file_inspection_seconds(name: str, size: int, default: float = 5.0, *, data: bytes | None = None) -> float:
    """Local upper bound only. Enclosing requests may impose an earlier deadline."""
    if is_large_text_name(name) and size > STANDARD_FILE_BYTES:
        return 120.0
    ext = PurePath(name).suffix.casefold() if isinstance(name, str) else ""
    if ext == ".pdf" or (data is not None and has_pdf_signature(data)):
        return 60.0
    if ext in _IMAGE_EXTS:
        return max(default, 30.0)
    return default
