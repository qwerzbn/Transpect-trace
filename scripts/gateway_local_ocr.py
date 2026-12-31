"""Backwards-compatible benchmark entry point for local Windows OCR."""
from __future__ import annotations

from transpect_trace.protect.local_ocr import (
    LazyLocalOCR,
    LocalOCR,
    MAX_DOCUMENT_PIXELS,
    MAX_LINE_CROPS,
    MAX_PAGES,
    MAX_PIXELS,
    MAX_TEXT,
    build_ocr,
)

__all__ = [
    "LazyLocalOCR",
    "LocalOCR",
    "MAX_DOCUMENT_PIXELS",
    "MAX_LINE_CROPS",
    "MAX_PAGES",
    "MAX_PIXELS",
    "MAX_TEXT",
    "build_ocr",
]
