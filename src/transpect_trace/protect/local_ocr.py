"""Bounded, lazy local Windows OCR for image and scanned-PDF file inspection.

OCR dependencies are imported on first use or during explicit worker warmup.
Basic startup never loads ML/OCR modules, and any missing component or resource
overflow fails closed for material that requires OCR.
"""
from __future__ import annotations

import asyncio
from io import BytesIO
import math
import os
import re
import threading
import time

from .file_extract import UninspectableFile

OCR_MODES = frozenset(("auto", "on", "off"))
OCR_ENV = "TRANSPECT_GATEWAY_OCR"
MAX_PAGES = 24
MAX_PIXELS = 20_000_000
MAX_DOCUMENT_PIXELS = 90_000_000
MAX_TEXT = 1_000_000
MAX_LINE_CROPS = 128
OCR_MAX_CONCURRENCY = max(2, min(8, os.cpu_count() or 4))
_CJK = r"\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef"
_CJK_SPACE = re.compile(rf"(?<=[{_CJK}])[ \t]+(?=[{_CJK}])")


def _normalize_ocr_line(text: str) -> str:
    """Collapse spaces WinRT zh-Hans-CN OCR inserts between adjacent CJK glyphs."""
    return _CJK_SPACE.sub("", text)


def _needs_latin_ocr(text: str) -> bool:
    """Run RapidOCR only on predominantly Latin/ASCII token lines (not CJK/numeric table rows)."""
    stripped = text.strip()
    latin_letters = sum(1 for ch in stripped if ch.isascii() and ch.isalpha())
    if latin_letters < 6:
        return False
    cjk_chars = sum(1 for ch in stripped if "\u4e00" <= ch <= "\u9fff")
    return cjk_chars <= 2


def resolve_ocr_mode(mode: str | None = None) -> str:
    raw = os.environ.get(OCR_ENV, "auto") if mode is None else mode
    normalized = str(raw).strip().lower()
    if normalized not in OCR_MODES:
        raise ValueError("ocr_mode must be 'auto', 'on', or 'off'")
    return normalized


def _check(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("OCR deadline")


def _dimensions(width: int, height: int) -> None:
    if min(width, height) < 1 or max(width, height) > 10000 or width * height > MAX_PIXELS:
        raise UninspectableFile("OCR pixel limit")


class LocalOCR:
    """In-memory Windows OCR + RapidOCR Latin line recognizer with strict bounds."""

    def __init__(self) -> None:
        import cv2
        import pypdfium2 as pdfium
        from PIL import Image
        from rapidocr_onnxruntime import RapidOCR
        from winrt.windows.globalization import Language
        from winrt.windows.media.ocr import OcrEngine

        self.image = Image
        self.pdfium = pdfium
        self._ocr_engine_cls = OcrEngine
        self._language = Language("zh-Hans-CN")
        self.engine = OcrEngine.try_create_from_language(self._language)
        if self.engine is None:
            raise ValueError("Windows Simplified Chinese OCR component is unavailable")
        self._engines = [self.engine]
        self._rapid_lock = threading.Lock()
        cv2.setNumThreads(1)
        self.recognize_line = RapidOCR(
            intra_op_num_threads=min(4, os.cpu_count() or 2),
            inter_op_num_threads=1,
            print_verbose=False,
            use_det=False,
            use_cls=False,
        )

    def _ensure_engine_pool(self, needed: int) -> list:
        target = max(1, min(needed, OCR_MAX_CONCURRENCY))
        while len(self._engines) < target:
            eng = self._ocr_engine_cls.try_create_from_language(self._language)
            if eng is None:
                break
            self._engines.append(eng)
        return self._engines[:target]

    def _finish_latin_lines(self, gray_image, response, deadline: float | None) -> str:
        lines: list[str] = []
        crops = 0
        for line in response.lines:
            _check(deadline)
            lines.append(_normalize_ocr_line(line.text))
            if not _needs_latin_ocr(line.text):
                continue
            crops += 1
            if crops > MAX_LINE_CROPS:
                raise UninspectableFile("OCR line limit")
            boxes = [w.bounding_rect for w in line.words]
            if not boxes:
                continue
            left, top = min(r.x for r in boxes), min(r.y for r in boxes)
            right = max(r.x + r.width for r in boxes)
            bottom = max(r.y + r.height for r in boxes)
            margin = int((bottom - top) * 0.2)
            area = (
                max(0, left - margin),
                max(0, top - margin),
                min(gray_image.width, right + margin),
                min(gray_image.height, bottom + margin),
            )
            with gray_image.crop(area).convert("RGB") as crop:
                if crop.width > 100 * crop.height:
                    raise UninspectableFile("OCR line aspect limit")
                with self._rapid_lock:
                    candidates, _ = self.recognize_line(crop, use_det=False, use_cls=False)
                lines.extend(text for text, _ in candidates or () if text)
        _check(deadline)
        text = "\n".join(lines)
        if not text.strip():
            raise UninspectableFile("OCR no readable text")
        return text

    async def _ocr_gray_page(self, engine, gray_image, deadline: float | None) -> object:
        from winrt.windows.graphics.imaging import BitmapPixelFormat, SoftwareBitmap
        from winrt.windows.storage.streams import DataWriter

        _check(deadline)
        writer = DataWriter()
        bitmap = None
        try:
            writer.write_bytes(gray_image.tobytes())
            bitmap = SoftwareBitmap.create_copy_from_buffer(
                writer.detach_buffer(), BitmapPixelFormat.GRAY8, gray_image.width, gray_image.height
            )
            return await engine.recognize_async(bitmap)
        finally:
            if bitmap is not None:
                bitmap.close()
            writer.close()

    async def _page(self, image, deadline: float | None) -> str:
        gray = image if image.mode == "L" else image.convert("L")
        try:
            response = await self._ocr_gray_page(self.engine, gray, deadline)
            return self._finish_latin_lines(gray, response, deadline)
        finally:
            if gray is not image:
                gray.close()

    async def _run_pdf_pipelined(self, data: bytes, deadline: float | None) -> list[tuple[int, str]]:
        """Pipeline PDFium grayscale rendering with pooled concurrent WinRT OCR."""
        results: list[tuple[int, str]] = []
        pixels = 0
        with self.pdfium.PdfDocument(data) as pdf:
            page_count = len(pdf)
            if not 1 <= page_count <= MAX_PAGES:
                raise UninspectableFile("OCR page limit")
            engines = self._ensure_engine_pool(page_count)
            pool: asyncio.Queue = asyncio.Queue()
            for eng in engines:
                pool.put_nowait(eng)
            sem = asyncio.Semaphore(len(engines) + 2)
            tasks: list[asyncio.Task] = []

            async def process_one(page_number: int, gray_img) -> tuple[int, str]:
                released = False
                try:
                    eng = await pool.get()
                    try:
                        response = await self._ocr_gray_page(eng, gray_img, deadline)
                    finally:
                        pool.put_nowait(eng)
                    sem.release()
                    released = True
                    text = await asyncio.to_thread(self._finish_latin_lines, gray_img, response, deadline)
                    return page_number, text
                finally:
                    gray_img.close()
                    if not released:
                        sem.release()

            try:
                for index in range(page_count):
                    _check(deadline)
                    await sem.acquire()
                    page = pdf[index]
                    bitmap = None
                    gray_img = None
                    try:
                        width, height = page.get_size()
                        render_w, render_h = math.ceil(width * 2.5), math.ceil(height * 2.5)
                        _dimensions(render_w, render_h)
                        bitmap = page.render(scale=2.5, grayscale=True)
                        gray_img = bitmap.to_pil()
                        _dimensions(gray_img.width, gray_img.height)
                        pixels += gray_img.width * gray_img.height
                        if pixels > MAX_DOCUMENT_PIXELS:
                            raise UninspectableFile("OCR document pixel limit")
                    except Exception:
                        if gray_img is not None:
                            gray_img.close()
                        sem.release()
                        raise
                    finally:
                        if bitmap is not None:
                            bitmap.close()
                        page.close()
                    tasks.append(asyncio.create_task(process_one(index + 1, gray_img)))
                results = list(await asyncio.gather(*tasks))
            except BaseException:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)
                raise
        results.sort(key=lambda item: item[0])
        return results

    async def _run_image_pipelined(self, data: bytes, deadline: float | None) -> list[tuple[int, str]]:
        results: list[tuple[int, str]] = []
        pixels = 0
        with self.image.open(BytesIO(data), formats=["PNG", "JPEG", "TIFF", "BMP", "WEBP", "GIF"]) as image:
            frames = getattr(image, "n_frames", 1)
            if not 1 <= frames <= MAX_PAGES:
                raise UninspectableFile("OCR page limit")
            if frames == 1:
                _check(deadline)
                _dimensions(image.width, image.height)
                pixels += image.width * image.height
                if pixels > MAX_DOCUMENT_PIXELS:
                    raise UninspectableFile("OCR document pixel limit")
                text = await self._page(image, deadline)
                return [(1, text)]

            engines = self._ensure_engine_pool(frames)
            pool: asyncio.Queue = asyncio.Queue()
            for eng in engines:
                pool.put_nowait(eng)
            sem = asyncio.Semaphore(len(engines) + 2)
            tasks: list[asyncio.Task] = []

            async def process_one(page_number: int, gray_img) -> tuple[int, str]:
                released = False
                try:
                    eng = await pool.get()
                    try:
                        response = await self._ocr_gray_page(eng, gray_img, deadline)
                    finally:
                        pool.put_nowait(eng)
                    sem.release()
                    released = True
                    text = await asyncio.to_thread(self._finish_latin_lines, gray_img, response, deadline)
                    return page_number, text
                finally:
                    gray_img.close()
                    if not released:
                        sem.release()

            try:
                for index in range(frames):
                    _check(deadline)
                    await sem.acquire()
                    gray_img = None
                    try:
                        image.seek(index)
                        _dimensions(image.width, image.height)
                        pixels += image.width * image.height
                        if pixels > MAX_DOCUMENT_PIXELS:
                            raise UninspectableFile("OCR document pixel limit")
                        gray_img = image.convert("L")
                    except Exception:
                        if gray_img is not None:
                            gray_img.close()
                        sem.release()
                        raise
                    tasks.append(asyncio.create_task(process_one(index + 1, gray_img)))
                results = list(await asyncio.gather(*tasks))
            except BaseException:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)
                raise
        results.sort(key=lambda item: item[0])
        return results

    def __call__(
        self,
        extension: str,
        data: bytes,
        *,
        deadline: float | None = None,
        timings: dict | None = None,
        spans: list[tuple[int, int, str]] | None = None,
    ) -> str:
        started = time.perf_counter()
        texts: list[str] = []
        chars = offset = 0
        prefix = "pdf:ocr:page=" if extension == ".pdf" else "ocr:page="
        try:
            _check(deadline)
            if extension == ".pdf":
                page_results = asyncio.run(self._run_pdf_pipelined(data, deadline))
            else:
                page_results = asyncio.run(self._run_image_pipelined(data, deadline))
            for page_number, text in page_results:
                chars += len(text)
                if chars > MAX_TEXT:
                    raise UninspectableFile("OCR text limit")
                if texts:
                    offset += 1
                start = offset
                texts.append(text)
                offset += len(text)
                if spans is not None:
                    spans.append((start, offset, f"{prefix}{page_number}"))
            return "\n".join(texts)
        except (UninspectableFile, TimeoutError):
            raise
        except Exception as error:
            raise UninspectableFile("OCR processing failure") from error
        finally:
            if timings is not None:
                timings["ocr_engine"] = "Windows zh-Hans-CN + RapidOCR"
                timings["ocr_pages"] = timings.get("ocr_pages", 0) + len(texts)
                timings["ocr_ms"] = round(
                    timings.get("ocr_ms", 0) + (time.perf_counter() - started) * 1000, 3
                )


class LazyLocalOCR:
    """Defer OCR dependency loading until an OCR request or explicit warmup.

    When Windows OCR components or optional packages are absent, every image or
    scanned PDF fails closed with ``UninspectableFile`` instead of silently
    allowing uninspected pixels.
    """

    def __init__(self, mode: str = "auto") -> None:
        self.mode = resolve_ocr_mode(mode)
        self._instance: LocalOCR | None = None
        self._unavailable_reason: str | None = None

    def _ensure(self) -> LocalOCR:
        if self._instance is not None:
            return self._instance
        if self._unavailable_reason is not None:
            raise UninspectableFile(self._unavailable_reason)
        if os.name != "nt":
            self._unavailable_reason = "OCR component unavailable"
            raise UninspectableFile(self._unavailable_reason)
        try:
            self._instance = LocalOCR()
        except Exception:
            self._unavailable_reason = "OCR component unavailable"
            raise UninspectableFile(self._unavailable_reason) from None
        return self._instance

    def warm(self) -> None:
        """Prepare the same reader used by subsequent scans, without a dummy image."""
        if self.mode == "off":
            return
        try:
            self._ensure()
        except UninspectableFile:
            # _ensure caches the unavailable status. Let ordinary files proceed
            # and surface the error when a document actually requires OCR.
            pass

    def __call__(
        self,
        extension: str,
        data: bytes,
        *,
        deadline: float | None = None,
        timings: dict | None = None,
        spans: list[tuple[int, int, str]] | None = None,
    ) -> str:
        try:
            engine = self._ensure()
        except UninspectableFile:
            if timings is not None:
                timings["ocr_status"] = "unavailable"
            raise
        if timings is not None:
            timings["ocr_status"] = "available"
        return engine(extension, data, deadline=deadline, timings=timings, spans=spans)


def build_ocr(mode: str | None = None):
    resolved = resolve_ocr_mode(mode)
    if resolved == "off":
        return None
    return LazyLocalOCR(resolved)
