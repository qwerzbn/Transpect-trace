"""Text extraction must not discard malformed bytes or unrecognised RTF content."""
import codecs
from types import SimpleNamespace

import pytest

from transpect_trace.protect import file_extract, text_extract
from transpect_trace.protect.file_extract import UninspectableFile
from transpect_trace.protect.text_extract import decode_text


@pytest.mark.parametrize("encoding", [
    "utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "gbk", "gb18030",
])
def test_decode_complete_document_without_catalog_hints(encoding):
    text = "客户资料，内部统计\nquarterly report\nemail=test@example.org\n"
    if encoding == "gb18030":
        text += "𠀀"
    assert decode_text("file.txt", text.encode(encoding)) == text


@pytest.mark.parametrize("marker,encoding", [
    (codecs.BOM_UTF16_BE, "utf-16-be"), (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF32_LE, "utf-32-le"),
])
def test_bom_takes_priority_even_without_ascii_characters(marker, encoding):
    assert decode_text("a.txt", marker + "用户".encode(encoding)) == "用户"


@pytest.mark.parametrize("name", ["LICENSE", ".env", "data.env", "config.ENV", "source.txt"])
def test_plain_text_and_embedded_nul_keep_complete_tail(name):
    text = "record start\0email=private@example.org\0record end"
    assert decode_text(name, text.encode()) == text


def test_empty_content_is_only_valid_for_explicit_plain_text():
    assert decode_text("empty.txt", b"") == ""
    for name in ("empty", "empty.env", "empty.rtf", "empty.csv"):
        with pytest.raises(UninspectableFile):
            decode_text(name, b"")


@pytest.mark.parametrize("raw", [
    b"%PDF-1.3\n%\x93\x8c\x8b\x9e\n", b"PK\x03\x04hello", b"\xff\x00",
    b"\xfe\xff\x00", b"\x00" * 1024, b"\x00\x08x", b"public\x00\x00text",
    b"plain\xff\xfe\x80\xc0\xaf", b"public" + b"\0" * 6,
    codecs.BOM_UTF8 + "客户资料".encode("gb18030"),
    "Customer".encode("utf-16") + b"encoded-as-ascii",
    "中文".encode() + "业务".encode("gbk"),
    "Customer".encode("utf-16-le")[:-1], "Customer".encode("utf-16-le") + b"\x00\x00",
    b"{\\rtf1\\ansi plain}", b"empty\x00", b"\x80",
])
def test_ambiguous_or_malformed_input_is_not_treated_as_clean_text(raw):
    with pytest.raises(UninspectableFile):
        decode_text("unknown.txt", raw)


def test_rtf_recovers_unicode_and_joined_runs():
    assert decode_text("doc.rtf", br"{\rtf1\ansi public}") == "public"
    data = (br"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}\f0\fs22 "
            br"\u20013?\u25991?\par user{\b name}@example.org" b"\r\n"
            br"\line \u-26352?\tab \{in\}\\}")
    assert decode_text("doc.rtf", data) == "Arial;\n中文\nusername@example.org\n餐\t{in}\\"


@pytest.mark.parametrize("bad", [
    b"not rtf", br"{\rtf1\ansi broken", br"{\rtf1\ansi ok}tail",
    br"{\rtf1\ansi \object xyz}", br"{\rtf1\ansi \bin3 abc}",
    br"{\rtf1\ansi \u888888?}", br"{\rtf1\ansi \uc2\u1234??}",
    br"{\rtf1\ansi \u1234!}", br"{\rtf1\ansi \'41}",
    br"{\rtf1\ansi \u-10240?}", br"{\rtf1\ansi \u0?}",
    br"{\rtf1\ansi " + b"{" * 80 + b"x" + b"}" * 81,
])
def test_rtf_unknown_or_incomplete_constructs_reject_whole_file(bad):
    with pytest.raises(UninspectableFile):
        decode_text("doc.rtf", bad)


def test_text_limits_apply_to_source_and_utf8_output(monkeypatch):
    monkeypatch.setattr(file_extract, "MAX_FILE_BYTES", 8)
    monkeypatch.setattr(file_extract, "MAX_EXTRACTED_BYTES", 8)
    assert decode_text("sample.txt", b"12345678") == "12345678"
    with pytest.raises(UninspectableFile):
        decode_text("sample.txt", b"123456789")
    with pytest.raises(UninspectableFile):
        decode_text("sample.txt", "客户资料".encode("gbk"))


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 4, 7, 32])
def test_incremental_utf8_preserves_whole_codepoints_and_no_overlap(monkeypatch, chunk_size):
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", chunk_size)
    document = " \n\t中文𠀀aé🔑b\r\n" * 12
    parts = list(text_extract.iter_utf8_chunks(document.encode("utf-8-sig")))
    assert len(parts) > 1 and all(parts)
    assert "".join(parts) == document


def test_large_text_limit_does_not_raise_regular_file_limits(monkeypatch):
    assert text_extract.LARGE_TEXT_MAX_BYTES == 100 * 1024 * 1024
    assert text_extract.UTF8_CHUNK_BYTES == 1024 * 1024
    monkeypatch.setattr(text_extract, "LARGE_TEXT_MAX_BYTES", 8)
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", 3)
    monkeypatch.setattr(file_extract, "MAX_FILE_BYTES", 2)
    assert list(text_extract.iter_utf8_chunks(b"12345678")) == ["123", "456", "78"]
    with pytest.raises(UninspectableFile):
        next(text_extract.iter_utf8_chunks(b"123456789"))
    with pytest.raises(UninspectableFile):
        decode_text("regular.txt", b"12345678")


@pytest.mark.parametrize("bad", [
    b"", b"\xef\xbb", codecs.BOM_UTF8, b" \t\r\n  ", "\u3000".encode(),
    b"abc\x00def", b"abc\x1fdef", "abc\u0085def".encode(), b"abc\xff",
    b"PK\x03\x04", b"BZh123", b"abc\xf0\x90", bytearray(b"abc"),
    b" \t \n  %PDF-1.3", b" " * 35 + br"{\rtf1\ansi hidden}",
    codecs.BOM_UTF8 + " \u3000 %PDF-1.7".encode(),
])
def test_large_text_rejects_unsupported_input_across_boundaries(monkeypatch, bad):
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", 2)
    with pytest.raises(UninspectableFile):
        list(text_extract.iter_utf8_chunks(bad))


def test_large_text_checks_late_errors_after_yield(monkeypatch):
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", 4)
    iterator = text_extract.iter_utf8_chunks(b"abcdxy\xe2\x82")
    assert next(iterator) == "abcd"
    with pytest.raises(UninspectableFile):
        list(iterator)


def test_large_text_deadline_applies_before_and_between_chunks(monkeypatch):
    monkeypatch.setattr(text_extract, "UTF8_CHUNK_BYTES", 4)
    now = 0.0
    monkeypatch.setattr(text_extract, "time", SimpleNamespace(monotonic=lambda: now))
    with pytest.raises(TimeoutError):
        next(text_extract.iter_utf8_chunks(b"abcd", deadline=now))
    iterator = text_extract.iter_utf8_chunks(b"abcdefgh", deadline=1.0)
    assert next(iterator) == "abcd"
    now = 1.5
    with pytest.raises(TimeoutError):
        next(iterator)
