"""Offline coverage for the shared, memory-only archive reader."""
import bz2
import gzip
from io import BytesIO
import lzma
import stat
import struct
import tarfile
import time
import zipfile

import pytest

from transpect_trace.protect import archive_extract as reader
from transpect_trace.protect.file_extract import UninspectableFile


def _zip(*entries, method=zipfile.ZIP_DEFLATED):
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=method) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buf.getvalue()


def _tar(*entries):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "other.txt"
            else:
                info.size = len(data)
            archive.addfile(info, BytesIO(data or b""))
    return buf.getvalue()


def _read(name, data, **kwargs):
    def extract_member(filename, payload):
        if not filename.endswith(".txt"):
            raise UninspectableFile("unsupported member")
        return payload.decode("utf-8")

    return reader.extract_archive(name, data, extract_member=extract_member, **kwargs)


def test_memory_only_archive_checks_inner_members_without_treating_names_as_content(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    nested = _tar(("审核/十月 明细.txt", b"last entry"))
    data = _zip(("private-marker.txt", b"report"), ("nested.tar.gz", gzip.compress(nested)))
    assert reader.is_archive("a.ZIP") and not reader.is_archive("a.docx")
    assert _read("archive.ZIP", data) == "report\nlast entry"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("name,compress", [("a.txt.gz", gzip.compress), ("a.txt.bz2", bz2.compress),
                                           ("a.txt.xz", lzma.compress)])
def test_streams_are_complete_and_bounded(monkeypatch, name, compress):
    plain = b"a" * 300_000 + b" end"
    packed = compress(plain)
    assert _read(name, packed) == plain.decode()
    for damaged in (packed[:-4], packed + b"extra", packed + packed):
        with pytest.raises(UninspectableFile):
            _read(name, damaged)
    monkeypatch.setattr(reader, "MAX_EXPANDED_BYTES", len(plain) - 1)
    with pytest.raises(UninspectableFile, match="archive expanded size limit"):
        _read(name, packed)


@pytest.mark.parametrize("pack", [_zip, _tar])
def test_skipped_members_and_unsupported_entries_cannot_pass(pack):
    for name in ("../file.txt", "c:/file.txt", "/file.txt", "A.txt", "tail.bin"):
        data = pack(("a.txt", b"first"), (name, b"second"))
        with pytest.raises(UninspectableFile):
            _read("a.tar" if pack is _tar else "a.zip", data)


def test_no_special_members():
    link = zipfile.ZipInfo("symlink.txt")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(UninspectableFile):
        _read("a.zip", _zip((link, b"file.txt")))
    with pytest.raises(UninspectableFile):
        _read("a.tar", _tar(("link.txt", None)))


def test_absolute_expansion_and_entry_limits_apply_across_layers(monkeypatch):
    inner = _zip(("a.txt", b"a" * 64))
    data = _zip(("b.txt", b"b"), ("inner.zip", inner))
    monkeypatch.setattr(reader, "MAX_EXPANDED_BYTES", 65 + len(inner))
    monkeypatch.setattr(reader, "MAX_MEMBERS", 3)
    monkeypatch.setattr(reader, "MAX_DEPTH", 2)
    assert _read("a.zip", data) == "b\n" + "a" * 64
    with monkeypatch.context() as context:
        context.setattr(reader, "MAX_EXPANDED_BYTES", 64 + len(inner))
        with pytest.raises(UninspectableFile, match="archive expanded size limit"):
            _read("a.zip", data)
    with monkeypatch.context() as context:
        context.setattr(reader, "MAX_MEMBERS", 2)
        with pytest.raises(UninspectableFile, match="archive member count limit"):
            _read("a.zip", data)
    monkeypatch.setattr(reader, "MAX_DEPTH", 1)
    with pytest.raises(UninspectableFile, match="archive depth limit"):
        _read("a.zip", data)


def test_embedded_office_packages_share_the_expansion_budget(monkeypatch):
    inner = _zip(("word/document.xml", b"x" * 600))
    data = _zip(("a.docx", inner), ("b.docx", inner))
    monkeypatch.setattr(reader, "MAX_EXPANDED_BYTES", 2 * (len(inner) + 600) - 1)
    with pytest.raises(UninspectableFile, match="archive expanded size limit"):
        reader.extract_archive("a.zip", data, extract_member=lambda *_: "public")


def test_relabelled_archive_cannot_pass_via_a_text_member():
    data = _zip(("not-a-file.txt", _tar(("nested.txt", b"private"))))
    with pytest.raises(UninspectableFile):
        reader.extract_archive("a.zip", data, extract_member=lambda *_: "public")


def test_declared_zip_size_must_match_entire_deflated_stream():
    data = bytearray(_zip(("member.txt", b"visible-hidden")))
    directory = data.index(b"PK\x01\x02")
    for index in (14, directory + 16):
        struct.pack_into("<L", data, index, zipfile.crc32(b"visible"))
        struct.pack_into("<L", data, index + 8, len(b"visible"))
    with pytest.raises(UninspectableFile):
        _read("a.zip", bytes(data))


def test_member_size_and_combined_utf8_text_are_separately_bounded(monkeypatch):
    monkeypatch.setattr(reader.file_extract, "MAX_FILE_BYTES", 4096)
    with pytest.raises(UninspectableFile, match="archive member size limit"):
        _read("a.zip", _zip(("a.txt", b"x" * 4097)))
    data = _zip(("a.txt", "你".encode()), ("b.txt", "好".encode()))
    monkeypatch.setattr(reader.file_extract, "MAX_EXTRACTED_BYTES", 7)
    assert _read("a.zip", data) == "你\n好"
    monkeypatch.setattr(reader.file_extract, "MAX_EXTRACTED_BYTES", 6)
    with pytest.raises(UninspectableFile, match="archive extracted text limit"):
        _read("a.zip", data)


def test_no_unchecked_zip_bytes_and_no_partial_tar_success():
    data = _zip(("a.txt", b"visible"), method=zipfile.ZIP_STORED)
    for damaged in (data[:-1], b"prefix" + data, data + b"tail", data.replace(b"visible", b"xxxxxxx"),
                    _zip(), _zip(("empty/", b""))):
        with pytest.raises(UninspectableFile):
            _read("x.zip", damaged)
    tar = _tar(("a.txt", b"visible"))
    for damaged in (tar[:1024], tar + b"ignored bytes", tar + tar):
        with pytest.raises(UninspectableFile):
            _read("x.tar", damaged)


def test_zip_entry_count_verified_before_constructing_zipfile(monkeypatch):
    data = bytearray(_zip(*[(f"{i}.txt", b"text") for i in range(4)]))
    struct.pack_into("<HH", data, len(data) - 14, 1, 1)
    monkeypatch.setattr(reader, "MAX_MEMBERS", 2)
    monkeypatch.setattr(zipfile, "ZipFile", lambda *_: pytest.fail("unbounded directory parsed"))
    with pytest.raises(UninspectableFile):
        _read("x.zip", bytes(data))


def test_deadline_checked_after_member_callback(monkeypatch):
    now = time.monotonic()
    monkeypatch.setattr(reader.time, "monotonic", lambda: now)

    def callback(name, data):
        nonlocal now
        now += 10
        return "public"

    with pytest.raises(TimeoutError):
        reader.extract_archive("x.zip", _zip(("a.txt", b"payload")), extract_member=callback, deadline=now + 1)
