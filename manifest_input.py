"""Read one local manifest. Archive members are never written to disk."""

import json
import os
import stat
import struct
import zipfile
import zlib
from pathlib import Path
from typing import BinaryIO

MIB = 1024 * 1024
MAX_BYTES = MIB
MAX_PACKAGE = 16 * MIB
MAX_EXPANDED = 64 * MIB
MAX_ENTRIES = 2048
ZIP_MAGIC = b"PK\x03\x04"


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON property")
        obj[key] = value
    return obj


def _invalid_number(value):
    raise ValueError(f"invalid JSON number: {value}")


def _zip_offset(stream: BinaryIO, size: int) -> int:
    """Locate the payload. Reading a CRX header does not verify its signature."""
    stream.seek(0)
    header = stream.read(12)
    if header[:4] != b"Cr24":
        return 0
    if len(header) != 12:
        raise ValueError("truncated CRX header")
    version, header_size = struct.unpack_from("<II", header, 4)
    if version != 3:
        raise ValueError("only CRX version 3 is supported")
    offset = 12 + header_size
    if offset + 4 > size:
        raise ValueError("invalid CRX header length")
    stream.seek(offset)
    if stream.read(4) != ZIP_MAGIC:
        raise ValueError("missing CRX ZIP payload")
    return offset


def _manifest_entry(archive: zipfile.ZipFile, offset: int) -> zipfile.ZipInfo:
    entries = archive.infolist()
    if len(entries) > MAX_ENTRIES:
        raise ValueError("archive has too many entries")
    if entries and min(item.header_offset for item in entries) != offset:
        raise ValueError("unexpected archive prefix")
    seen = set()
    total = 0
    manifest = None
    for item in entries:
        raw = item.orig_filename
        path = raw.removesuffix("/")
        if ("\\" in raw or ":" in raw or "\x00" in raw
                or any(part in ("", ".", "..") for part in path.split("/"))):
            raise ValueError("unsafe archive path")
        key = path.casefold()
        if key in seen:
            raise ValueError("duplicate archive path")
        seen.add(key)
        kind = stat.S_IFMT(item.external_attr >> 16)
        expected = stat.S_IFDIR if item.is_dir() else stat.S_IFREG
        if kind not in (0, expected):
            raise ValueError("archive links and special files are unsupported")
        if item.flag_bits & 1:
            raise ValueError("encrypted archive entry")
        total += item.file_size
        if total > MAX_EXPANDED:
            raise ValueError("archive exceeds the 64 MiB expanded size limit")
        if raw == "manifest.json":
            manifest = item
    if manifest is None:
        raise ValueError("archive needs a root manifest.json")
    if manifest.file_size > MAX_BYTES:
        raise ValueError("manifest exceeds the 1 MiB input limit")
    if manifest.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ValueError("unsupported manifest compression")
    return manifest


def _archive_data(stream: BinaryIO, size: int) -> bytes:
    if size > MAX_PACKAGE:
        raise ValueError("archive exceeds the 16 MiB input limit")
    offset = _zip_offset(stream, size)
    try:
        with zipfile.ZipFile(stream) as archive:
            entry = _manifest_entry(archive, offset)
            with archive.open(entry) as source:
                data = source.read(MAX_BYTES + 1)
            if len(data) != entry.file_size:
                raise ValueError("inconsistent archive manifest length")
            return data
    except (zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error,
            struct.error, UnicodeDecodeError) as exc:
        raise ValueError("invalid or unsupported archive") from exc


def load_manifest(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        magic = stream.read(4)
        stream.seek(0)
        if magic in (b"Cr24", ZIP_MAGIC) or path.suffix.lower() in (".zip", ".crx"):
            data = _archive_data(stream, size)
        else:
            data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("manifest exceeds the 1 MiB input limit")
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_keys,
                      parse_constant=_invalid_number)
