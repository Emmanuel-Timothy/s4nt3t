"""Tools that open files: archives, pictures, sound, PDFs, and files hidden inside others."""

from __future__ import annotations

import bz2
import io
import lzma
import re
import tarfile
import wave
import zipfile
import zlib
from collections.abc import Iterator

from PIL import ExifTags, Image

from .core import GUESS, Hunt, Item, Move, readable, tool

LARGEST = 32_000_000  # bytes unpacked from any one file, so an archive bomb can't fill memory
MOST_FILES = 500
MAGIC = {
    b"PK\x03\x04": "zip",
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpeg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"%PDF-": "pdf",
    b"\x1f\x8b\x08": "gzip",
    b"BZh": "bzip2",
    b"\xfd7zXZ\x00": "xz",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"Rar!\x1a\x07": "rar",
    b"\x7fELF": "program",
    b"SQLite format 3\x00": "sqlite",
    b"RIFF": "riff",
    b"ID3": "mp3",
    b"\xd4\xc3\xb2\xa1": "network capture",
    b"\n\r\r\n": "network capture",
}
PICTURES = ("png", "jpeg", "gif", "bmp", "webp", "tiff")
CANNOT_OPEN = {
    "7z": "It holds a 7z archive, which S4nt3t can't open. Try 7-Zip.",
    "rar": "It holds a RAR archive, which S4nt3t can't open. Try 7-Zip.",
    "network capture": "It holds a network capture. S4nt3t only searches its raw bytes, "
    "so look at it in Wireshark too.",
    "program": "It holds a compiled program. S4nt3t only searches its raw bytes and never runs it.",
}


def kind_of(data: bytes) -> str:
    for magic, kind in MAGIC.items():
        if data.startswith(magic):
            if kind == "riff":
                return {b"WAVE": "sound", b"WEBP": "webp"}.get(data[8:12], "")
            if kind == "bzip2" and data[4:10] != b"1AY&SY":
                return ""
            return kind
    if data[257:262] == b"ustar":
        return "tar"
    if data[:2] == b"BM" and data[6:10] == bytes(4) and len(data) > 54:
        return "bmp"
    if len(data) > 8 and data[0] == 0x78 and data[1] in (0x01, 0x5E, 0x9C, 0xDA):
        return "zlib"
    return ""


def clean_name(name: str) -> str:
    """A name from inside an archive, without folders or characters that could mislead."""
    name = re.split(r"[\\/]", name.rstrip("\\/"))[-1]
    return "".join(c if c.isprintable() else "?" for c in name)[:80] or "unnamed"


def _too_big(hunt: Hunt, data: bytes) -> bytes:
    if len(data) > LARGEST:
        hunt.note("A file inside was very large, so only its start was searched.")
    return data[:LARGEST]


# Compressed data


def inflate(data: bytes, wbits: int) -> tuple[bytes, bytes]:
    """Unpacks up to LARGEST bytes, keeping what came out before any damage."""
    out = bytearray()
    while data and len(out) <= LARGEST:
        machine = zlib.decompressobj(wbits)
        try:
            piece = machine.decompress(data, LARGEST + 1 - len(out))
        except zlib.error:
            machine, piece = zlib.decompressobj(wbits), b""
            try:
                for at in range(0, len(data), 64):
                    piece += machine.decompress(data[at : at + 64], LARGEST + 1)
            except zlib.error:
                pass
            return bytes(out + piece), b""
        out += piece
        data = machine.unused_data
        if wbits != 31 or not data.startswith(b"\x1f\x8b"):
            break
    return bytes(out), data


@tool
def compressed(item: Item, hunt: Hunt) -> Iterator[Move]:
    data, kind = item.data, kind_of(item.data)
    out, rest = b"", b""
    try:
        if kind == "gzip":
            out, rest = inflate(data, 31)
        elif kind == "zlib":
            out, rest = inflate(data, 15)
        elif kind in ("bzip2", "xz"):
            machine = (
                bz2.BZ2Decompressor()
                if kind == "bzip2"
                else lzma.LZMADecompressor(memlimit=256_000_000)
            )
            out = machine.decompress(data, LARGEST + 1)
            rest = machine.unused_data if machine.eof else b""
    except (OSError, EOFError, lzma.LZMAError):
        hunt.note(f"A {kind} file inside is damaged.")
    if out:
        yield Move({"xz": "XZ"}.get(kind, kind.capitalize()), _too_big(hunt, out))
    if rest.strip(b"\0"):
        yield Move(f"Data after the {kind} file", rest, GUESS)
    if not kind and not item.text and 8 <= len(data) <= 1_000_000:
        out, _ = inflate(data, -15)
        if len(out) >= 8 and (readable(out) or hunt.flags(out)):
            yield Move("Raw deflate", out)


# Archives


@tool
def unzip(item: Item, hunt: Hunt) -> Iterator[Move]:
    if kind_of(item.data) != "zip":
        return
    try:
        archive = zipfile.ZipFile(io.BytesIO(item.data))
        entries = [e for e in archive.infolist() if not e.is_dir()][:MOST_FILES]
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
        hunt.note("A zip archive inside is damaged, so some of it may be missing.")
        yield from _broken_zip(item.data)
        return
    if archive.comment:
        hunt.learn(archive.comment.decode("utf-8", "replace").split())
        yield Move("Zip comment", archive.comment)
    if any(e.flag_bits & 1 for e in entries):
        hunt.locked.append((item, set()))
    for entry in entries:
        hunt.learn([clean_name(entry.filename).split(".")[0]])
        if entry.comment:
            yield Move(f"Comment on {clean_name(entry.filename)}", entry.comment)
        if entry.flag_bits & 1:
            continue
        try:
            data = _read(archive, entry, hunt)
        except _ZIP_ERRORS:
            hunt.note(f"{clean_name(entry.filename)} in a zip archive couldn't be read.")
            continue
        yield _file("Zip", entry.filename, data)


_ZIP_ERRORS = (
    zipfile.BadZipFile,
    zlib.error,
    lzma.LZMAError,
    RuntimeError,
    NotImplementedError,
    ValueError,
    OSError,
    EOFError,
)


def _file(where: str, name: str, data: bytes) -> Move:
    name = clean_name(name)
    return Move(f"{where} file {name}", data, file=name)


def _read(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, hunt: Hunt, key: bytes | None = None):
    with archive.open(entry, pwd=key) as source:
        return _too_big(hunt, source.read(LARGEST + 1))


def _broken_zip(data: bytes) -> Iterator[Move]:
    """Reads files from their own headers when the archive's index is damaged."""
    for match in list(re.finditer(rb"PK\x03\x04", data))[:MOST_FILES]:
        head = data[match.start() : match.start() + 30]
        if len(head) < 30:
            return
        method, name_size = (
            int.from_bytes(head[8:10], "little"),
            int.from_bytes(head[26:28], "little"),
        )
        name_at = match.start() + 30
        at = name_at + name_size + int.from_bytes(head[28:30], "little")
        body = data[at : at + (int.from_bytes(head[18:22], "little") or len(data))]
        out = inflate(data[at:], -15)[0] if method == 8 else body if method == 0 else b""
        if out:
            name = data[name_at : name_at + name_size].decode("utf-8", "replace")
            yield _file("Damaged zip", name, out[:LARGEST])


COMMON_KEYS = (
    "password 123456 12345678 1234 infected admin letmein secret flag ctf qwerty test root "
    "hacker changeme iloveyou dragon monkey sunshine princess"
).split()


def unlock(data: bytes, hunt: Hunt, tried: set[str]) -> Iterator[Move]:
    """Tries the person's keys, common ones, and words found elsewhere in the challenge."""
    archive = zipfile.ZipFile(io.BytesIO(data))
    entries = [e for e in archive.infolist() if e.flag_bits & 1 and not e.is_dir()][:MOST_FILES]
    if any(e.compress_type == 99 for e in entries):
        hunt.note("A zip archive uses AES passwords, which S4nt3t can't open. Try 7-Zip.")
        return
    smallest = min(entries, key=lambda e: e.compress_size)
    for word in [*hunt.keys, *COMMON_KEYS, *hunt.words]:
        if word in tried:
            continue
        if hunt.late():
            return
        tried.add(word)
        try:
            _read(archive, smallest, hunt, word.encode())
        except _ZIP_ERRORS:
            continue
        for entry in entries:
            try:
                yield _file(
                    f"Zip (password {word})",
                    entry.filename,
                    _read(archive, entry, hunt, word.encode()),
                )
            except _ZIP_ERRORS:
                hunt.note(f"{clean_name(entry.filename)} needs a different password.")
        return


@tool
def untar(item: Item, hunt: Hunt) -> Iterator[Move]:
    if kind_of(item.data) != "tar":
        return
    try:
        with tarfile.open(fileobj=io.BytesIO(item.data), mode="r:") as archive:
            for count, entry in enumerate(archive):
                if count >= MOST_FILES or hunt.late():
                    return
                if entry.isfile() and (source := archive.extractfile(entry)):
                    yield _file("Tar", entry.name, _too_big(hunt, source.read(LARGEST + 1)))
    except (tarfile.TarError, ValueError, OSError):
        hunt.note("A tar archive inside is damaged, so some of it may be missing.")


@tool
def warn(item: Item, hunt: Hunt) -> Iterator[Move]:
    if text := CANNOT_OPEN.get(kind_of(item.data)):
        hunt.note(text)
    yield from ()


# Files inside other files

_CARVE = re.compile(
    rb"PK\x03\x04|\x89PNG\r\n\x1a\n|\xff\xd8\xff[\xe0\xe1\xdb\xee]|GIF8[79]a|%PDF-|"
    rb"\x1f\x8b\x08[\x00\x08]|BZh[1-9]1AY&SY|\xfd7zXZ\x00|7z\xbc\xaf\x27\x1c|Rar!\x1a\x07"
)


@tool
def carve(item: Item, _hunt: Hunt) -> Iterator[Move]:
    kind = kind_of(item.data)
    if item.text or "carve" in item.used or kind in ("zip", "tar"):
        return
    seen = set()
    for match in _CARVE.finditer(item.data, 1):
        found = kind_of(item.data[match.start() : match.start() + 300])
        if found == "zip" and "zip" in seen:
            continue  # each file in one archive starts this way
        seen.add(found)
        name = f"hidden-at-{match.start()}.{found}"
        yield Move(
            f"Hidden {found} at byte {match.start()}",
            item.data[match.start() :],
            GUESS,
            "carve",
            name,
        )
        if len(seen) > 20:
            return
    end = {"png": b"IEND\xaeB`\x82", "jpeg": b"\xff\xd9"}.get(kind)
    if end and (at := item.data.rfind(end)) > 0:
        rest = item.data[at + len(end) :]
        if len(rest.strip(b"\0\r\n ")) >= 4:
            yield Move("Data after the picture", rest, GUESS)


@tool
def pdf(item: Item, hunt: Hunt) -> Iterator[Move]:
    if kind_of(item.data) != "pdf":
        return
    for count, match in enumerate(
        re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", item.data, re.S)
    ):
        if count > MOST_FILES or hunt.late():
            return
        out = inflate(match[1], 15)[0] or match[1]
        shown = b"".join(re.findall(rb"\(((?:\\.|[^\\()])*)\)", out)) if b"BT" in out else b""
        if shown:
            yield Move(f"PDF text (part {count + 1})", re.sub(rb"\\([()\\])", rb"\1", shown))
        if kind_of(out) or readable(out):
            yield Move(f"PDF stream {count + 1}", _too_big(hunt, out), GUESS)


# Pictures and sound


def _open_picture(data: bytes) -> Image.Image | None:
    if kind_of(data) not in PICTURES:
        return None
    try:
        image = Image.open(io.BytesIO(data))
        if image.width * image.height > 25_000_000:
            return None
        image.load()
    except Exception:  # damaged pictures fail in many ways inside the decoders
        return None
    return image


@tool
def picture(item: Item, hunt: Hunt) -> Iterator[Move]:
    image = _open_picture(item.data)
    if not image:
        return
    details: list[tuple[str, object]] = [*image.info.items()]
    details += [(k, v) for k, v in getattr(image, "text", {}).items()]
    try:
        exif = image.getexif()
        for source in (exif, exif.get_ifd(0x8769)):
            details += [(ExifTags.TAGS.get(k, f"tag {k}"), v) for k, v in source.items()]
    except Exception:  # noqa: S110 - a damaged EXIF block hides nothing else
        pass
    for name, value in dict(details).items():
        if isinstance(value, str):
            value = value.encode("utf-8", "replace")
        if isinstance(value, bytes) and len(value) >= 4 and name not in ("icc_profile", "exif"):
            if readable(value):
                hunt.learn([value.decode(), *value.decode().split()])
            yield Move(f"Picture detail {clean_name(str(name))}", value)
    yield from _pixel_bits(image, hunt)


def _pixel_bits(image: Image.Image, hunt: Hunt) -> Iterator[Move]:
    if image.mode not in ("RGB", "RGBA", "L", "LA", "P"):
        image = image.convert("RGBA" if "A" in image.mode else "RGB")
    names = "".join(image.getbands()).lower()
    for down in (False, True):
        view = image.transpose(Image.Transpose.TRANSPOSE) if down else image
        raw = view.tobytes()
        planes = [raw[at :: len(names)] for at in range(len(names))]
        sources = dict(zip(names, planes, strict=True))
        if len(names) > 1:
            sources[names] = raw
        if names == "rgba":
            sources["rgb"] = b"".join(map(bytes, zip(*planes[:3], strict=True)))
        if len(names) >= 3:
            sources["bgr"] = b"".join(map(bytes, zip(*planes[2::-1], strict=True)))
        for channels, samples in sources.items():
            if hunt.late():
                return
            where = f"{channels}{', columns' if down else ''}"
            yield from _low_bits(samples, f"Hidden pixel bits ({where}", hunt)


@tool
def sound(item: Item, hunt: Hunt) -> Iterator[Move]:
    if kind_of(item.data) != "sound":
        return
    try:
        with wave.open(io.BytesIO(item.data)) as source:
            width, channels = source.getsampwidth(), source.getnchannels()
            frames = source.readframes(1_000_000)
    except (wave.Error, EOFError, ValueError):
        return
    for step in dict.fromkeys((width, width * channels, 1)):
        yield from _low_bits(frames[::step], f"Hidden sound bits (every {step} bytes", hunt)


_BIT = [bytes(48 + (code >> bit & 1) for code in range(256)) for bit in range(2)]
_START = re.compile(rb"[\s\S]{0,8}?([\t\n\r\x20-\x7e]{14,})")


def _low_bits(samples: bytes, label: str, hunt: Hunt) -> Iterator[Move]:
    samples = samples[: min(len(samples), 2_000_000) // 8 * 8]
    if not samples:
        return
    for bit, table in enumerate(_BIT):
        text = samples.translate(table)
        first = int(text, 2).to_bytes(len(text) // 8)
        last = bytes(first).translate(_FLIPPED)
        for data, order in ((first, ""), (last, ", low bit first")):
            name = f"{label}, bit {bit}{order})"
            if flags := hunt.flags(data):
                yield Move(name, "\n".join(flags).encode())
            elif (start := _START.match(data)) and len(set(start[1])) >= 6:
                yield Move(name, start[1])
            elif kind_of(data):
                yield Move(name, data, GUESS)


_FLIPPED = bytes(int(f"{code:08b}"[::-1], 2) for code in range(256))
