"""Tools that undo encodings."""

from __future__ import annotations

import base64
import binascii
import html
import quopri
import re
from collections.abc import Iterator
from urllib.parse import unquote_to_bytes

from .core import CLEAR, GUESS, NOISE, SMALL, Hunt, Item, Move, readable, tool
from .files import kind_of

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
MORSE = dict(
    pair.split("=", 1)
    for pair in (
        ".-=A -...=B -.-.=C -..=D .=E ..-.=F --.=G ....=H ..=I .---=J -.-=K .-..=L --=M -.=N "
        "---=O .--.=P --.-=Q .-.=R ...=S -=T ..-=U ...-=V .--=W -..-=X -.--=Y --..=Z "
        "-----=0 .----=1 ..---=2 ...--=3 ....-=4 .....=5 -....=6 --...=7 ---..=8 ----.=9 "
        ".-.-.-=. --..--=, ..--..=? -.-.--=! -..-.=/ -.--.=( -.--.-=) .-...=& ---...=: "
        "-.-.-.=; -...-== .-.-.=+ -....-=- ..--.-=_ .-..-.=\" ...-..-=$ .--.-.=@ .----.=' "
        "-.--.-..={ .-.--..=}"
    ).split()
)


def worked(data: bytes) -> bool:
    """Did decoding give something that makes sense, and not noise?"""
    return len(data) >= 4 and bool(readable(data) or kind_of(data))


def base64_bytes(text: str) -> bytes | None:
    text = text.rstrip("=").translate(str.maketrans("-_", "+/"))
    if len(text) % 4 == 1:
        return None
    return base64.b64decode(text + "=" * (-len(text) % 4))


def base32_bytes(text: str) -> bytes | None:
    text = text.rstrip("=").upper()
    try:
        return base64.b32decode(text + "=" * (-len(text) % 8))
    except binascii.Error:
        return None


def _number_bytes(text: str, alphabet: str) -> bytes:
    number = 0
    for char in text:
        number = number * len(alphabet) + alphabet.index(char)
    return number.to_bytes((number.bit_length() + 7) // 8)


@tool
def bases(item: Item, _hunt: Hunt) -> Iterator[Move]:
    if not item.text:
        return
    joined = "".join(item.text.split())
    if len(joined) < 6:
        return
    tries: list[tuple[str, bytes | None, bool]] = []  # name, result, worth keeping as noise
    if re.fullmatch(r"(?:0x)?[0-9A-Fa-f:,\s-]+|(?:0x[0-9A-Fa-f]{2}[\s,;]*)+", item.text.strip()):
        digits = re.sub(r"0x|[^0-9A-Fa-f]", "", item.text)
        if len(digits) % 2 == 0:
            tries.append(("Hex", bytes.fromhex(digits), True))
    if re.fullmatch(r"(?:[A-Z2-7]+|[a-z2-7]+)=*", joined):
        tries.append(("Base32", base32_bytes(joined), True))
    if re.fullmatch(r"(?:[A-Za-z0-9+/]+|[A-Za-z0-9_-]+)={0,2}", joined):
        tries.append(("Base64", base64_bytes(joined), True))
    if len(joined) <= SMALL // 4:
        if re.fullmatch(f"[{BASE58}]+", joined):
            tries.append(("Base58", _number_bytes(joined, BASE58), False))
        if joined.isascii() and joined.isalnum():
            tries.append(("Base62", _number_bytes(joined, BASE62), False))
        if joined.isdigit() and len(joined) >= 10:
            tries.append(("Number", _number_bytes(joined, "0123456789"), False))
    if len(joined) <= SMALL and re.fullmatch(r"(?:<~)?[!-uz]+(?:~>)?", joined):
        try:
            body = joined.removeprefix("<~").removesuffix("~>")
            tries.append(("Ascii85", base64.a85decode(body), False))
        except ValueError:
            pass
    try:
        if len(joined) <= SMALL:
            tries.append(("Base85", base64.b85decode(joined), False))
    except ValueError:
        pass
    for name, data, keep in tries:
        if data and worked(data):
            yield Move(name, data)
            if len(data) >= 8:
                return
        elif data and keep and len(data) >= 6:
            yield Move(name, data, NOISE)


def _symbols(text: str) -> tuple[list[str], str] | None:
    """Text written with only two different symbols, as groups of 0 and 1."""
    groups = re.split(r"[\s,;|]+", text.strip())
    joined = "".join(groups)
    kinds = sorted(set(joined))
    if len(kinds) != 2 or len(joined) < 16:
        return None
    table = str.maketrans("".join(kinds), "01")
    return [g.translate(table) for g in groups], "".join(kinds)


@tool
def binary(item: Item, _hunt: Hunt) -> Iterator[Move]:
    found = _symbols(item.text) if item.text else None
    if not found:
        return
    groups, kinds = found
    joined = "".join(groups)
    for bits, note in ((joined, ""), (joined.translate(str.maketrans("01", "10")), " swapped")):
        for size in (8, 7):
            if len(bits) % size == 0:
                numbers = [int(bits[i : i + size], 2) for i in range(0, len(bits), size)]
                if worked(bytes(numbers)):
                    yield Move(f"Binary ({size} bits each{note})", bytes(numbers))
                elif size == 8 and kinds == "01" and not note:
                    yield Move("Binary (8 bits each)", bytes(numbers), NOISE)
        if len(bits) % 5 == 0:
            numbers = [int(bits[i : i + 5], 2) for i in range(0, len(bits), 5)]
            if max(numbers) < 26:
                letters = bytes(97 + n for n in numbers)
                yield Move(f"Bacon cipher{note and ' (swapped)'}", letters, GUESS)


@tool
def numbers(item: Item, _hunt: Hunt) -> Iterator[Move]:
    if not item.text or not re.fullmatch(
        r"[\[(]?\s*\d{1,3}(?:[\s,;-]+\d{1,3}){3,}\s*[\])]?", item.text
    ):
        return
    parts = re.findall(r"\d+", item.text)
    if all(re.fullmatch(r"[0-3]?[0-7]{2,3}", p) for p in parts):
        values = [int(p, 8) for p in parts]
        if max(values) < 256 and worked(bytes(values)):
            yield Move("Octal", bytes(values))
    values = [int(p) for p in parts]
    if max(values) < 256:
        data = bytes(values)
        yield Move("Decimal", data, CLEAR if worked(data) else NOISE)
    if 1 <= min(values) and max(values) <= 26:
        yield Move("Letter numbers (A=1)", bytes(96 + v for v in values), GUESS)


@tool
def morse(item: Item, _hunt: Hunt) -> Iterator[Move]:
    if not item.text:
        return
    text = item.text.translate(str.maketrans("–—−_•·*", "----...")).strip()
    if not re.fullmatch(r"[.\-/|\s]{5,}", text) or " " not in text:
        return
    words = [w.split() for w in re.split(r"\s*[/|]\s*|\s{3,}|\n+", text)]
    if all(code in MORSE for word in words for code in word):
        plain = " ".join("".join(MORSE[code] for code in word) for word in words)
        yield Move("Morse code", plain.encode())


@tool
def escapes(item: Item, _hunt: Hunt) -> Iterator[Move]:
    text = item.text
    if not text:
        return
    if re.search(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[0-3][0-7]{2})", text):
        data = re.sub(
            rb"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-3][0-7]{2}))",
            lambda m: (
                bytes([int(m[1], 16) if m[1] else int(m[3], 8)])
                if m[1] or m[3]
                else chr(int(m[2], 16)).encode("utf-8", "replace")
            ),
            text.encode(),
        )
        yield Move("Escape codes", data, CLEAR if worked(data) else NOISE)
    if re.search(r"%[0-9a-fA-F]{2}", text):
        data = unquote_to_bytes(text)
        yield Move("URL encoding", data, CLEAR if worked(data) else NOISE)
    if re.search(r"&(?:#x?[0-9a-fA-F]+|\w+);", text) and (plain := html.unescape(text)) != text:
        yield Move("HTML codes", plain.encode("utf-8", "replace"))
    if re.search(r"=[0-9A-F]{2}", text) and worked(data := quopri.decodestring(text.encode())):
        if data.strip() != item.data.strip():
            yield Move("Quoted-printable", data)


@tool
def invisible(item: Item, _hunt: Hunt) -> Iterator[Move]:
    if not item.text or item.text.isascii():
        return
    hidden = "".join(
        c for c in item.text if c in "\u200b\u200c\u200d\u2060\u2062\u2063\u2064\ufeff"
    )
    if found := _symbols(hidden) if hidden else None:
        yield Move("Invisible characters", "".join(found[0]).encode())
    tags = bytes(ord(c) - 0xE0000 for c in item.text if 0xE0020 <= ord(c) < 0xE007F)
    if tags:
        yield Move("Invisible characters", tags)


@tool
def utf16(item: Item, _hunt: Hunt) -> Iterator[Move]:
    if item.text:
        return
    for name, pattern in (
        ("little", rb"(?:[\t\n\r\x20-\x7e]\0){5,}"),
        ("big", rb"(?:\0[\t\n\r\x20-\x7e]){5,}"),
    ):
        runs = re.findall(pattern, item.data[:20_000_000])
        # Both patterns match the same text one byte apart, so only the longer reading counts.
        if runs and (name == "little" or not re.search(rb"(?:[\x20-\x7e]\0){5,}", item.data)):
            yield Move("UTF-16 text", b"\n".join(r.replace(b"\0", b"") for r in runs))


_SPACED = re.compile(
    r"\b[01]{7,8}(?:[\s,]+[01]{7,8}){2,}\b"
    r"|\b\d{1,3}(?:[\s,]+\d{1,3}){3,}\b"
    r"|\b(?:0x)?[0-9A-Fa-f]{2}(?:[\s,:]+(?:0x)?[0-9A-Fa-f]{2}){3,}\b"
    r"|(?<!\S)[.-]{1,6}(?:[ /]+[.-]{1,6}){4,}(?!\S)"
)


@tool
def spaced(item: Item, _hunt: Hunt) -> Iterator[Move]:
    """Numbers or Morse code in the middle of a sentence."""
    if not item.text or "part" in item.used or len(item.text) > 1_000_000:
        return
    for count, match in enumerate(_SPACED.finditer(item.text)):
        if count >= 50:
            return
        if len(match[0]) < len(item.text.strip()):
            yield Move("Code found inside", match[0].encode(), group="part")


_TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{12,}={0,6}")


@tool
def tokens(item: Item, hunt: Hunt) -> Iterator[Move]:
    """Encoded text sitting inside other text, or inside a program or picture."""
    data = item.data[:20_000_000]
    parts = []
    for count, match in enumerate(_TOKEN.finditer(data)):
        if count > 5000 or hunt.late():
            break
        token = match[0].decode()
        if len(token) >= len(item.data.strip()):
            return  # the whole item is one token, so the other tools handle it
        plain = token.rstrip("=")
        if re.fullmatch(r"(?:[0-9a-f]{2})+|(?:[0-9A-F]{2})+", plain):
            result, name = bytes.fromhex(plain), "Hex"
        elif re.fullmatch(r"[A-Z2-7]{16,}", plain) and base32_bytes(plain):
            result, name = base32_bytes(plain), "Base32"
        else:
            result, name = base64_bytes(token), "Base64"
        if result and worked(result):
            yield Move(f"{name} found inside", result, CLEAR if len(plain) >= 20 else GUESS)
            parts.append(result)
    if len(parts) > 1:
        yield Move("Codes found inside, joined", b"".join(parts), GUESS)


@tool
def brainfuck(item: Item, hunt: Hunt) -> Iterator[Move]:
    if not item.text:
        return
    code = "".join(item.text.split())
    if len(code) < 20 or "." not in code or not re.fullmatch(r"[+\-<>.,\[\]]+", code):
        return
    if output := _run_brainfuck(code, hunt):
        yield Move("Brainfuck program", output)


def _run_brainfuck(code: str, hunt: Hunt, limit: int = 5_000_000) -> bytes:
    jumps: dict[int, int] = {}
    stack: list[int] = []
    for at, char in enumerate(code):
        if char == "[":
            stack.append(at)
        elif char == "]":
            if not stack:
                return b""
            jumps[at] = stack.pop()
            jumps[jumps[at]] = at
    if stack:
        return b""
    cells, cell, at, output = bytearray(30_000), 0, 0, bytearray()
    for count in range(limit):
        if at >= len(code) or len(output) > SMALL or (count % 10_000 == 0 and hunt.late()):
            break
        char = code[at]
        if char == "+":
            cells[cell] = (cells[cell] + 1) & 255
        elif char == "-":
            cells[cell] = (cells[cell] - 1) & 255
        elif char == ">":
            cell = (cell + 1) % len(cells)
        elif char == "<":
            cell = (cell - 1) % len(cells)
        elif char == ".":
            output.append(cells[cell])
        elif char == "[" and not cells[cell] or char == "]" and cells[cell]:
            at = jumps[at]
        at += 1
    return bytes(output)
