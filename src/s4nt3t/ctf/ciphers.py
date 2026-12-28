"""Tools that break simple ciphers."""

from __future__ import annotations

import re
from collections.abc import Iterator
from string import ascii_lowercase as LOWER
from string import ascii_uppercase as UPPER

from .core import (
    CIPHER,
    CLEAR,
    COMMON,
    SMALL,
    WEIGHTS,
    Hunt,
    Item,
    Move,
    common_words,
    is_english,
    readable,
    show_key,
    tool,
)

BIG = 4_000_000  # quick whole-file ciphers stop at this size


def _letters(mapping: str) -> bytes:
    return bytes.maketrans((LOWER + UPPER).encode(), (mapping + mapping.upper()).encode())


ROTATIONS = {n: _letters(LOWER[n:] + LOWER[:n]) for n in range(1, 26)}
ATBASH = _letters(LOWER[::-1])
ROT47 = bytes.maketrans(
    bytes(range(33, 127)), bytes(33 + (code - 33 + 47) % 94 for code in range(33, 127))
)
AFFINE = {
    (a, b): _letters("".join(LOWER[pow(a, -1, 26) * (y - b) % 26] for y in range(26)))
    for a in (3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)
    for b in range(26)
}


@tool
def substitutions(item: Item, hunt: Hunt) -> Iterator[Move]:
    if item.flagged or "letters" in item.used or len(item.data) > BIG:
        return
    keep_all = item.text is not None and len(item.data) <= SMALL
    tables = [(f"ROT{26 - n} (undone)" if n != 13 else "ROT13", t) for n, t in ROTATIONS.items()]
    for label, table in [*tables, ("Atbash", ATBASH), ("ROT47", ROT47)]:
        data = item.data.translate(table)
        if data != item.data and (keep_all or hunt.flags(data)):
            yield Move(label, data, CIPHER, "letters")
    if not keep_all or hunt.late():
        return
    # There are 312 of these, so a short prefix would turn up by luck.
    prefixes = tuple(p.lower() + "{" for p in hunt.prefixes if len(p) >= 4)
    for (a, b), table in AFFINE.items():
        data = item.data.translate(table)
        if is_english(data) or any(f.lower().startswith(prefixes) for f in hunt.flags(data)):
            yield Move(f"Affine cipher (a={a}, b={b})", data, CIPHER, "letters")


@tool
def order(item: Item, hunt: Hunt) -> Iterator[Move]:
    if item.flagged or "order" in item.used or not 6 <= len(item.data) <= BIG:
        return
    flipped = item.data[::-1]
    yield Move("Reversed", flipped, CIPHER - 1 if item.text or hunt.flags(flipped) else 5, "order")
    if not item.text or not item.text.isascii() or len(item.data) > 2000:
        return
    data = item.data.strip(b"\r\n")
    size = len(data)
    for count in range(2, min(size // 2, 24) + 1):
        cycle = 2 * count - 2
        rail = sorted(range(size), key=lambda i: (min(i % cycle, cycle - i % cycle), i))  # noqa: B023
        column = sorted(range(size), key=lambda i: (i % count, i))  # noqa: B023
        across, back = bytearray(size), bytearray(size)
        for source, (r, c) in enumerate(zip(rail, column, strict=True)):
            across[r] = back[c] = 0
            across[r], back[c] = data[source], data[source]
        for label, result in (
            (f"Rail fence ({count} rails)", bytes(across)),
            (f"Columns ({count} wide)", bytes(back)),
            (f"Columns ({count} wide, read down)", bytes(data[i] for i in column)),
        ):
            if hunt.flags(result) and not hunt.flags(data):
                yield Move(label, result, CIPHER, "order")


def _shift_back(text: str, shifts: list[int]) -> str:
    out, at = [], 0
    for char in text:
        base = 97 if "a" <= char <= "z" else 65 if "A" <= char <= "Z" else 0
        if base:
            char = chr((ord(char) - base - shifts[at % len(shifts)]) % 26 + base)
            at += 1
        out.append(char)
    return "".join(out)


def _vigenere(text: str, shifts: list[int], unsure: bool = False) -> Move:
    key = "".join(LOWER[s] for s in shifts)
    data = _shift_back(text, shifts).encode()
    return Move(f"Vigenère (key {key})", data, CIPHER, "letters", unsure=unsure)


@tool
def vigenere(item: Item, hunt: Hunt) -> Iterator[Move]:
    if item.flagged or "letters" in item.used or not item.text or len(item.text) > SMALL:
        return
    text = item.text
    for key in hunt.keys:
        if key.isascii() and key.isalpha():
            yield _vigenere(text, [LOWER.index(c) for c in key.lower()])
    letters = [ord(c.lower()) - 97 for c in text if c.isascii() and c.isalpha()]
    # What stands before a brace must be the flag's prefix, and that gives away part of the key.
    for match in re.finditer(r"([A-Za-z0-9_]{2,24})\{", text):
        start = sum(c.isascii() and c.isalpha() for c in text[: match.start()])
        for prefix in dict.fromkeys(p.lower() for p in hunt.prefixes):
            word = match[1].lower()
            if len(word) != len(prefix) or not prefix.isalpha() or not word.isalpha():
                continue
            for size in range(2, len(prefix) + 1):
                key: list[int | None] = [None] * size
                for at, (coded, plain) in enumerate(zip(word, prefix, strict=True), start):
                    shift = (ord(coded) - ord(plain)) % 26
                    if key[at % size] not in (None, shift):
                        break
                    key[at % size] = shift
                else:
                    shifts = [k for k in key if k is not None]
                    if len(set(shifts)) < 2:
                        break  # a plain rotation
                    move = _vigenere(text, shifts)
                    good = common_words(move.data.replace(b"_", b" "))[0] > 1
                    if (
                        len(prefix) - size >= 3
                        or good
                        or "".join(LOWER[s] for s in shifts) in COMMON
                    ):
                        yield move
                        break
                    if hunt.given:
                        yield _vigenere(text, shifts, unsure=True)
                        break
    if len(letters) < 80:
        return
    for size in range(2, min(20, len(letters) // 12) + 1):
        if hunt.late():
            return
        shifts = []
        for at in range(size):
            column = letters[at::size]
            counts = [column.count(n) for n in range(26)]
            shifts.append(
                max(
                    range(26),
                    key=lambda s: sum(counts[(n + s) % 26] * WEIGHTS[97 + n] for n in range(26)),  # noqa: B023
                )
            )
        move = _vigenere(text, shifts)
        rotation = max(shifts.count(s) for s in shifts) > size * 0.6
        if not rotation and is_english(move.data):
            yield move
            return


# XOR

XOR = [bytes(code ^ key for code in range(256)) for key in range(256)]
_ENCODED = re.compile(rb"[A-Za-z0-9+/=\s]{16,}")


def _xor(data: bytes, key: bytes) -> bytes:
    pad = (key * (len(data) // len(key) + 1))[: len(data)]
    return (int.from_bytes(data) ^ int.from_bytes(pad)).to_bytes(len(data))


def _score(data: bytes) -> float:
    return sum(map(WEIGHTS.__getitem__, data)) / len(data)


@tool
def xor(item: Item, hunt: Hunt) -> Iterator[Move]:
    data = item.data
    if item.flagged or "xor" in item.used or not 6 <= len(data) <= 1_000_000:
        return
    for word in hunt.keys:
        result = _xor(data, word.encode()) if word else b""
        if readable(result) or hunt.flags(result):
            yield Move(f"XOR (key {word})", result, CIPHER, "xor")
    for key in range(1, 256):
        if any(crib.translate(XOR[key]) in data for crib in hunt.cribs):
            result = data.translate(XOR[key])
            if hunt.flags(result):
                yield Move(f"XOR (key 0x{key:02x})", result, CIPHER, "xor")
    if len(data) > SMALL:
        return
    if not item.used:
        yield from _xor_from_format(item, hunt)
    if item.text:
        return
    for key in range(1, 256):
        result = data.translate(XOR[key])
        if is_english(result) or _ENCODED.fullmatch(result):
            yield Move(f"XOR (key 0x{key:02x})", result, CIPHER, "xor")
    if len(data) >= 60 and (found := _xor_from_frequency(data)):
        yield found


def _xor_from_format(item: Item, hunt: Hunt) -> Iterator[Move]:
    """If the whole input is one flag, its known start and final brace give away the key."""
    data = item.data
    if len(data) > 400:
        return
    for crib in hunt.cribs:
        for ending in (b"}", b"}\n"):
            known = [(i, c) for i, c in enumerate(crib)]
            known += [(len(data) - len(ending) + i, c) for i, c in enumerate(ending)]
            for size in range(2, min(len(data) // 2, len(crib) + 2) + 1):
                key: dict[int, int] = {}
                if any(key.setdefault(i % size, data[i] ^ c) != data[i] ^ c for i, c in known):
                    continue
                if len(key) < size or len(set(key.values())) < 2:
                    continue
                whole = bytes(key[i] for i in range(size))
                result = _xor(data, whole)
                if readable(result) and result.isascii() and hunt.flags(result):
                    # Known characters beyond the key's length prove the key. Without them,
                    # a readable result is weak evidence if the input was readable too.
                    proven = len(known) - size >= 3
                    unsure = not proven and (bool(item.text) or len(data) - len(known) < 8)
                    if unsure and not (hunt.given or hunt.possible(result) and whole.isalnum()):
                        continue
                    label = f"XOR (key {show_key(whole)})"
                    yield Move(label, result, CIPHER, "xor", unsure=unsure)
                    if proven:
                        return


def _xor_from_frequency(data: bytes) -> Move | None:
    sample = data[:4000]

    def distance(size: int) -> float:
        pairs = zip(sample, sample[size:], strict=False)
        return sum((a ^ b).bit_count() for a, b in pairs) / (len(sample) - size)

    sizes = sorted(range(2, min(40, len(sample) // 8) + 1), key=distance)[:5]
    for size in sorted(sizes):
        columns = [sample[at::size] for at in range(size)]
        key = bytes(
            max(range(256), key=lambda k: _score(column.translate(XOR[k])))  # noqa: B023
            for column in columns
        )
        result = _xor(data, key)
        if is_english(result):
            return Move(f"XOR (key {show_key(key)})", result, CLEAR, "xor")
    return None
