"""What every tool shares: the item it works on, the flag it hunts for, and a sense of English."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

SMALL = 20_000  # slower ciphers only try inputs up to this many bytes

# What a step costs. The solver always continues from the cheapest path so far, so a step that
# clearly worked is followed at once and a wild guess waits until nothing better is left.
CLEAR, GUESS, CIPHER, NOISE = 0.1, 1.0, 3.0, 5.0


class CtfError(RuntimeError):
    """Something the person can fix."""


@dataclass(frozen=True)
class Move:
    """One thing an item could turn into."""

    label: str
    data: bytes
    cost: float = CLEAR
    group: str = ""  # tools in one group don't follow each other, since that gains nothing
    file: str = ""  # the name, when this is a file that was unpacked
    unsure: bool = False  # a flag found this way needs a person to judge it


@dataclass
class Item:
    data: bytes
    steps: tuple[str, ...] = ()
    cost: float = 0
    used: frozenset[str] = frozenset()  # groups used since the last real decoding
    unsure: bool = False
    flagged: bool = False  # it already shows a flag, so breaking it as a cipher makes no sense

    def __post_init__(self) -> None:
        self.text = readable(self.data)


Tool = Callable[[Item, "Hunt"], Iterator[Move]]
TOOLS: list[Tool] = []


def tool(function: Tool) -> Tool:
    TOOLS.append(function)
    return function


# Flags

_BRACES = re.compile(rb"\{([\x20-\x7a\x7c\x7e]{2,200})\}")
_WORD_BEFORE = re.compile(rb"[A-Za-z0-9_]{1,24}\Z")
_ONLY_PREFIX = re.compile(r"([\w-]{2,24})(?:\{(?:\.\.\.|…|\.\*|\.\+|\s*)\})?")
_PLAIN_BODY = re.compile(rb"[\w!@#$%^&*?.+=-]{4,100}")
_KNOWN = ("flag", "FLAG", "picoCTF", "CTF", "ctf", "HTB", "THM")
_EXAMPLES = {b"flag", b"your_flag_here", b"flag_here", b"some_text", b"text", b"here"}


def _example(body: bytes) -> bool:
    return not body.strip(b" .xX*?_-") or body.lower() in _EXAMPLES


@dataclass
class Hunt:
    """The flag format, the person's own keys, and what has been learned so far."""

    flag_format: str = ""
    keys: tuple[str, ...] = ()
    deadline: float = math.inf
    notes: list[str] = field(default_factory=list)
    words: dict[str, None] = field(default_factory=dict)
    locked: list[tuple[Item, set[str]]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.pattern = None
        given = self.flag_format.strip()
        self.given = bool(given)
        if only := _ONLY_PREFIX.fullmatch(given):
            self.prefixes = (only[1],)
        elif given:
            try:
                self.pattern = re.compile(given)
            except re.error as exc:
                raise CtfError(
                    f"That flag format doesn't work: {exc}. Try something like picoCTF{{...}}"
                ) from exc
            start = re.match(r"(\w{2,24})\\?\{", given)
            self.prefixes = (start[1],) if start else ()
        else:
            self.prefixes = _KNOWN
        self.cribs = [p.encode() + b"{" for p in self.prefixes]

    def late(self) -> bool:
        return time.monotonic() > self.deadline

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def flags(self, data: bytes) -> list[str]:
        if self.pattern:
            text = data[:5_000_000].decode("utf-8", "replace")
            return [m[0] for m in self.pattern.finditer(text) if m[0]]
        found = []
        for match in _BRACES.finditer(data):
            before = _WORD_BEFORE.search(data[max(0, match.start() - 24) : match.start()])
            word = before[0].decode() if before else ""
            if _example(match[1]):
                continue
            if self.given:
                prefix = self.prefixes[0]
                if data[: match.start()][-len(prefix) :].lower() == prefix.lower().encode():
                    found.append(
                        data[match.start() - len(prefix) : match.end()].decode("ascii", "replace")
                    )
            elif word.lower().endswith(("flag", "ctf")) or word.lower() in ("htb", "thm"):
                if not data.isascii():  # letters before the prefix may be noise
                    word = next((p for p in ("picoCTF", "flag") if word.endswith(p)), word)
                found.append(word + match[0].decode())
        return found

    def possible(self, data: bytes) -> list[str]:
        """Text shaped like a flag, for when nobody said what the flags look like."""
        if self.given:
            return []
        found = []
        for match in _BRACES.finditer(data):
            before = _WORD_BEFORE.search(data[max(0, match.start() - 24) : match.start()])
            if before and _PLAIN_BODY.fullmatch(match[1]) and not _example(match[1]):
                found.append((before[0] + match[0]).decode())
        return found

    def learn(self, words: Iterable[str]) -> None:
        """Remember text that might turn out to be a password."""
        for word in words:
            if len(self.words) >= 5000:
                return
            if 3 <= len(word) <= 40:
                self.words.setdefault(word)


# English

_LETTERS = dict(
    zip(
        "etaoinshrdlcumwfgypbvkjxqz",
        (12.7, 9.1, 8.2, 7.5, 7, 6.7, 6.3, 6.1, 6, 4.3, 4, 2.8, 2.8, 2.4, 2.4, 2.2, 2, 2, 1.9)
        + (1.5, 1, 0.8, 0.15, 0.15, 0.1, 0.07),
        strict=True,
    )
)
WEIGHTS = [math.log(1e-7)] * 256
for _code in range(32, 127):
    WEIGHTS[_code] = math.log(1e-4)
for _char, _share in _LETTERS.items():
    WEIGHTS[ord(_char)] = math.log(_share / 125)
    WEIGHTS[ord(_char.upper())] = math.log(_share / 2500)
for _char, _share in ((" ", 0.18), ("\n", 0.005), ("{", 0.001), ("}", 0.001), ("_", 0.001)):
    WEIGHTS[ord(_char)] = math.log(_share)
for _char in "0123456789.,'!?-:;\"":
    WEIGHTS[ord(_char)] = math.log(0.003)

COMMON = frozenset(
    "the and that have for not with you this but his from they say her she will one all would "
    "there their what out about who get which when make can like time just him know take people "
    "into year your good some could them see other than then now look only come its over think "
    "also back after use two how our work first well way even new want because any these give "
    "day most was are were been has had did said more very here where why key flag secret "
    "password hidden message find found answer code hello world welcome every never".split()
)
_WORDS = re.compile(rb"[A-Za-z]+")


def common_words(data: bytes) -> tuple[int, float]:
    """How many different common words there are, and what share of all words is common."""
    words = [w.lower().decode() for w in _WORDS.findall(data[:SMALL])]
    hits = [w for w in words if w in COMMON]
    return len(set(hits)), len(hits) / len(words) if words else 0


def is_english(data: bytes) -> bool:
    different, share = common_words(data)
    return different >= 3 and share >= 0.2


# Text

_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f\ufffd]")


def readable(data: bytes) -> str | None:
    """The data as text, or None when it's something else."""
    if not data or len(data) > 5_000_000:
        return None
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return None
    if _CONTROL.search(text):
        return None
    if not text.isascii():
        # Invisible characters are how some puzzles hide data, so they don't count against it.
        strange = sum(ord(c) > 0x24F and not 0x2000 <= ord(c) < 0x2070 for c in text)
        if strange > len(text) * 0.3 or (len(text) < 12 and strange):
            return None
    return text


def show_key(key: bytes) -> str:
    return key.decode() if key.isascii() and key.decode().isprintable() else f"0x{key.hex()}"
