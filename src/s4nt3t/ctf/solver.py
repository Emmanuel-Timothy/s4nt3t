"""Chains the tools: always continues from the most promising result until a flag turns up."""

from __future__ import annotations

import hashlib
import heapq
import re
import time
from dataclasses import dataclass, field

from . import ciphers, files, text  # noqa: F401 - importing them registers their tools
from .core import CIPHER, TOOLS, CtfError, Hunt, Item, Move, common_words, is_english
from .files import kind_of, unlock

MOST_ITEMS = 20_000
MOST_BYTES = 256_000_000
MOST_STEPS = 100
DEFAULT_SECONDS = 20.0
# These get opened before their raw bytes are searched, so a flag is credited to its own file.
CONTAINERS = ("zip", "tar")


@dataclass
class Found:
    text: str
    steps: list[str]


@dataclass
class Unpacked:
    name: str
    kind: str
    size: int
    steps: list[str]
    data: bytes = field(repr=False)


@dataclass
class Result:
    flags: list[Found] = field(default_factory=list)
    possible: list[Found] = field(default_factory=list)  # shaped like a flag, not certain
    leads: list[Found] = field(default_factory=list)  # readable text, when there is no flag
    files: list[Unpacked] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tried: int = 0
    seconds: float = 0


class _Search:
    def __init__(self, hunt: Hunt):
        self.hunt, self.result = hunt, Result()
        self.queue: list[tuple[float, int, Item]] = []
        self.seen: set[bytes] = set()
        self.bytes = self.count = 0
        self.leads: list[tuple[float, float, Found]] = []
        self.possible: list[tuple[float, Found]] = []

    def add(self, item: Item) -> None:
        digest = hashlib.sha256(item.data).digest()
        if not item.data.strip() or digest in self.seen or len(item.steps) > MOST_STEPS:
            return
        if self.bytes + len(item.data) > MOST_BYTES or self.count >= MOST_ITEMS:
            self.hunt.note("There was too much to search, so some of it was skipped.")
            return
        self.seen.add(digest)
        self.bytes += len(item.data)
        self.count += 1
        if kind_of(item.data) not in CONTAINERS:
            self.inspect(item)
        if item.data.count(item.data[:1]) < len(item.data):  # one repeated byte hides nothing
            heapq.heappush(self.queue, (item.cost, self.count, item))

    def inspect(self, item: Item) -> None:
        hunt, steps = self.hunt, list(item.steps)
        for flag in hunt.flags(item.data):
            if item.unsure:
                self.possible.append((item.cost, Found(flag, steps)))
                continue
            item.flagged = True
            if flag not in [f.text for f in self.result.flags]:
                self.result.flags.append(Found(flag, steps))
        if not item.text:
            return
        hunt.learn(
            w for part in item.text[:200_000].split() for w in (part, part.strip(".,:;'\"()"))
        )
        # A rotation turns one possible flag into 25 others, so those must hold a real word.
        plain = "letters" not in item.used
        for flag in hunt.possible(item.data):
            if plain or common_words(re.sub(r"[\W_]+", " ", flag).encode())[0]:
                self.possible.append((item.cost, Found(flag, steps)))
        clear = item.cost < CIPHER and not item.used and len(item.text) >= 4
        if steps and (clear or is_english(item.data)):
            share = common_words(item.data)[1]
            self.leads.append((-share, item.cost, Found(item.text[:2000], steps)))

    def follow(self, item: Item, move: Move) -> None:
        if move.file:
            self.result.files.append(
                Unpacked(
                    move.file,
                    kind_of(move.data) or "file",
                    len(move.data),
                    [*item.steps, move.label],
                    move.data,
                )
            )
        used = item.used | {move.group} if move.group else frozenset()
        self.add(
            Item(
                move.data,
                (*item.steps, move.label),
                item.cost + move.cost,
                used,
                item.unsure or move.unsure,
            )
        )

    def run(self, data: bytes, keep_going: bool) -> None:
        known = -1
        self.add(Item(data))
        while not self.hunt.late() and (keep_going or not self.result.flags):
            # Locked archives wait until the cheap steps have had a chance to turn up passwords.
            quiet = not self.queue or self.queue[0][0] >= CIPHER
            if quiet and self.hunt.locked and known != len(self.hunt.words):
                known = len(self.hunt.words)
                self.open_locked()
                continue
            if not self.queue:
                break
            item = heapq.heappop(self.queue)[2]
            for each in TOOLS:
                for move in each(item, self.hunt):
                    self.follow(item, move)
                if self.hunt.late():
                    break
            if kind_of(item.data) in CONTAINERS:
                self.inspect(item)

    def open_locked(self) -> None:
        waiting, self.hunt.locked = self.hunt.locked, []
        for item, tried in waiting:
            opened = False
            for move in unlock(item.data, self.hunt, tried):
                opened = True
                self.follow(item, move)
            if not opened:
                self.hunt.locked.append((item, tried))

    def finish(self) -> Result:
        result = self.result
        if self.hunt.locked:
            self.hunt.note(
                "A zip archive needs a password that S4nt3t didn't find. If you know it or can "
                "guess it, add it as a key."
            )
        if self.hunt.late():
            self.hunt.note("Time ran out before everything was tried. Allow more time to continue.")
        sure = {f.text for f in result.flags}
        self.possible.sort(key=lambda p: p[0])
        for _, found in self.possible:
            if found.text not in sure and len(result.possible) < 10:
                sure.add(found.text)
                result.possible.append(found)
        if not result.flags:
            self.leads.sort(key=lambda lead: lead[:2])
            result.leads = [found for _, _, found in self.leads[:5]]
        result.notes, result.tried = self.hunt.notes, self.count
        return result


def solve(
    data: bytes,
    flag_format: str = "",
    keys: list[str] | tuple[str, ...] = (),
    seconds: float = DEFAULT_SECONDS,
    keep_going: bool = False,
) -> Result:
    """Peels off layers until a flag turns up, everything is tried, or the time runs out."""
    if not 0 < seconds <= 3600:
        raise CtfError("The time limit must be between 1 second and 1 hour.")
    began = time.monotonic()
    hunt = Hunt(flag_format, tuple(k for k in keys if k), began + seconds)
    search = _Search(hunt)
    search.run(data, keep_going)
    result = search.finish()
    result.seconds = round(time.monotonic() - began, 1)
    return result
