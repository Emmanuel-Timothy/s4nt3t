"""Picks the nuclei templates that keep to the rules, before nuclei sees any of them.

The gateway would drop a forbidden request anyway. Screening first avoids wasted time, and
catches the few templates that could send traffic without a proxy.
"""

from __future__ import annotations

import re
from pathlib import Path

from .scope import SAFE_METHODS

QUICK = ("exposures", "misconfiguration", "vulnerabilities/generic", "takeovers")
SEVERITIES = "low,medium,high,critical"
BANNED_TAGS = frozenset(
    "dos fuzz fuzzing intrusive bruteforce brute-force default-login default-logins "
    "credential-stuffing oast token-spray txt-service local honeypot".split()
)
_TAGS = re.compile(r"^\s*tags:\s*(.+)$", re.M)
_METHOD = re.compile(r"^\s*-?\s*method:\s*[\"']?([^\s\"'#]+)", re.M | re.I)
_REQUEST_LINE = re.compile(r"^\s*(?:-\s*\|?\s*)?([A-Za-z{}]+) \S.*HTTP/\d", re.M)
_KEYS = re.compile(r"^([a-z-]+):", re.M)
_BANNED = re.compile(
    r"^\s*-?\s*(unsafe|self-contained|race):\s*true|^\s*-?\s*fuzzing:|interactsh|@tls-sni|@Host",
    re.M | re.I,
)
_TOP = {"id", "info", "http", "variables", "flow", "constants"}


def allowed(text: str) -> bool:
    if _BANNED.search(text) or not set(_KEYS.findall(text)) <= _TOP:
        return False
    tags = {t.strip().lower() for m in _TAGS.findall(text) for t in m.split(",")}
    if tags & BANNED_TAGS:
        return False
    methods = _METHOD.findall(text) + _REQUEST_LINE.findall(text)
    return all(m.upper() in SAFE_METHODS for m in methods)


def screen(folder: Path, deep: bool) -> list[Path]:
    http = folder / "http"
    roots = [http] if deep else [http / part for part in QUICK]
    chosen = []
    for root in roots:
        for path in sorted(root.rglob("*.yaml")):
            if allowed(path.read_text(encoding="utf-8", errors="replace")):
                chosen.append(path)
    return chosen
