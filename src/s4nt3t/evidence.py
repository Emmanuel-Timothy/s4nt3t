"""Turns a request and response into evidence that is safe to keep and share."""

from __future__ import annotations

import re

LIMIT = 3000
HIDDEN = "[hidden]"
_HEADERS = re.compile(
    r"^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)(:\s*).+$",
    re.M | re.I,
)
_PAIRS = re.compile(
    r"(?i)([\w-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|session(?:id)?|jwt)"
    r"[\w-]*[\"']?\s*[=:]\s*[\"']?)([^\s\"'&<>,;]{4,})"
)
_JWT = re.compile(r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*")
_USERINFO = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")


def hide_secrets(text: str) -> str:
    text = _HEADERS.sub(rf"\1\2{HIDDEN}", text)
    text = _JWT.sub(HIDDEN, text)
    text = _USERINFO.sub(rf"\1{HIDDEN}@", text)
    return _PAIRS.sub(rf"\1{HIDDEN}", text)


def trim(text: str, around: str = "") -> str:
    text = "".join(c if c.isprintable() or c in "\n\t" else "\ufffd" for c in text)
    if len(text) <= LIMIT:
        return text
    head, _, body = text.partition("\n\n")
    head = head[: LIMIT // 2]
    room = LIMIT - len(head)
    spot = max(0, body.find(around) - room // 3) if around else 0
    before = "[...]\n" if spot else ""
    return f"{head}\n\n{before}{body[spot : spot + room]}\n[...]"


def clean(text: str, around: str = "") -> str:
    return trim(hide_secrets(text.replace("\r\n", "\n")), around)
