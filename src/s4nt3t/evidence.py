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

KEYS = {
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "Google API key": re.compile(r"\bAIza[\w-]{35}(?![\w-])"),
    "Stripe live key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}"),
    "GitHub token": re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b|\bgithub_pat_\w{60,}"),
    "GitLab token": re.compile(r"\bglpat-[\w-]{20,}"),
    "Slack token": re.compile(r"\bxox[abprs]-[\w-]{10,}"),
    "Slack webhook": re.compile(r"https://hooks\.slack\.com/services/T\w+/B\w+/\w+"),
    "SendGrid key": re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}"),
    "npm token": re.compile(r"\bnpm_[0-9A-Za-z]{36}\b"),
    "private key": re.compile(
        r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\sA-Za-z0-9+/=\\]{40,}"
        r"(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----)?"
    ),
}


def mask(key: str) -> str:
    """Enough of a key to recognise it, never enough to use it."""
    start = "-----BEGIN PRIVATE KEY" if key.startswith("-----") else key[:7]
    return f"{start}{HIDDEN}"


def hide_secrets(text: str) -> str:
    for pattern in KEYS.values():
        text = pattern.sub(lambda match: mask(match.group(0)), text)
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
