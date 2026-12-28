"""Checks a test account's details once, for both the terminal and the dashboard.

An account is a set of request headers that carry one of your own signed-in sessions, such
as a Cookie or an Authorization header. S4nt3t uses two of them to see whether one account
can read the other's pages. It signs in as nobody new: you paste a session you already hold.
"""

from __future__ import annotations

import re

from .scope import ScopeError

LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
# These describe the message, not the session, so a saved account may not set them.
RESERVED = {"host", "content-length", "transfer-encoding", "connection", "upgrade"}
SESSION_HEADERS = ("cookie", "authorization", "x-api-key", "x-auth-token")


class AccountError(ScopeError):
    """An account detail that can't be used, with a message meant for the person."""


def parse_headers(lines: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in lines or []:
        if not line.strip():
            continue
        key, colon, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if not colon or not HEADER_NAME.match(key) or not value.isprintable():
            raise AccountError(f"'{line}' is not a header. Write it as Name: value.")
        if key.lower() in RESERVED:
            raise AccountError(f"The {key} header can't be set on an account.")
        parsed[key] = value
    return parsed


def build(
    label: str,
    headers: list[str] | None = None,
    check_url: str = "",
    check_contains: str = "",
) -> dict:
    label = label.strip()
    if not LABEL.match(label):
        raise AccountError("Use letters, numbers, spaces, dots, dashes or underscores for a label.")
    parsed = parse_headers(headers or [])
    if not parsed:
        raise AccountError(
            "Add at least one session header, such as a Cookie or an Authorization header."
        )
    if not any(name.lower() in SESSION_HEADERS for name in parsed):
        raise AccountError(
            "None of the headers carries a session. Add a Cookie or an Authorization header."
        )
    check_url, check_contains = check_url.strip(), check_contains.strip()
    if check_url and "://" not in check_url:
        raise AccountError("The check address must be a full http(s) URL.")
    if check_contains and not check_url:
        raise AccountError("A check phrase needs a check address to look on.")
    return {
        "label": label,
        "headers": parsed,
        "check_url": check_url,
        "check_contains": check_contains,
    }
