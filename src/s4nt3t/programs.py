"""Checks a program's details once, for both the terminal and the dashboard."""

from __future__ import annotations

import re

from .scope import Scope, ScopeError

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
RESERVED = {"host", "content-length", "transfer-encoding", "connection", "upgrade"}
MAX_RATE = 50.0
DEFAULT_RATE = 5.0


def build(
    name: str,
    allow: list[str],
    exclude: list[str] | None = None,
    rate: float = DEFAULT_RATE,
    headers: list[str] | None = None,
    user_agent: str = "",
    rules_ok: bool = False,
    local_target: bool = False,
) -> dict:
    name = name.strip()
    if not NAME.match(name):
        raise ScopeError("Use letters, numbers, dots, dashes or underscores for the name.")
    allow = [a.strip() for a in allow if a.strip()]
    exclude = [e.strip() for e in exclude or [] if e.strip()]
    scope = Scope.parse(allow, exclude, local_target)
    if not 0.1 <= rate <= MAX_RATE:
        raise ScopeError(f"The request limit must be between 0.1 and {MAX_RATE:.0f} per second.")
    parsed: dict[str, str] = {}
    for line in headers or []:
        if not line.strip():
            continue
        key, colon, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if not colon or not HEADER_NAME.match(key) or not value.isprintable():
            raise ScopeError(f"'{line}' is not a header. Write it as Name: value.")
        if key.lower() in RESERVED:
            raise ScopeError(f"The {key} header can't be changed.")
        parsed[key] = value
    if not user_agent.isprintable():
        raise ScopeError("The user agent holds characters that can't be sent.")
    return {
        "name": name,
        "allow": [str(e) for e in scope.allow],
        "exclude": [str(e) for e in scope.exclude],
        "rate": rate,
        "headers": parsed,
        "user_agent": user_agent.strip(),
        "rules_ok": rules_ok,
        "local_target": local_target,
    }


def scope_of(program: dict) -> Scope:
    return Scope.parse(program["allow"], program["exclude"], bool(program["local_target"]))
