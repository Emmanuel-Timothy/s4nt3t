"""Decides whether a request may be sent. Every request passes through here."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class ScopeError(ValueError):
    """A scope entry that can't be used, with a message meant for the person."""


def normalise_host(host: str) -> str:
    host = host.strip().strip("[]").rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeError(f"'{host}' is not a valid host name.") from exc
    return host


def normalise_path(path: str) -> str:
    """Reduce a path to the form a server would act on, so exclusions can't be dodged."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    parts: list[str] = []
    for part in path.replace("\\", "/").split("/"):
        part = part.split(";", 1)[0]
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/" + "/".join(parts).lower()


@dataclass(frozen=True)
class Entry:
    host: str  # "" means every host (only for exclusions)
    wildcard: bool = False
    port: int | None = None
    path: str = "/"

    def matches_host(self, host: str, port: int | None) -> bool:
        if self.port is not None and port is not None and port != self.port:
            return False
        if self.host == "":
            return True
        if self.wildcard:
            return host.endswith("." + self.host)
        return host == self.host

    def matches_path(self, path: str) -> bool:
        return self.path == "/" or path == self.path or path.startswith(self.path + "/")

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        text = ("*." if self.wildcard else "") + host
        if self.port is not None:
            text += f":{self.port}"
        return text + (self.path if self.path != "/" else "") or "/"


def parse_entry(text: str, *, exclusion: bool = False) -> Entry:
    raw = text.strip()
    if not raw:
        raise ScopeError("A scope entry can't be empty.")
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    if raw.startswith("/"):
        if not exclusion:
            raise ScopeError(f"'{text}' is a path. Allowed entries must be hosts.")
        path = normalise_path(raw)
        if path == "/":
            raise ScopeError("Excluding '/' on every host would exclude everything.")
        return Entry(host="", path=path)
    if "@" in raw or any(c.isspace() for c in raw):
        raise ScopeError(f"'{text}' is not a valid scope entry.")
    host_part, slash, path_part = raw.partition("/")
    path = normalise_path(path_part) if slash else "/"
    if path != "/" and not exclusion:
        if re.fullmatch(r"\d+", path_part):
            raise ScopeError(f"'{text}' looks like an address range. List each address instead.")
        raise ScopeError(f"'{text}' has a path. Allow the host, then exclude paths you must avoid.")
    wildcard = host_part.startswith("*.")
    if wildcard:
        host_part = host_part[2:]
    # A bare IPv6 address holds colons of its own.
    if host_part.count(":") > 1 and not host_part.startswith("["):
        host_part = f"[{host_part}]"
    try:
        split = urlsplit("//" + host_part)
        host, port = split.hostname or "", split.port
    except ValueError as exc:
        raise ScopeError(f"'{text}' is not a valid scope entry.") from exc
    host = normalise_host(host)
    try:
        ipaddress.ip_address(host)
        if wildcard:
            raise ScopeError(f"'{text}': a wildcard needs a domain name, not an address.")
    except ValueError as exc:
        if isinstance(exc, ScopeError):
            raise
        labels = host.split(".")
        if not all(_LABEL.match(label) for label in labels):
            raise ScopeError(f"'{text}' is not a valid host name.") from None
        if wildcard and len(labels) < 2:
            raise ScopeError(f"'{text}' covers a whole top-level domain.") from None
    return Entry(host=host, wildcard=wildcard, port=port, path=path)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""


@dataclass
class Scope:
    allow: list[Entry]
    exclude: list[Entry] = field(default_factory=list)
    local_target: bool = False

    @classmethod
    def parse(cls, allow: list[str], exclude: list[str] | None = None, local_target: bool = False):
        entries = [parse_entry(a) for a in allow]
        if not entries:
            raise ScopeError("Add at least one allowed host.")
        return cls(entries, [parse_entry(e, exclusion=True) for e in exclude or []], local_target)

    def check_host(self, host: str, port: int | None = None) -> Decision:
        try:
            host = normalise_host(host)
        except ScopeError as exc:
            return Decision(False, str(exc))
        for entry in self.exclude:
            if entry.path == "/" and entry.host and entry.matches_host(host, port):
                return Decision(False, f"{host} is excluded")
        if not any(entry.matches_host(host, port) for entry in self.allow):
            return Decision(False, f"{host} is not in scope")
        return Decision(True)

    def check(self, method: str, scheme: str, host: str, port: int, path: str) -> Decision:
        if method.upper() not in SAFE_METHODS:
            return Decision(False, f"{method.upper()} requests are not allowed")
        if scheme not in ("http", "https"):
            return Decision(False, f"{scheme} is not allowed")
        decision = self.check_host(host, port)
        if not decision.allowed:
            return decision
        host, clean = normalise_host(host), normalise_path(path)
        for entry in self.exclude:
            if entry.matches_host(host, port) and entry.matches_path(clean):
                return Decision(False, f"{clean} is excluded")
        return Decision(True)

    def check_url(self, url: str) -> Decision:
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            return Decision(False, "not a valid address")
        return self.check("GET", parts.scheme, parts.hostname or "", port, parts.path or "/")

    def check_address(self, address: str) -> Decision:
        """Refuse private and local addresses unless this is a local practice target."""
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address):
            ip = ip.ipv4_mapped or ip.sixtofour or ip
        if ip.is_global and not ip.is_multicast:
            return Decision(True)
        if self.local_target and (ip.is_private or ip.is_loopback):
            return Decision(True)
        return Decision(False, f"{ip} is a private or local address")
