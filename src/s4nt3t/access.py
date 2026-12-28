"""Access control testing: does one of your accounts see the other's pages?

You give S4nt3t two sessions you already hold, for two test accounts you own. It browses the
site as each account to learn which pages belong to whom, then asks for one account's pages
while signed in as the other. A page that the second account can read, but that a signed-out
request cannot, is a broken access control.

Everything here is read-only. It sends GET requests only, through the same gateway as every
scan, so the scope and rate limits still hold. It never signs in for you, never changes data,
and only ever compares your own two accounts.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlsplit

from .checks import Client, Hit, exchange
from .scope import Scope

SAME = 0.95  # two bodies this alike are treated as the same page
MIN_BODY = 16  # a page shorter than this is too small to compare
MAX_BODY = 8_000  # how much of a body we compare
CRAWL_PER_ACCOUNT = 60  # pages fetched while learning one account's pages
MAX_URLS = 150  # addresses carried into the cross-account comparison

_LINKS = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'<>\s]{1,300})""", re.I)
_URLISH = re.compile(r"""["'](/[A-Za-z0-9][^"'<>\s]{0,300}|https?://[^"'<>\s]{1,300})["']""")
_STATIC = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|mp4|pdf)$", re.I)
_LOGIN = re.compile(
    r"""type\s*=\s*["']?password|name\s*=\s*["']?password|\bsign[\s-]?in\b"""
    r"""|\blog[\s-]?in\b""",
    re.I,
)


class AccessError(RuntimeError):
    """The access-control test can't run, with a message meant for the person."""


@dataclass
class Snapshot:
    status: int
    body: str
    login: bool

    @property
    def ok(self) -> bool:
        """A real, substantive page: a signed-in account got content back."""
        return self.status == 200 and not self.login and len(self.body) >= MIN_BODY


def _normalise(text: str) -> str:
    return " ".join(text[:MAX_BODY].split())


def snapshot(response) -> Snapshot | None:
    if response is None:
        return None
    text = response.text
    login = bool(_LOGIN.search(text[:4000])) if response.status_code == 200 else False
    return Snapshot(response.status_code, _normalise(text), login)


def same_page(a: Snapshot | None, b: Snapshot | None) -> bool:
    if a is None or b is None or a.status != 200 or b.status != 200:
        return False
    if a.login or b.login:
        return False
    if len(a.body) < MIN_BODY or len(b.body) < MIN_BODY:
        return False
    matcher = SequenceMatcher(None, a.body, b.body, autojunk=False)
    if matcher.real_quick_ratio() < SAME or matcher.quick_ratio() < SAME:
        return False
    return matcher.ratio() >= SAME


def _links(base: str, body: str) -> Iterator[str]:
    for match in _LINKS.findall(body) + _URLISH.findall(body):
        candidate = match.strip()
        if not candidate or candidate.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        try:
            yield urljoin(base, candidate)
        except ValueError:
            continue


def _never(_url: str) -> bool:
    return False


def _wanted(scope: Scope, url: str, skip: Callable[[str], bool]) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or _STATIC.search(parts.path):
        return False
    if skip(url):
        return False  # an address that may change something, such as /logout
    return scope.check_url(url).allowed


def crawl(
    client: Client,
    scope: Scope,
    headers: dict[str, str],
    seeds: list[str],
    keep_going: Callable[[], None],
    limit: int = CRAWL_PER_ACCOUNT,
    skip: Callable[[str], bool] = _never,
) -> dict[str, Snapshot]:
    """Browse as one account from the seed pages and return each page it reached.

    Addresses that `skip` marks as state-changing are left alone: a signed-in GET to
    /logout or /user/delete could end the session or alter data, so the crawl avoids them.
    """
    seen: dict[str, Snapshot] = {}
    queue: list[str] = []
    for seed in seeds:
        if _wanted(scope, seed, skip) and seed not in queue:
            queue.append(seed)
    while queue and len(seen) < limit:
        keep_going()
        url = queue.pop(0)
        if url in seen:
            continue
        shot = snapshot(client.get(url, **headers))
        if shot is None:
            continue
        seen[url] = shot
        if shot.status == 200 and len(seen) < limit:
            for link in _links(url, shot.body):
                if link not in seen and link not in queue and _wanted(scope, link, skip):
                    queue.append(link)
    return seen


def _identity(client: Client, account: dict) -> str:
    """A string that should differ between two live, different accounts, or '' if unknown."""
    url = account.get("check_url", "")
    if not url:
        return ""
    shot = snapshot(client.get(url, **account["headers"]))
    phrase = account.get("check_contains", "")
    if shot is None or shot.status != 200:
        raise AccessError(
            f"Account '{account['label']}' is not signed in: {url} did not return a page. "
            "Paste a fresh session."
        )
    if phrase and phrase not in shot.body:
        raise AccessError(
            f"Account '{account['label']}' did not show '{phrase}' at {url}. "
            "Check the session and the phrase."
        )
    return phrase or f"len={len(shot.body)}:{shot.status}"


def _evidence(client: Client, label: str, role: str, url: str, headers: dict) -> dict:
    response = client.get(url, **headers)
    if response is None:
        return {"request": f"# Signed in as account {label} ({role})\nGET {url}", "response": ""}
    item = exchange(response)
    item["request"] = f"# Signed in as account {label} ({role})\n{item['request']}"
    return item


def run(
    client: Client,
    scope: Scope,
    accounts: list[dict],
    seeds: list[str],
    keep_going: Callable[[], None],
    say: Callable[[str], None] = lambda _t: None,
    max_urls: int = MAX_URLS,
    skip: Callable[[str], bool] = _never,
) -> Iterator[tuple[Hit, str]]:
    """Yield (finding, status) pairs. status is 'confirmed' or 'manual'.

    Raises AccessError when the sessions can't be trusted, so the caller can report why.
    """
    if len(accounts) < 2:
        raise AccessError("Add two test accounts to run the access-control test.")

    identities = {a["label"]: _identity(client, a) for a in accounts}
    known = [v for v in identities.values() if v]
    verified = len(known) == len(accounts) and len(set(known)) == len(accounts)
    if known and len(set(known)) < len(known):
        raise AccessError("Two accounts look like the same user. Use two different accounts.")

    # Browse as each account to learn which pages belong to whom. A page only one account
    # reached is that account's; a page everyone reached is shared and not tested.
    owned: dict[str, dict[str, Snapshot]] = {}
    order: list[str] = []
    for account in accounts:
        keep_going()
        say(f"  Browsing as account {account['label']}...")
        pages = crawl(client, scope, account["headers"], seeds, keep_going, skip=skip)
        owned[account["label"]] = pages
        for url in pages:
            if url not in order:
                order.append(url)

    labels = [a["label"] for a in accounts]
    by_label = {a["label"]: a for a in accounts}
    tested = 0
    for url in order:
        if tested >= max_urls:
            break
        keep_going()
        owners = [label for label in labels if url in owned[label]]
        readers = [label for label in labels if label not in owners]
        if not readers:
            continue  # a page every account reached is shared, not one account's own
        tested += 1
        anon = snapshot(client.get(url))
        for owner in owners:
            o_shot = owned[owner][url]
            if not o_shot.ok or same_page(anon, o_shot):
                continue  # not a real page, or one anyone can read
            for reader in readers:
                r_shot = snapshot(client.get(url, **by_label[reader]["headers"]))
                if not same_page(r_shot, o_shot):
                    continue
                hit, status = _judge(
                    client, by_label[owner], by_label[reader], url, verified, keep_going
                )
                if hit:
                    yield hit, status


def _judge(
    client: Client,
    owner: dict,
    reader: dict,
    url: str,
    verified: bool,
    keep_going: Callable[[], None],
) -> tuple[Hit | None, str]:
    """Repeat the cross-account read to rule out a page that answers the same to everyone."""
    for _ in range(2):
        keep_going()
        owner_shot = snapshot(client.get(url, **owner["headers"]))
        reader_shot = snapshot(client.get(url, **reader["headers"]))
        anon_shot = snapshot(client.get(url))
        if not (owner_shot and owner_shot.ok and same_page(reader_shot, owner_shot)):
            return None, ""
        if same_page(anon_shot, owner_shot):
            return None, ""
    o_label, r_label = owner["label"], reader["label"]
    parts = urlsplit(url)
    note = (
        f"Account {r_label} received the same page as account {o_label} at this address, "
        f"while a signed-out request did not. Account {r_label} should not be able to read "
        f"account {o_label}'s data here."
    )
    if not verified:
        note += (
            " The accounts were not verified as different users, so check this by hand; "
            "add a check address to each account for a surer result."
        )
    evidence = [
        _evidence(client, o_label, "owns this page", url, owner["headers"]),
        _evidence(client, r_label, "should not see it", url, reader["headers"]),
    ]
    hit = Hit("broken-access", url, note, evidence[0], param=f"{o_label}->{r_label}:{parts.query}")
    hit.evidence = evidence  # type: ignore[assignment]
    status = "confirmed" if verified else "manual"
    return hit, status
