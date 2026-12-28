"""Our own checks. Each sends harmless read-only requests and proves one kind of bug.

A check runs once to spot a candidate. Confirming runs it twice more, with new random
markers and a control request, so a page that says yes to everything can't pass.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from .evidence import clean
from .scope import Scope

REDIRECT_NAMES = frozenset(
    "next url uri redirect redirect_uri redirect_url redirecturl return return_url returnurl "
    "return_to returnto to goto go dest destination continue target redir rurl out".split()
)
_LISTING = re.compile(r"<title>\s*(?:Index of|listing directory|Directory listing for)\s", re.I)
_GIT_HEAD = re.compile(r"^(?:ref: refs/\S+|[0-9a-f]{40})\s*$")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", re.M)


@dataclass
class Hit:
    kind: str
    url: str
    note: str
    evidence: dict
    param: str = ""


class Client:
    """Sends requests through the gateway only."""

    def __init__(self, proxy: str):
        self._http = httpx.Client(
            proxy=proxy,
            verify=False,  # noqa: S501  the gateway re-signs traffic
            timeout=30,
            trust_env=False,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._http.close()

    def get(self, url: str, **headers: str) -> httpx.Response | None:
        try:
            response = self._http.get(url, headers=headers)
        except (httpx.HTTPError, httpx.InvalidURL):
            return None
        # The gateway answers for itself when a target can't be reached.
        if response.headers.get("server", "").startswith("mitmproxy"):
            return None
        return response


def exchange(response: httpx.Response, around: str = "") -> dict:
    request = response.request
    target = request.url.raw_path.decode("ascii", "replace")
    sent = "\n".join(f"{k}: {v}" for k, v in request.headers.items())
    got = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
    return {
        "request": clean(f"{request.method} {target} HTTP/1.1\n{sent}"),
        "response": clean(
            f"HTTP/1.1 {response.status_code} {response.reason_phrase}\n{got}\n\n{response.text}",
            around,
        ),
    }


def with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, value if k == name else v) for k, v in parse_qsl(parts.query, True)]
    if name not in (k for k, _ in pairs):
        pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


def _missing_twin(url: str) -> str:
    """An address beside this one that shouldn't exist."""
    parts = urlsplit(url)
    segments = parts.path.strip("/").split("/")
    segments[0] = f"{segments[0]}-{secrets.token_hex(4)}"
    end = "/" if parts.path.endswith("/") else ""
    return urlunsplit((parts.scheme, parts.netloc, "/" + "/".join(segments) + end, "", ""))


def _is_git(response: httpx.Response) -> bool:
    return response.status_code == 200 and bool(_GIT_HEAD.match(response.text[:200]))


def _is_env(response: httpx.Response) -> bool:
    text = response.text[:5000]
    return (
        response.status_code == 200
        and "html" not in response.headers.get("content-type", "")
        and "<" not in text[:200]
        and len(_ENV_LINE.findall(text)) >= 2
    )


def is_listing(response: httpx.Response) -> bool:
    return response.status_code == 200 and bool(_LISTING.search(response.text[:5000]))


def _file_check(kind: str, matches: Callable, note: str) -> Callable:
    def check(client: Client, url: str, param: str = "", careful: bool = False) -> Hit | None:
        response = client.get(url)
        if response is None or not matches(response):
            return None
        if careful:
            control = client.get(_missing_twin(url))
            if control is None or matches(control):
                return None
        return Hit(kind, url, note, exchange(response))

    return check


exposed_git = _file_check("exposed-git", _is_git, "The server returned a Git repository file.")
exposed_env = _file_check("exposed-env", _is_env, "The server returned a settings file.")
directory_listing = _file_check(
    "directory-listing", is_listing, "The server listed the files in this folder."
)


def cors_hit(response: httpx.Response, url: str, origin: str) -> Hit | None:
    allowed = response.headers.get("access-control-allow-origin", "")
    credentials = response.headers.get("access-control-allow-credentials", "").lower()
    if allowed != origin or credentials != "true":
        return None
    note = f"The server trusts any site, such as {origin}, and allows signed-in requests from it."
    return Hit("cors", url, note, exchange(response))


def random_origin() -> str:
    return f"https://s4nt3t-{secrets.token_hex(4)}.example"


def cors(client: Client, url: str, param: str = "", careful: bool = False) -> Hit | None:
    origin = random_origin()
    response = client.get(url, Origin=origin)
    return cors_hit(response, url, origin) if response is not None else None


def open_redirect(client: Client, url: str, param: str = "", careful: bool = False) -> Hit | None:
    host = f"s4nt3t-{secrets.token_hex(4)}.example"
    tested = with_param(url, param, f"https://{host}/")
    response = client.get(tested)
    if response is None or response.status_code not in (301, 302, 303, 307, 308):
        return None
    try:
        landed = urlsplit(urljoin(tested, response.headers.get("location", ""))).hostname
    except ValueError:
        return None
    if landed != host:
        return None
    note = f"The '{param}' value sent the visitor to {host}, an outside site we chose."
    return Hit("open-redirect", tested, note, exchange(response), param)


def reflected_input(client: Client, url: str, param: str = "", careful: bool = False) -> Hit | None:
    marker = f"s4n{secrets.token_hex(4)}"
    tag = f"<{marker}>"
    tested = with_param(url, param, f"{marker}\"'{tag}")
    response = client.get(tested)
    if response is None or "html" not in response.headers.get("content-type", ""):
        return None
    if tag not in response.text:
        return None
    note = f"The '{param}' value came back as a real HTML tag, {tag}, without being escaped."
    return Hit("reflected-input", tested, note, exchange(response, tag), param)


CHECKS: dict[str, Callable] = {
    "exposed-git": exposed_git,
    "exposed-env": exposed_env,
    "directory-listing": directory_listing,
    "cors": cors,
    "open-redirect": open_redirect,
    "reflected-input": reflected_input,
}  # discover.py adds "graphql-introspection"
SITE_FILES = {"exposed-git": "/.git/HEAD", "exposed-env": "/.env"}


def confirm(client: Client, kind: str, url: str, param: str) -> tuple[Hit | None, str]:
    """Run a check twice with fresh markers. Returns the proof, or why there is none."""
    check = CHECKS.get(kind)
    if check is None:
        return None, "S4nt3t has no safe way to confirm this kind of bug."
    if kind == "exposed-git":
        url = url[: url.index("/.git") + 5] + "/HEAD" if "/.git" in url else url
    hit = None
    for _ in range(2):
        hit = check(client, url, param, careful=True)
        if hit is None:
            return None, "The repeat check did not give the same result."
    return hit, "Two repeat checks gave the same result."


def redirect_like(name: str, value: str) -> bool:
    return name.lower() in REDIRECT_NAMES or value.startswith(("http://", "https://", "/"))


def _folders(url: str) -> list[str]:
    parts = urlsplit(url)
    segments = [s for s in parts.path.split("/")[:-1] if s]
    base = f"{parts.scheme}://{parts.netloc}/"
    return [base + "/".join(segments[: i + 1]) + "/" for i in range(len(segments))]


def look(
    client: Client,
    scope: Scope,
    sites: list[str],
    pages: list[str],
    keep_going: Callable[[], None],
    limit: int = 300,
    skip: Callable[[str], bool] = lambda _url: False,
):
    """Try every check on what the crawl found. Yields hits."""
    for site in sites:
        for kind, path in SITE_FILES.items():
            keep_going()
            url = site.rstrip("/") + path
            if scope.check_url(url).allowed and (hit := CHECKS[kind](client, url, careful=True)):
                yield hit
    addresses: dict[str, None] = {}
    params: dict[tuple[str, str], tuple[str, str]] = {}
    for page in [*sites, *(p for p in pages if not skip(p))]:
        parts = urlsplit(page)
        address = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        for each in (address, *_folders(address)):
            addresses.setdefault(each)
        for name, value in parse_qsl(parts.query, True):
            params.setdefault((address, name), (page, value))
    static = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|mp4)$", re.I)
    chosen = [a for a in addresses if not static.search(a) and scope.check_url(a).allowed]
    for url in chosen[:limit]:
        keep_going()
        origin = random_origin()
        response = client.get(url, Origin=origin)
        if response is None:
            continue
        if hit := cors_hit(response, url, origin):
            yield hit
        if is_listing(response) and (hit := directory_listing(client, url, careful=True)):
            yield hit
    for (address, name), (page, value) in list(params.items())[:limit]:
        if not scope.check_url(address).allowed:
            continue
        keep_going()
        if redirect_like(name, value) and (hit := open_redirect(client, page, name)):
            yield hit
        if hit := reflected_input(client, page, name):
            yield hit
