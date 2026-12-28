"""Looks deeper than the crawl: scripts, API descriptions and library versions."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urljoin, urlsplit

import httpx

from .checks import Client, Hit, exchange
from .evidence import KEYS, clean, mask
from .scope import Scope

MAX_SCRIPTS = 80
MAX_PATHS = 200
MAX_ENDPOINTS = 500
MAX_TEXT = 6_000_000
ADVISORIES = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"

SPEC_PATHS = (
    "/openapi.json /swagger.json /api/openapi.json /api/swagger.json /v2/api-docs /v3/api-docs "
    "/swagger/v1/swagger.json /api-docs /api-docs.json /api-docs/swagger-ui-init.js"
).split()
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/v1")
_SCHEMA_QUERY = "{__schema{queryType{name fields{name}}mutationType{name fields{name}}types{name}}}"

_SCRIPT_TAG = re.compile(r"<script[^>]+src\s*=\s*[\"']?([^\"'\s>]+)", re.I)
_PRELOAD = re.compile(r"<link[^>]+href\s*=\s*[\"']?([^\"'\s>]+\.m?js)[\"'\s>]", re.I)
_IMPORT = re.compile(r"[\"'`](\.{1,2}/[\w./-]+\.m?js)[\"'`]")
_PATH = re.compile(
    r"[\"'`]((?:/|(?:api|rest|v\d)/)[A-Za-z0-9_~.-]+(?:/[A-Za-z0-9_~.:{}$-]*)*"
    r"(?:\?[\w.=&%{}$-]*)?)(?=[\"'`$])"
)
_STATIC = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm|pdf|html?)$",
    re.I,
)
# A GET shouldn't change anything, but on a badly built site these might.
_RISKY = re.compile(
    r"(?:^|[/_.?&=-])(?:log-?out|sign-?out|delete|remove|destroy|drop|reset|erase|purge|cancel|"
    r"unsubscribe|deactivate|disable|revoke|shutdown|restart|pay|checkout|transfer|send|change|"
    r"update|edit|create|add|save|set|approve|accept|reject|confirm)"
    r"(?:$|[/_.?&=-]|(?-i:[A-Z]))",
    re.I,
)

LIBRARIES = {
    "jquery": r"jquery",
    "jquery-ui": r"jquery[ -]?ui",
    "bootstrap": r"bootstrap",
    "angular": r"angular(?:js)?",
    "vue": r"vue(?:\.js)?",
    "lodash": r"lodash",
    "moment": r"moment(?:\.js)?",
    "handlebars": r"handlebars(?:\.js)?",
    "dompurify": r"dompurify",
    "axios": r"axios",
    "underscore": r"underscore(?:\.js)?",
    "knockout": r"knockout(?:\.js)?",
    "marked": r"marked",
    "select2": r"select2",
}
_VERSION = r"(\d+\.\d+\.\d+)(?![\d.]*-)"


@dataclass(frozen=True)
class Endpoint:
    method: str
    url: str
    source: str
    note: str = ""


def risky(url: str) -> bool:
    parts = urlsplit(url)
    return bool(_RISKY.search(parts.path + ("?" + parts.query if parts.query else "")))


def script_links(html: str, base: str) -> list[str]:
    found = _SCRIPT_TAG.findall(html) + _PRELOAD.findall(html)
    return list(dict.fromkeys(urljoin(base, link) for link in found))


def script_paths(text: str) -> list[str]:
    """Addresses written inside a script, up to any part filled in at run time."""
    paths: dict[str, None] = {}
    for path in _PATH.findall(text):
        path = re.split(r"\$\{|\{|/:", path)[0]
        path = path if path.startswith("/") else "/" + path
        if len(path) > 2 and not _STATIC.search(path.split("?")[0]):
            paths.setdefault(path)
    return list(paths)


def libraries(text: str) -> set[tuple[str, str]]:
    """Library versions named by a banner comment, a file name or a CDN address."""
    found = set()
    for name, pattern in LIBRARIES.items():
        banner = rf"/\*!?[\s*]*(?:@license\s+)?{pattern}(?: JavaScript Library)?\s+v?{_VERSION}"
        address = rf"/{pattern}(?:[@/]|[.-]v?){_VERSION}(?:/|\.min|\.js|\.slim|\.bundle)"
        for match in re.finditer(f"(?:{banner}|{address})", text[:MAX_TEXT], re.I):
            found.add((name, next(g for g in match.groups() if g)))
    return found


def leaked_keys(text: str) -> list[tuple[str, str]]:
    """(kind of key, the key itself) for each distinct key in a text."""
    found: dict[str, str] = {}
    for label, pattern in KEYS.items():
        for match in pattern.finditer(text):
            key = match.group(0)
            if "EXAMPLE" not in key and len(set(key)) > 6:
                found.setdefault(key, label)
    return [(label, key) for key, label in found.items()]


def parse_spec(text: str) -> dict | None:
    """Read an OpenAPI description, either plain JSON or inside a Swagger UI script."""
    marker = re.search(r'"(?:swaggerDoc|spec)"\s*:\s*(?=\{)', text)
    try:
        spec, _ = json.JSONDecoder().raw_decode(text[marker.end() :] if marker else text.lstrip())
    except (ValueError, RecursionError):
        return None
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return None
    return spec if "openapi" in spec or "swagger" in spec else None


def spec_endpoints(spec: dict, address: str) -> list[Endpoint]:
    servers = spec.get("servers")
    first = servers[0] if isinstance(servers, list) and servers else {}
    base = first.get("url", "/") if isinstance(first, dict) else "/"
    if "swagger" in spec:
        parts = urlsplit(address)
        host = spec.get("host") or parts.netloc
        base = f"{parts.scheme}://{host}{spec.get('basePath') or '/'}"
    base = urljoin(address, str(base)).rstrip("/")
    found = []
    for path, methods in spec["paths"].items():
        if not isinstance(methods, dict) or not str(path).startswith("/"):
            continue
        for method, details in methods.items():
            if method.lower() not in ("get", "head", "post", "put", "patch", "delete", "options"):
                continue
            details = details if isinstance(details, dict) else {}
            shared = methods.get("parameters")
            listed = [*(details.get("parameters") or []), *(shared or [])]
            names = [
                str(p["name"])
                for p in listed
                if isinstance(p, dict) and p.get("in") == "query" and p.get("name")
            ]
            url = base + quote(str(path), safe="/{}:@!$&'()*+,;=~.-_%")
            if method.lower() == "get" and names:
                url += "?" + urlencode({name: "1" for name in names})
            found.append(Endpoint(method.upper(), url, "API description"))
            if len(found) >= MAX_ENDPOINTS:
                return found
    return found


def graphql_schema(client: Client, url: str) -> tuple[httpx.Response, dict] | None:
    response = client.get(f"{url}?{urlencode({'query': _SCHEMA_QUERY})}", Accept="application/json")
    if response is None:
        return None
    try:
        schema = response.json()["data"]["__schema"]
        return (response, schema) if schema["types"] else None
    except (ValueError, KeyError, TypeError):
        return None


def graphql(client: Client, url: str, param: str = "", careful: bool = False) -> Hit | None:
    base = url.split("?", 1)[0]
    if not (found := graphql_schema(client, base)):
        return None
    note = "The GraphQL server gives its full list of queries and types to anyone who asks."
    return Hit("graphql-introspection", base, note, exchange(found[0]))


def _operations(schema: dict, url: str) -> Iterator[Endpoint]:
    for key, method in (("queryType", "QUERY"), ("mutationType", "MUTATION")):
        for item in ((schema.get(key) or {}).get("fields") or [])[:MAX_ENDPOINTS]:
            yield Endpoint(method, f"{url}#{item.get('name', '')}", "GraphQL")


def advisories(found: set[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
    """Ask npm's public advisory service. It is told library names and versions, nothing else."""
    result = {}
    with httpx.Client(timeout=20) as http:
        for name, version in sorted(found):
            reply = http.post(ADVISORIES, json={name: [version]})
            reply.raise_for_status()
            if listed := reply.json().get(name):
                result[(name, version)] = listed
    return result


class Explorer:
    """Runs discovery on one site. `add` receives endpoints, `page` gets pages worth testing."""

    def __init__(
        self,
        client: Client,
        scope: Scope,
        keep_going: Callable[[], None],
        add: Callable[[Endpoint, int | None], None],
        page: Callable[[str], None],
    ):
        self.client, self.scope, self.keep_going = client, scope, keep_going
        self.add, self.page = add, page
        self.libraries: set[tuple[str, str]] = set()

    def _get(self, url: str) -> httpx.Response | None:
        self.keep_going()
        return self.client.get(url) if self.scope.check_url(url).allowed else None

    def explore(self, site: str, known: list[str]) -> Iterator[Hit]:
        paths: dict[str, None] = {}
        yield from self._scripts(site, known, paths)
        self._specs(site)
        yield from self._graphql(site)
        self._try_paths(site, list(paths))

    def _scripts(self, site: str, known: list[str], paths: dict[str, None]) -> Iterator[Hit]:
        home = self._get(site)
        queue = [url for url in known if urlsplit(url).path.endswith((".js", ".mjs"))]
        if home is not None:
            text = home.text[:MAX_TEXT]
            links = script_links(text, site)
            # A library on another host is named by its address, so it needn't be fetched.
            self.libraries |= libraries("\n".join(links))
            paths.update(dict.fromkeys(script_paths(text)))
            queue = links + queue
            yield from self._keys(home)
        seen: set[str] = set()
        while queue and len(seen) < MAX_SCRIPTS:
            url = queue.pop(0).split("#")[0]
            if url in seen:
                continue
            seen.add(url)
            script = self._get(url)
            if script is None or script.status_code != 200:
                continue
            if "html" in script.headers.get("content-type", ""):
                continue
            text = script.text[:MAX_TEXT]
            self.libraries |= libraries(url + "\n" + text)
            paths.update(dict.fromkeys(script_paths(text)))
            queue += [urljoin(url, link) for link in _IMPORT.findall(text)]
            yield from self._keys(script)

    @staticmethod
    def _keys(response: httpx.Response) -> Iterator[Hit]:
        for label, key in leaked_keys(response.text[:MAX_TEXT]):
            number = hashlib.sha256(key.encode()).hexdigest()[:8]
            note = f"The page holds what looks like a {label}, {mask(key)}. S4nt3t did not try it."
            url = str(response.request.url)
            yield Hit("leaked-key", url, note, exchange(response, mask(key)), f"{label} {number}")

    def _specs(self, site: str) -> None:
        for path in SPEC_PATHS:
            address = site.rstrip("/") + path
            reply = self._get(address)
            if reply is None or reply.status_code != 200:
                continue
            spec = parse_spec(reply.text[:MAX_TEXT])
            if spec is None:
                continue
            for endpoint in spec_endpoints(spec, address):
                if not self.scope.check_url(endpoint.url).allowed:
                    continue
                self.add(endpoint, None)
                if endpoint.method == "GET" and "{" not in endpoint.url and not risky(endpoint.url):
                    self.page(endpoint.url)

    def _graphql(self, site: str) -> Iterator[Hit]:
        for path in GRAPHQL_PATHS:
            url = site.rstrip("/") + path
            self.keep_going()
            if not self.scope.check_url(url).allowed:
                continue
            if found := graphql_schema(self.client, url):
                for endpoint in _operations(found[1], url):
                    self.add(endpoint, None)
                note = "The GraphQL server gives its full list of queries and types to anyone."
                yield Hit("graphql-introspection", url, note, exchange(found[0]))

    def _try_paths(self, site: str, paths: list[str]) -> None:
        """Ask for each address once, and keep the ones that aren't the site's 'not found' page."""

        def look(response: httpx.Response) -> tuple[int, int]:
            return response.status_code, len(response.content)

        root = "{0.scheme}://{0.netloc}".format(urlsplit(site))
        missing: dict[str, tuple[int, int] | None] = {}
        for path in paths[:MAX_PATHS]:
            url = root + path
            if not self.scope.check_url(url).allowed:
                continue
            if risky(url):
                self.add(
                    Endpoint("?", url, "JavaScript", "Not opened: it may change something"), None
                )
                continue
            # An API often has a 'not found' page of its own, so compare inside each area.
            area = path.split("?")[0].strip("/").split("/")[0] if path.count("/") > 1 else ""
            if area not in missing:
                probe = "/".join(filter(None, (root, area, secrets.token_hex(6))))
                control = self._get(probe)
                missing[area] = look(control) if control is not None else None
            response = self._get(url)
            if response is None or response.status_code in (404, 410):
                continue
            usual = missing[area]
            same_kind = usual and usual[0] == response.status_code
            # The missing address is often printed in the page, so lengths differ a little.
            if same_kind and abs(usual[1] - len(response.content)) <= 200:
                continue
            self.add(Endpoint("GET", url, "JavaScript"), response.status_code)
            if response.status_code < 400:
                self.page(url)


def library_hit(site: str, name: str, version: str, listed: list[dict]) -> Hit:
    lines = [
        f"- {a.get('severity', 'unknown')}: {a.get('title', '')} ({a.get('url', '')}), "
        f"affects {a.get('vulnerable_versions', '')}"
        for a in listed[:10]
    ]
    note = (
        f"The site uses {name} {version}, which has {len(listed)} published "
        f"{'vulnerability' if len(listed) == 1 else 'vulnerabilities'}. "
        "Nothing here shows that the site can be attacked through them."
    )
    evidence = {"request": f"{name} {version}, seen on {site}", "response": clean("\n".join(lines))}
    return Hit(f"known-vulnerability:{name}", site, note, evidence, version)
