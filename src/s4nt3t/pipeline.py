"""Runs a scan: find hosts, check what is live, map pages, look, confirm, draft."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import access, checks, discover, reports, templates, tools, vault
from .checks import Client, Hit
from .db import SEVERITIES, Database
from .evidence import clean
from .gateway import Gateway
from .programs import scope_of
from .scope import normalise_path

STEPS = {
    "hosts": "Find hosts",
    "live": "Check what is live",
    "pages": "Map pages",
    "discover": "Look deeper",
    "checks": "Look for bugs",
    "confirm": "Confirm findings",
    "access": "Access-control test",
    "drafts": "Draft reports",
}
TITLES = {
    "exposed-git": ("Git repository exposed", "high"),
    "exposed-env": ("Settings file exposed", "high"),
    "directory-listing": ("Folder contents are listed", "low"),
    "cors": ("Any website can read signed-in responses (CORS)", "medium"),
    "open-redirect": ("Open redirect", "low"),
    "reflected-input": ("Input is returned without escaping", "medium"),
    "graphql-introspection": ("GraphQL schema is public", "info"),
    "leaked-key": ("Possible key in a public script", "medium"),
    "broken-access": ("One account can read another account's data", "high"),
}
checks.CHECKS["graphql-introspection"] = discover.graphql
MAX_PAGES = 500
NEXT_STEP = {
    "leaked-key": "Some keys are meant to be public. Read the key owner's documentation to see "
    "what this kind of key allows, and don't use the key yourself.",
    "known-vulnerability": "A version match alone is not a bug. Read each advisory and check that "
    "the site uses the affected feature before you report it.",
}
MANUAL = "Open the address and compare it with the evidence. Report it only if you can show harm."


def finding_key(kind: str, url: str, param: str = "") -> str:
    """The same bug on the same host and path is one finding, whatever the query was."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    # These describe a whole site, so the page they were seen on doesn't matter.
    path = "/" if kind in ("cors", "exposed-git") else normalise_path(parts.path)
    text = "\n".join((kind, (parts.hostname or "").lower(), str(port), path, param))
    return hashlib.sha256(text.encode()).hexdigest()


def classify(template: str, url: str) -> str:
    """Give scanner results for bugs we can confirm the same name as our own checks."""
    path = urlsplit(url).path.lower()
    if "/.git/" in path:
        return "exposed-git"
    if path.endswith("/.env"):
        return "exposed-env"
    if re.search(r"(dir(ectory)?-listing|listing-enabled)", template):
        return "directory-listing"
    if "cors" in template:
        return "cors"
    return template


class Scan:
    def __init__(self, db: Database, scan_id: int, say=lambda _text: None):
        self.db, self.id, self.say = db, scan_id, say
        self.row = db.scan(scan_id) or {}
        self.program = db.program(self.row["program_id"]) or {}
        self.scope = scope_of(self.program)
        self.rate = str(max(1, int(self.program["rate"])))
        # Few enough at once that none waits long enough for the limit to time out.
        self.parallel = str(max(1, min(10, int(self.program["rate"]))))
        self.notes: list[str] = list(self.row["notes"])
        self.gateway: Gateway | None = None
        self.client: Client | None = None

    def keep_going(self) -> None:
        if self.db.stop_requested(self.id):
            raise tools.Stopped
        if self.gateway and not self.gateway.alive:
            raise tools.ToolError("The gateway stopped, so the scan stopped too.")

    def note(self, text: str) -> None:
        self.notes.append(text)
        self.db.update_scan(self.id, notes=self.notes)
        self.say(text)

    def values(self, kind: str) -> list[str]:
        return [item["value"] for item in self.db.items(self.id, kind)]

    def run(self) -> str:
        """Run every unfinished step. Returns the final status."""
        if not self.program["rules_ok"]:
            self.db.update_scan(
                self.id, status="failed", finished=time.time(), error="Rules not confirmed."
            )
            raise tools.ToolError("Confirm that you read the program's rules before scanning.")
        self.db.update_scan(self.id, status="running", pid=os.getpid())
        done = list(self.row["done"])
        status, error = "finished", ""
        try:
            with Gateway(self.scope, self.program, self.db.path, self.id) as self.gateway:
                self.client = Client(self.gateway.url)
                try:
                    for step, label in STEPS.items():
                        if step in done:
                            continue
                        self.keep_going()
                        self.db.update_scan(self.id, step=step)
                        self.say(f"{label}...")
                        getattr(self, step)()
                        done.append(step)
                        self.db.update_scan(self.id, done=done)
                finally:
                    self.client.close()
        except (tools.Stopped, KeyboardInterrupt):
            status = "stopped"
        except Exception as exc:  # the scan keeps what it has and can resume
            status, error = "failed", str(exc) or type(exc).__name__
        self.db.update_scan(self.id, status=status, error=error, finished=time.time())
        return status

    def _tool(self, name: str, lines: list[str], *args: str, timeout: float = 3600):
        """Run a scanner on a list of inputs, through the gateway."""
        assert self.gateway
        with tempfile.TemporaryDirectory(prefix="s4nt3t-") as folder:
            listed = Path(folder) / "input.txt"
            listed.write_text("\n".join(lines) + "\n")
            command = [tools.require(name), "-list", str(listed), "-duc", "-silent"]
            command += ["-proxy", self.gateway.url, "-rl", self.rate, *args]
            for line in tools.run(command, self.keep_going, timeout):
                try:
                    yield json.loads(line)
                except ValueError:
                    continue

    def hosts(self) -> None:
        for entry in self.scope.allow:
            if not entry.wildcard:
                host = f"[{entry.host}]" if ":" in entry.host else entry.host
                self.db.add_item(self.id, "host", f"{host}:{entry.port}" if entry.port else host)
                continue
            command = [tools.require("subfinder"), "-d", entry.host, "-silent", "-duc"]
            try:
                # subfinder asks public data sources, never the target, so it goes direct.
                for line in tools.run(command, self.keep_going, 900, direct=True):
                    host = line.strip().lower()
                    if self.scope.check_host(host, entry.port).allowed:
                        port = f":{entry.port}" if entry.port else ""
                        self.db.add_item(self.id, "host", host + port)
            except tools.ToolError as exc:
                self.note(f"Subdomain search for {entry} was cut short: {exc}")
        self.say(f"  {len(self.values('host'))} hosts in scope")

    def live(self) -> None:
        hosts = self.values("host")
        if hosts:
            args = ["-json", "-sc", "-title", "-td", "-retries", "0", "-timeout", "20"]
            for found in self._tool("httpx", hosts, *args, "-t", self.parallel):
                if found.get("failed") or found.get("webserver", "").startswith("mitmproxy"):
                    continue
                url = found.get("url", "")
                if self.scope.check_url(url).allowed:
                    data = {
                        "status": found.get("status_code"),
                        "title": found.get("title", ""),
                        "tech": found.get("tech") or [],
                    }
                    self.db.add_item(self.id, "site", url, data)
        count = len(self.values("site"))
        self.say(f"  {count} sites answered")
        if not count:
            self.note("No site in scope answered.")

    def pages(self) -> None:
        sites = self.values("site")
        if sites:
            args = ["-jsonl", "-or", "-ob", "-jc", "-kf", "all", "-d", "3", "-fs", "fqdn", "-dr"]
            args += ["-retry", "0", "-timeout", "20", "-c", self.parallel, "-p", "2"]
            args += ["-mdp", str(MAX_PAGES), "-ct", "20m"]
            for found in self._tool("katana", sites, *args):
                url = (found.get("request") or {}).get("endpoint", "")
                method = (found.get("request") or {}).get("method", "GET")
                if method == "GET" and self.scope.check_url(url).allowed:
                    self.db.add_item(self.id, "page", url)
        self.say(f"  {len(self.values('page'))} pages")

    def discover(self) -> None:
        assert self.client
        explorer = discover.Explorer(
            self.client, self.scope, self.keep_going, self._endpoint, self._page
        )
        known = self.values("page")
        for site in self.values("site"):
            host = urlsplit(site).netloc
            mine = [page for page in known if urlsplit(page).netloc == host]
            explorer.libraries = set()
            for hit in explorer.explore(site, mine):
                self._record(hit, *TITLES[hit.kind], "s4nt3t")
            self._match_libraries(site, explorer.libraries)
        self.say(f"  {len(self.values('endpoint'))} more addresses")

    def _endpoint(self, found: discover.Endpoint, status: int | None) -> None:
        data = {
            "method": found.method,
            "url": found.url,
            "source": found.source,
            "note": found.note,
            "status": status,
        }
        self.db.add_item(self.id, "endpoint", f"{found.method} {found.url}", data)

    def _page(self, url: str) -> None:
        self.db.add_item(self.id, "page", url)

    def _match_libraries(self, site: str, found: set[tuple[str, str]]) -> None:
        for name, version in found:
            data = {"name": name, "version": version, "site": site}
            self.db.add_item(self.id, "library", f"{site} {name} {version}", data)
        if not found:
            return
        try:
            matched = discover.advisories(found)
        except (httpx.HTTPError, ValueError) as exc:
            self.note(f"Known vulnerabilities could not be looked up: {type(exc).__name__}")
            return
        for (name, version), listed in matched.items():
            hit = discover.library_hit(site, name, version, listed)
            title = f"{name} {version} has known vulnerabilities"
            self._record(hit, title, "low", "npm advisories")

    def checks(self) -> None:
        assert self.client
        sites = self.values("site")
        if not sites:
            return
        for hit in checks.look(
            self.client,
            self.scope,
            sites,
            self.values("page"),
            self.keep_going,
            skip=discover.risky,
        ):
            title, severity = TITLES[hit.kind]
            self._record(hit, title, severity, "s4nt3t")
        folder = tools.templates_dir()
        if not (folder / "http").is_dir():
            raise tools.ToolError("The nuclei templates are missing. Run: s4nt3t setup")
        chosen = templates.screen(folder, bool(self.row["deep"]))
        self.say(f"  Running {len(chosen)} nuclei checks. This is the long part.")
        with tempfile.TemporaryDirectory(prefix="s4nt3t-") as temp:
            listed = Path(temp) / "templates.txt"
            listed.write_text("\n".join(map(str, chosen)))
            args = ["-jsonl", "-ot", "-ni", "-dr", "-nh", "-nmhe", "-pt", "http"]
            args += ["-s", templates.SEVERITIES, "-t", str(listed), "-retries", "0"]
            args += ["-timeout", "20", "-c", self.parallel, "-bs", "2", "-ud", str(folder)]
            args += ["-etags", ",".join(sorted(templates.BANNED_TAGS))]
            for found in self._tool("nuclei", sites, *args, timeout=6 * 3600):
                self._record_nuclei(found)

    def _record_nuclei(self, found: dict) -> None:
        url = found.get("matched-at") or found.get("url") or ""
        response = found.get("response", "")
        # The gateway's own error pages are not the target's answers.
        if not self.scope.check_url(url).allowed or "server: mitmproxy" in response.lower():
            return
        info = found.get("info") or {}
        template = found.get("template-id", "unknown")
        kind = classify(template, url)
        severity = str(info.get("severity", "unknown")).lower()
        if severity not in SEVERITIES:
            severity = "unknown"
        title = info.get("name", template)
        if kind in TITLES:
            title, severity = TITLES[kind]
        elif found.get("matcher-name"):
            title = f"{title} ({found['matcher-name']})"
            kind = f"{template}:{found['matcher-name']}"
        evidence = {"request": clean(found.get("request", "")), "response": clean(response)}
        hit = Hit(kind, url, str(info.get("description") or "").strip(), evidence)
        self._record(hit, title, severity, f"nuclei {template}")

    def _record(self, hit: Hit, title: str, severity: str, source: str) -> None:
        key = finding_key(hit.kind, hit.url, hit.param)
        values = {
            "kind": hit.kind,
            "title": title,
            "severity": severity,
            "url": hit.url,
            "param": hit.param,
            "source": source,
            "detail": hit.note,
            "evidence": [hit.evidence],
        }
        _, new = self.db.record_finding(self.program["id"], self.id, key, values)
        if new:
            self.say(f"  Found: {title} at {hit.url}")

    def confirm(self) -> None:
        assert self.client
        for finding in self.db.findings(self.program["id"], "candidate"):
            self.keep_going()
            hit, why = checks.confirm(
                self.client, finding["kind"], finding["url"], finding["param"]
            )
            if hit:
                self.db.update_finding(
                    finding["id"],
                    status="confirmed",
                    url=hit.url,
                    detail=hit.note,
                    evidence=[hit.evidence],
                    check_note=why,
                )
                self.say(f"  Confirmed: {finding['title']} at {hit.url}")
            else:
                self.db.update_finding(finding["id"], status="manual", check_note=f"{why} {MANUAL}")

    def access(self) -> None:
        """Browse as each saved account and flag pages one account should not see."""
        assert self.client
        rows = self.db.accounts(self.program["id"])
        if len(rows) < 2:
            if rows:
                self.note("Access-control test skipped: add a second test account.")
            return
        try:
            accounts = [{"label": row["label"], **vault.unseal(row["secret"])} for row in rows]
        except vault.VaultError as exc:
            self.note(f"Access-control test skipped: {exc}")
            return
        seeds = self.values("site") + self.values("page") + self.values("endpoint")
        if not seeds:
            self.note("Access-control test skipped: no pages were found to compare.")
            return
        try:
            for hit, status in access.run(
                self.client,
                self.scope,
                accounts,
                seeds,
                self.keep_going,
                self.say,
                skip=discover.risky,
            ):
                self._record_access(hit, status)
        except access.AccessError as exc:
            self.note(f"Access-control test: {exc}")

    def _record_access(self, hit: Hit, status: str) -> None:
        title, severity = TITLES[hit.kind]
        key = finding_key(hit.kind, hit.url, hit.param)
        values = {
            "kind": hit.kind,
            "title": title,
            "severity": severity,
            "url": hit.url,
            "param": hit.param,
            "source": "s4nt3t access",
            "detail": hit.note,
            "evidence": hit.evidence,
        }
        finding_id, new = self.db.record_finding(self.program["id"], self.id, key, values)
        known = self.db.finding(finding_id)
        if known and known["status"] == "dismissed":
            return  # a finding the person set aside stays hidden
        note = (
            "A repeated cross-account read gave the same result."
            if status == "confirmed"
            else "Verify the two accounts are different users, then check this by hand."
        )
        self.db.update_finding(
            finding_id, status=status, detail=hit.note, evidence=hit.evidence, check_note=note
        )
        if new:
            self.say(f"  Found: {title} at {hit.url}")

    def drafts(self) -> None:
        for finding in self.db.findings(self.program["id"], "confirmed"):
            if not self.db.report(finding["id"]):
                reports.draft(self.db, finding["id"])
