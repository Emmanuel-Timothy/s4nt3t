"""Change monitoring: rescans on a schedule, compares scans, and tells you what is new."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from urllib.parse import parse_qsl, urlsplit

import httpx

from .checks import Client
from .db import Database, ScanBusy, home
from .scope import Scope, ScopeError

KINDS = {
    "host": "New host",
    "site": "New site",
    "changed": "Changed script",
    "script": "New script",
    "page": "New page",
    "endpoint": "New API address",
    "tech": "New software",
    "finding": "New finding",
    "problem": "Scan didn't finish",
}
INTERVALS = {6: "Every 6 hours", 12: "Every 12 hours", 24: "Every day", 168: "Every week"}
MAX_HOURS = 90 * 24
MAX_SCRIPTS = 200
FIRST = "This scan is the starting point. Later scans are compared with it."

# Comparing


def _looks_generated(part: str) -> bool:
    """Is this piece of a name a build number or an id, and not a word someone chose?"""
    if re.fullmatch(r"[0-9a-f]{8,}|[0-9A-F]{8,}|[A-Z0-9]{8}", part):
        return bool(re.search(r"\d", part))
    mixed = re.search(r"\d", part) and re.search(r"[a-z]", part) and re.search(r"[A-Z]", part)
    return len(part) >= 8 and part.isalnum() and bool(mixed)


_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)


def _segment(text: str) -> str:
    text = text.split(";", 1)[0]
    if text.isdigit():
        return "{n}"
    text = _UUID.sub("{id}", text)
    return "".join("{id}" if _looks_generated(p) else p for p in re.split(r"([^A-Za-z0-9])", text))


def origin(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    standard = {"http": 80, "https": 443}.get(parts.scheme)
    port = f":{parts.port}" if parts.port and parts.port != standard else ""
    return f"{parts.scheme}://{host}{port}"


def shape(url: str) -> str:
    """The address with its changing values removed, so /item/1 and /item/2 are one page."""
    parts = urlsplit(url)
    path = "/".join(_segment(s) for s in (parts.path or "/").split("/"))
    names = sorted({name for name, _ in parse_qsl(parts.query, True)})
    query = "?" + "&".join(f"{name}=" for name in names) if names else ""
    return origin(url) + path + query


def _endpoint(item: dict) -> str:
    """An address from a script or API description, with its method if that is known."""
    method, url = item["data"].get("method", "?"), item["data"]["url"]
    operation = urlsplit(url).fragment  # GraphQL keeps every operation at one address
    where = shape(url) + (f"#{operation}" if operation else "")
    return where if method == "?" else f"{method} {where}"


def is_script(url: str) -> bool:
    return urlsplit(url).path.lower().endswith((".js", ".mjs"))


def hash_scripts(
    db: Database, scan_id: int, client: Client, scope: Scope, keep_going: Callable[[], None]
) -> bool:
    """Remember what each script holds. Returns False if there were too many to read."""
    earlier = db.comparable_scans(db.scan(scan_id) or {})
    known = {h for i in db.items_of(earlier, "script-hash") if (h := i["data"].get("hash"))}
    urls = [i["value"] for i in db.items(scan_id, "page") if is_script(i["value"])]

    def read(url: str) -> str:
        keep_going()
        response = client.get(url)
        if response is None or response.status_code != 200:
            return ""
        if "html" in response.headers.get("content-type", ""):
            return ""  # an error page, or an app that answers every address with its front page
        return hashlib.sha256(response.content).hexdigest()

    for url in urls[:MAX_SCRIPTS]:
        if not scope.check_url(url).allowed:
            continue
        digest = read(url)
        # A script that differs on every request would raise an alert on every scan.
        if digest and digest not in known and read(url) != digest:
            digest = ""
        if digest:
            db.add_item(scan_id, "script-hash", url, {"hash": digest})
    return len(urls) <= MAX_SCRIPTS


def _exists(item: dict) -> bool:
    return item["data"].get("status") not in (404, 410)


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def compare(db: Database, scan_id: int) -> list[dict] | None:
    """Save an alert for everything no earlier finished scan had. None if this is the first."""
    row = db.scan(scan_id) or {}
    earlier = db.comparable_scans(row)
    if not earlier:
        return None
    hosts = {i["value"] for i in db.items_of(earlier, "host")}
    old_pages = [i["value"] for i in db.items_of(earlier, "page") if _exists(i)]
    old_scripts = db.items_of(earlier, "script-hash")
    sites: dict[str, set[str]] = {}
    for item in db.items_of(earlier, "site"):
        sites.setdefault(origin(item["value"]), set()).update(item["data"].get("tech") or [])
    endpoints = {_endpoint(i) for i in db.items_of(earlier, "endpoint")}
    shapes = {shape(url) for url in old_pages} | {shape(i["value"]) for i in old_scripts}
    hashes: dict[str, set[str]] = {}
    for item in old_scripts:
        hashes.setdefault(shape(item["value"]), set()).add(item["data"]["hash"])

    pages = [i["value"] for i in db.items(scan_id, "page") if _exists(i)]
    alerts: list[dict] = []

    def add(kind: str, value: str, note: str = "", **data) -> None:
        alerts.append({"kind": kind, "value": value, "data": {"note": note, **data}})

    # Everything on a new site is new, so the site is one alert that counts its pages.
    here = {origin(i["value"]) for i in db.items(scan_id, "site")}
    fresh = here - sites.keys()
    counts = Counter(origin(url) for url in {shape(u): u for u in pages}.values())
    told: set[str] = set()
    for host in (i["value"] for i in db.items(scan_id, "host")):
        if host in hosts:
            continue
        # A host entry can hold a port. Without one it stands for every port.
        mine = {o for o in fresh if host in (urlsplit(o).netloc, urlsplit(o).hostname)}
        note = f"{_count(sum(counts[o] for o in mine), 'page')} found" if mine else "not answering"
        add("host", host, note, url=min(mine, default=""))
        told |= mine
    for site in sorted(fresh - told):
        add("site", site, f"{_count(counts[site], 'page')} found", url=site)

    now: dict[str, tuple[str, set[str]]] = {}
    for item in db.items(scan_id, "script-hash"):
        now.setdefault(shape(item["value"]), (item["value"], set()))[1].add(item["data"]["hash"])
    for key, (url, found) in now.items():
        if hashes.get(key) and found - hashes[key] and origin(url) not in fresh:
            add("changed", key, url=url)
    seen: set[str] = set()
    for wanted in ("script", "page"):
        for url in pages:
            key = shape(url)
            if (wanted == "script") != is_script(url) or key in shapes or key in seen:
                continue
            seen.add(key)
            if origin(url) not in fresh:
                add(wanted, key, url=url)

    opened = shapes | seen
    for item in db.items(scan_id, "endpoint"):
        key, url = _endpoint(item), item["data"]["url"]
        if key in endpoints or key.removeprefix("GET ") in opened or origin(url) in fresh:
            continue
        endpoints.add(key)
        add("endpoint", key)
    for item in db.items(scan_id, "site"):
        site = origin(item["value"])
        new = [t for t in item["data"].get("tech") or [] if t not in sites.get(site, ())]
        if new and site not in fresh:
            add("tech", f"{', '.join(new)} on {site}")
    libraries = {i["value"] for i in db.items_of(earlier, "library")}
    for item in db.items(scan_id, "library"):
        data = item["data"]
        if item["value"] not in libraries and origin(data["site"]) not in fresh:
            add("tech", f"{data['name']} {data['version']} on {origin(data['site'])}")
    for finding in db.findings(row["program_id"]):
        if finding["first_seen"] > earlier[0]["finished"] and finding["status"] != "dismissed":
            where = f"{finding['title']} at {shape(finding['url'])}"
            add("finding", where, finding["severity"], finding=finding["id"])
    db.save_alerts(row["program_id"], scan_id, alerts)
    return alerts


# The schedule


def hours(text: str) -> float:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(h|d|w)(?:ours?|ays?|eeks?)?\s*", text.lower())
    if not match:
        raise ScopeError(f"'{text}' is not an interval of at least 1 hour. Try 12h, 1d or 1w.")
    return check_hours(float(match[1]) * {"h": 1, "d": 24, "w": 168}[match[2]])


def check_hours(value: float) -> float:
    if not 1 <= value <= MAX_HOURS:
        raise ScopeError("Choose an interval of at least 1 hour and at most 90 days.")
    return value


def describe(value: float) -> str:
    if value in INTERVALS:
        return INTERVALS[int(value)]
    return f"Every {value / 24:g} days" if value % 24 == 0 else f"Every {value:g} hours"


def start_scan(program: dict, scan_id: int) -> None:
    """Run a scan in its own process, so closing the dashboard doesn't end it."""
    logs = home() / "logs"
    logs.mkdir(exist_ok=True)
    command = [sys.executable, "-m", "s4nt3t", "scan", program["name"], "--scan-id", str(scan_id)]
    with (logs / f"scan-{scan_id}.log").open("a") as log:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    # Collect the process when it ends, so it doesn't look alive afterwards.
    threading.Thread(target=process.wait, daemon=True).start()


def tick(db: Database, launch: Callable[[dict, int], None], now: float | None = None) -> list[str]:
    """Start a scan for each program that is due. Returns their names."""
    started = []
    for watch in db.claim_due(now or time.time()):
        program = db.program(watch["program_id"])
        if not program:
            continue
        try:
            scan_id = db.create_scan(program["id"], bool(watch["deep"]))
        except ScanBusy:
            continue  # the running scan is compared too, so this turn isn't lost
        launch(program, scan_id)
        started.append(program["name"])
    return started


def run_schedule(
    launch: Callable[[dict, int], None],
    say: Callable[[str], None] = lambda _text: None,
    done: threading.Event | None = None,
    every: float = 30,
) -> None:
    """Check for due scans until `done` is set. Several of these can run side by side."""
    done = done or threading.Event()
    while not done.is_set():
        try:
            db = Database()
            try:
                for name in tick(db, launch):
                    say(f"{time.strftime('%Y-%m-%d %H:%M')}  Scanning {name}")
            finally:
                db.close()
        except Exception as exc:  # one bad moment must not end monitoring
            say(f"Could not check the schedule: {exc}")
        done.wait(every)


# Telling you


def webhook_host(url: str) -> str:
    """The host alone, because the rest of a webhook address is a secret."""
    return urlsplit(url).hostname or ""


def set_webhook(db: Database, url: str) -> None:
    url = url.strip()
    if url:
        try:
            parts = urlsplit(url)
            host = parts.hostname
        except ValueError:
            host = None
        local = host in ("127.0.0.1", "localhost", "::1")
        if not host or not url.isprintable() or parts.scheme not in ("https", "http"):
            raise ScopeError("That is not a webhook address. It starts with https://")
        if parts.scheme == "http" and not local:
            raise ScopeError("The webhook address must start with https://")
    db.set_setting("webhook", url)


def message_for(url: str, text: str) -> dict:
    host = webhook_host(url)
    if host in ("discord.com", "discordapp.com") or host.endswith(".discord.com"):
        return {"content": text[:2000], "allowed_mentions": {"parse": []}}
    if host.endswith("slack.com"):
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {"text": text}


def send(url: str, text: str) -> str:
    """Post a message. Returns the problem, or nothing if it worked."""
    try:
        response = httpx.post(url, json=message_for(url, text), timeout=15)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return f"The alert message could not be sent ({type(exc).__name__})."
    if response.is_success:
        return ""
    return f"The alert message was refused with status {response.status_code}."


def popup(text: str) -> None:
    """Show a desktop notification if this computer can. `text` must not come from a target."""
    if powershell := shutil.which("powershell.exe"):  # Windows, seen from WSL
        script = (
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
            "$n=New-Object System.Windows.Forms.NotifyIcon;"
            "$n.Icon=[System.Drawing.SystemIcons]::Information;$n.Visible=$true;"
            f"$n.ShowBalloonTip(8000,'S4nt3t','{text}','Info');Start-Sleep 8;$n.Dispose()"
        )
        command = [powershell, "-NoProfile", "-NonInteractive", "-Command", script]
    elif osascript := shutil.which("osascript"):
        command = [osascript, "-e", f'display notification "{text}" with title "S4nt3t"']
    elif notify := shutil.which("notify-send"):
        command = [notify, "S4nt3t", text]
    else:
        return
    try:
        subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return


def announce(db: Database, scan_id: int) -> str:
    """Tell the person about a watched program's scan. Returns any problem with sending."""
    row = db.scan(scan_id) or {}
    program = db.program(row["program_id"])
    if not program or not db.watched(program["id"]):
        return ""
    if row["status"] == "failed":
        before = [s for s in db.scans(program["id"]) if s["id"] < scan_id]
        if before and before[0]["status"] == "failed":
            return ""  # said already, and nothing has worked since
        problem = {"kind": "problem", "value": row["error"], "data": {"note": ""}}
        db.save_alerts(program["id"], scan_id, [problem])
        short, lines = (
            f"A scan of {program['name']} did not finish",
            [f"A scan of {program['name']} didn't finish: {row['error']}"],
        )
    else:
        alerts = [a for a in db.alerts(program["id"]) if a["scan_id"] == scan_id]
        if row["status"] != "finished" or not alerts:
            return ""
        short = f"{len(alerts)} new on {program['name']}"
        lines = [f"S4nt3t found {short}"]
        lines += [f"- {KINDS[a['kind']]}: {a['value'][:150]}" for a in alerts[:10]]
        if len(alerts) > 10:
            lines.append(f"and {len(alerts) - 10} more")
    popup(short)
    url = db.setting("webhook")
    return send(url, "\n".join(lines)) if url else ""
