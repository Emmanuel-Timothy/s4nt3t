"""Turns stored scans and findings into what the dashboard pages show."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from ..db import SEVERITIES, Database

# The menu. A new page adds one line here and passes its key as `section`.
MENU = [
    ("overview", "Overview", "/"),
    ("assets", "Assets", "/assets"),
    ("scans", "Scans", "/scans"),
    ("findings", "Findings", "/findings"),
    ("reports", "Reports", "/reports"),
    ("alerts", "Alerts", "/alerts"),
]


def menu_link(section: str, program_id: int | None) -> str:
    """Where a menu entry goes while one program, or every program, is chosen."""
    path = next((path for key, _, path in MENU if key == section), "/")
    if program_id is None:
        return path
    return f"/programs/{program_id}" if path == "/" else f"{path}?program={program_id}"


def severity_bar(findings: list[dict]) -> list[dict]:
    """One segment for each severity that has findings, placed in percent."""
    parts, start = [], 0.0
    for name in SEVERITIES:
        count = sum(f["severity"] == name for f in findings)
        if count:
            width = 100 * count / len(findings)
            parts.append({"name": name, "count": count, "x": round(start, 3), "width": width})
            start += width
    return parts


def is_open(finding: dict) -> bool:
    return finding["status"] != "dismissed"


def open_findings(db: Database, program_id: int | None = None) -> list[dict]:
    return worst_first(filter(is_open, db.findings(program_id)))


def worst_first(findings: Iterable[dict]) -> list[dict]:
    """By severity, keeping the database's order, confirmed ones first, within each."""
    rank = {name: i for i, name in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: rank.get(f["severity"], len(rank)))


def pick_findings(rows: list[dict], q: str, severity: str, status: str) -> list[dict]:
    """The findings that match the filters. An empty status means every open one."""
    words = q.lower().split()
    return [
        f
        for f in rows
        if (status == "all" or (f["status"] == status if status else is_open(f)))
        and (not severity or f["severity"] == severity)
        and all(w in f"{f['title']} {f['url']} {f['source']}".lower() for w in words)
    ]


def origin(url: str) -> tuple[str, str, int | None]:
    """Scheme, host and port, so a site's pages and findings can be matched to it."""
    try:
        parts = urlsplit(url)
        port = parts.port or {"https": 443, "http": 80}.get(parts.scheme)
        return parts.scheme, (parts.hostname or "").lower(), port
    except ValueError:
        return "", "", None


def web_link(url: str) -> bool:
    return origin(url)[0] in ("http", "https")


def sites(db: Database, program_id: int | None) -> list[dict]:
    """Every site any scan saw, as the newest scan that saw it described it."""
    pages: dict[tuple, int] = {}
    for page in db.latest_items("page", program_id):
        key = (page["program_id"], *origin(page["value"]))
        pages[key] = pages.get(key, 0) + 1
    bugs: dict[tuple, int] = {}
    for finding in open_findings(db, program_id):
        key = (finding["program_id"], *origin(finding["url"]))
        bugs[key] = bugs.get(key, 0) + 1
    rows = []
    for item in db.latest_items("site", program_id):
        key = (item["program_id"], *origin(item["value"]))
        rows.append(
            {
                "url": item["value"],
                "program_id": item["program_id"],
                "scan_id": item["scan_id"],
                "seen": item["started"],
                "status": item["data"].get("status"),
                "title": item["data"].get("title") or "",
                "tech": item["data"].get("tech") or [],
                "pages": pages.get(key, 0),
                "findings": bugs.get(key, 0),
            }
        )
    return sorted(rows, key=lambda r: (-r["findings"], r["url"]))


def silent_hosts(db: Database, program_id: int | None) -> list[str]:
    """Hosts in scope that were looked up but never answered as a site."""
    answered = set()
    for item in db.latest_items("site", program_id):
        _, host, port = origin(item["value"])
        answered |= {(item["program_id"], host, None), (item["program_id"], host, port)}
    silent = []
    for item in db.latest_items("host", program_id):
        try:
            parts = urlsplit(f"//{item['value']}")
            key = (item["program_id"], (parts.hostname or "").lower(), parts.port)
        except ValueError:
            continue
        if key not in answered:
            silent.append(item["value"])
    return sorted(silent)


def pick_sites(rows: list[dict], q: str, tech: str) -> list[dict]:
    words = q.lower().split()
    return [
        r
        for r in rows
        if (not tech or tech in r["tech"])
        and all(w in " ".join((r["url"], r["title"], *r["tech"])).lower() for w in words)
    ]


def duration(scan: dict) -> str:
    if not scan["finished"]:
        return ""
    minutes, seconds = divmod(max(0, int(scan["finished"] - scan["started"])), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min {seconds} s" if minutes else f"{seconds} s"
