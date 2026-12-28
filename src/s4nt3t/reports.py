"""Drafts reports. A draft claims only what the evidence shows."""

from __future__ import annotations

import re
import shlex
from urllib.parse import urlsplit

from .db import Database

# kind: (weakness, impact, fix)
TEXT = {
    "exposed-git": (
        "CWE-527: Exposure of version-control repository",
        "Anyone can read Git repository files from the web server. That may allow the source code "
        "to be rebuilt. I read only the HEAD file and did not download the repository.",
        "Block web access to the .git folder and deploy without it. If the history holds "
        "passwords or keys, replace them.",
    ),
    "exposed-env": (
        "CWE-200: Exposure of sensitive information",
        "Anyone can read this settings file. I hid the values below and did not use any of them.",
        "Move the file out of the web root, block access to it, and replace every secret in it.",
    ),
    "directory-listing": (
        "CWE-548: Exposure of information through directory listing",
        "Anyone can see which files this folder holds. The harm depends on those files, and I did "
        "not open them.",
        "Turn off directory listing for this folder and remove files that shouldn't be public.",
    ),
    "cors": (
        "CWE-942: Overly permissive cross-domain policy",
        "The server accepts any origin and allows credentials. If this address returns private "
        "data to signed-in users, another website could read it. I tested without signing in, so "
        "I have not shown private data being read.",
        "Allow only a fixed list of trusted origins, and never copy the Origin header back.",
    ),
    "open-redirect": (
        "CWE-601: Open redirect",
        "A link on this trusted domain can send visitors to any outside site, which helps "
        "phishing.",
        "Redirect only to paths on this site, or to a fixed list of addresses.",
    ),
    "graphql-introspection": (
        "CWE-200: Exposure of sensitive information",
        "Anyone can read the full list of queries, changes and types this API supports. This "
        "helps an attacker plan, but I have not shown private data being read.",
        "Turn off introspection in production, or limit it to signed-in staff.",
    ),
    "leaked-key": (
        "CWE-798: Use of hard-coded credentials",
        "A key is readable in a public file. I did not use it, so what it allows is not shown.",
        "Replace the key, remove it from public files, and keep it on the server.",
    ),
    "known-vulnerability": (
        "CWE-1395: Dependency on a vulnerable component",
        "The library version has published vulnerabilities. I have not shown that this site can "
        "be attacked through them.",
        "Update the library to a version without published vulnerabilities.",
    ),
    "reflected-input": (
        "CWE-79: Cross-site scripting (possible)",
        "HTML from the address is placed in the page as real markup. I used a harmless made-up "
        "tag and did not run any script, so script execution is likely but not shown.",
        "Escape this value for the place it appears in, and add a Content-Security-Policy.",
    ),
    "broken-access": (
        "CWE-639: Authorization bypass through user-controlled key",
        "A second signed-in account received the same page as the account that owns it, while a "
        "signed-out request did not. One user can read another user's data. I compared only my "
        "own two test accounts and did not read anyone else's data.",
        "On the server, check that the signed-in user is allowed to read the record every time, "
        "not only that they are signed in. A hard-to-guess address is not access control.",
    ),
}


def _accounts(param: str) -> tuple[str, str]:
    """Pull the owner and reader labels out of a broken-access finding's key."""
    owner, _, rest = param.partition("->")
    reader = rest.split(":", 1)[0]
    return owner.strip() or "A", reader.strip() or "B"


class ReportError(RuntimeError):
    """The report can't be exported yet."""


def fence(text: str) -> str:
    """A code block that text from a target can't break out of."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    marks = "`" * max(3, longest + 1)
    return f"{marks}\n{text}\n{marks}"


def _plain(text: str) -> str:
    """Scanner text on one line, unable to start Markdown or HTML of its own."""
    return re.sub(r"([\\`*_\[\]<>#|])", r"\\\1", " ".join(text.split()))


def replay(finding: dict) -> str:
    """A command that sends the request again."""
    extra = ""
    if finding["kind"] == "cors" and finding["evidence"]:
        origin = re.search(r"(?mi)^origin: (\S+)$", finding["evidence"][0]["request"])
        extra = " -H " + shlex.quote(f"Origin: {origin.group(1)}") if origin else ""
    return f"curl -i{extra} {shlex.quote(finding['url'])}"


def _steps(finding: dict) -> str:
    if finding["kind"] == "broken-access":
        owner, reader = _accounts(finding["param"])
        return (
            f"1. Sign in as your test account {reader}.\n"
            f"2. Request this address, which belongs to account {owner}:\n\n"
            f"{fence(finding['url'])}\n\n"
            f"3. Confirm that account {reader} receives account {owner}'s data, and that a "
            "signed-out request to the same address does not."
        )
    command = fence(replay(finding))
    return f"1. Send this request:\n\n{command}\n\n2. Compare the reply with the evidence."


def write(finding: dict) -> str:
    unsure = "The cause is not confirmed yet. Check it by hand before you submit this."
    weakness, impact, fix = TEXT.get(
        finding["kind"].split(":")[0], ("To be decided", unsure, "To be decided.")
    )
    parts = [f"# {_plain(finding['title'])} on {urlsplit(finding['url']).netloc}"]
    if finding["status"] != "confirmed":
        parts.append("> **Not confirmed.** Check this finding by hand before you submit it.")
    parts += [
        f"**Suggested severity:** {finding['severity']}  \n**Weakness:** {weakness}",
        f"## Affected address\n\n{fence(finding['url'])}",
        f"## Summary\n\n{_plain(finding['detail']) or 'Describe the problem here.'}",
        f"## Steps to reproduce\n\n{_steps(finding)}",
        "## Evidence",
    ]
    for item in finding["evidence"]:
        parts.append(
            f"Request:\n\n{fence(item['request'])}\n\nResponse:\n\n{fence(item['response'])}"
        )
    parts += [f"## Impact\n\n{impact}", f"## Suggested fix\n\n{fix}"]
    return "\n\n".join(parts) + "\n"


def draft(db: Database, finding_id: int) -> dict:
    finding = db.finding(finding_id)
    if not finding:
        raise ReportError("That finding doesn't exist.")
    db.save_report(finding_id, write(finding), edited=False)
    return db.report(finding_id)  # type: ignore[return-value]


def get_or_draft(db: Database, finding_id: int) -> dict:
    return db.report(finding_id) or draft(db, finding_id)


def export(db: Database, finding_id: int) -> str:
    report = db.report(finding_id)
    if not report or not report["reviewed"]:
        raise ReportError("Mark the report as reviewed before you export it.")
    return report["body"]
