"""The terminal commands."""

from __future__ import annotations

import argparse
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, accounts, programs, reports, tools, vault
from .db import STATUSES, Database, ScanBusy
from .pipeline import STEPS, Scan
from .scope import ScopeError


class Problem(RuntimeError):
    """Something the person can fix."""


def _program(db: Database, name: str) -> dict:
    program = db.program(name)
    if not program:
        raise Problem(f"There is no program called '{name}'. See: s4nt3t program list")
    return program


def _finding(db: Database, finding_id: int) -> dict:
    finding = db.finding(finding_id)
    if not finding:
        raise Problem(f"There is no finding {finding_id}.")
    return finding


def _yes(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


RULES = "Have you read this program's rules, and do they allow automated scanning?"


def program_add(db: Database, args: argparse.Namespace) -> None:
    if db.program(args.name):
        raise Problem(f"A program called '{args.name}' already exists.")
    values = programs.build(
        args.name,
        args.allow,
        args.exclude,
        args.rate,
        args.header,
        args.user_agent,
        args.rules_ok or _yes(RULES),
        args.local,
    )
    db.save_program(values)
    print(f"Added {args.name}. In scope: {', '.join(values['allow'])}")
    if not values["rules_ok"]:
        print("Scans stay locked until you confirm the rules:")
        print(f"  s4nt3t program confirm {args.name}")


def program_confirm(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.name)
    if not (args.rules_ok or _yes(RULES)):
        raise Problem("Not confirmed. Read the rules, then run this with --rules-ok.")
    db.save_program({"rules_ok": 1}, program["id"])
    print(f"Confirmed. {args.name} can be scanned.")


def program_list(db: Database, _args: argparse.Namespace) -> None:
    rows = db.programs()
    if not rows:
        print("No programs yet. Add one: s4nt3t program add NAME --allow HOST")
    for p in rows:
        locked = "" if p["rules_ok"] else "  (rules not confirmed)"
        print(f"{p['name']}: {', '.join(p['allow'])}  {p['rate']:g}/s{locked}")
        if p["exclude"]:
            print(f"  excluded: {', '.join(p['exclude'])}")


def program_remove(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.name)
    question = f"Delete {args.name} with all its findings and reports?"
    if not (args.yes or _yes(question)):
        raise Problem("Nothing was deleted. Add --yes to confirm.")
    db.remove_program(program["id"])
    print(f"Deleted {args.name}.")


def account_add(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    values = accounts.build(args.label, args.header, args.check_url, args.check_contains)
    secret = vault.seal(
        {
            "headers": values["headers"],
            "check_url": values["check_url"],
            "check_contains": values["check_contains"],
        }
    )
    db.add_account(program["id"], values["label"], secret)
    print(f"Saved account '{values['label']}' for {program['name']}. The session is encrypted.")
    if len(db.accounts(program["id"])) < 2:
        print("Add a second account, then scan to run the access-control test.")


def account_list(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    rows = db.accounts(program["id"])
    if not rows:
        print("No test accounts yet. Add one: s4nt3t account add PROGRAM --label A --header ...")
    for row in rows:
        try:
            data = vault.unseal(row["secret"])
        except vault.VaultError as exc:
            print(f"{row['label']}: {exc}")
            continue
        names = ", ".join(data["headers"]) or "no headers"
        check = f"   checks {_printable(data['check_url'])}" if data.get("check_url") else ""
        print(f"{row['label']}: {names}{check}")


def account_remove(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    if db.remove_account(program["id"], args.label):
        print(f"Removed account '{args.label}' from {program['name']}.")
    else:
        raise Problem(f"There is no account '{args.label}' on {program['name']}.")


def scan(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    if args.scan_id:  # started by the dashboard, which already made the row
        scan_id = args.scan_id
        row = db.scan(scan_id)
        if not row or row["program_id"] != program["id"]:
            raise Problem("That scan doesn't exist.")
    else:
        if not program["rules_ok"]:
            raise Problem(f"Confirm the rules first: s4nt3t program confirm {args.program}")
        if args.resume:
            past = db.scans(program["id"])
            if not past or past[0]["status"] == "finished":
                raise Problem("There is no unfinished scan to resume.")
            scan_id = past[0]["id"]
            db.requeue_scan(scan_id)
        else:
            scan_id = db.create_scan(program["id"], args.deep)

    def interrupt(_signal: int, _frame: object) -> None:
        print("Stopping...")
        db.request_stop(program["id"])

    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    status = Scan(db, scan_id, lambda text: print(text, flush=True)).run()
    row, counts = db.scan(scan_id) or {}, db.request_counts(scan_id)
    print(f"Scan {status}. {counts['sent']} requests sent, {counts['blocked']} blocked.")
    if row.get("error"):
        print(f"Problem: {row['error']}")
    if status != "finished":
        print(f"Continue it with: s4nt3t scan {args.program} --resume")
        raise SystemExit(1 if status == "failed" else 0)
    print(f"See the results: s4nt3t findings {args.program}")


def stop(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    db.expire_dead_scans()
    if db.request_stop(program["id"]):
        print("Stopping. The scan keeps what it has found.")
    else:
        print("No scan is running.")


def status(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    past = db.scans(program["id"])
    if not past:
        print("No scans yet.")
        return
    row, counts = past[0], db.request_counts(past[0]["id"])
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(row["started"]))
    print(f"Scan {row['id']}, started {when}: {row['status']}")
    for key, label in STEPS.items():
        current = row["step"] == key and row["status"] == "running"
        mark = "done" if key in row["done"] else "now" if current else "-"
        print(f"  {mark:5}{label}")
    print(f"  {counts['sent']} requests sent, {counts['blocked']} blocked")
    for line in [*row["notes"], row["error"]]:
        if line:
            print(f"  Note: {line}")


def findings(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    rows = db.findings(program["id"], args.status)
    if not args.status:
        rows = [r for r in rows if r["status"] != "dismissed"]
    if not rows:
        print("No findings to show.")
    for r in rows:
        state = "needs a manual check" if r["status"] == "manual" else r["status"]
        print(f"{r['id']:>4}  {r['severity']:<8}  {state:<20}  {r['title']}")
        print(f"      {_printable(r['url'])}")


def show_map(db: Database, args: argparse.Namespace) -> None:
    program = _program(db, args.program)
    past = db.scans(program["id"])
    if not past:
        print("No scans yet.")
        return
    found = db.scan_map(past[0]["id"])
    for site in found["sites"]:
        data = site["data"]
        print(_printable(f"{site['value']}  {data.get('status')}  {data.get('title', '')}"))
        if data.get("tech"):
            print(_printable(f"  uses {', '.join(data['tech'])}"))
    for library in found["libraries"]:
        data = library["data"]
        print(_printable(f"  library {data['name']} {data['version']} on {data['site']}"))
    print(f"{len(found['pages'])} pages, {len(found['endpoints'])} more addresses")
    for endpoint in found["endpoints"]:
        data = endpoint["data"]
        status = data["status"] or "-"
        print(_printable(f"  {data['method']:<8} {status!s:<4} {data['url']}  ({data['source']})"))
        if data["note"]:
            print(f"                {data['note']}")


def _printable(text: str) -> str:
    """Text from a target can't be allowed to control the terminal."""
    return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in text)


def finding(db: Database, args: argparse.Namespace) -> None:
    row = _finding(db, args.id)
    if args.dismiss:
        db.update_finding(args.id, status="dismissed")
        print("Dismissed. Later scans keep it hidden.")
        return
    if args.reopen:
        db.update_finding(args.id, status="candidate")
        print("Reopened. The next scan checks it again.")
        return
    print(_printable(f"{row['title']}\n{row['url']}"))
    print(f"Severity: {row['severity']}   Status: {row['status']}   Found by: {row['source']}")
    for text in (row["detail"], row["check_note"]):
        if text:
            print(_printable(f"\n{text}"))
    for item in row["evidence"]:
        print(_printable(f"\n--- Request\n{item['request']}\n--- Response\n{item['response']}"))


def report(db: Database, args: argparse.Namespace) -> None:
    _finding(db, args.finding)
    if args.redraft:
        reports.draft(db, args.finding)
        print("Wrote a new draft.")
    current = reports.get_or_draft(db, args.finding)
    if args.edit:
        with tempfile.TemporaryDirectory(prefix="s4nt3t-") as folder:
            path = Path(folder) / "report.md"
            path.write_text(current["body"])
            editor = shlex.split(os.environ.get("VISUAL") or os.environ.get("EDITOR") or "nano")
            if subprocess.run([*editor, str(path)]).returncode:
                raise Problem("The editor closed with an error, so nothing was saved.")
            body = path.read_text()
        if body != current["body"]:
            db.save_report(args.finding, body, edited=True)
            print("Saved. Mark it as reviewed before you export it.")
    if args.reviewed:
        db.mark_reviewed(args.finding)
        print("Marked as reviewed.")
    if args.export:
        body, path = reports.export(db, args.finding), Path(args.export)
        if path.exists() and not args.force:
            raise Problem(f"{path} already exists. Add --force to replace it.")
        path.write_text(body)
        print(f"Saved the report to {path}")
    if not (args.edit or args.reviewed or args.export or args.redraft):
        print(_printable(current["body"]))


def doctor(_db: Database, _args: argparse.Namespace) -> None:
    rows = tools.doctor()
    for row in rows:
        print(f"{'ok' if row['ok'] else 'MISSING':<8}{row['name']:<18}{row['note']}")
    if not all(row["ok"] for row in rows):
        raise SystemExit(1)


def setup(_db: Database, _args: argparse.Namespace) -> None:
    tools.setup(lambda text: print(text, flush=True))
    print("Everything is installed.")


def dashboard(_db: Database, args: argparse.Namespace) -> None:
    from .web.app import serve

    serve(args.port, open_browser=not args.no_browser)


def parser() -> argparse.ArgumentParser:
    main_parser = argparse.ArgumentParser(
        prog="s4nt3t", description="Finds likely bugs in programs you may test, and drafts reports."
    )
    main_parser.add_argument("--version", action="version", version=__version__)
    commands = main_parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    program = commands.add_parser("program", help="add, list, confirm or remove programs")
    actions = program.add_subparsers(dest="action", required=True, metavar="ACTION")
    add = actions.add_parser("add", help="add a program and its scope")
    add.add_argument("name")
    add.add_argument("--allow", action="append", required=True, metavar="HOST")
    add.add_argument("--exclude", action="append", default=[], metavar="HOST_OR_PATH")
    add.add_argument("--rate", type=float, default=programs.DEFAULT_RATE, help="requests a second")
    add.add_argument("--header", action="append", default=[], metavar="'NAME: VALUE'")
    add.add_argument("--user-agent", default="")
    add.add_argument("--rules-ok", action="store_true", help="you read the rules and may scan")
    add.add_argument("--local", action="store_true", help="a practice target on your own network")
    add.set_defaults(run=program_add)
    actions.add_parser("list", help="show every program").set_defaults(run=program_list)
    confirm = actions.add_parser("confirm", help="confirm that you read the rules")
    confirm.add_argument("name")
    confirm.add_argument("--rules-ok", action="store_true")
    confirm.set_defaults(run=program_confirm)
    remove = actions.add_parser("remove", help="delete a program and its findings")
    remove.add_argument("name")
    remove.add_argument("--yes", action="store_true")
    remove.set_defaults(run=program_remove)

    account = commands.add_parser("account", help="test accounts for access-control testing")
    acts = account.add_subparsers(dest="action", required=True, metavar="ACTION")
    aadd = acts.add_parser("add", help="save a signed-in session for a test account you own")
    aadd.add_argument("program")
    aadd.add_argument("--label", required=True, help="a short name, such as A or B")
    aadd.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'NAME: VALUE'",
        help="a session header, such as 'Cookie: ...' or 'Authorization: ...'",
    )
    aadd.add_argument("--check-url", default="", help="an address that shows you are signed in")
    aadd.add_argument("--check-contains", default="", help="text shown only to this account")
    aadd.set_defaults(run=account_add)
    alist = acts.add_parser("list", help="show a program's test accounts")
    alist.add_argument("program")
    alist.set_defaults(run=account_list)
    arem = acts.add_parser("remove", help="delete a test account")
    arem.add_argument("program")
    arem.add_argument("--label", required=True)
    arem.set_defaults(run=account_remove)

    scan_parser = commands.add_parser("scan", help="scan a program")
    scan_parser.add_argument("program")
    scan_parser.add_argument("--deep", action="store_true", help="run every allowed check")
    scan_parser.add_argument("--resume", action="store_true", help="continue an unfinished scan")
    scan_parser.add_argument("--scan-id", type=int, help=argparse.SUPPRESS)
    scan_parser.set_defaults(run=scan)
    for name, run, text in (
        ("stop", stop, "stop a running scan"),
        ("status", status, "show the latest scan"),
        ("map", show_map, "show the sites, libraries and addresses it found"),
    ):
        each = commands.add_parser(name, help=text)
        each.add_argument("program")
        each.set_defaults(run=run)

    listed = commands.add_parser("findings", help="list a program's findings")
    listed.add_argument("program")
    listed.add_argument("--status", choices=STATUSES)
    listed.set_defaults(run=findings)
    one = commands.add_parser("finding", help="show, dismiss or reopen one finding")
    one.add_argument("id", type=int)
    choice = one.add_mutually_exclusive_group()
    choice.add_argument("--dismiss", action="store_true")
    choice.add_argument("--reopen", action="store_true")
    one.set_defaults(run=finding)

    rep = commands.add_parser("report", help="read, edit, review or export a report")
    rep.add_argument("finding", type=int)
    rep.add_argument("--edit", action="store_true", help="open it in your editor")
    rep.add_argument("--redraft", action="store_true", help="replace it with a new draft")
    rep.add_argument("--reviewed", action="store_true", help="mark it as reviewed")
    rep.add_argument("--export", metavar="FILE", help="save it as Markdown")
    rep.add_argument("--force", action="store_true", help="replace the file if it exists")
    rep.set_defaults(run=report)

    dash = commands.add_parser("dashboard", help="open the dashboard in your browser")
    dash.add_argument("--port", type=int, default=8737)
    dash.add_argument("--no-browser", action="store_true")
    dash.set_defaults(run=dashboard)
    commands.add_parser("doctor", help="check the scanners").set_defaults(run=doctor)
    commands.add_parser("setup", help="install the scanners").set_defaults(run=setup)
    return main_parser


def main() -> None:
    args = parser().parse_args()
    db = Database()
    try:
        args.run(db, args)
    except (Problem, ScopeError, ScanBusy, tools.ToolError, reports.ReportError) as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(1) from None
    finally:
        db.close()
