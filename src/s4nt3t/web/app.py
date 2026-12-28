"""The dashboard. It listens on this computer only and needs the token printed at start."""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import uvicorn
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import monitor, programs, reports, tools
from ..db import Database, ScanBusy
from ..monitor import start_scan
from ..pipeline import STEPS
from ..scope import ScopeError

HERE = Path(__file__).parent
COOKIE = "s4nt3t"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
STATUS_NAMES = {
    "candidate": "Not checked yet",
    "confirmed": "Confirmed",
    "manual": "Needs a manual check",
    "dismissed": "Dismissed",
}


def open_db() -> Iterator[Database]:
    db = Database()
    try:
        yield db
    finally:
        db.close()


Db = Annotated[Database, Depends(open_db)]


def create_app(token: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    views = Jinja2Templates(directory=HERE / "templates")
    form_key = hashlib.sha256(f"form:{token}".encode()).hexdigest()
    views.env.globals.update(form_key=form_key, STEPS=STEPS, STATUS_NAMES=STATUS_NAMES)
    views.env.globals.update(KINDS=monitor.KINDS, INTERVALS=monitor.INTERVALS)
    views.env.filters["every"] = monitor.describe
    views.env.tests["web_address"] = lambda url: urlsplit(url or "").scheme in ("http", "https")
    views.env.filters["when"] = lambda at: time.strftime("%d %b %Y, %H:%M", time.localtime(at))
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        known = secrets.compare_digest(request.cookies.get(COOKIE, "").encode(), token.encode())
        path = request.url.path
        if known or path == "/login" or path.startswith("/static/"):
            response = await call_next(request)
        else:
            response = RedirectResponse("/login", 303)
        response.headers.update(HEADERS)
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    async def real_form(request: Request) -> None:
        """Another page in the same browser can't know this key, so it can't act for you."""
        given = str((await request.form()).get("form_key", ""))
        if not secrets.compare_digest(given.encode(), form_key.encode()):
            raise HTTPException(403, "This form has expired. Go back, reload and try again.")

    Safe = [Depends(real_form)]

    def show(request: Request, db: Database | None, name: str, code: int = 200, **values):
        values["programs"] = db.programs() if db else []
        values["unseen"] = db.count_unseen() if db else 0
        return views.TemplateResponse(request, name, values, status_code=code)

    def get_program(db: Database, program_id: int) -> dict:
        if program := db.program(program_id):
            return program
        raise HTTPException(404, "That program doesn't exist.")

    def get_finding(db: Database, finding_id: int) -> dict:
        if finding := db.finding(finding_id):
            return finding
        raise HTTPException(404, "That finding doesn't exist.")

    @app.exception_handler(HTTPException)
    async def problem(request: Request, exc: HTTPException):
        return views.TemplateResponse(
            request, "problem.html", {"text": exc.detail, "programs": []}, exc.status_code
        )

    @app.get("/login", response_class=HTMLResponse)
    def login(request: Request):
        return show(request, None, "login.html", wrong=False)

    @app.post("/login")
    def do_login(request: Request, given: Annotated[str, Form()]):
        if not secrets.compare_digest(given.strip().encode(), token.encode()):
            return show(request, None, "login.html", 403, wrong=True)
        response = RedirectResponse("/", 303)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict")
        return response

    @app.get("/")
    def index(request: Request, db: Db):
        rows = db.programs()
        if not rows:
            return RedirectResponse("/programs/new", 303)
        for row in rows:
            found = db.findings(row["id"])
            row["confirmed"] = sum(f["status"] == "confirmed" for f in found)
            row["manual"] = sum(f["status"] == "manual" for f in found)
            row["scan"] = next(iter(db.scans(row["id"])), None)
        return show(request, db, "index.html", rows=rows)

    @app.get("/programs/new")
    def new_program(request: Request, db: Db):
        blank = {"rate": programs.DEFAULT_RATE, "allow": [], "exclude": [], "headers": {}}
        return show(request, db, "program_form.html", program=blank, error="", current=None)

    def read_program(form: dict) -> dict:
        try:
            rate = float(form["rate"])
        except ValueError as exc:
            raise ScopeError("The request limit must be a number.") from exc
        return programs.build(
            form["name"],
            form["allow"].splitlines(),
            form["exclude"].splitlines(),
            rate,
            form["headers"].splitlines(),
            form["user_agent"],
            form["rules_ok"],
            form["local_target"],
        )

    @app.post("/programs/save", dependencies=Safe)
    def save_program(
        request: Request,
        db: Db,
        name: Annotated[str, Form()] = "",
        allow: Annotated[str, Form()] = "",
        exclude: Annotated[str, Form()] = "",
        rate: Annotated[str, Form()] = "",
        headers: Annotated[str, Form()] = "",
        user_agent: Annotated[str, Form()] = "",
        rules_ok: Annotated[bool, Form()] = False,
        local_target: Annotated[bool, Form()] = False,
        program_id: Annotated[int | None, Form()] = None,
    ):
        form = {
            "name": name,
            "allow": allow,
            "exclude": exclude,
            "rate": rate,
            "headers": headers,
            "user_agent": user_agent,
            "rules_ok": rules_ok,
            "local_target": local_target,
        }
        try:
            if program_id is not None:
                get_program(db, program_id)
            values = read_program(form)
            twin = db.program(values["name"])
            if twin and twin["id"] != program_id:
                raise ScopeError(f"A program called '{values['name']}' already exists.")
            saved = db.save_program(values, program_id)
        except ScopeError as exc:
            shown = {**form, "allow": allow.splitlines(), "exclude": exclude.splitlines()}
            shown.update(
                id=program_id,
                headers=dict(
                    [part.strip() for part in (line + ":").split(":", 1)]
                    for line in headers.splitlines()
                ),
            )
            return show(
                request, db, "program_form.html", 400, program=shown, error=str(exc), current=None
            )
        return RedirectResponse(f"/programs/{saved}", 303)

    def live_state(db: Database, program_id: int) -> dict:
        scan = next(iter(db.scans(program_id)), None)
        found = [f for f in db.findings(program_id) if f["status"] != "dismissed"]
        state = {"scan": scan, "findings": len(found), "gate": [], "sent": 0, "blocked": 0}
        if scan:
            state |= db.request_counts(scan["id"])
            state["gate"] = [int(not r["blocked"]) for r in db.latest_requests(scan["id"], 160)]
            state["active"] = scan["status"] in ("queued", "running")
        return state

    @app.get("/programs/{program_id}")
    def program_page(request: Request, db: Db, program_id: int):
        program = get_program(db, program_id)
        state = live_state(db, program_id)
        groups = {s: db.findings(program_id, s) for s in STATUS_NAMES}
        scan = state["scan"]
        blocked = db.blocked_summary(scan["id"]) if scan else []
        ready = all(row["ok"] for row in tools.doctor()) if not scan else True
        return show(
            request,
            db,
            "program.html",
            program=program,
            current=program_id,
            state=state,
            groups=groups,
            blocked=blocked,
            ready=ready,
            watch=db.watched(program_id),
            alerts=db.alerts(program_id, unseen=True),
        )

    @app.get("/programs/{program_id}/live")
    def live(db: Db, program_id: int):
        get_program(db, program_id)
        return JSONResponse(live_state(db, program_id))

    @app.get("/programs/{program_id}/map")
    def map_page(request: Request, db: Db, program_id: int):
        program = get_program(db, program_id)
        scan = next(iter(db.scans(program_id)), None)
        if not scan:
            return RedirectResponse(f"/programs/{program_id}", 303)
        found = db.scan_map(scan["id"])
        return show(
            request, db, "map.html", program=program, scan=scan, current=program_id, **found
        )

    @app.get("/programs/{program_id}/edit")
    def edit_program(request: Request, db: Db, program_id: int):
        program = get_program(db, program_id)
        return show(request, db, "program_form.html", program=program, error="", current=program_id)

    @app.post("/programs/{program_id}/scan", dependencies=Safe)
    def scan(
        db: Db,
        program_id: int,
        deep: Annotated[bool, Form()] = False,
        resume: Annotated[bool, Form()] = False,
    ):
        program = get_program(db, program_id)
        if not program["rules_ok"]:
            raise HTTPException(400, "Confirm that you read the program's rules first.")
        try:
            last = next(iter(db.scans(program_id)), None)
            if resume and last and last["status"] in ("stopped", "failed"):
                scan_id = last["id"]
                db.requeue_scan(scan_id)
            else:
                scan_id = db.create_scan(program_id, deep)
        except ScanBusy as exc:
            raise HTTPException(409, str(exc)) from exc
        start_scan(program, scan_id)
        return RedirectResponse(f"/programs/{program_id}", 303)

    @app.post("/programs/{program_id}/stop", dependencies=Safe)
    def stop(db: Db, program_id: int):
        get_program(db, program_id)
        db.request_stop(program_id)
        return RedirectResponse(f"/programs/{program_id}", 303)

    @app.post("/programs/{program_id}/monitor", dependencies=Safe)
    def set_monitor(
        db: Db,
        program_id: int,
        hours: Annotated[float, Form()],
        deep: Annotated[bool, Form()] = False,
    ):
        program = get_program(db, program_id)
        if hours == 0:
            db.unwatch(program_id)
        elif not program["rules_ok"]:
            raise HTTPException(400, "Confirm that you read the program's rules first.")
        else:
            try:
                db.watch(program_id, monitor.check_hours(hours), deep)
            except ScopeError as exc:
                raise HTTPException(400, str(exc)) from exc
        return RedirectResponse(f"/programs/{program_id}#monitor", 303)

    def alerts_view(request: Request, db: Database, code: int = 200, message: str = ""):
        url = db.setting("webhook")
        return show(
            request,
            db,
            "alerts.html",
            code,
            alerts=db.alerts()[:500],
            sent_to=monitor.webhook_host(url),
            message=message,
            failed=code != 200,
            current=None,
        )

    @app.get("/alerts")
    def alerts_page(request: Request, db: Db):
        return alerts_view(request, db)

    @app.post("/alerts/seen", dependencies=Safe)
    def seen(db: Db, program_id: Annotated[int | None, Form()] = None):
        db.see_alerts(program_id)
        return RedirectResponse(f"/programs/{program_id}" if program_id else "/alerts", 303)

    @app.post("/alerts/webhook", dependencies=Safe)
    def webhook(request: Request, db: Db, webhook: Annotated[str, Form()] = ""):
        try:
            monitor.set_webhook(db, webhook)
        except ScopeError as exc:
            return alerts_view(request, db, 400, str(exc))
        return RedirectResponse("/alerts", 303)

    @app.post("/alerts/test", dependencies=Safe)
    def test_webhook(request: Request, db: Db):
        url = db.setting("webhook")
        if not url:
            return alerts_view(request, db, 400, "Save a webhook address first.")
        if problem := monitor.send(url, "S4nt3t can send alerts here."):
            return alerts_view(request, db, 502, problem)
        return alerts_view(request, db, message="Sent a test message.")

    @app.get("/findings/{finding_id}")
    def finding_page(request: Request, db: Db, finding_id: int):
        finding = get_finding(db, finding_id)
        linkable = urlsplit(finding["url"]).scheme in ("http", "https")
        return show(
            request,
            db,
            "finding.html",
            finding=finding,
            linkable=linkable,
            report=db.report(finding_id),
            current=finding["program_id"],
        )

    @app.post("/findings/{finding_id}/status", dependencies=Safe)
    def finding_status(db: Db, finding_id: int, status: Annotated[str, Form()]):
        finding = get_finding(db, finding_id)
        if status not in ("dismissed", "candidate"):
            raise HTTPException(400, "A finding can only be dismissed or reopened here.")
        db.update_finding(finding_id, status=status)
        return RedirectResponse(f"/programs/{finding['program_id']}", 303)

    @app.get("/findings/{finding_id}/report")
    def report_page(request: Request, db: Db, finding_id: int):
        finding = get_finding(db, finding_id)
        return show(
            request,
            db,
            "report.html",
            finding=finding,
            report=reports.get_or_draft(db, finding_id),
            current=finding["program_id"],
        )

    @app.post("/findings/{finding_id}/report", dependencies=Safe)
    def save_report(
        db: Db,
        finding_id: int,
        body: Annotated[str, Form()],
        action: Annotated[str, Form()] = "save",
    ):
        get_finding(db, finding_id)
        body = body.replace("\r\n", "\n")
        if body != reports.get_or_draft(db, finding_id)["body"]:
            db.save_report(finding_id, body, edited=True)
        if action == "review":
            db.mark_reviewed(finding_id)
        return RedirectResponse(f"/findings/{finding_id}/report", 303)

    @app.get("/findings/{finding_id}/report.md")
    def export(db: Db, finding_id: int):
        finding = get_finding(db, finding_id)
        try:
            body = reports.export(db, finding_id)
        except reports.ReportError as exc:
            raise HTTPException(409, str(exc)) from exc
        kind = re.sub(r"[^a-z0-9-]+", "-", finding["kind"].lower())
        name = f"finding-{finding_id}-{kind}.md"
        disposition = {"Content-Disposition": f'attachment; filename="{name}"'}
        return PlainTextResponse(body, headers=disposition, media_type="text/markdown")

    return app


def serve(port: int, open_browser: bool = True) -> None:
    token = secrets.token_urlsafe(24)
    # After '#', so the token never reaches a server log.
    address = f"http://127.0.0.1:{port}/login#{token}"
    print(f"Dashboard: {address}\nKeep this address private. Press Ctrl+C to close.", flush=True)
    threading.Thread(target=monitor.run_schedule, args=(start_scan,), daemon=True).start()
    if open_browser:
        threading.Timer(1, webbrowser.open, [address]).start()
    uvicorn.run(create_app(token), host="127.0.0.1", port=port, log_level="warning")
