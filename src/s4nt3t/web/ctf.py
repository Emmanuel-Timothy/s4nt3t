"""The dashboard's CTF page."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile

from ..ctf.solver import DEFAULT_SECONDS
from ..db import Database

LARGEST_UPLOAD = 100_000_000


def run_solver(data: bytes, flag_format: str, keys: list[str], keep_going: bool) -> dict:
    """Solves in its own process, so a hostile file can't hang or crash the dashboard."""
    with tempfile.TemporaryDirectory(prefix="s4nt3t-") as folder:
        path = Path(folder) / "challenge"
        path.write_bytes(data)
        command = [sys.executable, "-m", "s4nt3t", "ctf", "solve", str(path), "--json"]
        command += [f"--flag={flag_format}", *(f"--key={key}" for key in keys)]
        command += ["--all"] if keep_going else []
        try:
            done = subprocess.run(command, capture_output=True, timeout=DEFAULT_SECONDS + 20)
        except subprocess.TimeoutExpired:
            return {"error": "This challenge took too long, so the solver was stopped."}
    try:
        return json.loads(done.stdout)
    except ValueError:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        if done.returncode == 1 and len(lines) == 1:
            return {"error": lines[0]}
        return {"error": "The solver stopped unexpectedly on this challenge."}


def add_routes(app: FastAPI, open_db, show, safe: list) -> None:
    Db = Annotated[Database, Depends(open_db)]
    blank = {"text": "", "flag_format": "", "keys": "", "keep_going": False}

    def page(request: Request, db: Database, program: int | None, code: int = 200, **values):
        # The solver doesn't use the chosen program. Keeping it means the menu doesn't lose it.
        current = program if program is not None and db.program(program) else None
        return show(request, db, "ctf.html", code, section="ctf", current=current, **values)

    @app.get("/ctf")
    def ctf_page(request: Request, db: Db, program: int | None = None):
        return page(request, db, program, form=blank, result=None, error="")

    @app.post("/ctf", dependencies=safe)
    def ctf_solve(
        request: Request,
        db: Db,
        program: int | None = None,
        text: Annotated[str, Form()] = "",
        flag_format: Annotated[str, Form()] = "",
        keys: Annotated[str, Form()] = "",
        keep_going: Annotated[bool, Form()] = False,
        file: Annotated[UploadFile | None, File()] = None,
    ):
        form = {"text": text, "flag_format": flag_format, "keys": keys, "keep_going": keep_going}
        data, name = text.replace("\r\n", "\n").encode("utf-8", "replace"), ""
        if file and file.filename:
            if (file.size or 0) > LARGEST_UPLOAD:
                raise HTTPException(
                    413, "That file is too big for the dashboard. Use s4nt3t ctf solve FILE."
                )
            data, name = file.file.read(), file.filename
        result, error = None, "Add a file or some text to solve."
        if data.strip():
            result = run_solver(data, flag_format, keys.splitlines(), keep_going)
            error = result.get("error", "")
        code = 400 if error else 200
        shown = None if error else result
        return page(request, db, program, code, form=form, result=shown, error=error, filename=name)
