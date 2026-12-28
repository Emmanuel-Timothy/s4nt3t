import sys

import pytest

from s4nt3t import cli


@pytest.fixture
def run(monkeypatch, capsys):
    def go(*args, code=0):
        monkeypatch.setattr(sys, "argv", ["s4nt3t", *args])
        try:
            cli.main()
            got = 0
        except SystemExit as exc:
            got = exc.code or 0
        out = capsys.readouterr()
        assert got == code, out
        return out.out + out.err

    return go


def test_program_commands(run, db):
    assert "locked" in run("program", "add", "acme", "--allow", "*.acme.example")
    assert "already exists" in run("program", "add", "acme", "--allow", "a.example", code=1)
    assert "Confirm the rules" in run("scan", "acme", code=1)
    assert "not confirmed" in run("program", "list")
    run("program", "confirm", "acme", "--rules-ok")
    assert db.program("acme")["rules_ok"]
    assert "Nothing was deleted" in run("program", "remove", "acme", code=1)
    run("program", "remove", "acme", "--yes")
    assert db.programs() == []


def test_findings_and_reports(run, db, make_program, tmp_path):
    program, _ = make_program(["127.0.0.1"], name="acme")
    values = {
        "kind": "cors",
        "title": "CORS",
        "severity": "medium",
        "url": "https://a.example/\x1b[2J",
        "source": "s4nt3t",
        "evidence": [{"request": "GET / HTTP/1.1\nOrigin: https://x.example", "response": "ok"}],
    }
    number = str(db.record_finding(program["id"], 1, "k", values)[0])
    assert "\x1b" not in run("findings", "acme") + run("finding", number)
    assert "Origin: https://x.example" in run("report", number)
    out = tmp_path / "report.md"
    assert "Mark the report" in run("report", number, "--export", str(out), code=1)
    run("report", number, "--reviewed", "--export", str(out))
    assert "Not confirmed" in out.read_text()
    assert "already exists" in run("report", number, "--export", str(out), code=1)
    run("finding", number, "--dismiss")
    assert "No findings" in run("findings", "acme")
    assert "No scan is running" in run("stop", "acme")


def test_ctf_solve(run, tmp_path):
    import base64
    import json
    import zipfile

    puzzle = tmp_path / "puzzle.zip"
    with zipfile.ZipFile(puzzle, "w") as archive:
        archive.writestr("../../x\x1b[2J.txt", base64.b64encode(b"flag{from_a_file}"))
    out = run("ctf", "solve", str(puzzle))
    assert "flag{from_a_file}" in out and "Base64" in out and "\x1b" not in out
    folder = tmp_path / "found"
    run("ctf", "solve", str(puzzle), "--save", str(folder))
    assert [p.parent for p in tmp_path.rglob("*.txt")] == [folder]
    found = json.loads(run("ctf", "solve", "--text", "ZmxhZ3toaX0=", "--json"))
    assert found["flags"] == [{"text": "flag{hi}", "steps": ["Base64"]}]
    assert "No flag found" in run("ctf", "solve", "--text", "nothing here", code=1)
    assert "ACME{x1}" in run("ctf", "solve", "--text", "flag{no} ACME{x1}", "--flag", "ACME{...}")
    assert "flag format" in run("ctf", "solve", "--text", "x", "--flag", "a[", code=1)
    assert "no file" in run("ctf", "solve", str(tmp_path / "missing"), code=1)
    assert "FILE or --text" in run("ctf", "solve", code=1)
