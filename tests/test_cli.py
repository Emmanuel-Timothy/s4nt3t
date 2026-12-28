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


def test_monitoring_commands(run, db, make_program, monkeypatch):
    locked, _ = make_program(["b.example"], name="locked", rules_ok=False)
    program, _ = make_program(["a.example"], name="acme")
    assert "Nothing is monitored" in run("monitor", "list")
    assert "Confirm the rules" in run("monitor", "on", "locked", code=1)
    assert "at least 1 hour" in run("monitor", "on", "acme", "--every", "5m", code=1)
    assert "monitor run" in run("monitor", "on", "acme", "--every", "12h")
    assert db.watched(program["id"])["hours"] == 12
    assert "every 12 hours" in run("monitor", "list")
    assert "https" in run("monitor", "notify", "--webhook", "http://chat.example/s3cr", code=1)
    out = run("monitor", "notify", "--webhook", "https://chat.example/s3cr")
    assert "chat.example" in out and "s3cr" not in out
    run("monitor", "notify", "--off")
    assert db.setting("webhook") == ""
    assert "nowhere" in run("monitor", "notify", "--test", code=1)

    assert "Nothing new" in run("alerts")
    values = [{"kind": "page", "value": "https://a.example/\x1b[2J", "data": {"note": ""}}]
    db.save_alerts(program["id"], db.create_scan(program["id"]), values)
    out = run("alerts", "acme")
    assert "New page" in out and "\x1b" not in out
    run("alerts", "--seen")
    assert "Nothing new" in run("alerts")
    assert "New page" in run("alerts", "--all")
    run("monitor", "off", "acme")
    assert db.watched(program["id"]) is None
