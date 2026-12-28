import json
import os
import stat
import threading
import time

import pytest

from s4nt3t import monitor, pipeline, reports, tools
from s4nt3t.db import ScanBusy
from s4nt3t.pipeline import Scan

FAKE = """#!/usr/bin/env python3
import json, os, sys, time
if "-version" in sys.argv:
    print("Current Version: v0"); sys.exit()
name = os.path.basename(sys.argv[0])
assert not [k for k in os.environ if k.lower().endswith("_proxy")]
sites = open(sys.argv[sys.argv.index("-list") + 1]).read().split()
for row in json.load(open(os.path.join(os.path.dirname(sys.argv[0]), name + ".json"))):
    if row == "sleep":
        time.sleep(30)
    elif row == "fail":
        print("it broke", file=sys.stderr); sys.exit(3)
    else:
        print(json.dumps(row), flush=True)
"""


@pytest.fixture
def fake(data_home, tmp_path, monkeypatch):
    folder = data_home / "bin"
    folder.mkdir()
    (tmp_path / "t" / "http").mkdir(parents=True)
    monkeypatch.setenv("S4NT3T_TEMPLATES", str(tmp_path / "t"))

    def answer(name, rows):
        path = folder / name
        path.write_text(FAKE)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
        (folder / f"{name}.json").write_text(json.dumps(rows))

    return answer


@pytest.fixture
def site(fake, target, make_program):
    program, _ = make_program([f"127.0.0.1:{target.port}"])
    fake("httpx", [{"url": target.base, "status_code": 200}, {"url": "http://evil.test"}])
    pages = ["/search?q=a", "/search?q=b", "/go?next=/x"]
    rows = [{"request": {"endpoint": target.base + p, "method": "GET"}} for p in pages]
    fake("katana", [*rows, {"request": {"endpoint": "http://evil.test/"}}])
    found = {"template-id": "git-config", "matched-at": target.base + "/.git/config"}
    other = {
        "template-id": "odd",
        "matched-at": target.base + "/odd",
        "info": {"name": "Odd thing", "severity": "low"},
        "request": "GET /odd HTTP/1.1",
        "response": "HTTP/1.1 200 OK\r\nSet-Cookie: id=5\r\n\r\nhi",
    }
    unreachable = {**other, "template-id": "bad", "response": "HTTP/1.1 502\r\nServer: mitmproxy 1"}
    fake("nuclei", [found, other, unreachable, {"matched-at": "http://evil.test/", "info": {}}])
    return program


def run(db, program, **extra):
    scan_id = db.create_scan(program["id"], **extra)
    return scan_id, Scan(db, scan_id).run()


def test_full_scan_then_rescan(db, site):
    scan_id, status = run(db, site)
    assert (status, db.scan(scan_id)["error"]) == ("finished", "")
    found = {f["kind"]: f for f in db.findings(site["id"])}
    assert set(found) == {
        "exposed-git",
        "reflected-input",
        "open-redirect",
        "graphql-introspection",
        "odd",
    }
    assert found["odd"]["status"] == "manual"
    assert "id=5" not in found["odd"]["evidence"][0]["response"]
    confirmed = [f for f in found.values() if f["status"] == "confirmed"]
    assert len(confirmed) == 4
    assert all(db.report(f["id"]) for f in confirmed)
    assert db.report(found["odd"]["id"]) is None

    db.update_finding(found["odd"]["id"], status="dismissed")
    _, status = run(db, site)
    after = db.findings(site["id"])
    assert status == "finished" and len(after) == 5
    assert db.finding(found["odd"]["id"])["status"] == "dismissed"


def test_a_failed_step_can_be_resumed(db, site, fake):
    fake("nuclei", ["fail"])
    scan_id, status = run(db, site)
    row = db.scan(scan_id)
    assert status == "failed" and "it broke" in row["error"]
    assert row["done"] == ["hosts", "live", "pages", "discover"]
    assert db.findings(site["id"])
    fake("nuclei", [])
    fake("httpx", ["fail"])  # finished steps don't run again
    db.requeue_scan(scan_id)
    assert Scan(db, scan_id).run() == "finished"


def test_stop_ends_the_running_scanner(db, site, fake):
    fake("nuclei", ["sleep"])

    def stop_soon():
        from s4nt3t.db import Database

        other = Database()
        while not other.findings():
            time.sleep(0.05)
        other.request_stop(site["id"])
        other.close()

    threading.Thread(target=stop_soon).start()
    began = time.monotonic()
    _, status = run(db, site)
    assert status == "stopped" and time.monotonic() - began < 15


def test_scan_stops_when_the_gateway_does(db, site, fake, monkeypatch):
    fake("nuclei", ["sleep"])
    original = Scan._tool

    def break_gateway(self, name, *args, **kwargs):
        if name == "nuclei":
            self.gateway.__exit__()
        return original(self, name, *args, **kwargs)

    monkeypatch.setattr(Scan, "_tool", break_gateway)
    scan_id, status = run(db, site)
    assert status == "failed" and "gateway stopped" in db.scan(scan_id)["error"]


def test_scan_needs_the_rules_confirmed(db, make_program):
    program, _ = make_program(["127.0.0.1"], rules_ok=False)
    with pytest.raises(tools.ToolError):
        run(db, program)


def test_one_scan_at_a_time_and_dead_scans_expire(db, make_program):
    program, _ = make_program(["127.0.0.1"])
    scan_id = db.create_scan(program["id"])
    with pytest.raises(ScanBusy):
        db.create_scan(program["id"])
    db.update_scan(scan_id, status="running", pid=2**22 + 1)
    assert db.scans(program["id"])[0]["status"] == "failed"
    db.create_scan(program["id"])


def test_report_needs_review_and_editing_clears_it(db, site):
    run(db, site)
    finding = db.findings(site["id"], "confirmed")[0]
    with pytest.raises(reports.ReportError):
        reports.export(db, finding["id"])
    db.mark_reviewed(finding["id"])
    assert "## Steps to reproduce" in reports.export(db, finding["id"])
    db.save_report(finding["id"], "changed", edited=True)
    with pytest.raises(reports.ReportError):
        reports.export(db, finding["id"])


def test_steps_all_exist():
    assert all(hasattr(Scan, step) for step in pipeline.STEPS)
    assert os.environ["S4NT3T_HOME"]


def test_a_rescan_reports_what_changed(db, site, fake, target, monkeypatch):
    shown = []
    monkeypatch.setattr(monitor, "popup", shown.append)
    db.watch(site["id"], 24)
    target.files = {"/app.js": "one()", "/same.js": "same()"}

    def crawl(*paths):
        rows = [
            {
                "request": {"endpoint": target.base + p, "method": "GET"},
                "response": {"status_code": s},
            }
            for p, s in paths
        ]
        fake("katana", rows)

    before = [("/search?q=a", 200), ("/app.js", 200), ("/same.js", 200)]
    crawl(*before)
    scan_id, status = run(db, site)
    assert status == "finished" and db.alerts() == []
    assert "starting point" in " ".join(db.scan(scan_id)["notes"])

    target.files["/app.js"] = 'two(); get("/api/items"); get("/account/delete")'
    target.files["/random.js"] = None  # answers differently every time
    crawl(*before, ("/admin", 200), ("/gone", 404), ("/random.js", 200))
    run(db, site)
    assert {(a["kind"], a["value"]) for a in db.alerts()} == {
        ("changed", target.base + "/app.js"),
        ("script", target.base + "/random.js"),
        ("page", target.base + "/admin"),
        ("page", target.base + "/api/items"),
        ("endpoint", target.base + "/account/delete"),
    }
    assert shown == ["5 new on practice"]
    db.see_alerts()
    run(db, site)
    assert db.alerts(unseen=True) == [] and len(shown) == 1


def test_a_described_page_keeps_the_status_the_crawl_saw(db, site):
    scan_id = db.create_scan(site["id"])
    db.add_item(scan_id, "page", "https://a.example/x", {"status": 404})
    Scan(db, scan_id)._page("https://a.example/x")
    assert db.items(scan_id, "page")[0]["data"] == {"status": 404}
