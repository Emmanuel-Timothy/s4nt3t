import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from s4nt3t import monitor
from s4nt3t.db import Database
from s4nt3t.scope import ScopeError

SITE = "https://a.example"


@pytest.fixture(autouse=True)
def popups(monkeypatch):
    shown = []
    monkeypatch.setattr(monitor, "popup", shown.append)
    return shown


@pytest.fixture
def program(make_program):
    return make_program(["*.a.example", "a.example"], name="acme")[0]


@pytest.fixture
def past(db, program):
    """Record a scan with what it found, without running one."""

    def make(status="finished", hosts=("a.example",), sites=(SITE,), pages=(), scripts=None):
        scan_id = db.create_scan(program["id"])
        for host in hosts:
            db.add_item(scan_id, "host", host)
        for site in sites:
            db.add_item(scan_id, "site", site)
        for page in pages:
            url, code = page if isinstance(page, tuple) else (page, 200)
            db.add_item(scan_id, "page", url, {"status": code})
        for url, digest in (scripts or {}).items():
            db.add_item(scan_id, "page", url, {"status": 200})
            db.add_item(scan_id, "script-hash", url, {"hash": digest})
        found = monitor.compare(db, scan_id)
        db.update_scan(scan_id, status=status, finished=time.time())
        return None if found is None else [(a["kind"], a["value"]) for a in found]

    return make


@pytest.mark.parametrize(
    "one, two, same",
    [
        ("/p/1", "/p/2", True),
        ("/p?q=a", "/p?q=b", True),
        ("/p?b=1&a=1", "/p?a=2&b=2", True),
        ("/p?q=a", "/p?z=a", False),
        (
            "/u/0b2c7a52-6f0e-4b43-9d55-0a1f5c0d7e11",
            "/u/9d1c7a52-6f0e-4b43-9d55-0a1f5c0d7e22",
            True,
        ),
        ("/p;jsessionid=AA", "/p;jsessionid=BB", True),
        ("/main.3f2a9c1d.js", "/main.99aa77bb.js", True),
        ("/chunk-ABCD1234.js", "/chunk-ZZCD9934.js", True),
        ("/jquery-3.6.0.min.js", "/jquery-3.7.1.min.js", False),
        ("/api/v1/users", "/api/v2/users", False),
        ("/about", "/contact", False),
    ],
)
def test_addresses_that_only_differ_in_values_are_the_same_page(one, two, same):
    assert (monitor.shape(SITE + one) == monitor.shape(SITE + two)) is same


def test_shape_ignores_the_default_port_and_case_of_the_host():
    assert monitor.shape("https://A.example:443/x") == monitor.shape("https://a.example/x")
    assert monitor.shape("https://a.example:8443/x") != monitor.shape("https://a.example/x")


def test_first_scan_is_the_starting_point(past, db):
    assert past(pages=[SITE + "/a"]) is None
    assert db.alerts() == []


def test_only_new_pages_raise_an_alert(past):
    past(pages=[SITE + "/a"])
    assert past(pages=[SITE + "/a", SITE + "/b?x=1"]) == [("page", SITE + "/b?x=")]
    assert past(pages=[SITE + "/b?x=2"]) == []
    assert past(pages=[SITE + "/a"]) == []  # missing from one crawl doesn't make it new


def test_missing_pages_dont_count_until_they_exist(past):
    past(pages=[(SITE + "/a", 404)])
    assert past(pages=[(SITE + "/a", 404), (SITE + "/b", 410)]) == []
    assert past(pages=[SITE + "/a"]) == [("page", SITE + "/a")]


def test_a_new_host_is_one_alert_with_its_pages_counted(past, db):
    past()
    new = "https://dev.a.example"
    found = past(
        hosts=["a.example", "dev.a.example", "quiet.a.example"],
        sites=[SITE, new],
        pages=[new + "/x", new + "/y"],
    )
    assert found == [("host", "dev.a.example"), ("host", "quiet.a.example")]
    notes = {a["value"]: a["data"]["note"] for a in db.alerts()}
    assert "2 pages" in notes["dev.a.example"]
    assert "not answering" in notes["quiet.a.example"]


def test_a_known_host_with_a_new_site(past):
    past()
    assert past(sites=[SITE, SITE + ":8443"], pages=[SITE + ":8443/x"]) == [
        ("site", SITE + ":8443")
    ]


def test_new_and_changed_scripts(past):
    past(scripts={SITE + "/app.js": "one", SITE + "/main.3f2a9c1d.js": "m1"})
    scripts = {
        SITE + "/app.js": "two",
        SITE + "/main.99aa77bb.js": "m2",
        SITE + "/extra.js": "x",
    }
    assert past(scripts=scripts) == [
        ("changed", SITE + "/app.js"),
        ("changed", SITE + "/main.{id}.js"),
        ("script", SITE + "/extra.js"),
    ]
    assert past(scripts=scripts) == []


def test_scripts_known_only_as_pages_are_not_new(past):
    past(pages=[SITE + "/app.js"])  # a scan made before scripts were compared
    assert past(scripts={SITE + "/app.js": "one"}) == []


def test_what_an_unfinished_scan_saw_is_still_new_later(past, db):
    past(pages=[SITE + "/a"])
    past(status="failed", pages=[SITE + "/b"])
    assert past(pages=[SITE + "/b"]) == [("page", SITE + "/b")]


def test_new_findings_raise_an_alert_unless_dismissed(past, db, program):
    values = {"kind": "k", "title": "Old", "severity": "low", "url": SITE + "/", "source": "s"}
    db.record_finding(program["id"], 1, "old", values)
    past()
    new, _ = db.record_finding(
        program["id"], 2, "new", {**values, "title": "New", "url": SITE + "/r?token=abc"}
    )
    gone, _ = db.record_finding(program["id"], 2, "gone", {**values, "title": "Gone"})
    db.update_finding(gone, status="dismissed")
    assert past() == [("finding", "New at " + SITE + "/r?token=")]
    assert db.alerts()[0]["data"]["finding"] == new
    assert past() == []


def test_comparing_twice_gives_the_same_alerts_once(past, db):
    past(pages=[SITE + "/a"])
    past(pages=[SITE + "/b"])
    monitor.compare(db, db.scans()[0]["id"])
    assert len(db.alerts()) == 1


def test_alerts_can_be_marked_as_seen(past, db, program):
    past()
    past(pages=[SITE + "/b"])
    assert len(db.alerts(program["id"], unseen=True)) == 1
    db.see_alerts(program["id"])
    assert db.alerts(program["id"], unseen=True) == []
    assert len(db.alerts(program["id"])) == 1


# The schedule


@pytest.mark.parametrize("text, hours", [("6h", 6), ("1d", 24), ("2 days", 48), ("1w", 168)])
def test_intervals(text, hours):
    assert monitor.hours(text) == hours


@pytest.mark.parametrize("text", ["", "5", "10m", "0h", "0.5h", "-1d", "400d", "1x"])
def test_bad_intervals(text):
    with pytest.raises(ScopeError):
        monitor.hours(text)


@pytest.fixture
def launched():
    calls = []
    return calls


def tick(db, launched, now=None):
    return monitor.tick(db, lambda program, scan_id: launched.append(scan_id), now)


def test_a_due_program_is_scanned_once_per_interval(db, program, launched):
    now = time.time()
    tick(db, launched, now)
    assert launched == []
    db.watch(program["id"], 24, deep=True, now=now)
    tick(db, launched, now + 60)
    assert launched == []
    tick(db, launched, now + 24 * 3600 + 1)
    tick(db, launched, now + 24 * 3600 + 2)
    assert len(launched) == 1
    assert db.scan(launched[0])["deep"] == 1
    assert db.watched(program["id"])["next_run"] == pytest.approx(now + 48 * 3600 + 1)


def test_time_spent_switched_off_gives_one_scan(db, program, launched):
    now = time.time()
    db.watch(program["id"], 1, now=now - 100 * 3600)
    tick(db, launched, now)
    db.update_scan(launched[0], status="finished", finished=now)
    tick(db, launched, now + 1)
    assert len(launched) == 1


def test_two_schedulers_start_one_scan(db, program):
    db.watch(program["id"], 1, now=time.time() - 7200)
    calls, gate = [], threading.Barrier(4)

    def one():
        mine = Database()
        gate.wait()
        monitor.tick(mine, lambda _p, scan_id: calls.append(scan_id))
        mine.close()

    threads = [threading.Thread(target=one) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(calls) == 1


def test_a_running_scan_is_left_alone(db, program, launched):
    db.create_scan(program["id"])
    db.watch(program["id"], 1, now=time.time() - 7200)
    tick(db, launched)
    assert launched == [] and len(db.scans()) == 1


def test_locked_or_switched_off_programs_are_not_scanned(db, program, launched):
    db.watch(program["id"], 1, now=time.time() - 7200)
    db.save_program({"rules_ok": 0}, program["id"])
    tick(db, launched)
    db.save_program({"rules_ok": 1}, program["id"])
    db.unwatch(program["id"])
    tick(db, launched)
    assert launched == [] and db.watched(program["id"]) is None


# Notifications


@pytest.fixture
def inbox():
    got = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(500 if self.path == "/broken" else 200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    got_url = f"http://127.0.0.1:{server.server_port}/hook"
    yield got, got_url
    server.shutdown()


def test_watched_programs_send_a_message(db, program, past, inbox, popups):
    got, url = inbox
    monitor.set_webhook(db, url)
    past()
    past(pages=[SITE + f"/page-{c}" for c in "abcdefghijklmn"])
    scan_id = db.scans()[0]["id"]
    assert monitor.announce(db, scan_id) == ""
    assert got == [] and popups == []  # not watched
    db.watch(program["id"], 24)
    monitor.announce(db, scan_id)
    assert popups == ["14 new on acme"]
    text = got[0]["text"]
    assert "acme" in text and f"New page: {SITE}/page-a" in text and "and 4 more" in text


def test_nothing_new_sends_nothing(db, program, past, inbox, popups):
    monitor.set_webhook(db, inbox[1])
    db.watch(program["id"], 24)
    past()
    past()
    monitor.announce(db, db.scans()[0]["id"])
    assert inbox[0] == [] and popups == []


def test_a_failing_watched_scan_is_reported_once_in_a_row(db, program, past, inbox, popups):
    monitor.set_webhook(db, inbox[1])
    db.watch(program["id"], 24)
    past()
    for _ in range(2):
        past(status="failed")
        monitor.announce(db, db.scans()[0]["id"])
    assert len(inbox[0]) == 1 and "didn't finish" in inbox[0][0]["text"]
    assert [a["kind"] for a in db.alerts()] == ["problem"]


def test_a_failed_message_is_explained_without_the_address(db, program, past, inbox):
    url = inbox[1].replace("/hook", "/broken")
    monitor.set_webhook(db, url)
    db.watch(program["id"], 24)
    past()
    past(pages=[SITE + "/new"])
    problem = monitor.announce(db, db.scans()[0]["id"])
    assert "500" in problem and "broken" not in problem


def test_discord_gets_its_own_format_and_no_mentions():
    body = monitor.message_for("https://discord.com/api/webhooks/1/x", "hi @everyone " + "x" * 3000)
    assert body["allowed_mentions"] == {"parse": []} and len(body["content"]) <= 2000
    assert (
        "&lt;!channel&gt;" in monitor.message_for("https://hooks.slack.com/x", "<!channel>")["text"]
    )


@pytest.mark.parametrize(
    "url", ["http://chat.example/x", "ftp://a", "hello", "https://", "https://["]
)
def test_webhooks_need_https(db, url):
    with pytest.raises(ScopeError):
        monitor.set_webhook(db, url)


# What deeper scans add


def test_new_software_on_a_known_site(past, db, program):
    def scan(tech):
        scan_id = db.create_scan(program["id"])
        db.add_item(scan_id, "site", SITE, {"tech": tech})
        found = monitor.compare(db, scan_id)
        db.update_scan(scan_id, status="finished", finished=time.time())
        return found

    scan([])
    assert scan([]) == []
    assert [a["value"] for a in scan(["nginx:1.2", "PHP"])] == [f"nginx:1.2, PHP on {SITE}"]
    assert [a["value"] for a in scan(["nginx:1.3", "PHP"])] == [f"nginx:1.3 on {SITE}"]


def test_new_api_addresses(past, db, program):
    def scan(*endpoints):
        scan_id = db.create_scan(program["id"])
        db.add_item(scan_id, "site", SITE)
        for method, path in endpoints:
            url = SITE + path
            db.add_item(scan_id, "endpoint", f"{method} {url}", {"method": method, "url": url})
            if method == "GET":
                db.add_item(scan_id, "page", url)
        found = monitor.compare(db, scan_id)
        db.update_scan(scan_id, status="finished", finished=time.time())
        return [(a["kind"], a["value"]) for a in found or []]

    old = [("GET", "/v1/find"), ("MUTATION", "/graphql#addUser")]
    scan(*old)
    assert scan(*old, ("GET", "/v1/new"), ("DELETE", "/v1/find"), ("?", "/pay")) == [
        ("page", SITE + "/v1/new"),
        ("endpoint", f"DELETE {SITE}/v1/find"),
        ("endpoint", f"{SITE}/pay"),
    ]
    assert scan(("MUTATION", "/graphql#dropUser")) == [
        ("endpoint", f"MUTATION {SITE}/graphql#dropUser")
    ]


def test_scans_that_ran_fewer_steps_are_not_compared(db, program):
    """After an update adds a step, everything that step finds would look new."""
    for steps, compared in ((["pages"], False), (["pages", "discover"], False), (["pages"], True)):
        scan_id = db.create_scan(program["id"])
        db.update_scan(scan_id, done=steps)
        assert (monitor.compare(db, scan_id) is not None) is compared
        db.update_scan(scan_id, done=[*steps, "compare"], status="finished", finished=time.time())


def test_a_new_library_version_is_new_software(past, db, program):
    for version, expected in (
        ("1.0.0", None),
        ("1.0.0", []),
        ("2.0.0", [f"jquery 2.0.0 on {SITE}"]),
    ):
        scan_id = db.create_scan(program["id"])
        db.add_item(scan_id, "site", SITE)
        data = {"name": "jquery", "version": version, "site": SITE}
        db.add_item(scan_id, "library", f"{SITE} jquery {version}", data)
        found = monitor.compare(db, scan_id)
        db.update_scan(scan_id, status="finished", finished=time.time())
        assert (found and [a["value"] for a in found]) == expected
