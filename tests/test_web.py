import re

import pytest
from fastapi.testclient import TestClient

from s4nt3t.web import app as web

TOKEN = "test-token"  # noqa: S105


@pytest.fixture
def started(monkeypatch):
    calls = []
    monkeypatch.setattr(web, "start_scan", lambda program, scan_id: calls.append(scan_id))
    return calls


@pytest.fixture
def browser(started):
    client = TestClient(web.create_app(TOKEN), base_url="http://127.0.0.1")
    client.post("/login", data={"given": TOKEN})
    client.key = re.search(r'name="form_key" value="(\w+)"', client.get("/programs/new").text)[1]
    return client


FORM = {"name": "acme", "allow": "*.acme.example\napi.acme.example", "rate": "5", "exclude": "/pay"}


def save(browser, **changes):
    return browser.post("/programs/save", data={"form_key": browser.key, **FORM, **changes})


@pytest.mark.parametrize("path", ["/", "/programs/1", "/findings/1", "/programs/1/live"])
def test_nothing_shows_without_the_token(path):
    client = TestClient(web.create_app(TOKEN), base_url="http://127.0.0.1", follow_redirects=False)
    assert client.get(path).headers["location"] == "/login"
    assert client.post("/login", data={"given": "wrong"}).status_code == 403
    assert client.get(path, cookies={"s4nt3t": "wrong"}).status_code == 303


def test_other_host_names_are_refused():
    client = TestClient(web.create_app(TOKEN), base_url="http://rebound.example")
    assert client.get("/login").status_code == 400


def test_forms_need_their_key(browser, db):
    assert browser.post("/programs/save", data=FORM).status_code == 403
    assert db.programs() == []


def test_program_can_be_added_and_edited(browser, db):
    page = save(browser)
    assert "*.acme.example" in page.text and "Scans are locked" in page.text
    program = db.program("acme")
    save(browser, program_id=program["id"], rate="2", rules_ok="true")
    assert db.program("acme")["rate"] == 2 and len(db.programs()) == 1


def test_mistakes_are_explained_and_kept(browser, db):
    page = save(browser, allow="*.com", headers="X-A: 1\nbroken")
    assert page.status_code == 400
    assert "top-level domain" in page.text and "*.com" in page.text and "/pay" in page.text
    assert save(browser, rate="fast").status_code == 400
    save(browser)
    assert "already exists" in save(browser).text
    assert len(db.programs()) == 1


def test_scan_start_and_stop(browser, db, started):
    save(browser)
    where = f"/programs/{db.program('acme')['id']}"
    key = {"form_key": browser.key}
    assert browser.post(where + "/scan", data=key).status_code == 400
    save(browser, program_id=db.program("acme")["id"], rules_ok="true")
    assert "Stop scan" in browser.post(where + "/scan", data=key).text
    assert browser.post(where + "/scan", data=key).status_code == 409
    browser.post(where + "/stop", data=key)
    assert db.stop_requested(started[0]) and len(started) == 1


@pytest.fixture
def finding(browser, db):
    save(browser)
    program = db.program("acme")
    evil = "<script>alert(1)</script></textarea>"
    values = {
        "kind": "reflected-input",
        "title": f"Bad {evil}",
        "severity": "medium",
        "url": f"javascript:alert(1)//{evil}",
        "source": "s4nt3t",
        "detail": evil,
        "evidence": [{"request": evil, "response": evil}],
    }
    return db.record_finding(program["id"], 1, "k", values)[0]


def test_text_from_targets_is_never_live(browser, finding):
    for path in (f"/findings/{finding}", f"/findings/{finding}/report", "/programs/1"):
        page = browser.get(path)
        assert "<script>alert" not in page.text and 'href="javascript' not in page.text
        assert page.text.count("</textarea>") <= 1
        assert "script-src 'self'" in page.headers["content-security-policy"]


def test_report_flow(browser, finding, db):
    where = f"/findings/{finding}/report"
    browser.get(where)
    assert browser.get(where + ".md").status_code == 409
    data = {"form_key": browser.key, "body": "# Mine\r\ntext", "action": "review"}
    assert "Download Markdown" in browser.post(where, data=data).text
    reply = browser.get(where + ".md")
    assert reply.text == "# Mine\ntext" and "attachment" in reply.headers["content-disposition"]
    browser.post(where, data={**data, "body": "# Changed", "action": "save"})
    assert browser.get(where + ".md").status_code == 409


def test_dismiss(browser, finding, db):
    data = {"form_key": browser.key, "status": "dismissed"}
    browser.post(f"/findings/{finding}/status", data=data)
    assert db.finding(finding)["status"] == "dismissed"
    data["status"] = "confirmed"
    assert browser.post(f"/findings/{finding}/status", data=data).status_code == 400


def test_monitoring_can_be_switched_on_and_off(browser, db):
    save(browser)
    program_id = db.program("acme")["id"]
    where = f"/programs/{program_id}/monitor"
    key = {"form_key": browser.key}
    assert browser.post(where, data={**key, "hours": "24"}).status_code == 400  # rules
    save(browser, program_id=program_id, rules_ok="true")
    assert browser.post(where, data={"hours": "24"}).status_code == 403
    assert "Next scan" in browser.post(where, data={**key, "hours": "24"}).text
    assert db.watched(program_id)["hours"] == 24
    first = db.watched(program_id)["next_run"]
    browser.post(where, data={**key, "hours": "24", "deep": "true"})
    assert db.watched(program_id)["next_run"] == first and db.watched(program_id)["deep"]
    assert browser.post(where, data={**key, "hours": "0.1"}).status_code == 400
    browser.post(where, data={**key, "hours": "0"})
    assert db.watched(program_id) is None


def test_alerts_show_and_can_be_marked_as_seen(browser, db, finding):
    program_id = db.program("acme")["id"]
    evil = "https://a.example/<script>alert(1)</script>"
    rows = [
        {"kind": "page", "value": evil, "data": {"note": evil, "url": "javascript:alert(1)"}},
        {"kind": "finding", "value": "Bad", "data": {"finding": finding}},
    ]
    db.save_alerts(program_id, db.create_scan(program_id), rows)
    for path in ("/alerts", f"/programs/{program_id}"):
        page = browser.get(path).text
        assert "New page" in page and f"/findings/{finding}" in page
        assert "<script>alert" not in page and 'href="javascript' not in page
    assert "Alerts (2)" in browser.get("/").text
    browser.post("/alerts/seen", data={"form_key": browser.key, "program_id": program_id})
    assert db.alerts(unseen=True) == []
    assert "New page" in browser.get("/alerts").text


def test_webhook_can_be_saved_and_stays_hidden(browser, db):
    save(browser)
    key = {"form_key": browser.key}
    bad = browser.post("/alerts/webhook", data={**key, "webhook": "http://chat.example"})
    assert bad.status_code == 400 and "https" in bad.text
    page = browser.post("/alerts/webhook", data={**key, "webhook": "https://chat.example/s3cr"})
    assert "chat.example" in page.text and "s3cr" not in page.text
    browser.post("/alerts/webhook", data={**key, "webhook": ""})
    assert db.setting("webhook") == ""


def test_map_page(browser, db):
    save(browser)
    where = f"/programs/{db.program('acme')['id']}/map"
    assert "Scans are locked" in browser.get(where).text
    scan_id = db.create_scan(db.program("acme")["id"])
    data = {"method": "?", "url": "https://a/<b>", "source": "JavaScript", "note": "", "status": 0}
    db.add_item(scan_id, "endpoint", "? x", data)
    db.add_item(scan_id, "site", "https://a", {"title": "<script>alert(1)", "status": 200})
    page = browser.get(where).text
    assert "https://a/&lt;b&gt;" in page and "<script>alert" not in page
