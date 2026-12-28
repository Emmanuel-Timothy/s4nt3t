"""Access-control testing: accounts, the vault, and the cross-account comparison."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from s4nt3t import access, accounts, vault
from s4nt3t.gateway import Gateway

# Which account owns which document. A signed-in user may read their own /safe doc only,
# but /doc leaks any id to any signed-in user (the bug we want to catch).
USERS = {"sid=a": ("alice", 1), "sid=b": ("bob", 2)}
LOREM = "Confidential record. " * 6


class AuthTarget(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), AuthHandler)
        self.base = f"http://127.0.0.1:{self.server_address[1]}"


class AuthHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def reply(self, status=200, body="ok", kind="text/html", **headers):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def who(self):
        cookie = self.headers.get("Cookie", "")
        for sid, user in USERS.items():
            if sid in cookie:
                return user
        return None, None

    def do_GET(self):
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        name, own_id = self.who()
        login = "<form><input type='password' name='password'></form> Please sign in."
        if parts.path == "/me":
            if not name:
                return self.reply(200, login)
            return self.reply(200, f"<p>Signed in as {name}. Welcome back, {name}.</p>")
        if parts.path == "/":
            if not name:
                return self.reply(200, login)
            doc = f"/doc?id={own_id}"
            safe = f"/safe?id={own_id}"
            return self.reply(
                200,
                f"<h1>Home for {name}</h1><a href='{doc}'>record</a> "
                f"<a href='{safe}'>mine</a> <a href='/about'>about</a>",
            )
        if parts.path == "/doc":
            if not name:  # a signed-out visitor is sent to the login page
                return self.reply(302, "", Location="/me")
            # Bug: any signed-in user may read any id, not only their own.
            return self.reply(200, f"<h2>Document {query.get('id')}</h2><p>{LOREM}</p>")
        if parts.path == "/safe":
            if not name or str(own_id) != query.get("id"):
                return self.reply(403, "Forbidden")
            return self.reply(200, f"<h2>Your document {query.get('id')}</h2><p>{LOREM}</p>")
        if parts.path == "/about":
            return self.reply(200, f"<h1>About us</h1><p>{LOREM}</p>")
        return self.reply(404, "missing")

    do_HEAD = do_GET


@pytest.fixture
def site():
    server = AuthTarget()
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield server
    server.shutdown()


@pytest.fixture
def client(db, make_program):
    program, scope = make_program(["127.0.0.1"])
    with Gateway(scope, program, db.path, db.create_scan(program["id"])) as gateway:
        c = access.Client(gateway.url)
        c.scope = scope
        yield c
        c.close()


def two_accounts(site, verified=True):
    a = {"label": "A", "headers": {"Cookie": "sid=a"}}
    b = {"label": "B", "headers": {"Cookie": "sid=b"}}
    if verified:
        a |= {"check_url": site.base + "/me", "check_contains": "alice"}
        b |= {"check_url": site.base + "/me", "check_contains": "bob"}
    else:
        a |= {"check_url": "", "check_contains": ""}
        b |= {"check_url": "", "check_contains": ""}
    return [a, b]


# --- the vault -------------------------------------------------------------


def test_vault_roundtrip(data_home):
    blob = vault.seal({"headers": {"Cookie": "sid=a"}, "check_url": "x"})
    assert b"sid=a" not in blob  # the session is not stored in the clear
    assert vault.unseal(blob)["headers"]["Cookie"] == "sid=a"


def test_vault_bad_key(data_home):
    blob = vault.seal({"headers": {}})
    (data_home / "accounts.key").write_bytes(vault.Fernet.generate_key())
    with pytest.raises(vault.VaultError):
        vault.unseal(blob)


# --- account details -------------------------------------------------------


def test_account_needs_a_session():
    with pytest.raises(accounts.AccountError):
        accounts.build("A", ["X-Thing: 1"])
    with pytest.raises(accounts.AccountError):
        accounts.build("A", [])
    good = accounts.build("A", ["Cookie: sid=a"], site_url := "https://x.example/me", "alice")
    assert good["headers"] == {"Cookie": "sid=a"} and good["check_url"] == site_url


def test_account_db_roundtrip(db, make_program):
    program, _ = make_program(["x.example"])
    db.add_account(program["id"], "A", vault.seal({"headers": {"Cookie": "sid=a"}}))
    db.add_account(program["id"], "B", vault.seal({"headers": {"Authorization": "Bearer t"}}))
    rows = db.accounts(program["id"])
    assert [r["label"] for r in rows] == ["A", "B"]
    assert db.remove_account(program["id"], "A") is True
    assert [r["label"] for r in db.accounts(program["id"])] == ["B"]


# --- the comparison --------------------------------------------------------


def results(client, site, accts):
    seeds = [site.base + "/"]
    return list(access.run(client, client.scope, accts, seeds, lambda: None))


def test_crawl_skips_risky_addresses(client, site):
    # A signed-in GET to a state-changing address (e.g. /logout) must be left alone.
    pages = access.crawl(
        client,
        client.scope,
        {"Cookie": "sid=a"},
        [site.base + "/"],
        lambda: None,
        skip=lambda url: "/safe" in url,
    )
    assert any("/doc" in url for url in pages)
    assert not any("/safe" in url for url in pages)


def test_finds_cross_account_read(client, site):
    hits = results(client, site, two_accounts(site))
    kinds = {hit.kind for hit, _ in hits}
    assert kinds == {"broken-access"}
    # The leaky /doc is flagged in both directions; /safe and /about never are.
    urls = sorted(urlsplit(hit.url).path + "?" + urlsplit(hit.url).query for hit, _ in hits)
    assert urls == ["/doc?id=1", "/doc?id=2"]
    assert all(status == "confirmed" for _, status in hits)
    hit = hits[0][0]
    assert len(hit.evidence) == 2 and "sid=a" not in str(hit.evidence)


def test_unverified_accounts_are_manual(client, site):
    hits = results(client, site, two_accounts(site, verified=False))
    assert hits and all(status == "manual" for _, status in hits)


def test_dead_session_is_reported(client, site):
    accts = two_accounts(site)
    accts[1]["headers"] = {"Cookie": "sid=gone"}
    with pytest.raises(access.AccessError):
        results(client, site, accts)


def test_same_account_twice_is_reported(client, site):
    accts = two_accounts(site)
    accts[1]["headers"] = {"Cookie": "sid=a"}
    accts[1]["check_contains"] = "alice"
    with pytest.raises(access.AccessError):
        results(client, site, accts)


def test_public_and_protected_pages_are_clean(client, site):
    # /about (public) and /safe (properly protected) must not produce findings.
    hits = results(client, site, two_accounts(site))
    for hit, _ in hits:
        assert "/about" not in hit.url and "/safe" not in hit.url


# --- the pipeline step and report draft ------------------------------------


def _seed_accounts(db, program, site):
    for label, sid, who in (("A", "sid=a", "alice"), ("B", "sid=b", "bob")):
        db.add_account(
            program["id"],
            label,
            vault.seal(
                {"headers": {"Cookie": sid}, "check_url": site.base + "/me", "check_contains": who}
            ),
        )


def test_access_step_records_and_drafts(db, make_program, site):
    from s4nt3t.pipeline import Scan

    program, scope = make_program(["127.0.0.1"])
    scan_id = db.create_scan(program["id"])
    db.add_item(scan_id, "site", site.base + "/")
    _seed_accounts(db, program, site)
    scan = Scan(db, scan_id)
    with Gateway(scope, program, db.path, scan_id) as gateway:
        scan.gateway = gateway
        scan.client = access.Client(gateway.url)
        scan.access()
        scan.drafts()
        scan.client.close()
    found = [f for f in db.findings(program["id"]) if f["kind"] == "broken-access"]
    assert found and any(f["status"] == "confirmed" for f in found)
    confirmed = next(f for f in found if f["status"] == "confirmed")
    body = db.report(confirmed["id"])["body"]
    assert "CWE-639" in body and "Sign in as your test account" in body


def test_access_step_skips_without_two_accounts(db, make_program, site):
    from s4nt3t.pipeline import Scan

    program, scope = make_program(["127.0.0.1"])
    scan_id = db.create_scan(program["id"])
    db.add_item(scan_id, "site", site.base + "/")
    scan = Scan(db, scan_id)
    with Gateway(scope, program, db.path, scan_id) as gateway:
        scan.gateway = gateway
        scan.client = access.Client(gateway.url)
        scan.access()  # no accounts: a no-op, no findings, no crash
        scan.client.close()
    assert db.findings(program["id"]) == []


# --- the terminal commands -------------------------------------------------


def _cli(monkeypatch, capsys, *args, code=0):
    import sys

    from s4nt3t import cli

    monkeypatch.setattr(sys, "argv", ["s4nt3t", *args])
    try:
        cli.main()
        got = 0
    except SystemExit as exc:
        got = exc.code or 0
    out = capsys.readouterr()
    assert got == code, out
    return out.out + out.err


def test_account_cli(monkeypatch, capsys, db, make_program):
    make_program(["x.example"], name="acme")
    assert "no account" in _cli(
        monkeypatch, capsys, "account", "remove", "acme", "--label", "A", code=1
    )
    assert "encrypted" in _cli(
        monkeypatch, capsys, "account", "add", "acme", "--label", "A", "--header", "Cookie: sid=a"
    )
    _cli(
        monkeypatch,
        capsys,
        "account",
        "add",
        "acme",
        "--label",
        "B",
        "--header",
        "Authorization: Bearer tok",
    )
    listed = _cli(monkeypatch, capsys, "account", "list", "acme")
    assert "A: Cookie" in listed and "B: Authorization" in listed
    assert "sid=a" not in listed and "tok" not in listed  # sessions never printed
    assert "Removed account 'A'" in _cli(
        monkeypatch, capsys, "account", "remove", "acme", "--label", "A"
    )


def test_account_cli_rejects_non_session_header(monkeypatch, capsys, db, make_program):
    make_program(["x.example"], name="acme")
    out = _cli(
        monkeypatch,
        capsys,
        "account",
        "add",
        "acme",
        "--label",
        "A",
        "--header",
        "X-Thing: 1",
        code=1,
    )
    assert "session" in out
