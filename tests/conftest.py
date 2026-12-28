import json
import secrets
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from s4nt3t.db import Database
from s4nt3t.programs import build, scope_of

FAKE_KEY = "AKIA" + "Q7ZT3WM5KX9RB2LD"
SCRIPT = f"""/*! Bootstrap v3.3.7 */ import "./part.js";
get("/api/items?sort=x"); get("/api/gone"); get("/account/delete"); get("/admin/users");
get(`/api/items/${{id}}`); const key = "{FAKE_KEY}"; const sample = "AKIAIOSFODNN7EXAMPLE";"""
SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "/v1"}],
    "paths": {
        "/find": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
        "/find/{id}": {"get": {}, "delete": {}},
        "/find/export": {"post": {}},
    },
}


class Target(ThreadingHTTPServer):
    """A tiny site with known bugs. It remembers every request that reached it."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.seen = []
        self.files = {}
        self.port = self.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"


class Handler(BaseHTTPRequestHandler):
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

    def handle_any(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        if parts.path in self.server.files:
            body = self.server.files[parts.path] or secrets.token_hex(8)
            return self.reply(body=body, kind="text/javascript")
        if parts.path == "/away":
            return self.reply(302, "", Location="http://out-of-scope.test/")
        if parts.path == "/go":
            return self.reply(302, "", Location=query.get("next", "/"))
        if parts.path == "/safe-go":
            return self.reply(302, "", Location="/home")
        if parts.path == "/search":
            return self.reply(body=f"<p>Results for {query.get('q', '')}</p>")
        if parts.path == "/safe-search":
            shown = query.get("q", "").replace("<", "&lt;").replace('"', "&quot;")
            return self.reply(body=f"<p>Results for {shown}</p>")
        if parts.path == "/api/me":
            origin = self.headers.get("Origin", "")
            return self.reply(
                body="{}",
                kind="application/json",
                Access_Control_Allow_Origin=origin or "none",
                Access_Control_Allow_Credentials="true",
            )
        if parts.path == "/api/open":
            return self.reply(body="{}", Access_Control_Allow_Origin="*")
        if parts.path == "/.git/HEAD":
            return self.reply(body="ref: refs/heads/main\n", kind="text/plain")
        if parts.path == "/files/":
            return self.reply(body="<title>Index of /files/</title><a href='a'>a</a>")
        if parts.path == "/app.js":
            return self.reply(body=SCRIPT, kind="application/javascript")
        if parts.path == "/part.js":
            return self.reply(body='fetch("/api/hidden")', kind="application/javascript")
        if parts.path in ("/api/items", "/api/hidden"):
            return self.reply(body="[]" * 200, kind="application/json")
        if parts.path == "/openapi.json":
            return self.reply(body=json.dumps(SPEC), kind="application/json")
        if parts.path == "/graphql" and "__schema" in query.get("query", ""):
            schema = {
                "queryType": {"name": "Q", "fields": [{"name": "users"}]},
                "mutationType": {"name": "M", "fields": [{"name": "deleteUser"}]},
                "types": [{"name": "Q"}],
            }
            return self.reply(body=json.dumps({"data": {"__schema": schema}}))
        if parts.path == "/app":
            return self.reply(
                body="<script src='https://cdn.test/ajax/libs/jquery/2.2.4/jquery.min.js'></script>"
                "<script src='/app.js'></script>"
            )
        if parts.path == "/":
            return self.reply(body="<a href='/search?q=hi'>s</a>")
        return self.reply(404, "missing")

    do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = handle_any


@pytest.fixture
def target():
    server = Target()
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield server
    server.shutdown()


@pytest.fixture(scope="session")
def shared_certs(tmp_path_factory):
    """Making a certificate authority is slow, so tests share one."""
    from mitmproxy.certs import CertStore

    path = tmp_path_factory.mktemp("ca")
    CertStore.from_store(path, "mitmproxy", 2048)
    return path


@pytest.fixture(autouse=True)
def data_home(tmp_path, monkeypatch, shared_certs):
    shutil.copytree(shared_certs, tmp_path / "home" / "gateway")
    monkeypatch.setenv("S4NT3T_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture
def db():
    database = Database()
    yield database
    database.close()


@pytest.fixture
def make_program(db):
    def make(allow, exclude=(), **extra):
        values = {"rate": 50, "rules_ok": True, "local_target": True, **extra}
        name = values.pop("name", "practice")
        program_id = db.save_program(build(name, list(allow), list(exclude), **values))
        program = db.program(program_id)
        return program, scope_of(program)

    return make


@pytest.fixture
def tls_target(tmp_path, shared_certs):
    import ssl

    from mitmproxy.certs import CertStore

    store = CertStore.from_store(shared_certs, "mitmproxy", 2048)
    entry = store.get_cert("localhost", [])
    pem = tmp_path / "site.pem"
    pem.write_bytes(_key(entry) + entry.cert.to_pem())
    server = Target()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield server
    server.shutdown()


def _key(entry):
    from cryptography.hazmat.primitives import serialization as s

    return entry.privatekey.private_bytes(
        s.Encoding.PEM, s.PrivateFormat.TraditionalOpenSSL, s.NoEncryption()
    )
