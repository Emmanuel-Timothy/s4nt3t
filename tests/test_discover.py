import json

import httpx
import pytest
from conftest import FAKE_KEY, SPEC

from s4nt3t import discover
from s4nt3t.checks import Client, confirm
from s4nt3t.gateway import Gateway
from s4nt3t.pipeline import Scan

LISTED = [{"severity": "moderate", "title": "XSS", "url": "https://x", "vulnerable_versions": "<3"}]


def test_finds_what_scripts_and_apis_reveal(db, make_program, target):
    program, scope = make_program(["127.0.0.1"], ["/admin"], name="root")
    with Gateway(scope, program, db.path, db.create_scan(program["id"])) as gateway:
        client = Client(gateway.url)
        endpoints, pages = {}, []
        explorer = discover.Explorer(
            client,
            scope,
            lambda: None,
            lambda e, status: endpoints.update({(e.method, e.url[len(target.base) :]): status}),
            lambda url: pages.append(url[len(target.base) :]),
        )
        hits = list(explorer.explore(target.base, [target.base + "/app.js"]))
        assert confirm(client, "graphql-introspection", target.base + "/graphql", "")[0]
        client.close()
    assert endpoints == {
        ("GET", "/search?q=hi"): 200,
        ("GET", "/api/items?sort=x"): 200,
        ("GET", "/api/hidden"): 200,
        ("?", "/account/delete"): None,
        ("GET", "/v1/find?q=1"): None,
        ("GET", "/v1/find/{id}"): None,
        ("DELETE", "/v1/find/{id}"): None,
        ("POST", "/v1/find/export"): None,
        ("QUERY", "/graphql#users"): None,
        ("MUTATION", "/graphql#deleteUser"): None,
    }
    assert set(pages) == {"/search?q=hi", "/v1/find?q=1", "/api/items?sort=x", "/api/hidden"}
    assert sorted(h.kind for h in hits) == ["graphql-introspection", "leaked-key"]
    key = next(h for h in hits if h.kind == "leaked-key")
    assert FAKE_KEY not in json.dumps([key.note, key.param, key.evidence])
    assert explorer.libraries == {("bootstrap", "3.3.7")}
    opened = [path for _, path, _ in target.seen]
    assert not [p for p in opened if "delete" in p.lower() or "/admin" in p]
    assert {method for method, _, _ in target.seen} == {"GET"}


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/logout", True),
        ("/user/change-password?current=", True),
        ("/deleteUser", True),
        ("/api?action=delete", True),
        ("/saved-items", False),
        ("/address", False),
        ("/settings", False),
        ("/payment-methods", False),
        ("/search?q=1", False),
    ],
)
def test_risky(path, expected):
    assert discover.risky("https://a.example" + path) is expected


@pytest.mark.parametrize(
    "text,expected",
    [
        ("/*! jQuery v2.2.4 | (c) */", {("jquery", "2.2.4")}),
        ("https://cdn.test/npm/vue@2.6.10/dist/vue.min.js", {("vue", "2.6.10")}),
        ("/js/jquery-3.4.1.min.js", {("jquery", "3.4.1")}),
        ("/ajax/libs/jquery/2.2.4/jquery.min.js", {("jquery", "2.2.4")}),
        ("requires jquery 1.2.3 or later", set()),
    ],
)
def test_libraries(text, expected):
    assert discover.libraries(text) == expected


def test_reads_specs():
    wrapped = f'var options = {{"swaggerDoc": {json.dumps(SPEC)}, "x": 1}};'
    assert discover.parse_spec(wrapped) == SPEC == discover.parse_spec(json.dumps(SPEC))
    for bad in ("<html>", "[1]", '{"openapi": "3"}', "[" * 100000):
        assert discover.parse_spec(bad) is None
    old = {"swagger": "2.0", "host": "api.test", "basePath": "/v2", "paths": {"/a": {"get": {}}}}
    found = discover.spec_endpoints(old, "https://a.test/swagger.json")
    assert [e.url for e in found] == ["https://api.test/v2/a"]
    odd = {"openapi": "3", "servers": ["x"], "paths": {"/a": {"get": None}, "b": 1}}
    assert len(discover.spec_endpoints(odd, "https://a.test/")) == 1


def test_known_vulnerabilities_are_only_suggested(db, make_program, target, monkeypatch):
    program, _ = make_program(["127.0.0.1"])
    asked = []
    monkeypatch.setattr(
        discover, "advisories", lambda found: asked.append(found) or {("jquery", "2.2.4"): LISTED}
    )
    scan = Scan(db, db.create_scan(program["id"]))
    scan._match_libraries(target.base, {("jquery", "2.2.4")})
    [finding] = db.findings()
    assert finding["kind"] == "known-vulnerability:jquery" and "XSS" in str(finding["evidence"])
    assert asked == [{("jquery", "2.2.4")}]

    def broken(_found):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(discover, "advisories", broken)
    scan._match_libraries(target.base, {("vue", "2.6.10")})
    assert "could not be looked up" in db.scan(scan.id)["notes"][-1]
