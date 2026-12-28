import pytest

from s4nt3t import checks
from s4nt3t.evidence import clean, hide_secrets
from s4nt3t.gateway import Gateway
from s4nt3t.pipeline import classify, finding_key
from s4nt3t.reports import fence
from s4nt3t.templates import allowed


@pytest.fixture
def client(db, make_program):
    program, scope = make_program(["127.0.0.1"])
    with Gateway(scope, program, db.path, db.create_scan(program["id"])) as gateway:
        client = checks.Client(gateway.url)
        client.scope = scope
        yield client
        client.close()


@pytest.mark.parametrize(
    "kind,path,param",
    [
        ("exposed-git", "/.git/HEAD", ""),
        ("directory-listing", "/files/", ""),
        ("cors", "/api/me", ""),
        ("open-redirect", "/go?next=/x", "next"),
        ("reflected-input", "/search?q=x", "q"),
    ],
)
def test_real_bugs_are_confirmed(client, target, kind, path, param):
    hit, why = checks.confirm(client, kind, target.base + path, param)
    assert hit and hit.kind == kind, why


@pytest.mark.parametrize(
    "kind,path,param",
    [
        ("exposed-git", "/", ""),
        ("exposed-env", "/.env", ""),
        ("directory-listing", "/", ""),
        ("cors", "/api/open", ""),
        ("open-redirect", "/safe-go?next=/x", "next"),
        ("reflected-input", "/safe-search?q=x", "q"),
        ("something-else", "/", ""),
    ],
)
def test_safe_pages_are_not_confirmed(client, target, kind, path, param):
    assert checks.confirm(client, kind, target.base + path, param)[0] is None


def test_look_finds_each_bug_once(client, target):
    pages = [
        target.base + p
        for p in ("/search?q=a", "/search?q=b", "/safe-search?q=a", "/go?next=/", "/files/a.txt")
    ]
    found = checks.look(client, client.scope, [target.base], pages, lambda: None)
    kinds = sorted(hit.kind for hit in found)
    assert kinds == ["directory-listing", "exposed-git", "open-redirect", "reflected-input"]
    assert {method for method, _, _ in target.seen} == {"GET"}


def test_unreachable_target_is_not_an_answer(client):
    assert client.get("http://127.0.0.1:9/") is None


def test_one_bug_has_one_key():
    base = "https://a.example"
    assert finding_key("x", base + "/p?q=1", "q") == finding_key("x", base + ":443/p/?q=2", "q")
    assert finding_key("x", base + "/p", "q") != finding_key("x", base + "/p", "r")
    assert finding_key("cors", base + "/a") == finding_key("cors", base + "/b")
    assert classify("git-config", base + "/.git/config") == "exposed-git"


def test_secrets_are_hidden():
    text = (
        "GET /?token=abcd1234&page=2 HTTP/1.1\r\nCookie: a=b\r\nAuthorization: Basic xyz\r\n\r\n"
        "url = https://user:hunter2@git.example/x\nDB_PASSWORD='hunter22'\n"
        '{"api_key": "k-99999"} eyJhbGciOiJI.eyJzdWIiOiIx.c2ln'
    )
    shown = hide_secrets(text)
    for secret in ("abcd1234", "a=b", "xyz", "hunter2", "k-99999", "eyJ"):
        assert secret not in shown
    assert "page=2" in shown


def test_long_evidence_keeps_the_part_that_matters():
    shown = clean("HTTP/1.1 200 OK\n\n" + "a" * 9000 + "<mark>" + "b" * 9000, "<mark>")
    assert "<mark>" in shown and len(shown) < 3100


def test_code_block_cannot_be_escaped():
    block = fence("```\n# not a heading")
    assert block.startswith("````\n") and block.endswith("\n````")


GOOD = "id: x\ninfo:\n  tags: exposure,git\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/x']\n"


@pytest.mark.parametrize(
    "text,ok",
    [
        (GOOD, True),
        (GOOD.replace("GET", "POST"), False),
        (GOOD.replace("exposure", "dos"), False),
        (GOOD + "    unsafe: true\n", False),
        (GOOD + "    x: '{{interactsh-url}}'\n", False),
        (GOOD + "tcp:\n  - host: x\n", False),
        ("id: x\nhttp:\n  - raw:\n      - |\n        DELETE /a HTTP/1.1\n", False),
        ("id: x\nhttp:\n  - raw:\n      - |\n        GET /a HTTP/1.1\n", True),
    ],
)
def test_template_screening(text, ok):
    assert allowed(text) is ok
