import base64
import socket
import ssl
import time

import httpx
import pytest

from s4nt3t.gateway import Gateway


@pytest.fixture
def start(db, make_program):
    running = []

    def go(allow, exclude=(), **extra):
        program, scope = make_program(allow, exclude, **extra)
        scan_id = db.create_scan(program["id"])
        gateway = Gateway(scope, program, db.path, scan_id)
        gateway.__enter__()
        client = httpx.Client(proxy=gateway.url, verify=False, timeout=10)
        running.append((gateway, client))
        client.scan_id = scan_id
        client.gateway = gateway
        return client

    yield go
    for gateway, client in running:
        client.close()
        gateway.__exit__()


def blocked(client, method, url, **kwargs):
    with pytest.raises(httpx.TransportError):
        client.request(method, url, **kwargs)


def test_in_scope_request_arrives_with_program_headers(start, target, db):
    client = start(["127.0.0.1"], headers=["X-Bug-Bounty: tim"], user_agent="S4nt3t test")
    assert client.get(target.base + "/").status_code == 200
    assert client.get(target.base + "/").status_code == 200
    _, _, headers = target.seen[0]
    assert headers["X-Bug-Bounty"] == "tim"
    assert headers["User-Agent"] == "S4nt3t test"
    assert db.request_counts(client.scan_id) == {"sent": 2, "blocked": 0}


def test_out_of_scope_host_is_blocked(start, target):
    client = start(["app.example.com"])
    blocked(client, "GET", target.base + "/")
    blocked(client, "GET", f"https://127.0.0.1:{target.port}/")
    assert target.seen == []


def test_excluded_paths_are_blocked(start, target, db):
    client = start(["127.0.0.1"], ["/admin"])
    for path in ("/admin", "/admin/users", "/%61dmin", "/x/..;/admin"):
        blocked(client, "GET", target.base + path)
    assert target.seen == []
    assert db.request_counts(client.scan_id)["blocked"] == 4


def test_redirect_out_of_scope_is_not_followed(start, target, db):
    client = start(["127.0.0.1"])
    blocked(client, "GET", target.base + "/away", follow_redirects=True)
    assert [path for _, path, _ in target.seen] == ["/away"]
    assert "not in scope" in db.requests(client.scan_id)[-1]["blocked"]


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_changing_methods_are_blocked(start, target, method):
    client = start(["127.0.0.1"])
    blocked(client, method, target.base + "/")
    assert target.seen == []


@pytest.mark.parametrize(
    "headers",
    [{"Host": "other.test"}, {"X-HTTP-Method-Override": "DELETE"}, {"Upgrade": "websocket"}],
)
def test_requests_that_hide_their_intent_are_blocked(start, target, headers):
    client = start(["127.0.0.1"])
    blocked(client, "GET", target.base + "/", headers=headers)
    assert target.seen == []


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_private_addresses_are_blocked(start, target, host):
    client = start([host], local_target=False)
    try:
        assert client.get(f"http://{host}:{target.port}/").status_code == 502
    except httpx.TransportError:
        pass
    assert target.seen == []


def test_a_name_works_on_a_local_target(start, target):
    client = start(["localhost"])
    assert client.get(f"http://localhost:{target.port}/").status_code == 200
    assert client.get(f"http://localhost:{target.port}/").status_code == 200


def test_ipv4_is_used_when_ipv6_is_listed_first(start, target, monkeypatch):
    def both(host, port, *_args, **_kwargs):
        kind = (socket.SOCK_STREAM, 6, "")
        return [
            (socket.AF_INET6, *kind, ("::1", port, 0, 0)),
            (socket.AF_INET, *kind, ("127.0.0.1", port)),
        ]

    client = start(["dual.test"])
    monkeypatch.setattr(socket, "getaddrinfo", both)
    assert client.get(f"http://dual.test:{target.port}/").status_code == 200


def test_https_requests_are_checked_in_full(start, tls_target):
    client = start(["localhost"], ["/admin"])
    assert client.get(f"https://localhost:{tls_target.port}/").status_code == 200
    blocked(client, "GET", f"https://localhost:{tls_target.port}/admin")
    assert [path for _, path, _ in tls_target.seen] == ["/"]


def test_tls_name_must_match(start, tls_target, db):
    client = start(["localhost"])
    login = base64.b64encode(f"s4nt3t:{client.gateway.password}".encode()).decode()
    auth = f"Proxy-Authorization: Basic {login}"
    where = f"localhost:{tls_target.port}"
    for name, arrives in (("localhost", True), ("other.test", False)):
        tls_target.seen.clear()
        raw = socket.create_connection(("127.0.0.1", client.gateway.port), 5)
        raw.sendall(f"CONNECT {where} HTTP/1.1\r\n{auth}\r\n\r\n".encode())
        assert b"200" in raw.recv(1000)
        context = ssl._create_unverified_context()
        with context.wrap_socket(raw, server_hostname=name) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {where}\r\n\r\n".encode())
            assert (b"200" in tls.recv(1000)) is arrives
        assert bool(tls_target.seen) is arrives
    assert "TLS name" in db.requests(client.scan_id)[-1]["blocked"]


def test_rate_limit_holds_across_clients(start, target):
    client = start(["127.0.0.1"], rate=10)
    second = httpx.Client(proxy=client.gateway.url)
    began = time.monotonic()
    for i in range(11):
        (client if i % 2 else second).get(target.base + "/")
    second.close()
    assert time.monotonic() - began >= 0.98


def test_other_programs_cannot_use_the_gateway(start, target):
    client = start(["127.0.0.1"])
    stranger = httpx.Client(proxy=f"http://127.0.0.1:{client.gateway.port}")
    assert stranger.get(target.base + "/").status_code == 407
    assert target.seen == []


def test_nothing_gets_out_once_it_stops(start, target):
    client = start(["127.0.0.1"])
    client.gateway.__exit__()
    assert not client.gateway.alive
    blocked(client, "GET", target.base + "/")
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", client.gateway.port), 1)
    assert target.seen == []
