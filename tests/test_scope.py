import pytest

from s4nt3t.programs import build
from s4nt3t.scope import Scope, ScopeError, parse_entry


@pytest.fixture
def scope():
    return Scope.parse(
        ["app.example.com", "*.shop.example.com", "api.example.com:8443"],
        ["pay.shop.example.com", "app.example.com/admin", "/logout"],
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/",
        "https://APP.example.com./x",
        "https://a.b.shop.example.com/",
        "https://api.example.com:8443/v1",
        "https://app.example.com/administrator",
    ],
)
def test_allows(scope, url):
    assert scope.check_url(url).allowed


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "https://shop.example.com/",
        "https://evilshop.example.com/",
        "https://app.example.com.evil.test/",
        "https://app.example.com@evil.test/",
        "https://pay.shop.example.com/",
        "https://api.example.com/",
        "https://app.example.com/admin",
        "https://app.example.com/ADMIN/users",
        "https://app.example.com/%61dmin",
        "https://app.example.com/%2561dmin/",
        "https://app.example.com//x/..//admin;v=1/users",
        "https://a.shop.example.com/logout?next=/",
        "ftp://app.example.com/",
        "https://app.example.com:99999/",
    ],
)
def test_blocks(scope, url):
    assert not scope.check_url(url).allowed


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT"])
def test_blocks_changing_methods(scope, method):
    assert not scope.check(method, "https", "app.example.com", 443, "/").allowed


@pytest.mark.parametrize(
    "bad", ["", "*.com", "10.0.0.0/8", "a b", "app.example.com/x", "/x", "u@h.test", "ex$ample.com"]
)
def test_refuses_bad_entries(bad):
    with pytest.raises(ScopeError):
        parse_entry(bad)


@pytest.mark.parametrize(
    "ip",
    ["127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "::ffff:10.0.0.1", "0.0.0.0", "100.64.0.1"],
)
def test_private_addresses(ip):
    assert not Scope.parse(["a.example"]).check_address(ip).allowed


def test_local_target_allows_loopback_only_when_marked():
    assert Scope.parse(["127.0.0.1"], local_target=True).check_address("127.0.0.1").allowed
    assert Scope.parse(["a.example"]).check_address("93.184.216.34").allowed


def test_entries_survive_a_round_trip():
    values = build("p", ["*.Example.com", "[::1]:3000"], ["/Admin/", "a.example.com/x"])
    assert values["allow"] == ["*.example.com", "[::1]:3000"]
    assert values["exclude"] == ["/admin", "a.example.com/x"]
    assert build("p", values["allow"], values["exclude"])["exclude"] == values["exclude"]


@pytest.mark.parametrize("header", ["Host: x", "nocolon", "Bad Name: x", "X-A: a\r\nB: c"])
def test_refuses_bad_headers(header):
    with pytest.raises(ScopeError):
        build("p", ["a.example"], headers=[header])
