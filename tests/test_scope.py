import httpx
import pytest

from bolaprobe.client import ScopedClient, ScopeError, User

LOCAL = "http://127.0.0.1:8000"


def make(target=LOCAL, hosts=("127.0.0.1:8000",), confirmed=(), handler=None):
    transport = httpx.MockTransport(handler or (lambda r: httpx.Response(200, json={})))
    return ScopedClient(target, list(hosts), list(confirmed), transport=transport)


@pytest.mark.parametrize("hosts", [[], ["127.0.0.1:9000"], ["localhost:8000"], ["127.0.0.1"]])
def test_target_must_be_listed_exactly(hosts):
    with pytest.raises(ScopeError):
        make(hosts=hosts)


@pytest.mark.parametrize(
    "target", ["ftp://127.0.0.1:8000", "http://user:pw@127.0.0.1:8000", "127.0.0.1:8000", "http://"]
)
def test_unusual_targets_are_rejected(target):
    with pytest.raises(ScopeError):
        make(target=target)


def test_remote_host_needs_a_second_confirmation():
    remote = {"target": "https://api.example.test", "hosts": ["api.example.test:443"]}
    with pytest.raises(ScopeError, match="--confirm-host"):
        make(**remote)
    make(**remote, confirmed=["api.example.test:443"])


@pytest.mark.parametrize("name", ["127.0.0.1.example.test", "localhost.example.test"])
def test_lookalike_names_are_not_loopback(name):
    with pytest.raises(ScopeError, match="--confirm-host"):
        make(target=f"http://{name}:80", hosts=[f"{name}:80"])


def test_redirects_are_not_followed():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://evil.example.test/"})

    assert make(handler=handler).send(None, "GET", "/x").status == 302
    assert seen == [f"{LOCAL}/x"]


@pytest.mark.parametrize("path", ["//evil.example.test/x", "http://evil.example.test/x", "@evil/x"])
def test_a_path_cannot_change_the_host(path):
    seen = []

    def handler(request):
        seen.append(request.url.netloc)
        return httpx.Response(200)

    client = make(handler=handler)
    try:
        client.send(None, "GET", path)
    except ScopeError:
        pass
    assert all(netloc == b"127.0.0.1:8000" for netloc in seen)


def test_spec_url_outside_the_scope_is_rejected():
    with pytest.raises(ScopeError):
        make().fetch("http://evil.example.test/openapi.json")


def test_proxy_environment_is_ignored(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://evil.example.test:3128")
    client = ScopedClient(LOCAL, ["127.0.0.1:8000"])
    assert client.trust_env is False


def test_cookies_never_travel_between_users():
    """A cookie given to A would log in B, and even the request without a login, as A."""
    seen = []

    def handler(request):
        seen.append((request.headers.get("authorization"), request.headers.get("cookie")))
        return httpx.Response(200, json={}, headers={"set-cookie": "session=x; Path=/"})

    client = make(handler=handler)
    client.fetch(f"{LOCAL}/openapi.json")
    for user in (User("A", "ta"), User("B", "tb"), None):
        client.send(user, "GET", "/x")
    assert seen == [(None, None), ("Bearer ta", None), ("Bearer tb", None), (None, None)]
