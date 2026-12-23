"""HTTP client that can only talk to explicitly authorized hosts."""

import ipaddress
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import cached_property
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any
from urllib.parse import urlsplit

import httpx

from bolaprobe import __version__

NOT_JSON = object()
MAX_DEPTH = 100
DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(Exception):
    """The request would leave the authorized scope."""


class ProbeError(Exception):
    """A test could not be completed."""


@dataclass(frozen=True)
class User:
    name: str
    token: str = field(repr=False)


def too_deep(value: Any) -> bool:
    """Whether a body is nested beyond MAX_DEPTH.

    Python's own limit changes with the platform, and so would the verdict. Without a
    limit, a hostile API could also keep the scanner busy for minutes.
    """
    level = [value]
    for _ in range(MAX_DEPTH):
        level = [
            child
            for node in level
            if isinstance(node, dict | list)
            for child in (node.values() if isinstance(node, dict) else node)
        ]
        if not level:
            return False
    return True


@dataclass(frozen=True)
class Reply:
    status: int
    text: str
    headers: tuple[tuple[str, str], ...] = ()

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @cached_property
    def _parsed(self) -> Any:
        try:
            value = json.loads(self.text)
        except (ValueError, RecursionError):
            return NOT_JSON
        return NOT_JSON if too_deep(value) else value

    @property
    def is_json(self) -> bool:
        return self._parsed is not NOT_JSON

    @property
    def body(self) -> Any:
        """Parsed JSON, or the raw text when the response is not JSON."""
        return self._parsed if self.is_json else self.text


@dataclass(frozen=True)
class Step:
    """One request, as shown in the report."""

    actor: str
    method: str
    path: str
    status: int | None
    body: str
    phase: str = "control"  # control, attack, check or cleanup
    sent: str = ""
    headers: tuple[tuple[str, str], ...] = ()


def host_port(url: str) -> str:
    """Return the normalized host:port of an http(s) URL."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError as error:
        raise ScopeError(f"Invalid URL: {url}") from error
    if parts.scheme not in DEFAULT_PORTS or not host:
        raise ScopeError(f"Not an http(s) URL: {url}")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("URLs must not contain credentials")
    host = f"[{host}]" if ":" in host else host
    return f"{host}:{port or DEFAULT_PORTS[parts.scheme]}"


def is_loopback(host_and_port: str) -> bool:
    host = host_and_port.rsplit(":", 1)[0].strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class ScopedClient:
    """Sends requests to the target and records them in ``log``."""

    trust_env = False  # A proxy from the environment would send traffic out of scope.

    def __init__(
        self,
        target: str,
        authorized_hosts: Sequence[str],
        confirmed_hosts: Sequence[str] = (),
        transport: httpx.BaseTransport | None = None,
    ):
        self.target = target.rstrip("/")
        self.authorized = {host.lower() for host in authorized_hosts}
        self.confirmed = {host.lower() for host in confirmed_hosts}
        self.log: list[Step] = []
        self._check_scope(self.target)
        self._http = httpx.Client(
            transport=transport,
            trust_env=self.trust_env,
            follow_redirects=False,
            timeout=10,
            headers={"User-Agent": f"bolaprobe/{__version__}"},
            # A jar that accepts nothing. Otherwise a session cookie given to A would also
            # travel with the requests of B, and with those that must have no login.
            cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
        )

    def __enter__(self) -> "ScopedClient":
        return self

    def __exit__(self, *_: object) -> None:
        self._http.close()

    def _check_scope(self, url: str) -> None:
        host = host_port(url)
        if host not in self.authorized:
            raise ScopeError(f"{host} is not listed in authorized_hosts")
        if not is_loopback(host) and host not in self.confirmed:
            raise ScopeError(f"{host} is not this computer; confirm it with --confirm-host {host}")

    def _request(self, method: str, url: str, **kwargs: Any) -> Reply:
        self._check_scope(url)
        try:
            response = self._http.request(method, url, **kwargs)
        except (httpx.HTTPError, httpx.InvalidURL) as error:
            raise ProbeError(f"{method} request failed: {type(error).__name__}") from error
        return Reply(response.status_code, response.text, tuple(response.headers.items()))

    def send(
        self, user: User | None, method: str, path: str, body: Any = None, phase: str = "control"
    ) -> Reply:
        """Send a request to the target as ``user``, or anonymously when it is None."""
        if not path.startswith("/"):
            raise ScopeError(f"Path must start with '/': {path}")
        actor = user.name if user else "anonymous"
        sent = "" if body is None else json.dumps(body, ensure_ascii=False)
        headers = {"Authorization": f"Bearer {user.token}"} if user else {}
        try:
            reply = self._request(method, self.target + path, headers=headers, json=body)
        except ProbeError:
            self.log.append(Step(actor, method, path, None, "", phase, sent))
            raise
        self.log.append(
            Step(actor, method, path, reply.status, reply.text, phase, sent, reply.headers)
        )
        return reply

    def fetch(self, url: str) -> str:
        """Download a document, such as the OpenAPI file, from an authorized host."""
        reply = self._request("GET", url)
        if not reply.ok:
            raise ProbeError(f"Could not download {url}: HTTP {reply.status}")
        return reply.text
