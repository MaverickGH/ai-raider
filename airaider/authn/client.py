"""A small HTTP client that cannot carry credentials to an undeclared host."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

import requests
from requests.adapters import HTTPAdapter
from requests.cookies import RequestsCookieJar
from requests.utils import get_environ_proxies
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util.connection import create_connection

from airaider.authn import scope


if TYPE_CHECKING:
    import socket
    from collections.abc import Callable
    from http.cookiejar import Cookie


_TIMEOUT = (10, 20)
_MAX_BODY = 2_000_000
_MAX_REDIRECTS = 10
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_USER_AGENT = "Mozilla/5.0 (ai-raider auth helper)"
#: Wait after "429 Too Many Requests" without a usable Retry-After, and the longest wait
#: a server can ask for: the target controls the header and must not stop the scan.
_DEFAULT_RETRY_AFTER = 30.0
_MAX_RETRY_AFTER = 300.0


class RequestFailedError(RuntimeError):
    """The server could not be reached or did not answer properly."""


class LeftOriginError(RuntimeError):
    """The server pointed to a host that must not receive credentials."""


@dataclass
class Session:
    """What a login produced. Holds secrets: never log or print it."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    #: ``localStorage`` in the storage-state format of Playwright.
    storage: list[dict[str, Any]] = field(default_factory=list)
    expires_at: float | None = None

    def __repr__(self) -> str:
        return f"Session(headers={len(self.headers)}, cookies={len(self.cookies)})"


@dataclass(frozen=True)
class Page:
    url: str
    status: int
    text: str
    location: str = ""

    def __repr__(self) -> str:
        return f"Page(status={self.status})"


def domain_matches(host: str, domain: str) -> bool:
    domain = domain.lstrip(".").lower()
    return host == domain or host.endswith(f".{domain}")


def cookies_for(cookies: list[dict[str, Any]], url: str) -> dict[str, str]:
    """Cookies a browser would send to ``url``."""
    parts = urlsplit(url)
    host, path = scope.host_of(url), parts.path or "/"
    chosen: dict[str, str] = {}
    for cookie in cookies:
        cookie_path = str(cookie.get("path") or "/")
        if (
            domain_matches(host, str(cookie["domain"]))
            and (path == cookie_path or path.startswith(cookie_path.rstrip("/") + "/"))
            and (parts.scheme == "https" or scope.is_loopback(host) or not cookie.get("secure"))
            and not (0 < float(cookie.get("expires") or -1) < time.time())
        ):
            chosen[str(cookie["name"])] = str(cookie["value"])
    return chosen


def retry_after(value: str | None) -> float:
    """Seconds to wait after a 429, from a ``Retry-After`` header in either format."""
    text = (value or "").strip()
    try:
        if text.isascii() and text.isdigit():
            seconds = float(text)
        else:
            moment = parsedate_to_datetime(text)
            moment = moment.replace(tzinfo=moment.tzinfo or UTC)
            seconds = (moment - datetime.now(UTC)).total_seconds()
    except (ValueError, TypeError, OverflowError):
        seconds = _DEFAULT_RETRY_AFTER
    return min(max(seconds, 1.0), _MAX_RETRY_AFTER)


def _proxies(url: str) -> dict[str, str]:
    """Proxies of the environment, but never for this machine.

    ``http_proxy`` without ``no_proxy`` would send the password of a local application to
    the proxy, which could not even reach it.
    """
    return {} if scope.is_loopback(scope.host_of(url)) else get_environ_proxies(url)


def _as_dict(cookie: Cookie, host: str) -> dict[str, Any]:
    domain = cookie.domain if cookie.domain_specified else host
    return {
        "name": cookie.name,
        "value": cookie.value or "",
        "domain": domain,
        "path": cookie.path or "/",
        "expires": float(cookie.expires) if cookie.expires else -1,
        "secure": bool(cookie.secure),
        "httpOnly": cookie.has_nonstandard_attr("HttpOnly"),
        "sameSite": "Lax",
    }


def merge_cookies(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged = {(c["name"], c["domain"], c["path"]): c for c in old}
    merged.update({(c["name"], c["domain"], c["path"]): c for c in new})
    return list(merged.values())


class _PinnedAdapter(HTTPAdapter):
    """Connects to addresses that were checked, instead of looking the name up again."""

    def __init__(self) -> None:
        self.addresses: list[str] = []
        super().__init__()

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, **kwargs)
        adapter = self

        def connect(connection: HTTPConnection) -> socket.socket:
            problem: OSError = OSError("no address was allowed")
            for address in adapter.addresses:
                try:
                    return create_connection(
                        (address, connection.port),
                        connection.timeout,
                        source_address=connection.source_address,
                        socket_options=connection.socket_options,
                    )
                except OSError as exc:
                    problem = exc
            raise problem

        class Plain(HTTPConnection):
            _new_conn = connect

        class Tls(HTTPSConnection):
            _new_conn = connect

        class PlainPool(HTTPConnectionPool):
            ConnectionCls = Plain

        class TlsPool(HTTPSConnectionPool):
            ConnectionCls = Tls

        self.poolmanager.pool_classes_by_scheme = {"http": PlainPool, "https": TlsPool}


class OriginClient:
    """HTTP limited to ``origins``. Every request and every redirect is checked."""

    def __init__(
        self,
        origins: set[str],
        *,
        verify_tls: bool = True,
        on_credentials: Callable[[], None] | None = None,
    ) -> None:
        self._origins = origins
        self._http = requests.Session()
        # No .netrc: it would add credentials the operator did not declare for this run.
        self._http.trust_env = False
        self._http.headers["User-Agent"] = _USER_AGENT
        self._verify: bool | str = verify_tls
        if verify_tls:
            self._verify = (
                os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE") or True
            )
        self._pinned: _PinnedAdapter | None = None
        if scope.has_policy():
            self._pinned = _PinnedAdapter()
            for scheme in ("http://", "https://"):
                self._http.mount(scheme, self._pinned)
        self.cookies: list[dict[str, Any]] = []
        self._on_credentials = on_credentials
        #: Seconds the server asked to wait with its last 429, else 0.
        self.wait = 0.0

    def close(self) -> None:
        self._http.close()

    def credentials_leave(self) -> None:
        """To be called right before credentials are sent.

        The attempt counts from here on, so a lost answer, an error of the server or a
        failed second step cannot hide it.
        """
        if self._on_credentials is not None:
            callback, self._on_credentials = self._on_credentials, None
            callback()

    def _check(self, url: str) -> None:
        try:
            origin = scope.parse_origin(url)
        except scope.ScopeError:
            raise LeftOriginError("the server pointed to an invalid URL") from None
        if origin not in self._origins:
            raise LeftOriginError(
                f"the server pointed to {origin}, which is not a declared origin; "
                "nothing was sent there"
            )
        # Login hosts count here: the origins themselves were checked when they were declared.
        if problem := scope.refusal(url, login=True):
            raise LeftOriginError(f"{problem}; nothing was sent there")
        if self._pinned is not None:
            try:
                self._pinned.addresses = scope.pinned_addresses(url) or []
            except scope.ScopeError as exc:
                raise LeftOriginError(f"{exc}; nothing was sent there") from None

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Page:
        """Send one request without following redirects."""
        self._check(url)
        all_headers = dict(headers or {})
        if cookies := cookies_for(self.cookies, url):
            all_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        self._http.cookies = RequestsCookieJar()
        try:
            with self._http.request(
                method,
                url,
                headers=all_headers,
                data=data,
                json=json_body,
                timeout=_TIMEOUT,
                verify=self._verify,
                # A proxy would look the name up itself, so under a policy there is none.
                proxies={} if self._pinned is not None else _proxies(url),
                allow_redirects=False,
                stream=True,
            ) as response:
                body = bytearray()
                for chunk in response.iter_content(65536):
                    body += chunk
                    if len(body) > _MAX_BODY:
                        break
                if response.status_code == 429:
                    self.wait = retry_after(response.headers.get("Retry-After"))
                host = scope.host_of(url)
                self.cookies = merge_cookies(
                    self.cookies, [_as_dict(cookie, host) for cookie in response.cookies]
                )
                return Page(
                    url=url,
                    status=response.status_code,
                    text=bytes(body[:_MAX_BODY]).decode(response.encoding or "utf-8", "replace"),
                    location=response.headers.get("Location", ""),
                )
        except (requests.RequestException, LookupError, ValueError, OSError) as exc:
            # The text of the exception can quote the URL and its query.
            raise RequestFailedError(f"no usable answer ({type(exc).__name__})") from None

    def follow(self, page: Page) -> Page:
        """Follow redirects with GET, inside the declared origins only."""
        for _ in range(_MAX_REDIRECTS):
            if page.status not in _REDIRECTS or not page.location:
                return page
            page = self.request("GET", urljoin(page.url, page.location))
        raise RequestFailedError("too many redirects")
