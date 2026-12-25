"""A small HTTP client that cannot carry credentials to an undeclared host."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

import requests
from requests.cookies import RequestsCookieJar
from requests.utils import get_environ_proxies

from airaider.authn import scope


if TYPE_CHECKING:
    from http.cookiejar import Cookie


_TIMEOUT = (10, 20)
_MAX_BODY = 2_000_000
_MAX_REDIRECTS = 10
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_USER_AGENT = "Mozilla/5.0 (ai-raider auth helper)"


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


class OriginClient:
    """HTTP limited to ``origins``. Every request and every redirect is checked."""

    def __init__(self, origins: set[str], *, verify_tls: bool = True) -> None:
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
        self.cookies: list[dict[str, Any]] = []
        #: Set as soon as credentials leave, so a lost answer still counts as an attempt.
        self.submitted = False

    def close(self) -> None:
        self._http.close()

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
        if not scope.policy_allows(url):
            raise LeftOriginError(f"the engagement policy does not allow {origin}")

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
                proxies=get_environ_proxies(url),
                allow_redirects=False,
                stream=True,
            ) as response:
                body = bytearray()
                for chunk in response.iter_content(65536):
                    body += chunk
                    if len(body) > _MAX_BODY:
                        break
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
