"""Where credentials may go: the declared origin, and the engagement policy if there is one."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from airaider.engagement import EngagementError, get_active_policy
from airaider.engagement.host_requests import allowed_addresses, require_allowed


#: How the sandbox reaches services on this machine (see ``scan_setup``).
HOST_GATEWAY = "host.docker.internal"

_DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(ValueError):
    """A request would leave the declared origin or the engagement policy."""


def refusal(url: str, *, login: bool = False) -> str:
    """Why the active engagement policy forbids a request to ``url`` now, or "".

    With ``login`` the policy's ``network.login_hosts`` are allowed too.
    """
    policy = get_active_policy()
    if policy is not None:
        try:
            require_allowed(policy, url, login=login)
        except EngagementError as exc:
            return str(exc)
    return ""


def window_refusal() -> str:
    """Why nothing may be sent at this time, or ""."""
    policy = get_active_policy()
    if policy is not None:
        try:
            policy.window_closes_at()
        except EngagementError as exc:
            return str(exc)
    return ""


def pinned_addresses(url: str) -> list[str] | None:
    """The only addresses a request to ``url`` may connect to; ``None`` without a policy."""
    policy = get_active_policy()
    if policy is None:
        return None
    parts = urlsplit(url)
    port = parts.port or _DEFAULT_PORTS[parts.scheme.lower()]
    try:
        return allowed_addresses(policy, parts.hostname or "", port)
    except ValueError as exc:
        raise ScopeError(str(exc)) from None


def undeclared_hosts(hosts: list[str]) -> list[str]:
    """Those of an operator command's hosts that neither the scope nor login_hosts lists."""
    policy = get_active_policy()
    if policy is None:
        return []
    return [
        host
        for host in hosts
        if not (policy.is_url_allowed(url := f"https://{host}/") or policy.is_login_url(url))
    ]


def has_policy() -> bool:
    return get_active_policy() is not None


def parse_origin(url: str) -> str:
    """Normalize ``url`` to ``scheme://host[:port]``."""
    try:
        parts = urlsplit(url.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ScopeError("is not a valid URL") from None
    if parts.scheme not in _DEFAULT_PORTS or not host:
        raise ScopeError("must be a full http:// or https:// URL")
    if "@" in parts.netloc or "\\" in url or any(char.isspace() for char in url.strip()):
        raise ScopeError("must not contain a user name, spaces or backslashes")
    host = host.rstrip(".").lower()
    if ":" in host:
        host = f"[{host}]"
    if port is None or port == _DEFAULT_PORTS[parts.scheme]:
        return f"{parts.scheme}://{host}"
    return f"{parts.scheme}://{host}:{port}"


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").rstrip(".").lower()


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _with_host(origin: str, host: str) -> str:
    parts = urlsplit(origin)
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")


def host_side(origin: str) -> str:
    """The origin as this machine reaches it."""
    return _with_host(origin, "localhost") if host_of(origin) == HOST_GATEWAY else origin


def sandbox_side(origin: str) -> str:
    """The origin as the sandbox reaches it."""
    return _with_host(origin, HOST_GATEWAY) if is_loopback(host_of(origin)) else origin


def is_covered_by(origin: str, targets: list[str]) -> bool:
    """Whether the host of ``origin`` is one of the scan targets or a subdomain of one."""
    host = host_of(sandbox_side(origin))
    allowed = {host_of(sandbox_side(target)) for target in targets}
    return any(host == name or host.endswith(f".{name}") for name in allowed if name)
