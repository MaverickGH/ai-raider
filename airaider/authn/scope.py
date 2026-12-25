"""Where credentials may go: the declared origin, and the engagement policy if there is one."""

from __future__ import annotations

import importlib
import ipaddress
from typing import Any
from urllib.parse import urlsplit


#: How the sandbox reaches services on this machine (see ``scan_setup``).
HOST_GATEWAY = "host.docker.internal"

_POLICY_PACKAGE = "airaider.engagement"
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(ValueError):
    """A request would leave the declared origin or the engagement policy."""


def _policy_package() -> Any | None:
    try:
        return importlib.import_module(_POLICY_PACKAGE)
    except ModuleNotFoundError as exc:
        # Only a build without the package means "no policy". A broken one must not.
        if exc.name == _POLICY_PACKAGE:
            return None
        raise


def policy_allows(url: str) -> bool:
    """Whether the active engagement policy lets us contact ``url``."""
    package = _policy_package()
    return package is None or bool(package.is_url_allowed(url))


def activate_policy(path: str) -> None:
    """Load an engagement policy for a command that does not start a scan."""
    package = _policy_package()
    if package is None:
        raise ScopeError("this version has no engagement policies, so --engagement cannot be used")
    package.set_active_policy(package.load_policy(path))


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
