"""Hold requests that this machine itself sends to the engagement policy.

Logins of test identities run here and not in the sandbox, so the egress gateway never
sees them. These checks follow its rules: the URL, every address behind the name, and the
testing window. The caller must connect to one of the addresses returned here; looking the
name up again could give another one.
"""

from __future__ import annotations

import socket
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from airaider.engagement.matching import (
    HOST_GATEWAY_NAME,
    has_port,
    is_never_allowed,
    normalize_host,
    parse_ip,
)
from airaider.engagement.policy import EngagementError


if TYPE_CHECKING:
    from collections.abc import Iterable

    from airaider.engagement.matching import IPAddress
    from airaider.engagement.policy import EngagementPolicy


def _look_up(name: str) -> list[str]:
    try:
        found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(str(item[4][0]) for item in found))


def require_allowed(policy: EngagementPolicy, url: str, *, login: bool = False) -> None:
    """Raise :class:`EngagementError` unless ``url`` may be requested now.

    ``login`` also accepts the policy's ``network.login_hosts``.
    """
    policy.window_closes_at()
    if not (policy.is_url_allowed(url) or (login and policy.is_login_url(url))):
        # Without path and query, which can hold the token of a login link.
        where = "://".join(urlsplit(url)[:2])
        raise EngagementError(f"the engagement policy does not allow {where} or this path on it")


def allowed_addresses(policy: EngagementPolicy, host: str, port: int) -> list[str]:
    """The addresses to connect to for an allowed ``host``; raises when one is closed."""
    target = normalize_host(host)
    addresses = [str(target)] if not isinstance(target, str) else _look_up(host)
    if not addresses:
        raise EngagementError(f"{host} does not resolve")
    own_machine = target == HOST_GATEWAY_NAME
    for text in addresses:
        address = parse_ip(text.partition("%")[0])
        problem = (
            "not an address"
            if address is None
            else ("" if address.is_loopback else "not this machine")
            if own_machine
            else _problem(policy, str(target), address, port)
        )
        if problem:
            raise EngagementError(
                f"the engagement policy does not allow {host} at {text}: {problem}"
            )
    if own_machine:
        # As checked: a NAT64 router would take its form of a loopback address elsewhere.
        return _canonical(addresses)
    _require_not_shared(policy, host, port, set(addresses))
    return addresses


def _problem(policy: EngagementPolicy, name: str, address: IPAddress, port: int) -> str:
    rules = policy.rules
    if is_never_allowed(address):
        return "metadata, local or reserved address"
    if has_port(rules.excluded_ports_for(str(address)), port):
        return "excluded network or port"
    # As in the gateway: a public name must not lead into a private network by surprise.
    # A login host is named on its own, so for that one it is no surprise.
    listed = any(address in rule.network for rule in rules.networks)
    if not address.is_global and not listed and not policy.is_login_host(name):
        return "private address that no scope network lists"
    return ""


def _canonical(addresses: Iterable[str]) -> list[str]:
    """One spelling for each address; IPv6 can hold an IPv4 address."""
    return list(dict.fromkeys(str(parse_ip(a.partition("%")[0]) or a) for a in addresses))


def _require_not_shared(
    policy: EngagementPolicy, host: str, port: int, addresses: set[str]
) -> None:
    if policy.document.network.allow_shared_excluded_ips:
        return
    settled = {*policy.accepted_unresolved, *policy.with_addresses}
    for rule in policy.rules.excluded_hosts:
        name = rule.pattern
        if name.startswith("*.") or name == HOST_GATEWAY_NAME or not has_port(rule.ports, port):
            continue
        closed = _look_up(name)
        if not closed and name not in settled:
            raise EngagementError(
                f"the address of the excluded host {name} is unknown, so {host} could lead to it"
            )
        if set(_canonical(addresses)) & set(_canonical(closed)):
            raise EngagementError(
                f"the engagement policy does not allow {host}: it shares an address with the "
                f"excluded host {name}"
            )


__all__ = ["allowed_addresses", "require_allowed"]
