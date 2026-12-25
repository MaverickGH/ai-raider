"""Host, network and port matching for engagement policies.

The host process and the egress gateway container both decide scope with this one
file: the gateway image copies it in verbatim (see ``containers/egress-gateway/``).
It must therefore stay importable on its own, with nothing but the standard library
at module scope and no import of the rest of the package.

Rules that hold everywhere:

* An exclusion always beats an inclusion.
* ``example.com`` matches that name only. ``*.example.com`` matches every name below
  it, at any depth, but not ``example.com`` itself.
* Names are compared as lower-case ASCII (IDNA) without the trailing root dot.
* IPv4-mapped IPv6 addresses, and those of the well-known NAT64 prefix ``64:ff9b::/96``,
  are the IPv4 address they carry.
* Loopback names and addresses all mean "the machine running the scan", written
  ``host.docker.internal``, and match only when the policy turns the host gateway on.
* Anything that cannot be parsed is out of scope.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
# Sorted, non-overlapping, non-adjacent inclusive ranges.
Ports = tuple[tuple[int, int], ...]

ALL_PORTS: Ports = ((1, 65535),)
NO_PORTS: Ports = ()

HOST_GATEWAY_NAME = "host.docker.internal"

# Never reachable, whatever the policy says: cloud metadata services, and ranges that
# are not a remote system at all.
NEVER_ALLOWED: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",  # link-local, including 169.254.169.254 and 169.254.170.2
        "100.100.100.200/32",  # Alibaba Cloud metadata
        "168.63.129.16/32",  # Azure host agent
        "192.0.0.192/32",  # Oracle Cloud metadata (classic)
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fe80::/10",
        "fd00:ec2::/32",  # AWS metadata and DNS over IPv6
        # NAT64 with a prefix of the network's own choice. How long that prefix is, and so
        # where the IPv4 address starts, cannot be seen, so it cannot be compared.
        "64:ff9b:1::/48",
        "ff00::/8",
    )
)

# A NAT64 router sends what is addressed to one of these on to the IPv4 address in it.
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_NUMERIC_LABEL_RE = re.compile(r"^(?:[0-9]+|0x[0-9a-f]*)$")


class MatchError(ValueError):
    """A host, network or port could not be understood."""


def merge_ports(*groups: Ports) -> Ports:
    merged: list[tuple[int, int]] = []
    for low, high in sorted(item for group in groups for item in group):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return tuple(merged)


def subtract_ports(ports: Ports, removed: Ports) -> Ports:
    result = list(ports)
    for cut_low, cut_high in removed:
        remaining: list[tuple[int, int]] = []
        for low, high in result:
            if cut_high < low or cut_low > high:
                remaining.append((low, high))
                continue
            if low < cut_low:
                remaining.append((low, cut_low - 1))
            if high > cut_high:
                remaining.append((cut_high + 1, high))
        result = remaining
    return tuple(result)


def has_port(ports: Ports, port: int) -> bool:
    return any(low <= port <= high for low, high in ports)


def parse_ports(items: list[int | str]) -> Ports:
    """Parse ``[443, "8000-8100"]``."""
    parsed: list[tuple[int, int]] = []
    for item in items:
        match = re.fullmatch(r"([1-9][0-9]{0,4})(?:-([1-9][0-9]{0,4}))?", str(item).strip())
        if isinstance(item, bool) or match is None:
            raise MatchError(f"invalid port {item!r}: use a number or a range like '8000-8100'")
        low = int(match[1])
        high = int(match[2] or match[1])
        if not 1 <= low <= high <= 65535:
            raise MatchError(f"invalid port {item!r}: must be within 1-65535, low end first")
        parsed.append((low, high))
    return merge_ports(tuple(parsed))


def _carried(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address that connecting to ``address`` really reaches, if it holds one."""
    if address in _NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address.ipv4_mapped


def parse_ip(value: str) -> IPAddress | None:
    """Return the address ``value`` spells, unwrapping an IPv4 address inside IPv6."""
    try:
        address = ipaddress.ip_address(value.strip().removeprefix("[").removesuffix("]"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        return _carried(address) or address
    return address


def parse_network(value: str) -> IPNetwork:
    try:
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as exc:
        raise MatchError(f"invalid network {value!r}: {exc}") from None
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        carried = _carried(network.network_address)
        if carried is not None:
            return ipaddress.ip_network(f"{carried}/{network.prefixlen - 96}")
    return network


def normalize_name(value: str) -> str:
    """Return a DNS name as lower-case ASCII without the root dot, or raise."""
    name = value.strip()
    if not name.isascii():
        try:
            import idna  # noqa: PLC0415
        except ImportError:
            # The gateway image has none and needs none: names arrive there as ASCII.
            raise MatchError(f"invalid host name {value!r}: not ASCII") from None
        try:
            name = idna.encode(name, uts46=True).decode("ascii")
        except idna.IDNAError as exc:
            raise MatchError(f"invalid host name {value!r}: {exc}") from None
    name = name.lower().removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or not all(_LABEL_RE.match(label) for label in labels):
        raise MatchError(f"invalid host name {value!r}")
    if _NUMERIC_LABEL_RE.match(labels[-1]):
        # URL parsers read "127.1" and "0x7f000001" as IPv4 addresses.
        raise MatchError(f"invalid host name {value!r}: ends in a number but is not an IP address")
    return name


def normalize_host(value: str) -> IPAddress | str:
    """Return the canonical form of a host: an address, or an ASCII name."""
    address = parse_ip(value)
    if address is not None:
        # 0.0.0.0 reaches the local machine too, and the CLI treats it as localhost.
        if address.is_loopback or address.is_unspecified:
            return HOST_GATEWAY_NAME
        return address
    name = normalize_name(value)
    if name == "localhost" or name.endswith(".localhost"):
        return HOST_GATEWAY_NAME
    return name


def normalize_pattern(value: str) -> str:
    """Return a host name pattern in canonical form: a name, or ``*.`` and a name."""
    text = value.strip()
    if text.startswith("*."):
        return f"*.{normalize_name(text[2:])}"
    if "*" in text:
        raise MatchError(f"invalid host pattern {value!r}: '*' is only allowed as a leading '*.'")
    host = normalize_host(text)
    if not isinstance(host, str):
        raise MatchError(f"{value!r} is an IP address, not a host name")
    return host


def pattern_matches(pattern: str, name: str) -> bool:
    if pattern.startswith("*."):
        return name.endswith(pattern[1:])
    return name == pattern


def is_never_allowed(address: IPAddress) -> bool:
    return any(address in network for network in NEVER_ALLOWED)


@dataclass(frozen=True)
class HostRule:
    pattern: str
    ports: Ports = ALL_PORTS


@dataclass(frozen=True)
class NetworkRule:
    network: IPNetwork
    ports: Ports = ALL_PORTS


@dataclass(frozen=True)
class ScopeRules:
    """The compiled network half of an engagement policy."""

    hosts: tuple[HostRule, ...] = ()
    networks: tuple[NetworkRule, ...] = ()
    excluded_hosts: tuple[HostRule, ...] = ()
    excluded_networks: tuple[NetworkRule, ...] = ()
    excluded_ports: Ports = NO_PORTS
    allow_host_gateway: bool = False

    def allowed_ports(self, host: str) -> Ports:
        """Return the ports in scope on ``host``, with exclusions already removed.

        No DNS lookup happens: a name is matched as a name and an address as an
        address. An empty result means the host is out of scope.
        """
        try:
            target = normalize_host(host)
        except MatchError:
            return NO_PORTS
        if isinstance(target, str):
            if target == HOST_GATEWAY_NAME and not self.allow_host_gateway:
                return NO_PORTS
            allowed = self._name_ports(self.hosts, target)
        else:
            if is_never_allowed(target):
                return NO_PORTS
            allowed = self._address_ports(self.networks, target)
        return subtract_ports(allowed, self.excluded_ports_for(host))

    def excluded_ports_for(self, host: str) -> Ports:
        """Return the ports explicitly excluded on ``host``."""
        try:
            target = normalize_host(host)
        except MatchError:
            return self.excluded_ports
        if isinstance(target, str):
            return merge_ports(self.excluded_ports, self._name_ports(self.excluded_hosts, target))
        return merge_ports(self.excluded_ports, self._address_ports(self.excluded_networks, target))

    @staticmethod
    def _name_ports(rules: tuple[HostRule, ...], name: str) -> Ports:
        return merge_ports(*(r.ports for r in rules if pattern_matches(r.pattern, name)))

    @staticmethod
    def _address_ports(rules: tuple[NetworkRule, ...], address: IPAddress) -> Ports:
        return merge_ports(*(r.ports for r in rules if address in r.network))

    def to_dict(self) -> dict[str, Any]:
        return {
            "hosts": [[r.pattern, r.ports] for r in self.hosts],
            "networks": [[str(r.network), r.ports] for r in self.networks],
            "excluded_hosts": [[r.pattern, r.ports] for r in self.excluded_hosts],
            "excluded_networks": [[str(r.network), r.ports] for r in self.excluded_networks],
            "excluded_ports": self.excluded_ports,
            "allow_host_gateway": self.allow_host_gateway,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScopeRules:
        def ports(raw: Any) -> Ports:
            return tuple((int(low), int(high)) for low, high in raw)

        def hosts(key: str) -> tuple[HostRule, ...]:
            return tuple(HostRule(str(p), ports(raw)) for p, raw in data[key])

        def networks(key: str) -> tuple[NetworkRule, ...]:
            return tuple(NetworkRule(ipaddress.ip_network(n), ports(raw)) for n, raw in data[key])

        return cls(
            hosts=hosts("hosts"),
            networks=networks("networks"),
            excluded_hosts=hosts("excluded_hosts"),
            excluded_networks=networks("excluded_networks"),
            excluded_ports=ports(data["excluded_ports"]),
            allow_host_gateway=bool(data["allow_host_gateway"]),
        )
