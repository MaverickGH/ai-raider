# ruff: noqa: INP001 - runs as a script inside its own image
"""Egress gateway: the only way out of an engagement-scoped sandbox.

Runs in its own container with one leg on the sandbox's internal network and one on an
uplink network. The sandbox cannot change anything here: it only sees this container
as a router and a DNS server. Three jobs:

* **Firewall.** nftables forwards nothing by default. Policy networks are allowed as
  written; host names are allowed as the addresses they resolve to *here*.
* **DNS.** Answers in-scope names only. An answer opens the firewall for exactly the
  addresses it returns, after they pass the same checks, so a name that resolves (or
  is rebound) to a metadata, internal or excluded address leads nowhere.
* **Exclusions.** Every address an excluded name was ever seen at stays closed until the
  end of the run. A name that cannot be looked up at the start stops the scan.
* **Caido relay.** Passes the host's connection through to the proxy in the sandbox,
  which has no published ports of its own. Other containers on the uplink network cannot
  use it: Docker hands over the host's connections from the bridge's own address.

When this process ends the container ends, and the sandbox has no route left. A firewall
update that fails ends it too. The end of the testing window is also a firewall rule, so
it holds while this process is busy or paused. Events are JSON lines on stdout; the host
stores them with the run.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

# matching.py is airaider/engagement/matching.py, copied next to this file by the build.
from matching import (
    ALL_PORTS,
    HOST_GATEWAY_NAME,
    NEVER_ALLOWED,
    IPNetwork,
    MatchError,
    NetworkRule,
    Ports,
    ScopeRules,
    is_never_allowed,
    merge_ports,
    normalize_name,
    subtract_ports,
)


if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping


CONFIG_VERSION = 5
UPSTREAM_DNS = ("127.0.0.11", 53)  # Docker's embedded resolver on the uplink network
DNS_TIMEOUT_S = 4.0
EXCLUDED_LOOKUP_TRIES = 3
NFT_TIMEOUT_S = 10
MAX_ANSWER_TTL_S = 60
REFRESH_S = 60
REPORT_S = 5
# How long an address stays open after its name stopped resolving to it. Long scans
# keep using an address they looked up once, and CDNs rotate their answers. This is for
# in-scope names only: the addresses of excluded names never lapse.
PIN_GRACE_S = 600
# Unlike the wall clock, this one cannot be set back, and it counts time spent asleep.
STEADY_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)

TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB = 1, 28, 65, 64
# NS, CNAME, SOA, MX, TXT, SRV, CAA: passed through unchanged for in-scope names. They
# are data for the tester; none of them opens the firewall.
PASS_THROUGH_TYPES = frozenset({2, 5, 6, 15, 16, 33, 257})
RCODE_OK, RCODE_SERVFAIL, RCODE_REFUSED = 0, 2, 5
OWN_NETWORK = "inside a Docker network of this scan"


def log(event: str, **details: Any) -> None:
    print(json.dumps({"ts": round(time.time(), 3), "event": event, **details}), flush=True)  # noqa: T201


# --------------------------------------------------------------------------- DNS wire


class DnsError(ValueError):
    """A DNS message could not be parsed, or it reports a failure."""

    def __init__(self, message: str, rcode: int = RCODE_SERVFAIL) -> None:
        super().__init__(message)
        self.rcode = rcode


class FirewallError(RuntimeError):
    """nftables did not take a ruleset. The previous one is still in force."""


class UnreachableTargetError(RuntimeError):
    """An in-scope name leads into a network that this scan itself uses."""


class UnresolvedExclusionError(RuntimeError):
    """The addresses of an excluded host are unknown, so they cannot be closed."""


def read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end: int | None = None
    for _ in range(128):
        if offset >= len(packet):
            raise DnsError("truncated name")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DnsError("truncated pointer")
            end = end if end is not None else offset + 2
            offset = ((length & 0x3F) << 8) | packet[offset + 1]
            continue
        offset += 1
        if length == 0:
            return ".".join(labels), end if end is not None else offset
        labels.append(packet[offset : offset + length].decode("latin-1"))
        offset += length
    raise DnsError("name too long")


def parse_question(packet: bytes) -> tuple[str, int, int]:
    """Return the name, type and end offset of the only question."""
    if len(packet) < 12:
        raise DnsError("short packet")
    flags, questions = struct.unpack("!HH", packet[2:6])
    if flags & 0xF800 or questions != 1:
        raise DnsError("not a plain query with one question")
    name, offset = read_name(packet, 12)
    if offset + 4 > len(packet):
        raise DnsError("truncated question")
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    if qclass != 1:
        raise DnsError("not an internet-class query")
    return name, qtype, offset + 4


def build_response(
    query: bytes, question_end: int, rcode: int, addresses: list[tuple[str, int]] | None = None
) -> bytes:
    answers = addresses or []
    flags = 0x8080 | (struct.unpack("!H", query[2:4])[0] & 0x0100) | rcode
    head = query[:2] + struct.pack("!HHHHH", flags, 1, len(answers), 0, 0)
    body = b"".join(
        struct.pack("!HHHIH", 0xC00C, TYPE_A, 1, ttl, 4) + socket.inet_aton(address)
        for address, ttl in answers
    )
    return head + query[12:question_end] + body


def build_query(name: str, qtype: int = TYPE_A) -> bytes:
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split("."))
    header = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    return header + labels + b"\0" + struct.pack("!HH", qtype, 1)


def parse_records(packet: bytes) -> list[tuple[int, int, bytes]]:
    """Return the (type, ttl, data) of every record in the answer section."""
    if len(packet) < 12:
        raise DnsError("short packet")
    questions, answers = struct.unpack("!HH", packet[4:8])
    offset = 12
    for _ in range(questions):
        offset = read_name(packet, offset)[1] + 4
    found: list[tuple[int, int, bytes]] = []
    for _ in range(answers):
        offset = read_name(packet, offset)[1]
        if offset + 10 > len(packet):
            raise DnsError("truncated record")
        rtype, rclass, ttl, length = struct.unpack("!HHIH", packet[offset : offset + 10])
        data = packet[offset + 10 : offset + 10 + length]
        offset += 10 + length
        if rclass == 1 and len(data) == length:
            found.append((rtype, ttl, data))
    return found


def parse_addresses(packet: bytes) -> list[tuple[str, int]]:
    """Return the (address, ttl) pairs of every A record in the answer section."""
    return [
        (socket.inet_ntoa(data), ttl)
        for rtype, ttl, data in parse_records(packet)
        if rtype == TYPE_A and len(data) == 4
    ]


def _receive_exactly(connection: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise DnsError("upstream closed the connection")
        data += chunk
    return data


def ask_upstream(query: bytes, *, tcp: bool = False) -> bytes:
    """Send ``query`` to the resolver; retries over TCP by itself only when asked to."""
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as connection:
        connection.settimeout(DNS_TIMEOUT_S)
        connection.connect(UPSTREAM_DNS)
        if tcp:
            connection.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", _receive_exactly(connection, 2))[0]
            answer = _receive_exactly(connection, size)
        else:
            connection.send(query)
            answer = connection.recv(65535)
    if len(answer) < 12 or answer[:2] != query[:2]:
        raise DnsError("mismatched upstream answer")
    return answer


def query_upstream(name: str, qtype: int) -> bytes:
    """Return the resolver's answer; a failure such as "no such name" raises."""
    query = build_query(name, qtype)
    answer = ask_upstream(query)
    if struct.unpack("!H", answer[2:4])[0] & 0x0200:  # truncated
        answer = ask_upstream(query, tcp=True)
    if rcode := answer[3] & 0x0F:
        reason = {2: "the DNS server failed", 3: "no such name"}.get(rcode, f"DNS error {rcode}")
        raise DnsError(reason, rcode)
    return answer


def lookup(name: str) -> list[tuple[str, int]]:
    return parse_addresses(query_upstream(name, TYPE_A))


def has_ipv6(name: str) -> bool:
    return any(kind == TYPE_AAAA for kind, _, _ in parse_records(query_upstream(name, TYPE_AAAA)))


def lookup_excluded(name: str) -> list[str]:
    """Return the IPv4 addresses to close for an excluded name.

    Empty means the name has IPv6 addresses only, and no IPv6 leaves this gateway. A
    name without any real address raises: "nothing to close" cannot be told from "the
    lookup did not work". That includes 0.0.0.0 and the like, which filtering resolvers
    answer for names they block.
    """
    found = [address for address, _ in lookup(name)]
    usable = [a for a in found if not is_never_allowed(ipaddress.ip_address(a))]
    if usable:
        return usable
    if found:
        raise DnsError(f"resolves only to {', '.join(found)}")
    if has_ipv6(name):
        return []
    raise DnsError("has no address")


# --------------------------------------------------------------------------- nftables


def _port_match(ports: Ports) -> str:
    items = ", ".join(str(low) if low == high else f"{low}-{high}" for low, high in ports)
    return f"meta l4proto {{ tcp, udp }} th dport {{ {items} }}"


def _deny_rules(where: str, ports: Ports) -> list[str]:
    if not ports:
        return []
    # A full exclusion covers every protocol, not only the ones that have ports.
    match = where if ports == ALL_PORTS else f"{where} {_port_match(ports)}"
    return [f"{match} goto deny".strip()]


def _allow_rules(where: str, ports: Ports) -> list[str]:
    if not ports:
        return []
    return [
        f"{where} {_port_match(ports)} goto accept_new",
        f"{where} icmp type echo-request goto accept_new",
    ]


def render_base(
    *,
    sandbox_if: str,
    sandbox_subnet: str,
    uplink_if: str,
    relay_port: int,
    host_addresses: list[str],
    never: list[str],
    rate: float | None,
    deadline: float | None = None,
) -> str:
    # Wall-clock seconds. First in the chain, so it also ends open connections.
    curfew = f"meta time >= {int(deadline)} counter name denied drop" if deadline else ""
    throttle = ""
    if rate:
        per_minute = max(1, round(rate * 60))
        burst = max(1, round(rate))
        throttle = (
            f"limit rate over {per_minute}/minute burst {burst} packets counter name throttled drop"
        )
    return f"""
table inet airaider {{
  counter denied {{ }}
  counter throttled {{ }}
  set denied_to {{
    type ipv4_addr . inet_proto . inet_service
    size 4096
    flags dynamic,timeout
    timeout 1h
  }}
  chain deny {{
    meta l4proto {{ tcp, udp }} update @denied_to {{ ip daddr . meta l4proto . th dport }}
    counter name denied drop
  }}
  chain accept_new {{
    {throttle}
    accept
  }}
  chain never {{
    ip daddr {{ {", ".join(never)} }} goto deny
  }}
  chain excluded {{ }}
  chain allowed {{ }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    {curfew}
    meta nfproto ipv6 counter name denied drop
    iifname "{sandbox_if}" ip saddr != {sandbox_subnet} counter name denied drop
    iifname "{sandbox_if}" jump never
    iifname "{sandbox_if}" jump excluded
    ct state established,related accept
    iifname "{sandbox_if}" oifname "{uplink_if}" ct state new jump allowed
    iifname "{sandbox_if}" goto deny
  }}
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname "{sandbox_if}" ip saddr {sandbox_subnet} meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname "{uplink_if}" ip saddr {{ {", ".join(host_addresses)} }} tcp dport {relay_port} accept
  }}
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    ct state established,related accept
    meta l4proto {{ tcp, udp }} th dport 53 accept
    oifname "{sandbox_if}" ip daddr {sandbox_subnet} tcp dport {relay_port} accept
  }}
}}
table ip airaider_nat {{
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {sandbox_subnet} oifname "{uplink_if}" masquerade
  }}
}}
"""


def render_scope(rules: ScopeRules, allowed: dict[str, Ports], excluded: dict[str, Ports]) -> str:
    """Render the two chains that follow the policy and the current DNS answers."""
    deny: list[str] = _deny_rules("", rules.excluded_ports)
    for rule in rules.excluded_networks:
        if rule.network.version == 4:
            deny += _deny_rules(f"ip daddr {rule.network}", rule.ports)
    for address, ports in sorted(excluded.items()):
        deny += _deny_rules(f"ip daddr {address}", ports)
    allow: list[str] = []
    for rule in rules.networks:
        if rule.network.version == 4:
            allow += _allow_rules(f"ip daddr {rule.network}", rule.ports)
    for address, ports in sorted(allowed.items()):
        allow += _allow_rules(f"ip daddr {address}", ports)
    lines = ["flush chain inet airaider excluded", "flush chain inet airaider allowed"]
    lines += [f"add rule inet airaider excluded {rule}" for rule in deny]
    lines += [f"add rule inet airaider allowed {rule}" for rule in allow]
    return "\n".join(lines) + "\n"


def load_nft(ruleset: str) -> None:
    """Load a ruleset. nft applies all of it or nothing."""
    try:
        done = subprocess.run(
            ["/usr/sbin/nft", "-f", "-"],
            input=ruleset,
            text=True,
            capture_output=True,
            check=False,
            timeout=NFT_TIMEOUT_S,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise FirewallError(f"nft did not run: {exc}") from exc
    if done.returncode:
        raise FirewallError(f"nft rejected the ruleset: {done.stderr.strip()}")


def read_nft(*what: str) -> list[dict[str, Any]]:
    done = subprocess.run(  # noqa: S603
        ["/usr/sbin/nft", "-j", *what],
        text=True,
        capture_output=True,
        check=True,
        timeout=NFT_TIMEOUT_S,
    )
    items: list[dict[str, Any]] = json.loads(done.stdout)["nftables"]
    return items


# ------------------------------------------------------------------------------ scope


@dataclass
class ScopeState:
    """Which addresses the policy's names currently stand for."""

    rules: ScopeRules
    allow_shared_excluded_ips: bool = False
    # Addresses that belong to this machine or to the gateway's own networks.
    blocked: frozenset[str] = frozenset()
    # The networks made for this scan. A target that has an address in them is unreachable.
    own_networks: tuple[IPNetwork, ...] = ()
    host_gateway: str | None = None
    # name -> address -> time it lapses (monotonic seconds)
    pins: dict[str, dict[str, float]] = field(default_factory=dict)
    # name -> every address it was seen at. Only ever grows.
    excluded_pins: dict[str, set[str]] = field(default_factory=dict)

    def excluded_addresses(self) -> dict[str, Ports]:
        """Addresses closed because an excluded host name lives there."""
        if self.allow_shared_excluded_ips:
            return {}
        return _ports_by_address(self.excluded_pins, self.rules.excluded_ports_for)

    def allowed_addresses(self) -> dict[str, Ports]:
        return _ports_by_address(self.pins, self.rules.allowed_ports)

    def names_to_close(self) -> list[str]:
        """The excluded names whose addresses have to be found and closed."""
        if self.allow_shared_excluded_ips:
            return []
        patterns = dict.fromkeys(rule.pattern for rule in self.rules.excluded_hosts)
        # A wildcard cannot be enumerated; main() handles the host gateway.
        return [p for p in patterns if not p.startswith("*.") and p != HOST_GATEWAY_NAME]

    def refuse_address(  # noqa: PLR0911 - one return per reason
        self, name: str, address: str
    ) -> str | None:
        """Say why ``name`` may not lead to ``address``, or ``None`` when it may."""
        parsed = ipaddress.ip_address(address)
        if name == HOST_GATEWAY_NAME:
            return None if address == self.host_gateway else "not the host gateway"
        if is_never_allowed(parsed) or address in self.blocked:
            return "metadata, local or gateway address"
        if any(parsed in network for network in self.own_networks):
            return OWN_NETWORK
        if not parsed.is_global and not any(parsed in rule.network for rule in self.rules.networks):
            return "private address that no scope network lists"
        ports = subtract_ports(
            self.rules.allowed_ports(name), self.rules.excluded_ports_for(address)
        )
        if not ports:
            return "excluded network"
        if not subtract_ports(ports, self.excluded_addresses().get(address, ())):
            return "address shared with an excluded host"
        return None

    def pin(self, name: str, addresses: list[str], now: float) -> bool:
        """Open ``addresses`` for ``name``. Returns whether the firewall must change."""
        if not addresses:
            return False
        known = self.pins.setdefault(name, {})
        changed = any(address not in known for address in addresses)
        known.update(dict.fromkeys(addresses, now + PIN_GRACE_S))
        return changed

    def close_excluded(self, name: str, addresses: list[str]) -> list[str]:
        """Close ``addresses`` for the rest of the run. Returns the ones that are new."""
        known = self.excluded_pins.setdefault(name, set())
        new = [address for address in addresses if address not in known]
        known.update(new)
        return new

    def expire(self, now: float) -> bool:
        """Drop lapsed addresses of in-scope names. Returns whether there were any."""
        changed = False
        for name in list(self.pins):
            live = {a: until for a, until in self.pins[name].items() if until > now}
            changed |= len(live) != len(self.pins[name])
            if live:
                self.pins[name] = live
            else:
                del self.pins[name]
        return changed


def _ports_by_address(
    pins: Mapping[str, Iterable[str]], ports_of: Callable[[str], Ports]
) -> dict[str, Ports]:
    found: dict[str, Ports] = {}
    for name, addresses in pins.items():
        ports = ports_of(name)
        for address in addresses:
            found[address] = merge_ports(found.get(address, ()), ports)
    return found


# ---------------------------------------------------------------------------- service


class Gateway:
    def __init__(self, config: dict[str, Any], state: ScopeState) -> None:
        self.config = config
        self.state = state
        self.seen_denied: set[tuple[str, str, int]] = set()
        self.refused_names: set[str] = set()
        self.refused_addresses: set[tuple[str, str]] = set()
        self.unresolved: set[str] = set()
        self.stop = asyncio.Event()
        self.started = time.clock_gettime(STEADY_CLOCK)
        self.failure: FirewallError | None = None

    def apply_scope(self) -> None:
        """Load the current scope. A failure ends the gateway, whoever the caller is.

        Going on would leave an older ruleset in force, which may lack an exclusion.
        """
        try:
            load_nft(
                render_scope(
                    self.state.rules,
                    self.state.allowed_addresses(),
                    self.state.excluded_addresses(),
                )
            )
        except FirewallError as exc:
            self.failure = exc
            self.stop.set()
            raise

    async def answer(  # noqa: PLR0911
        self, query: bytes, *, tcp: bool
    ) -> bytes | None:
        try:
            raw_name, qtype, end = parse_question(query)
        except DnsError:
            return None
        try:
            name = normalize_name(raw_name)
        except MatchError:
            return build_response(query, end, RCODE_REFUSED)
        if not self.state.rules.allowed_ports(name):
            if name not in self.refused_names and len(self.refused_names) < 10000:
                self.refused_names.add(name)
                log("dns_refused", name=name, reason="not in scope")
            return build_response(query, end, RCODE_REFUSED)
        if self.failure is not None:
            # Shutting down. A noted address may never have reached the firewall.
            return build_response(query, end, RCODE_SERVFAIL)
        try:
            if qtype == TYPE_A:
                return build_response(query, end, RCODE_OK, await self.resolve(name))
            if qtype in (TYPE_AAAA, TYPE_HTTPS, TYPE_SVCB):
                # No IPv6 leaves this gateway, and HTTPS records carry address hints.
                return build_response(query, end, RCODE_OK)
            if qtype in PASS_THROUGH_TYPES:
                return await asyncio.to_thread(ask_upstream, query, tcp=tcp)
        except DnsError as exc:
            return build_response(query, end, exc.rcode)
        except (OSError, FirewallError):
            return build_response(query, end, RCODE_SERVFAIL)
        return build_response(query, end, RCODE_REFUSED)

    async def resolve(self, name: str) -> list[tuple[str, int]]:
        """Resolve an in-scope name and open the firewall for the addresses that pass."""
        if name == HOST_GATEWAY_NAME:
            found = [(self.state.host_gateway, MAX_ANSWER_TTL_S)] if self.state.host_gateway else []
        else:
            found = await asyncio.to_thread(lookup, name)
        usable: list[tuple[str, int]] = []
        for address, ttl in found:
            reason = self.state.refuse_address(name, address)
            if reason is None:
                usable.append((address, min(ttl, MAX_ANSWER_TTL_S)))
            elif (name, address) not in self.refused_addresses and (
                len(self.refused_addresses) < 10000
            ):
                self.refused_addresses.add((name, address))
                log("address_refused", name=name, address=address, reason=reason)
        addresses = [address for address, _ in usable]
        new = [a for a in addresses if a not in self.state.pins.get(name, {})]
        if self.state.pin(name, addresses, time.monotonic()):
            self.apply_scope()
            log("address_opened", name=name, addresses=new)
        return usable

    async def close_exclusions(self, *, tries: int = 1) -> tuple[bool, list[str]]:
        """Look up the excluded names and close their addresses.

        Returns whether the firewall must change, and which names did not resolve. What
        was closed before stays closed whatever the lookups say.
        """
        names = self.state.names_to_close()
        results = await asyncio.gather(*(self._find_excluded(name, tries) for name in names))
        changed = False
        missing: list[str] = []
        for name, found in zip(names, results, strict=True):
            if isinstance(found, str):
                missing.append(name)
                if name not in self.unresolved:
                    self.unresolved.add(name)
                    known = sorted(self.state.excluded_pins.get(name, ()))
                    log("excluded_host_unresolved", name=name, error=found, still_closed=known)
                continue
            if name in self.unresolved:
                self.unresolved.discard(name)
                log("excluded_host_resolves_again", name=name)
            if new := self.state.close_excluded(name, found):
                changed = True
                log("excluded_address", name=name, addresses=new)
            elif not found and tries > 1:
                log("excluded_host_ipv6_only", name=name)
        return changed, missing

    async def _find_excluded(self, name: str, tries: int) -> list[str] | str:
        """Return the name's addresses, or why there are none."""
        reason = ""
        for attempt in range(tries):
            if attempt:
                await asyncio.sleep(1)
            try:
                return await asyncio.to_thread(lookup_excluded, name)
            except (OSError, DnsError) as exc:
                reason = str(exc) or type(exc).__name__
        return reason

    async def close_exclusions_or_stop(self) -> None:
        """The check at the start: every exclusion must be enforceable or accepted."""
        _, missing = await self.close_exclusions(tries=EXCLUDED_LOOKUP_TRIES)
        accepted = set(self.config.get("may_not_resolve", ()))
        blocking = [name for name in missing if name not in accepted]
        if blocking:
            raise UnresolvedExclusionError(
                f"excluded hosts without a known address: {', '.join(blocking)}. Their "
                "addresses cannot be closed while they are unknown. Check the names, or in "
                "exclusions.hosts give each one its 'addresses' or 'accept_unresolved: true'"
            )

    async def check_targets(self) -> None:
        """The check at the start: no exact scope name may lead into our own networks.

        It would look like a dead host. Names that do not resolve are not an error here.
        """
        names = [
            rule.pattern
            for rule in self.state.rules.hosts
            if not rule.pattern.startswith("*.") and rule.pattern != HOST_GATEWAY_NAME
        ]
        found = await asyncio.gather(
            *(asyncio.to_thread(lookup, name) for name in names), return_exceptions=True
        )
        for name, answer in zip(names, found, strict=True):
            for address, _ in answer if isinstance(answer, list) else ():
                if self.state.refuse_address(name, address) == OWN_NETWORK:
                    raise UnreachableTargetError(
                        f"{name} resolves to {address}, which lies {OWN_NETWORK}. List the "
                        "target's network in scope.networks, so that the scan uses another range"
                    )

    async def refresh(self) -> None:
        """Re-resolve every known name, so the firewall follows DNS changes."""
        changed, _ = await self.close_exclusions()
        if changed:
            self.apply_scope()
        for name in list(self.state.pins):
            with contextlib.suppress(OSError, DnsError):
                await self.resolve(name)
        if self.state.expire(time.monotonic()):
            self.apply_scope()

    async def maintain(self) -> None:
        """Periodic work. Runs beside the clock in run(), which must never wait for DNS."""
        ticks = 0
        while True:
            await asyncio.sleep(REPORT_S)
            ticks += REPORT_S
            try:
                await self.report_denied()
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                log("report_failed", error=str(exc))
            if ticks % int(self.config.get("refresh_s", REFRESH_S)) == 0:
                await self.refresh()

    async def report_denied(self) -> None:
        listed = await asyncio.to_thread(read_nft, "list", "set", "inet", "airaider", "denied_to")
        for item in listed:
            for entry in item.get("set", {}).get("elem", []):
                value = entry.get("elem", {}).get("val", entry) if isinstance(entry, dict) else {}
                concat = value.get("concat") if isinstance(value, dict) else None
                if not concat or tuple(concat) in self.seen_denied:
                    continue
                self.seen_denied.add(tuple(concat))
                log("blocked", address=concat[0], protocol=concat[1], port=concat[2])

    async def summary(self) -> None:
        with contextlib.suppress(Exception):
            await self.report_denied()
            counters = await asyncio.to_thread(read_nft, "list", "counters")
            totals = {
                item["counter"]["name"]: item["counter"]["packets"]
                for item in counters
                if "counter" in item
            }
            log("summary", dropped_packets=totals)

    async def relay(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        port = int(self.config["relay_port"])
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(self.config["sandbox_alias"], port), timeout=10
            )
        except (OSError, TimeoutError):
            writer.close()
            return

        async def copy(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
            with contextlib.suppress(OSError):
                while data := await source.read(65536):
                    sink.write(data)
                    await sink.drain()
                sink.write_eof()

        try:
            await asyncio.gather(copy(reader, up_writer), copy(up_reader, writer))
        finally:
            writer.close()
            up_writer.close()

    async def serve_dns_tcp(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        with contextlib.suppress(OSError, TimeoutError, asyncio.IncompleteReadError):
            while True:
                size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 30))[0]
                reply = await self.answer(await reader.readexactly(size), tcp=True)
                if reply is None:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
        writer.close()

    async def run(self, sandbox_ip: str, uplink_ip: str) -> None:
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(32))
        for number in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(number, self.stop.set)
        # Until here nothing is allowed. Exclusions come first: opening the scope before
        # them would leave a gap.
        await self.close_exclusions_or_stop()
        await self.check_targets()
        self.apply_scope()
        await loop.create_datagram_endpoint(lambda: DnsProtocol(self), local_addr=(sandbox_ip, 53))
        await asyncio.start_server(self.serve_dns_tcp, sandbox_ip, 53)
        await asyncio.start_server(self.relay, uplink_ip, int(self.config["relay_port"]))
        log("ready", gateway=sandbox_ip)

        maintenance = asyncio.create_task(self.maintain())
        while not self.stop.is_set() and not maintenance.done():
            if self.window_closed():
                log("testing_window_closed")
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.stop.wait(), timeout=1)
        if self.failure is not None:
            raise self.failure
        if maintenance.done():
            maintenance.result()
        maintenance.cancel()
        await self.summary()

    def window_closed(self) -> bool:
        """Whether the testing window is over by the wall clock or by elapsed time.

        Setting the clock back does not extend the window, and setting it forward ends
        it early.
        """
        deadline = self.config.get("deadline")
        if deadline is None:
            return False
        elapsed = time.clock_gettime(STEADY_CLOCK) - self.started
        return time.time() >= deadline or elapsed >= float(self.config["remaining_s"])


class DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, gateway: Gateway) -> None:
        self.gateway = gateway
        self.transport: asyncio.DatagramTransport | None = None
        self.tasks: set[asyncio.Task[None]] = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if len(self.tasks) >= 512:
            return
        task = asyncio.ensure_future(self.reply(data, addr))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def reply(self, data: bytes, addr: Any) -> None:
        answer = await self.gateway.answer(data, tcp=False)
        if answer is not None and self.transport is not None:
            self.transport.sendto(answer, addr)


def find_interfaces(sandbox_subnet: str) -> tuple[tuple[str, str], tuple[str, str]]:
    """Return (name, address) of the sandbox-side and uplink interfaces."""
    listed = subprocess.run(
        ["/sbin/ip", "-j", "-4", "addr"], capture_output=True, text=True, check=True
    )
    network = ipaddress.ip_network(sandbox_subnet)
    inside: list[tuple[str, str]] = []
    outside: list[tuple[str, str]] = []
    for link in json.loads(listed.stdout):
        for address in link["addr_info"]:
            local = str(address["local"])
            if link["ifname"] != "lo":
                side = inside if ipaddress.ip_address(local) in network else outside
                side.append((str(link["ifname"]), local))
    if len(inside) != 1 or len(outside) != 1:
        raise RuntimeError(f"expected one interface per side, found {inside} and {outside}")
    return inside[0], outside[0]


def read_host_gateway() -> str | None:
    for line in Path("/etc/hosts").read_text(encoding="utf-8").splitlines():
        fields = line.split("#")[0].split()
        if HOST_GATEWAY_NAME in fields[1:] and ":" not in fields[0]:
            return fields[0]
    return None


def main() -> None:
    config = json.loads(os.environ["AIRAIDER_GATEWAY_CONFIG"])
    if config.get("version") != CONFIG_VERSION:
        raise RuntimeError("this gateway image does not match the ai-raider version; rebuild it")
    rules = ScopeRules.from_dict(config["rules"])
    (sandbox_if, sandbox_ip), (uplink_if, uplink_ip) = find_interfaces(config["sandbox_subnet"])
    host_gateway = read_host_gateway()
    if host_gateway is None:
        raise RuntimeError("the Docker host's address is unknown, so it cannot be closed")
    # An excluded "localhost" is this address; names_to_close() leaves it out.
    ports = merge_ports(*(r.ports for r in rules.excluded_hosts if r.pattern == HOST_GATEWAY_NAME))
    if ports:
        rule = NetworkRule(ipaddress.ip_network(host_gateway), ports)
        rules = replace(rules, excluded_networks=(*rules.excluded_networks, rule))
    blocked = {str(address) for address in config["host_addresses"]}
    if not rules.allow_host_gateway:
        blocked.add(host_gateway)
    never = [str(n) for n in NEVER_ALLOWED if n.version == 4]
    never += [config["sandbox_subnet"], *sorted(blocked), uplink_ip]
    load_nft(
        render_base(
            sandbox_if=sandbox_if,
            sandbox_subnet=config["sandbox_subnet"],
            uplink_if=uplink_if,
            relay_port=int(config["relay_port"]),
            host_addresses=config["host_addresses"],
            never=[str(n) for n in ipaddress.collapse_addresses(map(ipaddress.ip_network, never))],
            rate=config.get("rate"),
            deadline=config.get("deadline"),
        )
    )
    state = ScopeState(
        rules=rules,
        allow_shared_excluded_ips=bool(config["allow_shared_excluded_ips"]),
        blocked=frozenset(blocked),
        own_networks=tuple(ipaddress.ip_network(net) for net in config["own_networks"]),
        host_gateway=host_gateway,
    )
    asyncio.run(Gateway(config, state).run(sandbox_ip, uplink_ip))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - one readable line beats a traceback here
        prefix = "" if isinstance(exc, RuntimeError) else f"{type(exc).__name__}: "
        log("fatal", error=f"{prefix}{exc}")
        sys.exit(1)
