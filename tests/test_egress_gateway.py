"""The egress gateway's decisions, without Docker: DNS answers, pins and rendered rules."""

from __future__ import annotations

import importlib.util
import ipaddress
import socket
import struct
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from airaider.engagement import matching, parse_policy


if TYPE_CHECKING:
    from airaider.engagement.matching import ScopeRules


ROOT = Path(__file__).resolve().parents[1]


def _load_gateway() -> Any:
    # In the image, matching.py lies next to gateway.py under that bare name.
    sys.modules.setdefault("matching", matching)
    path = ROOT / "containers" / "egress-gateway" / "gateway.py"
    spec = importlib.util.spec_from_file_location("airaider_egress_gateway", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gateway: Any = _load_gateway()


def rules(body: str) -> ScopeRules:
    return parse_policy(
        "version: 1\nengagement: {name: t, client: c}\nauthorization: a\n" + body
    ).rules


class _Gateway(gateway.Gateway):  # type: ignore[misc]
    """A gateway whose resolver is a table and whose firewall is a list."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        scope: str,
        zone: dict[str, list[str]],
        **state: Any,
    ) -> None:
        super().__init__({}, gateway.ScopeState(rules=rules(scope), **state))
        self.zone = zone
        self.ipv6_only: set[str] = set()
        self.logged: list[tuple[str, dict[str, Any]]] = []
        self.loaded: list[str] = []
        monkeypatch.setattr(gateway, "load_nft", self.loaded.append)
        monkeypatch.setattr(gateway, "lookup", self._lookup)
        monkeypatch.setattr(gateway, "has_ipv6", lambda name: name in self.ipv6_only)
        monkeypatch.setattr(gateway, "EXCLUDED_LOOKUP_TRIES", 1)
        monkeypatch.setattr(gateway, "log", lambda event, **kw: self.logged.append((event, kw)))

    def _lookup(self, name: str) -> list[tuple[str, int]]:
        if name not in self.zone:
            raise gateway.DnsError("no such name")
        return [(address, 3600) for address in self.zone[name]]

    async def ask(self, name: str, qtype: int = 1) -> tuple[int, list[tuple[str, int]]]:
        reply = await self.answer(gateway.build_query(name, qtype), tcp=False)
        assert reply is not None
        return reply[3] & 0x0F, gateway.parse_addresses(reply)


WILDCARD = 'scope: {hosts: ["*.example.com"], ports: [443]}\n'


async def test_an_in_scope_name_opens_exactly_its_address(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {"a.example.com": ["93.184.215.14"]})
    assert await gw.ask("A.Example.com") == (0, [("93.184.215.14", 60)])
    [ruleset] = gw.loaded
    assert (
        "allowed ip daddr 93.184.215.14 meta l4proto { tcp, udp } th dport { 443 } goto accept_new"
        in ruleset
    )
    await gw.ask("a.example.com")
    assert len(gw.loaded) == 1  # nothing changed, so the firewall is left alone


async def test_out_of_scope_names_are_refused_without_a_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {"evil.test": ["93.184.215.14"]})
    for name in ("evil.test", "example.com", "notexample.com", "host.docker.internal"):
        assert await gw.ask(name) == (gateway.RCODE_REFUSED, [])
    assert gw.loaded == []


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",
        "127.0.0.1",
        "10.1.2.3",
        "192.168.65.254",
        "100.64.0.1",
        "168.63.129.16",
        "8.8.8.8",
    ],
)
async def test_an_in_scope_name_cannot_lead_somewhere_forbidden(
    monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    gw = _Gateway(
        monkeypatch,
        WILDCARD + "exclusions: {networks: [8.8.8.0/24]}",
        {"a.example.com": [address]},
    )
    assert await gw.ask("a.example.com") == (0, [])
    assert gw.loaded == []


async def test_a_private_address_needs_a_listed_network(monkeypatch: pytest.MonkeyPatch) -> None:
    scope = 'scope: {hosts: ["*.corp.example"], networks: [10.1.0.0/16]}'
    gw = _Gateway(
        monkeypatch,
        scope,
        {"a.corp.example": ["10.1.2.3", "10.2.2.3", "10.1.0.1"]},
        blocked=frozenset({"10.1.0.1"}),
    )
    assert await gw.ask("a.corp.example") == (0, [("10.1.2.3", 60)])


async def test_rebinding_is_checked_on_every_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = {"a.example.com": ["93.184.215.14"]}
    gw = _Gateway(monkeypatch, WILDCARD, zone)
    await gw.ask("a.example.com")
    zone["a.example.com"] = ["169.254.169.254"]
    assert await gw.ask("a.example.com") == (0, [])
    assert "169.254" not in "".join(gw.loaded)


async def test_an_address_shared_with_an_excluded_host_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope = WILDCARD + "exclusions: {hosts: [prod.example.com]}"
    zone = {
        "prod.example.com": ["93.184.215.14"],
        "dev.example.com": ["93.184.215.14", "93.184.215.15"],
    }
    gw = _Gateway(monkeypatch, scope, zone)
    await gw.refresh()
    assert await gw.ask("prod.example.com") == (gateway.RCODE_REFUSED, [])
    assert await gw.ask("dev.example.com") == (0, [("93.184.215.15", 60)])
    assert "excluded ip daddr 93.184.215.14 goto deny" in gw.loaded[-1]

    opted_in = _Gateway(monkeypatch, scope, zone, allow_shared_excluded_ips=True)
    await opted_in.refresh()
    assert len((await opted_in.ask("dev.example.com"))[1]) == 2
    assert "goto deny" not in opted_in.loaded[-1]


CIDR = "scope: {networks: [203.0.113.0/24]}\nexclusions: {hosts: [pay.example.com]}\n"


@pytest.mark.parametrize(
    "zone",
    [
        {},  # the lookup fails
        {"pay.example.com": []},  # the name exists without any address
        {"pay.example.com": ["0.0.0.0"]},  # what a filtering resolver answers
    ],
)
async def test_an_excluded_host_without_an_address_stops_the_start(
    monkeypatch: pytest.MonkeyPatch, zone: dict[str, list[str]]
) -> None:
    gw = _Gateway(monkeypatch, CIDR, zone)
    with pytest.raises(gateway.UnresolvedExclusionError, match=r"pay\.example\.com.*addresses"):
        await gw.close_exclusions_or_stop()
    assert gw.loaded == []  # the scope was never opened

    gw.config["may_not_resolve"] = ["pay.example.com"]
    await gw.close_exclusions_or_stop()
    assert "excluded_host_unresolved" in [event for event, _ in gw.logged]


async def test_an_excluded_host_with_ipv6_only_is_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = _Gateway(monkeypatch, CIDR, {"pay.example.com": []})
    gw.ipv6_only.add("pay.example.com")
    await gw.close_exclusions_or_stop()


async def test_shared_addresses_left_open_need_no_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = _Gateway(monkeypatch, CIDR, {}, allow_shared_excluded_ips=True)
    await gw.close_exclusions_or_stop()


async def test_an_excluded_address_stays_closed_for_the_whole_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zone = {"pay.example.com": ["203.0.113.5"]}
    gw = _Gateway(monkeypatch, CIDR, zone)
    await gw.close_exclusions_or_stop()
    gw.apply_scope()
    clock = [0.0]
    monkeypatch.setattr(gateway.time, "monotonic", lambda: clock[0])

    def closed() -> list[str]:
        text = gateway.render_scope(
            gw.state.rules, gw.state.allowed_addresses(), gw.state.excluded_addresses()
        )
        return [line.split()[7] for line in text.splitlines() if line.endswith("goto deny")]

    assert closed() == ["203.0.113.5"]
    zone.clear()
    for _ in range(3):  # lookups fail for far longer than an in-scope address would last
        clock[0] += 10 * gateway.PIN_GRACE_S
        await gw.refresh()
    assert closed() == ["203.0.113.5"]
    failures = [details for event, details in gw.logged if event == "excluded_host_unresolved"]
    assert [f["still_closed"] for f in failures] == [["203.0.113.5"]]  # logged once, not always

    zone["pay.example.com"] = ["203.0.113.6"]  # moved: the new one is added
    await gw.refresh()
    assert closed() == ["203.0.113.5", "203.0.113.6"]
    assert "203.0.113.6 goto deny" in gw.loaded[-1]


async def test_a_rejected_firewall_update_ends_the_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {"a.example.com": ["93.184.215.14"]})

    def broken(_ruleset: str) -> None:
        raise gateway.FirewallError("nft rejected the ruleset")

    monkeypatch.setattr(gateway, "load_nft", broken)
    for _ in range(2):  # a retry must not be answered from what the first try noted
        assert await gw.ask("a.example.com") == (gateway.RCODE_SERVFAIL, [])
    assert gw.stop.is_set()
    assert gw.failure is not None


def test_an_nft_that_hangs_or_is_missing_counts_as_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for error in (gateway.subprocess.TimeoutExpired("nft", 10), OSError("no more processes")):

        def run(*_args: Any, error: Exception = error, **_kwargs: Any) -> None:
            raise error

        monkeypatch.setattr(gateway.subprocess, "run", run)
        with pytest.raises(gateway.FirewallError):
            gateway.load_nft("")


def test_neither_clock_can_extend_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {})
    wall, steady = [1000.0], [gw.started]
    monkeypatch.setattr(gateway.time, "time", lambda: wall[0])
    monkeypatch.setattr(gateway.time, "clock_gettime", lambda _clock: steady[0])
    assert not gw.window_closed()
    gw.config.update(deadline=1100.0, remaining_s=100.0)
    assert not gw.window_closed()
    wall[0] = 1100.0  # the clock was set forward, or the machine slept
    assert gw.window_closed()
    wall[0] = 500.0  # the clock was set back
    assert not gw.window_closed()
    steady[0] += 100.0
    assert gw.window_closed()


def test_a_dns_failure_is_not_an_empty_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def upstream(query: bytes, *, tcp: bool = False) -> bytes:  # noqa: ARG001
        return gateway.build_response(query, len(query), 3)  # type: ignore[no-any-return]

    monkeypatch.setattr(gateway, "ask_upstream", upstream)
    with pytest.raises(gateway.DnsError, match="no such name") as caught:
        gateway.lookup("gone.example.com")
    assert caught.value.rcode == 3


async def test_the_host_gateway_opens_only_the_listed_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope = (
        "scope: {hosts: [{host: localhost, ports: [3000]}]}\nnetwork: {allow_host_gateway: true}"
    )
    gw = _Gateway(monkeypatch, scope, {}, host_gateway="192.168.65.254")
    assert await gw.ask("host.docker.internal") == (0, [("192.168.65.254", 60)])
    assert "ip daddr 192.168.65.254 meta l4proto { tcp, udp } th dport { 3000 }" in gw.loaded[-1]


async def test_other_record_types(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {"a.example.com": ["93.184.215.14"]})
    passed: list[bytes] = []

    def upstream(query: bytes, *, tcp: bool) -> bytes:  # noqa: ARG001
        passed.append(query)
        return gateway.build_response(query, len(query), 0)  # type: ignore[no-any-return]

    monkeypatch.setattr(gateway, "ask_upstream", upstream)
    for empty in (gateway.TYPE_AAAA, gateway.TYPE_HTTPS):
        assert await gw.ask("a.example.com", empty) == (0, [])
    assert passed == []
    assert (await gw.ask("a.example.com", 16))[0] == 0
    assert len(passed) == 1
    assert (await gw.ask("evil.test", 16))[0] == gateway.RCODE_REFUSED
    assert (await gw.ask("a.example.com", 255))[0] == gateway.RCODE_REFUSED
    assert len(passed) == 1


async def test_a_failed_lookup_is_servfail(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {})
    assert await gw.ask("a.example.com") == (gateway.RCODE_SERVFAIL, [])


def test_pins_lapse_after_the_grace_period() -> None:
    state = gateway.ScopeState(rules=rules(WILDCARD))
    assert state.pin("a.example.com", ["93.184.215.14"], now=0.0)
    assert not state.pin("a.example.com", ["93.184.215.14"], now=100.0)
    assert not state.expire(100.0 + gateway.PIN_GRACE_S - 1)
    assert state.expire(100.0 + gateway.PIN_GRACE_S + 1)
    assert state.allowed_addresses() == {}


def test_hostile_dns_packets_do_not_crash_the_parser() -> None:
    query = gateway.build_query("a.example.com")
    loop = query[:12] + b"\xc0\x0c" + query[-4:]
    for packet in (b"", b"\0" * 11, query[:20], loop, query[:2] + b"\x80\0" + query[4:]):
        with pytest.raises(gateway.DnsError):
            gateway.parse_question(packet)
    with pytest.raises(gateway.DnsError):
        gateway.parse_addresses(query[:4] + b"\0\x01\0\x05" + query[8:])


def test_answers_behind_a_cname_with_compression_are_found() -> None:
    query = gateway.build_query("a.example.com")
    cname = struct.pack("!HHHIH", 0xC00C, 5, 1, 300, 2) + b"\xc0\x0e"
    address = struct.pack("!HHHIH", 0xC00E, 1, 1, 300, 4) + socket.inet_aton("93.184.215.14")
    reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 2, 0, 0) + query[12:] + cname + address
    assert gateway.parse_addresses(reply) == [("93.184.215.14", 300)]


def test_rendered_scope_puts_exclusions_in_their_own_chain() -> None:
    text = gateway.render_scope(
        rules("""
scope: {networks: [{cidr: 203.0.113.0/24, ports: [80, "8000-8100"]}, "2001:db8::/32"]}
exclusions: {networks: [203.0.113.7/32, {cidr: 203.0.113.8/32, ports: [80]}], ports: [25]}
"""),
        {},
        {},
    )
    ported = "meta l4proto { tcp, udp } th dport"
    assert text.splitlines() == [
        "flush chain inet airaider excluded",
        "flush chain inet airaider allowed",
        f"add rule inet airaider excluded {ported} {{ 25 }} goto deny",
        "add rule inet airaider excluded ip daddr 203.0.113.7/32 goto deny",
        f"add rule inet airaider excluded ip daddr 203.0.113.8/32 {ported} {{ 80 }} goto deny",
        f"add rule inet airaider allowed ip daddr 203.0.113.0/24 {ported} "
        "{ 80, 8000-8100 } goto accept_new",
        "add rule inet airaider allowed ip daddr 203.0.113.0/24 icmp type echo-request "
        "goto accept_new",
    ]


def test_rendered_base_drops_by_default() -> None:
    def render(rate: float | None, deadline: float | None = None) -> str:
        text: str = gateway.render_base(
            sandbox_if="eth1",
            sandbox_subnet="172.30.0.0/16",
            uplink_if="eth0",
            relay_port=48080,
            host_addresses=["172.31.0.1"],
            never=["169.254.0.0/16"],
            rate=rate,
            deadline=deadline,
        )
        return text

    text = render(None)
    assert text.count("policy drop;") == 3
    forward = text[text.index("chain forward") : text.index("chain input")]
    assert forward.index("jump never") < forward.index("established") < forward.index("allowed")
    assert forward.index("jump excluded") < forward.index("established")
    assert "limit rate" not in text
    assert "meta time" not in text
    timed = render(None, 1798183990.7)
    # Ahead of everything else, established connections included.
    assert timed.index("meta time >= 1798183990 ") < timed.index("meta nfproto ipv6")
    assert "limit rate over 300/minute burst 5 packets" in render(5)
    assert "limit rate over 30/minute burst 1 packets" in render(0.5)


def test_only_the_host_may_use_the_relay_to_the_sandboxs_proxy() -> None:
    text = gateway.render_base(
        sandbox_if="eth1",
        sandbox_subnet="172.30.0.0/16",
        uplink_if="eth0",
        relay_port=48080,
        host_addresses=["172.31.0.1"],
        never=["169.254.0.0/16"],
        rate=None,
    )
    rules_in = text[text.index("chain input") : text.index("chain output")].splitlines()
    [relay] = [line.strip() for line in rules_in if "48080" in line]
    assert relay == 'iifname "eth0" ip saddr { 172.31.0.1 } tcp dport 48080 accept'


OWN = (ipaddress.ip_network("172.20.0.0/28"),)


async def test_a_target_inside_the_scans_own_network_stops_the_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zone = {"a.example.com": ["172.20.0.5"], "b.example.com": ["93.184.215.14"]}
    gw = _Gateway(
        monkeypatch, "scope: {hosts: [a.example.com, b.example.com]}", zone, own_networks=OWN
    )
    with pytest.raises(gateway.UnreachableTargetError, match=r"a.example.com .*172.20.0.5.*scope"):
        await gw.check_targets()
    zone["a.example.com"] = ["93.184.215.15"]
    await gw.check_targets()
    del zone["a.example.com"]  # A name without an address is a finding, not a reason to stop.
    await gw.check_targets()


async def test_a_name_that_moves_into_the_scans_own_network_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gw = _Gateway(monkeypatch, WILDCARD, {"a.example.com": ["172.20.0.5"]}, own_networks=OWN)
    assert await gw.ask("a.example.com") == (0, [])
    [(event, details)] = gw.logged
    assert (event, details["reason"]) == ("address_refused", gateway.OWN_NETWORK)


async def test_a_name_with_other_bytes_is_refused_without_the_idna_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "idna", None)
    gw = _Gateway(monkeypatch, WILDCARD, {})
    query = gateway.build_query("a.example.com").replace(b"example", b"ex\xe4mple")
    reply = await gw.answer(query, tcp=False)
    assert reply is not None
    assert reply[3] & 0x0F == gateway.RCODE_REFUSED


def test_the_gateway_version_matches_the_host_side() -> None:
    from airaider.runtime.egress import (  # noqa: PLC0415
        DEFAULT_GATEWAY_IMAGE,
        GATEWAY_CONFIG_VERSION,
    )

    assert gateway.CONFIG_VERSION == GATEWAY_CONFIG_VERSION
    build = (ROOT / "containers" / "egress-gateway" / "build.sh").read_text(encoding="utf-8")
    assert DEFAULT_GATEWAY_IMAGE in build
