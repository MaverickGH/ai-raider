"""Engagement policy: file validation, scope matching and the testing window."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest

from airaider import engagement
from airaider.engagement import EngagementError, TestingWindowClosedError, parse_policy
from airaider.engagement.matching import (
    MatchError,
    ScopeRules,
    is_never_allowed,
    merge_ports,
    normalize_host,
    normalize_name,
    parse_ip,
    parse_ports,
    subtract_ports,
)


if TYPE_CHECKING:
    from pathlib import Path

    from airaider.engagement import EngagementPolicy


HEAD = """
version: 1
engagement: {name: Spring test, client: Example Ltd, reference: SOW-7}
authorization: Signed by the CTO
"""


def policy(body: str) -> EngagementPolicy:
    return parse_policy(HEAD + body)


# ------------------------------------------------------------------- host names


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("example.com", True),
        ("EXAMPLE.com", True),
        ("example.com.", True),
        ("example.com..", False),
        ("notexample.com", False),
        ("example.com.evil.test", False),
        ("www.example.com", False),
        ("examplexcom", False),
        ("", False),
        ("example.com/", False),
        ("example.com%00.evil.test", False),
    ],
)
def test_a_plain_name_matches_only_itself(host: str, allowed: bool) -> None:
    assert policy("scope: {hosts: [example.com]}").is_host_allowed(host) is allowed


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("a.example.com", True),
        ("a.b.example.com", True),
        ("A.Example.Com.", True),
        ("_dmarc.example.com", True),
        ("example.com", False),
        ("notexample.com", False),
        ("a.notexample.com", False),
        (".example.com", False),
        ("*.example.com", False),
    ],
)
def test_a_wildcard_matches_every_name_below_but_not_the_apex(host: str, allowed: bool) -> None:
    assert policy('scope: {hosts: ["*.example.com"]}').is_host_allowed(host) is allowed


def test_idn_names_match_in_either_spelling() -> None:
    unicode_scope = policy("scope: {hosts: [bücher.example]}")
    ascii_scope = policy("scope: {hosts: [xn--bcher-kva.example]}")
    for scope in (unicode_scope, ascii_scope):
        assert scope.is_host_allowed("bücher.example")
        assert scope.is_host_allowed("BÜCHER.example")
        assert scope.is_host_allowed("xn--bcher-kva.example")
        assert not scope.is_host_allowed("bucher.example")


def test_look_alike_letters_are_a_different_name() -> None:
    # The second one starts with a Cyrillic "е".
    assert not policy("scope: {hosts: [example.com]}").is_host_allowed("еxample.com")


# -------------------------------------------------------------------- addresses


def test_ipv4_mapped_ipv6_is_the_ipv4_address() -> None:
    scope = policy("scope: {networks: [203.0.113.0/24]}\nexclusions: {networks: [203.0.113.9/32]}")
    assert scope.is_host_allowed("::ffff:203.0.113.5")
    assert scope.is_host_allowed("[::ffff:cb00:7105]")
    assert not scope.is_host_allowed("::ffff:203.0.113.9")
    assert not scope.is_host_allowed("::ffff:198.51.100.1")


def test_a_mapped_exclusion_covers_the_ipv4_address() -> None:
    scope = policy(
        'scope: {networks: [203.0.113.0/24]}\nexclusions: {networks: ["::ffff:203.0.113.9/128"]}'
    )
    assert not scope.is_host_allowed("203.0.113.9")


def test_a_nat64_address_is_the_ipv4_address_it_leads_to() -> None:
    scope = policy(
        "scope: {networks: [203.0.113.0/24, 169.0.0.0/8]}\n"
        'exclusions: {networks: [203.0.113.9/32, "64:ff9b::203.0.113.16/124"]}'
    )
    assert scope.is_host_allowed("64:ff9b::203.0.113.5")
    for closed in ("cb00:7109", "cb00:7112", "a9fe:a9fe", "c633:6401"):
        assert not scope.is_host_allowed(f"64:ff9b::{closed}")
    assert not scope.is_host_allowed("203.0.113.18")
    # Only the well-known prefix: elsewhere the last four bytes mean nothing.
    assert str(parse_ip("2001:db8::a9fe:a9fe")) == "2001:db8::a9fe:a9fe"


@pytest.mark.parametrize("address", ["64:ff9b:1::a9fe:a9fe", "64:ff9b:1:a9fe:a9:fe00::"])
def test_addresses_of_a_local_nat64_prefix_are_closed(address: str) -> None:
    parsed = parse_ip(address)
    assert parsed is not None
    assert is_never_allowed(parsed)


@pytest.mark.parametrize("host", ["127.1", "0x7f.1", "2130706433", "0x7f000001", "010.0.0.1"])
def test_odd_ipv4_spellings_are_never_in_scope(host: str) -> None:
    with pytest.raises(MatchError):
        normalize_host(host)
    assert not policy("scope: {networks: [10.0.0.0/8]}").is_host_allowed(host)


def test_metadata_is_out_of_scope_even_inside_a_listed_network() -> None:
    scope = policy("scope: {networks: [100.0.0.0/8, 168.63.0.0/16]}")
    assert scope.is_host_allowed("100.100.100.201")
    assert not scope.is_host_allowed("100.100.100.200")
    assert not scope.is_host_allowed("168.63.129.16")


def test_an_address_under_hosts_counts_as_a_network() -> None:
    scope = policy("scope: {hosts: [203.0.113.5]}")
    assert scope.is_host_allowed("203.0.113.5")
    assert not scope.is_host_allowed("203.0.113.6")


def test_a_name_does_not_authorize_an_address_or_the_other_way_round() -> None:
    scope = policy("scope: {hosts: [example.com], networks: [203.0.113.0/24]}")
    assert not scope.is_host_allowed("93.184.215.14")


@pytest.mark.parametrize("name", ["localhost", "127.0.0.1", "::1", "host.docker.internal"])
def test_this_machine_needs_the_explicit_switch(name: str) -> None:
    with pytest.raises(EngagementError, match="allow_host_gateway"):
        policy(f'scope: {{hosts: ["{name}"]}}')
    scope = policy(
        f'scope: {{hosts: [{{host: "{name}", ports: [3000]}}]}}\n'
        "network: {allow_host_gateway: true}"
    )
    assert scope.is_host_allowed("host.docker.internal", 3000)
    assert scope.is_host_allowed("localhost", 3000)
    assert not scope.is_host_allowed("localhost", 22)


def test_the_switch_alone_opens_nothing() -> None:
    scope = policy("scope: {hosts: [example.com]}\nnetwork: {allow_host_gateway: true}")
    assert not scope.is_host_allowed("host.docker.internal")


# ------------------------------------------------------- exclusions and ports


def test_exclusions_win_over_every_kind_of_inclusion() -> None:
    scope = policy("""
scope: {hosts: ["*.example.com", prod.example.com], networks: [203.0.113.0/24, 203.0.113.7/32]}
exclusions: {hosts: [prod.example.com, "*.pay.example.com"], networks: [203.0.113.7/32]}
""")
    assert scope.is_host_allowed("dev.example.com")
    assert not scope.is_host_allowed("PROD.example.com.")
    assert not scope.is_host_allowed("a.pay.example.com")
    assert scope.is_host_allowed("pay.example.com")
    assert not scope.is_host_allowed("203.0.113.7")


def test_ports_default_override_and_exclusion() -> None:
    scope = policy("""
scope:
  ports: [443, "8000-8100"]
  hosts: [a.example.com, {host: b.example.com, ports: [22, 25]}]
exclusions: {ports: [25], hosts: [{host: a.example.com, ports: ["8050-8060"]}]}
""")
    assert scope.is_host_allowed("a.example.com", 443)
    assert scope.is_host_allowed("a.example.com", 8049)
    assert not scope.is_host_allowed("a.example.com", 8050)
    assert not scope.is_host_allowed("a.example.com", 80)
    assert scope.is_host_allowed("b.example.com", 22)
    assert not scope.is_host_allowed("b.example.com", 25)
    assert not scope.is_host_allowed("b.example.com", 443)
    # No port asks "anything at all?", which a partial exclusion does not answer with no.
    assert scope.is_host_allowed("a.example.com")


def test_port_arithmetic() -> None:
    assert parse_ports([443, "80-90", "85-100", 101]) == ((80, 101), (443, 443))
    assert merge_ports(((1, 5),), ((6, 9),)) == ((1, 9),)
    assert subtract_ports(((1, 100),), ((10, 20), (90, 200))) == ((1, 9), (21, 89))
    for bad in (0, 65536, "90-80", "http", "-1", True):
        with pytest.raises(MatchError):
            parse_ports([bad])


def test_compiled_rules_survive_the_trip_to_the_gateway() -> None:
    rules = policy("""
scope: {hosts: ["*.example.com"], networks: [{cidr: 203.0.113.0/24, ports: [80]}]}
exclusions: {hosts: [prod.example.com], networks: [203.0.113.7/32], ports: [25]}
""").rules
    assert ScopeRules.from_dict(rules.to_dict()) == rules


# ------------------------------------------------------------------------ URLs


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://app.example.com/", True),
        ("https://app.example.com", True),
        ("https://app.example.com:443/x", True),
        ("https://app.example.com:8443/x", False),
        ("http://app.example.com/", False),
        ("wss://app.example.com/socket", True),
        ("https://user:pw@app.example.com/", True),
        ("https://app.example.com@evil.test/", False),
        ("https://evil.test\\@app.example.com/", False),
        ("https://evil.test#@app.example.com/", False),
        ("https://app.example.com:99999/", False),
        ("https://app.example.com/a b", False),
        ("https://app.example.com/a\nHost: evil", False),
        ("gopher://app.example.com/", False),
        ("//app.example.com/", False),
        ("app.example.com", False),
        ("https://[::1", False),
        ("", False),
    ],
)
def test_url_host_and_port(url: str, allowed: bool) -> None:
    scope = policy("scope: {hosts: [app.example.com], ports: [443]}")
    assert scope.is_url_allowed(url) is allowed


@pytest.mark.parametrize(
    ("path", "allowed"),
    [
        ("/", True),
        ("/administrator", True),
        ("/xadmin", True),
        ("/admin", False),
        ("/admin/", False),
        ("/ADMIN", False),
        ("/admin/users/1?x=1", False),
        ("//admin", False),
        ("/./admin", False),
        ("/public/../admin", False),
        ("/%61dmin", False),
        ("/%2561dmin", False),
        ("/public/%2e%2e/admin", False),
        ("/admin;v=1/x", False),
        ("/public\\..\\admin", False),
        ("/api/v1/orders/delete", False),
        ("/api/v1/orders/list", True),
        ("/logout", False),
    ],
)
def test_path_exclusions(path: str, allowed: bool) -> None:
    scope = policy("""
scope: {hosts: [app.example.com, other.example.com]}
exclusions:
  paths: [/logout, {host: app.example.com, path: /admin/}, {path: "/api/*/delete"}]
""")
    assert scope.is_url_allowed(f"https://app.example.com{path}") is allowed


def test_a_path_exclusion_can_name_one_host() -> None:
    scope = policy("""
scope: {hosts: [app.example.com, other.example.com]}
exclusions: {paths: [{host: app.example.com, path: /admin}]}
""")
    assert scope.is_url_allowed("https://other.example.com/admin")
    assert scope.is_url_excluded("https://app.example.com/admin")
    assert not scope.is_url_excluded("https://app.example.com/")


def test_excluded_is_narrower_than_not_allowed() -> None:
    scope = policy(
        "scope: {hosts: [app.example.com]}\n"
        "exclusions: {hosts: [prod.example.com], paths: [/admin]}"
    )
    assert scope.is_url_excluded("https://prod.example.com/")
    assert not scope.is_url_excluded("https://evil.test/admin")
    assert not scope.is_url_allowed("https://evil.test/admin")


# ------------------------------------------------------------------ validation


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "mapping"),
        ("- a", "mapping"),
        ("a: [", "not valid YAML"),
        ("scope: {hosts: [*.example.com]}", "not valid YAML"),
        (HEAD + "scope: {hosts: [a.example]}\nscopes: {}", "scopes"),
        (HEAD + "scope: {hosts: [a.example], host: []}", "scope.host"),
        (HEAD + "scope: {hosts: [{host: a.example, port: 1}]}", "port"),
        (HEAD + "scope: {hosts: [a.example]}\nscope: {hosts: [b.example]}", "duplicate key"),
        (HEAD + "scope: {}", "scope is empty"),
        (HEAD, "scope"),
        ("version: 2\nscope: {hosts: [a.example]}", "version"),
        (HEAD + 'scope: {hosts: ["*"]}', "leading"),
        (HEAD + 'scope: {hosts: ["*.com"]}', "top-level domain"),
        (HEAD + 'scope: {hosts: ["a.*.example.com"]}', "leading"),
        (HEAD + 'scope: {hosts: ["https://example.com"]}', "invalid host name"),
        (HEAD + "scope: {networks: [203.0.113.5/24]}", "invalid network"),
        (HEAD + "scope: {networks: [0.0.0.0/0]}", "too broad"),
        (HEAD + "scope: {networks: [169.254.169.254/32]}", "never reachable"),
        (HEAD + "scope: {hosts: [a.example], ports: []}", "ports"),
        (HEAD + "scope: {hosts: [a.example], ports: [99999]}", "1-65535"),
        (HEAD + "scope: {hosts: [a.example]}\nforbidden_actions: [ddos]", "forbidden_actions"),
        (HEAD + "scope: {hosts: [a.example]}\nexclusions: {paths: [admin]}", "start with"),
        (HEAD + "scope: {hosts: [a.example]}\nexclusions: {hosts: ['a b']}", "invalid host"),
        (HEAD + "scope: {hosts: [a.example]}\nlimits: {max_requests_per_second: 0}", "greater"),
        (HEAD + "scope: {hosts: [a.example]}\ntesting_window: {timezone: UTC}", "at least one"),
        (
            HEAD + "scope: {hosts: [a.example]}\n"
            "testing_window: {timezone: Mars/Base, days: [mon]}",
            "unknown timezone",
        ),
        (
            HEAD + "scope: {hosts: [a.example]}\n"
            "testing_window: {timezone: UTC, daily: {start: 22:00, end: 23:30}}",
            "in quotes",
        ),
        (
            HEAD + "scope: {hosts: [a.example]}\ntesting_window: {timezone: UTC, end: 2026-01-31}",
            "time as well as a date",
        ),
    ],
)
def test_bad_files_are_refused(text: str, message: str) -> None:
    with pytest.raises(EngagementError, match=message):
        parse_policy(text)


def test_unreadable_files_are_refused(tmp_path: Path) -> None:
    with pytest.raises(EngagementError, match="cannot read"):
        engagement.load_policy(tmp_path / "missing.yaml")
    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(EngagementError, match="UTF-8"):
        engagement.load_policy(binary)


# ---------------------------------------------------------------------- window


def window(body: str) -> EngagementPolicy:
    return policy(f"scope: {{hosts: [a.example]}}\ntesting_window: {{{body}}}")


def at(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def test_window_bounds_use_the_policy_timezone() -> None:
    scope = window("timezone: Europe/Kyiv, start: 2026-01-10T09:00, end: 2026-01-20T18:00")
    with pytest.raises(TestingWindowClosedError, match="opens at 2026-01-10 09:00"):
        scope.window_closes_at(at("2026-01-10T06:59"))
    assert scope.window_closes_at(at("2026-01-10T07:00")) == at("2026-01-20T16:00")
    with pytest.raises(TestingWindowClosedError, match="closed"):
        scope.window_closes_at(at("2026-01-20T16:00"))


def test_a_nightly_window_runs_past_midnight() -> None:
    scope = window('timezone: UTC, days: [fri], daily: {start: "22:00", end: "06:00"}')
    # 2026-01-09 is a Friday.
    assert scope.window_closes_at(at("2026-01-09T22:00")) == at("2026-01-10T06:00")
    assert scope.window_closes_at(at("2026-01-10T05:59")) == at("2026-01-10T06:00")
    for closed in ("2026-01-09T05:00", "2026-01-09T21:59", "2026-01-10T06:00", "2026-01-10T23:00"):
        with pytest.raises(TestingWindowClosedError):
            scope.window_closes_at(at(closed))


def test_the_end_date_cuts_a_daily_session_short() -> None:
    scope = window('timezone: UTC, end: 2026-01-10T02:00, daily: {start: "22:00", end: "06:00"}')
    assert scope.window_closes_at(at("2026-01-09T23:00")) == at("2026-01-10T02:00")


def test_adjoining_days_are_one_session() -> None:
    scope = window("timezone: UTC, days: [mon, tue, wed]")
    # 2026-01-05 is a Monday.
    assert scope.window_closes_at(at("2026-01-05T12:00")) == at("2026-01-08T00:00")
    with pytest.raises(TestingWindowClosedError):
        scope.window_closes_at(at("2026-01-08T00:00"))


def test_daily_hours_follow_daylight_saving() -> None:
    scope = window('timezone: Europe/Kyiv, daily: {start: "09:00", end: "18:00"}')
    assert scope.window_closes_at(at("2026-01-15T12:00")) == at("2026-01-15T16:00")
    assert scope.window_closes_at(at("2026-07-15T12:00")) == at("2026-07-15T15:00")


def test_no_window_means_no_limit() -> None:
    assert policy("scope: {hosts: [a.example]}").window_closes_at() is None


# ------------------------------------------------------------------ module API


def test_module_questions_follow_the_active_policy() -> None:
    assert engagement.get_active_policy() is None
    assert engagement.is_host_allowed("anything.test", 1)
    assert engagement.is_url_allowed("https://anything.test/")
    assert not engagement.is_action_forbidden("dos")

    active = policy("scope: {hosts: [a.example]}\nforbidden_actions: [dos]")
    engagement.set_active_policy(active)
    assert engagement.get_active_policy() is active
    assert not engagement.is_host_allowed("anything.test", 1)
    assert not engagement.is_url_allowed("https://anything.test/")
    assert engagement.is_action_forbidden("dos")
    assert not engagement.is_action_forbidden(engagement.ActionClass.PERSISTENCE)


def test_an_unknown_action_class_is_an_error_not_a_yes() -> None:
    with pytest.raises(ValueError, match="ddos"):
        engagement.is_action_forbidden("ddos")


def test_the_prompt_summary_leaves_client_and_contacts_out() -> None:
    lines = "\n".join(
        policy("""
scope: {hosts: ["*.example.com"], networks: [{cidr: 203.0.113.0/24, ports: [80]}]}
exclusions: {hosts: [prod.example.com], paths: [/admin], ports: [25]}
forbidden_actions: [dos]
limits: {max_requests_per_second: 5}
contacts: [{name: Jo Doe, phone: "+100"}]
testing_window: {timezone: UTC, days: [mon]}
""").prompt_lines()
    )
    for expected in ("*.example.com", "203.0.113.0/24 (ports 80)", "prod.example.com", "/admin"):
        assert expected in lines
    for expected in ("'dos'", "5 requests per second", "Testing window: on mon", "ports 25"):
        assert expected in lines
    for private in ("Example Ltd", "Jo Doe", "+100"):
        assert private not in lines


# ----------------------------------------------- excluded hosts without a known address

UNRESOLVED = """
version: 1
engagement: {name: t, client: c}
authorization: a
scope: {networks: [203.0.113.0/24]}
exclusions: {hosts: [%s]}
network: {allow_shared_excluded_ips: %s}
"""


def test_supplied_addresses_are_excluded_like_a_network() -> None:
    policy = parse_policy(
        UNRESOLVED
        % ("{host: pay.example.com, ports: [443], addresses: [203.0.113.5, '2001:db8::5']}", "true")
    )
    assert not policy.is_host_allowed("203.0.113.5", 443)
    assert policy.is_host_allowed("203.0.113.5", 80)
    assert policy.with_addresses == ("pay.example.com",)
    assert policy.warnings() == []


def test_accepting_an_unresolved_exclusion_is_recorded_and_announced() -> None:
    policy = parse_policy(
        UNRESOLVED % ("{host: Pay.example.com, accept_unresolved: true}", "false")
    )
    assert policy.accepted_unresolved == ("pay.example.com",)
    assert policy.run_record()["accepted_unresolved_exclusions"] == ["pay.example.com"]
    [warning] = policy.warnings()
    assert "pay.example.com" in warning


def test_exclusions_that_addresses_cannot_enforce_are_announced() -> None:
    def warnings(hosts: str, shared: str = "false") -> int:
        return len(parse_policy(UNRESOLVED % (hosts, shared)).warnings())

    assert warnings('"*.pay.example.com"') == 1
    assert warnings('{host: "*.pay.example.com", addresses: [203.0.113.5]}') == 0
    assert warnings("pay.example.com") == 0
    assert warnings("pay.example.com", "true") == 1
    names_only = UNRESOLVED.replace("networks: [203.0.113.0/24]", 'hosts: ["*.example.com"]')
    assert parse_policy(names_only % ('"*.pay.example.com"', "false")).warnings() == []


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ('{host: "*.example.com", accept_unresolved: true}', "never looked up"),
        ("{host: 203.0.113.5, accept_unresolved: true}", "an address already"),
        ("{host: pay.example.com, addresses: [203.0.113.0/28]}", "not an IP address"),
        ("{host: pay.example.com, addresses: []}", "at least 1"),
    ],
)
def test_meaningless_unresolved_options_are_errors(entry: str, message: str) -> None:
    with pytest.raises(EngagementError, match=message):
        parse_policy(UNRESOLVED % (entry, "false"))


def test_scope_hosts_do_not_take_exclusion_options() -> None:
    text = UNRESOLVED % ("pay.example.com", "false")
    text = text.replace(
        "scope: {", "scope: {hosts: [{host: a.example.com, addresses: [1.1.1.1]}], "
    )
    with pytest.raises(EngagementError, match="addresses"):
        parse_policy(text)


@pytest.mark.parametrize("ports", ["[20:25]", "[010]", "[0x50]", "[1_000]", "[20:25.0]", "['080']"])
@pytest.mark.parametrize("where", ["scope", "exclusions"])
def test_ports_that_yaml_reads_as_another_number_are_refused(ports: str, where: str) -> None:
    body = {"scope": "", "exclusions": ""} | {where: f", ports: {ports}"}
    text = (
        "version: 1\nengagement: {name: t, client: c}\nauthorization: a\n"
        f"scope: {{hosts: [a.example.com]{body['scope']}}}\n"
        f"exclusions: {{hosts: [b.example.com]{body['exclusions']}}}\n"
    )
    with pytest.raises(EngagementError, match="invalid port"):
        parse_policy(text)


@pytest.mark.parametrize(
    "window",
    [
        "start: '20270112'",
        "start: 20270112",
        "end: '1798183990'",
        "end: '2027-01-12'",
        "daily: {start: '0900', end: '18:00'}",
        "daily: {start: '09:00', end: '18'}",
        "daily: {start: 09:00, end: 18:00}",
    ],
)
def test_times_that_could_mean_another_moment_are_refused(window: str) -> None:
    with pytest.raises(EngagementError, match=r"date and time|time as|time in quotes"):
        parse_policy(
            "version: 1\nengagement: {name: t, client: c}\nauthorization: a\n"
            "scope: {hosts: [a.example.com]}\n"
            f"testing_window: {{timezone: UTC, {window}}}\n"
        )


def test_a_name_that_is_not_ascii_is_invalid_where_idna_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "idna", None)
    with pytest.raises(MatchError, match="not ASCII"):
        normalize_name("b\u00fccher.example")
