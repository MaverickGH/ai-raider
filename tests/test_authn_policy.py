"""Logins run on this machine, past the egress gateway: the engagement policy must hold there."""

from __future__ import annotations

import json
import socket
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
import requests

from airaider.audit.log import AuditLog, set_active_audit_log
from airaider.authn import manager as manager_module
from airaider.authn import scope
from airaider.authn.cli import run_auth_check
from airaider.authn.client import LeftOriginError, OriginClient, RequestFailedError, _PinnedAdapter
from airaider.authn.login import LoginError, run_hook
from airaider.authn.manager import AuthManager
from airaider.authn.profile import ProfileError, load_profile
from airaider.authn.redaction import clear_secrets
from airaider.authn.run import build_manager
from airaider.engagement import (
    EngagementError,
    EngagementPolicy,
    host_requests,
    parse_policy,
    set_active_policy,
)
from airaider.engagement.policy import TestingWindowClosedError
from tests.auth_app import PASSWORDS, AuthApp


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


HEAD = """\
version: 1
engagement: {name: Shop test, client: Example Retail}
authorization: Signed by the owner.
"""
FORM = "method: form, login_url: /login, username: alice, password: 'env:PW_ALICE'"
PUBLIC = "93.184.216.34"
CLOSED = "testing_window: {timezone: UTC, end: 2026-01-02T00:00}\n"


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    clear_secrets()
    monkeypatch.setenv("PW_ALICE", PASSWORDS["alice"])
    yield
    set_active_audit_log(None)
    set_active_policy(None)
    clear_secrets()


@pytest.fixture
def app() -> Iterator[AuthApp]:
    with AuthApp() as application:
        yield application


def policy(body: str) -> EngagementPolicy:
    return parse_policy(HEAD + body)


def local(app: AuthApp, extra: str = "") -> str:
    port = app.url.rsplit(":", 1)[1]
    return (
        f"scope: {{hosts: [{{host: localhost, ports: [{port}]}}]}}\n"
        f"network: {{allow_host_gateway: true}}\n{extra}"
    )


def profile(tmp_path: Path, origin: str, auth: str = FORM, more: str = "") -> Path:
    file = tmp_path / "auth.yaml"
    file.write_text(
        f"version: 1\norigin: {origin}\ncheck: {{url: /me, text: Signed in}}\n"
        f"identities:\n  user_a:\n    role: customer\n{more}    auth: {{{auth}}}\n",
        encoding="utf-8",
    )
    return file


def names(monkeypatch: pytest.MonkeyPatch, **table: list[str]) -> None:
    found = {name.replace("_", "."): value for name, value in table.items()}
    monkeypatch.setattr(host_requests, "_look_up", lambda name: found.get(name, []))


# --- a login under a policy -------------------------------------------------------


def test_login_inside_the_policy_works(app: AuthApp, tmp_path: Path) -> None:
    set_active_policy(policy(local(app)))
    manager = build_manager(str(profile(tmp_path, app.url)), [app.url])
    assert manager.check_all()[0].status == "ok"


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (CLOSED, "closed"),
        ("exclusions: {paths: [/login]}\n", "this path"),
    ],
)
def test_refused_login_sends_nothing(
    app: AuthApp, tmp_path: Path, extra: str, message: str
) -> None:
    manager = AuthManager(load_profile(profile(tmp_path, app.url)))
    set_active_policy(policy(local(app, extra.replace("PORT", app.url.rsplit(":", 1)[1]))))
    state = manager.check_all()[0]
    assert state.status == "failed"
    assert message in state.reason
    assert app.logins() == 0
    assert state.failed_attempts == 0


def test_window_that_closes_ends_renewals(app: AuthApp, tmp_path: Path) -> None:
    set_active_policy(policy(local(app)))
    manager = AuthManager(load_profile(profile(tmp_path, app.url)))
    manager.check_all()
    seen = len(app.requests)
    set_active_policy(policy(local(app, CLOSED)))
    manager.state("user_a").verified_at = 1.0
    app.expire_sessions()
    manager.refresh("user_a")
    assert len(app.requests) == seen


def test_window_that_closes_before_the_visitor_check_ends_the_login(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check with the cookies of the login page is a request of its own."""
    app.visitors = True
    seen: list[int] = []
    ask = AuthManager._require_check_refuses_visitors

    def close_first(self: AuthManager, *args: Any) -> None:
        seen.append(len(app.requests))
        set_active_policy(policy(local(app, CLOSED)))
        ask(self, *args)

    monkeypatch.setattr(AuthManager, "_require_check_refuses_visitors", close_first)
    log = AuditLog(tmp_path, policy_sha256="p" * 64, required=True, target_hosts=("localhost",))
    log.open()
    set_active_audit_log(log)
    set_active_policy(policy(local(app)))
    state = AuthManager(load_profile(profile(tmp_path, app.url))).check_all()[0]
    assert "closed" in state.reason
    assert (state.status, state.failed_attempts, app.logins()) == ("failed", 0, 0)
    assert seen == [len(app.requests)]
    lines = [json.loads(line) for line in log.path.read_text("utf-8").splitlines()]
    assert [line["event"] for line in lines if line["type"] == "login"] == ["failed"]


def test_window_that_closes_before_the_second_check_sends_no_more(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[int] = []

    def close(_seconds: float) -> None:
        seen.append(len(app.requests))
        set_active_policy(policy(local(app, CLOSED)))

    monkeypatch.setattr(manager_module, "time", SimpleNamespace(sleep=close))
    set_active_policy(policy(local(app)))
    AuthManager(load_profile(profile(tmp_path, app.url))).check_all()
    assert seen
    assert seen[0] == len(app.requests)


def test_every_request_of_a_login_goes_to_a_checked_address(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.visitors = True
    sent: list[list[str]] = []
    send = _PinnedAdapter.send

    def note(self: _PinnedAdapter, *args: Any, **kwargs: Any) -> Any:
        sent.append(self.addresses)
        return send(self, *args, **kwargs)

    monkeypatch.setattr(_PinnedAdapter, "send", note)
    set_active_policy(policy(local(app)))
    file = profile(tmp_path, app.url)
    file.write_text(file.read_text("utf-8").replace("Signed in", "Signed in as alice"), "utf-8")
    state = AuthManager(load_profile(file)).check_all()[0]
    assert (state.status, state.reason) == ("ok", "")
    # Check without a session, login page, visitor check, login, both checks of the session.
    assert len(sent) == len(app.requests) >= 6
    assert all(sent)


def test_other_port_of_an_allowed_host_is_refused(app: AuthApp, tmp_path: Path) -> None:
    body = local(app).replace(app.url.rsplit(":", 1)[1], "1")
    set_active_policy(policy(body))
    with pytest.raises(ProfileError, match="does not allow"):
        build_manager(str(profile(tmp_path, app.url)), [app.url])
    assert app.requests == []


# --- login hosts ------------------------------------------------------------------


SCOPE = "scope: {hosts: [app.example.test]}\n"
LOGIN_HOST = SCOPE + "network: {login_hosts: [login.example.test]}\n"
ELSEWHERE = "    auth_origin: https://login.example.test\n"


@pytest.mark.parametrize(("body", "allowed"), [(SCOPE, False), (LOGIN_HOST, True)])
def test_login_origin_needs_scope_or_login_hosts(tmp_path: Path, body: str, allowed: bool) -> None:
    set_active_policy(policy(body))
    file = str(profile(tmp_path, "https://app.example.test", more=ELSEWHERE))
    if allowed:
        build_manager(file, ["https://app.example.test"])
        return
    with pytest.raises(ProfileError, match=r"network\.login_hosts"):
        build_manager(file, ["https://app.example.test"])


def test_login_host_is_not_a_target(tmp_path: Path) -> None:
    active = policy(LOGIN_HOST)
    assert active.is_login_url("https://login.example.test/token")
    assert not active.is_url_allowed("https://login.example.test/token")
    assert not active.is_login_url("https://login.example.test:8443/token")
    assert not active.is_login_url("https://sub.login.example.test/")
    set_active_policy(active)
    file = str(profile(tmp_path, "https://login.example.test"))
    with pytest.raises(ProfileError, match="does not allow"):
        build_manager(file, ["https://login.example.test"])


def test_browser_login_needs_the_scope(tmp_path: Path) -> None:
    set_active_policy(policy(LOGIN_HOST))
    auth = FORM.replace("method: form", "method: browser")
    file = str(profile(tmp_path, "https://app.example.test", auth, ELSEWHERE))
    with pytest.raises(ProfileError, match="runs in the sandbox"):
        build_manager(file, ["https://app.example.test"])


def test_exclusion_wins_over_login_hosts() -> None:
    active = policy(LOGIN_HOST + "exclusions: {hosts: [login.example.test]}\n")
    assert not active.is_login_url("https://login.example.test/")


@pytest.mark.parametrize("entry", ["'*.example.test'", "192.0.2.1", "localhost"])
def test_login_hosts_are_exact_names(entry: str) -> None:
    with pytest.raises(EngagementError, match="login_hosts"):
        policy(SCOPE + f"network: {{allow_host_gateway: true, login_hosts: [{entry}]}}\n")


# --- commands for codes and links -------------------------------------------------


@pytest.mark.parametrize(
    ("hosts", "message"),
    [
        ("", "must name the hosts"),
        (", hosts: [mail.example.test]", r"contacts mail\.example\.test"),
        (", hosts: ['login.example.test:993']", "contacts"),
        (", hosts: [login.example.test]", None),
        (", hosts: []", None),
    ],
)
def test_otp_command_declares_its_hosts(tmp_path: Path, hosts: str, message: str | None) -> None:
    set_active_policy(policy(LOGIN_HOST))
    auth = f"{FORM}, otp_command: {{command: [./code.sh]{hosts}}}"
    file = str(profile(tmp_path, "https://app.example.test", auth))
    if message is None:
        build_manager(file, ["https://app.example.test"])
        return
    with pytest.raises(ProfileError, match=message):
        build_manager(file, ["https://app.example.test"])


def test_no_policy_needs_no_hosts(tmp_path: Path) -> None:
    auth = f"{FORM}, otp_command: {{command: [./code.sh]}}"
    build_manager(
        str(profile(tmp_path, "https://app.example.test", auth)), ["https://app.example.test"]
    )


def test_command_does_not_run_outside_the_window(tmp_path: Path) -> None:
    mark = tmp_path / "ran"
    command = f"[{sys.executable}, -c, \"open('{mark}', 'w'); print('123456')\"]"
    auth = f"{FORM}, otp_command: {{command: {command}}}"
    identity = load_profile(profile(tmp_path, "https://app.example.test", auth)).identities[
        "user_a"
    ]
    hook = identity.auth.otp_command
    set_active_policy(policy(SCOPE + CLOSED))
    with pytest.raises(LoginError, match="closed"):
        run_hook(hook, identity, tmp_path)
    assert not mark.exists()
    set_active_policy(None)
    assert run_hook(hook, identity, tmp_path) == "123456"


# --- addresses --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("address", "extra", "message"),
    [
        (PUBLIC, "", None),
        ("169.254.169.254", "", "metadata"),
        ("127.0.0.1", "", "metadata, local"),
        ("10.0.0.5", "", "private address"),
        (PUBLIC, "exclusions: {networks: [93.184.216.0/24]}\n", "excluded network"),
        (PUBLIC, "exclusions: {hosts: [pay.example.test]}\n", "shares an address"),
        (PUBLIC, "exclusions: {hosts: [gone.example.test]}\n", "is unknown"),
        ("nonsense", "", "not an address"),
    ],
)
def test_every_address_of_a_name_is_checked(
    monkeypatch: pytest.MonkeyPatch, address: str, extra: str, message: str | None
) -> None:
    names(monkeypatch, app_example_test=[address], pay_example_test=[PUBLIC])
    active = policy(SCOPE + extra)
    if message is None:
        assert host_requests.allowed_addresses(active, "app.example.test", 443) == [address]
        return
    with pytest.raises(EngagementError, match=message):
        host_requests.allowed_addresses(active, "app.example.test", 443)


def test_one_closed_address_closes_the_name(monkeypatch: pytest.MonkeyPatch) -> None:
    names(monkeypatch, app_example_test=[PUBLIC, "10.0.0.5"])
    with pytest.raises(EngagementError, match="private address"):
        host_requests.allowed_addresses(policy(SCOPE), "app.example.test", 443)


def test_private_login_host_is_allowed_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    names(monkeypatch, login_example_test=["10.0.0.5"])
    active = policy(LOGIN_HOST)
    assert host_requests.allowed_addresses(active, "login.example.test", 443) == ["10.0.0.5"]


def test_shared_address_can_be_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    names(monkeypatch, app_example_test=[PUBLIC], pay_example_test=[PUBLIC])
    active = policy(
        SCOPE + "exclusions: {hosts: [pay.example.test]}\n"
        "network: {allow_shared_excluded_ips: true}\n"
    )
    assert host_requests.allowed_addresses(active, "app.example.test", 443) == [PUBLIC]


def test_unknown_name_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    names(monkeypatch)
    with pytest.raises(EngagementError, match="does not resolve"):
        host_requests.allowed_addresses(policy(SCOPE), "app.example.test", 443)


def test_connection_goes_to_the_checked_address(app: AuthApp) -> None:
    """The name is not looked up a second time: another answer could lead elsewhere."""
    session = requests.Session()
    session.trust_env = False
    adapter = _PinnedAdapter()
    session.mount("http://", adapter)
    port = app.url.rsplit(":", 1)[1]
    with pytest.raises(requests.ConnectionError):
        session.get(f"http://app.example.test:{port}/public", timeout=5)
    adapter.addresses = ["127.0.0.1"]
    answer = session.get(f"http://app.example.test:{port}/public", timeout=5)
    assert answer.status_code == 200
    assert f"app.example.test:{port}" in app.requests[-1][2]


def test_closed_address_gets_no_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("a connection was tried")

    names(monkeypatch, app_example_test=["169.254.169.254"])
    monkeypatch.setattr(socket.socket, "connect", forbid)
    set_active_policy(policy(SCOPE))
    client = OriginClient({"https://app.example.test"}, verify_tls=True)
    with pytest.raises(LeftOriginError, match=r"169\.254\.169\.254.*nothing was sent"):
        client.request("GET", "https://app.example.test/")


def test_proxy_is_not_used_under_a_policy(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names(monkeypatch, app_example_test=[PUBLIC])
    seen: dict[str, Any] = {}

    def request(_self: Any, *_args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        raise requests.ConnectionError("stop here")

    monkeypatch.setenv("HTTPS_PROXY", app.url)
    monkeypatch.setattr(requests.Session, "request", request)
    set_active_policy(policy(SCOPE))
    client = OriginClient({"https://app.example.test"}, verify_tls=True)
    with pytest.raises(RequestFailedError):
        client.request("GET", "https://app.example.test/")
    assert seen["proxies"] == {}


def test_a_refusal_does_not_repeat_the_link() -> None:
    set_active_policy(policy(SCOPE))
    problem = scope.refusal("https://evil.example.test/magic?token=secret-value")
    assert "https://evil.example.test" in problem
    assert "secret-value" not in problem
    with pytest.raises(TestingWindowClosedError):
        host_requests.require_allowed(policy(SCOPE + CLOSED), "https://app.example.test/")


# --- auth-check -------------------------------------------------------------------


@pytest.mark.parametrize(("extra", "code"), [("", 0), (CLOSED, 1)])
def test_auth_check_follows_the_policy(
    app: AuthApp,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    extra: str,
    code: int,
) -> None:
    rules = tmp_path / "rules.yaml"
    rules.write_text(HEAD + local(app, extra), encoding="utf-8")
    argv = ["--auth-profile", str(profile(tmp_path, app.url)), "--target", app.url]
    assert run_auth_check([*argv, "--engagement", str(rules)]) == code
    if code:
        assert "closed" in capsys.readouterr().err
        assert app.requests == []


# --- NAT64 ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("address", "message"),
    [
        ("64:ff9b::a9fe:a9fe", "metadata"),  # 169.254.169.254
        ("64:ff9b::7f00:1", "metadata, local"),
        ("64:ff9b:1::a9fe:a9fe", "metadata, local or reserved"),
        ("64:ff9b::cb00:7105", "excluded network"),  # 203.0.113.5
        ("64:ff9b::a00:5", "private address"),  # 10.0.0.5
        ("64:ff9b::5db8:d863", "shares an address"),  # 93.184.216.99
    ],
)
def test_a_login_does_not_reach_a_closed_address_through_nat64(
    monkeypatch: pytest.MonkeyPatch, address: str, message: str
) -> None:
    names(monkeypatch, app_example_com=[address], secret_example_com=["93.184.216.99"])
    rules = policy(
        "scope: {hosts: ['*.example.com']}\n"
        "exclusions: {hosts: [secret.example.com], networks: [203.0.113.0/24]}\n"
    )
    with pytest.raises(EngagementError, match=message):
        host_requests.allowed_addresses(rules, "app.example.com", 443)


def test_a_login_works_on_a_network_with_nat64(monkeypatch: pytest.MonkeyPatch) -> None:
    # An IPv6-only machine can only connect to the form that the lookup gave.
    names(monkeypatch, app_example_com=["64:ff9b::5db8:d822"])
    rules = policy("scope: {hosts: ['*.example.com']}\n")
    found = host_requests.allowed_addresses(rules, "app.example.com", 443)
    assert found == ["64:ff9b::5db8:d822"]


def test_this_machine_is_never_looked_for_behind_nat64(monkeypatch: pytest.MonkeyPatch) -> None:
    names(monkeypatch, localhost=["::1", "64:ff9b::7f00:1"])
    rules = policy("scope: {hosts: [localhost]}\nnetwork: {allow_host_gateway: true}\n")
    assert host_requests.allowed_addresses(rules, "localhost", 80) == ["::1", "127.0.0.1"]
