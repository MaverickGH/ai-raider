"""Logins, health and lockout safety against the local application in ``auth_app``."""

from __future__ import annotations

import base64
import dataclasses
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import TYPE_CHECKING, Any

import pytest

from airaider.authn import totp
from airaider.authn.cli import run_auth_check
from airaider.authn.client import Session, _proxies, retry_after
from airaider.authn.login import LoginError, jwt_expiry, run_hook
from airaider.authn.manager import AuthManager, IdentityUnavailableError, session_files
from airaider.authn.profile import ProfileError, load_profile
from airaider.authn.redaction import clear_secrets, redact
from airaider.authn.run import warning_lines
from airaider.authn.sandbox_client import main as sandbox_main
from airaider.config import loader
from airaider.interface.main import main
from airaider.report.authentication import warning_texts
from airaider.tools.authn.tools import _description
from tests.auth_app import PASSWORDS, SEED, AuthApp, check, hold


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path


FORM = "method: form, login_url: /login, username: alice, password: 'env:PW_ALICE'"


@pytest.fixture(autouse=True)
def _secrets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    clear_secrets()
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"PW_{name.upper()}", password)
    monkeypatch.setenv("SEED", SEED)
    monkeypatch.setenv("CLIENT", "client/secret 1")
    # Nothing here waits for a real TOTP step.
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    monkeypatch.setattr(totp, "_MARGIN", 0.0)
    yield
    clear_secrets()


@pytest.fixture
def other() -> Iterator[AuthApp]:
    with AuthApp() as app:
        yield app


@pytest.fixture
def app(other: AuthApp) -> Iterator[AuthApp]:
    with AuthApp(other.url) as application:
        yield application


@pytest.fixture
def manager(app: AuthApp, tmp_path: Path) -> Callable[..., AuthManager]:
    def build(auth: str, extra: str = "", *, check: str = "{url: /me, text: Signed in}") -> Any:
        file = tmp_path / "auth.yaml"
        file.write_text(
            f"version: 1\norigin: {app.url}\ncheck: {check}\n"
            f"identities:\n  user_a:\n    role: customer\n    auth: {{{auth}}}\n{extra}",
            encoding="utf-8",
        )
        return AuthManager(load_profile(file))

    return build


def _stale(manager: AuthManager, name: str = "user_a") -> None:
    manager.state(name).verified_at = 0.0


# --- every method ---------------------------------------------------------


@pytest.mark.parametrize(
    "auth",
    [
        FORM,
        f"{FORM}, username_field: email, password_field: pw",
        "method: json, login_url: /api/login, username: alice, password: 'env:PW_ALICE', "
        "token_path: data.token",
        "method: basic, username: alice, password: 'env:PW_ALICE'",
        "method: oauth2_client_credentials, token_url: /oauth/token, client_id: client-1, "
        "client_secret: 'env:CLIENT'",
        "method: oauth2_password, token_url: /oauth/token, client_id: client-1, "
        "client_secret: 'env:CLIENT', username: alice, password: 'env:PW_ALICE'",
    ],
)
def test_login_methods(manager: Callable[..., AuthManager], auth: str) -> None:
    auth_manager = manager(auth)
    state = auth_manager.check_all()[0]
    assert (state.status, state.reason) == ("ok", "")
    session, version = auth_manager.session("user_a")
    assert version == 1
    assert session.cookies or session.headers


@pytest.mark.parametrize(
    "auth",
    [
        "method: bearer, token: 'env:STORED'",
        "method: api_key, header: X-Api-Key, value: 'env:STORED'",
        "method: cookies, cookies: 'env:STORED_COOKIE'",
        "method: storage_state, file: state.json",
    ],
)
def test_imported_sessions(
    app: AuthApp,
    manager: Callable[..., AuthManager],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    auth: str,
) -> None:
    app.sessions["stored-session-value"] = "alice"
    monkeypatch.setenv("STORED", "stored-session-value")
    monkeypatch.setenv("STORED_COOKIE", "theme=dark; sid=stored-session-value")
    cookie = {"name": "sid", "value": "stored-session-value", "domain": "127.0.0.1", "path": "/"}
    foreign = {"name": "sso", "value": "foreign-session-1", "domain": ".idp.example", "path": "/"}
    file = tmp_path / "state.json"
    file.write_text(json.dumps({"cookies": [cookie, foreign], "origins": []}), encoding="utf-8")
    file.chmod(0o600)
    auth_manager = manager(auth)
    assert auth_manager.check_all()[0].status == "ok"
    session, _ = auth_manager.session("user_a")
    assert "foreign-session-1" not in json.dumps(session.cookies)
    assert redact("x stored-session-value") != "x stored-session-value"


@pytest.mark.parametrize(
    "auth",
    [
        FORM,
        "method: json, login_url: /api/login, username: alice, "
        "password: 'env:PW_ALICE', token_path: data.token",
    ],
)
def test_totp(app: AuthApp, manager: Callable[..., AuthManager], auth: str) -> None:
    app.totp_users.add("alice")
    auth_manager = manager(f"{auth}, totp: {{secret: 'env:SEED'}}")
    assert auth_manager.check_all()[0].status == "ok"
    codes = [code for _, code in app.used_codes]
    assert len(codes) == 1
    assert codes[0] not in redact(f"code {codes[0]} used")


def test_code_used_by_auth_check_does_not_fail_the_scan(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    app.totp_users.add("alice")
    auth = f"{FORM}, totp: {{secret: 'env:SEED'}}"
    assert manager(auth).check_all()[0].status == "ok"
    state = manager(auth).check_all()[0]
    assert (state.status, state.failed_attempts) == ("ok", 0)
    assert len(app.used_codes) == 2


def test_totp_retry_happens_once(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    app.totp_users.add("alice")
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    auth_manager = manager(f"{FORM}, totp: {{secret: 'env:SEED'}}")
    assert auth_manager.check_all()[0].status == "locked"
    assert app.failures["alice"] == 2


def test_missing_second_factor_is_named(app: AuthApp, manager: Callable[..., AuthManager]) -> None:
    app.totp_users.add("alice")
    state = manager(FORM).check_all()[0]
    assert state.status == "failed"
    assert "one-time code" in state.reason


def test_otp_and_magic_link_hooks(
    app: AuthApp, manager: Callable[..., AuthManager], tmp_path: Path
) -> None:
    app.totp_users.add("alice")
    script = tmp_path / "hook.py"
    script.write_text(
        "import os, sys, time\n"
        "from airaider.authn.totp import decode_seed, hotp\n"
        "assert os.environ['AIRAIDER_IDENTITY'] == 'user_a'\n"
        "print(sys.argv[1] if len(sys.argv) > 1 else "
        "hotp(decode_seed(os.environ['SEED']), int(time.time() // 30)))\n",
        encoding="utf-8",
    )
    command = f"'{sys.executable}', hook.py"
    otp = manager(f"{FORM}, otp_command: {{command: [{command}]}}")
    assert otp.check_all()[0].status == "ok"

    link = f"{app.url}/magic/enter?token=link-token-1234"
    magic = manager(
        "method: form, login_url: /magic, username: alice, "
        f"magic_link_command: {{command: [{command}, '{link}']}}"
    )
    assert magic.check_all()[0].status == "ok"

    broken = manager(f"{FORM}, otp_command: {{command: ['./no-such-command']}}")
    assert "OTP command failed" in broken.check_all()[0].reason


def test_magic_link_to_another_host_is_not_opened(
    app: AuthApp, other: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    magic = manager(
        "method: form, login_url: /magic, username: alice, "
        f"magic_link_command: {{command: [echo, '{other.url}/magic/enter?token=link-token-1234']}}"
    )
    state = magic.check_all()[0]
    assert state.status == "failed"
    assert "not a declared origin" in state.reason
    assert other.requests == []


# --- credentials stay on the declared origin ------------------------------


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("/login-foreign-form", "credentials were not sent"),
        ("/login-redirecting", "not a declared origin"),
        ("/login-leaves", "not a declared origin"),
        ("/login-javascript", "no usable login form"),
    ],
)
def test_other_host_never_sees_credentials(
    other: AuthApp, manager: Callable[..., AuthManager], path: str, message: str
) -> None:
    state = manager(FORM.replace("/login", path)).check_all()[0]
    assert state.status == "failed"
    assert message in state.reason
    assert other.requests == []


def test_policy_is_respected(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("airaider.authn.scope.policy_allows", lambda url: "/login" not in url)
    state = manager(FORM).check_all()[0]
    assert "engagement policy" in state.reason
    assert app.logins() == 0


def test_netrc_is_not_used(
    app: AuthApp,
    manager: Callable[..., AuthManager],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login other password from-netrc\n", encoding="utf-8")
    monkeypatch.setenv("NETRC", str(netrc))
    assert manager(FORM).check_all()[0].status == "ok"
    assert not any("Authorization" in seen for _, _, seen in app.requests)


# --- indicator, health, refresh, lockout ----------------------------------


def test_indicator_that_passes_without_login_is_refused(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    state = manager(FORM, check="{url: /public}").check_all()[0]
    assert state.status == "failed"
    assert "passes without a login" in state.reason
    assert app.logins() == 0


def test_expired_session_is_renewed(app: AuthApp, manager: Callable[..., AuthManager]) -> None:
    auth_manager = manager(FORM)
    auth_manager.check_all()
    auth_manager.session("user_a")
    assert app.logins() == 1
    hold(auth_manager, "user_a")
    app.expire_sessions()
    check(auth_manager, *auth_manager.in_use())
    state = auth_manager.state("user_a")
    assert (state.status, state.interruptions, app.logins()) == ("ok", 1, 2)
    assert auth_manager.record()["complete"] is True


def test_token_is_renewed_before_it_expires(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    app.token_lifetime = 20
    auth_manager = manager(
        "method: json, login_url: /api/login, username: alice, password: 'env:PW_ALICE', "
        "token_path: data.token"
    )
    auth_manager.check_all()
    _stale(auth_manager)
    _, version = auth_manager.session("user_a")
    assert version == 2
    assert auth_manager.state("user_a").interruptions == 0


def test_attempts_stop_before_the_account_is_locked(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    auth_manager = manager(FORM)
    for _ in range(10):
        auth_manager.refresh("user_a")
    state = auth_manager.state("user_a")
    assert (state.status, state.failed_attempts, app.failures["alice"]) == ("locked", 2, 2)
    assert "protect the account" in state.reason
    with pytest.raises(IdentityUnavailableError):
        auth_manager.session("user_a")
    assert app.failures["alice"] == 2


def test_wrong_basic_password_counts_as_an_attempt(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    auth_manager = manager("method: basic, username: alice, password: 'env:PW_ALICE'")
    for _ in range(10):
        auth_manager.refresh("user_a")
    assert app.failures["alice"] == 2


def test_server_error_is_not_a_logout(app: AuthApp, manager: Callable[..., AuthManager]) -> None:
    auth_manager = manager(FORM)
    auth_manager.check_all()
    app.status_override = 503
    _stale(auth_manager)
    auth_manager.refresh("user_a")
    state = auth_manager.state("user_a")
    assert (state.status, app.logins()) == ("unverified", 1)
    assert auth_manager.record()["complete"] is False
    app.status_override = None
    auth_manager.refresh("user_a")
    assert state.status == "ok"
    assert app.logins() == 1


def test_lost_identity_stays_in_the_record(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    auth_manager = manager(FORM)
    auth_manager.check_all()
    state = auth_manager.state("user_a")
    hold(auth_manager, "user_a")
    app.expire_sessions()
    app.failures["alice"] = 99
    check(auth_manager, "user_a")
    assert state.status == "lost"
    app.failures["alice"] = 0
    check(auth_manager, "user_a")
    assert state.status == "ok"
    record = auth_manager.record()
    assert record["problems"] == []
    gap = record["gaps"][0]
    assert (gap["identity"], gap["kind"]) == ("user_a", "expired")
    assert gap["from"] < gap["to"]


# --- the session inside the sandbox ---------------------------------------


def test_sandbox_client_compares_identities(
    app: AuthApp,
    other: AuthApp,
    manager: Callable[..., AuthManager],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    auth_manager = manager(
        FORM,
        "  user_b:\n    role: customer\n    auth: {method: json, login_url: /api/login, "
        "username: bob, password: 'env:PW_BOB', token_path: data.token}\n",
    )
    auth_manager.check_all()
    for name in ("user_a", "user_b"):
        session, _ = auth_manager.session(name)
        data = session_files(auth_manager.state(name).identity, session)
        assert data["origin"] == app.url.replace("127.0.0.1", "host.docker.internal")
        # The test has no sandbox, so point the file back to this machine.
        (tmp_path / f"{name}.json").write_text(json.dumps({**data, "origin": app.url}))
    names = ["-i", "user_a", "-i", "user_b", "-i", "anonymous"]
    urls = [f"{app.url}/orders/1001", f"{app.url}/orders/2002"]
    assert sandbox_main(["compare", *names, *urls], tmp_path) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[1] for line in lines[1:4]] == ["200", "403", "401"]
    # Order 2002 is the planted IDOR: every logged-in user can read it.
    assert [line.split()[1] for line in lines[5:8]] == ["200", "200", "401"]
    with pytest.raises(SystemExit, match="nothing was sent"):
        sandbox_main(["request", "-i", "user_a", f"{other.url}/x"], tmp_path)
    assert other.requests == []


def test_cookie_for_another_path_is_sent_there_and_named(
    app: AuthApp, other: AuthApp, manager: Callable[..., AuthManager], tmp_path: Path
) -> None:
    auth_manager = manager(FORM)
    auth_manager.check_all()
    session, _ = auth_manager.session("user_a")
    [sid] = session.cookies
    session.cookies.append({**sid, "name": "admin_sid", "value": "a" * 20, "path": "/admin"})
    data = session_files(auth_manager.state("user_a").identity, session)
    text = json.dumps({**data, "cookies": data["storage_state"]["cookies"], "origin": app.url})
    (tmp_path / "user_a.json").write_text(text, encoding="utf-8")
    sent = {}
    for path in ("/admin/users", "/administrator", "/orders/1001"):
        assert sandbox_main(["request", "-i", "user_a", f"{app.url}{path}"], tmp_path) == 0
        sent[path] = app.requests[-1][2]
    assert all(f"sid={sid['value']}" in headers for headers in sent.values())
    assert [path for path in sent if "admin_sid=" in sent[path]] == ["/admin/users"]
    with pytest.raises(SystemExit, match="nothing was sent"):
        sandbox_main(["request", "-i", "user_a", f"{other.url}/admin/users"], tmp_path)
    assert other.requests == []

    answer = _description("user_a", data)
    assert answer["cookies_not_in_headers_file"] == ["admin_sid (path /admin)"]
    assert "looks logged out" in answer["note"]
    assert "a" * 20 not in json.dumps(answer)
    session.cookies.pop()
    data = session_files(auth_manager.state("user_a").identity, session)
    assert "note" not in _description("user_a", data)


def test_check_that_accepts_a_visitor_costs_no_attempt(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    app.visitors = True
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    state = manager(FORM, check="{url: /me}").check_all()[0]
    assert state.status == "failed"
    assert "add check.user or check.text" in state.reason
    assert (state.failed_attempts, app.logins(), state.session) == (0, 0, None)
    # A check that knows the user goes on working on the same site.
    monkeypatch.setenv("PW_ALICE", PASSWORDS["alice"])
    state = manager(FORM, check="{url: /me, text: Signed in as alice}").check_all()[0]
    assert (state.status, state.reason) == ("ok", "")


# --- auth-check -----------------------------------------------------------


def _check(app: AuthApp, tmp_path: Path, *extra: str) -> int:
    return run_auth_check(
        ["--auth-profile", str(tmp_path / "auth.yaml"), "--target", app.url, *extra]
    )


def test_auth_check_reports_every_identity(
    app: AuthApp,
    manager: Callable[..., AuthManager],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager(FORM)
    assert _check(app, tmp_path) == 0
    assert "user_a [form] logged in" in capsys.readouterr().out

    monkeypatch.setenv("PW_BOB", "wrong-password")
    manager(
        FORM,
        "  user_b:\n    role: customer\n    auth: {method: json, login_url: /api/login, "
        "username: bob, password: 'env:PW_BOB'}\n",
    )
    assert _check(app, tmp_path, "--json") == 1
    out = capsys.readouterr().out
    rows = {row["identity"]: row for row in json.loads(out)["identities"]}
    assert rows["user_a"]["status"] == "ok"
    assert "refused (HTTP 401)" in rows["user_b"]["reason"]
    assert not any(password in out for password in PASSWORDS.values())
    assert app.failures["bob"] == 1


def test_auth_check_is_a_command_of_its_own(
    app: AuthApp,
    manager: Callable[..., AuthManager],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager(FORM)
    profile = str(tmp_path / "auth.yaml")
    argv = ["ai-raider", "auth-check", "--auth-profile", profile, "--target", app.url]
    monkeypatch.setattr("sys.argv", argv)
    with pytest.raises(SystemExit) as stopped:
        main()
    assert stopped.value.code == 0


def test_auth_check_cannot_vouch_for_a_browser_login(
    app: AuthApp, manager: Callable[..., AuthManager], tmp_path: Path
) -> None:
    manager(FORM.replace("method: form", "method: browser"))
    assert _check(app, tmp_path) == 3


def test_auth_check_refuses_an_origin_outside_the_target(
    manager: Callable[..., AuthManager], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manager(FORM)
    argv = ["--auth-profile", str(tmp_path / "auth.yaml"), "--target", "https://app.example.com"]
    assert run_auth_check(argv) == 1
    assert "is not one of the targets" in capsys.readouterr().err


def test_no_answer_is_a_clear_failure(manager: Callable[..., AuthManager], app: AuthApp) -> None:
    auth_manager = manager(FORM)
    app.server.shutdown()
    app.server.server_close()
    started = time.monotonic()
    state = auth_manager.check_all()[0]
    assert state.status == "failed"
    assert "no usable answer" in state.reason
    assert state.failed_attempts == 0
    assert time.monotonic() - started < 10


# --- what counts as an attempt ----------------------------------------------


BASIC = "method: basic, username: alice, password: 'env:PW_ALICE'"


def test_attempt_counts_when_the_server_answers_429(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    auth_manager = manager(BASIC)
    state = auth_manager.state("user_a")
    app.status_with_password = 429
    for _ in range(8):
        auth_manager.refresh("user_a")
        if account := getattr(state, "account", None):
            account.wait_until = 0.0
    assert app.failures["alice"] == 2
    assert (state.status, state.failed_attempts) == ("locked", 2)


def test_retry_after_is_respected_with_a_limit(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    auth_manager = manager(BASIC)
    state = auth_manager.state("user_a")
    app.status_with_password = 429
    auth_manager.refresh("user_a")
    sent = len(app.requests)
    auth_manager.refresh("user_a")
    assert len(app.requests) == sent
    assert "asked to slow down" in state.reason
    assert (state.status, state.failed_attempts) == ("failed", 1)
    app.status_with_password = None
    state.account.wait_until = 0.0
    assert auth_manager.refresh("user_a").status == "ok"
    assert state.failed_attempts == 0

    soon = format_datetime(datetime.now(UTC) + timedelta(seconds=90), usegmt=True)
    assert retry_after("7") == 7
    assert 80 < retry_after(soon) <= 90
    assert retry_after("999999999") == 300
    assert retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 1
    assert retry_after(None) == retry_after("soon") == 30


def test_attempt_counts_when_the_code_command_fails(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    app.totp_users.add("alice")
    auth_manager = manager(f"{FORM}, otp_command: {{command: ['./no-such-command']}}")
    for _ in range(8):
        auth_manager.refresh("user_a")
    assert app.logins() == 2
    assert auth_manager.state("user_a").status == "locked"


def test_basic_password_refused_later_counts_every_request(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    auth_manager = manager(BASIC)
    auth_manager.check_all()
    monkeypatch.setitem(PASSWORDS, "alice", "changed-meanwhile")
    for _ in range(8):
        auth_manager.refresh("user_a")
    assert app.failures["alice"] == 2


def test_identities_of_one_account_share_the_limit(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    auth_manager = manager(FORM, f"  second:\n    role: same person\n    auth: {{{FORM}}}\n")
    for _ in range(4):
        auth_manager.check_all()
    assert app.failures["alice"] == 2
    assert {state.status for state in auth_manager.states.values()} == {"locked"}


# --- whose session is it? ---------------------------------------------------


def test_identities_that_share_an_account_are_reported(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    bob = FORM.replace("alice", "bob").replace("ALICE", "BOB")
    extra = f"  admin:\n    role: administrator\n    auth: {{{FORM.replace('alice', 'Alice')}}}\n"
    monkeypatch.setitem(PASSWORDS, "Alice", PASSWORDS["alice"])
    same = manager(FORM, extra)
    same.check_all()
    assert same.record()["complete"] is True
    assert same.record()["warnings"] == [{"kind": "same_user", "identities": ["user_a", "admin"]}]
    assert "log in with the same user name" in warning_lines(same)[0]

    different = manager(FORM, f"  user_b:\n    role: customer\n    auth: {{{bob}}}\n")
    different.check_all()
    assert different.record()["warnings"] == []

    app.sessions["stored-session-1"] = "alice"
    monkeypatch.setenv("STORED", "stored-session-1")
    key = "method: api_key, header: X-Api-Key, value: 'env:STORED'"
    shared = manager(key, f"  user_b:\n    role: customer\n    auth: {{{key}}}\n")
    shared.check_all()
    assert shared.record()["warnings"] == [
        {"kind": "same_session", "identities": ["user_a", "user_b"]}
    ]


@pytest.mark.parametrize("method", ["form", "json"])
def test_check_that_any_session_may_pass_is_a_warning(
    app: AuthApp,
    manager: Callable[..., AuthManager],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    method: str,
) -> None:
    auth = FORM
    if method == "json":
        auth = FORM.replace("form", "json").replace("/login", "/api/login")
        auth += ", token_path: data.token"
    named = "  user_b:\n    role: customer\n    check: {url: /me, user: '{username}'}\n"
    named += f"    auth: {{{FORM.replace('alice', 'bob').replace('ALICE', 'BOB')}}}\n"
    auth_manager = manager(auth, named, check="{url: /me, absent_text: Log in}")
    assert [state.status for state in auth_manager.check_all()] == ["ok", "ok"]
    warning = {"kind": "check_without_user", "identities": ["user_a"]}
    record = auth_manager.record()
    assert record["warnings"] == [warning]
    assert record["complete"] is True
    assert "the check of user_a has neither user nor text" in warning_lines(auth_manager)[0]
    # It says nothing about two identities that share an account.
    assert auth_manager.same_accounts() == []
    assert warning_texts({"authentication": record}) == []

    assert _check(app, tmp_path) == 0
    assert "Set check.user or check.text" in capsys.readouterr().out
    assert _check(app, tmp_path, "--json") == 0
    assert json.loads(capsys.readouterr().out)["warnings"] == [warning]


@pytest.mark.parametrize(("status", "works"), [(500, True), (503, True), (429, False)])
def test_check_that_fails_for_a_visitor_does_not_stop_the_login(
    app: AuthApp, manager: Callable[..., AuthManager], status: int, works: bool
) -> None:
    app.visitors, app.visitor_status = True, status
    state = manager(FORM).check_all()[0]
    assert (state.status == "ok") is works, state.reason
    assert (app.logins(), state.failed_attempts) == (int(works), 0)


def test_check_can_name_the_expected_user(
    app: AuthApp, manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    check = "{url: /me, user: '{username}'}"
    assert manager(FORM, check=check).check_all()[0].status == "ok"
    app.sessions["stored-session-1"] = "alice"
    monkeypatch.setenv("STORED", "stored-session-1")
    key = "method: api_key, header: X-Api-Key, value: 'env:STORED'"
    for user, status in (("alice", "ok"), ("ALICE", "ok"), ("bob", "failed"), ("ali", "failed")):
        state = manager(key, check=f"{{url: /me, user: {user}}}").check_all()[0]
        assert state.status == status, user
    assert "does not show the expected user" in state.reason
    with pytest.raises(ProfileError, match="has no user name"):
        manager(key, check=check)


# --- limits of commands and network -----------------------------------------


def _hook(manager: Callable[..., AuthManager], code: str, timeout: int = 20) -> AuthManager:
    command = json.dumps([sys.executable, "-c", code])
    return manager(f"{FORM}, otp_command: {{command: {command}, timeout: {timeout}}}")


def _run_hook(auth_manager: AuthManager) -> str:
    identity = auth_manager.state("user_a").identity
    return run_hook(identity.auth.otp_command, identity, auth_manager.profile.path.parent)


def test_hook_timeout_also_ends_child_processes(
    manager: Callable[..., AuthManager], tmp_path: Path
) -> None:
    child = "import time,pathlib; time.sleep(4); pathlib.Path('alive').touch()"
    code = f"import subprocess,sys,time; subprocess.Popen([sys.executable, '-c', {child!r}]); "
    code += "time.sleep(60)"
    started = time.monotonic()
    with pytest.raises(LoginError, match=r"did not finish in 2 s|TimeoutExpired"):
        _run_hook(_hook(manager, code, timeout=2))
    assert time.monotonic() - started < 15
    time.sleep(5)
    assert not (tmp_path / "alive").exists()


def test_hook_output_is_limited(manager: Callable[..., AuthManager]) -> None:
    code = "print('1' * 2_000_000)"
    started = time.monotonic()
    with pytest.raises(LoginError, match="printed more than"):
        _run_hook(_hook(manager, code))
    assert time.monotonic() - started < 15


def test_hook_gets_the_environment_without_model_keys(
    manager: Callable[..., AuthManager], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIRAIDER_LLM", "deepseek/some-model")
    monkeypatch.setattr(loader, "_cached", None)
    hidden = ("LLM_API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY", "DEDUPE_LLM_API_KEY")
    for name in hidden:
        monkeypatch.setenv(name, "model-key-1234")
    monkeypatch.setenv("OP_SESSION_team", "vault")
    code = (
        "import os; print(os.environ['OP_SESSION_team'], os.environ['AIRAIDER_IDENTITY'], "
        "[k for k, v in os.environ.items() if v == 'model-key-1234'])"
    )
    assert _run_hook(_hook(manager, code)) == "vault user_a []"


def test_short_code_is_refused_because_it_cannot_be_masked(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    app.totp_users.add("alice")
    state = _hook(manager, "print(123)").check_all()[0]
    assert "fewer than 4 characters" in state.reason
    assert not any(path == "/login/otp" for _, path, _ in app.requests)


def test_local_login_does_not_use_a_proxy(
    app: AuthApp, other: AuthApp, manager: Callable[..., AuthManager], monkeypatch: Any
) -> None:
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", other.url)
    assert manager(FORM).check_all()[0].status == "ok"
    assert other.requests == []
    assert _proxies("http://app.example.com/")["http"] == other.url


@pytest.mark.parametrize("claims", ['{"exp": 1' + "0" * 400 + "}", '{"exp": ' + "[" * 100_000])
def test_strange_token_does_not_stop_the_login(claims: str) -> None:
    payload = base64.urlsafe_b64encode(claims.encode()).decode().rstrip("=")
    assert jwt_expiry(f"aaaa.{payload}.cccc") is None


def test_session_goes_to_the_declared_host_only(
    app: AuthApp, manager: Callable[..., AuthManager]
) -> None:
    auth_manager = manager(FORM)
    identity = dataclasses.replace(
        auth_manager.state("user_a").identity, origin="https://app.example.com"
    )
    cookie = {
        "name": "sid", "value": "v", "domain": ".example.com", "path": "/", "expires": -1,
        "secure": True, "httpOnly": True, "sameSite": "Lax",
    }  # fmt: skip
    data = session_files(identity, Session(cookies=[cookie]))
    # Without a leading dot a browser keeps the cookie away from other subdomains.
    assert [c["domain"] for c in data["storage_state"]["cookies"]] == ["app.example.com"]
