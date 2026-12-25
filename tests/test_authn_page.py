"""A browser login ends when the login is over, not when the network is quiet.

The same cases run with a real browser in ``test_authn_docker.py``.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import time
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus

import pytest

from airaider.authn import clock, page, totp
from airaider.authn import sandbox as sandbox_module
from airaider.authn.manager import AuthManager, IdentityUnavailableError
from airaider.authn.page import Look, Watch
from airaider.authn.profile import load_profile
from airaider.authn.redaction import clear_secrets
from airaider.authn.sandbox import SandboxAuth
from tests.auth_app import PASSWORDS, SEED, AuthApp
from tests.test_authn_browser import PROFILE, SELECTORS, BrowserSandbox


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


WITH_CODE = {**SELECTORS, "otp": "#code"}


@pytest.fixture(autouse=True)
def _quick(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The same rules with shorter times."""
    clear_secrets()
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"PW_{name.upper()}", password)
    monkeypatch.setenv("SEED", SEED)
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    monkeypatch.setattr(sandbox_module, "_LOOK_PAUSE", 0.03)
    monkeypatch.setattr(sandbox_module, "_LOGIN_LIMIT", 4.0)
    for name, seconds in {
        "_FORM_IS_BACK": 0.2, "_NOTHING_MOVES": 0.6, "_RESTLESS": 0.4, "_FIRST_PAUSE": 0.1,
    }.items():  # fmt: skip
        monkeypatch.setattr(page, name, seconds)
    yield
    clear_secrets()


@pytest.fixture
def app() -> Iterator[AuthApp]:
    with AuthApp() as application:
        yield application


def _sandbox(app: AuthApp, tmp_path: Path) -> tuple[SandboxAuth, BrowserSandbox]:
    profile = tmp_path / "auth.yaml"
    otp = ', totp: {secret: "env:SEED"}'
    profile.write_text(PROFILE.format(url=app.url, otp=otp), encoding="utf-8")
    browser = BrowserSandbox(tmp_path / "box", app.url)
    browser.late = 0.3
    return SandboxAuth(AuthManager(load_profile(profile)), browser), browser  # type: ignore[arg-type]


def _checks(app: AuthApp) -> int:
    return sum(path == "/me" for _, path, _ in app.requests)


@pytest.mark.parametrize("kind", ["redirect", "spa", "noise"])
async def test_late_request_does_not_cost_an_attempt(
    app: AuthApp, tmp_path: Path, kind: str
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    browser.spa, browser.noise = kind == "spa", kind == "noise"
    await sandbox.browser_login("user_a", SELECTORS)
    state = sandbox.manager.state("user_a")
    assert (state.status, state.logins, state.failed_attempts) == ("ok", 1, 0)
    assert app.logins() == 1


async def test_form_that_a_script_builds_is_waited_for(app: AuthApp, tmp_path: Path) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    browser.form_at = time.monotonic() + 1.0
    await sandbox.browser_login("user_a", SELECTORS)
    assert app.logins() == 1


async def test_error_page_of_the_proxy_is_opened_again(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The proxy answers under the address of a site that it cannot reach."""
    monkeypatch.setattr(sandbox_module, "_FORM_LIMIT", 5.0)
    sandbox, browser = _sandbox(app, tmp_path)
    browser.answers = [502, 400]
    await sandbox.browser_login("user_a", SELECTORS)
    assert (browser.opened, app.logins()) == (3, 1)


async def test_page_that_stays_an_error_costs_no_attempt(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox_module, "_FORM_LIMIT", 1.0)
    sandbox, browser = _sandbox(app, tmp_path)
    browser.answers = [502] * 50
    with pytest.raises(IdentityUnavailableError, match="answered HTTP 502"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert browser.opened <= 6
    browser.answers = [429]
    with pytest.raises(IdentityUnavailableError, match="slow down"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert sandbox.manager.paused_for("user_a") > 60
    assert browser.sent == []
    assert sandbox.manager.state("user_a").failed_attempts == 0


@pytest.mark.parametrize("spa", [False, True])
async def test_code_is_typed_only_into_its_field(app: AuthApp, tmp_path: Path, spa: bool) -> None:
    app.totp_users.add("alice")
    sandbox, browser = _sandbox(app, tmp_path)
    browser.spa = spa
    await sandbox.browser_login("user_a", WITH_CODE)
    assert [path for path, _ in browser.sent] == ["/login", "/login/otp"]
    assert len(app.used_codes) == 1
    assert sandbox.manager.state("user_a").status == "ok"


async def test_no_code_is_used_if_the_site_does_not_ask(app: AuthApp, tmp_path: Path) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    await sandbox.browser_login("user_a", WITH_CODE)
    assert [path for path, _ in browser.sent] == ["/login"]


async def test_code_field_that_never_appears_uses_no_code(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.totp_users.add("alice")
    sandbox, browser = _sandbox(app, tmp_path)
    monkeypatch.setattr(sandbox_module, "_LOGIN_LIMIT", 1.5)
    with pytest.raises(IdentityUnavailableError, match="one-time code did not appear"):
        await sandbox.browser_login("user_a", {**SELECTORS, "otp": "#other"})
    assert [path for path, _ in browser.sent] == ["/login"]
    assert sandbox.manager.state("user_a").failed_attempts == 1


@pytest.mark.parametrize("spa", [False, True])
async def test_wrong_password_is_noticed_before_the_limit(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spa: bool
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    monkeypatch.setattr(sandbox_module, "_LOGIN_LIMIT", 60.0)
    sandbox, browser = _sandbox(app, tmp_path)
    browser.spa = spa
    started = time.monotonic()
    with pytest.raises(IdentityUnavailableError, match="still shows its form"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert time.monotonic() - started < 30
    assert app.failures["alice"] == 1
    assert sandbox.manager.state("user_a").failed_attempts == 1


async def test_session_that_is_only_in_local_storage_ends_with_the_reason(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check sends cookies, so it cannot confirm such a session."""
    monkeypatch.setattr(sandbox_module, "_LOGIN_LIMIT", 60.0)
    sandbox, browser = _sandbox(app, tmp_path)
    browser.spa = browser.token_only = True
    started = time.monotonic()
    with pytest.raises(
        IdentityUnavailableError, match="logged in, but the check answered HTTP 302"
    ):
        await sandbox.browser_login("user_a", SELECTORS)
    assert time.monotonic() - started < 30
    assert sandbox.manager.state("user_a").failed_attempts == 1


async def test_cancel_while_waiting_cleans_up(app: AuthApp, tmp_path: Path) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    browser.late = 30.0
    task = asyncio.create_task(sandbox.browser_login("user_a", SELECTORS))
    async with asyncio.timeout(20):
        while not any(at["at"].get("clicked") for at in browser.pages.values()):
            await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert browser.pages == {}
    assert sandbox.manager.state("user_a").failed_attempts == 1
    assert not sandbox._browser_lock.locked()


async def test_check_that_asks_to_slow_down_is_not_asked_again(
    app: AuthApp, tmp_path: Path
) -> None:
    sandbox, _ = _sandbox(app, tmp_path)
    handle = app.handle

    def slow_down(handler: Any, method: str) -> None:
        # The check without a login passes first; the pause is longer than the limit.
        app.status_override = 429 if app.logins() else None
        handle(handler, method)

    app.handle = slow_down  # type: ignore[method-assign]
    with pytest.raises(IdentityUnavailableError, match="slow down"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert _checks(app) == 2  # without a login, and the one that got the 429
    state = sandbox.manager.state("user_a")
    assert state.failed_attempts == 1
    assert state.account.wait_until > clock.now()


async def test_short_pause_is_waited_for(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox, _ = _sandbox(app, tmp_path)
    monkeypatch.setattr(sandbox_module, "_LOGIN_LIMIT", 20.0)
    accept, asked = sandbox.manager.accept_browser_state, []

    def busy_once(name: str, state: str) -> None:
        asked.append(time.monotonic())
        if len(asked) == 1:
            sandbox.manager.slow_down(name, 1.0)
        accept(name, state)

    monkeypatch.setattr(sandbox.manager, "accept_browser_state", busy_once)
    await sandbox.browser_login("user_a", SELECTORS)
    assert len(asked) == 2
    assert asked[1] - asked[0] >= 0.95
    assert app.logins() == 1


async def test_429_of_the_login_itself_stops_the_account(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    look = browser._look

    def refused(session: str, steps: list[list[str]]) -> str:
        rows, state = look(session, steps).split("\n")
        parsed = json.loads(rows)
        for row in parsed[0]["result"]["requests"]:
            row.update(status=429, responseHeaders={"Retry-After": "120"})
        return f"{json.dumps(parsed)}\n{state}"

    monkeypatch.setattr(browser, "_look", refused)
    for _ in range(3):
        with pytest.raises(IdentityUnavailableError, match="slow down"):
            await sandbox.browser_login("user_a", SELECTORS)
    assert len(browser.sent) == 1
    assert sandbox.manager.paused_for("user_a") > 60


async def test_useless_check_is_refused_before_the_password_leaves(
    app: AuthApp, tmp_path: Path
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    file = tmp_path / "auth.yaml"
    text = file.read_text(encoding="utf-8").replace("/me, text: Signed in", "/public, text: Wel")
    file.write_text(text, encoding="utf-8")
    sandbox = SandboxAuth(AuthManager(load_profile(file)), browser)  # type: ignore[arg-type]
    with pytest.raises(IdentityUnavailableError, match="proves nothing"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert browser.sent == []
    assert sandbox.manager.state("user_a").failed_attempts == 0


# --- the decisions, with the real times --------------------------------------


@pytest.fixture
def _real_times(monkeypatch: pytest.MonkeyPatch, _quick: None) -> None:
    for name, seconds in {
        "_FORM_IS_BACK": 1.5, "_NOTHING_MOVES": 4.0, "_RESTLESS": 5.0, "_FIRST_PAUSE": 1.0,
    }.items():  # fmt: skip
        monkeypatch.setattr(page, name, seconds)


BEFORE = Look("/login", "1", complete=True, state="{}", code_field=False, form=True)


def _run(looks: dict[float, Look], *, code: bool = False) -> tuple[list[float], str, float]:
    """Times of the checks, all refused, and how and when the watching ended."""
    watch, now, look, asked = Watch(BEFORE, expects_code=code), 0.0, BEFORE, []
    while now < 20:
        now = round(now + 0.3, 1)
        look = next((v for t, v in reversed(looks.items()) if t <= now), look)
        action = watch.step(look, now)
        if action == "ask":
            asked.append(now)
            watch.asked(now, refused=True)
        elif action != "wait":
            return asked, action, now
    return asked, "limit", now


@pytest.mark.usefixtures("_real_times")
def test_page_that_did_not_move_is_never_checked() -> None:
    assert _run({}) == ([], "limit", 20.1)
    busy = replace(BEFORE, busy=True)
    assert _run({0.5: busy}) == ([], "limit", 20.1)


@pytest.mark.usefixtures("_real_times")
def test_checks_are_few_even_if_the_page_never_rests() -> None:
    looks = {n * 0.3: replace(BEFORE, state=str(n)) for n in range(70)}
    asked, end, _ = _run(looks)
    assert end == "limit"
    assert 2 <= len(asked) <= 6
    # Not even one that loads itself again all the time.
    looks = {n * 0.3: replace(BEFORE, document=str(n), answer=200) for n in range(2, 70)}
    asked, _, _ = _run(looks)
    assert len(asked) <= 10
    assert min(b - a for a, b in itertools.pairwise(asked)) >= 0.99


@pytest.mark.usefixtures("_real_times")
def test_refusal_is_noticed_in_seconds() -> None:
    again = replace(BEFORE, document="2", answer=200)
    asked, end, at = _run({2.0: again})
    assert (end, len(asked)) == ("again", 1)
    assert at < 5
    _, end, at = _run({2.0: replace(BEFORE, answer=401)})
    assert end == "again"
    assert at < 5


@pytest.mark.usefixtures("_real_times")
def test_a_changed_cookie_alone_does_not_end_a_login() -> None:
    """A click counter writes a cookie at once; the request of the login comes later."""
    counted = replace(BEFORE, state="counter")
    assert _run({0.3: counted})[1] == "limit"
    home = replace(counted, document="2", url="/home", form=False, answer=200)
    asked, _, _ = _run({0.3: counted, 6.0: home})
    # The new page is checked at once and not after the pause.
    assert any(6.0 <= moment <= 7.0 for moment in asked)


@pytest.mark.usefixtures("_real_times")
def test_late_code_field_is_waited_for() -> None:
    answered = replace(BEFORE, form=False, answer=200)
    field = replace(answered, code_field=True)
    assert _run({1.0: answered, 15.0: field}, code=True)[1:] == ("code", 15.0)
    assert _run({1.0: answered})[1] == "idle"


@pytest.mark.parametrize("secret", ["pw secret&é", 'a"b\\c', "plain-secret"])
def test_request_with_the_password_is_found(secret: str) -> None:
    bodies = [
        f"u=bob&p={quote_plus(secret)}", f"p={quote(secret)}&x=1",
        f"p={quote_plus(secret, encoding='latin-1')}", json.dumps({"p": secret}),
        json.dumps({"p": secret}, ensure_ascii=False),
    ]  # fmt: skip
    for body in bodies:
        rows = [
            {"requestId": "1", "postData": "event=click", "status": 204},
            {"requestId": "2", "postData": body},
        ]
        assert page._requests(rows, secret) == (True, 0, None)
        # The redirect after it has the same id, and the status.
        rows.append({"requestId": "2", "status": 200, "responseHeaders": {}})
        assert page._requests(rows, secret) == (False, 200, None)


def test_changing_page_gives_no_look() -> None:
    good = [
        {"success": True, "result": {"requests": []}},
        {"success": True, "result": {"result": [1.5, "complete", "http://x/"]}},
        {"success": False, "result": None},
        {"success": True, "result": {"visible": True}},
        {"success": True, "result": {}},
    ]
    look = page.read_look(json.dumps(good), "{}", "secret")
    assert look is not None
    assert (look.form, look.code_field, look.complete) == (False, True, True)
    for row in (0, 1, 4):
        broken = [dict(item) for item in good]
        broken[row] = {"success": False, "result": None, "error": "context was destroyed"}
        assert page.read_look(json.dumps(broken), "{}", "secret") is None
    assert page.read_look("", "", "secret") is None
    assert page.read_look(json.dumps(good), "{", "secret") is None


def test_local_storage_of_this_machine_keeps_its_origin() -> None:
    entry = {"origin": "http://host.docker.internal:81", "localStorage": []}
    state = json.dumps({"cookies": [], "origins": [entry, {"origin": "https://other.example"}]})
    changed = json.loads(sandbox_module._to_host(state, "host.docker.internal", "127.0.0.1"))
    assert [e["origin"] for e in changed["origins"]] == [
        "http://127.0.0.1:81", "https://other.example",
    ]  # fmt: skip
