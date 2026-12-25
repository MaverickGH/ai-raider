"""Browser logins never mix identities, lose count or leave a password behind.

``FakeSandbox`` runs a stand-in for agent-browser that keeps one cookie jar per browser
session, as the real one does. The same is checked in the real sandbox image by
``test_authn_docker.py``.
"""

from __future__ import annotations

import asyncio
import json
import re
import shlex
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from agents.sandbox.types import ExecResult

from airaider.authn import totp
from airaider.authn.manager import AuthManager, IdentityUnavailableError
from airaider.authn.profile import load_profile
from airaider.authn.redaction import clear_secrets
from airaider.authn.sandbox import SandboxAuth
from tests.auth_app import PASSWORDS, SEED, AuthApp
from tests.test_authn_run import FakeSandbox


if TYPE_CHECKING:
    from collections.abc import Iterator


PROFILE = """
version: 1
origin: {url}
check: {{url: /me, text: Signed in}}
max_login_attempts: 3
identities:
  admin:
    role: administrator
    auth: {{method: browser, login_url: /login, username: root, password: "env:PW_ROOT"}}
  user_a:
    role: customer
    auth: {{method: browser, login_url: /login, username: alice, password: "env:PW_ALICE"{otp}}}
"""
SELECTORS = {"username": "#u", "password": "#p", "submit": "#go"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class BrowserSandbox(FakeSandbox):
    """A sandbox whose browser keeps cookies per session until that session is closed."""

    def __init__(self, root: Path, url: str) -> None:
        super().__init__(root)
        self.url = url
        self.pages: dict[str, dict[str, dict[str, str]]] = {}
        self.fail = ""
        self.time_out = ""

    async def exec(self, *command: str, timeout: float | None = None) -> ExecResult:
        line = command[0] if len(command) == 1 else shlex.join(command)
        typed = re.fullmatch(r"value=\$\(cat (\S+)\); rm -f \S+; (agent-browser .*)", line)
        if typed is not None:
            if self.time_out == "type":
                raise TimeoutError(line)
            file = Path(self._local(typed.group(1)))
            value = file.read_text(encoding="utf-8")
            file.unlink()
            line = typed.group(2).replace('"$value"', shlex.quote(value))
        if not line.startswith("agent-browser "):
            return await super().exec(*command, timeout=timeout)
        await asyncio.sleep(0)  # another login may run now
        _, _, session, *arguments = shlex.split(line)
        output = await asyncio.to_thread(self._browse, session, arguments)
        if self.time_out == arguments[0]:
            raise TimeoutError(line)
        failed = self.fail == arguments[0]
        return ExecResult(
            stdout=output.encode(), stderr=b"cannot do that" * failed, exit_code=int(failed)
        )

    def _browse(self, session: str, arguments: list[str]) -> str:
        if arguments[0] == "close":
            self.pages.pop(session, None)
            return ""
        page = self.pages.setdefault(session, {"fields": {}, "cookies": {}, "at": {}})
        match arguments:
            case ["open", url]:
                page["at"]["url"] = url
            case ["get", "url"]:
                return page["at"]["url"]
            case ["get", "count", selector]:
                return "0" if selector == "#missing" else "1"
            case ["fill", selector, value]:
                page["fields"][selector] = value
            case ["click", _]:
                self._submit(page)
            case ["state", "save", path]:
                cookies = [
                    {"name": k, "value": v, "domain": "host.docker.internal", "path": "/"}
                    for k, v in page["cookies"].items()
                ]
                state = json.dumps({"cookies": cookies, "origins": []})
                Path(self._local(path)).write_text(state, encoding="utf-8")
        return ""

    def _submit(self, page: dict[str, dict[str, str]]) -> None:
        form = {"csrf": "tok", "email": page["fields"]["#u"], "pw": page["fields"]["#p"]}
        request = urllib.request.Request(  # noqa: S310 - the local application
            f"{self.url}/login", data=urllib.parse.urlencode(form).encode()
        )
        try:
            answer: Any = urllib.request.build_opener(_NoRedirect).open(request)
        except urllib.error.HTTPError as exc:
            answer = exc
        for header in answer.headers.get_all("Set-Cookie") or []:
            name, value = header.split(";")[0].split("=", 1)
            page["cookies"][name] = value


@pytest.fixture(autouse=True)
def _secrets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    clear_secrets()
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"PW_{name.upper()}", password)
    monkeypatch.setenv("SEED", SEED)
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    yield
    clear_secrets()


@pytest.fixture
def app() -> Iterator[AuthApp]:
    with AuthApp() as application:
        yield application


def _sandbox(app: AuthApp, tmp_path: Path, otp: str = "") -> tuple[SandboxAuth, BrowserSandbox]:
    profile = tmp_path / "auth.yaml"
    profile.write_text(PROFILE.format(url=app.url, otp=otp), encoding="utf-8")
    browser = BrowserSandbox(tmp_path / "workspace", app.url)
    session: Any = browser
    return SandboxAuth(AuthManager(load_profile(profile)), session), browser


def _owner(app: AuthApp, sandbox: SandboxAuth, name: str) -> list[str]:
    session = sandbox.manager.state(name).session
    assert session is not None
    return [app.sessions[c["value"]] for c in session.cookies if c["name"] == "sid"]


def _left_behind(browser: BrowserSandbox) -> list[str]:
    folder = browser.root / ".ai-raider-auth"
    files = [file.name for file in folder.iterdir()] if folder.exists() else []
    return [*browser.pages, *(n for n in files if n.endswith((".fill", ".browser.json")))]


async def test_logins_at_the_same_time_do_not_mix_identities(tmp_path: Path, app: AuthApp) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    await asyncio.gather(
        sandbox.browser_login("user_a", SELECTORS), sandbox.browser_login("admin", SELECTORS)
    )
    assert _owner(app, sandbox, "user_a") == ["alice"]
    assert _owner(app, sandbox, "admin") == ["root"]
    assert _left_behind(browser) == []


async def test_failed_login_leaves_no_session_for_the_next_identity(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ROOT", "wrong-password")
    sandbox, browser = _sandbox(app, tmp_path)
    browser.fail = "state"  # alice is logged in, then saving the state fails
    with pytest.raises(IdentityUnavailableError, match="cannot do that"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert "alice" in app.sessions.values()
    browser.fail = ""
    with pytest.raises(IdentityUnavailableError):
        await sandbox.browser_login("admin", SELECTORS)
    assert sandbox.manager.state("admin").session is None
    assert _left_behind(browser) == []


@pytest.mark.parametrize("step", ["type", "click"])
async def test_timeout_counts_and_removes_the_password(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    sandbox, browser = _sandbox(app, tmp_path)
    browser.time_out = step
    for _ in range(6):
        with pytest.raises(IdentityUnavailableError):
            await sandbox.browser_login("user_a", SELECTORS)
        assert _left_behind(browser) == []
    state = sandbox.manager.state("user_a")
    assert (state.status, state.failed_attempts) == ("locked", 3)
    assert app.failures.get("alice", 0) == (3 if step == "click" else 0)
    assert "stopped after 3" in state.reason
    assert "wrong-password" not in state.reason


async def test_cancelled_login_is_cleaned_up(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    started = asyncio.Event()

    async def settle() -> None:
        started.set()
        await asyncio.sleep(30)

    monkeypatch.setattr(sandbox, "_settle", settle)
    task = asyncio.create_task(sandbox.browser_login("user_a", SELECTORS))
    await asyncio.wait_for(started.wait(), 20)
    assert _left_behind(browser) != []
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _left_behind(browser) == []
    state = sandbox.manager.state("user_a")
    assert (state.status, state.failed_attempts) == ("failed", 1)


async def test_failed_code_after_the_password_counts(tmp_path: Path, app: AuthApp) -> None:
    sandbox, _ = _sandbox(app, tmp_path, ", otp_command: {command: ['./no-such-command']}")
    for _ in range(5):
        with pytest.raises(IdentityUnavailableError):
            await sandbox.browser_login("user_a", {**SELECTORS, "otp": "#code"})
    assert app.logins() == 3
    assert sandbox.manager.state("user_a").status == "locked"


async def test_wrong_selector_costs_no_attempt(tmp_path: Path, app: AuthApp) -> None:
    sandbox, _ = _sandbox(app, tmp_path)
    for _ in range(4):
        with pytest.raises(IdentityUnavailableError, match="password selector"):
            await sandbox.browser_login("user_a", {**SELECTORS, "password": "#missing"})
    assert sandbox.manager.state("user_a").failed_attempts == 0
    assert (await sandbox.browser_login("user_a", SELECTORS))["name"] == "user_a"


async def test_failed_repeated_login_does_not_hide_the_end_of_the_session(
    tmp_path: Path, app: AuthApp
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    await sandbox.browser_login("user_a", SELECTORS)
    browser.time_out = "click"
    for _ in range(4):
        with pytest.raises(IdentityUnavailableError):
            await sandbox.browser_login("user_a", SELECTORS)
    state = sandbox.manager.state("user_a")
    assert state.status == "locked"
    # The first session still works, and its end is still noticed.
    assert sandbox.manager.refresh("user_a").status == "ok"
    app.expire_sessions()
    assert sandbox.manager.refresh("user_a").status == "lost"
    assert state.session is None
    assert [gap["to"] for gap in sandbox.manager.record()["gaps"]] == [None]
