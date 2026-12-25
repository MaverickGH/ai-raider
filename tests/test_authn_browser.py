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
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from agents.sandbox.types import ExecResult

from airaider.authn import sandbox as sandbox_module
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
FOREIGN = "https://sso.example/login"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class BrowserSandbox(FakeSandbox):
    """A sandbox whose browser keeps cookies per session until that session is closed.

    ``late``: the page sends its request this long after the click, by script.
    ``spa``: the document stays when the answer comes. ``noise``: the page never rests.
    """

    def __init__(self, root: Path, url: str) -> None:
        super().__init__(root)
        self.url = url
        self.pages: dict[str, dict[str, dict[str, Any]]] = {}
        self.late = 0.0
        #: A script builds the form at this time.
        self.form_at = 0.0
        #: Status of the login page each time it is opened, then 200.
        self.answers: list[int] = []
        self.opened = 0
        self.spa = False
        self.noise = False
        #: The application keeps its session in localStorage only.
        self.token_only = False
        self.sent: list[tuple[str, str]] = []
        #: Types of the fields that are not what they should be, and buttons elsewhere.
        self.types: dict[str, str] = {}
        self.other_form: set[str] = set()
        #: Fields that are hidden or disabled, until this time.
        self.closed: set[str] = set()
        self.opens_at = float("inf")
        #: The first page asks for the code as well.
        self.code_first = False
        self.posts_to = ""
        #: The page goes to another site when this was typed, or at this time.
        self.leaves_after = ""
        self.leaves_at = float("inf")
        #: Cookies that the login page gives to everybody.
        self.visitor: dict[str, str] = {}
        self.typed: list[tuple[str, str]] = []
        self.lines: list[str] = []
        self.fail = ""
        self.time_out = ""

    async def exec(self, *command: str, timeout: float | None = None) -> ExecResult:
        line = command[0] if len(command) == 1 else shlex.join(command)
        self.lines.append(line)
        typed = re.fullmatch(
            r"\{ rm -f \S+; agent-browser --session (\S+) eval --stdin --json; \} < (\S+)", line
        )
        if typed is not None:
            file = Path(self._local(typed[2]))
            script = file.read_text(encoding="utf-8")
            if self.time_out == "type" and '"type": "password"' in script:
                raise TimeoutError(line)
            file.unlink()
            return self._answer(await asyncio.to_thread(self._step, typed[1], script))
        if check := re.fullmatch(
            r"printf %s (.*) \| agent-browser --session (\S+) eval --stdin --json", line, re.S
        ):
            await asyncio.sleep(0)
            [script] = shlex.split(check[1])
            return self._answer(await asyncio.to_thread(self._step, check[2], script))
        if press := re.fullmatch(
            r"printf %s (.*) \| agent-browser --session (\S+) batch --bail --json; true", line, re.S
        ):
            [text] = shlex.split(press[1])
            (_, script), action = json.loads(text)
            kind, detail = await asyncio.to_thread(self._step, press[2], script)
            if kind != "ok":
                error = f"Uncaught Error: ai-raider-stop {kind} {detail} end"
                rows = [{"success": False, "error": error}]
            else:
                await asyncio.to_thread(self._browse, press[2], action)
                if self.time_out == action[0]:
                    raise TimeoutError(line)
                rows = [{"success": True}, {"success": True}]
            return ExecResult(stdout=json.dumps(rows).encode(), stderr=b"", exit_code=0)
        batch = re.fullmatch(
            r"mkdir .*?; rm -f \S+; printf %s (.*) \| agent-browser --session (\S+) batch --json.*",
            line,
            re.S,
        )
        if batch is not None:
            await asyncio.sleep(0)
            if self.time_out == "state":
                raise TimeoutError(line)
            [steps] = shlex.split(batch[1])
            output = await asyncio.to_thread(self._look, batch[2], json.loads(steps))
            return ExecResult(stdout=output.encode(), stderr=b"", exit_code=0)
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

    def _answer(self, result: tuple[str, str]) -> ExecResult:
        text = json.dumps({"success": True, "data": {"result": result}})
        return ExecResult(stdout=text.encode(), stderr=b"", exit_code=0)

    def _step(self, session: str, script: str) -> tuple[str, str]:  # noqa: PLR0911
        """What ``_SCRIPT`` of ``page.py`` does; that itself runs in the live tests."""
        a = json.loads(re.search(r"const a = (.*);\n", script)[1])  # type: ignore[index]
        page = self.pages[session]
        if time.monotonic() > self.leaves_at:
            page["at"]["url"] = FOREIGN
        here = "/".join(page["at"]["url"].split("/")[:3])
        if here not in a["origins"]:
            return "origin", here
        late = time.monotonic() < self.form_at or page["at"]["status"] >= 400
        for kind, selector in a["fields"]:
            if selector == "#missing" or late:
                return "missing", kind
        fields = dict(a["fields"])
        for kind, wanted in a["inputs"]:
            if kind in fields and wanted not in ("", self.types.get(fields[kind], "password")):
                return "field", kind
        if a["same_form"] and fields["submit"] in self.other_form:
            return "form", "-"
        if self.posts_to and self.posts_to not in a["origins"]:
            return "target", self.posts_to
        for kind in [a["type"]] if a["type"] else a.get("takes", []):
            if fields[kind] in self.closed and time.monotonic() < self.opens_at:
                return "closed", kind
        if a["type"]:
            page["fields"][fields[a["type"]]] = a["value"]
            self.typed.append((a["type"], a["value"]))
            if a["type"] == self.leaves_after:
                page["at"]["url"] = FOREIGN
        return "ok", ""

    def _browse(self, session: str, arguments: list[str]) -> str:
        if arguments[0] == "close":
            closed = self.pages.pop(session, None)
            if closed is not None and (timer := closed["at"].get("timer")) is not None:
                timer.cancel()
            return ""
        start = {
            "document": 1, "form": True, "code": self.code_first, "requests": [], "token": ""
        }  # fmt: skip
        page = self.pages.setdefault(session, {"fields": {}, "cookies": {}, "at": start})
        match arguments:
            case ["open", url]:
                page["at"]["url"] = url
                page["at"]["status"] = self.answers.pop(0) if self.answers else 200
                page["cookies"].update(self.visitor)
                self.opened += 1
            case ["get", "url"]:
                return page["at"]["url"]
            case ["network", "requests", "--json"]:
                headers = {"Retry-After": "120"}
                row = {"resourceType": "Document", "status": page["at"]["status"]}
                return json.dumps({"data": {"requests": [{**row, "responseHeaders": headers}]}})
            case ["network", "requests", "--clear"]:
                page["at"]["requests"] = []
            case ["click", _]:
                fields = {"email": page["fields"]["#u"], "pw": page["fields"]["#p"]}
                self._later(page, "/login", fields)
            case ["press", "Enter"]:
                self._later(page, "/login/otp", {"code": page["fields"]["#code"]})
        return ""

    def _look(self, session: str, steps: list[list[str]]) -> str:
        page = self.pages[session]
        at = page["at"]
        if self.noise:
            page["cookies"]["seen"] = str(time.monotonic_ns())
        rows: list[dict[str, Any]] = []
        for step in steps:
            result: dict[str, Any] | None = {}
            match step:
                case ["network", "requests"]:
                    result = {"requests": [dict(row) for row in at["requests"]]}
                case ["eval", _]:
                    result = {"result": [at["document"], "complete", at["url"]]}
                case ["is", "visible", selector]:
                    shown = {"#code": at["code"], "#p": at["form"]}.get(selector)
                    result = {"visible": True} if shown else None
                case ["state", "save", _] if self.fail == "state" and at["document"] > 1:
                    result = None
            rows.append({"success": result is not None, "result": result})
        cookies = [
            {"name": k, "value": v, "domain": "host.docker.internal", "path": "/"}
            for k, v in page["cookies"].items()
        ]
        stored = [{"name": "token", "value": at["token"]}] if at["token"] else []
        origin = self.url.replace("127.0.0.1", "host.docker.internal")
        state = {"cookies": cookies, "origins": [{"origin": origin, "localStorage": stored}]}
        return f"{json.dumps(rows)}\n{json.dumps(state)}"

    def _later(self, page: dict[str, dict[str, Any]], path: str, fields: dict[str, str]) -> None:
        page["at"]["clicked"] = True
        if self.late:
            timer = threading.Timer(self.late, self._submit, (page, path, fields))
            timer.daemon = True
            page["at"]["timer"] = timer
            timer.start()
        else:
            self._submit(page, path, fields)

    def _submit(self, page: dict[str, dict[str, Any]], path: str, fields: dict[str, str]) -> None:
        body = urllib.parse.urlencode({"csrf": "tok", **fields})
        self.sent.append((path, body))
        row: dict[str, Any] = {"requestId": str(len(self.sent)), "postData": body}
        page["at"]["requests"].append(row)
        sent = "; ".join(f"{k}={v}" for k, v in page["cookies"].items())
        request = urllib.request.Request(  # noqa: S310 - the local application
            f"{self.url}{path}", data=body.encode(), headers={"Cookie": sent}
        )
        try:
            answer: Any = urllib.request.build_opener(_NoRedirect).open(request)
        except urllib.error.HTTPError as exc:
            answer = exc
        for header in answer.headers.get_all("Set-Cookie") or []:
            name, value = header.split(";")[0].split("=", 1)
            if self.token_only:
                page["at"]["token"] = value
            else:
                page["cookies"][name] = value
        text = answer.read().decode()
        page["at"].update(
            form='name="pw"' in text,
            code='name="code"' in text,
            document=page["at"]["document"] + (not self.spa),
        )
        row.update(
            status=200 if answer.status == 302 else answer.status,
            responseHeaders=dict(answer.headers),
        )


@pytest.fixture(autouse=True)
def _secrets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    clear_secrets()
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"PW_{name.upper()}", password)
    monkeypatch.setenv("SEED", SEED)
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    monkeypatch.setattr(sandbox_module, "_LOOK_PAUSE", 0.05)
    monkeypatch.setattr(sandbox_module, "_FORM_LIMIT", 0.5)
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
    with pytest.raises(IdentityUnavailableError, match="does not show the state"):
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

    async def wait(*_args: Any) -> bool:
        started.set()
        await asyncio.sleep(30)
        return True

    monkeypatch.setattr(sandbox, "_wait_for_login", wait)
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
    app.totp_users.add("alice")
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


# --- where a secret may be typed ------------------------------------------------


@pytest.mark.parametrize(
    ("trap", "message", "attempts"),
    [
        ({"form_at": 1e9, "leaves_at": 0.2}, "browser is on https://sso.example,", 0),
        ({"leaves_after": "username"}, "browser is on https://sso.example,", 0),
        ({"leaves_after": "password"}, "browser is on https://sso.example,", 1),
        ({"posts_to": "https://sso.example"}, "posts to https://sso.example,", 0),
    ],
)
async def test_page_of_another_origin_gets_no_password(
    tmp_path: Path, app: AuthApp, trap: dict[str, Any], message: str, attempts: int
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    for name, value in trap.items():
        setattr(browser, name, value + time.monotonic() if name == "leaves_at" else value)
    with pytest.raises(IdentityUnavailableError, match=message) as failed:
        await sandbox.browser_login("user_a", SELECTORS)
    assert "declare it as auth_origin" in str(failed.value)
    assert browser.sent == []
    assert ("password" in dict(browser.typed)) is bool(attempts)
    assert sandbox.manager.state("user_a").failed_attempts == attempts
    assert _left_behind(browser) == []


async def test_page_that_leaves_during_the_command_for_the_code_gets_no_code(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.totp_users.add("alice")
    sandbox, browser = _sandbox(app, tmp_path, ', totp: {secret: "env:SEED"}')

    def slow_code(*_args: Any) -> str:
        browser.leaves_at = 0.0
        return "424242"

    monkeypatch.setattr(sandbox_module, "one_time_code", slow_code)
    with pytest.raises(IdentityUnavailableError, match=r"browser is on https://sso\.example,"):
        await sandbox.browser_login("user_a", {**SELECTORS, "otp": "#code"})
    assert "otp" not in dict(browser.typed)
    assert [path for path, _ in browser.sent] == ["/login"]


async def test_secrets_are_on_no_command_line(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch, caplog: Any
) -> None:
    caplog.set_level("DEBUG")
    app.totp_users.add("alice")
    codes: list[str] = []
    generate = sandbox_module.one_time_code

    def noted(*args: Any) -> str:
        codes.append(generate(*args))
        return codes[-1]

    monkeypatch.setattr(sandbox_module, "one_time_code", noted)
    sandbox, browser = _sandbox(app, tmp_path, ', totp: {secret: "env:SEED"}')
    answer = await sandbox.browser_login("user_a", {**SELECTORS, "otp": "#code"})
    assert dict(browser.typed) == {
        "username": "alice", "password": PASSWORDS["alice"], "otp": codes[0]
    }  # fmt: skip
    for secret in (PASSWORDS["alice"], codes[0]):
        assert not [line for line in browser.lines if secret in line]
        assert secret not in caplog.text
        assert secret not in json.dumps(answer)


@pytest.mark.parametrize(
    ("knob", "value", "message"),
    [
        ("types", {"#p": "textarea"}, "password selector does not lead to an input"),
        ("other_form", {"#go"}, "not in the form of the password field"),
    ],
)
async def test_agent_cannot_choose_a_public_form_for_the_password(
    tmp_path: Path, app: AuthApp, knob: str, value: Any, message: str
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    setattr(browser, knob, value)
    with pytest.raises(IdentityUnavailableError, match=message):
        await sandbox.browser_login("user_a", SELECTORS)
    assert browser.typed == []
    assert sandbox.manager.state("user_a").failed_attempts == 0
    # The owner of the profile knows the page and may say otherwise.
    own = ", password_selector: '#p', submit_selector: '#go'"
    (tmp_path / "own").mkdir()
    sandbox, browser = _sandbox(app, tmp_path / "own", own)
    setattr(browser, knob, value)
    await sandbox.browser_login("user_a", {"username": "#u"})
    assert _owner(app, sandbox, "user_a") == ["alice"]


async def test_check_that_accepts_a_visitor_stops_the_browser_login(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.sessions["visitor-session-1"] = "visitor"
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    sandbox, browser = _sandbox(app, tmp_path)
    browser.visitor = {"sid": "visitor-session-1"}
    with pytest.raises(IdentityUnavailableError, match=r"add check\.user or check\.text"):
        await sandbox.browser_login("user_a", SELECTORS)
    state = sandbox.manager.state("user_a")
    assert (state.session, state.failed_attempts) == (None, 0)
    assert browser.typed == []


@pytest.mark.parametrize("own_name", ["localhost", "127.0.0.1"])
async def test_two_names_of_this_machine_in_one_profile(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch, own_name: str
) -> None:
    other = {"localhost": "127.0.0.1", "127.0.0.1": "localhost"}[own_name]
    origin = app.url.replace("127.0.0.1", own_name)
    login = app.url.replace("127.0.0.1", other)
    text = PROFILE.replace("role: customer", f"role: customer\n    auth_origin: '{login}'")
    monkeypatch.setattr("tests.test_authn_browser.PROFILE", text)
    monkeypatch.setattr(app, "url", origin)
    sandbox, _ = _sandbox(app, tmp_path)
    await sandbox.browser_login("user_a", SELECTORS)
    assert _owner(app, sandbox, "user_a") == ["alice"]


@pytest.mark.parametrize("part", ["batch --json", "sh "])
async def test_command_that_outlives_a_cancel_leaves_nothing(
    tmp_path: Path, app: AuthApp, part: str
) -> None:
    """A cancelled exec goes on in the container, and writes its file there later."""
    sandbox, browser = _sandbox(app, tmp_path)
    run, reached = browser.exec, asyncio.Event()
    late: list[asyncio.Task[ExecResult]] = []

    async def slow(*command: str, timeout: float | None = None) -> ExecResult:
        counted = sandbox.manager.state("user_a").failed_attempts
        if late or not counted or part not in f"{command[0]} ":
            return await run(*command, timeout=timeout)

        async def in_the_container() -> ExecResult:
            # A command that waits for its page ends when the browser is closed.
            while part != "sh " and browser.pages:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.3)
            try:
                return await run(*command, timeout=timeout)
            finally:
                folder = browser.root / ".ai-raider-auth"
                folder.mkdir(exist_ok=True)
                (folder / "user_a.browser.json").write_text("{}", encoding="utf-8")
                if part != "sh ":  # The next command of a batch starts the browser again.
                    browser._browse(sandbox._browser_session, ["open", "about:blank"])

        late.append(asyncio.create_task(in_the_container()))
        reached.set()
        return await asyncio.shield(late[0])

    browser.exec = slow  # type: ignore[method-assign]
    task = asyncio.create_task(sandbox.browser_login("user_a", SELECTORS))
    await asyncio.wait_for(reached.wait(), 20)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wait(late)
    assert _left_behind(browser) == []


async def test_archive_of_an_upload_that_broke_off_is_removed(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sandbox_module, "_CLEANUP_TIMEOUT", 1.0)
    sandbox, browser = _sandbox(app, tmp_path)
    run, reached = browser.exec, asyncio.Event()

    async def hangs(*command: str, timeout: float | None = None) -> ExecResult:
        if command[0] == "sh" and sandbox.manager.state("user_a").failed_attempts:
            reached.set()
            await asyncio.sleep(30)
        return await run(*command, timeout=timeout)

    browser.exec = hangs  # type: ignore[method-assign]
    task = asyncio.create_task(sandbox.browser_login("user_a", SELECTORS))
    await asyncio.wait_for(reached.wait(), 20)
    files = [file for file in browser.root.rglob("*") if file.is_file()]
    assert any(PASSWORDS["alice"].encode() in file.read_bytes() for file in files)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [file for file in browser.root.rglob("*") if file.is_file()] == []

    archive = browser.root / ".airaider-extra-files.tar"
    archive.write_text(PASSWORDS["alice"], encoding="utf-8")
    await sandbox.remove_files()
    assert not archive.exists()


# --- a field that cannot take what is typed --------------------------------------


@pytest.mark.parametrize(
    ("closed", "typed"), [("#u", []), ("#p", ["username"]), ("#code", ["username"])]
)
async def test_hidden_or_disabled_field_stops_the_login_before_the_attempt(
    tmp_path: Path, app: AuthApp, closed: str, typed: list[str]
) -> None:
    sandbox, browser = _sandbox(app, tmp_path, ', totp: {secret: "env:SEED"}')
    browser.closed, browser.code_first = {closed}, True
    with pytest.raises(IdentityUnavailableError, match="hidden, disabled or gives") as failed:
        await sandbox.browser_login("user_a", {**SELECTORS, "otp": "#code"})
    assert [kind for kind, _ in browser.typed] == typed
    assert ("a button such as Next is not supported" in str(failed.value)) is (closed == "#p")
    assert sandbox.manager.state("user_a").failed_attempts == 0
    assert browser.sent == []


@pytest.mark.parametrize("closed", ["#u", "#p"])
async def test_field_that_opens_late_is_waited_for(
    tmp_path: Path, app: AuthApp, closed: str
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    browser.closed, browser.opens_at = {closed}, time.monotonic() + 0.3
    await sandbox.browser_login("user_a", SELECTORS)
    assert _owner(app, sandbox, "user_a") == ["alice"]


async def test_no_code_is_made_for_a_field_that_stays_disabled(
    tmp_path: Path, app: AuthApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.totp_users.add("alice")
    sandbox, browser = _sandbox(app, tmp_path, ', totp: {secret: "env:SEED"}')
    browser.closed = {"#code"}
    made: list[str] = []
    monkeypatch.setattr(sandbox_module, "one_time_code", lambda *_args: made.append("x") or "4242")
    with pytest.raises(IdentityUnavailableError, match="one-time code was not typed"):
        await sandbox.browser_login("user_a", {**SELECTORS, "otp": "#code"})
    assert made == []
    assert [path for path, _ in browser.sent] == ["/login"]


async def test_check_and_click_use_the_same_form_of_a_selector(
    tmp_path: Path, app: AuthApp
) -> None:
    sandbox, browser = _sandbox(app, tmp_path)
    await sandbox.browser_login("user_a", {**SELECTORS, "submit": "//button[1]"})
    lines = [line for line in browser.lines if "//button[1]" in line]
    [click] = [line for line in lines if '"click"' in line]
    assert '["click", "xpath=//button[1]"]' in click
    assert all(line.count("//button[1]") == line.count("xpath=//button[1]") for line in lines)
