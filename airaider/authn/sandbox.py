"""Bring sessions into the sandbox, keep them current, and drive browser logins there."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import secrets
import shlex
import tarfile
import time
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

from airaider.audit.calls import POLICY, note_decision
from airaider.authn import page, scope
from airaider.authn.client import retry_after
from airaider.authn.login import CheckUnansweredError, LoginError, one_time_code
from airaider.authn.manager import AuthManager, IdentityUnavailableError, session_files
from airaider.authn.profile import ANONYMOUS
from airaider.authn.redaction import redact
from airaider.runtime.session_manager import EXTRA_FILE_ARCHIVE, stage_extra_files


if TYPE_CHECKING:
    from collections.abc import Collection, Coroutine

    from agents.sandbox.session import BaseSandboxSession


logger = logging.getLogger(__name__)

SANDBOX_DIR = "/workspace/.ai-raider-auth"
HELPER_NAME = "authn.py"

_BROWSER_TIMEOUT = 60.0
#: How long the login page may take to show its form.
_FORM_LIMIT = 10.0
#: How long a login may take after its button was pressed.
_LOGIN_LIMIT = 20.0
#: What is wrong with a page that a script may still be building.
_MAY_CHANGE = ("missing", "closed", "failed")
#: Between two looks at the page.
_LOOK_PAUSE = 0.3
#: A page that changes has no answer for a moment, a broken browser has none at all.
_MAX_FAILED_LOOKS = 10
#: Cleaning up holds back a cancelled scan, so it may not take long.
_CLEANUP_TIMEOUT = 10.0


def _archive(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, text in files.items():
            content = text.encode("utf-8")
            info = tarfile.TarInfo(name=f"{SANDBOX_DIR.removeprefix('/workspace/')}/{name}")
            info.size = len(content)
            info.mode = 0o600
            info.mtime = int(time.time())
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class SandboxAuth:
    """The sandbox side of an :class:`AuthManager`, alive while the scan runs."""

    def __init__(self, manager: AuthManager, session: BaseSandboxSession) -> None:
        self.manager = manager
        self._session = session
        self._lock = asyncio.Lock()
        #: Held for a complete browser login, from the first page to the saved session.
        self._browser_lock = asyncio.Lock()
        self._browser_session = ""
        #: Browser commands whose login was cancelled. They go on in the sandbox.
        self._going_on: set[asyncio.Task[Any]] = set()
        self._helper_ready = False
        self._monitor: asyncio.Task[None] | None = None
        manager.sandbox_emptied()

    def start(self) -> None:
        self._monitor = asyncio.create_task(self._watch())

    async def stop(self) -> None:
        if self._monitor is not None:
            self._monitor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._monitor
            self._monitor = None

    async def _watch(self) -> None:
        while True:
            await asyncio.sleep(self.manager.profile.health_interval)
            try:
                await self.check_health()
            except Exception:
                logger.exception("Session health check failed; trying again later")

    async def check_health(self, names: Collection[str] | None = None) -> None:
        """Verify the sessions in use, renew expired ones and replace their files.

        A failure leaves a gap open and does not keep the other identities from their check.
        """
        for name in self.manager.in_use(names):
            try:
                await asyncio.to_thread(self.manager.refresh, name)
                if self.manager.outdated(name):
                    await self.deliver(name)
            except Exception:
                logger.exception("The session of identity %s could not be renewed", name)
                self.manager.not_confirmed(name)

    async def confirm_before_recording(
        self, agent: str, names: list[str], *, refused: str = "Not recorded"
    ) -> str:
        """Check the sessions a result may rest on; a text if the agent has to repeat work.

        Without ``names`` every session in use counts. Each gap is reported to an agent
        once: after that it is responsible for what it records.
        """
        if names and all(name == ANONYMOUS for name in names):
            return ""
        await self.check_health(names or None)
        gaps = self.manager.untold_gaps(agent, names)
        if not gaps:
            return ""
        periods = "; ".join(
            f"{gap['identity']} from {gap['from']} to {gap['to'] or 'now'}" for gap in gaps
        )
        return (
            f"{refused}. These sessions were not confirmed to work: {periods}. A request "
            "without its session is refused, which looks like working access control. Repeat "
            "everything you tested as these identities in that time, then call this tool "
            "again. If a session still does not work, record needs_follow_up. If you sent "
            "nothing as these identities in that time, call this tool again unchanged; "
            "identities=['anonymous'] says that a coverage result used no login."
        )

    async def remove_files(self) -> None:
        """Delete the sessions from the sandbox, which can outlive the scan."""
        await self._session.exec(
            f"rm -rf {shlex.quote(SANDBOX_DIR)} {EXTRA_FILE_ARCHIVE}", timeout=_BROWSER_TIMEOUT
        )
        self._helper_ready = False

    async def deliver(self, name: str) -> dict[str, Any]:
        """Put a working session of ``name`` into the sandbox and describe its files."""
        await asyncio.to_thread(self.manager.session, name)
        state = self.manager.state(name)
        async with self._lock:
            # Read here, or a slower delivery could put an older session over a newer one.
            session, version = await asyncio.to_thread(self.manager.current, name)
            data = session_files(state.identity, session)
            files: dict[str, str] = {}
            if not self._helper_ready:
                files[HELPER_NAME] = (
                    Path(__file__).with_name("sandbox_client.py").read_text(encoding="utf-8")
                )
            if state.held != version and not state.identity.is_anonymous:
                files[f"{name}.json"] = json.dumps(
                    {
                        **{key: data[key] for key in ("name", "origin", "headers")},
                        "cookies": data["storage_state"]["cookies"],
                    }
                )
                files[f"{name}.headers"] = "".join(
                    f"{key}: {value}\n" for key, value in data["headers"].items()
                )
                files[f"{name}.state.json"] = json.dumps(data["storage_state"])
            if files:
                try:
                    await stage_extra_files(self._session, _archive(files))
                except BaseException:
                    # The agents go on with the session before this one.
                    self.manager.not_confirmed(name)
                    raise
                self._helper_ready = True
            first = not state.held_ok_at
            await asyncio.to_thread(self.manager.delivered, name, version)
        if first and not state.identity.is_anonymous:
            _save_run()
        return data

    async def _run(
        self, *command: str, timeout: float = _BROWSER_TIMEOUT, step: str = "browser"
    ) -> str:
        """Run a command in the sandbox. An error quotes its message, never the command."""
        try:
            line = shlex.join(command) if len(command) > 1 else command[0]
            task = asyncio.create_task(self._session.exec(line, timeout=timeout))
            try:
                result = await asyncio.shield(task)
            except asyncio.CancelledError:
                self._going_on.add(task)
                raise
        except Exception as exc:  # noqa: BLE001 - every kind of failure ends the login
            # The text of the exception can quote the command.
            logger.warning("A browser command did not finish (%s)", type(exc).__name__)
            raise IdentityUnavailableError(
                f"the browser command did not finish ({type(exc).__name__})"
            ) from None
        if not result.ok():
            message = " ".join(bytes(result.stderr).decode("utf-8", "replace").split())
            raise IdentityUnavailableError(
                f"the {step} command failed ({redact(message)[:200] or 'no message'}); "
                "check the selectors with agent-browser snapshot -i"
            )
        return bytes(result.stdout).decode("utf-8", "replace").strip()

    async def _browser(self, *arguments: str) -> str:
        return await self._run(
            "agent-browser", "--session", self._browser_session, *arguments, step=arguments[0]
        )

    def _origins(self, name: str) -> list[str]:
        """Where credentials of this identity may be typed, as the sandbox sees it."""
        identity = self.manager.state(name).identity
        declared = dict.fromkeys((identity.login_origin, identity.origin))
        return [scope.sandbox_side(origin) for origin in declared]

    async def _require_login_page(self, name: str) -> None:
        try:
            origin = scope.parse_origin(await self._browser("get", "url"))
        except scope.ScopeError:
            origin = "an unknown page"
        if origin not in self._origins(name):
            raise IdentityUnavailableError(_problem("origin", origin))

    async def _on_page(self, step: page.Step) -> tuple[str, str]:
        """Check the page without typing."""
        output = await self._run(
            f"printf %s {shlex.quote(step.script())} | "
            f"agent-browser --session {self._browser_session} eval --stdin --json",
            step="eval",
        )
        return page.step_result(output)

    async def _type(self, name: str, step: page.Step, kind: str, value: str) -> None:
        """Check the page and type a secret in one step of the browser.

        The script with the secret goes through a private file and standard input, never
        through a command line, and not to the model.
        """
        async with self._lock:
            script = step.script(kind, value)
            files = _archive({f"{name}.fill": script})
            await _until_done(stage_extra_files(self._session, files))
        path = shlex.quote(f"{SANDBOX_DIR}/{name}.fill")
        output = await self._run(
            f"{{ rm -f {path}; agent-browser --session {self._browser_session} "
            f"eval --stdin --json; }} < {path}",
            step="fill",
        )
        problem, detail = page.step_result(output)
        if problem != "ok":
            raise IdentityUnavailableError(_problem(problem, detail or kind))

    async def _then(self, step: page.Step, *action: str) -> tuple[str, str]:
        """Check the page, and only if it is right press a button or a key right after."""
        steps = json.dumps([["eval", step.script(stop=True)], list(action)])
        output = await self._run(
            f"printf %s {shlex.quote(steps)} | "
            f"agent-browser --session {self._browser_session} batch --bail --json; true",
            step=action[0],
        )
        return page.step_result(output)

    async def browser_login(self, name: str, selectors: dict[str, str]) -> dict[str, Any]:
        """Log in through the page, then hand the session over to the manager.

        One login at a time, each in a browser session of its own that is closed afterwards.
        A shared one keeps its cookies, and the next identity would inherit this login.
        """
        async with self._browser_lock:
            # The agent may have seen a logout that no check has seen yet.
            await self.check_health([name])
            state = await asyncio.to_thread(self.manager.begin_browser_attempt, name)
            identity = state.identity
            chosen = {
                kind: page.one_form(
                    getattr(identity.auth, f"{kind}_selector") or selectors.get(kind, "")
                )
                for kind in ("username", "password", "submit", "otp")
            }
            missing = [kind for kind in ("username", "password", "submit") if not chosen[kind]]
            if missing:
                raise IdentityUnavailableError(f"selectors needed for: {', '.join(missing)}")
            url = urljoin(f"{scope.sandbox_side(identity.login_origin)}/", identity.auth.login_url)
            if problem := scope.refusal(url):
                note_decision("refused", POLICY, problem)
                raise IdentityUnavailableError(problem)
            self._browser_session = f"ai-raider-login-{secrets.token_hex(6)}"
            try:
                await self._log_in_through_page(name, url, chosen)
            except (IdentityUnavailableError, LoginError) as exc:
                self.manager.browser_attempt_failed(name, str(exc))
                raise IdentityUnavailableError(state.reason) from None
            except BaseException as exc:
                self.manager.browser_attempt_failed(
                    name, f"the browser login was interrupted ({type(exc).__name__})"
                )
                raise
            finally:
                await _finish(self._clean_up_browser(name))
        return await self.deliver(name)

    async def _log_in_through_page(self, name: str, url: str, chosen: dict[str, str]) -> None:
        """Type the credentials and wait until the manager accepts the session."""
        identity = self.manager.state(name).identity
        own = {kind: bool(getattr(identity.auth, f"{kind}_selector")) for kind in chosen}
        kinds = ("username", "password", "submit")
        form = page.Step(
            origins=self._origins(name),
            fields=[(kind, chosen[kind]) for kind in kinds],
            # Text of the target could talk the agent into the fields of a public form.
            inputs=[] if own["password"] else [("password", "password")],
            same_form=not (own["password"] and own["submit"]),
            takes=["username"],
        )
        password, otp = identity.secrets["password"], chosen["otp"]
        code_form = page.Step(
            origins=form.origins,
            fields=[("otp", otp)],
            inputs=[] if own["otp"] else [("otp", "")],
            sends="otp",
            takes=["otp"],
        )
        await self._open_login_page(name, url, form)
        visitor = await self._first_look(name, chosen["password"], otp, password)
        await asyncio.to_thread(self.manager.require_no_visitor, name, visitor.state)
        await self._type(name, form, "username", identity.username)
        # Some pages go to another site once they know the user, or ask for the password in a
        # second step. That costs no attempt.
        await self._require(replace(form, takes=["password"]))
        if visitor.code_field:
            await self._require(code_form)
        await asyncio.to_thread(self.manager.browser_credentials_leave, name)
        await self._type(name, form, "password", password)
        before = await self._first_look(name, chosen["password"], otp, password)
        if before.code_field:
            # One form asks for everything, so it is sent once.
            await self._type_code(name, code_form)
            before, otp = await self._first_look(name, chosen["password"], "", password), ""
        sending = replace(form, fields=form.fields[1:], takes=[])
        problem, detail = await self._then(sending, "click", chosen["submit"])
        if problem != "ok":
            raise IdentityUnavailableError(_problem(problem, detail))
        if await self._wait_for_login(name, before, chosen["password"], otp, password):
            return
        await self._require_login_page(name)
        # Some pages send the code as soon as its last digit is typed.
        await self._require(code_form)
        before = await self._first_look(name, otp, "", password)
        code = await self._type_code(name, code_form)
        problem, detail = await self._then(replace(code_form, takes=[]), "press", "Enter")
        if problem not in ("ok", "missing", "origin"):  # else the page sent it already
            raise IdentityUnavailableError(_problem(problem, detail))
        await self._wait_for_login(name, before, otp, "", code)

    async def _require(self, step: page.Step) -> None:
        """The page is right, twice in a row: a script may be leaving it just now."""
        good = 0
        deadline = time.monotonic() + _FORM_LIMIT
        while True:
            problem, detail = await self._on_page(step)
            good = good + 1 if problem == "ok" else 0
            if good == 2:
                return
            if problem != "ok" and (problem not in _MAY_CHANGE or time.monotonic() >= deadline):
                break
            await asyncio.sleep(_LOOK_PAUSE)
        raise IdentityUnavailableError(_problem(problem, detail))

    async def _open_login_page(self, name: str, url: str, form: page.Step) -> None:
        """Open the page and wait for its form, which a script can build later.

        The proxy of the sandbox answers for a site that it cannot reach, under the address
        of that site. Nothing was typed yet, so an error page is simply opened again. A wrong
        selector should not cost one of the few login attempts either.
        """
        deadline = time.monotonic() + _FORM_LIMIT
        pause = _LOOK_PAUSE
        while True:
            await self._browser("open", url)
            await self._require_login_page(name)
            status, retry = page.document_status(
                await self._browser("network", "requests", "--json")
            )
            problem, detail = await self._on_page(form)
            while (
                # A page that is just changing has no answer for a moment.
                problem in _MAY_CHANGE and status < 400 and time.monotonic() < deadline
            ):
                await asyncio.sleep(_LOOK_PAUSE)
                problem, detail = await self._on_page(form)
            if problem == "ok":
                return
            if problem not in _MAY_CHANGE:
                raise IdentityUnavailableError(_problem(problem, detail))
            if status == 429:
                self.manager.slow_down(name, retry_after(retry))
                raise LoginError("the login page asked to slow down (HTTP 429)")
            if time.monotonic() + pause >= deadline:
                break
            await asyncio.sleep(pause)
            pause *= 2
        answer = f"; the login page answered HTTP {status}" if status >= 400 else ""
        raise IdentityUnavailableError(f"{_problem(problem, detail)}{answer}")

    async def _type_code(self, name: str, step: page.Step) -> str:
        """The command for the code can take minutes, so the page is checked after it."""
        identity = self.manager.state(name).identity
        code = await asyncio.to_thread(one_time_code, identity, self.manager.profile.path.parent)
        await self._type(name, step, "otp", code)
        return code

    async def _look(
        self, name: str, form: str, otp: str, secret: str, timeout: float = _BROWSER_TIMEOUT
    ) -> page.Look | None:
        """The page as it is now; ``None`` if it is just changing."""
        path = f"{SANDBOX_DIR}/{name}.browser.json"
        steps = shlex.quote(page.commands(form, otp, path))
        # A missing element makes the whole batch fail, so only its output counts. The first
        # look comes before any file was put into the directory.
        output = await self._run(
            f"mkdir -p -m 700 {SANDBOX_DIR}; rm -f {path}; printf %s {steps} | "
            f"agent-browser --session {self._browser_session} batch --json; echo; cat {path}; true",
            timeout=timeout,
        )
        rows, _, state = output.partition("\n")
        # The origin and the login can name this machine differently: localhost, 127.0.0.1.
        state = _to_host(state, scope.host_of(self.manager.state(name).identity.origin))
        return page.read_look(rows, state, secret)

    async def _first_look(self, name: str, form: str, otp: str, secret: str) -> page.Look:
        """The page before a step, with an empty list of requests."""
        await self._browser("network", "requests", "--clear")
        for _ in range(_MAX_FAILED_LOOKS):
            if (look := await self._look(name, form, otp, secret)) is not None:
                return look
            await asyncio.sleep(_LOOK_PAUSE)
        raise IdentityUnavailableError("the browser does not show the state of the login page")

    async def _wait_for_login(
        self, name: str, before: page.Look, form: str, otp: str, secret: str
    ) -> bool:
        """Watch the page until the login works, or until it asks for the code (``False``).

        The check decides, not the page. Asking it is no login attempt.
        """
        watch = page.Watch(before, expects_code=bool(otp))
        last, failed = before, 0
        deadline = time.monotonic() + _LOGIN_LIMIT
        while (left := deadline - time.monotonic()) > 0:
            look = None
            with contextlib.suppress(IdentityUnavailableError):
                look = await self._look(name, form, otp, secret, timeout=max(left, 1.0))
            failed = 0 if look is not None else failed + 1
            if failed >= _MAX_FAILED_LOOKS:
                raise IdentityUnavailableError("the browser does not show the state of the page")
            if look is not None:
                last = look
                if look.answer == 429:
                    self.manager.slow_down(name, retry_after(look.retry_after))
                    raise LoginError("the login page asked to slow down (HTTP 429)")
                action = watch.step(look, time.monotonic())
                if action == "code":
                    return False
                if action == "again":
                    raise LoginError(
                        "the login was not accepted: the page still shows its form, and the "
                        "check refuses the session"
                    )
                if action == "idle":
                    break
                pause = self.manager.paused_for(name)
                if pause > deadline - time.monotonic():
                    break
                if action == "ask" and not pause and await self._accepted(name, look, watch):
                    return True
            await asyncio.sleep(_LOOK_PAUSE)
        try:
            await asyncio.to_thread(self.manager.accept_browser_state, name, last.state)
        except LoginError as exc:
            if otp and not isinstance(exc, CheckUnansweredError):
                raise LoginError("the field for the one-time code did not appear") from None
            raise
        return True

    async def _accepted(self, name: str, look: page.Look, watch: page.Watch) -> bool:
        try:
            await asyncio.to_thread(self.manager.accept_browser_state, name, look.state)
        except LoginError as exc:
            refused = not isinstance(exc, CheckUnansweredError)
            watch.asked(time.monotonic(), refused=refused)
            return False
        return True

    async def _clean_up_browser(self, name: str) -> None:
        """Remove the password file and the saved state, and end the browser, on every path.

        A command that still runs could write its file or start the browser again. It may
        wait for a page, and closing the browser ends that; so all is removed once more then.
        """
        paths = (f"{SANDBOX_DIR}/{name}.fill", f"{SANDBOX_DIR}/{name}.browser.json")
        remove = ("rm", "-f", *paths)
        close = ("agent-browser", "--session", self._browser_session, "close")
        await self._clean_up_with(remove, close)
        if self._going_on:
            await _wait_a_little(self._going_on)
            self._going_on.clear()
            await self._clean_up_with(close)
        # Also for a command that ran into its time limit.
        await self._clean_up_with(remove)
        await self._remove_upload()

    async def _clean_up_with(self, *commands: tuple[str, ...]) -> None:
        for command in commands:
            try:
                await self._run(*command, timeout=_CLEANUP_TIMEOUT)
            except IdentityUnavailableError as exc:
                logger.warning("Cleaning up after a browser login: %s", exc)

    async def _remove_upload(self) -> None:
        """An upload that broke off leaves its archive, with the password in it."""
        try:
            # Another delivery may be unpacking its own archive under this name.
            async with asyncio.timeout(_CLEANUP_TIMEOUT), self._lock:
                await self._run("rm", "-f", EXTRA_FILE_ARCHIVE, timeout=_CLEANUP_TIMEOUT)
        except (IdentityUnavailableError, TimeoutError) as exc:
            logger.warning("Removing an upload: %s", type(exc).__name__)


async def _until_done(work: Coroutine[Any, Any, None]) -> None:
    """An upload goes on when this task is cancelled, so its lock is held until it ended."""
    task = asyncio.create_task(work)
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        await _finish(_wait_a_little({task}))
        raise


async def _wait_a_little(tasks: set[asyncio.Task[Any]]) -> None:
    done, late = await asyncio.wait(tasks, timeout=_CLEANUP_TIMEOUT)
    for task in late:
        task.cancel()
    for task in done:
        if not task.cancelled():
            task.exception()  # Nobody else asks for it.


async def _finish(work: Coroutine[Any, Any, None]) -> None:
    """Wait until ``work`` is done, even if this task is cancelled again meanwhile."""
    task = asyncio.create_task(work)
    cancelled: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as exc:
            cancelled = exc
    if cancelled is not None:
        raise cancelled
    task.result()


def _save_run() -> None:
    """Note in run.json that a session is in use, in case the process is killed."""
    from airaider.report.state import get_global_report_state

    if (state := get_global_report_state()) is not None:
        state.save_run_data()


_TWO_STEPS = (
    ". A login page that shows the password field only after a button such as Next is not "
    "supported; use form or json, or import a storage_state"
)
_FIELD_NAMES = {"username": "user name", "otp": "one-time code"}


def _problem(kind: str, detail: str) -> str:
    """What the user or the agent has to know about a page that was not used."""
    if kind in ("origin", "target"):
        with contextlib.suppress(scope.ScopeError):
            detail = scope.host_side(scope.parse_origin(detail))
    return {
        "origin": (
            f"the browser is on {detail}, which is not a declared origin; nothing was typed "
            "there. If this login page is yours, declare it as auth_origin"
        ),
        "target": (
            f"the login form posts to {detail}, which is not a declared origin; it was not "
            "sent. If this address is yours, declare it as auth_origin"
        ),
        "missing": f"the page has no element for the {detail} selector",
        "closed": (
            f"the field of the {detail} selector takes no input: it is hidden, disabled or gives "
            f"the focus away; the {_FIELD_NAMES.get(detail, detail)} was not typed"
            f"{_TWO_STEPS if detail == 'password' else ''}"
        ),
        "field": (
            f"the {detail} selector does not lead to an input for it"
            f"{' (type=password)' if detail == 'password' else ''}; nothing was typed. Choose "
            f"the field of the login form, or set {detail}_selector in the profile"
        ),
        "form": (
            "the button is not in the form of the password field; nothing was sent. Choose the "
            "button of the login form, or set password_selector and submit_selector in the profile"
        ),
    }.get(kind, "the browser gave no answer about the page")


def _to_host(state: str, host: str) -> str:
    """Rename the host gateway back to this machine in a saved browser state."""
    sandbox_host = scope.HOST_GATEWAY
    if not scope.is_loopback(host):
        return state
    try:
        data = json.loads(state)
        for cookie in data.get("cookies") or []:
            if cookie.get("domain", "").lstrip(".") == sandbox_host:
                cookie["domain"] = host
        for entry in data.get("origins") or []:
            # localStorage of 127.0.0.1 would otherwise count as another site's.
            parts = urlsplit(entry.get("origin", ""))
            if parts.hostname == sandbox_host:
                port = f":{parts.port}" if parts.port else ""
                entry["origin"] = f"{parts.scheme}://{host}{port}"
    except (ValueError, AttributeError, TypeError):
        return state
    return json.dumps(data)
