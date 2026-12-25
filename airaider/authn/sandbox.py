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
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

from airaider.authn import scope
from airaider.authn.login import LoginError, one_time_code
from airaider.authn.manager import AuthManager, IdentityUnavailableError, session_files
from airaider.authn.profile import ANONYMOUS
from airaider.authn.redaction import redact
from airaider.runtime.session_manager import stage_extra_files


if TYPE_CHECKING:
    from collections.abc import Collection, Coroutine

    from agents.sandbox.session import BaseSandboxSession


logger = logging.getLogger(__name__)

SANDBOX_DIR = "/workspace/.ai-raider-auth"
HELPER_NAME = "authn.py"

_BROWSER_TIMEOUT = 60.0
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
        await self._session.exec(f"rm -rf {shlex.quote(SANDBOX_DIR)}", timeout=_BROWSER_TIMEOUT)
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
                    {key: data[key] for key in ("name", "origin", "headers")}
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

    async def _run(self, *command: str, timeout: float = _BROWSER_TIMEOUT) -> str:
        """Run a command in the sandbox. An error quotes its message, never the command."""
        try:
            result = await self._session.exec(
                shlex.join(command) if len(command) > 1 else command[0], timeout=timeout
            )
        except Exception as exc:  # noqa: BLE001 - every kind of failure ends the login
            # The text of the exception can quote the command.
            logger.warning("A browser command did not finish (%s)", type(exc).__name__)
            raise IdentityUnavailableError(
                f"the browser command did not finish ({type(exc).__name__})"
            ) from None
        if not result.ok():
            message = " ".join(bytes(result.stderr).decode("utf-8", "replace").split())
            raise IdentityUnavailableError(
                f"the browser command failed ({redact(message)[:200] or 'no message'}); "
                "check the selectors with agent-browser snapshot -i"
            )
        return bytes(result.stdout).decode("utf-8", "replace").strip()

    async def _browser(self, *arguments: str) -> str:
        return await self._run("agent-browser", "--session", self._browser_session, *arguments)

    async def _fill(self, name: str, selector: str, value: str) -> None:
        """Type a secret into the page. It passes through a private file, not the model."""
        async with self._lock:
            await stage_extra_files(self._session, _archive({f"{name}.fill": value}))
        path = shlex.quote(f"{SANDBOX_DIR}/{name}.fill")
        await self._run(
            f"value=$(cat {path}); rm -f {path}; "
            f'agent-browser --session {self._browser_session} fill {shlex.quote(selector)} "$value"'
        )

    async def _require_login_page(self, name: str) -> None:
        identity = self.manager.state(name).identity
        try:
            origin = scope.parse_origin(await self._browser("get", "url"))
        except scope.ScopeError:
            origin = "an unknown page"
        if origin != scope.sandbox_side(identity.login_origin):
            raise IdentityUnavailableError(
                f"the browser is on {origin}, not on the declared login origin; nothing was typed"
            )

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
                kind: getattr(identity.auth, f"{kind}_selector") or selectors.get(kind, "")
                for kind in ("username", "password", "submit", "otp")
            }
            missing = [kind for kind in ("username", "password", "submit") if not chosen[kind]]
            if missing:
                raise IdentityUnavailableError(f"selectors needed for: {', '.join(missing)}")
            url = urljoin(f"{scope.sandbox_side(identity.login_origin)}/", identity.auth.login_url)
            if not scope.policy_allows(url):
                raise IdentityUnavailableError(
                    "the engagement policy does not allow the login page"
                )
            self._browser_session = f"ai-raider-login-{secrets.token_hex(6)}"
            try:
                text = await self._log_in_through_page(name, url, chosen)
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
            text = _to_host(text, scope.host_of(url), scope.host_of(identity.login_origin))
            await asyncio.to_thread(self.manager.accept_browser_state, name, text)
        return await self.deliver(name)

    async def _log_in_through_page(self, name: str, url: str, chosen: dict[str, str]) -> str:
        """Type the credentials and return the saved browser state."""
        identity = self.manager.state(name).identity
        await self._browser("open", url)
        await self._require_login_page(name)
        await self._browser("fill", chosen["username"], identity.username)
        for kind in ("password", "submit"):
            # A wrong selector should not cost one of the few login attempts.
            if await self._browser("get", "count", chosen[kind]) == "0":
                raise IdentityUnavailableError(f"the page has no element for the {kind} selector")
        await asyncio.to_thread(self.manager.browser_credentials_leave, name)
        await self._fill(name, chosen["password"], identity.secrets["password"])
        await self._browser("click", chosen["submit"])
        await self._settle()
        if chosen["otp"]:
            await self._require_login_page(name)
            code = await asyncio.to_thread(
                one_time_code, identity, self.manager.profile.path.parent
            )
            await self._fill(name, chosen["otp"], code)
            await self._browser("press", "Enter")
            await self._settle()
        path = f"{SANDBOX_DIR}/{name}.browser.json"
        await self._browser("state", "save", path)
        handle = await self._session.read(Path(path))
        content = handle.read()
        return content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content)

    async def _clean_up_browser(self, name: str) -> None:
        """Remove the password file and the saved state, and end the browser, on every path."""
        paths = (f"{SANDBOX_DIR}/{name}.fill", f"{SANDBOX_DIR}/{name}.browser.json")
        close = ("agent-browser", "--session", self._browser_session, "close")
        for command in (("rm", "-f", *paths), close):
            try:
                await self._run(*command, timeout=_CLEANUP_TIMEOUT)
            except IdentityUnavailableError as exc:
                logger.warning("Cleaning up after a browser login: %s", exc)

    async def _settle(self) -> None:
        # A page that keeps polling never becomes idle; the health check decides anyway.
        with contextlib.suppress(IdentityUnavailableError):
            await self._browser("wait", "--load", "networkidle")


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


def _to_host(state: str, sandbox_host: str, host: str) -> str:
    """Rename the host gateway back to this machine in a saved browser state."""
    if sandbox_host == host:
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
