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
from urllib.parse import urljoin

from airaider.audit.calls import POLICY, note_decision
from airaider.authn import scope
from airaider.authn.login import LoginError, one_time_code
from airaider.authn.manager import AuthManager, IdentityUnavailableError, session_files
from airaider.authn.profile import ANONYMOUS
from airaider.authn.redaction import redact
from airaider.runtime.session_manager import stage_extra_files


if TYPE_CHECKING:
    from collections.abc import Collection

    from agents.sandbox.session import BaseSandboxSession


logger = logging.getLogger(__name__)

SANDBOX_DIR = "/workspace/.ai-raider-auth"
HELPER_NAME = "authn.py"

_BROWSER_TIMEOUT = 60.0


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
        self._delivered: dict[str, int] = {}
        self._helper_ready = False
        self._monitor: asyncio.Task[None] | None = None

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
        """Verify the sessions in use, renew expired ones and replace their files."""
        for name in await asyncio.to_thread(self.manager.refresh_issued, names):
            if self.manager.state(name).session is not None:
                await self.deliver(name)

    async def confirm_before_recording(self, agent: str, names: list[str]) -> str:
        """Check the sessions a result may rest on; a text if the agent has to repeat work.

        Without ``names`` every session in use counts. Each gap is reported to an agent
        once: after that it is responsible for what it records.
        """
        if names and all(name == ANONYMOUS for name in names):
            return ""
        try:
            await self.check_health(names or None)
        except Exception:
            logger.exception("The session check before recording a result failed")
        gaps = self.manager.untold_gaps(agent, names)
        if not gaps:
            return ""
        periods = "; ".join(
            f"{gap['identity']} from {gap['from']} to {gap['to'] or 'now'}" for gap in gaps
        )
        return (
            f"Not recorded. These sessions were not confirmed to work: {periods}. A request "
            "without its session is refused, which looks like working access control. Repeat "
            "everything you tested as these identities in that time, then record the result "
            "again. If a session still does not work, record needs_follow_up. If you sent "
            "nothing as these identities in that time, call this tool again unchanged; "
            "identities=['anonymous'] says that a coverage result used no login."
        )

    async def remove_files(self) -> None:
        """Delete the sessions from the sandbox, which can outlive the scan."""
        await self._session.exec(f"rm -rf {shlex.quote(SANDBOX_DIR)}", timeout=_BROWSER_TIMEOUT)
        self._delivered.clear()
        self._helper_ready = False

    async def deliver(self, name: str) -> dict[str, Any]:
        """Put a working session of ``name`` into the sandbox and describe its files."""
        session, version = await asyncio.to_thread(self.manager.session, name)
        state = self.manager.state(name)
        data = session_files(state.identity, session)
        async with self._lock:
            files: dict[str, str] = {}
            if not self._helper_ready:
                files[HELPER_NAME] = (
                    Path(__file__).with_name("sandbox_client.py").read_text(encoding="utf-8")
                )
            if self._delivered.get(name) != version and not state.identity.is_anonymous:
                files[f"{name}.json"] = json.dumps(
                    {key: data[key] for key in ("name", "origin", "headers")}
                )
                files[f"{name}.headers"] = "".join(
                    f"{key}: {value}\n" for key, value in data["headers"].items()
                )
                files[f"{name}.state.json"] = json.dumps(data["storage_state"])
            if files:
                await stage_extra_files(self._session, _archive(files))
                self._helper_ready = True
                self._delivered[name] = version
        state.issued += 1
        return data

    async def _run(self, *command: str) -> str:
        """Run a command in the sandbox. An error quotes its message, never the command."""
        try:
            result = await self._session.exec(
                shlex.join(command) if len(command) > 1 else command[0], timeout=_BROWSER_TIMEOUT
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
            if problem := scope.refusal(url):
                note_decision("refused", POLICY, problem)
                raise IdentityUnavailableError(problem)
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
                await self._clean_up_browser(name)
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
        for step in (self._run("rm", "-f", *paths), self._browser("close")):
            try:
                await step
            except IdentityUnavailableError as exc:
                logger.warning("Cleaning up after a browser login: %s", exc)

    async def _settle(self) -> None:
        # A page that keeps polling never becomes idle; the health check decides anyway.
        with contextlib.suppress(IdentityUnavailableError):
            await self._browser("wait", "--load", "networkidle")


def _to_host(state: str, sandbox_host: str, host: str) -> str:
    """Rename the host gateway back to this machine in a saved browser state."""
    if sandbox_host == host:
        return state
    try:
        data = json.loads(state)
        for cookie in data.get("cookies") or []:
            if cookie.get("domain", "").lstrip(".") == sandbox_host:
                cookie["domain"] = host
    except (ValueError, AttributeError, TypeError):
        return state
    return json.dumps(data)
