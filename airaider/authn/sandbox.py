"""Bring sessions into the sandbox, keep them current, and drive browser logins there."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import shlex
import tarfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin

from airaider.authn import scope
from airaider.authn.login import LoginError, one_time_code
from airaider.authn.manager import AuthManager, IdentityUnavailableError, session_files
from airaider.authn.redaction import redact
from airaider.runtime.session_manager import stage_extra_files


if TYPE_CHECKING:
    from agents.sandbox.session import BaseSandboxSession


logger = logging.getLogger(__name__)

SANDBOX_DIR = "/workspace/.ai-raider-auth"
HELPER_NAME = "authn.py"

_BROWSER_TIMEOUT = 60.0
_BROWSER_SESSION = "ai-raider-login"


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

    async def check_health(self) -> None:
        """Verify every session in use, renew expired ones and replace their files."""
        for name in await asyncio.to_thread(self.manager.refresh_issued):
            if self.manager.state(name).session is not None:
                await self.deliver(name)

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
        result = await self._session.exec(
            shlex.join(command) if len(command) > 1 else command[0], timeout=_BROWSER_TIMEOUT
        )
        if not result.ok():
            message = " ".join(bytes(result.stderr).decode("utf-8", "replace").split())
            raise IdentityUnavailableError(
                f"the browser command failed ({redact(message)[:200] or 'no message'}); "
                "check the selectors with agent-browser snapshot -i"
            )
        return bytes(result.stdout).decode("utf-8", "replace").strip()

    async def _browser(self, *arguments: str) -> str:
        # A browser session of its own, so a login never disturbs the page of an agent.
        return await self._run("agent-browser", "--session", _BROWSER_SESSION, *arguments)

    async def _fill(self, name: str, selector: str, value: str) -> None:
        """Type a secret into the page. It passes through a private file, not the model."""
        async with self._lock:
            await stage_extra_files(self._session, _archive({f"{name}.fill": value}))
        path = shlex.quote(f"{SANDBOX_DIR}/{name}.fill")
        await self._run(
            f"value=$(cat {path}); rm -f {path}; "
            f'agent-browser --session {_BROWSER_SESSION} fill {shlex.quote(selector)} "$value"'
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
        """Log in through the page, then hand the session over to the manager."""
        state = self.manager.begin_browser_attempt(name)
        identity = state.identity
        auth = identity.auth
        chosen = {
            kind: getattr(auth, f"{kind}_selector") or selectors.get(kind, "")
            for kind in ("username", "password", "submit", "otp")
        }
        missing = [kind for kind in ("username", "password", "submit") if not chosen[kind]]
        if missing:
            raise IdentityUnavailableError(f"selectors needed for: {', '.join(missing)}")
        url = urljoin(f"{scope.sandbox_side(identity.login_origin)}/", auth.login_url)
        if not scope.policy_allows(url):
            raise IdentityUnavailableError("the engagement policy does not allow the login page")
        try:
            await self._browser("open", url)
            await self._require_login_page(name)
            await self._browser("fill", chosen["username"], identity.username)
            self.manager.browser_credentials_leave(name)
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
            text = handle.read()
            await self._run("rm", "-f", path)
            await self._browser("close")
        except (IdentityUnavailableError, LoginError) as exc:
            self.manager.browser_attempt_failed(name, str(exc))
            raise IdentityUnavailableError(state.reason) from None
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        text = _to_host(text, scope.host_of(url), scope.host_of(identity.login_origin))
        await asyncio.to_thread(self.manager.accept_browser_state, name, text)
        return await self.deliver(name)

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
