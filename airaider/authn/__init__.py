"""Authenticated testing: identities, their sessions, and masking of their secrets.

The profile format is documented in ``docs/usage/authenticated-testing.mdx``.

- ``profile``: the ``--auth-profile`` file, strictly validated.
- ``secret_refs``, ``totp``, ``redaction``: secrets and how they stay hidden.
- ``scope``: where credentials may go; adapter for ``airaider.engagement``.
- ``client``, ``login``: host-side logins limited to the declared origin.
- ``manager``: sessions, health, refresh, lockout safety and the run record.
- ``sandbox``, ``sandbox_client``: sessions (not passwords) for the agents.
- ``run``, ``cli``: wiring into a scan and the ``auth-check`` command.

This package root stays free of heavy imports, because report writers and logging use it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from airaider.authn.manager import AuthManager
    from airaider.authn.sandbox import SandboxAuth


_manager: list[AuthManager] = []
_sandbox: list[SandboxAuth] = []


def set_active_auth(manager: AuthManager | None) -> None:
    """Make ``manager`` the one this process scans with, or clear it with ``None``."""
    _manager[:] = [manager] if manager is not None else []


def active_auth() -> AuthManager | None:
    return _manager[0] if _manager else None


def set_sandbox_auth(sandbox: SandboxAuth | None) -> None:
    _sandbox[:] = [sandbox] if sandbox is not None else []


def sandbox_auth() -> SandboxAuth | None:
    return _sandbox[0] if _sandbox else None
