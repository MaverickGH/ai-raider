"""Resolve secret references such as ``env:NAME`` without ever quoting the value."""

from __future__ import annotations

import contextlib
import getpass
import os
import platform
import re
import stat
import subprocess
from pathlib import Path

from airaider.authn.redaction import MIN_SECRET_LENGTH


KEYCHAIN_SERVICE_PREFIX = "ai-raider.local."
SCHEMES = ("env", "file", "keychain", "plain")

_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_MAX_FILE_BYTES = 1_000_000


class SecretError(ValueError):
    """A secret is missing, unreadable or stored unsafely. Never contains the value."""


def is_reference(text: str) -> bool:
    return text.partition(":")[0] in SCHEMES and ":" in text


def check_reference(text: str) -> str:
    """Validate the form of a reference. The error must not quote it: it may be a password."""
    if not is_reference(text):
        raise ValueError(
            "must be a reference: env:NAME, file:/path or keychain:NAME, not the secret itself"
        )
    scheme, _, rest = text.partition(":")
    if not rest:
        raise ValueError(f"{scheme}: needs a value after the colon")
    if scheme in ("env", "keychain") and not _NAME.fullmatch(rest):
        raise ValueError(f"{scheme}: needs a plain name (letters, digits, '_', '.', '-')")
    return text


def read_private_file(path: Path) -> str:
    """Read a file only its owner can access."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise SecretError(f"cannot read {path}: {exc.strerror}") from None
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(os.close, descriptor)
        # Checked on the open file, so it cannot be swapped between check and read.
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SecretError(f"{path} is not a regular file")
        if os.name == "posix":
            if info.st_uid not in (os.getuid(), 0):
                raise SecretError(f"{path} belongs to another user")
            if info.st_mode & 0o077:
                raise SecretError(f"{path} is accessible to other users; run: chmod 600 {path}")
        data = b""
        while len(data) <= _MAX_FILE_BYTES and (chunk := os.read(descriptor, 65536)):
            data += chunk
    if len(data) > _MAX_FILE_BYTES:
        raise SecretError(f"{path} is too large")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise SecretError(f"{path} is not UTF-8 text") from None


def _from_keychain(name: str) -> str:
    """Same account and service names as ``scripts/keychain-env.sh``."""
    if platform.system() != "Darwin":
        raise SecretError("keychain: references work only on macOS")
    service = KEYCHAIN_SERVICE_PREFIX + name
    account = os.environ.get("USER") or getpass.getuser()
    try:
        result = subprocess.run(  # noqa: S603
            ["/usr/bin/security", "find-generic-password", "-a", account, "-s", service, "-w"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        raise SecretError(f"the Keychain did not answer for {service}") from None
    if result.returncode != 0:
        raise SecretError(f"the Keychain has no item {service} for account {account}")
    return result.stdout.rstrip("\r\n")


def resolve(reference: str, *, base_dir: Path, allow_plain: bool = False) -> str:
    """Return the secret behind ``reference``. Relative files start at ``base_dir``."""
    scheme, _, rest = reference.partition(":")
    if scheme == "env":
        value = os.environ.get(rest, "")
        if not value:
            raise SecretError(f"environment variable {rest} is not set")
    elif scheme == "file":
        value = read_private_file(base_dir / Path(rest).expanduser()).rstrip("\r\n")
    elif scheme == "keychain":
        value = _from_keychain(rest)
    elif scheme == "plain" and allow_plain:
        value = rest
    else:
        raise SecretError("plain: secrets need allow_plaintext_secrets: true in the profile")
    if not value:
        raise SecretError(f"{scheme}: reference is empty")
    if len(value) < MIN_SECRET_LENGTH:
        raise SecretError(
            f"the secret is shorter than {MIN_SECRET_LENGTH} characters, so it cannot be "
            "masked reliably in reports; use a longer one for the test account"
        )
    return value
