"""Start local MCP servers outside of a checkout whose author is not trusted.

A stdio MCP server runs on the host. Launchers such as ``npx`` and ``uvx`` read settings
(``.npmrc``, ``uv.toml``, ``package.json``) from the directory they start in and from its
parents. In a scan of a proposed change that directory belongs to the author of the change,
so the servers start in an empty private one instead. In other scans of a live checkout the
agents can write there, so at least the launchers do.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from airaider.tools.mcp.config import McpConnectionConfig


#: Programs that look up what to run, and read settings from the current directory to do so.
_LAUNCHERS = frozenset(
    {
        *("npx", "npm", "pnpm", "pnpx", "yarn", "bun", "bunx", "deno", "corepack"),
        *("uv", "uvx", "pipx", "poetry"),
    }
)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
# The option after which a program takes a command line.
_COMMAND_OPTIONS = {
    **dict.fromkeys(_SHELLS, r"-[a-z]*c[a-z]*"),
    "cmd": r"/[ckr]",
    "powershell": r"-c(?:ommand)?",
    "pwsh": r"-c(?:ommand)?",
}
# Options of "env" that take the next argument.
_ENV_VALUES = frozenset({"-u", "--unset", "-C", "--chdir", "-P"})


def is_launcher(config: McpConnectionConfig) -> bool:
    """Whether the server starts through a launcher, also inside ``sh -c`` and the like."""
    if config.transport != "stdio" or not config.command:
        return False
    return starts_launcher([config.command, *config.args])


def starts_launcher(words: list[str]) -> bool:
    """The same for the words of any command line."""
    # Wrappers can be nested, such as "env sh -c 'exec npx ...'".
    for _ in range(8):
        while words and (words[0] == "exec" or re.match(r"[A-Za-z_]\w*=", words[0])):
            words = words[1:]
        if not words:
            return False
        if _program(words[0]) in _LAUNCHERS:
            return True
        words = _wrapped(_program(words[0]), words[1:])
    return False


def _program(command: str) -> str:
    name = re.split(r"[/\\]", command.strip("\"'"))[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", name)


def _wrapped(program: str, args: list[str]) -> list[str]:
    """The command line that a wrapper such as ``env`` or ``cmd /c`` starts; else nothing."""
    if program == "env":
        return _after_env(args)
    pattern = _COMMAND_OPTIONS.get(program)
    for index, option in enumerate(args if pattern else []):
        if re.fullmatch(str(pattern), option, re.IGNORECASE):
            following = args[index + 1 :]
            # What follows the text of a POSIX shell are its positional parameters.
            return _split(" ".join(following[:1] if program in _SHELLS else following))
    return []


def _after_env(args: list[str]) -> list[str]:
    index = 0
    while index < len(args) and args[index].startswith("-"):
        option = args[index]
        text = re.fullmatch(r"(?:-S|--split-string=?)(.*)", option, re.DOTALL)
        if text and text[1]:
            return [*_split(text[1]), *args[index + 1 :]]
        if text:
            return [*_split(" ".join(args[index + 1 : index + 2])), *args[index + 2 :]]
        index += 2 if option in _ENV_VALUES else 1
    return args[index:]


def _split(text: str) -> list[str]:
    try:
        return shlex.split(text, posix="\\" not in text)
    except ValueError:
        return text.split()


class McpLaunchError(ValueError):
    """A server would run a file that the author of the change controls."""


@dataclass(frozen=True)
class IsolatedLaunch:
    """Where servers start, and how paths in their configuration are read from there."""

    directory: Path
    # Relative paths in the configuration are meant from here.
    origin: Path
    untrusted: Callable[[Path], bool]
    trust_change: bool = False
    # Other servers keep the current directory.
    launchers_only: bool = False

    def prepare(self, config: McpConnectionConfig) -> tuple[McpConnectionConfig, list[str]]:
        """The server as it is started, and what to tell the user about it."""
        if config.transport != "stdio" or not config.command:
            return config, []
        notes: list[str] = []
        command = self._command(config, notes)
        args = [self._argument(config.name, argument, notes) for argument in config.args]
        if any(_dotted(word) for arg in config.args if " " in arg for word in _split(arg)):
            notes.append(
                f"MCP server {config.name}: a relative path inside its command line is read from "
                "an empty directory in this scan; write an absolute path"
            )
        notes += [
            f"MCP server {config.name}: the relative path in the variable {name} is read from an "
            "empty directory in this scan; write an absolute path"
            for name, value in config.env.items()
            if any(_dotted(part) for part in value.split(os.pathsep))
        ]
        return config.model_copy(update={"command": command, "args": args}), notes

    def _command(self, config: McpConnectionConfig, notes: list[str]) -> str:
        command = os.path.expanduser(config.command or "")  # noqa: PTH111 - must stay a string
        if os.path.dirname(command):  # noqa: PTH120 - "./run" and "run" differ
            found: Path | None = self.origin / command
            command = str(found)
        else:
            path = shutil.which(command, path=config.env.get("PATH"))
            found = self.origin / path if path else None
        if found is not None and self.untrusted(found):
            self._refuse(f"MCP server {config.name}: the command {found}", notes)
        return command

    def _argument(self, name: str, argument: str, notes: list[str]) -> str:
        option, separator, value = argument.partition("=")
        if not (separator and option.startswith("-")):
            option, separator, value = "", "", argument
        path = self.origin / value
        if _dotted(value):
            if self.untrusted(path):
                self._refuse(f"MCP server {name}: the relative path {argument}", notes)
            return f"{option}{separator}{path.resolve()}"
        if not value or value.startswith("-"):
            return argument
        if os.path.isabs(value):  # noqa: PTH117
            if self.untrusted(path):
                notes.append(
                    f"MCP server {name}: {argument} lies inside the change under test. That is "
                    "safe for data the server reads, not for a program it runs"
                )
            return argument
        if path.is_file():
            if not self.untrusted(path):
                return f"{option}{separator}{path.resolve()}"
            # May be a package name that the change copied, so it is only reported.
            notes.append(
                f"MCP server {name}: a file {value} exists in the change under test. It is not "
                "used, because the server starts in an empty directory"
            )
        return argument

    def _refuse(self, what: str, notes: list[str]) -> None:
        problem = f"{what} lies inside the change under test, whose author can edit it"
        if not self.trust_change:
            raise McpLaunchError(
                f"{problem}. Use a program outside the checkout. For a directory that the server "
                "only reads, write the absolute path"
            )
        notes.append(problem)


def _dotted(value: str) -> bool:
    return value in (".", "..") or value.startswith(("./", "../"))


_isolation: IsolatedLaunch | None = None


def set_isolated_launch(isolation: IsolatedLaunch | None) -> None:
    """Set for the scan that starts now; ``None`` keeps the current directory."""
    global _isolation  # noqa: PLW0603
    _isolation = isolation


def launch_settings(config: McpConnectionConfig) -> tuple[McpConnectionConfig, Path | None]:
    """The configuration to start *config* with, and its working directory if not the current."""
    if _isolation is None or (_isolation.launchers_only and not is_launcher(config)):
        return config, None
    # The checkout may have changed since the scan was accepted, so paths are checked again.
    return _isolation.prepare(config)[0], _isolation.directory


def is_isolated() -> bool:
    return _isolation is not None


__all__ = [
    "IsolatedLaunch",
    "McpLaunchError",
    "is_isolated",
    "is_launcher",
    "launch_settings",
    "set_isolated_launch",
]
