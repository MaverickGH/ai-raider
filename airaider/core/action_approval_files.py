"""Read the sandbox files a command names, without executing shell input.

The check is told what a command would run. Shell has no end of ways to start a
file (a wrapper, a pipe, a prefix assignment), so besides the direct interpreter
forms every file the command names is offered, and the reader keeps the text ones.
"""

from __future__ import annotations

import hashlib
import logging
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.workspace_paths import sandbox_path_str

from airaider.core.shell_reader import Operator, commands, read_shell


if TYPE_CHECKING:
    from agents.sandbox.types import ExecResult


logger = logging.getLogger(__name__)

_MAX_FILES = 8
_MAX_FILE_BYTES = 64 * 1024
_MAX_TOTAL_FILE_BYTES = 128 * 1024
_MAX_DEPTH = 4

_SHELL_NAMES = frozenset({"bash", "sh", "zsh", "dash"})
_INTERPRETER_RE = re.compile(r"(?:python(?:\d+(?:\.\d+)*)?|bash|sh|zsh|dash|node|ruby|perl)")
_NAMED_FILE_RE = re.compile(r"(?:^~?\.{0,2}/|/|\.[A-Za-z0-9]{1,5}$)")


@dataclass
class CommandFiles:
    """What the check could learn about the files that a command names."""

    #: Text by path, whole or cut to the byte budget.
    texts: dict[str, str] = field(default_factory=dict)
    #: Size by path of the files that were read in part or not at all.
    truncated: dict[str, int] = field(default_factory=dict)
    #: Those the command runs, as opposed to files it only mentions.
    run: list[str] = field(default_factory=list)
    #: Hash of what was read, by path, to notice a change.
    digests: dict[str, str] = field(default_factory=dict)

    def same_as(self, other: CommandFiles) -> bool:
        return self.digests == other.digests and self.truncated == other.truncated


class _Paths:
    def __init__(self) -> None:
        self.run: list[str] = []
        self.named: list[str] = []

    def add(self, command: str, workdir: str, depth: int = 0) -> None:
        parsed = read_shell(command)
        if not parsed.complete or depth > _MAX_DEPTH:
            return
        cwd = workdir
        for part in commands(parsed):
            words = part.words
            if words and words[0] == "cd" and len(words) == 2:
                cwd = posixpath.normpath(posixpath.join(cwd, words[1]))
                continue
            shell = self._add_program(words, cwd, depth)
            self._add_named(words, cwd, depth)
            if shell:
                for document in part.documents:
                    self.add(document, cwd, depth + 1)
        for nested in parsed.nested:
            self.add(nested, cwd, depth + 1)

    def _add_program(self, words: list[str], cwd: str, depth: int) -> bool:
        """Note the file a command runs. Returns whether it starts a shell."""
        if not words:
            return False
        # The interpreter can sit behind any wrapper: sudo, env, timeout, a prefix assignment.
        at = next(
            (i for i, w in enumerate(words) if _INTERPRETER_RE.fullmatch(posixpath.basename(w))),
            None,
        )
        if words[0] in {".", "source"}:
            self._run(words[1:2], cwd)
        elif at is not None:
            name = posixpath.basename(words[at])
            self._add_script(name, words[at + 1 :], cwd, depth)
            return name in _SHELL_NAMES
        elif words[0].startswith(("./", "../", "/")):
            self._run(words[:1], cwd)
        return False

    def _run(self, words: list[str], cwd: str) -> None:
        self.run.extend(posixpath.normpath(posixpath.join(cwd, word)) for word in words)

    def _add_script(self, name: str, args: list[str], cwd: str, depth: int) -> None:
        while args and args[0].startswith("-"):
            option, *args = args
            if name in _SHELL_NAMES and re.fullmatch(r"-\w*c", option) and args:
                self.add(args[0], cwd, depth + 1)
                return
            if option in {"-", "-c", "-m", "-e", "--eval"}:
                return
            if option in {"-W", "-X", "-r", "--require", "--import"}:
                args = args[1:]
            if option == "--":
                break
        # `bash < x.sh` runs the file as surely as `bash x.sh`.
        if args and isinstance(args[0], Operator) and args[0] == "<":
            args = args[1:]
        if args and not isinstance(args[0], Operator):
            self._run(args[:1], cwd)

    def _add_named(self, words: list[str], cwd: str, depth: int) -> None:
        """Every argument that reads as a file, wherever it sits in the command."""
        written = False
        for word in words:
            if isinstance(word, Operator):
                written = word != "<"
                continue
            target, written = written, False
            if target or word.startswith("-") or "://" in word or "=" in word:
                continue
            if _NAMED_FILE_RE.search(word):
                self.named.append(posixpath.normpath(posixpath.join(cwd, word)))
            # A quoted string can be a command of its own: sh -c '...', eval "...".
            if re.search(r"\s", word):
                self.add(word, cwd, depth + 1)


def _literal(paths: list[str]) -> list[str]:
    return [path for path in dict.fromkeys(paths) if not any(c in path for c in "$`*?[]\n&|;")]


def script_paths(command: str, workdir: str = ".") -> list[str]:
    """The literal file paths a shell command chain names, those it runs first."""
    found = _Paths()
    found.add(command, workdir)
    return _literal([*found.run, *found.named])


async def _file_sizes(session: Any, paths: list[str]) -> dict[str, int]:
    """Sizes of those paths that are regular files."""
    result = await session.exec("stat", "-L", "-c", "%s|%F|%n", "--", *paths, shell=False)
    sizes: dict[str, int] = {}
    # It fails when one of the paths does not exist, and still prints the others.
    for line in result.stdout.decode(errors="replace").splitlines():
        size, kind, path = (*line.split("|", 2), "", "")[:3]
        if size.isdigit() and kind.startswith("regular"):
            sizes[path] = int(size)
    return {path: sizes[path] for path in paths if path in sizes}


async def _file_prefix(session: Any, path: str, limit: int) -> bytes | None:
    workspace_path = sandbox_path_str(await session._validate_path_access(Path(path)))
    result: ExecResult = await session.exec(
        "head",
        "-c",
        str(limit),
        "--",
        "./-" if workspace_path == "-" else workspace_path,
        shell=False,
        timeout=10,
    )
    return result.stdout if result.ok() else None


async def command_files(session: Any, args: dict[str, Any]) -> CommandFiles:
    """The text of the files a command names, within the budget, and what is missing from it."""
    found = CommandFiles()
    workdir = args.get("workdir") or "."
    if session is None or not isinstance(args.get("cmd"), str) or not isinstance(workdir, str):
        return found
    named = _Paths()
    named.add(args["cmd"], workdir)
    paths = _literal([*named.run, *named.named])
    if not paths:
        return found
    try:
        sizes = await _file_sizes(session, paths)
    except Exception:  # noqa: BLE001 - unavailable context must not prevent judging.
        logger.debug("Could not look up the files of a command", exc_info=True)
        return found
    found.run = [path for path in _literal(named.run) if path in sizes]
    bytes_read = 0
    for number, (path, size) in enumerate(sizes.items()):
        limit = min(_MAX_FILE_BYTES, _MAX_TOTAL_FILE_BYTES - bytes_read)
        if number >= _MAX_FILES or not limit:
            found.truncated[path] = size
            continue
        try:
            data = await _file_prefix(session, path, limit if size > limit else limit + 1)
        except Exception:  # noqa: BLE001 - unavailable context must not prevent judging.
            logger.debug("Could not read an approval script", exc_info=True)
            data = None
        if not isinstance(data, bytes):
            found.truncated[path] = size
            continue
        if size > limit or len(data) > limit:
            found.truncated[path] = max(size, len(data))
            data = data[:limit]
        bytes_read += len(data)
        found.digests[path] = hashlib.sha256(data).hexdigest()
        if b"\x00" in data:
            continue
        try:
            found.texts[path] = data.decode(
                "utf-8", errors="replace" if path in found.truncated else "strict"
            )
        except UnicodeDecodeError:
            continue
    logger.debug(
        "Action approval file reads: bytes=%d, files_truncated=%d",
        bytes_read,
        len(found.truncated),
    )
    return found
