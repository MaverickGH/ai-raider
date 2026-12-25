"""How the host runs git inside a directory whose content it does not trust.

A checkout under test can contain a committed bare repository: plain files named ``HEAD``,
``config``, ``objects`` and ``refs``. Git picks it up when it runs in that directory and
then answers from data, and follows settings, that the author of the change wrote. An
author could make a scan of that directory see no changed files this way.

A sandbox can do more: it writes to a live checkout, and outside of the mounted ``.git`` it
can create or change repositories, their configuration and hooks. Several settings name
programs that git starts. Every git command in such a directory therefore goes through
:func:`run_git`, which overrides them and never contacts a remote.
"""

from __future__ import annotations

import os
import subprocess
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from pathlib import Path


#: Start of every such command. Options given on the command line win over the
#: configuration of the repository.
GIT = (
    "git",
    "--no-pager",
    # Only a repository with a ``.git``, which git never checks out, is accepted.
    "-c",
    "safe.bareRepository=explicit",
    # The settings below name programs that git starts.
    "-c",
    "core.fsmonitor=false",
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "core.sshCommand=false",
    "-c",
    "core.askPass=",
    "-c",
    "credential.helper=",
)
_ENVIRONMENT = {
    # A repository can claim that objects are missing and to be fetched from its "remote",
    # whose URL, upload-pack or transport helper is a command. Git before 2.45 does not
    # know the first variable; the second one allows no transport at all.
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "none",
    "GIT_TERMINAL_PROMPT": "0",
    # Do not write to the index, which would also run a hook.
    "GIT_OPTIONAL_LOCKS": "0",
}
_DIFFS = frozenset({"diff", "diff-tree"})
_TIMEOUT = 120.0


def run_git(
    where: Path | None,
    *args: str,
    options: tuple[str, ...] = (),
    data: bytes | None = None,
    timeout: float | None = _TIMEOUT,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a local git command in *where* (``None``: the current directory).

    The repository there cannot make it start a program or use the network. *options* go
    before the subcommand, *env* is added to the environment.
    """
    place = () if where is None else ("-C", str(where))
    if args[0] in _DIFFS:
        args = (args[0], "--no-ext-diff", "--no-textconv", *args[1:])
    return subprocess.run(  # noqa: S603
        [*GIT, *place, *options, *args],
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        capture_output=True,
        check=False,
        timeout=timeout,
        env={**os.environ, **_ENVIRONMENT, **(env or {})},
    )


def is_partial_clone(where: Path) -> bool:
    """Whether git would fetch missing objects here, which :func:`run_git` does not let it."""
    result = run_git(where, "config", "--get-regexp", r"^remote\..*\.promisor$")
    return result.returncode == 0


PARTIAL_CLONE_HINT = (
    "This is a partial clone, and a scan does not fetch missing objects. Get them with "
    "'git fetch --refetch --no-filter' or clone without --filter."
)


__all__ = ["PARTIAL_CLONE_HINT", "is_partial_clone", "run_git"]
