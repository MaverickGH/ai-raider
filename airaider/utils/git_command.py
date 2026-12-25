"""How the host runs git inside a directory whose content it does not trust.

A checkout under test can contain a committed bare repository: plain files named ``HEAD``,
``config``, ``objects`` and ``refs``. Git picks it up when it runs in that directory and
then answers from data, and follows settings, that the author of the change wrote. An
author could make a scan of that directory see no changed files this way.
"""

from __future__ import annotations


#: Start of every git command that runs in a scanned directory. Options given on the command
#: line win over the configuration of the repository.
GIT = (
    "git",
    # Only a repository with a ``.git``, which git never checks out, is accepted.
    "-c",
    "safe.bareRepository=explicit",
    # This setting names a program that git starts.
    "-c",
    "core.fsmonitor=false",
)


__all__ = ["GIT"]
