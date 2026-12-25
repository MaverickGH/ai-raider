"""What ``--copy-exclude`` leaves out of the disposable copy.

A pattern usually keeps something from the agents, such as a file with secrets. So one that
matches nothing is a mistake that the user has to hear about.
"""

from __future__ import annotations

import contextlib
import os
import unicodedata
from collections import Counter
from fnmatch import fnmatchcase
from functools import cached_property
from pathlib import Path, PurePosixPath


class Exclusions:
    """The patterns of the user, as they apply to one target."""

    def __init__(self, original: Path, patterns: list[str]) -> None:
        self.original = original
        #: As the user wrote it -> below the target.
        self.patterns = {raw: _relative(raw, original) for raw in patterns}
        self.counts: Counter[str] = Counter()
        self._directories: list[str] = []

    @cached_property
    def ignore_case(self) -> bool:
        return _ignores_case(self.original)

    def clear(self) -> None:
        self.counts.clear()
        self._directories.clear()

    def matching(self, name: str) -> list[str]:
        """The patterns that name this entry itself, not one of its parents."""
        name = self._comparable(name)
        last = name.rpartition("/")[2]
        return [
            raw
            for raw, pattern in self.patterns.items()
            if fnmatchcase(name if "/" in pattern else last, self._comparable(pattern))
        ]

    def leaves_out(self, entry: os.DirEntry[str], name: str) -> bool:
        found = self.matching(name)
        self.counts.update(found)
        if found and entry.is_dir(follow_symlinks=False):
            self._directories.append(name)
        return bool(found)

    def covers(self, name: str) -> bool:
        places = (PurePosixPath(name), *PurePosixPath(name).parents)
        return any(self.matching(place.as_posix()) for place in places if place.name)

    def matched(self) -> set[str]:
        """The patterns that matched something, also inside of what another one left out."""
        found = set(self.counts)
        for directory in self._directories:
            if len(found) == len(self.patterns):
                break
            for parent, names, files in os.walk(self.original / directory):
                here = Path(parent).relative_to(self.original)
                for name in (*names, *files):
                    found.update(self.matching((here / name).as_posix()))
        return found

    def _comparable(self, text: str) -> str:
        # macOS stores accents in another form than most programs type them.
        text = unicodedata.normalize("NFC", text)
        return text.casefold() if self.ignore_case else text


def _relative(raw: str, original: Path) -> str:
    """The pattern without ``./``, a final slash, and the path of the target."""
    pattern = os.path.normpath(os.path.expanduser(raw.strip()))  # noqa: PTH111
    if os.path.isabs(pattern):  # noqa: PTH117
        parent, name = os.path.split(pattern)
        for place in (pattern, os.path.join(os.path.realpath(parent), name)):  # noqa: PTH118
            with contextlib.suppress(ValueError):
                return Path(place).relative_to(original).as_posix()
    return pattern.replace(os.sep, "/").strip("/")


def _ignores_case(directory: Path) -> bool:
    """Whether the disk treats ``.env`` and ``.ENV`` as one name."""
    with contextlib.suppress(OSError), os.scandir(directory) as listing:
        for entry in listing:
            other = entry.name.swapcase()
            if other != entry.name and not entry.is_symlink():
                # Two files can have such names where case counts.
                try:
                    return os.path.samefile(entry.path, directory / other)  # noqa: PTH121
                except OSError:
                    return False
    with contextlib.suppress(OSError):
        return directory.with_name(directory.name.swapcase()).samefile(directory)
    return False


__all__ = ["Exclusions"]
