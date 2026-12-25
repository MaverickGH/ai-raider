"""Give the sandbox a disposable copy of the checkout.

The sandbox mounts the scanned directory writable. An agent that was talked into it by text
in the code could then change files that the user or a later CI step runs. The agents
therefore work in a copy that is deleted after the scan, unless the user asks for
``--live-checkout``. What they changed in it is kept as a patch in the run directory.

The copy is made on the host before the sandbox starts and is read again after the sandbox
is gone. Its content is untrusted by then: links in it are never followed.
"""

from __future__ import annotations

import atexit
import contextlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from airaider.authn.redaction import redact, redact_bytes
from airaider.core.paths import run_dir_for, runs_base_dir
from airaider.core.run_files import write_bytes
from airaider.interface.copy_place import Place, make_place, remove_leftovers
from airaider.utils.git_command import run_git
from airaider.utils.tree_copy import copy_tree


if TYPE_CHECKING:
    import argparse
    from collections.abc import Iterable, Iterator


logger = logging.getLogger(__name__)

PATCH_NAME = "workspace-changes"
# Mounted read-only by the sandbox, so the agents cannot change them.
_METADATA = frozenset({".git", ".agents", ".codex", ".ai-raider"})
_MAX_FILE_BYTES = 1024 * 1024
_MAX_PATCH_FILES = 500
_MAX_PATCH_INPUT = 20 * 1024 * 1024
_MAX_LISTED = 50
_GIT_TIMEOUT = 120
_CONFIGS = frozenset({"config", "config.worktree"})
_ALLOWED = {
    "core": frozenset(
        {
            "repositoryformatversion",
            "filemode",
            "bare",
            "ignorecase",
            "precomposeunicode",
            "symlinks",
            "autocrlf",
            "eol",
            "sparsecheckout",
            "sparsecheckoutcone",
            "worktree",
        }
    ),
    "remote": frozenset({"url", "fetch", "promisor", "partialclonefilter"}),
    "branch": frozenset({"remote", "merge"}),
    "submodule": frozenset({"url", "active"}),
}
# What git needs to read a repository. Hooks, backups, logs and files of other tools can
# hold credentials, and the agents do not need them.
_GIT_DIRECTORIES = frozenset({"objects", "refs", "reftable", "info", "modules", "worktrees"})
_GIT_FILES = _CONFIGS | {"HEAD", "index", "packed-refs", "shallow", "commondir", "gitdir"}
_GIT_INFO = frozenset({"exclude", "attributes", "sparse-checkout", "grafts"})
_NAMED_SECTIONS = frozenset({"remote", "branch", "submodule"})
_REF = re.compile(r"[+^]?(?:refs/|HEAD\b)")
_PLAIN_VALUE = re.compile(r"[\w./-]{0,100}")


@dataclass
class CheckoutCopy:
    """One scanned directory and the copy that the sandbox gets instead."""

    original: Path
    place: Place
    label: str
    run_name: str
    # Path in the copy -> what changes when the file is written, and whether it is a file.
    before: dict[str, tuple[int, int, int, bool]] = field(default_factory=dict)
    # Git configurations that could not be rebuilt and were left out.
    left_out: list[str] = field(default_factory=list)
    # Files the user may not read, and how many entries each --copy-exclude left out.
    unreadable: list[str] = field(default_factory=list)
    excluded: Counter[str] = field(default_factory=Counter)

    @property
    def root(self) -> Path:
        return self.place.root

    @property
    def tree(self) -> Path:
        return self.root / "tree"


_active: list[CheckoutCopy] = []


# --- before the scan ----------------------------------------------------------------


def protect_checkout(args: argparse.Namespace) -> list[str]:
    """Point local sources at disposable copies; raises ``ValueError`` when one fails."""
    messages = remove_leftovers(_delete)
    sources: list[dict[str, Any]] = []
    present = getattr(args, "local_sources", None) or []
    reachable = [Path(str(source["source_path"])).expanduser().resolve() for source in present]
    patterns = [
        pattern
        for item in getattr(args, "copy_exclude", None) or []
        if (pattern := item.strip("/"))
    ]
    made: list[CheckoutCopy] = []
    for source in present:
        # Clones and staged specs are temporary already; only the operator's own
        # directories ask for protected metadata.
        if not source.get("protect_metadata") or source.get("original_path"):
            sources.append(source)
            continue
        original = Path(str(source["source_path"])).expanduser().resolve()
        label = str(source.get("workspace_subdir") or "")
        try:
            copy = _make_copy(original, label, args.run_name, reachable, patterns)
        except BaseException:
            # The interactive interface may go on and try again.
            for earlier in made:
                _discard(earlier)
            raise
        made.append(copy)
        sources.append({**source, "source_path": str(copy.tree), "original_path": str(original)})
        messages += _describe(copy)
    args.local_sources = sources
    return messages


def _describe(copy: CheckoutCopy) -> list[str]:
    messages = [
        f"The agents work in a disposable copy of {copy.original}; your files stay unchanged. It "
        "holds the directory as it is now, with uncommitted, untracked and ignored files such as "
        ".env. If the agents edit files, the edits are saved as a patch in the run directory."
    ]
    if copy.excluded:
        counts = ", ".join(f"{pattern} ({count})" for pattern, count in copy.excluded.items())
        messages.append(f"Left out of the copy and not tested, by --copy-exclude: {counts}")
    if copy.left_out:
        messages.append(
            "WARNING: the copy lacks these git configurations, because they are damaged or "
            f"links: {_listed(copy.left_out)}"
        )
    if copy.unreadable:
        messages.append(
            "WARNING: these are not in the copy and not tested, because you may not read them: "
            f"{_listed(copy.unreadable)}"
        )
    return messages


def _listed(names: list[str]) -> str:
    more = len(names) - _MAX_LISTED
    shown = ", ".join(json.dumps(name, ensure_ascii=False) for name in names[:_MAX_LISTED])
    return shown + (f" and {more} more" if more > 0 else "")


def _make_copy(
    original: Path, label: str, run_name: str, reachable: list[Path], patterns: list[str]
) -> CheckoutCopy:
    excluded: Counter[str] = Counter()
    skip = _Skip(patterns, excluded)
    try:
        place = make_place(original, reachable, skip)
    except (OSError, ValueError) as exc:
        raise ValueError(
            f"no copy of {original} could be made for the scan: {exc}. Leave out large directories "
            "with --copy-exclude PATTERN, or let the agents work in the directory itself with "
            "--live-checkout (not in a scan of a proposed change)"
        ) from exc
    excluded.clear()
    copy = CheckoutCopy(original, place, label, run_name, excluded=excluded)
    _active.append(copy)
    try:
        copy.unreadable += copy_tree(original, copy.tree, skip, clone=place.clones)
        if copy.unreadable[:1] == ["."]:
            raise ValueError("you may not read it")  # noqa: TRY301
        copy.left_out += _clean_repositories(copy.tree)
        copy.before = dict(_inventory(copy.tree))
    except OSError as exc:
        _discard(copy)
        raise ValueError(f"{original} could not be copied for the scan: {exc}") from exc
    except ValueError as exc:
        _discard(copy)
        raise ValueError(f"no safe copy of {original} could be made for the scan: {exc}") from exc
    except BaseException:
        _discard(copy)
        raise
    return copy


class _Skip:
    """Leave out the runs directory, what the user named, and sockets, pipes and devices."""

    def __init__(self, patterns: Iterable[str], excluded: Counter[str]) -> None:
        self.patterns, self.excluded = list(patterns), excluded
        # By identity: it may be a link to a directory elsewhere in the checkout.
        self.runs = {(info.st_dev, info.st_ino) for info in _runs_dir_entries()}

    def __call__(self, entry: os.DirEntry[str], name: str) -> bool:
        for pattern in self.patterns:
            if fnmatchcase(name if "/" in pattern else entry.name, pattern):
                self.excluded[pattern] += 1
                return True
        if name == ".git/lfs":
            # Can be large, and is removed from the copy anyway.
            return True
        inode = entry.inode()
        if any(inode == number for _, number in self.runs):
            with contextlib.suppress(OSError):
                info = os.lstat(entry.path)
                return (info.st_dev, info.st_ino) in self.runs
        return not (
            entry.is_symlink()
            or entry.is_dir(follow_symlinks=False)
            or entry.is_file(follow_symlinks=False)
        )


def _runs_dir_entries() -> Iterator[os.stat_result]:
    runs = runs_base_dir()
    with contextlib.suppress(OSError):
        yield runs.lstat()
        yield runs.stat()


def _clean_repositories(tree: Path) -> list[str]:
    """Rewrite the configuration of every repository in the copy; returns those left out.

    CI checkouts keep access tokens in many places of it: headers, remote URLs, URL
    rewrites, proxies, included files. So nothing is removed from the configuration,
    but a new one is built from the few settings that git needs to read the repository.
    Raises ``ValueError`` when that fails for the scanned repository itself. In others,
    such as the test data of a project that works with git, it is left out instead.
    """
    left_out: list[str] = []
    for directory, names, files in os.walk(tree):
        here = Path(directory)
        # The second and third form are a bare or submodule repository, and a worktree.
        # Below them, "config" can also be the name of a branch.
        repository = "HEAD" in files and ({"objects", "refs"} <= set(names) or "commondir" in files)
        inside = ".git" in here.relative_to(tree).parts
        if here.name != ".git" and not repository:
            if inside:
                # Between .git/modules and a submodule such as "libs/a".
                _remove(here, files)
            continue
        for name in _CONFIGS.intersection((*files, *names)):
            path = here / name
            try:
                if path.is_symlink():
                    raise ValueError(f"{path.relative_to(tree)} is a symbolic link")  # noqa: TRY301
                if path.is_file():
                    _rebuild_config(path)
            except ValueError as exc:
                if here in (tree, tree / ".git"):
                    raise
                path.unlink()
                files[:] = [file for file in files if file != name]
                left_out.append(path.relative_to(tree).as_posix())
                logger.warning("%s is not in the copy the agents see: %s", left_out[-1], exc)
        if inside:
            _keep_what_git_reads(here, names, files)
            continue
        # Git writes the URL it fetched from into these. The agents do not need them.
        for name in files:
            if name == "FETCH_HEAD" or "credential" in name.lower():
                (here / name).unlink()
        if "logs" in names and not (here / "logs").is_symlink():
            names.remove("logs")
            shutil.rmtree(here / "logs")
    return left_out


def _keep_what_git_reads(here: Path, names: list[str], files: list[str]) -> None:
    """Reduce a git directory to :data:`_GIT_FILES`; *names* keeps what is walked next."""
    _remove(
        here,
        [name for name in files if name not in _GIT_FILES and not name.startswith("sharedindex.")],
    )
    for name in set(names) - _GIT_DIRECTORIES:
        _remove(here, [name])
    info = here / "info"
    if info.is_dir() and not info.is_symlink():
        _remove(info, [entry.name for entry in info.iterdir() if entry.name not in _GIT_INFO])
    names[:] = [name for name in names if name in ("modules", "worktrees")]


def _remove(directory: Path, names: list[str]) -> None:
    for name in names:
        path = directory / name
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()


def _rebuild_config(path: Path) -> None:
    lines = [
        "# Written by AI-Raider: only what git needs, so that no credentials are left.",
    ]
    settings = []
    for key, value in _config_entries(path):
        section, _, rest = key.partition(".")
        subsection, _, name = rest.rpartition(".")
        section, name = section.lower(), name.lower()
        kept = _allowed_value(section, subsection, name, value)
        if kept is not None:
            settings.append((section, subsection, name, kept))
    # "git push -u <url>" makes the whole URL the remote of a branch. "." is this repository.
    remotes = {".", *(subsection for section, subsection, *_ in settings if section == "remote")}
    for section, subsection, name, kept in settings:
        if (section, name) == ("branch", "remote") and kept not in remotes:
            continue
        title = f"{section} {_quoted(subsection)}" if subsection else section
        lines += [f"[{title}]", f"\t{name} = {_quoted(kept)}"]
    mode = stat.S_IMODE(path.stat().st_mode) | stat.S_IWUSR
    path.unlink()
    path.write_text("\n".join([*lines, ""]), encoding="utf-8", errors="surrogateescape")
    path.chmod(mode)


def _config_entries(path: Path) -> list[tuple[str, str]]:
    try:
        result = run_git(None, "config", "--file", str(path), "--no-includes", "-z", "--list")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"its git configuration could not be read: {exc}") from exc
    if result.returncode != 0:
        raise ValueError(
            f"its git configuration could not be read: {os.fsdecode(result.stderr).strip()}"
        )
    listing = result.stdout.decode("utf-8", errors="surrogateescape")
    pairs = (entry.partition("\n") for entry in listing.split("\0") if entry)
    # A key without a value is a boolean that is on.
    return [(key, value if separator else "true") for key, separator, value in pairs]


def _allowed_value(section: str, subsection: str, name: str, value: str) -> str | None:
    """The value to keep for a setting, or ``None`` to leave the setting out."""
    if section == "extensions" and not subsection:
        # Git must know them all, or it would misread the repository.
        return value if _PLAIN_VALUE.fullmatch(value) else None
    if name not in _ALLOWED.get(section, frozenset()):
        return None
    if bool(subsection) != (section in _NAMED_SECTIONS):
        return None
    # A remote can be named by its URL.
    if "://" in subsection or "@" in subsection:
        return None
    if name in ("fetch", "merge") and not _REF.match(value):
        return None
    return _without_credentials(value) if name == "url" else value


def _quoted(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def _without_credentials(url: str) -> str | None:
    """A URL that holds no password or token, or ``None`` when that is not certain."""
    if "://" not in url:
        # A local path, or the scp form user@host:path, which cannot hold a password.
        user, _, host = url.rpartition("@")
        return url if "::" not in url and not {"@", ":"} & set(user) else None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https", "ssh", "git", "file"):
        return None
    user, _, host = parts.netloc.rpartition("@")
    if parts.scheme == "ssh" and user and ":" not in user:
        host = f"{user}@{host}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


# --- after the scan -----------------------------------------------------------------


def finish_checkout_copies() -> list[str]:
    """Save what the agents changed, then delete the copies. Call it once the sandbox is gone."""
    messages = []
    while _active:
        copy = _active[0]
        try:
            run_dir = run_dir_for(copy.run_name)
            if run_dir.is_dir() and (patch := _save_changes(copy, run_dir)):
                messages.append(f"Edits the agents made in the copy of {copy.original}: {patch}")
        except (OSError, ValueError, subprocess.SubprocessError):
            logger.exception("saving the changes made in %s failed", copy.tree)
            messages.append(f"WARNING: edits made in the copy of {copy.original} were not saved")
        finally:
            _discard(copy)
    return messages


def _discard(copy: CheckoutCopy) -> None:
    if copy in _active:
        _active.remove(copy)
    _delete(copy.root)
    if not copy.root.exists():
        copy.place.release()


def _delete(root: Path) -> None:
    def retry(function: Any, path: str, _error: BaseException) -> None:
        # A directory without write permission keeps its entries from being removed.
        with contextlib.suppress(OSError):
            for place in (Path(path).parent, Path(path)):
                if place.is_relative_to(root) and not place.is_symlink():
                    if hasattr(os, "chflags"):
                        os.chflags(place, 0)  # a file can be locked against changes
                    place.chmod(0o700)
            function(path)

    shutil.rmtree(root, onexc=retry)
    if root.exists():
        logger.warning("the disposable copy %s could not be deleted completely", root)


def _inventory(tree: Path) -> Iterator[tuple[str, tuple[int, int, int, bool]]]:
    """Files and links below *tree*, without following links."""
    for directory, names, files in os.walk(tree):
        here = Path(directory)
        if here == tree:
            names[:] = [name for name in names if name not in _METADATA]
        for name in (*files, *(n for n in names if (here / n).is_symlink())):
            path = here / name
            if here == tree and name in _METADATA:
                continue
            with contextlib.suppress(OSError):
                info = path.lstat()
                identity = (info.st_ino, info.st_ctime_ns, info.st_size)
                yield (
                    path.relative_to(tree).as_posix(),
                    (*identity, stat.S_ISREG(info.st_mode)),
                )


def _read(root: Path, name: str) -> tuple[bytes, bool] | None:
    """Content and executable bit of a regular file; ``None`` if a link is on the way."""
    parts = name.split("/")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    if os.open not in os.supports_dir_fd:
        path = root
        for part in parts:
            path /= part
            if path.is_symlink():
                return None
        handle = os.open(path, flags | getattr(os, "O_BINARY", 0))
    else:
        handle = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        for index, part in enumerate(parts):
            kind = os.O_DIRECTORY if index < len(parts) - 1 else 0
            try:
                following = os.open(part, flags | kind, dir_fd=handle)
            finally:
                os.close(handle)
            handle = following
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            return None
        content = stream.read(_MAX_FILE_BYTES + 1)
    if len(content) > _MAX_FILE_BYTES:
        raise ValueError("too large")
    return content, bool(info.st_mode & stat.S_IXUSR)


def _save_changes(copy: CheckoutCopy, run_dir: Path) -> Path | None:
    after = dict(_inventory(copy.tree))
    names = sorted(
        name
        for name in {*copy.before, *after}
        # What --copy-exclude left out would look new here.
        if copy.before.get(name) != after.get(name) and not _is_excluded(copy, name)
    )
    ignored = _ignored(
        copy.original,
        [
            name
            for name in names
            # Git gives up on a path below something that is a file or link in the original.
            if copy.before.keys().isdisjoint((name, *map(str, PurePosixPath(name).parents)))
        ],
    )
    omitted: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ai-raider-patch-") as scratch_name:
        scratch = Path(scratch_name).resolve()
        for side in ("a", "b"):
            (scratch / side).mkdir()
        count = size = 0
        for name in names:
            if name in ignored:
                continue
            try:
                pair = _masked(name, _versions(copy, name, after))
            except (OSError, ValueError):
                pair = None
            if pair is not None and pair[0] == pair[1]:
                continue
            weight = sum(len(version[0]) for version in pair or () if version)
            if pair is None or count >= _MAX_PATCH_FILES or size + weight > _MAX_PATCH_INPUT:
                omitted.append(name)
                continue
            count, size = count + 1, size + weight
            for side, version in zip(("a", "b"), pair, strict=True):
                if version is not None:
                    path = scratch / side / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(version[0])
                    path.chmod(0o755 if version[1] else 0o644)
        diff = _diff(scratch) if count else b""
    if not diff and not omitted:
        return None
    note = [
        "Edits the agents made in the disposable copy of the scanned directory.",
        "They are not reviewed. Read them before you apply any of them.",
    ]
    if ignored:
        note.append(f"Left out: {len(ignored)} new file(s) that .gitignore excludes.")
    if omitted:
        note.append(
            f"Left out: {len(omitted)} link(s), large or unreadable file(s), "
            "or file(s) with a secret that cannot be masked:"
        )
        note += [f"  {json.dumps(redact(name))}" for name in omitted[:_MAX_LISTED]]
    path = _free_name(run_dir, copy.label)
    write_bytes(path, "\n".join([*note, "", ""]).encode() + diff)
    return path


def _masked(
    name: str, pair: tuple[tuple[bytes, bool] | None, tuple[bytes, bool] | None] | None
) -> tuple[tuple[bytes, bool] | None, tuple[bytes, bool] | None] | None:
    """Both versions without the secrets of an auth profile, which an agent may have saved.

    Masked before the comparison, so that the patch stays well-formed.
    """
    if pair is None or redact(name) != name:
        return None
    versions: list[tuple[bytes, bool] | None] = []
    for version in pair:
        content = redact_bytes(version[0]) if version else None
        if version and content is None:
            return None
        versions.append((content, version[1]) if version and content is not None else None)
    return versions[0], versions[1]


def _is_excluded(copy: CheckoutCopy, name: str) -> bool:
    places = [PurePosixPath(name), *PurePosixPath(name).parents]
    return any(
        fnmatchcase(place.as_posix() if "/" in pattern else place.name, pattern)
        for pattern in copy.excluded
        for place in places
    )


def _versions(
    copy: CheckoutCopy, name: str, after: dict[str, tuple[int, int, int, bool]]
) -> tuple[tuple[bytes, bool] | None, tuple[bytes, bool] | None] | None:
    """The file before and after, or ``None`` when a patch cannot show the difference."""
    old, new = copy.before.get(name), after.get(name)
    if (old and not old[3]) or (new and not new[3]) or ".git" in name.lower().split("/"):
        return None
    # The original is read only at paths it had as a plain file: a link there may lead
    # to any file of the host, and the agents choose the names in the copy.
    before = _read(copy.original, name) if old else None
    now = _read(copy.tree, name) if new else None
    if (old and before is None) or (new and now is None):
        return None
    return before, now


def _ignored(original: Path, names: list[str]) -> set[str]:
    """New files that the project ignores, such as build output."""
    if not names:
        return set()
    try:
        data = b"\0".join(os.fsencode(name) for name in names) + b"\0"
        result = run_git(original, "check-ignore", "-z", "--stdin", data=data)
    except (OSError, subprocess.SubprocessError):
        return set()
    return {os.fsdecode(name) for name in result.stdout.split(b"\0") if name}


def _diff(scratch: Path) -> bytes:
    result = subprocess.run(  # noqa: S603
        [
            *("git", "diff", "--no-index", "--no-ext-diff", "--no-textconv", "--no-renames"),
            *("--no-color", "--no-prefix", "--binary", "a", "b"),
        ],
        cwd=scratch,
        capture_output=True,
        check=False,
        timeout=_GIT_TIMEOUT,
        env={
            **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CEILING_DIRECTORIES": str(scratch.parent),
        },
    )
    if result.returncode not in (0, 1):
        raise ValueError(result.stderr.decode("utf-8", errors="replace").strip())
    return result.stdout


def _free_name(run_dir: Path, label: str) -> Path:
    """A name no earlier part of a resumed run, or other target, has used."""
    path = run_dir / f"{PATCH_NAME}.patch"
    if os.path.lexists(path) and label:
        path = run_dir / f"{PATCH_NAME}-{label}.patch"
    number = 2
    while os.path.lexists(path):
        path = run_dir / f"{PATCH_NAME}-{number}.patch"
        number += 1
    return path


@atexit.register
def _discard_all() -> None:
    while _active:
        _discard(_active[0])


__all__ = ["PATCH_NAME", "CheckoutCopy", "finish_checkout_copies", "protect_checkout"]
