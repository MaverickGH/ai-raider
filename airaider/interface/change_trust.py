"""Keep the author of a proposed change from steering the scan that tests it.

A pull request scan runs on a machine with secrets, inside files its author wrote. Files
that can start programs there, or choose where the model key and the sandbox image come
from, are refused when they lie inside the change. Instructions and skills are read from
the base revision, like triage decisions: what is already reviewed and merged counts.

Every problem stops the scan. Nothing here applies outside of such a scan.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from airaider.config.loader import default_config_path
from airaider.core.paths import RUNS_DIR_NAME, run_dir_for, runs_base_dir
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.interface.triage_guard import (
    BaseRevisionError,
    base_commit,
    git_output,
    git_root,
    is_pull_request,
    read_blob,
    tests_a_diff,
)
from airaider.interface.utils import _should_activate_auto_scope, collect_local_sources
from airaider.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills
from airaider.tools.mcp.loader import config_path as mcp_config_path


if TYPE_CHECKING:
    import argparse


#: Command line only, so that no file in a checkout can set it.
OVERRIDE_FLAG = "--dangerously-trust-config-from-change"
_MAX_LINKS = 40
_MAX_SKILL_FILES = 500


class ChangeTrustError(ValueError):
    """The scan would depend on something the author of the change controls."""


def is_change_scan(args: argparse.Namespace, env: dict[str, str] | None = None) -> bool:
    """Whether the scan tests a proposed change rather than the operator's own directory."""
    env = dict(os.environ if env is None else env)
    if is_pull_request(env):
        return True
    if not getattr(args, "non_interactive", False):
        return False
    scope_mode = getattr(args, "scope_mode", None)
    if scope_mode == "diff" or tests_a_diff(args):
        return True
    return scope_mode == "auto" and _should_activate_auto_scope(
        _sources(args), non_interactive=True, env=env
    )


def apply_change_trust(args: argparse.Namespace, env: dict[str, str] | None = None) -> list[str]:
    """Check and replace what the change could control; returns what to tell the user."""
    env = dict(os.environ if env is None else env)
    if not is_change_scan(args, env):
        return []
    args.change_trust_applied = True
    roots = _roots(args)
    messages = _check_host_config(args, roots)
    messages += _pin_instruction(args, roots, env)
    messages += _pin_skills(args, roots, env)
    _check_runs_dir(args)
    messages += _check_committed_runs(args, env)
    return [sanitize_terminal_text(message) for message in messages]


# --- what belongs to the change -----------------------------------------------------


def _sources(args: argparse.Namespace) -> list[dict[str, Any]]:
    sources = collect_local_sources(getattr(args, "targets_info", None) or [])
    if mount := getattr(args, "workspace_mount", None):
        sources.append({"source_path": mount})
    return sources


def _roots(args: argparse.Namespace) -> list[Path]:
    """Directories whose content the author of the change may have written."""
    paths = [Path(str(source["source_path"])).expanduser() for source in _sources(args)]
    roots = [path.resolve() for path in paths]
    roots += [root for path in paths if (root := git_root(path))]
    here = git_root(Path.cwd())
    if here is not None:
        roots.append(here)
    elif not paths:
        # Nothing says where the change is, so it may be right here.
        roots.append(Path.cwd().resolve())
    return roots


def _absolute(path: Path) -> Path:
    return Path(os.path.abspath(path.expanduser()))  # noqa: PTH100 - links are followed below


def _inside(roots: list[Path], path: Path) -> bool:
    """Whether *path*, or any symlink on the way to its file, lies inside the change."""
    path = path.expanduser()
    real = path.resolve()
    current = _absolute(path)
    for _ in range(_MAX_LINKS):
        for place in (current, *current.parents):
            if any(place.resolve().is_relative_to(root) for root in roots):
                return True
        link = next((p for p in (*reversed(current.parents), current) if p.is_symlink()), None)
        if link is None:
            break
        current = _absolute(link.parent / link.readlink() / current.relative_to(link))
    else:
        return True
    return any(real.is_relative_to(root) for root in roots)


# --- files that act on the host -----------------------------------------------------


def _check_host_config(args: argparse.Namespace, roots: list[Path]) -> list[str]:
    config = getattr(args, "config", None)
    found = [
        f"the {what} {path} lies inside the change under test. Its author can edit it, and {effect}"
        for what, path, effect in (
            ("MCP configuration", mcp_config_path(), "it can start programs on this machine"),
            (
                "configuration",
                Path(config) if config else default_config_path(),
                "it chooses the sandbox image and where the model key is sent",
            ),
        )
        if (path.exists() or path.is_symlink()) and _inside(roots, path)
    ]
    if found and not getattr(args, "trust_config_from_change", False):
        raise ChangeTrustError(
            "; ".join(found)
            + f". Keep it outside the checkout. {OVERRIDE_FLAG} uses it anyway; only pass that "
            "when you have reviewed every version of the change yourself."
        )
    return [f"WARNING: {problem}. Used because of {OVERRIDE_FLAG}." for problem in found]


# --- files read from the base revision ----------------------------------------------


def _locate(path: Path, roots: list[Path]) -> tuple[Path, str]:
    """The checkout and the name in it, as committed: symlinks of the change do not count."""
    for candidate in (_absolute(path), path.expanduser().resolve()):
        for parent in candidate.parents:
            if (parent / ".git").exists():
                if parent.resolve() in roots:
                    return parent.resolve(), candidate.relative_to(parent).as_posix()
                break
    raise BaseRevisionError("it is not a path inside the git checkout under test")


def _base(
    args: argparse.Namespace, path: Path, roots: list[Path], env: dict[str, str]
) -> tuple[Path, str, str, str]:
    repo, name = _locate(path, roots)
    ref, commit = base_commit(
        repo, getattr(args, "diff_base", None), env, pull_request=is_pull_request(env)
    )
    return repo, name, commit, f"read from the base revision {ref} ({commit[:12]})"


def _unreadable(what: str, path: Path, problem: object) -> ChangeTrustError:
    return ChangeTrustError(
        f"the {what} {path} lies inside the change under test, whose author can edit it, and "
        f"the base revision could not be used instead: {problem}. Keep it outside the checkout, "
        "or merge it into the base branch first."
    )


def _pin_instruction(args: argparse.Namespace, roots: list[Path], env: dict[str, str]) -> list[str]:
    named = getattr(args, "instruction_file", None)
    if not named or not _inside(roots, path := Path(named)):
        return []
    try:
        repo, name, commit, source = _base(args, path, roots, env)
        text = (read_blob(repo, commit, name) or "").strip()
    except BaseRevisionError as exc:
        raise _unreadable("instruction file", path, exc) from exc
    if not text:
        raise _unreadable("instruction file", path, f"it is missing or empty at {commit[:12]}")
    args.instruction = args.user_instruction = text
    if getattr(args, "resume", None):
        args.user_explicit_instruction = text
    return [f"Instruction file {path}: {source}, not from the working tree"]


def _pin_skills(args: argparse.Namespace, roots: list[Path], env: dict[str, str]) -> list[str]:
    messages: list[str] = []
    directories: list[str] = []
    for path in env_skill_dirs():
        if not _inside(roots, path):
            directories.append(str(path))
            continue
        try:
            repo, name, commit, source = _base(args, path, roots, env)
            directories.append(str(_export_skills(repo, commit, name)))
        except BaseRevisionError as exc:
            raise _unreadable("skills directory", path, exc) from exc
        messages.append(f"Skills directory {path}: {source}, not from the working tree")
    if messages:
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(directories)
        requested = getattr(args, "skills", None)
        if requested and (error := validate_requested_skills(requested, max_skills=None)):
            raise ChangeTrustError(f"--skills, checked against the base revision: {error}")
    return messages


def _export_skills(repo: Path, commit: str, name: str) -> Path:
    listing = git_output(
        repo, "ls-tree", "-r", "--full-tree", "--name-only", "-z", commit, "--", f"{name}/"
    )
    files = [os.fsdecode(raw) for raw in listing.split(b"\0") if raw.endswith(b".md")]
    # The registry reads "<name>.md" and "<category>/<name>.md", nothing deeper.
    files = [file for file in files if file.removeprefix(f"{name}/").count("/") <= 1]
    if not files:
        raise BaseRevisionError(f"{name} holds no skills at {commit[:12]}")
    if len(files) > _MAX_SKILL_FILES:
        raise BaseRevisionError(f"{name} holds more than {_MAX_SKILL_FILES} files")
    target = Path(tempfile.mkdtemp(prefix="ai-raider-skills-"))
    atexit.register(shutil.rmtree, target, ignore_errors=True)
    for file in files:
        copy = target / file.removeprefix(f"{name}/")
        copy.parent.mkdir(exist_ok=True)
        copy.write_text(read_blob(repo, commit, file) or "", encoding="utf-8")
    return target


# --- the runs directory -------------------------------------------------------------


def _check_runs_dir(args: argparse.Namespace) -> None:
    """Refuse symlinks: they send reports elsewhere, or hide what they point to."""
    places = [runs_base_dir()]
    if resume := getattr(args, "resume", None):
        places.append(run_dir_for(resume))
    for place in places:
        if place.is_symlink():
            raise ChangeTrustError(
                f"{place} is a symbolic link to {place.readlink()}. In a scan of a proposed "
                "change its author may have created it, so nothing is written through it. "
                "Remove the link."
            )


def _check_committed_runs(args: argparse.Namespace, env: dict[str, str]) -> list[str]:
    """The runs directory is kept from the agents, so a change must not hide code in it."""
    runs = runs_base_dir().resolve()
    repo = git_root(Path.cwd())
    sources = [Path(str(s["source_path"])).expanduser().resolve() for s in _sources(args)]
    if repo is None or not any(runs.is_relative_to(source) for source in sources):
        return []
    name = runs.relative_to(repo).as_posix()
    try:
        if not git_output(repo, "ls-files", "-z", "--", name):
            return []
        _, commit = base_commit(
            repo, getattr(args, "diff_base", None), env, pull_request=is_pull_request(env)
        )
        changed = git_output(
            repo, "diff-tree", "-r", "--name-only", "-z", commit, "HEAD", "--", name
        )
    except BaseRevisionError as exc:
        raise ChangeTrustError(f"files committed under {name} could not be checked: {exc}") from exc
    if changed:
        raise ChangeTrustError(
            f"the change adds or edits files under {name}. AI-Raider writes its reports there "
            "and does not show that directory to the agents, so those files would not be tested. "
            "Remove them from the change."
        )
    return [f"WARNING: files committed under {RUNS_DIR_NAME} are not part of the scan."]


__all__ = [
    "OVERRIDE_FLAG",
    "ChangeTrustError",
    "apply_change_trust",
    "is_change_scan",
]
