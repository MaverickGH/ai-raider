"""Decide which copy of the triage file a scan may trust.

``.ai-raider/triage.yaml`` is found automatically in the project directory. When the scan
tests a proposed change, that directory holds the change, so its author could add an entry
that suppresses their own new vulnerability and turn the job green. For such scans the
decisions are read from the base revision instead: what is already reviewed and merged
counts, what the change itself adds is listed and ignored.

A scan tests a proposed change when CI says it runs for a pull request, when diff-scope is
active or was attempted, or when a diff base was given. If the base revision cannot be
read, no decision is applied: more findings then fail the job, never fewer.

A file named with ``--triage-file`` or ``AIRAIDER_TRIAGE_FILE`` is the operator's choice
and is used as it is, with a warning when it lies inside the change.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.interface.utils import (
    _is_ci_environment,
    _is_pr_environment,
    _resolve_base_ref,
)
from airaider.report.lifecycle import active_triage, set_active_triage
from airaider.report.triage import (
    MAX_FILE_BYTES,
    TriageEntry,
    TriageError,
    TriageStore,
    find_triage,
    load_triage,
    parse_triage,
    resolve_triage_path,
)
from airaider.skills import env_skill_dirs
from airaider.utils.git_command import PARTIAL_CLONE_HINT, is_partial_clone, run_git


if TYPE_CHECKING:
    import argparse


logger = logging.getLogger(__name__)

# Target branch of a pull request, per CI system. GitHub is handled by _resolve_base_ref.
_TARGET_BRANCH_VARS = (
    "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    "GITLAB_MERGE_REQUEST_TARGET_BRANCH_NAME",
    "SYSTEM_PULLREQUEST_TARGETBRANCH",
    "BITBUCKET_PR_DESTINATION_BRANCH",
    "BUILDKITE_PULL_REQUEST_BASE_BRANCH",
    "CHANGE_TARGET",
)
# Set for pull requests only, or to "false" outside of them.
_PULL_REQUEST_VARS = (
    "BUILDKITE_PULL_REQUEST",
    "CIRCLE_PULL_REQUEST",
    "CHANGE_ID",
    "TRAVIS_PULL_REQUEST",
)
# CI systems that the general CI check does not know.
_OTHER_CI_VARS = ("TF_BUILD", "TEAMCITY_VERSION", "CODEBUILD_BUILD_ID")
_MAX_LISTED = 20


class BaseRevisionError(ValueError):
    """The base revision cannot be used as a source of triage decisions."""


def load_configured_triage(args: argparse.Namespace) -> None:
    """Load the triage file before anything runs; raises ``TriageError`` when it is bad."""
    store = find_triage(getattr(args, "triage_file", None))
    source = None
    if store is not None:
        source = {"kind": "file", "path": str(store.path), "decisions": len(store.entries)}
    set_active_triage(store, source)


def pin_triage(args: argparse.Namespace, env: dict[str, str] | None = None) -> list[str]:
    """Replace decisions a change under test could have written; returns what to tell the user.

    Called once diff-scope is known, before the scan starts.
    """
    env = dict(os.environ if env is None else env)
    pull_request = is_pull_request(env)
    proposed = pull_request or is_unmerged_build(env)
    if not (proposed or tests_a_diff(args)):
        return _describe_file()
    roots = _change_roots(args, include_cwd=proposed)
    messages = (
        # Already refused, or read from the base revision, by change_trust.
        [] if getattr(args, "change_trust_applied", False) else _warn_options(args, roots, env)
    )
    path, named = resolve_triage_path(getattr(args, "triage_file", None))
    path = Path(os.path.abspath(path))  # noqa: PTH100 - symlinks are compared separately
    inside = any(_contains(root, path) for root in roots)
    if named:
        return messages + _describe_file() + (_warn_named(args, path, env) if inside else [])
    if not inside and not proposed:
        return messages + _describe_file()
    return messages + _use_base_revision(args, path, env, pull_request=pull_request)


def _warn_options(args: argparse.Namespace, roots: list[Path], env: dict[str, str]) -> list[str]:
    """Warn about files the operator named that the author of the change can edit."""
    named = [
        (
            "MCP configuration",
            getattr(args, "mcp_config", None) or env.get("AIRAIDER_MCP_CONFIG"),
            "it can start programs on this machine",
        ),
        ("configuration", getattr(args, "config", None), "it sets the model and the sandbox image"),
        (
            "instruction file",
            getattr(args, "instruction_file", None),
            "it tells the agents what to do",
        ),
        *(("skills directory", str(path), "it guides the agents") for path in env_skill_dirs()),
    ]
    return [
        sanitize_terminal_text(
            f"WARNING: the {what} {value} lies inside the change under test, whose author can "
            f"edit it, and {effect}. Keep it outside the checkout."
        )
        for what, value, effect in named
        if value and any(_contains(root, _absolute(value)) for root in roots)
    ]


def _absolute(value: Any) -> Path:
    return Path(os.path.abspath(Path(str(value)).expanduser()))  # noqa: PTH100


def is_pull_request(env: dict[str, str]) -> bool:
    if _is_pr_environment(env) or any(env.get(name) for name in _TARGET_BRANCH_VARS):
        return True
    return any(env.get(name, "").lower() not in ("", "false", "0") for name in _PULL_REQUEST_VARS)


def is_unmerged_build(env: dict[str, str]) -> bool:
    """Whether this is CI, and not provably a push build of the default branch.

    Merge queues, comment triggers and manual runs can all test a change without saying
    that it is one. So the one trusted case is recognized, and everything else, including
    a CI system that does not report both the event and the default branch, is a change.
    """
    if not (_is_ci_environment(env) or any(env.get(name) for name in _OTHER_CI_VARS)):
        return False
    if is_pull_request(env):
        return True
    if env.get("GITHUB_ACTIONS"):
        event, trusted = env.get("GITHUB_EVENT_NAME"), "push"
        branch, default = env.get("GITHUB_REF"), _github_default_branch(env)
        default = default and f"refs/heads/{default}"
    elif env.get("GITLAB_CI"):
        event, trusted = env.get("CI_PIPELINE_SOURCE"), "push"
        branch, default = env.get("CI_COMMIT_BRANCH"), env.get("CI_DEFAULT_BRANCH", "")
    elif env.get("BUILDKITE"):
        event, trusted = env.get("BUILDKITE_SOURCE"), "webhook"
        branch = env.get("BUILDKITE_BRANCH")
        default = env.get("BUILDKITE_PIPELINE_DEFAULT_BRANCH", "")
    else:
        return True
    return event != trusted or not default or branch != default


def _github_default_branch(env: dict[str, str]) -> str:
    """The default branch as the runner reports it, not as the checkout claims."""
    try:
        payload = json.loads(Path(env.get("GITHUB_EVENT_PATH", "")).read_text(encoding="utf-8"))
        branch = payload["repository"]["default_branch"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return ""
    return branch if isinstance(branch, str) else ""


def within(path: Path, root: Path) -> bool:
    """Whether resolved *path* is *root* or lies in it.

    Directories are also compared by identity: on a case-insensitive file system the same
    directory has several spellings, and one of them must not look like another place.
    """
    if path.is_relative_to(root):
        return True
    try:
        wanted = root.stat()
    except OSError:
        return False
    for place in (path, *path.parents):
        try:
            if os.path.samestat(place.stat(), wanted):
                return True
        except OSError:
            continue
    return False


def tests_a_diff(args: argparse.Namespace) -> bool:
    scope = getattr(args, "diff_scope", None) or {}
    return bool(
        scope.get("active")
        or scope.get("skipped_diff_scope_sources")
        or (getattr(args, "diff_base", None) or "").strip()
    )


def git_root(start: Path) -> Path | None:
    """The checkout holding *start*.

    Found on disk instead of by asking git: git also fails for reasons such as a checkout
    owned by another user, which must not read as "not a repository".
    """
    start = start.resolve()
    return next((d for d in (start, *start.parents) if (d / ".git").exists()), None)


def _change_roots(args: argparse.Namespace, *, include_cwd: bool) -> list[Path]:
    sources = [
        Path(str(source["source_path"])).expanduser()
        for source in getattr(args, "local_sources", None) or []
        if isinstance(source, dict) and source.get("source_path")
    ]
    if include_cwd:
        sources.append(Path.cwd())
    return [root for source in sources for root in (source.resolve(), git_root(source)) if root]


def _contains(root: Path, path: Path) -> bool:
    return within(path, root) or within(path.resolve(), root)


def _describe_file() -> list[str]:
    store = active_triage()
    if store is None:
        return []
    return [f"Triage decisions: {len(store.entries)}, read from the file {store.path}"]


# --- reading the base revision ------------------------------------------------------


def git_output(repo: Path, *args: str) -> bytes:
    try:
        result = run_git(
            repo,
            *args,
            options=("--literal-pathspecs",),
            timeout=60,
            env={"GIT_NO_REPLACE_OBJECTS": "1"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BaseRevisionError(f"git could not be run: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        # Not for lookups that may fail: they print nothing.
        hint = f" {PARTIAL_CLONE_HINT}" if detail and is_partial_clone(repo) else ""
        raise BaseRevisionError(f"{detail or f'git {args[0]} failed'}{hint}")
    return result.stdout


def _commit(repo: Path, ref: str) -> str:
    spec = f"{ref}^{{commit}}"
    return (
        git_output(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", spec)
        .decode()
        .strip()
    )


def _commit_or_none(repo: Path, ref: str) -> str | None:
    try:
        return _commit(repo, ref)
    except BaseRevisionError:
        return None


def _base_ref(repo: Path, diff_base: str | None, env: dict[str, str]) -> str:
    if not (diff_base or "").strip():
        for name in _TARGET_BRANCH_VARS:
            branch = env.get(name, "").strip().removeprefix("refs/heads/")
            if branch and _commit_or_none(repo, ref := f"refs/remotes/origin/{branch}"):
                return ref
    try:
        return _resolve_base_ref(repo, diff_base, env)
    except (ValueError, OSError) as exc:
        raise BaseRevisionError(str(exc)) from exc


def base_commit(
    repo: Path, diff_base: str | None, env: dict[str, str], *, pull_request: bool
) -> tuple[str, str]:
    ref = _base_ref(repo, diff_base, env)
    if not ref.startswith("refs/"):
        # Git prefers a tag over a branch of the same name, and a contributor may be able
        # to push a tag called "origin/main".
        spellings = [f"refs/{kind}/{ref}" for kind in ("tags", "heads", "remotes")]
        if len({commit for name in spellings if (commit := _commit_or_none(repo, name))}) > 1:
            raise BaseRevisionError(f"{ref} names more than one tag or branch; write refs/... out")
    commit = _commit_or_none(repo, ref)
    if commit is None:
        raise BaseRevisionError(f"{ref} is not available in this checkout; fetch full history")
    if pull_request and commit == _commit(repo, "HEAD"):
        raise BaseRevisionError(f"{ref} is the change itself, not the revision it is based on")
    return ref, commit


def read_blob(repo: Path, commit: str, name: str) -> str | None:
    """Text of *name* at *commit*, or ``None`` when that revision has no such file."""
    listing = git_output(repo, "ls-tree", "--full-tree", "-z", commit, "--", name)
    if not listing:
        return None
    mode, kind, blob = listing.split(b"\t", 1)[0].decode().split()
    if kind != "blob" or mode == "120000":
        raise BaseRevisionError(f"{name} is not a regular file at {commit[:12]}")
    if int(git_output(repo, "cat-file", "-s", blob)) > MAX_FILE_BYTES:
        raise BaseRevisionError(f"{name} is too large at {commit[:12]}")
    try:
        return git_output(repo, "cat-file", "blob", blob).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BaseRevisionError(f"{name} is not UTF-8 at {commit[:12]}") from exc


def _base_store(
    args: argparse.Namespace, path: Path, env: dict[str, str], *, pull_request: bool
) -> tuple[TriageStore | None, dict[str, Any]]:
    repo = git_root(Path.cwd())
    if repo is None:
        raise BaseRevisionError("there is no git repository here to read the base revision from")
    # The directory is resolved like the repository root; the file name is kept, so a
    # symlink the change put in place of the file or its directory is not followed.
    name = (Path.cwd().resolve() / ".ai-raider" / path.name).relative_to(repo).as_posix()
    ref, commit = base_commit(
        repo, getattr(args, "diff_base", None), env, pull_request=pull_request
    )
    source = {"kind": "base_revision", "path": name, "ref": ref, "commit": commit}
    text = read_blob(repo, commit, name)
    if text is None:
        return None, source
    try:
        return parse_triage(text, Path(f"{commit[:12]}:{name}")), source
    except TriageError as exc:
        raise BaseRevisionError(str(exc)) from exc


# --- applying it --------------------------------------------------------------------


def _use_base_revision(
    args: argparse.Namespace, path: Path, env: dict[str, str], *, pull_request: bool
) -> list[str]:
    present = path.exists() or path.is_symlink()
    problem = ""
    store: TriageStore | None = None
    try:
        store, source = _base_store(args, path, env, pull_request=pull_request)
    except BaseRevisionError as exc:
        problem = str(exc)
        source = {"kind": "none", "path": str(path), "problem": problem}
    if store is None and not present and not problem:
        set_active_triage(None)
        return []
    if problem and not present:
        # Nothing to ignore here, but the base may hold decisions that do not apply now.
        set_active_triage(None)
        logger.info("no triage decisions applied: %s", problem)
        return []

    ignored = _only_in_change(path, store) if present else []
    source["decisions"] = len(store.entries) if store else 0
    source["ignored"] = [
        {
            "fingerprint": entry.fingerprint,
            "state": entry.state,
            "author": entry.author,
            "title": entry.title,
        }
        for entry in ignored
    ]
    set_active_triage(store, source)

    if problem:
        messages = [
            "WARNING: no triage decisions are applied. This scan tests a proposed change, so "
            "its own triage file is not trusted, and the base revision could not be used: "
            f"{problem}"
        ]
    else:
        messages = [
            f"Triage decisions: {source['decisions']}, read from the base revision "
            f"{source['ref']} ({source['commit'][:12]}), not from the working tree"
        ]
    if ignored:
        messages.append(
            f"Ignored {len(ignored)} triage decision(s) that exist only in the change under "
            "test. They count once they are merged into the base branch:"
        )
        messages += [
            f"  {entry.fingerprint} {entry.state} by {entry.author}: {entry.title or entry.reason}"
            for entry in ignored[:_MAX_LISTED]
        ]
        if len(ignored) > _MAX_LISTED:
            messages.append(f"  ... and {len(ignored) - _MAX_LISTED} more")
    return [sanitize_terminal_text(message) for message in messages]


def _only_in_change(path: Path, base: TriageStore | None) -> list[TriageEntry]:
    """Decisions the change adds or edits, compared with the base revision."""
    try:
        proposed = load_triage(path)
    except TriageError as exc:
        logger.warning("triage file of the change is unreadable: %s", exc)
        return []
    known = {entry.fingerprint: entry for entry in base.entries} if base else {}
    return [entry for entry in proposed.entries if known.get(entry.fingerprint) != entry]


def _warn_named(args: argparse.Namespace, path: Path, env: dict[str, str]) -> list[str]:
    changed = ""
    repo = git_root(path.parent)
    try:
        if repo is not None:
            _, commit = base_commit(repo, getattr(args, "diff_base", None), env, pull_request=False)
            name = (path.parent.resolve() / path.name).relative_to(repo).as_posix()
            if read_blob(repo, commit, name) != path.read_text(encoding="utf-8"):
                changed = " It differs from the base revision, so the change edits it."
    except (BaseRevisionError, OSError, UnicodeDecodeError, ValueError):
        changed = " It could not be compared with the base revision."
    message = (
        f"WARNING: the triage file {path} was named explicitly and is used, but it lies inside "
        f"the change under test, whose author can edit it.{changed} Keep the file outside the "
        "checkout, or remove the option to read decisions from the base revision."
    )
    store = active_triage()
    if store is not None:
        set_active_triage(
            store,
            {
                "kind": "file",
                "path": str(path),
                "decisions": len(store.entries),
                "inside_change": True,
            },
        )
    return [sanitize_terminal_text(message)]


__all__ = [
    "BaseRevisionError",
    "base_commit",
    "git_output",
    "git_root",
    "is_pull_request",
    "is_unmerged_build",
    "load_configured_triage",
    "pin_triage",
    "read_blob",
    "tests_a_diff",
    "within",
]
