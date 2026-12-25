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
from urllib.parse import urlsplit

from airaider.authn.profile import ProfileError, host_uses
from airaider.config.loader import default_config_path
from airaider.core.paths import RUNS_DIR_NAME, run_dir_for, runs_base_dir
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.interface.triage_guard import (
    BaseRevisionError,
    base_commit,
    git_output,
    git_root,
    is_pull_request,
    is_unmerged_build,
    read_blob,
    tests_a_diff,
    within,
)
from airaider.interface.utils import (
    _should_activate_auto_scope,
    collect_local_sources,
    workspace_file_source,
)
from airaider.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills
from airaider.tools.mcp.launch import IsolatedLaunch, McpLaunchError, set_isolated_launch
from airaider.tools.mcp.loader import config_path as mcp_config_path
from airaider.tools.mcp.loader import load_user_mcp_configs
from airaider.utils.api_spec import SpecParseError, load_spec, spec_base_urls


if TYPE_CHECKING:
    import argparse


#: Command line only, so that no file in a checkout can set it.
OVERRIDE_FLAG = "--dangerously-trust-config-from-change"
_ENGAGEMENT_PROBLEM = (
    "the engagement policy {path} lies inside the change under test. Its author can edit it, and "
    "it decides what may be tested and which actions are forbidden"
)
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
    if is_unmerged_build(env):
        return True
    scope_mode = getattr(args, "scope_mode", None)
    if scope_mode == "diff" or tests_a_diff(args):
        return True
    return scope_mode == "auto" and _should_activate_auto_scope(
        _sources(args), non_interactive=True, env=env
    )


def refuse_live_checkout(args: argparse.Namespace) -> None:
    if getattr(args, "live_checkout", False):
        raise ChangeTrustError(
            "--live-checkout is not possible in a scan of a proposed change: its author could make "
            "the agents change files that later steps run. Leave the option out"
        )


def apply_change_trust(args: argparse.Namespace, env: dict[str, str] | None = None) -> list[str]:
    """Check and replace what the change could control; returns what to tell the user."""
    env = dict(os.environ if env is None else env)
    set_isolated_launch(None)
    if not is_change_scan(args, env):
        return []
    refuse_live_checkout(args)
    args.change_trust_applied = True
    roots = _roots(args)
    messages: list[str] = getattr(args, "change_trust_notes", None) or []
    args.change_trust_notes = []
    _refuse_escaping_inputs(args)
    messages += _check_host_config(args, roots)
    _check_engagement(args, roots)
    messages += check_auth_profile(args, roots)
    messages += _isolate_mcp_servers(args, roots)
    if getattr(args, "resume", None):
        restrict_api_specs(args, env)
        messages += args.change_trust_notes
    messages += _pin_instruction(args, roots, env)
    messages += _pin_skills(args, roots, env)
    _check_runs_dir(args)
    messages += _check_committed_runs(args, env)
    return [sanitize_terminal_text(message) for message in messages]


# --- what belongs to the change -----------------------------------------------------


def _sources(args: argparse.Namespace) -> list[dict[str, Any]]:
    sources = collect_local_sources(getattr(args, "targets_info", None) or [])
    if not sources:
        # Before targets are resolved, the command line is all there is.
        named = getattr(args, "target", None) or []
        sources = [{"source_path": name} for name in named if _is_directory(name)]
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


def _is_directory(name: str) -> bool:
    try:
        return Path(name.strip()).expanduser().is_dir()
    except (OSError, RuntimeError, ValueError):
        return False


def _absolute(path: Path) -> Path:
    return Path(os.path.abspath(path.expanduser()))  # noqa: PTH100 - links are followed below


def inside(roots: list[Path], path: Path) -> bool:
    """Whether *path*, or any symlink on the way to its file, lies inside the change."""
    path = path.expanduser()
    real = path.resolve()
    current = _absolute(path)
    for _ in range(_MAX_LINKS):
        for place in (current, *current.parents):
            if any(within(place.resolve(), root) for root in roots):
                return True
        link = next((p for p in (*reversed(current.parents), current) if p.is_symlink()), None)
        if link is None:
            break
        current = _absolute(link.parent / link.readlink() / current.relative_to(link))
    else:
        return True
    return any(within(real, root) for root in roots)


def _escapes(path: Path) -> Path | None:
    """Where *path* really is, if the change sends it out of its own checkout.

    Every hop of a symlink chain is checked: a link that lies in a checkout was written by
    the author of the change, and must not point to anything else on this machine.
    """
    real = path.expanduser().resolve()
    current = _absolute(path)
    for _ in range(_MAX_LINKS):
        checkout = _checkout_of(current)
        if checkout is not None and not within(real, checkout):
            return real
        link = next((p for p in (*reversed(current.parents), current) if p.is_symlink()), None)
        if link is None:
            return None
        current = _absolute(link.parent / link.readlink() / current.relative_to(link))
    return real


def _checkout_of(path: Path) -> Path | None:
    """The checkout *path* is written in, without following links below its root."""
    root = next((parent for parent in path.parents if (parent / ".git").exists()), None)
    if root is None and not (path / ".git").exists() and git_root(Path.cwd()) is None:
        # Without git metadata the working directory is the best guess at the checkout.
        root = Path.cwd() if path.is_relative_to(Path.cwd()) else None
    return root.resolve() if root is not None else None


def refuse_escaping_targets(
    args: argparse.Namespace, targets: list[str], env: dict[str, str] | None = None
) -> None:
    """Refuse targets that the change turned into links to other places on this machine."""
    env = dict(os.environ if env is None else env)
    if is_change_scan(args, env):
        _refuse_escaping([("target", Path(target.strip())) for target in targets if target.strip()])


def _refuse_escaping_inputs(args: argparse.Namespace) -> None:
    named = [("target", Path(str(source["source_path"]))) for source in _sources(args)]
    for target in getattr(args, "targets_info", None) or []:
        details = target.get("details") if isinstance(target, dict) else None
        if isinstance(details, dict) and details.get("target_spec"):
            named.append(("API specification", Path(str(details["target_spec"]))))
    files = [workspace_file_source(spec) for spec in getattr(args, "workspace_file", None) or []]
    # On a resume these were resolved by the first run; a link may stand there by now.
    files += [Path(item["source_path"]) for item in getattr(args, "workspace_files", None) or []]
    _refuse_escaping([*named, *(("workspace file", path) for path in files)])


def _refuse_escaping(named: list[tuple[str, Path]]) -> None:
    for what, path in named:
        try:
            present = path.expanduser().exists() or path.is_symlink()
            real = _escapes(path) if present else None
        except (OSError, RuntimeError, ValueError) as exc:
            raise ChangeTrustError(f"the {what} {path} could not be checked: {exc}") from exc
        if real is not None:
            raise ChangeTrustError(
                f"the {what} {path} leads out of the change under test, to {real}. Its author can "
                "edit that link, and it would hand files of this machine to the agents. Name the "
                "real path if you want it."
            )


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
                "it chooses the sandbox image, where the model key is sent and which risky "
                "actions run without approval",
            ),
        )
        if (path.exists() or path.is_symlink()) and inside(roots, path)
    ]
    return _refuse_or_warn(args, found, "Keep it outside the checkout")


def _refuse_or_warn(args: argparse.Namespace, found: list[str], advice: str) -> list[str]:
    """Stop for what the change controls, or list it when the operator accepted all of it."""
    if found and not getattr(args, "trust_config_from_change", False):
        raise _untrusted("; ".join(found), advice)
    return [f"WARNING: {problem}. Used because of {OVERRIDE_FLAG}." for problem in found]


def _untrusted(problem: str, advice: str = "Keep it outside the checkout") -> ChangeTrustError:
    return ChangeTrustError(
        f"{problem}. {advice}. {OVERRIDE_FLAG} uses it anyway; only pass that "
        "when you have reviewed every version of the change yourself."
    )


def check_auth_profile(
    args: argparse.Namespace, roots: list[Path] | None = None, env: dict[str, str] | None = None
) -> list[str]:
    """Refuse an auth profile, its files and its commands when the change controls them.

    Without ``roots``, for ``auth-check``, this first decides whether a change is tested.
    """
    named = getattr(args, "auth_profile", None)
    if not named:
        return []
    if roots is None:
        if not is_change_scan(args, env):
            return []
        roots = _roots(args)
    profile = Path(named)
    where = "lies inside the change under test. Its author can edit it, and"
    found: list[str] = []
    if inside(roots, profile):
        found.append(f"the auth profile {profile} {where} it can start programs on this machine")
    # A profile from the change is not even read, unless the operator accepts it.
    if not found or getattr(args, "trust_config_from_change", False):
        try:
            uses = host_uses(profile)
        except ProfileError as exc:
            raise ChangeTrustError(f"the auth profile could not be checked: {exc}") from exc
        found += [
            f"the secret file of identity {name}, {path} {where} it chooses the account the "
            "scan logs in with"
            for name, path in uses.secret_files
            if inside(roots, path)
        ]
        # What a command reads cannot be seen from outside: it can reach the change through
        # a variable, its own arguments or another script, so its location proves nothing.
        found += [
            f"identity {name} runs a command on this machine (otp_command or "
            "magic_link_command), which can execute files of the change under test"
            for name in dict.fromkeys(name for name, _ in uses.commands)
        ]
    return _refuse_or_warn(
        args,
        found,
        "Keep the files outside the checkout, and use totp, a password or an imported session "
        "instead of a command",
    )


def _isolate_mcp_servers(args: argparse.Namespace, roots: list[Path]) -> list[str]:
    """Start local MCP servers in an empty directory, not between files of the change."""
    servers = [config for config in load_user_mcp_configs() if config.transport == "stdio"]
    if not servers:
        return []
    isolation = IsolatedLaunch(
        directory=private_directory(roots, "mcp-"),
        origin=Path.cwd(),
        untrusted=lambda path: inside(roots, path),
        trust_change=bool(getattr(args, "trust_config_from_change", False)),
    )
    notes = [
        "Local MCP servers start in an empty private directory, because this scan tests a change"
    ]
    try:
        for server in servers:
            notes += [f"WARNING: {note}" for note in isolation.prepare(server)[1]]
    except McpLaunchError as exc:
        raise ChangeTrustError(f"{exc}. {OVERRIDE_FLAG} starts it anyway") from exc
    set_isolated_launch(isolation)
    return notes


def private_directory(roots: list[Path], prefix: str) -> Path:
    # Launchers also look into the parents, so a shared place like /tmp comes second.
    for parent in (Path.home() / ".ai-raider", Path(tempfile.gettempdir())):
        if inside(roots, parent):
            continue
        try:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory = Path(tempfile.mkdtemp(prefix=prefix, dir=parent)).resolve()
        except OSError:
            continue
        atexit.register(shutil.rmtree, directory, ignore_errors=True)
        return directory
    raise ChangeTrustError(
        "there is no private directory outside the target for files of this scan; set TMPDIR"
    )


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
    if not named or not inside(roots, path := Path(named)):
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


def pin_engagement(
    args: argparse.Namespace, env: dict[str, str] | None = None
) -> tuple[str, str] | None:
    """The engagement policy at the base revision and where it was read, if the change holds it.

    ``None`` means that the file itself may be used: it lies outside of the change, or the
    operator said so and the base revision has no such file.
    """
    env = dict(os.environ if env is None else env)
    args.engagement_checked = False
    named = getattr(args, "engagement", None)
    if not named or not is_change_scan(args, env):
        return None
    roots = _roots(args)
    path = Path(named)
    if not inside(roots, path):
        # Checked again once every target is known: a list can name the directory that holds it.
        return None
    args.engagement_checked = True
    problem = _ENGAGEMENT_PROBLEM.format(path=path)
    try:
        repo, name, commit, source = _base(args, path, roots, env)
        text = read_blob(repo, commit, name)
        missing = f"it is missing at {commit[:12]}"
    except BaseRevisionError as exc:
        text, missing = None, str(exc)
    if text is None:
        problem += f". The base revision could not be used instead: {missing}"
        if not getattr(args, "trust_config_from_change", False):
            raise _untrusted(problem)
        _note(args, f"WARNING: {problem}. Used because of {OVERRIDE_FLAG}.")
        return None
    _note(args, f"Engagement policy {path}: {source}, not from the working tree")
    return text, source


def _check_engagement(args: argparse.Namespace, roots: list[Path]) -> None:
    """Now that every target is known: the active policy must not have come from the change."""
    named = getattr(args, "engagement", None)
    if not named or getattr(args, "engagement_checked", False) or not inside(roots, Path(named)):
        return
    problem = _ENGAGEMENT_PROBLEM.format(path=named)
    if not getattr(args, "trust_config_from_change", False):
        raise _untrusted(problem)
    _note(args, f"WARNING: {problem}. Used because of {OVERRIDE_FLAG}.")


def refuse_run_from_change(
    args: argparse.Namespace, run_dir: Path, env: dict[str, str] | None = None
) -> None:
    """Refuse a recorded run, whose policy and targets would be reused, if the change wrote it.

    Reports restored by an earlier CI step are not committed, so they stay usable.
    """
    env = dict(os.environ if env is None else env)
    if not is_change_scan(args, env) or getattr(args, "trust_config_from_change", False):
        return
    roots = _roots(args)
    if not inside(roots, run_dir):
        return
    try:
        for path in dict.fromkeys((_absolute(run_dir), run_dir.expanduser().resolve())):
            if not any(within(path, root) for root in roots):
                continue
            repo, name = _locate(path, roots)
            if not git_output(repo, "ls-files", "-z", "--", name):
                continue
            _, _, commit, _ = _base(args, path, roots, env)
            changed = git_output(
                *(repo, "diff-tree", "-r", "--name-only", "-z", "--ignore-submodules=none"),
                *(commit, "HEAD", "--", name),
            )
            if changed:
                raise _untrusted(
                    f"the run {run_dir} was committed by the change under test. Its author chose "
                    "the engagement policy and targets it would reuse"
                )
    except BaseRevisionError as exc:
        raise _untrusted(
            f"the run {run_dir} lies inside the change under test and could not be compared with "
            f"the base revision: {exc}"
        ) from exc


def _pin_skills(args: argparse.Namespace, roots: list[Path], env: dict[str, str]) -> list[str]:
    messages: list[str] = []
    directories: list[str] = []
    for path in env_skill_dirs():
        if not inside(roots, path):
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


# --- hosts to test ------------------------------------------------------------------


def pin_target_lists(args: argparse.Namespace, env: dict[str, str] | None = None) -> None:
    """Read target lists inside the change from the base revision instead."""
    env = dict(os.environ if env is None else env)
    lists = getattr(args, "target_list", None) or []
    if not lists or not is_change_scan(args, env):
        return
    roots = _roots(args)
    pinned = []
    for named in lists:
        path = Path(named)
        if not named.strip() or not inside(roots, path):
            pinned.append(named)
            continue
        try:
            repo, name, commit, source = _base(args, path, roots, env)
            text = read_blob(repo, commit, name)
        except BaseRevisionError as exc:
            raise _unreadable("target list", path, exc) from exc
        if text is None:
            raise _unreadable("target list", path, f"it is missing at {commit[:12]}")
        pinned.append(str(_temporary_file(text, "targets.txt")))
        _note(args, f"Target list {path}: {source}, not from the working tree")
    args.target_list = pinned


def restrict_api_specs(args: argparse.Namespace, env: dict[str, str] | None = None) -> None:
    """Let a specification inside the change describe paths, but not choose hosts.

    It may name hosts that the operator named, or that it already named in the base revision.
    """
    env = dict(os.environ if env is None else env)
    targets = [target for target in args.targets_info if isinstance(target, dict)]
    specs = [target for target in targets if target.get("type") == "api_spec"]
    if not specs or not is_change_scan(args, env):
        return
    roots = _roots(args)
    changed = [
        spec
        for spec in specs
        # A resumed run has been through this; a Postman collection is not a local file.
        if not spec["details"].get("from_change")
        and spec["details"].get("source") != "postman_api"
        and any(
            inside(roots, Path(str(path)))
            for path in (spec.get("original"), spec["details"].get("target_spec"))
            if path
        )
    ]
    named = _named_hosts([target for target in targets if target not in changed])
    for spec in changed:
        _restrict_spec(args, spec, named, roots, env)
    if (
        changed
        and len(changed) == len(targets)
        and not any(spec["details"]["base_urls"] for spec in changed)
    ):
        raise ChangeTrustError(
            f"the API specification {changed[0].get('original')} lies inside the change under "
            "test, so it cannot choose the hosts to test, and no other target names one. Add "
            "the host with --target"
        )


def _restrict_spec(
    args: argparse.Namespace,
    spec: dict[str, Any],
    named: set[tuple[str, int | None]],
    roots: list[Path],
    env: dict[str, str],
) -> None:
    details = spec["details"]
    path = Path(str(spec.get("original") or details["target_spec"]))
    allowed = set(named)
    source = "the base revision could not be used"
    try:
        repo, name, commit, source = _base(args, path, roots, env)
        text = read_blob(repo, commit, name)
        if text is not None:
            raw = load_spec(_temporary_file(text, "spec"))
            allowed |= {host for url in spec_base_urls(raw) if (host := _host(url))}
    except (BaseRevisionError, SpecParseError) as exc:
        source = f"the base revision could not be used: {exc}"
    urls = [str(url) for url in details.get("base_urls") or []]
    kept = [url for url in urls if _is_named(_host(url), allowed)]
    details["base_urls"] = kept
    details["from_change"] = True
    # Shown to the agents on a line of its own.
    details["spec_title"] = " ".join(str(details.get("spec_title") or "API").split())[:100]
    dropped = [url for url in urls if url not in kept]
    message = f"API specification {path} lies inside the change; hosts it already named: {source}"
    if dropped:
        message += (
            f". WARNING: not tested, because only the change names them: {', '.join(dropped)}. "
            "Add a host with --target to test it"
        )
    _note(args, message)


def _host(url: str) -> tuple[str, int | None] | None:
    """Host and port, or ``None`` for a URL that programs could read in different ways."""
    if not url.isprintable() or any(char in url for char in " \\@"):
        return None
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host:
        return None
    return _plain_host(host), port or {"http": 80, "https": 443}.get(parts.scheme)


def _plain_host(host: str) -> str:
    host = host.lower().rstrip(".")
    # A resumed run holds the name under which the sandbox reaches this machine.
    local = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal")  # nosec B104
    return "localhost" if host in local else host


def _named_hosts(targets: list[dict[str, Any]]) -> set[tuple[str, int | None]]:
    """Hosts of the other targets; the port ``None`` stands for every port."""
    hosts: set[tuple[str, int | None]] = set()
    for target in targets:
        details = target.get("details") or {}
        if address := details.get("target_ip"):
            hosts.add((_plain_host(str(address)), None))
        for url in (details.get("target_url"), *(details.get("base_urls") or [])):
            if url and (host := _host(str(url))):
                # "example.com" is stored as https, but names the site as a whole.
                hosts |= {(host[0], 80), (host[0], 443)} if host[1] in (80, 443) else {host}
    return hosts


def _is_named(host: tuple[str, int | None] | None, allowed: set[tuple[str, int | None]]) -> bool:
    return host is not None and (host in allowed or (host[0], None) in allowed)


def _temporary_file(text: str, name: str) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="ai-raider-base-"))
    atexit.register(shutil.rmtree, directory, ignore_errors=True)
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return path


def _note(args: argparse.Namespace, message: str) -> None:
    args.change_trust_notes = [*(getattr(args, "change_trust_notes", None) or []), message]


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
    resume = getattr(args, "resume", None)
    scanned = any(within(runs, source) for source in sources)
    if repo is None or not (scanned or resume):
        return []
    if not runs.is_relative_to(repo):
        raise ChangeTrustError(
            f"{runs_base_dir()} leads to {runs}, outside of the checkout {repo}, so it cannot be "
            "checked whether the change added the run. Remove the link, or start a new scan "
            "without --resume."
        )
    name = runs.relative_to(repo).as_posix()
    try:
        if not git_output(repo, "ls-files", "-z", "--", name):
            return []
        _, commit = base_commit(
            repo, getattr(args, "diff_base", None), env, pull_request=is_pull_request(env)
        )
        changed = git_output(
            *(repo, "diff-tree", "-r", "--name-only", "-z", "--ignore-submodules=none"),
            *(commit, "HEAD", "--", name),
        )
    except BaseRevisionError as exc:
        raise ChangeTrustError(f"files committed under {name} could not be checked: {exc}") from exc
    resumed = f"{name}/{resume}"
    if resume and any(
        path == name or f"{path}/".startswith(f"{resumed}/")
        for path in changed.decode("utf-8", "replace").split("\0")
    ):
        raise ChangeTrustError(
            f"the run {resume} was committed by the change under test, so its author chose the "
            "targets, instructions and state it would continue with. Start a new scan."
        )
    if changed and scanned:
        raise ChangeTrustError(
            f"the change adds or edits files under {name}. AI-Raider writes its reports there "
            "and does not show that directory to the agents, so those files would not be tested. "
            "Remove them from the change."
        )
    if not scanned:
        return []
    return [f"WARNING: files committed under {RUNS_DIR_NAME} are not part of the scan."]


__all__ = [
    "OVERRIDE_FLAG",
    "ChangeTrustError",
    "apply_change_trust",
    "check_auth_profile",
    "inside",
    "is_change_scan",
    "pin_engagement",
    "pin_target_lists",
    "private_directory",
    "refuse_escaping_targets",
    "refuse_run_from_change",
    "restrict_api_specs",
]
