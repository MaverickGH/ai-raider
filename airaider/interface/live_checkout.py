"""What the host may not take from a checkout while agents can write to it.

Without ``--protect-checkout`` the agents work in the user's own directory. Files there can
decide what runs on this machine: settings of the launchers that start MCP servers, skills,
configuration files. Change scans are stricter, see :mod:`airaider.interface.change_trust`.
"""

from __future__ import annotations

import contextlib
import itertools
import os
import re
import shutil
import stat
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from airaider.authn.profile import HostUses, ProfileError, host_uses
from airaider.interface.change_trust import ChangeTrustError, inside, private_directory
from airaider.runtime.session_manager import PROTECTED_METADATA_NAMES
from airaider.skills import SKILLS_DIR_ENV, env_skill_dirs
from airaider.tools.mcp import load_user_mcp_configs
from airaider.tools.mcp.launch import (
    IsolatedLaunch,
    is_isolated,
    is_launcher,
    is_launcher_name,
    set_isolated_launch,
)
from airaider.tools.mcp.loader import config_path as mcp_config_path


if TYPE_CHECKING:
    import argparse


class _Watched(NamedTuple):
    path: Path
    before: tuple[int, int] | None


_watched: list[_Watched] = []

#: Programs that take what to run from a file in the current directory.
_RECIPE_RUNNERS = frozenset({"make", "gmake", "just", "rake"})
#: Their arguments name entries, not files, even if a directory has the same name.
_SECRET_MANAGERS = frozenset(
    {
        "op", "pass", "gopass", "bw", "bws", "rbw", "lpass", "dcli", "keepassxc-cli",
        "secret-tool", "security", "aws", "gcloud", "az", "vault", "doppler", "infisical",
        "chamber",
    }
)  # fmt: skip
#: With one of these words they start another program: ``op run -- ./otp.sh``.
_STARTS_ANOTHER = frozenset({"run", "exec", "--"})
_VARIABLE = re.compile(r"\$(?:\{(\w+)([^}]*)\}|([A-Za-z_]\w*))")
_BETWEEN_WORDS = re.compile(r"[\s=:,;|&<>()'\"`$]+")


def guard_live_checkout(args: argparse.Namespace) -> list[str]:
    """Prepare for agents that write to the user's files; returns what to tell the user."""
    _watched.clear()
    roots = [
        Path(str(source["source_path"])).expanduser().resolve()
        for source in getattr(args, "local_sources", None) or []
        # Everything else is a copy or a clone made for this scan.
        if source.get("protect_metadata") and not source.get("original_path")
    ]
    roots = [root for root in roots if root.is_dir()]
    if not roots:
        return []
    _refuse_commands(args, roots)
    for root in roots:
        _watch_metadata(root)
    messages = _warn_unknown_variables(_auth_profile_uses(getattr(args, "auth_profile", None)))
    messages += _warn_named_files(args, roots)
    try:
        messages += [*_copy_skills(roots), *_isolate_launchers(roots)]
    except ChangeTrustError as exc:
        # Such as a scan of the whole home directory. Not a proposed change, so go on.
        messages.append(f"WARNING: skills and MCP launchers are not kept from the agents: {exc}")
    return messages


def _auth_profile_uses(profile: str | None) -> HostUses:
    try:
        return host_uses(profile) if profile else HostUses([], [])
    except ProfileError:
        return HostUses([], [])  # Loading it stops the scan with the reason.


def _refuse_commands(args: argparse.Namespace, roots: list[Path]) -> None:
    """Stop if a command of the auth profile uses a file that the agents can change.

    Unlike other files it runs again during the scan, at every new login. There is no way
    to accept this: a copy of the target or another place for the script costs little.
    """
    uses = _auth_profile_uses(getattr(args, "auth_profile", None))
    found = [
        f"the command of identity {name} uses {path}"
        for name, command in uses.commands
        for path in _files_of_command(command, uses.directory, roots, _variables(name, uses))
    ]
    if found:
        raise ChangeTrustError(
            f"{'; '.join(dict.fromkeys(found))}. The agents can change files there during the "
            "scan, and an otp_command or magic_link_command runs on this machine at every new "
            f"login. {_way_out(uses.directory, roots)}, or use --protect-checkout."
        )


def _way_out(directory: Path, roots: list[Path]) -> str:
    if inside(roots, directory):
        return "Move the profile, and the script if there is one, outside the target"
    return "Move the script outside the target"


def _variables(name: str, uses: HostUses) -> dict[str, str]:
    return {**os.environ, "AIRAIDER_IDENTITY": name, "PWD": str(uses.directory)}


def _expand(word: str, variables: dict[str, str]) -> tuple[str, set[str]]:
    """``word`` as a shell would see it, and the variables whose value is not known.

    Only to decide about the command. What runs is what the profile says.
    """
    unknown: set[str] = set()

    def value(match: re.Match[str]) -> str:
        name, change = match[1] or match[3], match[2] or ""
        known = variables.get(name)
        if change.startswith((":-", "-")):
            return known or change.partition("-")[2]
        if known is None or change:
            unknown.add(name)
        return known if known is not None else match[0]

    return _VARIABLE.sub(value, word), unknown


def _name(program: str) -> str:
    return re.split(r"[/\\]", program)[-1].lower().removesuffix(".exe").removesuffix(".cmd")


def _only_reads_a_secret(command: list[str]) -> bool:
    return _name(command[0]) in _SECRET_MANAGERS and not _STARTS_ANOTHER & set(command)


def _warn_unknown_variables(uses: HostUses) -> list[str]:
    messages = []
    for name, command in uses.commands:
        if _only_reads_a_secret(command):
            continue
        variables = _variables(name, uses)
        unknown = set().union(*(_expand(word, variables)[1] for word in command))
        if unknown:
            names = ", ".join(f"${item}" for item in sorted(unknown))
            messages.append(
                f"WARNING: the command of identity {name} uses {names}, whose value is not known "
                "before it runs. AI-Raider cannot tell whether it leads to a file that the agents "
                "can change. Write the path out, or use --protect-checkout."
            )
    return messages


def _parts(word: str, variables: dict[str, str]) -> set[str]:
    """What may be a file name in a word, also in "--config=x" and in a script of "sh -c"."""
    expanded, _ = _expand(word, variables)
    # "$HOME"/x is one name for a shell, although a quote stands in it.
    joined = re.sub(r"['\"\\]", "", expanded)
    return {
        word,
        *(part for text in (word, expanded, joined) for part in _BETWEEN_WORDS.split(text)),
    }


def _option_values(part: str) -> set[str]:
    """What follows the letters of an option: ``-C/target``, ``-sC.``, ``-r./helper``."""
    if not part.startswith("-") or part.startswith("--"):
        return set()
    return {part[2:], *(part[at:] for at in range(2, len(part)) if part[at] in "/.~")}


def _module_files(module: str) -> list[str]:
    path = module.replace(".", "/")
    return [path, f"{path}.py"]


def _files_of_command(
    command: list[str], directory: Path, roots: list[Path], variables: dict[str, str]
) -> list[str]:
    """What a command names in the target: its program, files in its arguments, modules."""
    program = command[0]
    if "/" not in program:
        path = shutil.which(program)
        found = [path] if path and inside(roots, directory / path) else []
    else:
        found = []
    words = command[:1] if _only_reads_a_secret(command) else command
    parts = [sorted(_parts(word, variables)) for word in words]
    if inside(roots, directory):
        # The program, or a word of a script given to "sh -c".
        scripts = [part for word, group in zip(words, parts, strict=True) for part in group
                   if word is words[0] or " " in word]  # fmt: skip
        found += [
            f"{directory}, where {part} looks for what to run"
            for part in scripts
            if is_launcher_name(part) or _name(part) in _RECIPE_RUNNERS
        ]
    # "cd x && ./y" names x/y.
    starts = [directory]
    for before, part in itertools.pairwise(
        part for word in words for part in _BETWEEN_WORDS.split(_expand(word, variables)[0]) if part
    ):
        if before == "cd":
            with contextlib.suppress(RuntimeError):
                starts.append(directory / Path(part).expanduser())
    for index, group in enumerate(parts):
        for part in group:
            if not part or (index == 0 and "/" not in part):
                continue
            names = [part, *_option_values(part)]
            if index and command[index - 1] == "-m":
                names = _module_files(part)
            elif part.startswith("-m"):
                names += _module_files(part[2:])
            elif _name(program) == "node":
                names += [f"{part}{suffix}" for suffix in (".js", ".cjs", ".mjs")]
            found += [
                str(file)
                for name in names
                if name
                for start in starts
                if (file := _in_target(start, name, roots))
            ]
    return found


def _in_target(directory: Path, name: str, roots: list[Path]) -> Path | None:
    try:
        file = (directory / Path(name).expanduser()).absolute()
        # A path that leads nowhere yet counts too: the agents could create the file.
        named = file.exists() or file.is_symlink() or ("/" in name and file.parent.is_dir())
        return file if named and inside(roots, file) else None
    except (OSError, RuntimeError, ValueError):
        return None  # Not a file name: too long, or the home of an unknown user.


def _warn_named_files(args: argparse.Namespace, roots: list[Path]) -> list[str]:
    profile = getattr(args, "auth_profile", None)
    uses = _auth_profile_uses(profile)
    named = (
        ("auth profile", profile),
        *((f"secret file of identity {name}", path) for name, path in uses.secret_files),
        ("MCP configuration", mcp_config_path()),
        ("configuration", getattr(args, "config", None)),
        ("instruction file", getattr(args, "instruction_file", None)),
        ("triage file", getattr(args, "triage_file", None)),
        *(("skills directory", path) for path in env_skill_dirs()),
    )
    found = [
        f"the {what} {path}"
        for what, path in named
        if path and Path(path).expanduser().exists() and inside(roots, Path(path))
    ]
    if not found:
        return []
    messages = []
    if uses.commands and profile and inside(roots, Path(profile)):
        names = ", ".join(dict.fromkeys(name for name, _ in uses.commands))
        messages.append(
            f"WARNING: the commands of {names} (otp_command or magic_link_command) start in "
            f"{uses.directory}, where the agents can change files during the scan. AI-Raider "
            "found no such file in the commands, but a program can also load one from the current "
            "directory without naming it, as an import of Python does. Move the profile outside "
            "the target, or use --protect-checkout."
        )
    return [
        *messages,
        f"WARNING: the agents can edit {', '.join(found)}. This scan uses the present content, "
        "but the next one would use theirs. Keep such files outside the target, or use "
        "--protect-checkout.",
    ]


def _copy_skills(roots: list[Path]) -> list[str]:
    """Skills are loaded during the scan, so read those the agents could change now."""
    messages: list[str] = []
    directories: list[str] = []
    for path in env_skill_dirs():
        if not path.is_dir() or not inside(roots, path):
            directories.append(str(path))
            continue
        copy = private_directory(roots, "skills-")
        # The registry reads "<name>.md" and "<category>/<name>.md", nothing deeper.
        for file in sorted([*path.glob("*.md"), *path.glob("*/*.md")]):
            real = file.resolve()
            if not real.is_file():
                continue
            if not any(real.is_relative_to(root) for root in roots):
                messages.append(
                    f"WARNING: the skill {file} is not loaded. A link leads out of the target to "
                    f"{real}, and an earlier scan could have made it"
                )
                continue
            target = copy / file.relative_to(path)
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(real.read_bytes())
        directories.append(str(copy))
    if directories != [str(path) for path in env_skill_dirs()]:
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(directories)
    return messages


def _isolate_launchers(roots: list[Path]) -> list[str]:
    if is_isolated() or not inside(roots, Path.cwd()):
        return []
    launchers = [config for config in load_user_mcp_configs() if is_launcher(config)]
    if not launchers:
        return []
    isolation = IsolatedLaunch(
        directory=private_directory(roots, "mcp-"),
        origin=Path.cwd(),
        untrusted=lambda _path: False,
        launchers_only=True,
    )
    notes = [note for config in launchers for note in isolation.prepare(config)[1]]
    set_isolated_launch(isolation)
    names = ", ".join(config.name for config in launchers)
    return [
        f"MCP server(s) {names} start in an empty directory, because the agents can write to the "
        "current one. Settings such as .npmrc or uv.toml are read from your home directory only.",
        *(f"WARNING: {note}" for note in notes),
    ]


# --- after the scan -----------------------------------------------------------------


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    return info.st_ino, stat.S_IFMT(info.st_mode)


def _watch_metadata(root: Path) -> None:
    """Remember the names that could not be mounted read-only: they are missing, or links."""
    for name in PROTECTED_METADATA_NAMES:
        path = root / name
        if not path.exists() or path.is_symlink():
            _watched.append(_Watched(path, _identity(path)))


def find_new_metadata() -> list[str]:
    """Warn about names that act on this machine and appeared during the scan."""
    found = [
        str(item.path)
        for item in _watched
        if (now := _identity(item.path)) is not None and now != item.before
    ]
    _watched.clear()
    if not found:
        return []
    return [
        f"WARNING: {', '.join(found)} appeared during the scan. If you did not create it, delete "
        "it before you run git, a coding agent or another scan there: it can make them run "
        "programs or ignore findings."
    ]


__all__ = ["find_new_metadata", "guard_live_checkout"]
