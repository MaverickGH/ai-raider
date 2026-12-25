"""Git on the host must not run what a sandbox wrote into a repository."""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from airaider.interface import checkout_copy, findings_cli, triage_guard, utils
from airaider.report import state
from airaider.tools.threat_model import tools as threat_model


if TYPE_CHECKING:
    from collections.abc import Callable


pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("git") is None, reason="needs git and sh"
)
SOURCE = Path(utils.__file__).parents[1]
REMOTES = {
    "transport helper": {"url": "ext::{run} ext"},
    "upload-pack": {"url": "{repo}", "uploadpack": "{run} uploadpack"},
    "ssh": {"url": "ssh://localhost/x"},
}


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


PROGRAMS = {
    "core.fsmonitor": "fsmonitor",
    "core.sshCommand": "ssh",
    "core.askPass": "askpass",
    "core.pager": "pager",
    "core.editor": "editor",
    "core.gitProxy": "proxy",
    "diff.external": "external",
    "diff.evil.command": "driver",
    "diff.evil.textconv": "textconv",
    "filter.evil.clean": "clean",
    "filter.evil.smudge": "smudge",
    "gpg.program": "gpg",
    "pager.diff": "pager-diff",
    "pager.config": "pager-config",
}
HOOKS = ("post-index-change", "reference-transaction", "post-checkout", "pre-commit")


def _setting(name: str, value: str) -> str:
    section, _, rest = name.partition(".")
    subsection, _, key = rest.rpartition(".")
    title = f'{section} "{subsection}"' if subsection else section
    return f'[{title}]\n\t{key} = "{value}"\n'


def _commit(repo: Path, files: dict[str, str]) -> str:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
    git(repo, *identity, "commit", "-q", "-m", "x")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo = tmp_path_factory.mktemp("template") / "repo"
    git(repo.parent, "init", "-q", "-b", "main", str(repo))
    old = {"app.py": "print('one')\n" * 20, ".ai-raider/triage.yaml": "version: 1\nfindings: []\n"}
    base = _commit(repo, old)
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    git(repo, "checkout", "-q", "-b", "feature")
    (repo / "app.py").unlink()
    _commit(
        repo,
        {
            "renamed.py": "print('one')\n" * 20 + "print('two')\n",
            ".gitattributes": "* diff=evil filter=evil\n",
            ".gitignore": "*.log\n",
            ".gitmodules": '[submodule "m"]\n\tpath = m\n\turl = ext::x\n\tupdate = !touch x\n',
        },
    )
    # Changed after the commit, so a comparison with the working tree runs the filter.
    (repo / "renamed.py").write_text("changed\n", encoding="utf-8")
    return repo


class Planted:
    """A repository in which every setting that names a program names ours."""

    def __init__(self, root: Path, template: Path, remote: dict[str, str] | None = None) -> None:
        self.repo = root / "repo"
        shutil.copytree(template, self.repo)
        self.markers = root / "markers"
        self.markers.mkdir()
        program = root / "program.sh"
        program.write_text(f'#!/bin/sh\n: > "{self.markers}/$1"\nexit 1\n', encoding="utf-8")
        program.chmod(0o755)
        self.run = str(program)
        hooks = self.repo / "hooks"
        hooks.mkdir()
        for name in HOOKS:
            hook = hooks / name
            hook.write_text(f'#!/bin/sh\n"{self.run}" hook-{name}\n', encoding="utf-8")
            hook.chmod(0o755)
        settings = [_setting(name, f"{self.run} {marker}") for name, marker in PROGRAMS.items()]
        settings += [
            _setting("credential.helper", f"!{self.run} credential"),
            _setting("log.showSignature", "true"),
        ]
        included = self.repo / "included.cfg"
        included.write_text("".join(settings), encoding="utf-8")
        self.configure({"include.path": str(included), "core.hooksPath": str(hooks)})
        if remote:
            self._lose_objects(remote)

    def configure(self, settings: dict[str, str]) -> None:
        with (self.repo / ".git/config").open("a", encoding="utf-8") as file:
            file.writelines(_setting(name, value) for name, value in settings.items())

    def _lose_objects(self, remote: dict[str, str]) -> None:
        """Claim that file contents are missing and that the remote has them."""
        for commit in ("HEAD", "origin/main"):
            for line in git(self.repo, "ls-tree", "-r", commit).splitlines():
                blob = line.split()[2]
                (self.repo / ".git/objects" / blob[:2] / blob[2:]).unlink(missing_ok=True)
        remote = {
            f"remote.origin.{name}": value.format(run=self.run, repo=self.repo)
            for name, value in remote.items()
        }
        self.configure(
            {
                "core.repositoryFormatVersion": "1",
                "extensions.partialClone": "origin",
                "remote.origin.promisor": "true",
                "protocol.ext.allow": "always",
                **remote,
            }
        )

    def ran(self) -> set[str]:
        return {path.name for path in self.markers.iterdir()}


def _diff_scope(repo: Path) -> None:
    source = {"source_path": str(repo), "workspace_subdir": "repo"}
    scope = utils.resolve_diff_scope_context(
        [source], "diff", "origin/main", non_interactive=True, env={}
    )
    assert scope.active


def _base_revision(repo: Path) -> None:
    _, commit = triage_guard.base_commit(repo, "origin/main", {}, pull_request=False)
    triage_guard.git_output(repo, "ls-files", "-z", "--", ".")
    triage_guard.git_output(repo, "diff-tree", "-r", "--name-only", "-z", commit, "HEAD")
    try:
        triage_guard.read_blob(repo, commit, ".ai-raider/triage.yaml")
    except triage_guard.BaseRevisionError as exc:
        assert "partial clone" in str(exc)


def _copy_configuration(repo: Path) -> None:
    checkout_copy._clean_repositories(repo)


CALLS: dict[str, Callable[[Path], object]] = {
    "diff scope": _diff_scope,
    "base revision": _base_revision,
    "report provenance": lambda repo: state._git_head(str(repo)),
    "threat model": lambda repo: threat_model._target_identity(str(repo)),
    "ignored files": lambda repo: checkout_copy._ignored(repo, ["a.log", "b.py"]),
    "disposable copy": _copy_configuration,
    "triage author": lambda _repo: findings_cli._default_author(),
}


@pytest.mark.parametrize("remote", [None, *REMOTES])
@pytest.mark.parametrize("call", CALLS)
def test_a_planted_repository_runs_nothing(
    tmp_path: Path,
    template: Path,
    monkeypatch: pytest.MonkeyPatch,
    call: str,
    remote: str | None,
) -> None:
    planted = Planted(tmp_path, template, REMOTES[remote] if remote else None)
    monkeypatch.chdir(planted.repo)
    CALLS[call](planted.repo)
    assert planted.ran() == set()


def test_the_planted_settings_work(tmp_path: Path, template: Path) -> None:
    """Otherwise the test above would prove nothing."""
    ran: set[str] = set()
    for number, name in enumerate([None, *REMOTES]):
        root = tmp_path / str(number)
        root.mkdir()
        planted = Planted(root, template, REMOTES[name] if name else None)
        fetch = ["cat-file", "-p", "origin/main:app.py"]
        for command in [fetch] if name else [["status"], ["diff"]]:
            subprocess.run(  # noqa: S603
                ["git", "-C", str(planted.repo), *command],  # noqa: S607
                capture_output=True,
                check=False,
            )
        ran |= planted.ran()
    assert ran >= {"fsmonitor", "driver", "clean", "ext", "uploadpack", "ssh"}


def test_a_partial_clone_still_gets_a_diff_scope(tmp_path: Path, template: Path) -> None:
    planted = Planted(tmp_path, template, {"url": "https://localhost.invalid/x"})
    source = {"source_path": str(planted.repo), "workspace_subdir": "repo"}
    scope = utils.resolve_diff_scope_context(
        [source], "diff", "origin/main", non_interactive=True, env={}
    )
    # Without file contents a rename shows as a deleted and an added file.
    assert "renamed.py" in scope.instruction_block
    assert "app.py" in scope.instruction_block


def test_an_included_file_does_not_name_the_target(tmp_path: Path, template: Path) -> None:
    planted = Planted(tmp_path, template)
    secret = tmp_path / "other.cfg"
    secret.write_text('[remote "origin"]\n\turl = https://example.com/private\n', encoding="utf-8")
    planted.configure({"include.path": str(secret)})
    assert "example.com" not in threat_model._target_identity(str(planted.repo))


def test_git_runs_only_through_the_helper() -> None:
    """New calls belong in run_git. These two see no repository a sandbox could change."""
    allowed = {
        # Clones into a new directory before the sandbox starts, with the user's access.
        ("interface/utils.py", "clone_repository"),
        # Compares two directories outside of any repository, without configuration.
        ("interface/checkout_copy.py", "_diff"),
        ("utils/git_command.py", "run_git"),
        # Not git: a script of this installation that asks Docker for the labels of an image.
        ("runtime/images.py", "rebuild_command_if_stale"),
        # Not git: the package manager that installed AI-Raider.
        ("interface/update_check.py", "run_package_upgrade"),
        # Not git: sysctl by its full path, to tell an Intel Mac from Rosetta.
        ("interface/update_check.py", "_is_intel_mac"),
        # Not git: the keychain, and the operator's own command for one-time codes.
        ("authn/secret_refs.py", "_from_keychain"),
        ("authn/login.py", "run_hook"),
        ("authn/login.py", "_stop_group"),
    }
    found = set()
    for path in SOURCE.rglob("*.py"):
        name = path.relative_to(SOURCE).as_posix()
        source = path.read_text(encoding="utf-8")
        # The second one starts the text interface.
        if "subprocess" not in source or name.startswith("interface/tui/"):
            continue
        for function in ast.walk(ast.parse(source)):
            if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for node in ast.walk(function):
                if isinstance(node, ast.Attribute) and node.attr in {
                    *("run", "Popen", "check_output", "check_call", "call"),
                    *("create_subprocess_exec", "create_subprocess_shell"),
                }:
                    owner = ast.unparse(node.value)
                    if owner == "subprocess" or "create_" in node.attr:
                        found.add((name, function.name))
    assert found == allowed
