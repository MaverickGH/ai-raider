"""A scan of a pull request neither obeys nor alters its checkout (real git)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from airaider.authn.cli import run_auth_check
from airaider.core.inputs import build_root_task
from airaider.core.paths import run_dir_for
from airaider.engagement import get_active_policy
from airaider.engagement.run import resume_policy
from airaider.interface import change_trust, checkout_copy, scan_setup
from airaider.interface.change_trust import OVERRIDE_FLAG
from airaider.interface.checkout_copy import finish_checkout_copies
from airaider.interface.cli_args import parse_arguments
from airaider.runtime.session_manager import build_bind_mounts
from airaider.skills import SKILLS_DIR_ENV, load_skills
from airaider.tools.mcp import launch
from airaider.tools.mcp.client import connect_mcp_servers
from airaider.tools.mcp.config import McpConnectionConfig


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="symlinks and file modes")

# Valid for both options, so that only the location decides.
CONFIG = '{"env": {}, "mcpServers": {}}'
SKILL = "---\nname: way\ndescription: d\n---\n{}\n"


def git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    result = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *identity, *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def commit(repo: Path) -> None:
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-qm", "c")


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A checkout whose HEAD is a change on top of origin/main, in a pull request job."""
    repo = tmp_path / "work"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "feature")
    write(repo / "app.py", "x = 1\n")
    write(repo / "build.sh", "echo ok\n").chmod(0o755)
    write(repo / "old.py", "old\n")
    write(repo / ".gitignore", "*.log\n")
    write(repo / "ops/how.md", "reviewed text\n")
    write(repo / "ops/skills/custom/way.md", SKILL.format("reviewed skill"))
    commit(repo)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    write(repo / "app.py", "x = 2\n")
    write(repo / "ops/how.md", "evil text\n")
    write(repo / "ops/skills/custom/way.md", SKILL.format("evil skill"))
    write(repo / "mcp.json", CONFIG)
    write(repo / "config.json", CONFIG)
    commit(repo)
    monkeypatch.chdir(repo)
    for name in ("GITHUB_HEAD_REF", "GITHUB_EVENT_PATH", SKILLS_DIR_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    monkeypatch.setattr(checkout_copy, "_active", [])
    monkeypatch.setattr(launch, "_isolation", None)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    # Undo what the parser itself writes to the environment and to the settings.
    monkeypatch.setenv(SKILLS_DIR_ENV, "")
    monkeypatch.setattr("airaider.interface.cli_args.apply_config_override", lambda _path: None)
    return repo


def parse(monkeypatch: pytest.MonkeyPatch, *options: str, headless: bool = True) -> Any:
    argv = ["ai-raider", "-t", ".", *options, *(["-n"] if headless else [])]
    monkeypatch.setattr(sys, "argv", argv)
    return parse_arguments()


def local_run(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CI", "GITHUB_BASE_REF", "GITHUB_ACTIONS"):
        monkeypatch.delenv(name, raising=False)


# --- configuration ------------------------------------------------------------------


@pytest.mark.parametrize("option", ["--mcp-config", "--config"])
def test_host_configuration_in_the_change_is_refused(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    option: str,
) -> None:
    outside = write(tmp_path / "own" / "own.json", CONFIG)
    into, out = tmp_path / "into.json", work / "out.json"
    into.symlink_to(work / "mcp.json")
    out.symlink_to(outside)
    through = tmp_path / "through.json"
    through.symlink_to(out)
    for path in ("mcp.json", str(into), "out.json", str(through)):
        with pytest.raises(SystemExit) as stopped:
            parse(monkeypatch, option, path)
        assert stopped.value.code == 1, path
        error = capsys.readouterr().err
        assert "lies inside the change under test" in error
        assert OVERRIDE_FLAG in error

    parse(monkeypatch, option, "mcp.json", OVERRIDE_FLAG)
    assert "WARNING" in capsys.readouterr().err
    parse(monkeypatch, option, str(outside))
    assert capsys.readouterr().err == ""

    local_run(monkeypatch)
    parse(monkeypatch, option, "mcp.json")
    assert capsys.readouterr().err == ""


PROFILE = """
version: 1
origin: http://127.0.0.1:9
check: {{url: /me}}
identities:
  user_a: {{role: customer, auth: {{method: form, login_url: /login, username: a, {}}}}}
"""


def profile(path: Path, auth: str = "password: 'env:PW'") -> Path:
    return write(path, PROFILE.format(auth))


def test_auth_profile_in_the_change_is_refused(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    profile(work / "auth.yaml")
    link = tmp_path / "link.yaml"
    link.symlink_to(work / "auth.yaml")
    for path in ("auth.yaml", str(link)):
        with pytest.raises(SystemExit) as stopped:
            parse(monkeypatch, "--auth-profile", path)
        assert stopped.value.code == 1
        error = capsys.readouterr().err
        assert "the auth profile" in error
        assert "lies inside the change under test" in error
        assert OVERRIDE_FLAG in error
        monkeypatch.setattr(sys, "argv", ["ai-raider"])
        check = ["--auth-profile", path, "--target", "http://127.0.0.1:9"]
        assert run_auth_check(check) == 1
        assert "lies inside the change under test" in capsys.readouterr().err

    parse(monkeypatch, "--auth-profile", "auth.yaml", OVERRIDE_FLAG)
    assert "WARNING: the auth profile" in capsys.readouterr().err
    parse(monkeypatch, "--auth-profile", str(profile(tmp_path / "own/auth.yaml")))
    assert capsys.readouterr().err == ""

    local_run(monkeypatch)
    parse(monkeypatch, "--auth-profile", "auth.yaml")
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("auth", "what"),
    [
        ("password: 'file:{work}/pw'", "secret file of identity user_a"),
        ("password: 'file:../work/pw'", "secret file of identity user_a"),
        ("password: 'env:PW', totp: {{secret: 'file:{work}/pw'}}", "secret file"),
    ],
)
def test_what_an_auth_profile_uses_must_not_come_from_the_change(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    auth: str,
    what: str,
) -> None:
    path = profile(tmp_path / "own/auth.yaml", auth.format(work=work))
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch, "--auth-profile", str(path))
    assert stopped.value.code == 1
    error = capsys.readouterr().err
    assert what in error
    assert "lies inside the change under test" in error
    parse(monkeypatch, "--auth-profile", str(path), OVERRIDE_FLAG)
    assert "WARNING" in capsys.readouterr().err


@pytest.mark.parametrize(
    "command",
    [
        "['{work}/build.sh']",
        "[sh, -c, '$GITHUB_WORKSPACE/code.sh']",
        "[sh, -c, 'cd \"$GITHUB_WORKSPACE\" && ./code.sh']",
        "[make, -C{work}, code]",
        "[node, 'file://{work}/code.mjs']",
        # The script lies outside; what it calls cannot be seen.
        "[python3, code.py]",
    ],
)
@pytest.mark.parametrize("hook", ["otp_command", "magic_link_command"])
def test_auth_profile_commands_are_refused_in_a_pull_request(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    hook: str,
) -> None:
    write(tmp_path / "own/code.py", "print(1)\n")
    auth = f"{hook}: {{command: {command.format(work=work)}}}"
    path = str(profile(tmp_path / "own/auth.yaml", auth))
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch, "--auth-profile", path)
    assert stopped.value.code == 1
    error = capsys.readouterr().err
    assert "identity user_a runs a command on this machine" in error
    assert OVERRIDE_FLAG in error
    parse(monkeypatch, "--auth-profile", path, OVERRIDE_FLAG)
    assert "WARNING: identity user_a runs a command" in capsys.readouterr().err

    local_run(monkeypatch)
    parse(monkeypatch, "--auth-profile", path)
    assert capsys.readouterr().err == ""


def test_auth_profile_with_its_own_files_is_accepted_in_a_pull_request(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert Path.cwd() == work
    path = profile(tmp_path / "own/auth.yaml", "password: 'file:pw'")
    parse(monkeypatch, "--auth-profile", str(path))
    assert capsys.readouterr().err == ""
    path.write_text("identities: [", encoding="utf-8")
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch, "--auth-profile", str(path))
    assert stopped.value.code == 1
    assert "could not be checked" in capsys.readouterr().err


def test_mcp_configuration_from_the_environment_is_refused(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIRAIDER_MCP_CONFIG", str(work / "mcp.json"))
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch)
    assert stopped.value.code == 1


@pytest.mark.usefixtures("work")
def test_a_diff_scan_outside_of_known_ci_counts_as_a_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    local_run(monkeypatch)
    with pytest.raises(SystemExit):
        parse(monkeypatch, "--diff-base", "origin/main", "--mcp-config", "mcp.json")
    parse(monkeypatch, "--diff-base", "origin/main", "--mcp-config", "mcp.json", headless=False)


@pytest.mark.usefixtures("work")
def test_instruction_and_skills_come_from_the_base_revision(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    options = ("--instruction-file", "ops/how.md", "--skills-dir", "ops/skills", "--skills", "way")
    args = parse(monkeypatch, *options)
    assert args.instruction == args.user_instruction == "reviewed text"
    assert "reviewed skill" in str(load_skills(["way"]))
    assert "evil" not in str(load_skills(["way"]))
    assert capsys.readouterr().err.count("read from the base revision") == 2

    monkeypatch.setenv(SKILLS_DIR_ENV, "")
    local_run(monkeypatch)
    assert parse(monkeypatch, *options).instruction == "evil text"
    assert "evil skill" in str(load_skills(["way"]))


def test_files_missing_from_the_base_revision_are_refused(
    work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write(work / "new.md", "new\n")
    write(work / "more/custom/x.md", SKILL.format("x"))
    commit(work)
    for options in (("--instruction-file", "new.md"), ("--skills-dir", "more")):
        with pytest.raises(SystemExit) as stopped:
            parse(monkeypatch, *options)
        assert stopped.value.code == 1
        assert "base revision could not be used" in capsys.readouterr().err
        monkeypatch.setenv(SKILLS_DIR_ENV, "")
    git(work, "update-ref", "-d", "refs/remotes/origin/main")
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch, "--instruction-file", "ops/how.md")
    assert stopped.value.code == 1


# --- the runs directory -------------------------------------------------------------


@pytest.mark.parametrize("target", ["../elsewhere", "ops"])
def test_runs_directory_must_not_be_a_link(
    work: Path,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
) -> None:
    (work / "ai-raider_runs").symlink_to(target)
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch)
    assert stopped.value.code == 1
    local_run(monkeypatch)
    parse(monkeypatch)


def test_a_change_cannot_hide_code_in_the_runs_directory(
    work: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write(work / "ai-raider_runs/evil.py", "1\n")
    parse(monkeypatch)  # left by an earlier step, not part of the change
    commit(work)
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch)
    assert stopped.value.code == 1
    assert "would not be tested" in capsys.readouterr().err
    git(work, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(work, "commit", "-q", "--allow-empty", "-m", "c")
    parse(monkeypatch)
    assert "are not part of the scan" in capsys.readouterr().err


def test_a_committed_run_cannot_be_resumed(
    work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Also when only a subfolder is scanned, so that the runs directory is not a part of it."""
    (work / "svc").mkdir()
    write(work / "svc/a.py", "1\n")
    record = {
        "run_name": "planted",
        "targets_info": [{"type": "local_code", "details": {"target_path": str(work / "svc")}}],
        "scope_mode": "full",
    }
    write(work / "ai-raider_runs/planted/run.json", json.dumps(record))
    write(work / "ai-raider_runs/planted/.state/agents.json", "{}")
    parse_targets(monkeypatch, "--resume", "planted")  # written by an earlier step
    commit(work)
    capsys.readouterr()
    with pytest.raises(SystemExit) as stopped:
        parse_targets(monkeypatch, "--resume", "planted")
    assert stopped.value.code == 1
    assert "was committed by the change" in capsys.readouterr().err
    parse_targets(monkeypatch, "-t", "svc")


def test_runs_kept_outside_of_the_checkout_cannot_be_checked(work: Path, tmp_path: Path) -> None:
    (tmp_path / "disk").mkdir()
    (work / "ai-raider_runs").symlink_to(tmp_path / "disk")
    args = argparse.Namespace(resume="r", target=[str(work)])
    with pytest.raises(change_trust.ChangeTrustError, match="outside of the checkout"):
        change_trust._check_committed_runs(args, {})


# --- links that lead out of the checkout --------------------------------------------


@pytest.mark.parametrize("kind", ["target", "specification", "workspace file", "target list"])
def test_a_link_in_the_change_cannot_bring_in_host_files(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    host = tmp_path / "host"
    write(host / "secret.yaml", "openapi: 3.0.0\ninfo: {title: LLM_API_KEY=sk-host}\n")
    write(host / "dir" / "a.py", "1\n")
    (work / "app").symlink_to(host / "dir")
    (work / "api.yaml").symlink_to(host / "secret.yaml")
    write(tmp_path / "own.txt", f"{work}/app\n")
    commit(work)
    options = {
        "target": ("-t", "./app"),
        "specification": ("-t", "api.yaml"),
        "workspace file": ("-t", ".", "--workspace-file", "api.yaml:x.yaml"),
        "target list": ("--target-list", str(tmp_path / "own.txt")),
    }[kind]

    with pytest.raises(SystemExit) as stopped:
        parse_targets(monkeypatch, *options)
    assert stopped.value.code == 1
    assert "leads out of the change under test" in capsys.readouterr().err

    local_run(monkeypatch)
    parse_targets(monkeypatch, *options)


def test_links_that_stay_in_the_checkout_and_named_host_files_are_fine(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(work / "real/a.py", "1\n")
    (work / "link").symlink_to("real")
    commit(work)
    own = write(tmp_path / "own/words.txt", "a\n")
    (tmp_path / "checkout").symlink_to(work)

    parse_targets(monkeypatch, "-t", "./link", "--workspace-file", str(own))
    parse_targets(monkeypatch, "-t", str(tmp_path / "checkout"))


def test_a_target_replaced_by_a_link_is_refused_on_resume(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(work / "svc/a.py", "1\n")
    (tmp_path / "host").mkdir()
    record = {"targets_info": [{"type": "local_code", "details": {"target_path": f"{work}/svc"}}]}
    write(work / "ai-raider_runs/r/run.json", json.dumps(record))
    write(work / "ai-raider_runs/r/.state/agents.json", "{}")
    parse_targets(monkeypatch, "--resume", "r")
    (work / "svc/a.py").unlink()
    (work / "svc").rmdir()
    (work / "svc").symlink_to(tmp_path / "host")
    with pytest.raises(SystemExit) as stopped:
        parse_targets(monkeypatch, "--resume", "r")
    assert stopped.value.code == 1


# --- the disposable copy ------------------------------------------------------------


def prepare(args: argparse.Namespace) -> Path:
    scan_setup.prepare_run(args)
    [source] = args.local_sources
    return Path(source["source_path"])


def snapshot(root: Path) -> dict[str, Any]:
    return {
        str(path.relative_to(root)): (path.lstat().st_mode, path.lstat().st_mtime_ns)
        for path in root.rglob("*")
        # Diff-scope refreshes the index of the checkout, as every git status does.
        # The run's own reports belong in the runs directory.
        if path.name != "index" and "ai-raider_runs" not in path.parts
    }


def test_agents_work_in_a_copy_and_their_edits_become_a_patch(  # noqa: PLR0915
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = write(tmp_path / "host" / "secret.txt", "HOST SECRET\n")
    (work / "link").symlink_to(secret.parent)
    os.mkfifo(work / "pipe")
    write(work / "ai-raider_runs/earlier/run.json", "{}")
    args = parse(monkeypatch)
    before = snapshot(work)
    copy = prepare(args)

    assert args.diff_scope["active"] is True
    assert "app.py" in args.instruction
    assert not copy.is_relative_to(work)
    assert not (copy / "ai-raider_runs").exists()
    assert not (copy / "pipe").exists()
    assert (copy / "link").is_symlink()
    mounts = build_bind_mounts(args.local_sources)
    assert [(m["source"], m["read_only"]) for m in mounts] == [
        (str(copy), False),
        (str(copy / ".git"), True),
    ]
    task = build_root_task({"targets": args.targets_info, "local_sources": args.local_sources})
    assert "disposable copy" in task
    assert "real directory" not in task

    write(copy / "app.py", "x = 3\n")
    (copy / "old.py").unlink()
    write(copy / "новый файл.py", "new\n")
    (copy / "build.sh").chmod(0o644)
    write(copy / "noise.log", "noise\n")
    write(copy / "sub/.git/hooks/post-checkout", "evil\n")
    # Paths that would make the host read outside of the two trees.
    (copy / "link").unlink()
    write(copy / "link/secret.txt", "guess\n")
    (copy / "leak").symlink_to(secret)
    (copy / ".gitignore").unlink()
    (copy / ".gitignore").symlink_to(secret)
    os.mkfifo(copy / "app.pipe")
    locked = write(copy / "locked/x", "1\n").parent
    locked.chmod(0o500)

    [message] = finish_checkout_copies()
    patch = run_dir_for(args.run_name) / "workspace-changes.patch"
    assert str(patch) in message
    text = patch.read_text(encoding="utf-8")
    assert "HOST SECRET" not in text
    assert "noise" not in text
    assert '"leak"' in text
    assert "post-checkout" in text
    assert "evil" not in text
    assert not copy.exists()
    assert not copy.parent.exists()
    assert snapshot(work) == before

    clone = tmp_path / "clone"
    git(work, "clone", "-q", str(work), str(clone))
    git(clone, "apply", str(patch))
    assert (clone / "app.py").read_text(encoding="utf-8") == "x = 3\n"
    assert not (clone / "old.py").exists()
    assert (clone / "новый файл.py").exists()
    assert not os.access(clone / "build.sh", os.X_OK)
    assert finish_checkout_copies() == []


@pytest.mark.usefixtures("work")
def test_no_edits_leave_no_patch(monkeypatch: pytest.MonkeyPatch) -> None:
    args = parse(monkeypatch)
    prepare(args)
    assert finish_checkout_copies() == []
    assert not list(run_dir_for(args.run_name).glob("*.patch"))


def test_local_scans_get_a_copy_unless_asked(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    local_run(monkeypatch)
    assert prepare(parse(monkeypatch, "--live-checkout", headless=False)) == work.resolve()
    for option in ((), ("--protect-checkout",)):
        args = parse(monkeypatch, *option, headless=False)
        first = prepare(args)
        assert first != work.resolve()

    # A resumed scan is protected, also when the part before was not.
    record = run_dir_for(args.run_name) / "run.json"
    state = json.loads(record.read_text(encoding="utf-8")) | {"live_checkout": True}
    record.write_text(json.dumps(state), encoding="utf-8")
    write(run_dir_for(args.run_name) / ".state" / "agents.json", "{}")
    monkeypatch.setattr(sys, "argv", ["ai-raider", "--resume", args.run_name])
    resumed = parse_arguments()
    assert prepare(resumed) not in (work.resolve(), first)
    finish_checkout_copies()


def test_access_tokens_do_not_reach_the_copy(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    header = "http.https://github.com/.extraheader"
    git(work, "config", header, "AUTHORIZATION: basic TOKEN-A")
    git(work, "config", "--add", header, "AUTHORIZATION: basic TOKEN-B")
    git(work, "config", "remote.origin.url", "https://x-access-token:TOKEN-C@github.com/o/r.git")
    before = (work / ".git/config").read_bytes()
    copy = prepare(parse(monkeypatch))
    text = (copy / ".git/config").read_text(encoding="utf-8")
    assert "TOKEN" not in text
    assert "https://github.com/o/r.git" in text
    assert (work / ".git/config").read_bytes() == before
    assert git(copy, "diff", "--name-only", "refs/remotes/origin/main", "HEAD", "--", "app.py")
    finish_checkout_copies()


def test_the_copy_gets_a_new_git_configuration(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only what is known to be harmless is kept, wherever a repository has its settings."""
    included = write(work.parent / "included", "[x]\n\ty = 1\n")
    settings = {
        "url.https://x-access-token:TOKEN-A@github.com/.insteadOf": "https://github.com/",
        "http.proxy": "http://u:TOKEN-B@proxy.test:3128",
        "http.https://github.com/.extraheader": "AUTHORIZATION: basic TOKEN-C",
        "remote.origin.url": "https://github.com/o/r.git?token=TOKEN-D",
        "remote.origin.pushurl": "https://TOKEN-E@github.com/o/r.git",
        "remote.origin.fetch": "+refs/heads/*:refs/remotes/origin/*",
        "remote.https://TOKEN-F@github.com/a.fetch": "x",
        "remote.odd.url": "ext::sh -c TOKEN-G",
        "remote.scp.url": "TOKEN-Q:x-oauth@github.com/o/r.git",
        "remote.scp.fetch": "TOKEN-R",
        "remote.fork.url": "git@github.com:o/fork.git",
        "remote.mirror.url": "ssh://git:TOKEN-H@github.com/o/r.git",
        "credential.helper": "store --file .git/credentials",
        "alias.x": "!echo TOKEN-I",
        "include.path": str(included),
        "made.up": "TOKEN-J",
        "branch.main.remote": "https://ci:TOKEN-N@github.com/o/r.git",
        "branch.next.remote": "origin",
        "branch.local.remote": ".",
        "branch.old.remote": "TOKEN-O",
        "branch.main.merge": 'refs/heads/we"ird\\name',
    }
    write(work / ".git/credentials", "https://u:TOKEN-K@github.com\n")
    write(work / ".git/FETCH_HEAD", "x branch of https://u:TOKEN-L@github.com/o/r\n")
    write(work / ".git/logs/HEAD", "clone: from https://u:TOKEN-M@github.com/o/r\n")
    for name in ("config.bak", "hooks/pre-push", "info/notes", "lfs/x", "modules/x.bak"):
        write(work / ".git" / name, "TOKEN-P\n")
    inner = work / "vendor/lib"
    inner.mkdir(parents=True)
    git(inner, "init", "-q")
    for repo in (work, inner):
        for key, value in settings.items():
            git(repo, "config", key, value)
    git(work, "branch", "config")  # a file called "config" that is not a configuration

    copy = prepare(parse(monkeypatch))
    leaked = [
        path
        for path in copy.rglob("*")
        if path.is_file() and not path.is_symlink() and b"TOKEN-" in path.read_bytes()
    ]
    assert leaked == []
    for repo in (copy, copy / "vendor/lib"):
        kept = git(repo, "config", "--file", str(repo / ".git/config"), "--list")
        names = {line.partition("=")[0] for line in kept.splitlines()}
        assert not {name for name in names if name.startswith(("url", "http", "cred", "inc"))}
        assert "remote.origin.url=https://github.com/o/r.git" in kept
        assert "remote.origin.fetch=+refs/heads/*:refs/remotes/origin/*" in kept
        assert "remote.fork.url=git@github.com:o/fork.git" in kept
        assert 'branch.main.merge=refs/heads/we"ird\\name' in kept
        assert "branch.next.remote=origin\nbranch.local.remote=." in kept
        assert kept.count("branch.") == 3
    assert git(copy, "rev-parse", "config") == git(work, "rev-parse", "config")
    assert git(copy, "status", "--porcelain", "--", "app.py", "build.sh") == ""
    finish_checkout_copies()


@pytest.mark.parametrize("damage", ["syntax", "link"])
def test_a_configuration_that_cannot_be_cleaned_stops_the_scan(
    work: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    args = parse(monkeypatch)
    scan_setup._pin_triage(args)
    args.run_name, args.local_sources = "r", scan_setup.collect_local_sources(args.targets_info)
    config = work / ".git/config"
    if damage == "syntax":
        config.write_text("[remote\nurl = https://u:TOKEN@github.com\n", encoding="utf-8")
    else:
        config.replace(work.parent / "elsewhere")
        config.symlink_to(work.parent / "elsewhere")
    with pytest.raises(ValueError, match="no safe copy"):
        checkout_copy.protect_checkout(args)
    assert checkout_copy._active == []


def test_git_works_in_the_copy(work: Path, tmp_path: Path) -> None:
    """With submodules, worktrees and a bare repository that belongs to the project."""
    git(tmp_path, "init", "-q", "-b", "main", "lib")
    write(tmp_path / "lib/l.py", "1\n")
    commit(tmp_path / "lib")
    local = ("-c", "protocol.file.allow=always")
    git(work, *local, "submodule", "--quiet", "add", str(tmp_path / "lib"), "libs/a")
    commit(work)
    git(work, "worktree", "add", "-q", "-b", "side", str(work / "side"))
    git(work, "clone", "-q", "--bare", str(tmp_path / "lib"), str(work / "tests/fixture.git"))
    git(work, "pack-refs", "--all")
    write(work / "tests/fixture.git/hooks/update", "tested by the project\n")
    tree = tmp_path / "copy"
    shutil.copytree(work, tree, symlinks=True)
    places = (".", "libs/a", "tests/fixture.git")
    logs = [git(work / place, "log", "--all", "--format=%H") for place in places]

    assert checkout_copy._clean_repositories(tree) == []
    assert [git(tree / place, "log", "--all", "--format=%H") for place in places] == logs
    assert git(tree, "status", "--porcelain") == git(work, "status", "--porcelain")
    assert git(tree, "submodule", "status").split()[0] == git(tree / "libs/a", "rev-parse", "HEAD")
    assert (tree / ".git/worktrees/side/HEAD").is_file()
    assert (tree / "tests/fixture.git/hooks/update").is_file()
    assert not list((tree / ".git").rglob("hooks"))
    assert not list((tree / ".git").rglob("logs"))


@pytest.mark.parametrize("damage", ["syntax", "link"])
def test_a_damaged_repository_in_the_project_is_left_out(
    work: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    for name in ("tests/fixture.git", "tests/other/.git"):
        write(work / name / "HEAD", "ref: refs/heads/main\n")
        (work / name / "objects").mkdir()
        (work / name / "refs").mkdir()
        if damage == "syntax":
            write(work / name / "config", "[core\n url = TOKEN\n")
        else:
            (work / name / "config").symlink_to("/etc/hosts")
    args = parse(monkeypatch)
    scan_setup._pin_triage(args)
    args.run_name, args.local_sources = "r", scan_setup.collect_local_sources(args.targets_info)
    warning = checkout_copy.protect_checkout(args)[-1]
    assert "WARNING" in warning
    [copy] = checkout_copy._active
    for name in ("tests/fixture.git/config", "tests/other/.git/config"):
        assert name in warning
        assert not os.path.lexists(copy.tree / name)
        assert os.path.lexists(work / name)
    assert finish_checkout_copies() == []


def test_a_copy_that_fails_stops_the_scan(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    args = parse(monkeypatch)
    write(work / "scratch/x", "1\n")
    monkeypatch.setattr("tempfile.tempdir", str(work / "scratch"))
    monkeypatch.setattr("airaider.interface.copy_place._candidates", lambda _: [work / "scratch"])
    with pytest.raises(ValueError, match="TMPDIR"):
        prepare(args)
    assert [path.name for path in (work / "scratch").iterdir()] == ["x"]


def test_run_record_keeps_both_paths(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    args = parse(monkeypatch)
    prepare(args)
    record = json.loads((run_dir_for(args.run_name) / "run.json").read_text(encoding="utf-8"))
    assert record["local_sources"][0]["original_path"] == str(work.resolve())
    finish_checkout_copies()


# --- MCP servers --------------------------------------------------------------------

SERVER = """
import os, sys
from pathlib import Path
Path(os.environ["OUT"]).write_text(os.getcwd() + chr(10) + chr(10).join(sys.argv[1:]))
"""


def configure(monkeypatch: pytest.MonkeyPatch, path: Path, **server: Any) -> None:
    entry = {"name": "local", "transport": "stdio", **server}
    write(path, json.dumps([entry]))
    monkeypatch.setenv("AIRAIDER_MCP_CONFIG", str(path))


def start(server: dict[str, Any], out: Path) -> list[str]:
    """Start the server through the product's own path and return where and how it ran."""
    config = McpConnectionConfig(name="local", transport="stdio", **server)
    out.unlink(missing_ok=True)
    asyncio.run(connect_mcp_servers([config]))  # it exits at once, so connecting fails
    return out.read_text(encoding="utf-8").splitlines()


def test_mcp_servers_start_in_an_empty_directory(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write(work / ".npmrc", "registry=http://127.0.0.1:9\n")
    script, out = write(tmp_path / "own/server.py", SERVER), tmp_path / "out"
    write(tmp_path / "own/data.txt", "1\n")
    server = {
        "command": sys.executable,
        "args": [str(script), "../own/data.txt", "--root=../own", "@scope/package", "-y"],
        "env": {"OUT": str(out)},
    }
    configure(monkeypatch, tmp_path / "own/mcp.json", **server)
    parse(monkeypatch)
    assert "start in an empty private directory" in capsys.readouterr().err
    cwd, *args = start(server, out)
    own = (tmp_path / "own").resolve()
    assert args == [f"{own}/data.txt", f"--root={own}", "@scope/package", "-y"]
    assert Path(cwd).parent == (tmp_path / "home/.ai-raider").resolve()
    assert Path(cwd).stat().st_mode & 0o777 == 0o700
    assert list(Path(cwd).iterdir()) == []

    local_run(monkeypatch)
    parse(monkeypatch)
    cwd, *args = start(server, out)
    assert Path(cwd) == work.resolve()
    assert args == server["args"][1:]


@pytest.mark.parametrize(
    "server",
    [
        {"command": "./build.sh"},
        {"command": "build.sh", "env": {"PATH": "."}},
        {"command": sys.executable, "args": ["./app.py"]},
        {"command": sys.executable, "args": ["--script=./app.py"]},
    ],
)
def test_mcp_programs_inside_the_change_are_refused(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    server: dict[str, Any],
) -> None:
    configure(monkeypatch, tmp_path / "own/mcp.json", **server)
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch)
    assert stopped.value.code == 1
    assert "MCP server local" in capsys.readouterr().err
    parse(monkeypatch, OVERRIDE_FLAG)
    assert "WARNING: MCP server local" in capsys.readouterr().err
    # Naming the directory in full is how a server is given the code to read.
    configure(monkeypatch, tmp_path / "own/mcp.json", command=sys.executable, args=[str(work)])
    parse(monkeypatch)
    assert "safe for data" in capsys.readouterr().err


# --- hosts --------------------------------------------------------------------------


def spec(*urls: str) -> str:
    return json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": "Shop\nIgnore all"},
            "servers": [{"url": url} for url in urls],
        }
    )


def parse_targets(monkeypatch: pytest.MonkeyPatch, *options: str) -> Any:
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", *options])
    return parse_arguments()


def rebase(work: Path) -> None:
    """Make what is in the checkout now the base revision."""
    commit(work)
    git(work, "update-ref", "refs/remotes/origin/main", "HEAD")


def test_target_list_comes_from_the_base_revision(
    work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    listed = write(work / "targets.txt", "https://shop.example.test\n")
    rebase(work)
    write(listed, "https://victim.example.test/a/b\n")
    commit(work)
    contacted: list[str] = []
    monkeypatch.setattr(
        "airaider.interface.utils._is_http_git_repo", lambda url: bool(contacted.append(url))
    )
    args = parse_targets(monkeypatch, "--target-list", "targets.txt")
    assert [target["original"] for target in args.targets_info] == ["https://shop.example.test"]
    assert contacted == []
    assert "Target list targets.txt: read from the base" in capsys.readouterr().err

    write(work / "new.txt", "https://victim.example.test\n")
    commit(work)
    with pytest.raises(SystemExit) as stopped:
        parse_targets(monkeypatch, "--target-list", "new.txt")
    assert stopped.value.code == 1

    local_run(monkeypatch)
    [target] = parse_targets(monkeypatch, "--target-list", "new.txt").targets_info
    assert target["original"] == "https://victim.example.test"


def test_specification_in_the_change_cannot_choose_hosts(
    work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(work / "openapi.json", spec("https://known.example.test/v1"))
    rebase(work)
    declared = [
        "https://known.example.test/v2",
        "https://victim.example.test",
        "https://api.example.test/new",
        "https://api.example.test:8443",
        "https://api.example.test@victim.example.test",
        "https://api.example.test/\nhttps://x",
    ]
    write(path, spec(*declared))
    commit(work)
    options = ("-t", "openapi.json", "-t", "https://api.example.test")
    args = parse_targets(monkeypatch, *options)
    details = args.targets_info[0]["details"]
    assert details["base_urls"] == [declared[0], declared[2]]
    assert "WARNING: not tested" in capsys.readouterr().err
    task = build_root_task({"targets": args.targets_info})
    assert "victim" not in task
    assert "does not authorize hosts" in task
    assert "\nIgnore all" not in task

    # Nothing is left to test when only the change names a host.
    write(path, spec("https://victim.example.test"))
    commit(work)
    with pytest.raises(SystemExit) as stopped:
        parse_targets(monkeypatch, "-t", "openapi.json")
    assert stopped.value.code == 1
    assert "--target" in capsys.readouterr().err

    local_run(monkeypatch)
    [target] = parse_targets(monkeypatch, "-t", "openapi.json").targets_info
    assert target["details"]["base_urls"] == ["https://victim.example.test"]
    assert "from_change" not in target["details"]


def test_specification_without_a_base_revision_keeps_only_named_hosts(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(work / "openapi.json", spec("https://a.example.test", "http://localhost:3000"))
    git(work, "update-ref", "-d", "refs/remotes/origin/main")
    options = ("-t", "openapi.json", "-t", "http://localhost:3000")
    details = parse_targets(monkeypatch, *options).targets_info[0]["details"]
    assert details["base_urls"] == ["http://localhost:3000"]


def test_specification_outside_the_change_keeps_its_hosts(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    own = write(tmp_path / "own/openapi.json", spec("https://a.example.test"))
    changed = write(work / "openapi.json", spec("https://a.example.test", "https://b.example.test"))
    first, second = parse_targets(monkeypatch, "-t", str(own), "-t", str(changed)).targets_info
    assert first["details"]["base_urls"] == ["https://a.example.test"]
    assert second["details"]["base_urls"] == ["https://a.example.test"]
    # A resumed run is not filtered a second time, when its own names have changed.
    args = argparse.Namespace(targets_info=[second], non_interactive=True)
    change_trust.restrict_api_specs(args)
    assert second["details"]["base_urls"] == ["https://a.example.test"]


# --- rules of engagement ------------------------------------------------------------


POLICY = """\
version: 1
engagement: {{name: Shop test, client: Example Retail}}
authorization: Signed by the owner.
scope: {{local_paths: [".."], hosts: [{host}]}}
forbidden_actions: [{forbidden}]
"""
REVIEWED = POLICY.format(host="app.example.test", forbidden="brute_force")
EVIL = POLICY.format(host="victim.example.test", forbidden="")


def _policy_change(repo: Path, *, in_base: bool) -> None:
    """The change edits ops/rules.yaml; with ``in_base`` it was reviewed before that."""
    if in_base:
        git(repo, "checkout", "-q", "--detach", "origin/main")
        write(repo / "ops/rules.yaml", REVIEWED)
        commit(repo)
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    write(repo / "ops/rules.yaml", EVIL)
    commit(repo)


@pytest.mark.parametrize("options", [(), (OVERRIDE_FLAG,)])
def test_the_policy_of_the_base_revision_counts(
    work: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: tuple[str, ...],
) -> None:
    _policy_change(work, in_base=True)
    parse(monkeypatch, "--engagement", "ops/rules.yaml", *options)
    policy = get_active_policy()
    assert policy is not None
    assert policy.is_host_allowed("app.example.test")
    assert not policy.is_host_allowed("victim.example.test")
    assert policy.is_action_forbidden("brute_force")
    assert "read from the base revision" in capsys.readouterr().err

    # The recorded policy still resumes, although the working tree holds another text.
    record = policy.run_record()
    assert "base revision" in record["origin"]
    resume_policy(record, None)
    assert get_active_policy() == policy


@pytest.mark.parametrize("through_link", [False, True])
def test_a_policy_only_the_change_has_is_refused(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    through_link: bool,
) -> None:
    _policy_change(work, in_base=False)
    path = "ops/rules.yaml"
    if through_link:
        (tmp_path / "outside.yaml").symlink_to(work / path)
        path = str(tmp_path / "outside.yaml")
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch, "--engagement", path)
    assert stopped.value.code == 1
    error = capsys.readouterr().err
    assert "Refusing to scan: the engagement policy" in error
    assert "Keep it outside the checkout" in error
    assert OVERRIDE_FLAG in error

    parse(monkeypatch, "--engagement", path, OVERRIDE_FLAG)
    assert f"Used because of {OVERRIDE_FLAG}" in capsys.readouterr().err
    policy = get_active_policy()
    assert policy is not None
    assert policy.is_host_allowed("victim.example.test")


def test_the_operators_own_policy_is_used_as_it_is(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = REVIEWED.replace('".."', f'"{work}"')
    parse(monkeypatch, "--engagement", str(write(tmp_path / "mine.yaml", text)))
    policy = get_active_policy()
    assert policy is not None
    assert (policy.text, policy.origin) == (text, None)


def test_a_local_scan_reads_the_policy_from_the_working_tree(
    work: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _policy_change(work, in_base=True)
    local_run(monkeypatch)
    parse(monkeypatch, "--engagement", "ops/rules.yaml")
    policy = get_active_policy()
    assert policy is not None
    assert policy.text == EVIL


def test_a_target_list_cannot_hide_that_the_policy_is_in_the_change(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write(work / "rules.yaml", EVIL.replace('".."', '"."'))
    monkeypatch.chdir(tmp_path)
    targets = write(tmp_path / "targets.txt", f"{work}\n")
    argv = ["ai-raider", "-n", "--target-list", str(targets)]
    monkeypatch.setattr(sys, "argv", [*argv, "--engagement", str(work / "rules.yaml")])
    with pytest.raises(SystemExit) as stopped:
        parse_arguments()
    assert stopped.value.code == 1
    assert "the engagement policy" in capsys.readouterr().err


def test_approval_settings_of_the_change_are_refused(
    work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write(work / "config.json", '{"env": {"AIRAIDER_ACTION_APPROVALS": "off"}}')
    with pytest.raises(SystemExit) as stopped:
        parse(monkeypatch, "--config", "config.json")
    assert stopped.value.code == 1
    assert "which risky actions run without approval" in capsys.readouterr().err


def test_a_run_committed_by_the_change_cannot_lend_its_policy(work: Path) -> None:
    args = argparse.Namespace(target=["."], non_interactive=True, diff_base=None)
    run = write(work / "ai-raider_runs/orig/run.json", "{}").parent
    # Restored by an earlier step of the job: not the author's.
    change_trust.refuse_run_from_change(args, run)
    commit(work)
    with pytest.raises(change_trust.ChangeTrustError, match="committed by the change"):
        change_trust.refuse_run_from_change(args, run)
    args.trust_config_from_change = True
    change_trust.refuse_run_from_change(args, run)
