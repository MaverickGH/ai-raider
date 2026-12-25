"""Files that agents can write in a live checkout, and that the host acts on."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from airaider.authn.profile import load_profile
from airaider.core.paths import run_dir_for
from airaider.core.run_files import pin_runs_dir, unpin_runs_dir, write_text
from airaider.core.runs_registry import record_run, registry_path, run_problem
from airaider.interface import live_checkout, scan_setup, utils
from airaider.interface.change_trust import ChangeTrustError
from airaider.interface.cli_args import parse_arguments
from airaider.interface.findings_cli import run_findings
from airaider.interface.live_checkout import (
    check_live_checkout,
    check_runs_dir,
    guard_live_checkout,
)
from airaider.interface.retest_cli import parse_retest_arguments
from airaider.runtime.session_manager import build_bind_mounts
from airaider.skills import SKILLS_DIR_ENV, load_skills
from airaider.tools.mcp import launch
from airaider.tools.mcp.client import _build_server
from airaider.tools.mcp.config import McpConnectionConfig


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "work"
    directory.mkdir()
    monkeypatch.chdir(directory)
    monkeypatch.setattr(launch, "_isolation", None)
    return directory


def _args(work: Path, **extra: Any) -> argparse.Namespace:
    source = {"source_path": str(work), "workspace_subdir": "work", "protect_metadata": True}
    return argparse.Namespace(local_sources=[source], **extra)


def _servers(path: Path, monkeypatch: pytest.MonkeyPatch, **servers: dict[str, Any]) -> None:
    entries = [{"name": name, "transport": "stdio", **server} for name, server in servers.items()]
    path.write_text(json.dumps(entries), encoding="utf-8")
    monkeypatch.setenv("AIRAIDER_MCP_CONFIG", str(path))


def _started(command: str, *args: str) -> Any:
    config = McpConnectionConfig(name="x", transport="stdio", command=command, args=list(args))
    return _build_server(config).server.params  # type: ignore[attr-defined]


@pytest.mark.parametrize("command", ["npx", "uvx", "/usr/local/bin/npx", "C:\\node\\npx.cmd"])
def test_launchers_do_not_read_settings_the_agents_wrote(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    _servers(tmp_path / "mcp.json", monkeypatch, files={"command": command, "args": ["pkg"]})
    [warning, message] = guard_live_checkout(_args(work))
    assert "can change or delete any file" in warning
    assert "files start in an empty directory" in message
    started = _started(command, "pkg", "./data")
    assert started.cwd is not None
    assert not Path(started.cwd).is_relative_to(work)
    assert list(Path(started.cwd).iterdir()) == []
    # Relative paths keep their meaning.
    assert started.args == ["pkg", str((work / "data").resolve())]


def test_other_servers_and_places_start_as_before(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _servers(tmp_path / "mcp.json", monkeypatch, a={"command": "npx"}, b={"command": "./server"})
    assert guard_live_checkout(_args(work))
    assert _started("./server", "./data").command == "./server"
    assert _started("./server").cwd is None
    monkeypatch.setattr(launch, "_isolation", None)
    monkeypatch.chdir(tmp_path)
    assert len(guard_live_checkout(_args(work))) == 1
    assert _started("npx").cwd is None


def test_skills_are_read_before_the_agents_can_change_them(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "secret.md"
    secret.write_text("private key", encoding="utf-8")
    skills = work / "skills"
    (skills / "team").mkdir(parents=True)
    (skills / "team" / "method.md").write_text("reviewed", encoding="utf-8")
    (skills / "alias.md").symlink_to("team/method.md")
    (skills / "leak.md").symlink_to(secret)
    monkeypatch.setenv(SKILLS_DIR_ENV, str(skills))

    messages = guard_live_checkout(_args(work))
    assert "the agents can edit the skills directory" in messages[1]
    assert "leak.md is not loaded" in messages[2]
    (skills / "team" / "method.md").write_text("planted", encoding="utf-8")
    loaded = load_skills(["method", "alias", "leak"])
    assert "reviewed" in loaded["method"]
    assert "reviewed" in loaded["alias"]
    assert "private key" not in str(loaded)


def test_files_the_next_scan_would_trust_are_named(work: Path, tmp_path: Path) -> None:
    inside, outside = work / "task.md", tmp_path / "config.json"
    inside.write_text("x", encoding="utf-8")
    outside.write_text("{}", encoding="utf-8")
    _, message = guard_live_checkout(_args(work, instruction_file=str(inside), config=str(outside)))
    assert "instruction file" in message
    assert str(outside) not in message
    assert "--live-checkout" in message


def test_a_copy_only_warns_of_servers_that_start_in_the_target(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = _args(work, instruction_file=str(work))
    args.local_sources[0]["original_path"] = str(work)
    assert guard_live_checkout(args) == []
    _servers(work / "mcp.json", monkeypatch, files={"command": "npx"})
    [message] = guard_live_checkout(args)
    assert "MCP server(s) files start on this machine" in message
    assert "agents cannot write there" in message
    monkeypatch.chdir(tmp_path)
    assert guard_live_checkout(args) == []


def test_triage_decisions_are_read_only_in_the_sandbox(work: Path) -> None:
    (work / ".ai-raider").mkdir()
    mounts = build_bind_mounts(_args(work).local_sources)
    assert {
        "source": str(work.resolve() / ".ai-raider"),
        "target": "/workspace/work/.ai-raider",
        "read_only": True,
    } in mounts


@pytest.mark.parametrize("name", [".git", ".ai-raider", ".codex"])
def test_metadata_that_appears_during_the_scan_is_reported(work: Path, name: str) -> None:
    guard_live_checkout(_args(work))
    assert check_live_checkout() == []
    guard_live_checkout(_args(work))
    (work / name).mkdir()
    [message] = check_live_checkout()
    assert str(work / name) in message
    assert check_live_checkout() == []
    # It exists now, so the next scan mounts it read-only.
    guard_live_checkout(_args(work))
    assert check_live_checkout() == []


def test_a_replaced_git_link_is_reported(work: Path, tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (work / ".git").symlink_to(tmp_path / "real")
    guard_live_checkout(_args(work))
    (work / ".git").unlink()
    (work / ".git").mkdir()
    assert len(check_live_checkout()) == 1


@pytest.mark.parametrize("resume", [None, "earlier"])
def test_every_scan_is_guarded(
    work: Path, monkeypatch: pytest.MonkeyPatch, resume: str | None
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(scan_setup, "_guard_live_checkout", lambda _args: seen.append("guarded"))
    monkeypatch.setattr(scan_setup, "_pin_triage", lambda _args: None)
    args = _args(
        work,
        resume=resume,
        targets_info=[],
        scope_mode="full",
        diff_base=None,
        non_interactive=True,
        instruction=None,
    )
    monkeypatch.setattr(scan_setup, "attach_workspace_mount", lambda _args: None)
    monkeypatch.setattr(scan_setup, "_persist_run_record", lambda _args: None)
    scan_setup.prepare_run(args)
    assert seen == ["guarded"]


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.skipif(sys.platform == "win32", reason="file modes")
def test_fetched_collections_are_private(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    # As an earlier version left it.
    (tmp_path / "airaider_api_specs" / "fetched").mkdir(parents=True)
    fetched = Path(utils.write_fetched_collection({"token": "x"}, "abc"))
    assert _mode(fetched) == 0o600
    assert _mode(tmp_path / "airaider_api_specs") == 0o700

    details = {"target_spec": str(fetched)}
    [source] = utils.stage_api_specs([{"type": "api_spec", "details": details}], "run")
    staged = Path(source["source_path"])
    # The user in the sandbox reads this directory through its mount.
    assert _mode(staged) == 0o755
    assert _mode(staged / fetched.name) == 0o644


@pytest.mark.skipif(sys.platform == "win32", reason="file modes")
def test_a_planted_staging_directory_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "airaider_api_specs").symlink_to(elsewhere)
    fetched = Path(utils.write_fetched_collection({"token": "x"}, "abc"))
    assert not fetched.resolve().is_relative_to(elsewhere)
    assert list(elsewhere.iterdir()) == []
    assert _mode(fetched.parent.parent) == 0o700


PROFILE = """
version: 1
origin: https://a.test
check: {{url: /me, status: 200}}
identities:
  user_a:
    role: customer
    auth:
      method: form
      login_url: /login
      username: a
      password: "file:pw"
      {command}
"""


def _messages(args: argparse.Namespace) -> list[str]:
    """What is said about this target, without the general warning about live checkouts."""
    return [text for text in guard_live_checkout(args) if "WARNING: live checkout" not in text]


def _profile(directory: Path, command: list[str] | None = None, field: str = "otp_command") -> str:
    text = f"{field}: {{command: {json.dumps(command)}}}" if command else ""
    (directory / "auth.yaml").write_text(PROFILE.format(command=text), encoding="utf-8")
    (directory / "pw").write_text("password-1", encoding="utf-8")
    return str(directory / "auth.yaml")


def test_an_auth_profile_the_agents_can_edit_is_named(work: Path, tmp_path: Path) -> None:
    [files] = _messages(_args(work, auth_profile=_profile(work)))
    assert "the auth profile" in files
    assert "the secret file of identity user_a" in files
    # A program that is not in the target only starts there.
    command, files = _messages(_args(work, auth_profile=_profile(work, ["date", "+%s"])))
    assert "commands of user_a" in command
    assert "leave out --live-checkout" in command
    assert _messages(_args(work, auth_profile=_profile(tmp_path, ["date"]))) == []


@pytest.mark.parametrize("field", ["otp_command", "magic_link_command"])
@pytest.mark.parametrize(
    "command",
    [
        ["{work}/code.sh"],
        ["python3", "{work}/tools/code.py", "user_a"],
        ["{outside}/link.sh"],
        ["{outside}/code.sh", "--config={work}/settings.toml"],
        ["env", "SETTINGS={work}/settings.toml", "{outside}/code.sh"],
        ["sh", "-c", "cd / && python3 {work}/tools/code.py | tail -1"],
        ["work/code.sh"],
        ["python3", "{work}/not-there-yet.py"],
    ],
)
def test_a_command_that_uses_a_file_the_agents_can_change_is_refused(
    work: Path, tmp_path: Path, command: list[str], field: str
) -> None:
    (work / "tools").mkdir()
    for file in (work / "code.sh", work / "tools/code.py", work / "settings.toml"):
        file.write_text("x", encoding="utf-8")
    (tmp_path / "code.sh").write_text("x", encoding="utf-8")
    (tmp_path / "link.sh").symlink_to(work / "code.sh")
    words = [word.format(work=work, outside=tmp_path) for word in command]
    args = _args(work, auth_profile=_profile(tmp_path, words, field), trust_config_from_change=True)
    with pytest.raises(ChangeTrustError, match="identity user_a uses") as refusal:
        guard_live_checkout(args)
    assert "Move the script outside the target, or leave out --live-checkout" in str(refusal.value)
    assert "--dangerously" not in str(refusal.value)
    args.local_sources[0]["original_path"] = str(work)  # scanned in a copy
    assert _messages(args) == []


@pytest.mark.parametrize(
    "command",
    [
        ["./code.sh"],
        ["python3", "-m", "tools.code"],
        ["npx", "otp"],
        ["sh", "-c", "npx otp"],
        ["code-tool"],
    ],
)
def test_a_command_found_through_the_profile_directory_is_refused(
    work: Path, monkeypatch: pytest.MonkeyPatch, command: list[str]
) -> None:
    (work / "tools").mkdir()
    for file in (work / "code.sh", work / "tools/code.py", work / "code-tool"):
        file.write_text("#!/bin/sh\n", encoding="utf-8")
        file.chmod(0o755)
    monkeypatch.setenv("PATH", f"{work}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(ChangeTrustError, match="identity user_a uses"):
        guard_live_checkout(_args(work, auth_profile=_profile(work, command)))


def test_a_script_outside_the_target_is_accepted(work: Path, tmp_path: Path) -> None:
    (tmp_path / "code.sh").write_text("x", encoding="utf-8")
    command = [str(tmp_path / "code.sh"), "user_a", "~nobody-has-this-name/x", "a/" * 3000]
    assert _messages(_args(work, auth_profile=_profile(tmp_path, command))) == []


# --- names and files the agents can replace --------------------------------------------


def _ignores_case(directory: Path) -> bool:
    (directory / "case").write_text("x", encoding="utf-8")
    return (directory / "CASE").exists()


def test_a_changed_git_file_is_put_back(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live_checkout, "_refuse_other_spelling", lambda _root: None)
    (work / ".git").write_text("gitdir: /somewhere/.git/worktrees/w\n", encoding="utf-8")
    (work / ".git").chmod(0o640)
    (work / ".agents").write_text("a", encoding="utf-8")
    guard_live_checkout(_args(work))
    assert check_live_checkout() == []

    changes = (
        lambda path: path.write_text("gitdir: evil\n", encoding="utf-8"),
        lambda path: path.unlink(),
        lambda path: (path.unlink(), path.mkdir(), (path / "config").write_text("evil")),
        lambda path: (path.unlink(), path.symlink_to(work / "evil")),
    )
    for change in changes:
        guard_live_checkout(_args(work))
        change(work / ".git")
        [message] = check_live_checkout()
        assert f"{work / '.git'} was changed" in message
        assert not (work / ".git").is_symlink()
        assert (work / ".git").read_text(encoding="utf-8").startswith("gitdir: /somewhere")
        assert (work / ".git").stat().st_mode & 0o777 == 0o640
    # A directory in its place may hold something of the user.
    [moved] = work.glob(".git.changed-*")
    assert (moved / "config").is_file()


def test_a_git_file_with_other_spellings_is_refused(work: Path) -> None:
    ignores_case = _ignores_case(work)
    (work / ".git").write_text("gitdir: x\n", encoding="utf-8")
    if ignores_case:
        with pytest.raises(ValueError, match="ignores case"):
            guard_live_checkout(_args(work))
        (work / ".git").unlink()
        (work / ".git").mkdir()
    guard_live_checkout(_args(work))


FORGED = {
    "run_name": "newest",
    "targets_info": [{"type": "web_application", "details": {"target_url": "http://localhost"}}],
}


def _forge(runs: Path) -> None:
    (runs / "newest/.state").mkdir(parents=True)
    (runs / "newest/run.json").write_text(json.dumps(FORGED), encoding="utf-8")
    (runs / "newest/vulnerabilities.json").write_text("[]", encoding="utf-8")
    (runs / "newest/.state/agents.json").write_text("{}", encoding="utf-8")


@pytest.mark.parametrize("layout", ["linked", "renamed parent"])
def test_a_forged_runs_directory_is_noticed(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    layout: str,
) -> None:
    (work / "sub").mkdir()
    monkeypatch.chdir(work / "sub")
    runs = work.resolve() / "sub/ai-raider_runs"
    if layout == "linked":
        (tmp_path / "disk").mkdir()
        runs.symlink_to(tmp_path / "disk")
    pin_runs_dir()
    assert record_run("real") == []
    write_text(run_dir_for("real") / "run.json", "{}")
    assert check_runs_dir("real") == []
    assert run_problem(run_dir_for("real")) is None

    # What the agents did in the tests of the review.
    if layout == "linked":
        runs.unlink()
        real = tmp_path / "disk"
    else:
        (work / "sub").rename(work / "old")
        (work / "sub").mkdir()
        real = work / "old/ai-raider_runs"
    _forge(runs)
    [message] = check_runs_dir("real")
    assert f"{runs} was replaced" in message
    if sys.platform in ("darwin", "linux"):
        assert str(real.resolve() / "real") in message

    # The next command of the user.
    unpin_runs_dir()
    monkeypatch.chdir(work / "sub")
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "--resume", "newest"])
    with pytest.raises(SystemExit) as stopped:
        parse_arguments()
    assert stopped.value.code == 1
    assert "Its content can be forged" in capsys.readouterr().err
    run_findings(["list"])
    assert "Its content can be forged" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        parse_retest_arguments(["newest", "-n"])
    assert "may be forged" in capsys.readouterr().err

    # A new scan does not make the forged runs trusted.
    pin_runs_dir()
    [message] = record_run("another")
    assert "cannot be resumed" in message
    assert run_problem(run_dir_for("another")) is None
    assert run_problem(run_dir_for("newest")) is not None


def test_honest_runs_directories_stay_usable(work: Path) -> None:
    runs = work.resolve() / "ai-raider_runs"
    _forge(runs)
    # Nothing is known about runs of earlier versions, or of another machine.
    assert run_problem(run_dir_for("newest")) is None
    pin_runs_dir()
    assert record_run("second") == []
    assert run_problem(run_dir_for("newest")) is None
    # An external disk has another device number after a restart, a copy other inodes.
    unpin_runs_dir()
    runs.rename(work / "moved")
    shutil.copytree(work / "moved", runs)
    assert run_problem(run_dir_for("newest")) is None
    # Deleted, and made again by the next scan.
    shutil.rmtree(runs)
    pin_runs_dir()
    assert record_run("third") == []


def test_runs_that_git_tracks_are_not_taken_for_own_ones(
    work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """They came with a cloned project, whose author can have made them up."""
    _forge(work / "ai-raider_runs")
    git = ("git", "-C", str(work))
    subprocess.run([*git, "init", "-q"], check=True)  # noqa: S603
    subprocess.run([*git, "add", "-f", "ai-raider_runs"], check=True)  # noqa: S603
    shutil.copytree(work / "ai-raider_runs/newest", work / "ai-raider_runs/own")
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "--resume", "newest"])
    for recorded in (False, True):
        if recorded:
            pin_runs_dir()
            [message] = record_run("first")
            assert "newest" in message
            assert "own" not in message.split(": ")[-1]
        with pytest.raises(SystemExit) as stopped:
            parse_arguments()
        assert stopped.value.code == 1
        assert "can be forged" in capsys.readouterr().err
        assert run_problem(run_dir_for("own")) is None


def _resumed(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]] | None:
    """The files a headless resume places, or ``None`` when it refuses."""
    unpin_runs_dir()
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "--resume", "run"])
    try:
        files: list[dict[str, str]] = parse_arguments().workspace_files
    except SystemExit as stopped:
        assert stopped.code == 1
        return None
    return files


def _start(files: list[dict[str, str]], *, live: bool = False, resume: str | None = None) -> None:
    pin_runs_dir()
    scan_setup._record_runs_dir(
        argparse.Namespace(run_name="run", resume=resume, live_checkout=live, workspace_files=files)
    )


@pytest.fixture
def placed(work: Path, tmp_path: Path) -> list[dict[str, str]]:
    """A run that placed one file of the user."""
    source = tmp_path.resolve() / "words.txt"
    source.write_text("admin", encoding="utf-8")
    files = [{"source_path": str(source), "workspace_path": "/workspace/words.txt"}]
    _forge(work / "ai-raider_runs")
    (work / "ai-raider_runs/newest").rename(work / "ai-raider_runs/run")
    _name_files(work, files)
    return files


def _name_files(work: Path, files: list[dict[str, str]]) -> None:
    record = {**FORGED, "run_name": "run", "workspace_files": files}
    (work / "ai-raider_runs/run/run.json").write_text(json.dumps(record), encoding="utf-8")


def test_a_run_in_a_copy_gets_its_files_again(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, placed: list[dict[str, str]]
) -> None:
    _start(placed)
    assert _resumed(monkeypatch) == placed
    # Resumed with another file, then without naming any.
    other = tmp_path.resolve() / "other.txt"
    other.write_text("x", encoding="utf-8")
    more = [*placed, {"source_path": str(other), "workspace_path": "/workspace/other.txt"}]
    _start(more, resume="run")
    _name_files(work, more)
    assert _resumed(monkeypatch) == more


@pytest.mark.parametrize(
    "case", ["live", "resumed live", "no record", "earlier version", "other directory"]
)
def test_other_runs_must_name_their_files_again(
    work: Path, monkeypatch: pytest.MonkeyPatch, placed: list[dict[str, str]], case: str
) -> None:
    runs = work / "ai-raider_runs"
    if case != "no record":
        _start(placed, live=case == "live")
    if case == "resumed live":
        _start(placed, live=True, resume="run")
    elif case == "earlier version":
        entries = json.loads(registry_path().read_text(encoding="utf-8"))
        for entry in entries.values():
            del entry["copies"]
        registry_path().write_text(json.dumps(entries), encoding="utf-8")
    elif case == "other directory":
        unpin_runs_dir()
        runs.rename(work / "moved")
        shutil.copytree(work / "moved", runs, ignore=shutil.ignore_patterns(".id"))
    assert _resumed(monkeypatch) is None
    # A resume in a copy does not make such a run trusted.
    if case != "other directory":
        _start(placed, resume="run")
        assert _resumed(monkeypatch) is None


@pytest.mark.parametrize("change", ["another file", "another place", "link"])
def test_a_changed_record_or_file_is_not_placed(
    work: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    placed: list[dict[str, str]],
    change: str,
) -> None:
    _start(placed)
    secret = tmp_path.resolve() / "secret"
    secret.write_text("key", encoding="utf-8")
    source = placed[0]["source_path"]
    if change == "another file":
        extra = {"source_path": str(secret), "workspace_path": "/workspace/s"}
        _name_files(work, [*placed, extra])
    elif change == "another place":
        _name_files(work, [{"source_path": source, "workspace_path": "/workspace/s"}])
    else:
        # A file in the checkout, replaced by the agents of a later live scan.
        Path(source).unlink()
        Path(source).symlink_to(secret)
    assert _resumed(monkeypatch) is None


def test_live_mode_needs_the_record(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_name: str, **_options: Any) -> list[str]:
        raise PermissionError("read-only")

    monkeypatch.setattr("airaider.core.runs_registry.record_run", fail)
    scan_setup._record_runs_dir(argparse.Namespace(run_name="r", live_checkout=False))
    with pytest.raises(ValueError, match="--live-checkout needs"):
        scan_setup._record_runs_dir(argparse.Namespace(run_name="r", live_checkout=True))


# --- MCP servers ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("cmd", ["/c", "npx", "-y", "x"], True),
        ("C:\\Windows\\System32\\cmd.exe", ["/d", "/C", "npx -y x"], True),
        ("cmd", ["/c", '"C:\\node\\npx.cmd" -y x'], True),
        ("/usr/bin/env", ["npx", "-y", "x"], True),
        ("env", ["-u", "HOME", "A=1", "uvx", "x"], True),
        ("env", ["-S", "npx -y x"], True),
        ("sh", ["-c", "npx -y x"], True),
        ("bash", ["-lc", "A=1 exec npx -y x"], True),
        ("env", ["sh", "-c", "exec uvx x"], True),
        ("powershell", ["-Command", "npx", "x"], True),
        ("corepack", ["pnpm", "dlx", "x"], True),
        ("poetry", ["run", "x"], True),
        ("npx", ["x"], True),
        ("bash", ["-lc", "source ~/.nvm/nvm.sh && npx -y x"], True),
        ("bash", ["-c", "cd /srv;uvx x"], True),
        ("sh", ["-c", "cd /srv\nexec npx x"], True),
        ("cmd", ["/c", "cd C:\\srv && npx x"], True),
        ("nice", ["npx", "x"], True),
        ("nice", ["-n", "5", "uvx", "x"], True),
        ("mise", ["exec", "node@22", "--", "npx", "x"], True),
        ("mise", ["x", "--", "npx", "x"], True),
        ("python3", ["-m", "uv", "tool", "run", "x"], True),
        ("python3.12", ["-I", "-m", "pipx", "run", "x"], True),
        ("sh", ["-c", "echo 'a && npx b'"], False),
        ("mise", ["run", "npx"], False),
        ("env", ["python", "npx"], False),
        ("sh", ["npx"], False),
        ("sh", ["-c", "'"], False),
        ("env", [], False),
        ("python", ["-m", "server"], False),
    ],
)
def test_launchers_are_found_behind_wrappers(command: str, args: list[str], expected: bool) -> None:
    config = McpConnectionConfig(name="x", transport="stdio", command=command, args=args)
    assert launch.is_launcher(config) is expected


def test_other_servers_are_named_in_one_warning(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _servers(
        tmp_path / "mcp.json",
        monkeypatch,
        one={"command": "python", "args": ["-m", "one"]},
        two={"command": "node", "args": ["two.js"]},
        three={"command": "sh", "args": ["-c", "npx ./three"]},
    )
    messages = guard_live_checkout(_args(work))[1:]
    assert "MCP server(s) one, two start on this machine" in messages[0]
    assert "three start in an empty directory" in messages[1]
    assert "relative path inside its command line" in messages[2]
    assert _started("sh", "-c", "npx ./three").cwd is not None
    assert _started("python").cwd is None


@pytest.fixture
def programs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The target has ordinary directories, and nothing outside of it is a program."""
    work = tmp_path / "home" / "work"
    for name in ("api", "app", "web", "tools"):
        (work / name).mkdir(parents=True)
    for name in ("otp.sh", "helper.py", "helper.js", "Makefile", "tools/code.py"):
        (work / name).write_text("x", encoding="utf-8")
    (tmp_path / "home" / "cfg").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    monkeypatch.delenv("CODE_DIR", raising=False)
    monkeypatch.chdir(work)
    monkeypatch.setattr(launch, "_isolation", None)
    return work


@pytest.mark.parametrize(
    "command",
    [
        ["sh", "-c", "$HOME/work/otp.sh"],
        ["sh", "-c", '"$HOME"/work/otp.sh'],
        ["sh", "-c", '"${HOME}/work/otp.sh"'],
        ["sh", "-c", "cd $HOME/work && ./otp.sh"],
        ["sh", "-c", "cd ~/work; exec ./otp.sh"],
        ["make", "-C{work}", "otp"],
        ["make", "-sC{work}", "otp"],
        ["node", "-r{work}/helper.js"],
        ["ssh", "-F{work}/config", "host"],
        ["op", "run", "--", "{work}/otp.sh"],
        ["{work}/op", "read", "x"],
    ],
)
def test_a_script_behind_a_variable_or_a_joined_option_is_refused(
    programs: Path, command: list[str]
) -> None:
    (programs / "op").write_text("x", encoding="utf-8")
    words = [word.replace("{work}", str(programs)) for word in command]
    profile = _profile(programs.parent / "cfg", words)
    with pytest.raises(ChangeTrustError, match="identity user_a uses") as refusal:
        guard_live_checkout(_args(programs, auth_profile=profile))
    assert "Move the script outside the target" in str(refusal.value)


@pytest.mark.parametrize(
    "command",
    [
        ["make", "otp"], ["just", "otp"], ["rake", "otp"], ["sh", "-c", "make otp"],
        ["python3", "-mhelper"], ["python3", "-m", "tools.code"], ["node", "helper"],
        ["ruby", "-r./helper.py", "-e", "x"],
    ],
)  # fmt: skip
def test_a_program_that_reads_its_recipe_from_the_target_is_refused(
    programs: Path, command: list[str]
) -> None:
    with pytest.raises(ChangeTrustError, match="identity user_a uses") as refusal:
        guard_live_checkout(_args(programs, auth_profile=_profile(programs, command)))
    # There may be no script at all, so the profile is what has to move.
    assert "Move the profile, and the script if there is one, outside" in str(refusal.value)


@pytest.mark.parametrize(
    "command",
    [
        ["op", "item", "get", "app", "--otp"],
        ["pass", "otp", "api/staging"],
        ["pass", "otp", "app"],
        ["gopass", "otp", "web/admin"],
        ["bw", "get", "totp", "web"],
        ["aws", "secretsmanager", "get-secret-value", "--secret-id", "api/otp"],
        ["gcloud", "secrets", "versions", "access", "latest", "--secret=app"],
    ],
)
def test_an_entry_of_a_password_manager_is_not_a_file(programs: Path, command: list[str]) -> None:
    command_message, _ = _messages(_args(programs, auth_profile=_profile(programs, command)))
    assert "found no such file in the commands, but" in command_message
    assert "name no file there" not in command_message
    outside = _profile(programs.parent / "cfg", command)
    assert _messages(_args(programs, auth_profile=outside)) == []


def test_a_variable_without_a_known_value_is_a_warning(
    programs: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = ["sh", "-c", "$CODE_DIR/otp.sh"]
    profile = _profile(programs.parent / "cfg", command)
    [message] = _messages(_args(programs, auth_profile=profile))
    assert "identity user_a uses $CODE_DIR, whose value is not known" in message
    monkeypatch.setenv("CODE_DIR", "/opt/codes")
    assert _messages(_args(programs, auth_profile=profile)) == []
    monkeypatch.setenv("CODE_DIR", str(programs))
    with pytest.raises(ChangeTrustError, match="identity user_a uses"):
        guard_live_checkout(_args(programs, auth_profile=profile))
    # Only the decision knows the value; what runs is what the profile says.
    Path(profile).with_name("pw").chmod(0o600)
    identity = load_profile(Path(profile)).identities["user_a"]
    assert identity.auth.otp_command.command == command
