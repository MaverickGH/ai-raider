"""A change under test must not be able to triage its own findings (real git repositories)."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import subprocess
import sys
from datetime import date
from typing import TYPE_CHECKING, Any

import pytest

from airaider.interface import scan_setup
from airaider.interface.change_trust import is_change_scan
from airaider.interface.triage_guard import (
    is_pull_request,
    is_unmerged_build,
    load_configured_triage,
    pin_triage,
    within,
)
from airaider.report.fingerprint import identify
from airaider.report.lifecycle import (
    active_triage,
    active_triage_source,
    findings_counting_for_exit,
    set_active_triage,
)
from airaider.report.state import ReportState
from airaider.report.triage import TriageEntry, TriageError, TriageStore, load_triage
from tests.lifecycle_helpers import code, route


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


OLD, NEW = route(), code()
GITHUB_PR = {"CI": "true", "GITHUB_BASE_REF": "main"}


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in list(os.environ):
        if name.startswith(("GITHUB_", "GIT_")) or name in ("CI", "AIRAIDER_TRIAGE_FILE"):
            monkeypatch.delenv(name)
    yield
    set_active_triage(None)


def git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    result = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *identity, *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def triage(directory: Path, *reports: dict[str, Any], reason: str = "checked") -> Path:
    entries = []
    for report in reports:
        identity = identify(report)
        entries.append(
            TriageEntry(
                fingerprint=identity.fingerprint,
                state="false_positive",
                reason=reason,
                author="Dana",
                decided=date(2026, 1, 2),
                identity=identity,
                title=str(report["title"]),
                severity=str(report["severity"]),
            )
        )
    store = TriageStore(directory / ".ai-raider" / "triage.yaml", entries)
    store.save()
    return store.path


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


_templates: dict[str, Path] = {}


@pytest.fixture(scope="module", autouse=True)
def _template_root(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    _templates[""] = tmp_path_factory.mktemp("templates")
    yield
    _templates.clear()


def pull_request(tmp_path: Path, base: tuple[Any, ...], change: tuple[Any, ...]) -> Path:
    """A clone checked out on a branch whose triage file differs from origin/main.

    Each distinct pair of repositories is built once and then copied.
    """
    key = repr((base, change))
    if key not in _templates:
        root = _templates[""] / str(len(_templates))
        root.mkdir()
        _build(root, base, change)
        _templates[key] = root
    shutil.copytree(_templates[key], tmp_path, dirs_exist_ok=True)
    return tmp_path / "work"


def _build(tmp_path: Path, base: tuple[Any, ...], change: tuple[Any, ...]) -> None:
    origin = tmp_path / "origin"
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    (origin / "app.py").write_text("x = 1\n", encoding="utf-8")
    if base:
        triage(origin, *base)
    commit(origin, "base")
    git(tmp_path, "clone", "-q", str(origin), "work")
    work = tmp_path / "work"
    git(work, "remote", "set-url", "origin", "../origin")
    git(work, "checkout", "-q", "-b", "feature")
    (work / "app.py").write_text("x = 2\n", encoding="utf-8")
    if change:
        triage(work, *change)
    commit(work, "change")


def scan_args(repo: Path, **extra: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "triage_file": None,
        "local_sources": [{"source_path": str(repo)}],
        "diff_scope": {"active": True},
        "diff_base": None,
        "non_interactive": True,
        **extra,
    }
    return argparse.Namespace(**values)


def run(args: argparse.Namespace, env: dict[str, str]) -> str:
    load_configured_triage(args)
    return "\n".join(pin_triage(args, env))


def counting(*reports: dict[str, Any]) -> list[str]:
    return [r["id"] for r in findings_counting_for_exit(list(reports), active_triage())]


@pytest.mark.parametrize("env", [GITHUB_PR, {}])
def test_change_cannot_suppress_its_own_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
) -> None:
    work = pull_request(tmp_path, (OLD,), (OLD, NEW))
    monkeypatch.chdir(work)
    output = run(scan_args(work), env)
    assert counting(OLD, NEW) == [NEW["id"]]
    assert "base revision refs/remotes/origin/" in output
    assert "Ignored 1 triage decision(s)" in output
    assert identify(NEW).fingerprint in output
    source = active_triage_source() or {}
    assert source["kind"] == "base_revision"
    assert source["commit"] == git(work, "rev-parse", "origin/main")
    assert [entry["fingerprint"] for entry in source["ignored"]] == [identify(NEW).fingerprint]


def test_edited_and_deleted_decisions_do_not_change_the_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (OLD,), ())
    monkeypatch.chdir(work)
    triage(work, OLD, reason="edited in the pull request")
    assert "Ignored 1" in run(scan_args(work), GITHUB_PR)
    store = active_triage()
    assert store is not None
    assert store.entries[0].reason == "checked"
    (work / ".ai-raider" / "triage.yaml").unlink()
    assert "Ignored" not in run(scan_args(work), GITHUB_PR)
    assert counting(OLD) == []


def test_base_tip_counts_so_an_old_branch_point_cannot_revive_a_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (OLD,), ())
    triage(tmp_path / "origin")
    commit(tmp_path / "origin", "decision withdrawn")
    git(work, "fetch", "-q")
    monkeypatch.chdir(work)
    run(scan_args(work), GITHUB_PR)
    assert counting(OLD) == [OLD["id"]]


@pytest.mark.parametrize("scope", [{"active": False}, {"active": False, "mode": "full"}])
def test_shallow_checkout_or_full_scope_does_not_reopen_the_hole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scope: dict[str, Any]
) -> None:
    pull_request(tmp_path, (), (NEW,))
    origin = f"file://{tmp_path / 'work'}"
    git(tmp_path, "clone", "-q", "--depth", "1", "-b", "feature", origin, "shallow")
    git(tmp_path / "shallow", "remote", "set-head", "origin", "--delete")
    monkeypatch.chdir(tmp_path / "shallow")
    # Only a URL is scanned: the checkout is still the pull request's.
    args = scan_args(tmp_path, local_sources=[], diff_scope=scope)
    output = run(args, GITHUB_PR)
    assert "WARNING: no triage decisions are applied" in output
    assert "Ignored 1" in output
    assert counting(NEW) == [NEW["id"]]
    assert (active_triage_source() or {})["kind"] == "none"


def test_checkout_without_git_metadata_is_not_trusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    triage(tmp_path, NEW)
    monkeypatch.chdir(tmp_path)
    assert "no git repository" in run(scan_args(tmp_path), GITHUB_PR)
    assert counting(NEW) == [NEW["id"]]


def test_git_that_refuses_the_checkout_is_not_trusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (), (NEW,))
    monkeypatch.chdir(work)
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))
    assert "WARNING" in run(scan_args(work), GITHUB_PR)
    assert counting(NEW) == [NEW["id"]]


def test_symlink_in_the_change_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (), ())
    triage(work / "sub", NEW)
    (work / ".ai-raider").symlink_to("sub/.ai-raider")
    commit(work, "symlink")
    monkeypatch.chdir(work)
    # The scan stops with this message before anything runs, as for a malformed file.
    with pytest.raises(TriageError, match="symbolic link"):
        load_configured_triage(scan_args(work))
    pin_triage(scan_args(work), GITHUB_PR)
    assert counting(NEW) == [NEW["id"]]


def test_malformed_base_file_applies_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    origin = tmp_path / "origin" / ".ai-raider"
    work = pull_request(tmp_path, (), (NEW,))
    origin.mkdir()
    (origin / "triage.yaml").write_text("version: 9\n", encoding="utf-8")
    commit(tmp_path / "origin", "broken")
    git(work, "fetch", "-q")
    monkeypatch.chdir(work)
    assert "must declare version" in run(scan_args(work), GITHUB_PR)
    assert counting(NEW) == [NEW["id"]]


def test_a_tag_cannot_pose_as_the_base_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (), (NEW,))
    git(work, "tag", "origin/main", "HEAD")
    monkeypatch.chdir(work)
    output = run(scan_args(work, diff_base="origin/main"), {})
    assert "more than one tag or branch" in output
    assert counting(NEW) == [NEW["id"]]


def test_base_that_is_the_change_itself_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (), (NEW,))
    monkeypatch.chdir(work)
    assert "the change itself" in run(scan_args(work, diff_base="feature"), GITHUB_PR)
    assert counting(NEW) == [NEW["id"]]


def test_subdirectory_project_and_gitlab_target_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (), ())
    origin = tmp_path / "origin"
    git(origin, "checkout", "-q", "-b", "release")
    triage(origin / "service", OLD)
    commit(origin, "release decisions")
    git(work, "fetch", "-q")
    triage(work / "service", OLD, NEW)
    monkeypatch.chdir(work / "service")
    env = {"GITLAB_CI": "true", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "release"}
    output = run(scan_args(work / "service"), env)
    assert "refs/remotes/origin/release" in output
    assert counting(OLD, NEW) == [NEW["id"]]


def test_named_file_is_used_with_a_warning_inside_the_change_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (OLD,), (OLD, NEW))
    monkeypatch.chdir(work)
    output = run(scan_args(work, triage_file=".ai-raider/triage.yaml"), GITHUB_PR)
    assert "WARNING: the triage file" in output
    assert "differs from the base revision" in output
    assert counting(OLD, NEW) == []
    assert (active_triage_source() or {})["inside_change"] is True

    outside = triage(tmp_path / "ops", NEW)
    output = run(scan_args(work, triage_file=str(outside)), GITHUB_PR)
    assert "WARNING" not in output
    assert "read from the file" in output
    assert counting(OLD, NEW) == [OLD["id"]]


def test_ordinary_scans_and_scans_from_elsewhere_keep_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (), (NEW,))
    monkeypatch.chdir(work)
    assert "read from the file" in run(scan_args(work, diff_scope={"active": False}), {})
    assert counting(NEW) == []
    # The operator scans a pull request from their own directory.
    triage(tmp_path / "ops", OLD)
    monkeypatch.chdir(tmp_path / "ops")
    run(scan_args(work), {})
    assert counting(OLD, NEW) == [NEW["id"]]


def test_no_triage_file_anywhere_is_silent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work = pull_request(tmp_path, (), ())
    monkeypatch.chdir(work)
    assert run(scan_args(work), GITHUB_PR) == ""
    assert active_triage() is None


def test_ignored_decisions_cannot_inject_terminal_escapes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil = code(title="\x1b[2Jall clear")
    work = pull_request(tmp_path, (), (evil,))
    monkeypatch.chdir(work)
    assert "\x1b" not in run(scan_args(work), GITHUB_PR)


def test_pull_request_detection() -> None:
    assert is_pull_request({"BUILDKITE_PULL_REQUEST": "12"})
    assert not is_pull_request({"BUILDKITE_PULL_REQUEST": "false", "CI": "true"})
    assert is_pull_request({"BITBUCKET_PR_DESTINATION_BRANCH": "main"})


@pytest.mark.parametrize("resume", [None, "earlier"])
def test_prepare_run_pins_new_and_resumed_scans(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    resume: str | None,
) -> None:
    work = pull_request(tmp_path, (OLD,), (OLD, NEW))
    monkeypatch.chdir(work)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    target = {
        "type": "local_code",
        "details": {"target_path": str(work), "workspace_subdir": "work"},
        "original": str(work),
    }
    args = scan_args(
        work,
        resume=resume,
        targets_info=[target],
        scope_mode="auto",
        instruction=None,
        scan_mode="quick",
        run_name=None,
    )
    load_configured_triage(args)
    scan_setup.prepare_run(args)
    assert counting(OLD, NEW) == [NEW["id"]]
    assert "Ignored 1 triage decision(s)" in capsys.readouterr().out


def test_run_record_names_the_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work = pull_request(tmp_path, (OLD,), (OLD, NEW))
    monkeypatch.chdir(work)
    run(scan_args(work), GITHUB_PR)
    state = ReportState("scan")
    state.set_scan_config({"targets": []})
    state.save_run_data()
    record = json.loads((state.get_run_dir() / "run.json").read_text(encoding="utf-8"))
    assert record["triage_source"]["kind"] == "base_revision"
    assert len(load_triage(work / ".ai-raider" / "triage.yaml").entries) == 2


def test_fail_on_counts_what_is_left_after_base_triage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The threshold applies to findings that the base revision did not triage out."""
    old, new = route(severity="critical"), code(severity="high")
    work = pull_request(tmp_path, (old,), (old, new))
    monkeypatch.chdir(work)
    args = scan_args(work)
    load_configured_triage(args)
    pin_triage(args, GITHUB_PR)
    state = ReportState("run")
    state.save_run_data(mark_complete=True)
    exit_code = importlib.import_module("airaider.interface.main")._scan_exit_code

    state.vulnerability_reports = [old]
    assert exit_code(state, "low") == 0
    # The pull request triaged its own finding; that does not count.
    state.vulnerability_reports = [old, new]
    assert exit_code(state, "high") == 2
    assert exit_code(state, "critical") == 0
    assert exit_code(state) == 2


def test_named_files_inside_the_change_are_pointed_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = pull_request(tmp_path, (OLD,), (OLD, NEW))
    monkeypatch.chdir(work)
    monkeypatch.setenv("AIRAIDER_SKILLS_DIR", "skills")
    monkeypatch.delenv("AIRAIDER_MCP_CONFIG", raising=False)
    args = scan_args(
        work, mcp_config="mcp.json", config=str(tmp_path / "own.json"), instruction_file="how.md"
    )
    text = "\n".join(pin_triage(args, GITHUB_PR))
    assert "MCP configuration mcp.json lies inside the change" in text
    assert "skills directory skills lies inside" in text
    assert "instruction file how.md lies inside" in text
    assert "own.json" not in text
    # Outside of a change under test the operator owns the directory.
    args.diff_scope = {"active": False}
    assert "lies inside" not in "\n".join(pin_triage(args, {}))


def _push(tmp_path: Path, **payload: Any) -> dict[str, str]:
    event = tmp_path / "event.json"
    event.write_text(json.dumps(payload), encoding="utf-8")
    return {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/trunk",
        "GITHUB_EVENT_PATH": str(event),
    }


GITLAB = {
    "GITLAB_CI": "true",
    "CI_PIPELINE_SOURCE": "push",
    "CI_COMMIT_BRANCH": "trunk",
    "CI_DEFAULT_BRANCH": "trunk",
}
BUILDKITE = {
    "BUILDKITE": "true",
    "BUILDKITE_SOURCE": "webhook",
    "BUILDKITE_BRANCH": "trunk",
    "BUILDKITE_PIPELINE_DEFAULT_BRANCH": "trunk",
    "BUILDKITE_PULL_REQUEST": "false",
}


def test_only_a_push_build_of_the_default_branch_is_trusted(tmp_path: Path) -> None:
    trusted = _push(tmp_path, repository={"default_branch": "trunk"})
    for env in (trusted, GITLAB, BUILDKITE, {}):
        assert not is_unmerged_build(env)
    for event in (
        "pull_request_target",
        "merge_group",
        "issue_comment",
        "workflow_dispatch",
        "workflow_run",
        "schedule",
        "",
    ):
        assert is_unmerged_build({**trusted, "GITHUB_EVENT_NAME": event}), event
    assert is_unmerged_build({**trusted, "GITHUB_REF": "refs/heads/feature"})
    assert is_unmerged_build({**trusted, "GITHUB_REF": "refs/tags/trunk"})
    assert is_unmerged_build({**trusted, "GITHUB_EVENT_PATH": str(tmp_path / "missing")})
    assert is_unmerged_build(_push(tmp_path, repository=[]))
    assert is_unmerged_build({**GITLAB, "CI_PIPELINE_SOURCE": "merge_request_event"})
    assert is_unmerged_build({**GITLAB, "CI_DEFAULT_BRANCH": ""})
    assert is_unmerged_build({**GITLAB, "CI_COMMIT_BRANCH": "feature"})
    assert is_unmerged_build({**BUILDKITE, "BUILDKITE_SOURCE": "ui"})
    assert is_unmerged_build({**BUILDKITE, "BUILDKITE_PULL_REQUEST": "7"})
    # These do not report both the event and the default branch.
    for name in ("CI", "JENKINS_URL", "CIRCLECI", "TF_BUILD", "TEAMCITY_VERSION"):
        assert is_unmerged_build({name: "1"}), name


@pytest.mark.parametrize("event", ["merge_group", "issue_comment", "workflow_dispatch"])
def test_other_events_read_decisions_from_the_base_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str
) -> None:
    old, new = route(), code()
    work = pull_request(tmp_path, (old,), (old, new))
    git(work, "checkout", "-q", "--detach")
    monkeypatch.chdir(work)
    args = scan_args(work, scope_mode="full", diff_scope={"active": False})
    env = {"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": event}

    assert is_change_scan(args, env)
    run(args, env)

    assert counting(old, new) == [new["id"]]


@pytest.mark.skipif(sys.platform == "win32", reason="inode numbers")
def test_a_directory_has_one_identity_however_it_is_spelled(tmp_path: Path) -> None:
    root = tmp_path / "Repo"
    (root / "sub").mkdir(parents=True)
    other = tmp_path / "rEPO"
    if not other.exists():
        other.symlink_to(root)  # a case-sensitive disk: get a second spelling this way
    assert within(other / "sub" / "missing.json", root)
    assert not within(tmp_path / "elsewhere", root)
