"""Run the real scripts from ``action.yml`` the way GitHub runs them.

A composite step with ``shell: bash`` is executed as
``bash --noprofile --norc -eo pipefail <script>``. These tests extract the script,
resolve its ``env:`` block from the action inputs, and put a stub ``ai-raider`` on
``PATH``, so they need no LLM key, network, or Docker.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import yaml

from airaider.interface.cli_args import FAIL_ON_SEVERITIES


ACTION = Path(__file__).resolve().parents[1] / "action.yml"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(
    BASH is None or sys.platform == "win32", reason="needs a POSIX bash"
)

_EXPRESSION = re.compile(r"\$\{\{\s*(.+?)\s*\}\}")

# Records its arguments, creates the run directory it was told to, and exits.
_STUB = """#!/bin/bash
printf '%s\\0' "$@" > "$STUB_ARGS"
if [ -n "$STUB_RUN" ]; then
  mkdir -p "ai-raider_runs/$STUB_RUN"
  [ -n "$STUB_NO_SARIF" ] || echo '{}' > "ai-raider_runs/$STUB_RUN/findings.sarif"
fi
exit "$STUB_EXIT"
"""


class StepResult(NamedTuple):
    code: int
    outputs: dict[str, str]
    args: list[str]
    log: str


def _action() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    return loaded


def _step(name: str) -> dict[str, Any]:
    steps: list[dict[str, Any]] = _action()["runs"]["steps"]
    return next(step for step in steps if step["name"] == name)


def _resolve(value: str, context: dict[str, str]) -> str:
    return _EXPRESSION.sub(lambda match: context[match.group(1)], value)


def _run_scan_step(
    cwd: Path,
    *,
    exit_code: int,
    run: str = "new-run",
    write_sarif: bool = True,
    **inputs: str,
) -> StepResult:
    scratch = cwd.parent / f"{cwd.name}-harness"
    bin_dir = scratch / "bin"
    bin_dir.mkdir(parents=True)
    stub = bin_dir / "ai-raider"
    stub.write_text(_STUB, encoding="utf-8")
    stub.chmod(0o755)

    values = {name: str(spec.get("default", "")) for name, spec in _action()["inputs"].items()}
    values.update(target="./", model="openai/stub")
    values.update({name.replace("_", "-"): value for name, value in inputs.items()})
    context = {f"inputs.{name}": value for name, value in values.items()}

    step = _step("Run scan")
    script = scratch / "step.sh"
    script.write_text(_resolve(step["run"], context), encoding="utf-8")
    output = scratch / "output"
    output.touch()
    args = scratch / "args"

    assert BASH is not None
    completed = subprocess.run(  # noqa: S603
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        cwd=cwd,
        env={
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(output),
            "STUB_ARGS": str(args),
            "STUB_EXIT": str(exit_code),
            "STUB_RUN": run,
            "STUB_NO_SARIF": "" if write_sarif else "1",
            **{name: _resolve(value, context) for name, value in step["env"].items()},
        },
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    lines = output.read_text(encoding="utf-8").splitlines()
    return StepResult(
        code=completed.returncode,
        outputs=dict(line.split("=", 1) for line in lines),
        args=args.read_text(encoding="utf-8").split("\0")[:-1],
        log=completed.stdout + completed.stderr,
    )


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    path = tmp_path / "workspace"
    path.mkdir()
    return path


@pytest.mark.parametrize(
    ("exit_code", "fail_on_findings", "expected"),
    [
        (0, "true", 0),
        (0, "false", 0),
        (1, "true", 1),
        (1, "false", 1),
        (2, "true", 2),
        (2, "false", 0),
        # A crash or a missing binary is not "findings" either.
        (127, "false", 127),
        (137, "true", 137),
        # Anything but an exact "false" keeps the gate closed.
        (2, "", 2),
        (2, "flase", 2),
    ],
)
def test_exit_code_and_outputs(
    workspace: Path, exit_code: int, fail_on_findings: str, expected: int
) -> None:
    result = _run_scan_step(workspace, exit_code=exit_code, fail_on_findings=fail_on_findings)

    assert result.code == expected, result.log
    assert result.outputs == {
        "run_dir": "ai-raider_runs/new-run/",
        "sarif": "ai-raider_runs/new-run/findings.sarif",
    }


def test_inputs_reach_the_cli_as_single_arguments(workspace: Path) -> None:
    hostile = "./a b\"; touch pwned; echo '$(touch pwned)' `touch pwned` $HOME * | & \\"
    result = _run_scan_step(
        workspace,
        exit_code=0,
        target=hostile,
        scan_mode='quick"; touch pwned; "',
        max_budget="$(touch pwned)",
        fail_on_findings='" = "" ]; touch pwned; [ "',
    )

    assert result.code == 0, result.log
    assert result.args == [
        "-n",
        f"--target={hostile}",
        '--scan-mode=quick"; touch pwned; "',
        "--max-budget=$(touch pwned)",
    ]
    assert not (workspace / "pwned").exists()


@pytest.mark.parametrize("severity", ["high", '" ; touch pwned; "$(touch pwned)'])
def test_fail_on_reaches_the_cli_only_when_set(workspace: Path, severity: str) -> None:
    result = _run_scan_step(workspace, exit_code=0, fail_on=severity)

    assert result.code == 0, result.log
    assert result.args[-1] == f"--fail-on={severity}"
    assert not (workspace / "pwned").exists()


def test_empty_fail_on_is_not_passed(workspace: Path) -> None:
    result = _run_scan_step(workspace, exit_code=2, fail_on="")

    assert result.code == 2
    assert not [arg for arg in result.args if arg.startswith("--fail-on")]


def test_invalid_fail_on_fails_the_job(workspace: Path) -> None:
    # The argument parser rejects it with exit 2 before a run exists.
    result = _run_scan_step(
        workspace, exit_code=2, run="", fail_on="severe", fail_on_findings="false"
    )

    assert result.code == 1


def test_fail_on_values_match_the_cli() -> None:
    description = _action()["inputs"]["fail-on"]["description"]

    assert " | ".join(FAIL_ON_SEVERITIES) in description


def test_default_budget_is_enforced_by_the_cli(workspace: Path) -> None:
    result = _run_scan_step(workspace, exit_code=0)

    assert "--max-budget=10" in result.args
    # The CLI refuses a model it cannot price unless told otherwise.
    assert not [arg for arg in result.args if arg.startswith(("--allow-unpriced", "--model-price"))]


def test_price_inputs_reach_the_cli(workspace: Path) -> None:
    price = "a/b=1,2\nc/d=3,4"
    result = _run_scan_step(workspace, exit_code=0, model_price=price, allow_unpriced="true")

    assert f"--model-price={price}" in result.args
    assert "--allow-unpriced" in result.args


@pytest.mark.parametrize("value", ["", "True", "yes", "false"])
def test_only_an_exact_true_accepts_unknown_costs(workspace: Path, value: str) -> None:
    result = _run_scan_step(workspace, exit_code=0, allow_unpriced=value)

    assert "--allow-unpriced" not in result.args


def test_target_starting_with_a_dash_stays_a_value(workspace: Path) -> None:
    result = _run_scan_step(workspace, exit_code=0, target="--instruction=evil")

    assert "--target=--instruction=evil" in result.args


def test_older_run_is_not_reported_as_this_one(workspace: Path) -> None:
    old = workspace / "ai-raider_runs" / "old-run"
    old.mkdir(parents=True)
    (old / "findings.sarif").write_text("{}", encoding="utf-8")
    # Newer than anything this step creates, so sorting by time would pick it.
    os.utime(old, (4_000_000_000, 4_000_000_000))

    created = _run_scan_step(workspace, exit_code=2, fail_on_findings="false")

    assert created.code == 0, created.log
    assert created.outputs["run_dir"] == "ai-raider_runs/new-run/"
    assert created.outputs["sarif"] == "ai-raider_runs/new-run/findings.sarif"


def test_outputs_are_empty_when_only_an_older_run_exists(workspace: Path) -> None:
    old = workspace / "ai-raider_runs" / "old-run"
    old.mkdir(parents=True)
    (old / "findings.sarif").write_text("{}", encoding="utf-8")

    result = _run_scan_step(workspace, exit_code=1, run="")

    assert result.code == 1
    assert result.outputs == {"run_dir": "", "sarif": ""}


def test_run_without_sarif_reports_only_the_directory(workspace: Path) -> None:
    result = _run_scan_step(workspace, exit_code=1, write_sarif=False)

    assert result.code == 1
    assert result.outputs == {"run_dir": "ai-raider_runs/new-run/", "sarif": ""}


@pytest.mark.parametrize("fail_on_findings", ["true", "false"])
def test_usage_error_is_fatal_not_findings(workspace: Path, fail_on_findings: str) -> None:
    # argparse exits 2 on a bad option value, before any run directory exists.
    result = _run_scan_step(
        workspace, exit_code=2, run="", fail_on_findings=fail_on_findings, scan_mode="bogus"
    )

    assert result.code == 1
    assert result.outputs == {"run_dir": "", "sarif": ""}
    assert "::error::" in result.log


def test_no_script_interpolates_expressions() -> None:
    for step in _action()["runs"]["steps"]:
        assert "${{" not in step.get("run", ""), step["name"]


def test_every_input_is_wired_to_a_step() -> None:
    steps = str(_action()["runs"]["steps"])
    for name in _action()["inputs"]:
        assert f"inputs.{name} " in steps, name


def _workflow(name: str) -> dict[str, Any]:
    path = ACTION.parent / ".github" / "workflows" / name
    loaded: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded


def _steps() -> list[tuple[str, dict[str, Any]]]:
    """Every step of the action and of our workflows, with the name of its file."""
    names = sorted(path.name for path in (ACTION.parent / ".github" / "workflows").glob("*.yml"))
    jobs = [("action.yml", _action()["runs"])]
    jobs += [(name, job) for name in names for job in _workflow(name)["jobs"].values()]
    return [(name, step) for name, job in jobs for step in job.get("steps", [])]


def test_actions_we_run_are_pinned_to_a_commit() -> None:
    """A tag of a third party can be moved to other code that sees the caller's secrets."""
    used = [(name, step) for name, step in _steps() if step.get("uses", "./") != "./"]
    assert len(used) >= 12
    for name, step in used:
        action, _, ref = step["uses"].partition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", ref), (name, action)
        if action == "astral-sh/setup-uv":
            assert re.fullmatch(r"\d+\.\d+\.\d+", step["with"]["version"]), name
    for path in [ACTION, *(ACTION.parent / ".github" / "workflows").glob("*.yml")]:
        for line in path.read_text(encoding="utf-8").splitlines():
            if "uses:" in line and "@" in line:
                assert re.search(r"  # v\d+\.\d+\.\d+$", line), (path.name, line)


# --- installing the action ----------------------------------------------------------


def test_the_action_installs_only_what_its_own_lock_file_names(tmp_path: Path) -> None:
    caller, runner, bin_dir = (tmp_path / name for name in ("caller", "runner", "bin"))
    for directory in (caller, runner, bin_dir):
        directory.mkdir()
    log, github_path = tmp_path / "log", tmp_path / "path"
    stub = bin_dir / "uv"
    stub.write_text(
        '#!/bin/bash\necho "$PWD|$UV_NO_CONFIG|$UV_PROJECT_ENVIRONMENT|$*" >> "$STUB_LOG"\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    step = _step("Install AI-Raider")
    context = {"github.action_path": str(ACTION.parent), "inputs.python-version": "3.12"}
    assert BASH is not None
    subprocess.run(  # noqa: S603
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=caller,
        env={
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(runner),
            "GITHUB_PATH": str(github_path),
            "STUB_LOG": str(log),
            **{name: _resolve(value, context) for name, value in step["env"].items()},
        },
        timeout=60,
        check=True,
    )
    calls = [line.split("|") for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 2
    for cwd, no_config, venv, arguments in calls:
        assert (cwd, no_config) == (str(ACTION.parent), "1")
        assert venv.startswith(str(runner))
        assert arguments.startswith(f"sync --project {ACTION.parent} --frozen ")
        assert f"{venv}/bin" == github_path.read_text(encoding="utf-8").strip()
    # Nothing is built before the locked build backend is there, and never without it.
    assert calls[0][3].endswith("--no-install-project")
    assert calls[1][3].endswith("--no-build-isolation")


def test_the_lock_file_holds_a_hash_for_every_package() -> None:
    lock = tomllib.loads((ACTION.parent / "uv.lock").read_text(encoding="utf-8"))
    packages = {package["name"]: package for package in lock["package"]}
    ours = packages.pop("ai-raider-agent")
    build = {item["name"] for item in ours["dev-dependencies"]["build"]}
    project = tomllib.loads((ACTION.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert set(project["build-system"]["requires"]) <= build <= set(packages)
    for name, package in packages.items():
        files = [*package.get("wheels", []), *([package["sdist"]] if "sdist" in package else [])]
        assert files, name
        assert all(file["hash"].startswith("sha256:") for file in files), name


def test_the_self_test_installs_the_way_the_action_does() -> None:
    steps = _workflow("action-selftest.yml")["jobs"]["smoke"]["steps"]
    step = next(step for step in steps if step.get("name") == "Install the way the action does")
    action = _step("Install AI-Raider")
    assert step["run"] == action["run"]
    assert step["env"].keys() == action["env"].keys()


# --- the release build ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "ref", "code"),
    [
        ("tag", "v1.4.0", 0),
        ("tag", "v1.4", 1),
        ("tag", "v1.4.01", 1),
        ("tag", "1.4.0", 1),
        ("tag", "v1.5.0", 1),
        ("branch", "main", 0),
    ],
)
def test_a_release_build_stops_when_the_tag_is_not_the_version(
    tmp_path: Path, kind: str, ref: str, code: int
) -> None:
    steps = _workflow("build-release.yml")["jobs"]["build"]["steps"]
    # Nothing but the checkout comes before it.
    assert steps[0]["uses"].startswith("actions/checkout@")
    script = steps[1]["run"]
    assert steps[1]["shell"] == "bash"
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "1.4.0"\n[tool.x]\nversion = "9"\n', encoding="utf-8"
    )
    assert BASH is not None
    completed = subprocess.run(  # noqa: S603
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "GITHUB_REF_TYPE": kind, "GITHUB_REF_NAME": ref},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == code
    assert ("::error::" in completed.stdout) == bool(code)
