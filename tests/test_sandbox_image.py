"""Every way to install AI-Raider must end with the image the program looks for."""

from __future__ import annotations

import importlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml
from docker.errors import APIError, ContainerError, ImageNotFound

from airaider.config.settings import RuntimeSettings
from airaider.runtime import images
from airaider.runtime.docker_client import AiRaiderDockerSandboxClient
from airaider.runtime.egress import DEFAULT_GATEWAY_IMAGE
from airaider.runtime.images import (
    ImageNotBuiltError,
    build_command,
    is_built_locally,
    run_without_pull,
)


ROOT = Path(__file__).resolve().parents[1]
DEFAULT: str = RuntimeSettings.model_fields["image"].default

environment: Any = importlib.import_module("airaider.interface.environment")

needs_bash = pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX bash")


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_scripts_docs_and_defaults_name_the_same_image() -> None:
    files = [
        "containers/build-sandbox.sh",
        "scripts/install.sh",
        "docs/advanced/configuration.mdx",
        "env.example",
        "README.md",
        "README.ru.md",
    ]
    for name in files:
        assert set(re.findall(r"ai-raider-sandbox:\d[\w.-]*", _read(name))) == {DEFAULT}, name


def test_only_the_build_file_uses_the_upstream_image() -> None:
    tracked = subprocess.run(
        ["git", "grep", "-l", "usestrix/strix-sandbox", "--", ".", ":!tests"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if tracked.returncode not in (0, 1):
        pytest.skip("not a git checkout")
    # network.mdx tells which registry the build contacts.
    assert set(tracked.stdout.split()) <= {
        "containers/Dockerfile.airaider",
        "docs/advanced/network.mdx",
    }


def test_the_base_image_is_pinned_by_digest() -> None:
    assert re.search(
        r"^FROM \S+:[\w.]+@sha256:[0-9a-f]{64}$", _read("containers/Dockerfile.airaider"), re.M
    )


# --- the build scripts ------------------------------------------------------

_DOCKER = """#!/bin/bash
if [ "$1 $2" = "image inspect" ]; then
  case " $STUB_PRESENT " in *" $3 "*) exit 0 ;; esac
  exit 1
fi
# test_stale_image.py is about the labels.
words=()
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--label" ]; then shift; else words+=("$1"); fi
  shift
done
echo "${words[*]}" >> "$STUB_LOG"
"""


GATEWAY_BUILD = f"build -f containers/egress-gateway/Dockerfile -t {DEFAULT_GATEWAY_IMAGE} ."


def _containers(tmp_path: Path) -> Path:
    """The build scripts next to a second image, as another feature would add one."""
    containers = tmp_path / "repo" / "containers"
    shutil.copytree(ROOT / "containers", containers)
    matching = tmp_path / "repo/airaider/engagement"
    matching.mkdir(parents=True)
    shutil.copy(ROOT / "airaider/engagement/matching.py", matching)
    extra = containers / "extra-gateway"
    extra.mkdir()
    (extra / "build.sh").write_text(
        '#!/usr/bin/env bash\nTAG="${TAG:-ai-raider-extra:3}"\ndocker build -t "$TAG" .\n',
        encoding="utf-8",
    )
    return containers


def _run(
    script: Path, *args: str, tmp_path: Path, present: str = "", **env: str
) -> tuple[int, list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker = bin_dir / "docker"
    docker.write_text(_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker.log"
    log.write_text("", encoding="utf-8")
    result = subprocess.run(  # noqa: S603
        ["/bin/bash", str(script), *args],
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "STUB_LOG": str(log),
            "STUB_PRESENT": present,
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, log.read_text(encoding="utf-8").splitlines()


@needs_bash
def test_build_images_builds_every_image_it_finds(tmp_path: Path) -> None:
    script = _containers(tmp_path) / "build-images.sh"

    # A tag meant for one image must not end up on all of them.
    code, commands = _run(script, tmp_path=tmp_path, TAG="mine:1")

    assert code == 0
    assert commands == [
        f"build -f containers/Dockerfile.airaider -t {DEFAULT} containers/",
        GATEWAY_BUILD,
        "build -t ai-raider-extra:3 .",
    ]


@needs_bash
def test_build_images_can_skip_and_select(tmp_path: Path) -> None:
    script = _containers(tmp_path) / "build-images.sh"

    assert _run(script, "--if-missing", tmp_path=tmp_path, present=DEFAULT) == (
        0,
        [GATEWAY_BUILD, "build -t ai-raider-extra:3 ."],
    )
    assert _run(script, "--if-missing", "sandbox", tmp_path=tmp_path, present=DEFAULT) == (0, [])
    assert _run(script, "extra-gateway", tmp_path=tmp_path)[1] == ["build -t ai-raider-extra:3 ."]
    assert _run(script, "nonsense", tmp_path=tmp_path) == (2, [])


@needs_bash
def test_the_scripts_of_this_repository_name_their_images(tmp_path: Path) -> None:
    code, commands = _run(ROOT / "containers/build-images.sh", tmp_path=tmp_path)

    assert code == 0
    assert any(f"-t {DEFAULT} " in command for command in commands)


@needs_bash
def test_an_unknown_build_option_builds_nothing(tmp_path: Path) -> None:
    script = _containers(tmp_path) / "build-sandbox.sh"

    assert _run(script, "--ful", tmp_path=tmp_path) == (2, [])


_TOOLS = "build -f containers/Dockerfile.tools --build-arg BASE_IMAGE="


@needs_bash
def test_the_tools_variant_is_a_second_image_on_the_default_one(tmp_path: Path) -> None:
    script = _containers(tmp_path) / "build-sandbox.sh"
    base = f"build -f containers/Dockerfile.airaider -t {DEFAULT} containers/"
    tools = f"{_TOOLS}{DEFAULT} -t {DEFAULT}-tools containers/"

    assert _run(script, "--tools", tmp_path=tmp_path, present=DEFAULT) == (0, [tools])
    assert _run(script, "--tools", tmp_path=tmp_path) == (0, [base, tools])


@needs_bash
def test_the_tools_variant_takes_a_tag_a_base_and_build_arguments(tmp_path: Path) -> None:
    script = _containers(tmp_path) / "build-sandbox.sh"

    # The tag names the variant, not the default image built on the way.
    assert _run(script, "--tools", tmp_path=tmp_path, TAG="mine:1")[1] == [
        f"build -f containers/Dockerfile.airaider -t {DEFAULT} containers/",
        f"{_TOOLS}{DEFAULT} -t mine:1 containers/",
    ]
    assert _run(
        script, "--tools", "--build-arg", "WITH_GCLOUD=0", tmp_path=tmp_path, BASE_IMAGE="own:2"
    ) == (0, [f"{_TOOLS}own:2 --build-arg WITH_GCLOUD=0 -t own:2-tools containers/"])


def test_the_tools_variant_downloads_only_checked_files() -> None:
    dockerfile = _read("containers/Dockerfile.tools")

    downloads = re.findall(r'curl -fsSL "https://', dockerfile)
    assert downloads
    assert len(downloads) == len(re.findall(r"\| sha256sum -c -", dockerfile))
    for lock in (ROOT / "containers/tools").glob("*.txt"):
        requirements = re.split(r"\n(?=\S)", lock.read_text(encoding="utf-8").strip())
        assert requirements, lock.name
        for requirement in requirements:
            assert "--hash=sha256:" in requirement, (lock.name, requirement[:80])


def test_every_lock_file_has_its_source_and_is_installed() -> None:
    dockerfile = _read("containers/Dockerfile.tools")
    folder = ROOT / "containers/tools"

    locks = {path.stem for path in folder.glob("*.txt")}
    assert locks == {path.stem for path in folder.glob("*.in")}
    # The tools that build the packages without a wheel.
    assert "BUILD_LOCK=/req/build.txt" in dockerfile
    assert locks - {"build"} == set(re.findall(r"install-env\.sh (\S+) /req/\1\.txt", dockerfile))


@needs_bash
def test_prowler_answers_for_its_version_without_starting(tmp_path: Path) -> None:
    for name in ("python", "prowler"):
        (tmp_path / name).write_text(f'#!/bin/sh\necho {name} "$@"\n', encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    wrapper = _read("containers/tools/prowler.sh")
    assert "/opt/tools/prowler/bin" in wrapper
    script = tmp_path / "wrapper.sh"
    script.write_text(wrapper.replace("/opt/tools/prowler/bin", str(tmp_path)), encoding="utf-8")

    def run(*arguments: str) -> str:
        return subprocess.run(  # noqa: S603
            ["/bin/sh", str(script), *arguments], capture_output=True, text=True, check=True
        ).stdout.strip()

    assert run("--version").startswith("python -c ")
    assert run("-v").startswith("python -c ")
    assert run() == "prowler"
    assert run("aws", "--version") == "prowler aws --version"
    assert run("aws", "--check", "a b") == "prowler aws --check a b"


def test_the_azure_cli_finds_a_version_check_that_is_never_due(tmp_path: Path) -> None:
    packages = tmp_path / "packages"
    for name in ("azure_cli", "azure_cli_core", "azure_cli_telemetry"):
        info = packages / f"{name}-1.2.3.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(f"Name: {name}\nVersion: 1.2.3\n", encoding="utf-8")

    subprocess.run(  # noqa: S603
        [sys.executable, str(ROOT / "containers/tools/az-version-check.py")],
        env={**os.environ, "HOME": str(tmp_path), "PYTHONPATH": str(packages)},
        check=True,
    )

    state = json.loads((tmp_path / ".azure/versionCheck.json").read_text(encoding="utf-8"))
    local = {"local": "1.2.3"}
    assert state["versions"] == {"azure-cli": local, "core": local, "telemetry": local}
    # The format that the CLI parses.
    for key in ("update_time", "check_time"):
        due = datetime.strptime(state[key], "%Y-%m-%d %H:%M:%S.%f")  # noqa: DTZ007
        assert due.year > 2900
    assert "AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no" in _read("containers/Dockerfile.tools")


def test_the_kali_image_installs_no_floating_versions() -> None:
    dockerfile = _read("containers/Dockerfile")

    assert re.findall(r"\S+@latest", dockerfile) == []
    assert "releases/latest" not in dockerfile
    assert re.findall(r"\| (?:env \S+ )?(?:ba)?sh\b", dockerfile) == []
    for command in re.findall(r"pipx install (\S+)", dockerfile):
        assert "==" in command


# --- the action -------------------------------------------------------------


@needs_bash
@pytest.mark.parametrize("own_image", ["", "registry.example.com/team/sandbox:7"])
def test_the_action_builds_the_default_image_before_it_scans(
    tmp_path: Path, own_image: str
) -> None:
    steps = yaml.safe_load(_read("action.yml"))["runs"]["steps"]
    names = [step["name"] for step in steps]
    assert names.index("Build the sandbox image") < names.index("Run scan")
    step = steps[names.index("Build the sandbox image")]
    script = tmp_path / "step.sh"
    script.write_text(step["run"], encoding="utf-8")

    code, commands = _run(
        script,
        tmp_path=tmp_path,
        ACTION_PATH=str(_containers(tmp_path).parent),
        **({"AIRAIDER_IMAGE": own_image} if own_image else {}),
    )

    assert code == 0
    built = [f"build -f containers/Dockerfile.airaider -t {DEFAULT} containers/"]
    assert commands == ([] if own_image else built)


# --- a missing image --------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "local"),
    [
        (DEFAULT, True),
        ("ai-raider-sandbox", True),
        ("ai-raider-sandbox:mine", True),
        (f"{DEFAULT}-tools", True),
        ("library/ai-raider-sandbox:1", True),
        ("docker.io/ai-raider-sandbox", True),
        ("docker.io/library/ai-raider-sandbox", True),
        ("docker.io:443/library/ai-raider-sandbox:1", True),
        ("Docker.IO/library/ai-raider-sandbox:1", True),
        ("index.docker.io/library/ai-raider-sandbox:1", True),
        ("registry-1.docker.io/library/ai-raider-sandbox:1", True),
        ("registry.hub.docker.com/library/ai-raider-sandbox:1", True),
        (f"docker.io/library/ai-raider-sandbox:1@sha256:{'0' * 64}", True),
        ("docker.io/someone/ai-raider-sandbox:1", False),
        ("ghcr.io/library/ai-raider-sandbox:1", False),
        ("ai-raider-sandbox.example.com/sandbox:1", False),
        ("ghcr.io/someone/ai-raider-sandbox:1", False),
        ("localhost:5000/ai-raider-sandbox:1", False),
        ("kalilinux/kali-rolling:latest", False),
    ],
)
def test_which_images_are_built_locally(image: str, local: bool) -> None:
    assert is_built_locally(image) is local


def test_every_image_our_scripts_build_counts_as_local() -> None:
    scripts = [
        path
        for path in [*ROOT.glob("containers/build-*.sh"), *ROOT.glob("containers/*/build.sh")]
        if path.name != "build-images.sh"
    ]
    assert scripts
    for script in scripts:
        name = re.search(r'^TAG="\$\{TAG:-(.*)\}"$', script.read_text("utf-8"), re.MULTILINE)
        assert name, script
        assert is_built_locally(name[1]), f"{script} builds {name[1]}, which could be pulled"


def test_the_build_command_names_the_script_and_a_custom_tag() -> None:
    script = str(ROOT / "containers/build-sandbox.sh")

    assert build_command(DEFAULT) == script
    assert build_command("ai-raider-sandbox:mine") == f"TAG=ai-raider-sandbox:mine {script}"
    assert build_command(f"docker.io/library/{DEFAULT}") == (
        f"TAG=docker.io/library/{DEFAULT} {script}"
    )
    assert build_command(f"{DEFAULT}-tools") == f"{script} --tools"
    assert build_command("ai-raider-sandbox:my-tools") == (
        f"TAG=ai-raider-sandbox:my-tools {script} --tools"
    )


def test_a_packaged_install_is_sent_to_the_repository(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(images, "__file__", str(tmp_path / "airaider/runtime/images.py"))

    assert build_command("ai-raider-sandbox:mine") == (
        "git clone https://github.com/MaverickGH/ai-raider && "
        "TAG=ai-raider-sandbox:mine ./ai-raider/containers/build-sandbox.sh"
    )


def test_a_missing_default_image_stops_the_scan_without_a_pull(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def pull(*_args: Any, **_kwargs: Any) -> None:
        pytest.fail("asked a registry for a local image")

    monkeypatch.setattr(
        environment,
        "check_docker_connection",
        lambda: SimpleNamespace(api=SimpleNamespace(pull=pull)),
    )
    monkeypatch.setattr(environment, "image_exists", lambda *_args: False)
    monkeypatch.setattr(
        environment,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(image=DEFAULT)),
    )

    with pytest.raises(SystemExit) as caught:
        environment.pull_docker_image()

    assert caught.value.code == 1
    output = capsys.readouterr().out
    assert "SANDBOX IMAGE NOT BUILT" in output
    # The panel wraps the path at any character.
    assert "build-sandbox.sh" in "".join(output.replace("│", "").split())


@pytest.mark.parametrize("image", [DEFAULT, f"docker.io/library/{DEFAULT}"])
async def test_the_sandbox_client_does_not_pull_a_local_image(
    monkeypatch: pytest.MonkeyPatch, image: str
) -> None:
    client = AiRaiderDockerSandboxClient.__new__(AiRaiderDockerSandboxClient)
    monkeypatch.setattr(client, "image_exists", lambda _image: False)

    with pytest.raises(ImageNotBuiltError, match=r"build-sandbox\.sh"):
        await client._create_container(image)


# --- a container that must not cause a pull ---------------------------------


def _docker_client(status: int = 0, log_driver: str = "json-file") -> MagicMock:
    client = MagicMock()
    container = client.containers.create.return_value
    container.wait.return_value = {"StatusCode": status}
    container.attrs = {"HostConfig": {"LogConfig": {"Type": log_driver}}}
    container.logs.side_effect = lambda *, stdout, stderr: b"out" * stdout + b"err" * stderr
    return client


def test_a_container_runs_to_its_end_and_is_removed() -> None:
    client = _docker_client()

    output = run_without_pull(client, DEFAULT, command=["true"], cap_drop=["ALL"])

    assert output == b"out"
    client.containers.create.assert_called_once_with(DEFAULT, command=["true"], cap_drop=["ALL"])
    container = client.containers.create.return_value
    container.start.assert_called_once_with()
    container.remove.assert_called_once_with(force=True, v=True)
    client.containers.run.assert_not_called()


def test_a_failed_container_is_reported_and_removed() -> None:
    client = _docker_client(status=3)

    with pytest.raises(ContainerError, match="err") as caught:
        run_without_pull(client, DEFAULT, command=["false"])

    assert caught.value.exit_status == 3
    client.containers.create.return_value.remove.assert_called_once_with(force=True, v=True)


def test_a_container_without_a_log_still_succeeds() -> None:
    client = _docker_client(log_driver="none")
    client.containers.create.return_value.logs.side_effect = APIError("no log")

    assert run_without_pull(client, DEFAULT) == b""


def test_a_container_that_does_not_start_is_removed() -> None:
    client = _docker_client()
    client.containers.create.return_value.start.side_effect = APIError("no")

    with pytest.raises(APIError):
        run_without_pull(client, DEFAULT)

    client.containers.create.return_value.remove.assert_called_once_with(force=True, v=True)


@pytest.mark.parametrize(
    ("image", "error"),
    [(DEFAULT, ImageNotBuiltError), ("registry.example.com/own:1", ImageNotFound)],
)
def test_a_missing_image_is_an_error_and_not_a_pull(image: str, error: type[Exception]) -> None:
    client = _docker_client()
    client.containers.create.side_effect = ImageNotFound("gone")

    with pytest.raises(error):
        run_without_pull(client, image)

    client.containers.run.assert_not_called()
    client.images.pull.assert_not_called()


def test_no_code_uses_the_docker_call_that_pulls() -> None:
    callers = [
        str(path.relative_to(ROOT))
        for path in (ROOT / "airaider").rglob("*.py")
        if re.search(r"\bcontainers\.run\(", path.read_text("utf-8"))
    ]
    assert callers == [], "use run_without_pull"
