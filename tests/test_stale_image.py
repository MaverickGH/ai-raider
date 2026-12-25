"""A sandbox image built from other files than the checkout's is noticed, not replaced.

``docker`` is a script here: it keeps the labels of each "built" image in a file and
inherits them from the base image, as Docker does.
"""

from __future__ import annotations

import importlib
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from airaider.config.settings import RuntimeSettings
from airaider.runtime import images
from airaider.runtime.egress import DEFAULT_GATEWAY_IMAGE as GATEWAY


ROOT = Path(__file__).resolve().parents[1]
DEFAULT: str = RuntimeSettings.model_fields["image"].default
TOOLS = f"{DEFAULT}-tools"

environment: Any = importlib.import_module("airaider.interface.environment")

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX bash")

_DOCKER = r"""#!/bin/bash
# Labels of image X are lines KEY=VALUE in $STUB_IMAGES/X.
echo "$*" >> "$STUB_IMAGES/../docker.log"
if [ "$1 $2" = "image inspect" ]; then
  shift 2
  format=""
  if [ "$1" = "--format" ]; then format="$2"; shift 2; fi
  [ -f "$STUB_IMAGES/$1" ] || exit 1
  key="$(sed -n 's/.*Labels "\(.*\)"}}$/\1/p' <<<"$format")"
  [ -z "$key" ] || { grep "^$key=" "$STUB_IMAGES/$1" || echo; } | tail -1 | sed 's/^[^=]*=//'
  exit 0
fi
[ "$1" = build ] || exit 1
shift
labels=() base="" tag=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --label) labels+=("$2"); shift ;;
    --build-arg) case "$2" in BASE_IMAGE=*) base="${2#BASE_IMAGE=}" ;; esac; shift ;;
    -t) tag="$2"; shift ;;
    -f) shift ;;
  esac
  shift
done
{ [ -z "$base" ] || cat "$STUB_IMAGES/$base"; printf '%s\n' "${labels[@]}"; } > "$STUB_IMAGES/.new"
mv "$STUB_IMAGES/.new" "$STUB_IMAGES/$tag"
"""


class Checkout:
    """A copy of the build files, and the images "built" from them."""

    def __init__(self, tmp_path: Path) -> None:
        # The space and the quote have to survive in the printed command.
        self.root = tmp_path / "it's a repo"
        self.containers = self.root / "containers"
        shutil.copytree(ROOT / "containers", self.containers)
        proxy = self.root / "airaider/tools/proxy"
        proxy.mkdir(parents=True)
        shutil.copy(ROOT / "airaider/tools/proxy/caido_api.py", proxy)
        matching = self.root / "airaider/engagement"
        matching.mkdir(parents=True)
        shutil.copy(ROOT / "airaider/engagement/matching.py", matching)
        self.images = tmp_path / "images"
        self.images.mkdir()
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "docker").write_text(_DOCKER, encoding="utf-8")
        (bin_dir / "docker").chmod(0o755)
        self.env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "STUB_IMAGES": str(self.images)}
        self.log = tmp_path / "docker.log"

    def shell(self, command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            ["/bin/bash", "-c", command],
            env=self.env,
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def build(self, arguments: str = "", **env: str) -> None:
        prefix = "".join(f"{key}={shlex.quote(value)} " for key, value in env.items())
        result = self.shell(f"{prefix}./containers/build-sandbox.sh {arguments}")
        assert result.returncode == 0, result.stderr

    def check(self, image: str = DEFAULT) -> str | None:
        result = self.shell(f"./containers/check-image.sh {shlex.quote(image)}")
        assert result.stderr == ""
        assert result.returncode == (3 if result.stdout else 0)
        return result.stdout.strip() or None

    def change(self, name: str) -> None:
        with (self.root / name).open("a", encoding="utf-8") as file:
            file.write("\n# changed\n")


@pytest.fixture
def checkout(tmp_path: Path) -> Checkout:
    return Checkout(tmp_path)


# --- what is compared -------------------------------------------------------


def _sources(dockerfile: str) -> set[str]:
    """Files a Dockerfile takes from its build context."""
    text = (ROOT / "containers" / dockerfile).read_text(encoding="utf-8")
    found: set[str] = set()
    for line in re.findall(r"^COPY (.+)$", text, re.M):
        if "--from=" not in line:
            words = [word for word in line.split() if not word.startswith("--")]
            found.update(words[:-1])
    if "--mount=type=bind,source=tools" in text:
        found.update(f"tools/{name}" for name in re.findall(r"/req/(\S+\.(?:txt|sh))", text))
    return found


@pytest.mark.parametrize(
    ("name", "dockerfile", "context"),
    [
        ("sandbox", "Dockerfile.airaider", "containers/"),
        ("sandbox-full", "Dockerfile", ""),
        ("sandbox-tools", "Dockerfile.tools", "containers/"),
        ("egress-gateway", "egress-gateway/Dockerfile", ""),
    ],
)
def test_every_build_input_changes_the_hash(
    checkout: Checkout, name: str, dockerfile: str, context: str
) -> None:
    def digest() -> str:
        result = checkout.shell(f"./containers/input-hash.sh {name}")
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    seen = {digest()}
    assert re.fullmatch(r"[0-9a-f]{64}", next(iter(seen)))
    inputs = [f"containers/{dockerfile}", *(context + source for source in _sources(dockerfile))]
    for count, path in enumerate(inputs, start=2):
        checkout.change(path)
        seen.add(digest())
        assert len(seen) == count, f"{path} is not in input-hash.sh"

    checkout.change("containers/build-images.sh")
    assert digest() in seen


def test_an_unknown_name_has_no_hash(checkout: Checkout) -> None:
    for name in ("", "../x", "missing"):
        result = checkout.shell(f"./containers/input-hash.sh {shlex.quote(name)}")
        assert result.returncode != 0
        assert result.stdout == ""


# --- the check --------------------------------------------------------------


def test_a_fresh_image_is_current_until_its_files_change(checkout: Checkout) -> None:
    assert checkout.check() is None
    checkout.build()
    assert checkout.check() is None

    checkout.change("containers/Dockerfile")
    assert checkout.check() is None
    checkout.change("containers/Dockerfile.airaider")
    assert checkout.check() is not None


def test_an_image_without_a_label_counts_as_old(checkout: Checkout) -> None:
    (checkout.images / DEFAULT).write_text("org.example=1\n", encoding="utf-8")

    assert checkout.check() is not None


@pytest.mark.parametrize(
    ("arguments", "env", "image", "changed", "commands"),
    [
        ("", {}, DEFAULT, "Dockerfile.airaider", ["{script}"]),
        ("", {"TAG": "ai-raider-sandbox:mine"}, "ai-raider-sandbox:mine", "Dockerfile.airaider",
         ["TAG=ai-raider-sandbox:mine {script}"]),
        ("--full", {}, DEFAULT, "docker-entrypoint.sh", ["{script} --full"]),
        ("--tools", {}, TOOLS, "tools/azure.txt", ["{script} --tools"]),
        ("--tools", {}, TOOLS, "Dockerfile.airaider", ["{script}", "{script} --tools"]),
        ("--tools --build-arg WITH_GCLOUD=0 --build-arg 'X=a b'", {}, TOOLS, "Dockerfile.tools",
         [r"{script} --tools --build-arg WITH_GCLOUD=0 --build-arg X=a\ b"]),
        ("--tools", {"TAG": "ai-raider-sandbox:big"}, "ai-raider-sandbox:big", "Dockerfile.tools",
         ["TAG=ai-raider-sandbox:big {script} --tools"]),
    ],
)  # fmt: skip
def test_the_printed_command_rebuilds_the_same_image(
    checkout: Checkout,
    arguments: str,
    env: dict[str, str],
    image: str,
    changed: str,
    commands: list[str],
) -> None:
    checkout.build(arguments, **env)
    before = (checkout.images / image).read_text(encoding="utf-8")
    assert checkout.check(image) is None
    checkout.change(f"containers/{changed}")

    command = checkout.check(image)

    script = str(checkout.containers / "build-sandbox.sh")
    quoted = checkout.shell(f"printf %q {shlex.quote(script)}").stdout
    assert command == " && ".join(part.replace("{script}", quoted) for part in commands)
    assert checkout.shell(command).returncode == 0
    assert checkout.check(image) is None
    after = (checkout.images / image).read_text(encoding="utf-8")
    kept = "ai-raider.build.arguments="
    assert [line for line in before.splitlines() if line.startswith(kept)] == [
        line for line in after.splitlines() if line.startswith(kept)
    ][-1:]


def test_a_tools_image_on_an_unlabelled_base_needs_both_builds(checkout: Checkout) -> None:
    """The case of everyone who built the default image before it had a label."""
    (checkout.images / DEFAULT).write_text("", encoding="utf-8")
    checkout.build("--tools")

    command = checkout.check(TOOLS)

    assert command is not None
    assert command.count("build-sandbox.sh") == 2
    assert checkout.shell(command).returncode == 0
    assert checkout.check(TOOLS) is None


def test_the_operators_own_base_is_not_judged(checkout: Checkout) -> None:
    (checkout.images / "own:2").write_text("", encoding="utf-8")
    checkout.build("--tools", BASE_IMAGE="own:2")
    assert checkout.check("own:2-tools") is None

    checkout.change("containers/Dockerfile.airaider")
    assert checkout.check("own:2-tools") is None
    checkout.change("containers/Dockerfile.tools")
    command = checkout.check("own:2-tools")

    assert command is not None
    assert command.startswith("BASE_IMAGE=own:2 ")
    assert checkout.shell(command).returncode == 0
    assert checkout.check("own:2-tools") is None


# --- build-images.sh --------------------------------------------------------


def test_if_missing_warns_and_builds_nothing(checkout: Checkout) -> None:
    checkout.build()
    current = checkout.shell("./containers/build-images.sh --if-missing sandbox")
    assert (current.returncode, current.stderr) == (0, "")
    checkout.change("containers/Dockerfile.airaider")
    checkout.log.unlink()

    result = checkout.shell("./containers/build-images.sh --if-missing sandbox")

    assert result.returncode == 0
    assert "older than this checkout" in result.stderr
    assert result.stderr.splitlines()[-1].strip() == checkout.check()
    assert "build " not in checkout.log.read_text(encoding="utf-8")


def test_other_images_are_checked_once_their_script_sets_the_label(checkout: Checkout) -> None:
    folder = checkout.containers / "gateway"
    folder.mkdir()
    (folder / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    script = folder / "build.sh"
    head = '#!/usr/bin/env bash\ncd "$(dirname "$0")/../.."\nTAG="${TAG:-gate:1}"\n'
    run = "./containers/build-images.sh --if-missing gateway"

    script.write_text(head + 'docker build -t "$TAG" .\n', encoding="utf-8")
    assert checkout.shell(run).returncode == 0
    checkout.change("containers/gateway/Dockerfile")
    assert checkout.shell(run).stderr == ""

    script.write_text(
        head + 'docker build --label "ai-raider.build.gateway='
        '$(./containers/input-hash.sh gateway)" -t "$TAG" .\n',
        encoding="utf-8",
    )
    warned = checkout.shell(run)
    assert "WARNING: gate:1 is older" in warned.stderr
    assert checkout.shell(warned.stderr.splitlines()[-1]).returncode == 0
    assert checkout.shell(run).stderr == ""


@pytest.mark.parametrize("tag", [GATEWAY, "ai-raider-egress-gateway:mine"])
def test_the_gateway_is_labelled_and_noticed_when_old(checkout: Checkout, tag: str) -> None:
    build = "./containers/build-images.sh egress-gateway"
    if tag != GATEWAY:
        build = f"TAG={tag} ./containers/egress-gateway/build.sh"
    assert checkout.shell(build).returncode == 0
    check = f"./containers/check-image.sh {tag} egress-gateway"
    assert checkout.shell(check).returncode == 0

    checkout.change("airaider/engagement/matching.py")

    old = checkout.shell(check)
    assert old.returncode == 3
    assert checkout.shell(old.stdout).returncode == 0
    assert checkout.shell(check).returncode == 0


@pytest.mark.parametrize("dockerfile", ["Dockerfile.airaider", "egress-gateway/Dockerfile"])
def test_the_base_of_every_default_image_is_pinned(dockerfile: str) -> None:
    text = (ROOT / "containers" / dockerfile).read_text(encoding="utf-8")
    bases = re.findall(r"^FROM (\S+)", text, re.M)
    assert bases
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", base) for base in bases)


# --- the CLI ----------------------------------------------------------------


@pytest.fixture
def cli(checkout: Checkout, monkeypatch: pytest.MonkeyPatch) -> Checkout:
    for name, value in checkout.env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(images, "_containers", lambda: checkout.containers)
    monkeypatch.setattr(environment, "check_docker_connection", SimpleNamespace)
    monkeypatch.setattr(environment, "image_exists", lambda *_args: True)
    monkeypatch.setattr(
        environment,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(image=DEFAULT)),
    )
    return checkout


def test_a_scan_warns_with_the_whole_command_and_goes_on(
    cli: Checkout, capsys: pytest.CaptureFixture[str]
) -> None:
    cli.build()
    environment.pull_docker_image()
    assert capsys.readouterr().out == ""

    cli.change("containers/Dockerfile.airaider")
    environment.pull_docker_image()

    output = capsys.readouterr().out
    assert "older than this checkout" in " ".join(output.split())
    assert f"  {cli.check()}\n" in output


def test_only_a_scan_under_a_policy_warns_about_the_gateway(
    cli: Checkout, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cli.build()
    assert cli.shell("./containers/build-images.sh egress-gateway").returncode == 0
    cli.change("containers/egress-gateway/gateway.py")
    environment.pull_docker_image()
    assert capsys.readouterr().out == ""

    monkeypatch.setattr(environment, "get_active_policy", object)
    environment.pull_docker_image()

    output = " ".join(capsys.readouterr().out.split())
    assert f"egress gateway image {GATEWAY} is older than this checkout" in output
    assert "build-images.sh egress-gateway" in output


def test_a_check_that_cannot_run_says_nothing(
    cli: Checkout, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli.build()
    cli.change("containers/Dockerfile.airaider")
    assert images.rebuild_command_if_stale(DEFAULT) is not None
    assert images.rebuild_command_if_stale("ghcr.io/team/sandbox:1") is None

    def fails(*_args: Any, **_kwargs: Any) -> None:
        raise subprocess.TimeoutExpired("bash", 1)

    with monkeypatch.context() as patch:
        patch.setattr(images.subprocess, "run", fails)
        assert images.rebuild_command_if_stale(DEFAULT) is None
    with monkeypatch.context() as patch:
        patch.setattr(images.shutil, "which", lambda _name: None)
        assert images.rebuild_command_if_stale(DEFAULT) is None
    (cli.containers / "check-image.sh").unlink()
    assert images.rebuild_command_if_stale(DEFAULT) is None
