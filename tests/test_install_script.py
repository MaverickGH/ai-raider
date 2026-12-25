from __future__ import annotations

import hashlib
import json
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

from airaider.config.settings import RuntimeSettings
from airaider.interface.update_check import INTEL_MAC_MESSAGE


RELEASE_VERSION = "9.9.9"
RELEASE_TARGET = "linux-arm64"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="scripts/install.sh is a POSIX shell installer",
)


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _create_release_archive(tmp_path: Path, target: str = RELEASE_TARGET) -> Path:
    binary_name = f"airaider-{RELEASE_VERSION}-{target}"
    binary_path = tmp_path / binary_name
    _write_executable(binary_path, f"#!/bin/sh\nprintf 'airaider {RELEASE_VERSION}\\n'\n")

    archive_path = tmp_path / f"{binary_name}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(binary_path, arcname=binary_name)
    return archive_path


def _create_mock_commands(tmp_path: Path, machine: str, system: str = "Linux") -> Path:
    mock_bin = tmp_path / "mock-bin"
    mock_bin.mkdir()
    _write_executable(
        mock_bin / "uname",
        f"""#!/bin/sh
case "$1" in
  -s) echo {system} ;;
  -m) echo {machine} ;;
  *) echo "unexpected uname argument: $*" >&2; exit 1 ;;
esac
""",
    )
    _write_executable(mock_bin / "docker", "#!/bin/sh\nexit 0\n")
    _write_executable(
        mock_bin / "curl",
        """#!/bin/sh
output=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    output="$2"
    shift 2
    continue
  fi
  url="$1"
  printf '%s\\n' "$1" >> "$AIRAIDER_TEST_CURL_LOG"
  shift
done
case "$url" in
  https://api.github.com/*)
    [ -f "$AIRAIDER_TEST_RELEASE" ] || exit 22
    cat "$AIRAIDER_TEST_RELEASE"
    exit ;;
esac
if [ ! -f "$AIRAIDER_TEST_ARCHIVE" ]; then
  echo "curl: (22) The requested URL returned error: 404" >&2
  exit 22
fi
cp "$AIRAIDER_TEST_ARCHIVE" "$output"
""",
    )
    return mock_bin


def _release_json(assets: dict[str, str | None], *, indent: int | None = 2) -> str:
    """The parts of GitHub's answer for a release that the installer could confuse."""
    return json.dumps(
        {
            "tag_name": f"v{RELEASE_VERSION}",
            "name": f"Release {RELEASE_VERSION}",
            "assets": [
                {
                    "url": "https://api.github.com/repos/MaverickGH/ai-raider/releases/assets/1",
                    "name": name,
                    "label": "",
                    "uploader": {"login": "bot", "type": "Bot"},
                    "size": 1,
                    "digest": digest,
                    "browser_download_url": f"https://github.com/download/{name}",
                }
                for name, digest in assets.items()
            ],
            "body": f'notes, "name": "x", "digest": "sha256:{"0" * 64}", {{"name": "y"}}',
        },
        indent=indent,
    )


def _create_installer_environment(
    tmp_path: Path,
    archive_path: Path,
    mock_bin: Path,
) -> tuple[dict[str, str], Path, Path]:
    """Build the installer environment explicitly.

    Every variable the installer reads is listed here, so no inherited value
    (`XDG_CONFIG_HOME`, `GITHUB_ACTIONS`, `TMPDIR`, ...) can send a write
    outside the sandbox or change the code path under test.
    """
    home_path = tmp_path / "home"
    home_path.mkdir()
    download_path = tmp_path / "downloads"
    download_path.mkdir()
    curl_log_path = tmp_path / "curl.log"
    release_path = tmp_path / "release.json"
    if archive_path.is_file():
        digest = "sha256:" + hashlib.sha256(archive_path.read_bytes()).hexdigest()
        release_path.write_text(_release_json({archive_path.name: digest}), encoding="utf-8")
    else:
        # What v1.0.1 looks like: archives, but under the name of another version.
        misnamed = f"airaider-1.0.0-{RELEASE_TARGET}.tar.gz"
        release_path.write_text(_release_json({misnamed: "sha256:" + "1" * 64}), encoding="utf-8")
    environment = {
        "HOME": str(home_path),
        "XDG_CONFIG_HOME": str(home_path / ".config"),
        "PATH": f"{mock_bin}:/usr/bin:/bin",
        "SHELL": "/bin/bash",
        "TMPDIR": str(download_path),
        "AIRAIDER_TEST_ARCHIVE": str(archive_path),
        "AIRAIDER_TEST_RELEASE": str(release_path),
        "AIRAIDER_TEST_CURL_LOG": str(curl_log_path),
        "VERSION": RELEASE_VERSION,
    }
    return environment, home_path, curl_log_path


def _run_installer(
    repository_root: Path,
    environment: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["/bin/bash", str(repository_root / "scripts/install.sh")],
        cwd=repository_root,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


def test_installer_downloads_and_runs_linux_arm64_release(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    environment, home_path, curl_log_path = _create_installer_environment(
        tmp_path,
        archive_path,
        mock_bin,
    )
    old_binary = home_path / ".airaider/bin/airaider"
    old_binary.parent.mkdir(parents=True)
    _write_executable(old_binary, "#!/bin/sh\n")

    result = _run_installer(repository_root, environment)

    assert result.returncode == 0, result.stderr
    assert not old_binary.exists()
    expected_filename = f"airaider-{RELEASE_VERSION}-{RELEASE_TARGET}.tar.gz"
    downloaded = curl_log_path.read_text(encoding="utf-8")
    assert (
        f"https://github.com/MaverickGH/ai-raider/releases/download/v{RELEASE_VERSION}/"
        f"{expected_filename}"
    ) in downloaded

    installed_binary = home_path / ".airaider/bin/ai-raider"
    installed_result = subprocess.run(  # noqa: S603
        [str(installed_binary), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert installed_result.stdout.strip() == f"airaider {RELEASE_VERSION}"


def test_installer_points_to_source_when_the_archive_is_missing(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    environment, home_path, _ = _create_installer_environment(
        tmp_path, tmp_path / "missing.tar.gz", mock_bin
    )
    installed = home_path / ".airaider/bin/airaider"
    installed.parent.mkdir(parents=True)
    _write_executable(installed, "#!/bin/sh\n")

    result = _run_installer(repository_root, environment)

    assert result.returncode == 1
    assert f"airaider-{RELEASE_VERSION}-{RELEASE_TARGET}.tar.gz" in result.stdout
    assert "git clone https://github.com/MaverickGH/ai-raider" in result.stdout
    assert "uv pip install -e ." in result.stdout
    # The release does have files, so say which instead of only "not found".
    assert f"airaider-1.0.0-{RELEASE_TARGET}.tar.gz" in result.stdout
    # A failed download leaves the installation that was there.
    assert installed.exists()
    assert not (home_path / ".airaider/bin/ai-raider").exists()


@pytest.mark.parametrize("indent", [2, None])
@pytest.mark.parametrize(
    ("digest", "message"),
    [
        ("sha256:" + "a" * 64, "Checksum mismatch"),
        (None, "no sha256 checksum"),
        ("md5:" + "a" * 32, "no sha256 checksum"),
        ("no answer", "checksums are unknown"),
    ],
)
def test_installer_stops_without_a_matching_checksum(
    tmp_path: Path, digest: str | None, message: str, indent: int | None
) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    environment, home_path, _ = _create_installer_environment(tmp_path, archive_path, mock_bin)
    release_path = tmp_path / "release.json"
    if digest == "no answer":
        release_path.unlink()
    else:
        other = "sha256:" + hashlib.sha256(archive_path.read_bytes()).hexdigest()
        release_path.write_text(
            # The right checksum on another file must not count.
            _release_json({"a.tar.gz": other, archive_path.name: digest, "z": other}, indent=indent)
        )
    installed = home_path / ".airaider/bin/airaider"
    installed.parent.mkdir(parents=True)
    _write_executable(installed, "#!/bin/sh\n")

    result = _run_installer(repository_root, environment)

    assert result.returncode == 1
    assert message in result.stdout
    assert installed.exists()
    assert not (home_path / ".airaider/bin/ai-raider").exists()
    assert not list((tmp_path / "downloads").iterdir())


def test_installer_downloads_over_https_only() -> None:
    script = (Path(__file__).resolve().parents[1] / "scripts/install.sh").read_text("utf-8")
    calls = [line for line in script.splitlines() if "curl " in line]
    assert len(calls) == 4
    assert [line for line in calls if "curl --proto '=https' " not in line] == []


def test_installer_points_to_source_when_there_is_no_release(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    _write_executable(mock_bin / "curl", "#!/bin/sh\nexit 6\n")
    environment, home_path, _ = _create_installer_environment(
        tmp_path, tmp_path / "missing.tar.gz", mock_bin
    )
    del environment["VERSION"]

    result = _run_installer(repository_root, environment)

    assert result.returncode == 1
    assert "Failed to fetch version information" in result.stdout
    assert "uv pip install -e ." in result.stdout
    assert not (home_path / ".airaider").exists()


def test_installer_rejects_unsupported_architecture(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="riscv64")
    environment, home_path, curl_log_path = _create_installer_environment(
        tmp_path,
        archive_path,
        mock_bin,
    )

    result = _run_installer(repository_root, environment)

    assert result.returncode != 0
    assert "Unsupported OS/Arch: linux/riscv64" in result.stdout
    assert not curl_log_path.exists()
    assert not (home_path / ".airaider").exists()


def test_installer_explains_that_intel_macs_have_no_package(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path, "macos-x86_64")
    mock_bin = _create_mock_commands(tmp_path, machine="x86_64", system="Darwin")
    # What sysctl does on an Intel Mac, where the name does not exist.
    _write_executable(mock_bin / "sysctl", "#!/bin/sh\necho 'unknown oid' >&2\nexit 1\n")
    environment, home_path, curl_log_path = _create_installer_environment(
        tmp_path, archive_path, mock_bin
    )

    result = _run_installer(repository_root, environment)

    assert result.returncode == 1
    for line in INTEL_MAC_MESSAGE:
        assert line in result.stdout
    assert "git clone https://github.com/MaverickGH/ai-raider" in result.stdout
    assert "Unsupported" not in result.stdout
    assert not curl_log_path.exists()
    assert not (home_path / ".airaider").exists()


def test_installer_gets_the_arm64_package_under_rosetta(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path, "macos-arm64")
    mock_bin = _create_mock_commands(tmp_path, machine="x86_64", system="Darwin")
    _write_executable(
        mock_bin / "sysctl", '#!/bin/sh\n[ "$*" = "-n sysctl.proc_translated" ] && echo 1\n'
    )
    environment, home_path, curl_log_path = _create_installer_environment(
        tmp_path, archive_path, mock_bin
    )

    result = _run_installer(repository_root, environment)

    assert result.returncode == 0, result.stdout + result.stderr
    assert archive_path.name in curl_log_path.read_text(encoding="utf-8")
    assert (home_path / ".airaider/bin/ai-raider").exists()


def _has_rosetta() -> bool:
    if sys.platform != "darwin":
        return False
    answer = subprocess.run(
        ["/usr/bin/arch", "-x86_64", "/usr/sbin/sysctl", "-n", "sysctl.proc_translated"],
        capture_output=True,
        text=True,
        check=False,
    )
    return answer.stdout.strip() == "1"


@pytest.mark.skipif(not _has_rosetta(), reason="needs Rosetta on Apple Silicon")
def test_installer_recognises_real_rosetta_without_sbin_in_path(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path, "macos-arm64")
    mock_bin = _create_mock_commands(tmp_path, machine="x86_64", system="Darwin")
    # The real uname, so that only Rosetta decides.
    (mock_bin / "uname").unlink()
    environment, _, curl_log_path = _create_installer_environment(tmp_path, archive_path, mock_bin)
    assert "/usr/sbin" not in environment["PATH"]

    result = subprocess.run(  # noqa: S603
        ["/usr/bin/arch", "-x86_64", "/bin/bash", str(repository_root / "scripts/install.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert archive_path.name in curl_log_path.read_text(encoding="utf-8")


def test_the_release_builds_what_the_installer_accepts() -> None:
    repository_root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load(
        (repository_root / ".github/workflows/build-release.yml").read_text("utf-8")
    )
    built = {
        entry["target"] for entry in workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
    }
    script = (repository_root / "scripts/install.sh").read_text("utf-8")
    accepted = next(line for line in script.splitlines() if line.startswith("  linux-x86_64|"))

    assert set(accepted.strip().rstrip(")").split("|")) == built
    assert built == {"linux-x86_64", "linux-arm64", "macos-arm64", "windows-x86_64"}


@pytest.mark.parametrize(
    "own_image",
    [
        None,
        "registry.example.com/team/sandbox:7",
        "ghcr.io/library/ai-raider-sandbox:1",
        "localhost:5000/ai-raider-sandbox:1",
        "someone/ai-raider-sandbox",
    ],
)
def test_installer_gets_the_image_the_program_uses(tmp_path: Path, own_image: str | None) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    docker_log = tmp_path / "docker.log"
    _write_executable(
        mock_bin / "docker",
        f'#!/bin/sh\necho "$*" >> "{docker_log}"\n[ "$1 $2" != "image inspect" ]\n',
    )
    environment, _, _ = _create_installer_environment(tmp_path, archive_path, mock_bin)
    if own_image:
        environment["AIRAIDER_IMAGE"] = own_image

    result = _run_installer(repository_root, environment)

    assert result.returncode == 0, result.stderr
    default = RuntimeSettings.model_fields["image"].default
    commands = docker_log.read_text(encoding="utf-8").splitlines()
    assert commands[-1] == (
        f"pull {own_image}"
        if own_image
        else f"build -f Dockerfile.airaider -t {default} "
        f"https://github.com/MaverickGH/ai-raider.git#v{RELEASE_VERSION}:containers"
    )


@pytest.mark.parametrize("docker_runs", [True, False])
@pytest.mark.parametrize(
    "image",
    [
        "ai-raider-sandbox",
        "ai-raider-sandbox:mine",
        "ai-raider-sandbox:0.1.0-tools",
        "library/ai-raider-sandbox:1",
        "docker.io/ai-raider-sandbox:0.1.0",
        "docker.io/library/ai-raider-sandbox:0.1.0-tools",
        "docker.io:443/library/ai-raider-sandbox",
        "Docker.IO/library/ai-raider-sandbox:1",
        "index.docker.io/library/ai-raider-sandbox:1",
        "registry-1.docker.io/library/ai-raider-sandbox:1",
        "registry.hub.docker.com/library/ai-raider-sandbox:1",
        f"ai-raider-sandbox@sha256:{'0' * 64}",
    ],
)
def test_installer_never_pulls_a_name_that_is_built_locally(
    tmp_path: Path, image: str, docker_runs: bool
) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    docker_log = tmp_path / "docker.log"
    answer = '[ "$1 $2" != "image inspect" ]' if docker_runs else "exit 1"
    _write_executable(mock_bin / "docker", f'#!/bin/sh\necho "$*" >> "{docker_log}"\n{answer}\n')
    environment, _, _ = _create_installer_environment(tmp_path, archive_path, mock_bin)
    environment["AIRAIDER_IMAGE"] = image

    result = _run_installer(repository_root, environment)

    assert result.returncode == 0, result.stderr
    assert "pull" not in docker_log.read_text(encoding="utf-8")
    assert "docker pull" not in result.stdout
    tools = " --tools" if image.endswith("-tools") else ""
    assert (
        f"git clone --branch v{RELEASE_VERSION} https://github.com/MaverickGH/ai-raider && "
        f"TAG={image} ./ai-raider/containers/build-sandbox.sh{tools}\n"
    ) in result.stdout
    assert "To get started" in result.stdout


@pytest.mark.parametrize("docker_runs", [True, False])
def test_installer_labels_the_image_like_the_build_script(
    tmp_path: Path, docker_runs: bool
) -> None:
    """A checkout of the release then sees that the image is current."""
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    raw = f"https://raw.githubusercontent.com/MaverickGH/ai-raider/v{RELEASE_VERSION}/containers/"
    curl = (mock_bin / "curl").read_text(encoding="utf-8")
    _write_executable(
        mock_bin / "curl",
        curl.replace(
            "if [ ! -f ",
            f"""case "$(tail -1 "$AIRAIDER_TEST_CURL_LOG")" in
  {raw}*) cp "{repository_root}/containers/${{output##*/}}" "$output"; exit ;;
esac
if [ ! -f """,
            1,
        ),
    )
    docker_log = tmp_path / "docker.log"
    answer = '[ "$1 $2" != "image inspect" ]' if docker_runs else "exit 1"
    _write_executable(
        mock_bin / "docker", f'#!/bin/sh\necho "docker $*" >> "{docker_log}"\n{answer}\n'
    )
    environment, _, _ = _create_installer_environment(tmp_path, archive_path, mock_bin)

    result = _run_installer(repository_root, environment)

    assert result.returncode == 0, result.stderr
    digest = subprocess.run(  # noqa: S603
        ["/bin/bash", str(repository_root / "containers/input-hash.sh"), "sandbox"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    command = f"docker build -f Dockerfile.airaider --label ai-raider.build.sandbox={digest} -t "
    # Without a running Docker the command is printed for later.
    output = docker_log.read_text(encoding="utf-8") if docker_runs else result.stdout
    assert command in output
    assert not list((tmp_path / "downloads").iterdir())


def test_installer_finishes_without_docker_running(tmp_path: Path) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    archive_path = _create_release_archive(tmp_path)
    mock_bin = _create_mock_commands(tmp_path, machine="aarch64")
    _write_executable(mock_bin / "docker", "#!/bin/sh\nexit 1\n")
    environment, _, _ = _create_installer_environment(tmp_path, archive_path, mock_bin)

    result = _run_installer(repository_root, environment)

    assert result.returncode == 0, result.stderr
    assert "docker build -f Dockerfile.airaider" in result.stdout
    assert "To get started" in result.stdout
