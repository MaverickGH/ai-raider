"""``containers/tools/install-env.sh`` runs only code whose hash is in a lock file.

The real script with the real uv, on packages made here; nothing is downloaded.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
UV = shutil.which("uv")

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or UV is None or shutil.which("bash") is None,
    reason="needs bash and uv",
)

# A build backend that leaves a mark when it runs.
_BACKEND = """
import pathlib, zipfile
def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    pathlib.Path({mark!r}).write_text("ran")
    name = "demo-1.0-py3-none-any.whl"
    with zipfile.ZipFile(pathlib.Path(wheel_directory) / name, "w") as wheel:
        wheel.writestr("demo.py", "")
        for file, text in {files!r}.items():
            wheel.writestr("demo-1.0.dist-info/" + file, text)
    return name
"""


def _dist_info(name: str) -> dict[str, str]:
    return {
        "METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n",
        "WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        "RECORD": "",
    }


def _wheel(folder: Path, name: str, module: str) -> str:
    path = folder / f"{name}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr(f"{name}.py", module)
        for file, text in _dist_info(name).items():
            wheel.writestr(f"{name}-1.0.dist-info/{file}", text)
    return f"{name}==1.0 --hash=sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}\n"


def _source(folder: Path, build_tool: str) -> str:
    path = folder / "demo-1.0.tar.gz"
    project = (
        f'[build-system]\nrequires = ["{build_tool}"]\nbuild-backend = "{build_tool}"\n'
        '[project]\nname = "demo"\nversion = "1.0"\n'
    ).encode()
    with tarfile.open(path, "w:gz") as archive:
        info = tarfile.TarInfo("demo-1.0/pyproject.toml")
        info.size = len(project)
        archive.addfile(info, io.BytesIO(project))
    return f"demo==1.0 --hash=sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}\n"


class Tools:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.index = tmp_path / "index"
        for name in ("index", "opt", "tmp", "bin", "shim"):
            (tmp_path / name).mkdir()
        self.mark = tmp_path / "backend-ran"
        self.build_lock = tmp_path / "build.txt"
        self.lock = tmp_path / "demo.txt"
        backend = _BACKEND.format(mark=str(self.mark), files=_dist_info("demo"))
        self.build_lock.write_text(_wheel(self.index, "lockedtool", backend))
        _wheel(self.index, "othertool", backend)
        # Python itself would be downloaded; use the one that runs the tests.
        shim = tmp_path / "shim/uv"
        shim.write_text(
            f'#!/bin/bash\nif [ "$1" = venv ]; then\n'
            f'  exec "{UV}" venv --quiet --python "{sys.executable}" "${{@: -1}}"\nfi\n'
            f'exec "{UV}" "$@"\n'
        )
        shim.chmod(0o755)
        script = (ROOT / "containers/tools/install-env.sh").read_text(encoding="utf-8")
        places = {"/opt/tools": "opt", "/usr/local/bin": "bin", "/tmp/": "tmp/"}  # noqa: S108
        # In one pass: on Linux tmp_path itself starts with /tmp/.
        script = re.sub("|".join(places), lambda m: f"{tmp_path}/{places[m[0]]}", script)
        self.script = tmp_path / "install-env.sh"
        self.script.write_text(script, encoding="utf-8")

    def install(self, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            ["bash", str(self.script), "demo", str(self.lock)],  # noqa: S607
            env={
                "PATH": f"{self.root / 'shim'}:{os.environ['PATH']}",
                "HOME": str(self.root),
                "TOOLS_PYTHON": "3",
                "COMPILE": "0",
                "UV_NO_INDEX": "1",
                "UV_FIND_LINKS": str(self.index),
                "UV_PYTHON_DOWNLOADS": "never",
                "BUILD_LOCK": str(self.build_lock),
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def installed(self) -> set[str]:
        found = (self.root / "opt/demo").glob("lib/python*/site-packages/*.dist-info")
        return {path.name.split("-")[0] for path in found}


@pytest.fixture
def tools(tmp_path: Path) -> Tools:
    return Tools(tmp_path)


def test_a_build_tool_without_a_locked_hash_never_runs(tools: Tools) -> None:
    tools.lock.write_text(_source(tools.index, "othertool"))
    result = tools.install(SOURCE_BUILDS="demo")
    assert result.returncode != 0
    assert "othertool" in result.stderr
    assert not tools.mark.exists()
    assert "demo" not in tools.installed()


def test_a_changed_build_tool_is_refused(tools: Tools) -> None:
    tools.lock.write_text(_source(tools.index, "lockedtool"))
    tools.build_lock.write_text("lockedtool==1.0 --hash=sha256:" + "0" * 64 + "\n")
    assert tools.install(SOURCE_BUILDS="demo").returncode != 0
    assert not tools.mark.exists()


def test_a_named_source_build_works_and_leaves_no_build_tool_behind(tools: Tools) -> None:
    tools.lock.write_text(_source(tools.index, "lockedtool"))
    result = tools.install(SOURCE_BUILDS="demo")
    assert result.returncode == 0, result.stderr
    assert tools.mark.exists()
    assert tools.installed() == {"demo"}


def test_a_new_package_without_a_wheel_stops_the_build(tools: Tools) -> None:
    tools.lock.write_text(_source(tools.index, "lockedtool"))
    result = tools.install(SOURCE_BUILDS="other")
    assert result.returncode != 0
    assert "demo" in result.stderr
    assert not tools.mark.exists()


def test_wheels_need_no_exception(tools: Tools) -> None:
    tools.lock.write_text(_wheel(tools.index, "demo", ""))
    result = tools.install()
    assert result.returncode == 0, result.stderr
    assert tools.installed() == {"demo"}


def test_every_named_source_build_is_in_its_lock_file() -> None:
    dockerfile = (ROOT / "containers/Dockerfile.tools").read_text(encoding="utf-8")
    dockerfile = dockerfile.replace("\\\n", " ")
    calls = re.findall(r'SOURCE_BUILDS="([^"]+)"([^;]*)install-env\.sh (\S+)', dockerfile)
    assert {name for _, _, name in calls} == {"netexec", "prowler"}
    for packages, middle, name in calls:
        assert "BUILD_LOCK=/req/build.txt" in middle
        lock = (ROOT / f"containers/tools/{name}.txt").read_text(encoding="utf-8")
        # Every package from a plain archive address has no wheel at all.
        archives = set(re.findall(r"^(\S+) @ ", lock, re.MULTILINE))
        assert archives <= set(packages.split())
        for package in packages.split():
            assert re.search(rf"^{re.escape(package)}(==| @ )", lock, re.MULTILINE), package
