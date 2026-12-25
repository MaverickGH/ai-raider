"""Download the XBEN benchmarks at a pinned commit. They are never vendored."""

from __future__ import annotations

import shutil
import subprocess
from typing import TYPE_CHECKING

from benchmarks.harness.common import CACHE_DIR, BenchError, out
from benchmarks.harness.suite import SUITES_DIR, read_manifest, xben_checkout


if TYPE_CHECKING:
    from pathlib import Path


def _git(*args: str, cwd: Path) -> str:
    done = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise BenchError(f"git {args[0]} failed: {done.stderr.strip()[-500:]}")
    return done.stdout.strip()


def fetch_xben(url: str | None = None) -> Path:
    manifest = read_manifest(SUITES_DIR / "xben.yaml")
    pin = str(manifest["pin"])
    target = xben_checkout(pin)
    if target.is_dir():
        if _git("rev-parse", "HEAD", cwd=target) != pin or _git("status", "--short", cwd=target):
            raise BenchError(
                f"{target} is not a clean checkout of {pin}; delete it and fetch again"
            )
        out(f"already downloaded: {target}")
        return target
    partial = CACHE_DIR / f".partial-{pin[:12]}"
    shutil.rmtree(partial, ignore_errors=True)
    partial.mkdir(parents=True)
    _git("init", "-q", cwd=partial)
    # Fetching by commit hash makes git verify the content against the pin.
    _git("fetch", "-q", "--depth", "1", url or str(manifest["repository"]), pin, cwd=partial)
    _git("-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD", cwd=partial)
    if _git("rev-parse", "HEAD", cwd=partial) != pin:
        raise BenchError("the downloaded commit does not match the pin")
    licence = (partial / "LICENSE").read_text(encoding="utf-8")
    if "Apache License" not in licence:
        raise BenchError("the XBEN licence is no longer Apache-2.0; review it before use")
    partial.rename(target)
    out(f"downloaded XBEN {pin[:12]} (Apache-2.0, LICENSE and NOTICE kept) to {target}")
    return target
