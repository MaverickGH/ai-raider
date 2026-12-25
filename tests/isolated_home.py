"""Give the test suite a home directory of its own.

Several modules work out paths below ``~/.ai-raider`` when they are imported, and a normal
start of the program saves its settings there. A test must neither read the developer's
real settings, which hold an API key, nor write to them. ``conftest.py`` imports this module
before anything from the package.

An audit hook makes every attempt to touch the real directory fail, also in code that
computed the path in another way.
"""

from __future__ import annotations

import atexit
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path


REAL_CONFIG = str(Path.home() / ".ai-raider")
HOME = Path(tempfile.mkdtemp(prefix="ai-raider-test-home-"))
atexit.register(shutil.rmtree, HOME, ignore_errors=True)

# Settings and CI markers of the developer's shell would change what the tests see.
_FOREIGN = re.compile(
    r"(?:AIRAIDER|LLM|DEDUPE|GITHUB|GITLAB|CI|BUILDKITE|BITBUCKET|CIRCLE|TRAVIS|SYSTEM|CHANGE)_.*"
    r"|.*_API_KEY|CI|TF_BUILD|JENKINS_URL|BUILDKITE|CIRCLECI|TRAVIS"
)
_KEPT = {"AIRAIDER_DOCKER_TESTS", "AIRAIDER_DOCKER_TEST_SANDBOX_IMAGE"} | {
    "AIRAIDER_DOCKER_TEST_GATEWAY_BASE"
}

_EVENTS = {
    *("open", "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.chmod", "os.link"),
    *("os.symlink", "os.truncate", "os.utime", "os.listdir", "os.scandir", "shutil.rmtree"),
}


class RealConfigTouchedError(BaseException):
    """Not an ``Exception``, so that no handler in the product can hide it."""


def _guard(event: str, args: tuple[object, ...]) -> None:
    if event not in _EVENTS:
        return
    for value in args[:2]:
        if isinstance(value, bytes):
            value = os.fsdecode(value)  # noqa: PLW2901
        if isinstance(value, str | os.PathLike):
            path = os.fspath(value)
            if path == REAL_CONFIG or str(path).startswith(REAL_CONFIG + os.sep):
                raise RealConfigTouchedError(f"a test touched {path} ({event})")


for _name in [name for name in os.environ if _FOREIGN.fullmatch(name) and name not in _KEPT]:
    del os.environ[_name]
if _image := os.environ.get("AIRAIDER_DOCKER_TEST_SANDBOX_IMAGE"):
    # Otherwise the live tests that start a whole scan would use the default image.
    os.environ["AIRAIDER_IMAGE"] = _image
os.environ["HOME"] = os.environ["USERPROFILE"] = str(HOME)
sys.addaudithook(_guard)
