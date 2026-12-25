"""Images that are built on this machine because no registry has them."""

from __future__ import annotations

import logging
import shlex
import shutil
import subprocess  # nosec B404 - runs a script of this checkout
from pathlib import Path

from airaider.config.settings import RuntimeSettings


# Repository of each such image, and the script under containers/ that builds it.
_BUILD_SCRIPTS = {"ai-raider-sandbox": "build-sandbox.sh"}
# The same for images that are not a sandbox, with their name for check-image.sh.
_OTHER_IMAGES = {"ai-raider-egress-gateway": "egress-gateway"}
# Ending of the tag of the variant that ``build-sandbox.sh --tools`` builds.
_TOOLS_SUFFIX = "-tools"
_CHECK_TIMEOUT_S = 20
# Exit code of check-image.sh for an image that should be rebuilt.
_STALE = 3
_SOURCE_URL = "https://github.com/MaverickGH/ai-raider"


logger = logging.getLogger(__name__)


class ImageNotBuiltError(RuntimeError):
    """A locally built image is missing; the message names the command that builds it."""

    def __init__(self, image: str) -> None:
        super().__init__(
            f"The sandbox image {image} is not on this machine. It is not published in a "
            f"registry; build it once with:\n  {build_command(image)}\n"
            "To use another image, set AIRAIDER_IMAGE."
        )
        self.image = image


def _containers() -> Path:
    return Path(__file__).resolve().parents[2] / "containers"


def _repository(image: str) -> str:
    name = image.split("@", 1)[0]
    head, _, tail = name.rpartition("/")
    return f"{head}/{tail.split(':', 1)[0]}" if head else tail.split(":", 1)[0]


def is_built_locally(image: str) -> bool:
    """Whether ``image`` has to be built here, so asking a registry for it is no use.

    A pull would send the name to Docker Hub, where anyone could publish an image
    under it.
    """
    return _repository(image) in _BUILD_SCRIPTS


def build_command(image: str) -> str:
    """The shell command that builds ``image``."""
    script = _BUILD_SCRIPTS[_repository(image)]
    path = _containers() / script
    if path.is_file():
        command = shlex.quote(str(path))
    else:
        # A packaged binary has no build files next to it.
        command = f"git clone {_SOURCE_URL} && ./ai-raider/containers/{script}"
    default = RuntimeSettings.model_fields["image"].default
    if image.endswith(_TOOLS_SUFFIX):
        command += " --tools"
        default += _TOOLS_SUFFIX
    if image == default:
        return command
    before, separator, last = command.rpartition(" && ")
    return f"{before}{separator}TAG={shlex.quote(image)} {last}"


def rebuild_command_if_stale(image: str) -> str | None:
    """The command that rebuilds ``image``, if it was built from older files than this checkout.

    ``None`` when it is current, or when nothing can tell: another image, a packaged
    install without build files, no bash or docker command. A failed check must not
    stop a scan.
    """
    script = _containers() / "check-image.sh"
    bash = shutil.which("bash")
    name = "sandbox" if is_built_locally(image) else _OTHER_IMAGES.get(_repository(image))
    if bash is None or name is None or not script.is_file():
        return None
    try:
        result = subprocess.run(  # noqa: S603  # nosec B603
            [bash, str(script), image, name],
            capture_output=True,
            text=True,
            timeout=_CHECK_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.debug("Could not check the age of %s", image, exc_info=True)
        return None
    if result.returncode != _STALE:
        logger.debug("Image check of %s: %s %s", image, result.returncode, result.stderr)
        return None
    return result.stdout.strip() or None
