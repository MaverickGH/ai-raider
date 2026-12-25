"""Images that are built on this machine because no registry has them."""

from __future__ import annotations

import logging
import shlex
import shutil
import subprocess  # nosec B404 - runs a script of this checkout
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from docker.errors import ContainerError, ImageNotFound

from airaider.config.settings import RuntimeSettings


if TYPE_CHECKING:
    from docker import DockerClient


class _LocalImage(NamedTuple):
    name: str  # for build-images.sh and check-image.sh
    title: str
    script: str  # under containers/
    variable: str  # the setting that names another image


# Every image that has to be built here, by repository.
_LOCAL_IMAGES = {
    "ai-raider-sandbox": _LocalImage(
        "sandbox", "sandbox image", "build-sandbox.sh", "AIRAIDER_IMAGE"
    ),
    "ai-raider-egress-gateway": _LocalImage(
        "egress-gateway",
        "egress gateway image",
        "egress-gateway/build.sh",
        "AIRAIDER_EGRESS_GATEWAY_IMAGE",
    ),
}
# Hosts that all mean Docker Hub, where a name without a host is looked up.
_DOCKER_HUB = {
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "registry.hub.docker.com",
}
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
        local = _LOCAL_IMAGES[_repository(image)]
        super().__init__(
            f"The {local.title} {image} is not on this machine. It is not published in a "
            f"registry; build it once with:\n  {build_command(image)}\n"
            f"To use another image, set {local.variable}."
        )
        self.image = image


def _containers() -> Path:
    return Path(__file__).resolve().parents[2] / "containers"


def _repository(image: str) -> str:
    """The name of ``image`` without tag and digest, as short as Docker allows.

    ``docker.io/library/x:1`` and ``x`` are the same repository. ``is_built_locally`` in
    scripts/install.sh follows the same rules.
    """
    name = image.split("@", 1)[0].lower()
    host, separator, rest = name.partition("/")
    if separator and host.removesuffix(":443") in _DOCKER_HUB:
        name = rest
    head, _, tail = name.removeprefix("library/").rpartition("/")
    return f"{head}/{tail.split(':', 1)[0]}" if head else tail.split(":", 1)[0]


def is_built_locally(image: str) -> bool:
    """Whether ``image`` has to be built here, so asking a registry for it is no use.

    A pull would send the name to Docker Hub, where anyone could publish an image
    under it.
    """
    return _repository(image) in _LOCAL_IMAGES


def run_without_pull(client: DockerClient, image: str, **options: Any) -> bytes:
    """Run a container of ``image`` to its end, remove it and return its output.

    ``client.containers.run`` pulls an image that is missing, and a check before it does
    not help when the image goes away in between. ``containers.create``, which takes the
    same ``options``, never pulls: call it directly for a container that keeps running.

    Raises ``ImageNotBuiltError`` or docker's ``ImageNotFound`` for a missing image, and
    docker's ``ContainerError`` for an exit code other than 0.
    """
    try:
        container = client.containers.create(image, **options)
    except ImageNotFound:
        if is_built_locally(image):
            raise ImageNotBuiltError(image) from None
        raise
    try:
        container.start()
        status = container.wait()["StatusCode"]
        output = b""
        # Docker refuses to read the log of a container that keeps none.
        if container.attrs["HostConfig"]["LogConfig"]["Type"] != "none":
            output = container.logs(stdout=status == 0, stderr=status != 0)
        if status != 0:
            raise ContainerError(container, status, options.get("command"), image, output)
        return output
    finally:
        container.remove(force=True, v=True)


def build_command(image: str) -> str:
    """The shell command that builds ``image``."""
    local = _LOCAL_IMAGES[_repository(image)]
    script = local.script
    path = _containers() / script
    if path.is_file():
        command = shlex.quote(str(path))
    else:
        # A packaged binary has no build files next to it.
        command = f"git clone {_SOURCE_URL} && ./ai-raider/containers/{script}"
    if local.name == "egress-gateway":
        # The gateway's module imports this one.
        from airaider.runtime.egress import DEFAULT_GATEWAY_IMAGE  # noqa: PLC0415

        default = DEFAULT_GATEWAY_IMAGE
    else:
        default = RuntimeSettings.model_fields["image"].default
    if local.name == "sandbox" and image.endswith(_TOOLS_SUFFIX):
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
    local = _LOCAL_IMAGES.get(_repository(image))
    if bash is None or local is None or not script.is_file():
        return None
    try:
        result = subprocess.run(  # noqa: S603  # nosec B603
            [bash, str(script), image, local.name],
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
