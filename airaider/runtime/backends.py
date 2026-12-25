"""Sandbox backend registry — selected via AIRAIDER_RUNTIME_BACKEND (default: docker)."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from agents.sandbox.manifest import Manifest

    from airaider.engagement.policy import EngagementPolicy
    from airaider.runtime.egress import EgressStack


logger = logging.getLogger(__name__)


SandboxBackend = Callable[..., Awaitable[tuple[Any, Any]]]


async def _docker_backend(
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
    egress: EgressStack | None = None,
) -> tuple[Any, Any]:
    """Bring up a session backed by the local Docker daemon.

    Uses :class:`AiRaiderDockerSandboxClient` to inject NET_ADMIN /
    NET_RAW caps + ``host.docker.internal`` host-gateway. Imports
    ``docker`` lazily so deployments that target a non-Docker
    backend don't need the docker-py library installed.

    ``session.start()`` is what materializes the manifest into the running
    container — the SDK's ``client.create()`` only builds the inner session
    object without applying it. ``async with session:`` would call it too, but
    AiRaider manages session lifetime explicitly via ``client.delete()`` so we
    trigger ``start()`` ourselves.

    ``egress`` confines the sandbox to its engagement policy. The caller owns it and
    removes everything it labelled, including a sandbox that failed to start.
    """
    import docker
    from agents.sandbox.sandboxes.docker import DockerSandboxClientOptions

    from airaider.runtime.docker_client import AiRaiderDockerSandboxClient

    client = AiRaiderDockerSandboxClient(docker.from_env())
    client.airaider_bind_mounts = bind_mounts or []
    client.airaider_egress = egress
    options = DockerSandboxClientOptions(image=image, exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    await session.start()
    return client, session


_BACKENDS: dict[str, SandboxBackend] = {
    "docker": _docker_backend,
}

_BIND_MOUNT_BACKENDS: set[str] = {"docker"}


def create_egress(backend_name: str, policy: EngagementPolicy, *, relay_port: int) -> EgressStack:
    """Return the (not yet started) network enforcement for ``policy``, or raise.

    Only the built-in Docker backend has any. Every other backend is refused rather than
    run unconfined.
    """
    from airaider.runtime.egress import EgressError, EgressStack

    if _BACKENDS.get(backend_name) is not _docker_backend:
        raise EgressError(
            f"the {backend_name!r} runtime backend cannot enforce an engagement policy; "
            "use the docker backend"
        )
    import docker

    try:
        client = docker.from_env()
    except docker.errors.DockerException as exc:
        raise EgressError(f"Docker is not available: {exc}") from exc
    return EgressStack(policy, client=client, relay_port=relay_port)


def get_backend(name: str) -> SandboxBackend:
    """Return the backend factory for ``name`` or raise.

    Args:
        name: Backend identifier (e.g. ``"docker"``). Match is exact;
            no fallback. Unknown values raise so config typos surface
            immediately instead of silently picking a default.
    """
    backend = _BACKENDS.get(name)
    if backend is None:
        supported = ", ".join(sorted(_BACKENDS))
        raise ValueError(
            f"Unknown AIRAIDER_RUNTIME_BACKEND: {name!r} (supported: {supported})",
        )
    logger.debug("Selected sandbox backend: %s", name)
    return backend


def register_backend(
    name: str,
    backend: SandboxBackend,
    *,
    supports_bind_mounts: bool = False,
) -> None:
    """Register a custom backend under ``name``.

    Intended for downstream users who ship their own runtime — register
    before any ``session_manager.create_or_reuse`` call. Re-registering
    an existing name overwrites the prior entry. ``supports_bind_mounts``
    defaults to False: a remote runtime cannot see the caller's filesystem, so
    it is handed local sources as manifest entries to upload instead.
    """
    _BACKENDS[name] = backend
    if supports_bind_mounts:
        _BIND_MOUNT_BACKENDS.add(name)
    else:
        _BIND_MOUNT_BACKENDS.discard(name)
    logger.info("Registered sandbox backend: %s (bind mounts: %s)", name, supports_bind_mounts)


def backend_supports_bind_mounts(name: str) -> bool:
    return name in _BIND_MOUNT_BACKENDS


def supported_backends() -> list[str]:
    return sorted(_BACKENDS)
