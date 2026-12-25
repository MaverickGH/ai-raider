"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import io
import logging
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import Environment, Manifest

from airaider.audit import AuditLogError
from airaider.audit.calls import record_gateway_events
from airaider.config import load_settings
from airaider.core.paths import run_dir_for, runs_base_dir
from airaider.core.run_files import pin_runs_dir
from airaider.engagement import get_active_policy
from airaider.runtime.backends import backend_supports_bind_mounts, create_egress, get_backend
from airaider.runtime.caido_bootstrap import bootstrap_caido, start_proxy_fallback
from airaider.runtime.caido_handle import CaidoBootstrapHandle


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from agents.sandbox.session import BaseSandboxSession

    from airaider.runtime.egress import EgressStack
    from airaider.runtime.status import StatusSink


logger = logging.getLogger(__name__)


# In-container Caido sidecar port (matches the image's caido-cli bind).
_CONTAINER_CAIDO_PORT = 48080

# The egress gateway's event log, kept in the run directory.
EGRESS_LOG_NAME = "egress-gateway.jsonl"


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"

# Read-only for the sandbox when they exist: git, coding agents and the next scan act on them.
PROTECTED_METADATA_NAMES = (".git", ".agents", ".codex", ".ai-raider")

# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".airaider-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644
_HAND_BACK_TIMEOUT = 60

# Scanners in the sandbox must not report usage of the scanned project to their vendors.
_SCANNER_PRIVACY_ENV = {
    "DO_NOT_TRACK": "1",
    "SEMGREP_SEND_METRICS": "off",
    "TRIVY_DISABLE_TELEMETRY": "true",
}


def _host_identity_env() -> dict[str, str]:
    # Read the platform through a local so it is not narrowed to whichever OS is
    # type-checking: comparing sys.platform directly makes one of these branches
    # statically dead, and which one flips between Linux and macOS.
    platform_name: str = sys.platform
    if platform_name != "linux":
        return {}
    # Bind-mount ownership only needs mapping on Linux, where the container uid
    # must match the host's.
    return {"AIRAIDER_HOST_UID": str(os.getuid()), "AIRAIDER_HOST_GID": str(os.getgid())}


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bind_mounts: list[dict[str, Any]] = []
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        resolved = Path(host_path).expanduser().resolve()
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": False})
        if src.get("protect_metadata"):
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def _runs_dir_in(tree: Path) -> str | None:
    """Where the runs directory lies in *tree*, or ``None``. Creates the directory if so.

    Compares directories by identity: a case-insensitive disk has many names for one.
    """
    runs = runs_base_dir().resolve()
    for parent in runs.parents:
        if parent.exists() and parent.samefile(tree):
            # If it were missing, the sandbox could create it and links in it.
            pin_runs_dir()
            return runs.relative_to(parent).as_posix()
    return None


def _is_in_runs_dir(tree: Path) -> bool:
    runs = runs_base_dir()
    return any(
        place.exists() and runs.exists() and place.samefile(runs) for place in (tree, *tree.parents)
    )


def _empty_dir() -> Path:
    directory = Path(tempfile.mkdtemp(prefix="ai-raider-empty-"))
    # Scanners in the sandbox run as another user and should not stumble over it.
    directory.chmod(0o555)
    atexit.register(shutil.rmtree, directory, ignore_errors=True)
    return directory


def hide_runs_dir(bind_mounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Put an empty read-only mount over the runs directory wherever a mount shows it.

    The host writes reports and its own state there, and reads them again. Neither the
    agents nor the code they run may reach them. A target that lies in the runs directory,
    such as an earlier run, is mounted read-only instead.
    """
    mounts: list[dict[str, Any]] = []
    empty: Path | None = None
    for mount in bind_mounts:
        source = Path(mount["source"])
        if _is_in_runs_dir(source):
            mounts.append({**mount, "read_only": True})
            continue
        mounts.append(mount)
        if relative := _runs_dir_in(source):
            empty = empty or _empty_dir()
            target = f"{mount['target']}/{relative}"
            mounts.append({"source": str(empty), "target": target, "read_only": True})
    return mounts


async def _remove_uploaded_runs(session: BaseSandboxSession, sources: list[dict[str, Any]]) -> None:
    """For backends that upload the sources: delete the copy of the runs directory."""
    for source in sources:
        if not source.get("workspace_subdir") or not source.get("source_path"):
            continue
        relative = _runs_dir_in(Path(source["source_path"]).expanduser().resolve())
        if relative is None:
            continue
        target = f"{_WORKSPACE_ROOT}/{source['workspace_subdir']}/{relative}"
        result = await session.exec(
            "rm", "-rf", "--", target, timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S
        )
        if not result.ok():
            raise RuntimeError(f"removing {target} from the sandbox failed")


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        entries[ws_subdir] = LocalDir(src=Path(host_path).expanduser().resolve())
    return entries


def _extra_file_rel_path(workspace_path: str) -> str | None:
    """Validate an extra-file target path and return it relative to /workspace.

    Only absolute paths under the workspace root are accepted; anything else
    (including ``..`` traversal segments) is rejected so callers cannot place
    orchestrator-provided content outside the sandbox workspace.
    """
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    # Control characters would let a path break out of the single line it is
    # rendered on in the agent task, so the path is rejected rather than escaped.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    """Workspace-relative roots the local sources occupy (e.g. ``["repo"]``)."""
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    """True when an extra-file path would land on or inside a source tree.

    An exact match would replace the whole source tree with one file (a
    manifest ``entries`` key collision); a path nested under a source root
    would race the source upload; a path that is an ancestor of a source root
    would shadow the directory the source materializes into.
    """
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack extra files into one tar archive rooted at ``/workspace``.

    Each item is ``{"workspace_path": "/workspace/<rel>", "content": bytes|str}``
    and becomes a regular-file member at ``<rel>``. Extracting the archive as
    the sandbox user (see ``stage_extra_files``) leaves every file owned by
    that user, so the agent can edit it and create siblings. Invalid items —
    including paths that collide with a ``local_sources`` tree or with an
    earlier extra file — are skipped with a warning. Returns ``None`` when no
    valid file remains.
    """
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | None = None,
    status_sink: StatusSink | None = None,
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    backend_name = load_settings().runtime.backend
    egress: EgressStack | None = None
    policy = get_active_policy()
    if policy is not None:
        egress = create_egress(backend_name, policy, relay_port=_CONTAINER_CAIDO_PORT)
        report("Confining the sandbox network to the engagement scope")
    try:
        if egress is not None:
            await asyncio.to_thread(egress.start)
        bundle = await _bring_up(
            scan_id,
            backend_name=backend_name,
            image=image,
            local_sources=local_sources,
            extra_files=extra_files,
            egress=egress,
            report=report,
        )
    except BaseException:
        if egress is not None:
            late = _DISCARD_TASKS.get(scan_id)
            if late is None:
                await _close_egress(egress, scan_id)
            else:
                # The sandbox is still being created. Remove the stack after it, or the
                # container would be left behind on a network that no longer exists.
                closing = asyncio.create_task(_close_egress_after(late, egress, scan_id))
                _CLOSING_TASKS.add(closing)
                closing.add_done_callback(_CLOSING_TASKS.discard)
        raise
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


async def _bring_up(
    scan_id: str,
    *,
    backend_name: str,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | None,
    egress: EgressStack | None,
    report: Callable[[str], None],
) -> dict[str, Any]:
    backend = get_backend(backend_name)

    if backend_supports_bind_mounts(backend_name):
        bind_mounts = hide_runs_dir(build_bind_mounts(local_sources))
        entries: dict[str | Path, BaseEntry] = {}
    else:
        bind_mounts = []
        entries = build_manifest_entries(local_sources)
    extra_file_archive = (
        build_extra_file_archive(extra_files, local_sources) if extra_files else None
    )

    # Caido runs as an in-container sidecar; HTTP(S) traffic from any
    # process started via ``session.exec`` (the SDK's Shell tool, etc.)
    # picks up these env vars automatically. ``NO_PROXY`` keeps the
    # agent-browser CDP daemon's localhost traffic from looping back
    # through Caido.
    container_caido_url = f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"
    manifest = Manifest(
        entries=entries,
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                **({} if egress else {"HOST_GATEWAY": "host.docker.internal"}),
                **_SCANNER_PRIVACY_ENV,
                **_host_identity_env(),
                "http_proxy": container_caido_url,
                "https_proxy": container_caido_url,
                "ALL_PROXY": container_caido_url,
                "NO_PROXY": "localhost,127.0.0.1",
            },
        ),
    )

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s)",
        scan_id,
        backend_name,
        image,
    )
    report("Starting sandbox container")
    client, session = await _create_or_discard(
        scan_id,
        backend(
            image=image,
            manifest=manifest,
            exposed_ports=(_CONTAINER_CAIDO_PORT,),
            bind_mounts=bind_mounts,
            # Only passed when set, so custom backends keep their signature.
            **({"egress": egress} if egress else {}),
        ),
    )

    if entries:
        try:
            await _remove_uploaded_runs(session, local_sources)
        except BaseException:
            await _discard_session(client, session)
            raise

    if bind_mounts:
        try:
            await _check_copies(session, local_sources)
        except BaseException:
            await _discard_session(client, session)
            raise

    if extra_file_archive is not None:
        report("Placing workspace files")
        try:
            await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise

    report("Setting up the proxy")
    caido_endpoint = await session.resolve_exposed_port(_CONTAINER_CAIDO_PORT)
    scheme = "https" if caido_endpoint.tls else "http"
    host_caido_url = f"{scheme}://{caido_endpoint.host}:{caido_endpoint.port}"
    logger.debug("Caido host endpoint resolved: %s", host_caido_url)

    # The Caido login + project setup polls the guest for a couple of seconds
    # and nothing needs the client before the first proxy tool call, so it
    # runs concurrently with the rest of scan start; consumers resolve the
    # handle at first use (see CaidoBootstrapHandle).
    caido_client = CaidoBootstrapHandle(
        asyncio.create_task(
            _bootstrap_or_fall_back(
                session,
                host_url=host_caido_url,
                container_url=container_caido_url,
            ),
            name=f"caido-bootstrap-{scan_id}",
        )
    )

    return {
        "client": client,
        "session": session,
        "caido_client": caido_client,
        "egress": egress,
        "owned_copies": await _owners_of_copies(session, local_sources),
    }


async def _bootstrap_or_fall_back(session: Any, *, host_url: str, container_url: str) -> Any:
    """Connect to Caido, or keep the sandbox's network working without it.

    The failure is raised either way, so the proxy tools report that they are unavailable.
    """
    try:
        return await bootstrap_caido(session, host_url=host_url, container_url=container_url)
    except Exception:
        await _start_pass_through(session)
        raise


async def _start_pass_through(session: Any) -> None:
    try:
        started = await start_proxy_fallback(session, port=_CONTAINER_CAIDO_PORT)
    except Exception:
        logger.exception("Pass-through proxy raised after the Caido bootstrap failed")
        return
    if started:
        logger.warning("Caido bootstrap failed; sandbox traffic now uses a pass-through proxy")
    else:
        logger.error("Caido bootstrap failed and the pass-through proxy did not start")


# Sandboxes whose bring-up was cancelled while the backend was still creating them.
_DISCARD_TASKS: dict[str, asyncio.Task[None]] = {}
_CLOSING_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(scan_id: str, create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    """Await ``create``; if cancelled meanwhile, delete the sandbox once it exists."""
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        discard = asyncio.create_task(_discard_when_created(pending))
        _DISCARD_TASKS[scan_id] = discard
        discard.add_done_callback(lambda _: _DISCARD_TASKS.pop(scan_id, None))
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _close_egress_after(
    discard: asyncio.Task[None], egress: EgressStack, scan_id: str
) -> None:
    await asyncio.wait({discard})
    await _close_egress(egress, scan_id)


async def _close_egress(egress: EgressStack, scan_id: str) -> None:
    """Remove the scan's network enforcement and keep its log with the run."""
    try:
        run_dir = run_dir_for(scan_id)
        log_path = run_dir / EGRESS_LOG_NAME if run_dir.is_dir() else None
        await asyncio.to_thread(egress.close, log_path)
    except Exception:
        logger.exception("Removing the egress gateway for scan %s failed", scan_id)
    # A log that fails here is reported when the run closes it.
    with contextlib.suppress(AuditLogError):
        record_gateway_events(egress.final_events)


async def _check_copies(session: BaseSandboxSession, sources: list[dict[str, Any]]) -> None:
    """Stop when the sandbox sees an empty directory in place of a disposable copy.

    Docker creates a missing mount source silently. That happens when the daemon has another
    file system than this process, and an empty target would look like a clean one.
    """
    for source in sources:
        if not source.get("original_path") or not source.get("workspace_subdir"):
            continue
        if not any(Path(source["source_path"]).iterdir()):
            continue
        target = f"{_WORKSPACE_ROOT}/{source['workspace_subdir']}"
        result = await session.exec("ls", "-A", "--", target, timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S)
        if result.ok() and not result.stdout.strip():
            raise RuntimeError(
                f"the sandbox does not see the copy of {source['original_path']}: Docker cannot "
                f"reach {source['source_path']}. Set TMPDIR to a directory it can reach, or use "
                "--live-checkout"
            )


async def _owners_of_copies(
    session: BaseSandboxSession, sources: list[dict[str, Any]]
) -> dict[str, str]:
    """Each disposable copy in the sandbox and its ``uid:gid`` there, before agents are at work.

    Only on Linux: elsewhere all files in a mount belong to the user of the host anyway.
    """
    platform_name: str = sys.platform
    if platform_name != "linux":
        return {}
    owners = {}
    for source in sources:
        if not source.get("original_path") or not source.get("workspace_subdir"):
            continue
        target = f"{_WORKSPACE_ROOT}/{source['workspace_subdir']}"
        try:
            result = await session.exec("stat", "-c", "%u:%g", target, timeout=_HAND_BACK_TIMEOUT)
        except Exception:  # noqa: BLE001
            logger.warning("the owner of %s is not known", target, exc_info=True)
            continue
        owner = result.stdout.decode("utf-8", errors="replace").strip()
        if result.ok() and re.fullmatch(r"\d+:\d+", owner):
            owners[target] = owner
    return owners


async def _hand_back_copies(session: BaseSandboxSession, owners: dict[str, str]) -> None:
    """Give files that agents made as root to the user, who could not read or delete them."""
    for target, owner in owners.items():
        uid = owner.split(":")[0]
        try:
            await session.exec(
                *("find", target, "!", "-uid", uid, "-exec", "chown", "-h", owner, "{}", "+"),
                shell=False,
                user="root",
                timeout=_HAND_BACK_TIMEOUT,
            )
        except Exception:  # noqa: BLE001
            # The user is told when the copy cannot be deleted.
            logger.warning("handing %s back to the user failed", target, exc_info=True)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never made it into the cache."""
    try:
        await client.delete(session)
    except Exception:  # noqa: BLE001
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


async def cleanup(scan_id: str) -> None:
    """Tear down ``scan_id``'s container and drop its cache entry.

    Best-effort: any error during ``client.delete`` is logged and
    swallowed. We never want a cleanup failure to prevent the next
    scan from starting; the worst case is a stranded container that
    Docker's normal reaping will catch on next ``docker prune``.
    """
    bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        return

    caido_client = bundle.get("caido_client")
    if caido_client is not None:
        try:
            await caido_client.aclose()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): caido_client.aclose() raised", scan_id, exc_info=True)

    client = bundle["client"]
    await _hand_back_copies(bundle["session"], bundle.get("owned_copies") or {})
    try:
        await client.delete(bundle["session"])
        logger.info("Cleaned up sandbox session for scan %s", scan_id)
    except Exception:
        logger.exception(
            "cleanup(%s): client.delete raised; container may need manual reaping",
            scan_id,
        )

    egress = bundle.get("egress")
    if egress is not None:
        await _close_egress(egress, scan_id)

    docker_client = getattr(client, "docker_client", None)
    if docker_client is not None:
        try:
            docker_client.close()
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)
