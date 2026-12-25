"""Per-scan network confinement for engagement-scoped sandboxes.

::

    sandbox --(internal network, no way out)--> gateway --(uplink network)--> targets
    host 127.0.0.1:<random> -------------------> gateway --> Caido in the sandbox

The sandbox holds root and ``NET_ADMIN``, so nothing inside it counts as a boundary.
The boundary is that its one network leads nowhere but to the gateway container, which
decides what passes; see ``containers/egress-gateway/``.

That network is an *internal macvlan*: a link of its own, with no uplink and no host
interface on it. An internal *bridge* does not work here. The host has an address on it,
and Docker drops bridged packets whose destination lies outside the subnet, so a
container on it cannot act as a router.

Everything created here carries :data:`STACK_LABEL`, so :meth:`EgressStack.close` can
remove it by label and :func:`reap_orphans` can remove what a killed run left behind.
"""

from __future__ import annotations

import atexit
import contextlib
import ipaddress
import json
import logging
import os
import random
import socket
import sys
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from docker import errors as docker_errors
from docker.types import (  # type: ignore[import-untyped, unused-ignore]
    IPAMConfig,
    IPAMPool,
    LogConfig,  # type: ignore[import-untyped, unused-ignore]
)
from docker.types import Mount as DockerMount  # type: ignore[import-untyped, unused-ignore]
from requests.exceptions import RequestException

from airaider.core.run_files import open_append
from airaider.engagement.policy import (
    EnforcementLostError,
    EngagementError,
    TestingWindowClosedError,
)
from airaider.runtime.images import ImageNotBuiltError, is_built_locally, run_without_pull


if TYPE_CHECKING:
    from collections.abc import Iterator

    from docker import DockerClient

    from airaider.engagement.policy import EngagementPolicy


logger = logging.getLogger(__name__)

# The tag's number is the gateway's config version; containers/egress-gateway/build.sh
# builds the same tag.
GATEWAY_CONFIG_VERSION = 5
DEFAULT_GATEWAY_IMAGE = f"ai-raider-egress-gateway:{GATEWAY_CONFIG_VERSION}"
GATEWAY_IMAGE_ENV = "AIRAIDER_EGRESS_GATEWAY_IMAGE"
UPLINK_NETWORK_ENV = "AIRAIDER_EGRESS_UPLINK_NETWORK"
SANDBOX_NETWORK_ENV = "AIRAIDER_DOCKER_SANDBOX_NETWORK"

STACK_LABEL = "airaider.egress.stack"
OWNER_HOST_LABEL = "airaider.egress.owner-host"
OWNER_PID_LABEL = "airaider.egress.owner-pid"
OWNER_SPACE_LABEL = "airaider.egress.owner-space"

# Before Engine 26 (API 1.45), Docker's embedded resolver forwarded queries from internal
# networks to the outside (CVE-2024-29018), which is a way out.
MIN_API_VERSION = (1, 45)
# Includes the lookups of excluded names, with retries.
_READY_TIMEOUT_S = 90
# How long the Docker daemon may stay silent before enforcement counts as lost.
_UNCONFIRMED_LIMIT_S = 60
# Where to look for a range when the one Docker chose overlaps the scope. The last one is
# reserved for benchmarks, so it is no client's network.
_POOLS = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8", "198.18.0.0/15")
)
_SUBNET_PREFIX = 28
_TRIES_PER_POOL = 4
# After this time a stack without a running container cannot be one that is just starting.
_STARTING_S = 3600
_DOCKER_ERRORS = (docker_errors.DockerException, RequestException)


def gateway_image() -> str:
    return os.environ.get(GATEWAY_IMAGE_ENV, "").strip() or DEFAULT_GATEWAY_IMAGE


class EgressError(EngagementError):
    """Network enforcement is unavailable, so the scan must not start."""


def _parse_events(logged: bytes) -> list[dict[str, Any]]:
    events = []
    for line in logged.decode("utf-8", errors="replace").splitlines():
        with contextlib.suppress(json.JSONDecodeError):
            event = json.loads(line)
            if isinstance(event, dict):
                events.append(event)
    return events


def _subnets(attrs: dict[str, Any]) -> list[ipaddress.IPv4Network]:
    """The IPv4 ranges of a Docker network."""
    entries = attrs["IPAM"]["Config"] or []
    return [ipaddress.IPv4Network(e["Subnet"]) for e in entries if ":" not in e["Subnet"]]


def _spare_subnets(scope: list[Any]) -> Iterator[str]:
    """Small private ranges outside of ``scope``, at random places to avoid what is in use."""
    for pool in _POOLS:
        blocks = [pool]
        for network in scope:
            blocks = [
                part
                for block in blocks
                for part in (
                    block.address_exclude(network)
                    if block.supernet_of(network)
                    else ()
                    if network.supernet_of(block)
                    else (block,)
                )
            ]
        blocks = [block for block in blocks if block.prefixlen <= _SUBNET_PREFIX]
        for _ in range(_TRIES_PER_POOL if blocks else 0):
            block = random.choice(blocks)  # noqa: S311  # nosec B311
            size = 1 << (32 - _SUBNET_PREFIX)
            offset = random.randrange(block.num_addresses // size) * size  # noqa: S311  # nosec B311
            yield f"{block.network_address + offset}/{_SUBNET_PREFIX}"


class EgressStack:
    """The networks, gateway and settings that confine one sandbox."""

    def __init__(self, policy: EngagementPolicy, *, client: DockerClient, relay_port: int) -> None:
        self.policy = policy
        self.client = client
        self.relay_port = relay_port
        self.stack_id = uuid.uuid4().hex[:12]
        self.network_name = f"airaider-scope-{self.stack_id}"
        self.sandbox_alias = f"airaider-sandbox-{self.stack_id}"
        self.gateway_ip = ""
        self.relay_endpoint: tuple[str, int] = ("127.0.0.1", 0)
        self._gateway: Any = None
        self._resolv_conf: Path | None = None
        self._closed = False
        #: What the gateway logged, once closed; ``None`` when Docker would not say.
        self.final_events: list[dict[str, Any]] | None = None
        self._started_at = ""
        self._confirmed_at = time.monotonic()
        # A cancelled bring-up closes the stack while start() still runs in its thread.
        self._lock = threading.RLock()
        self._abort = threading.Event()
        self.labels = {
            STACK_LABEL: self.stack_id,
            OWNER_HOST_LABEL: socket.gethostname(),
            OWNER_PID_LABEL: str(os.getpid()),
            OWNER_SPACE_LABEL: _pid_space(),
        }

    @property
    def image(self) -> str:
        return gateway_image()

    def start(self) -> None:
        """Create the networks and the gateway, or raise with nothing left behind."""
        with self._lock:
            if self._abort.is_set():
                raise EgressError("the scan was stopped before network enforcement was set up")
            atexit.register(self.close)
            try:
                self._start()
            except _DOCKER_ERRORS as exc:
                self.close()
                raise EgressError(f"could not set up network enforcement: {exc}") from exc
            except BaseException:
                self.close()
                raise

    def _start(self) -> None:
        if os.environ.get(SANDBOX_NETWORK_ENV, "").strip():
            raise EgressError(
                f"{SANDBOX_NETWORK_ENV} is set, which puts the sandbox on a network this tool "
                "does not control. Unset it to run with --engagement."
            )
        self._check_engine()
        reap_orphans(self.client)

        internal = self._create_network(self.network_name, driver="macvlan", internal=True)
        subnet = self._check_internal(internal.attrs)
        own_networks = [subnet]

        uplink_name = os.environ.get(UPLINK_NETWORK_ENV, "").strip()
        if uplink_name:
            # Chosen to test containers on it, so its addresses may well be in scope.
            uplink = self.client.networks.get(uplink_name)
        else:
            uplink = self._create_network(f"airaider-uplink-{self.stack_id}", driver="bridge")
            own_networks += [str(network) for network in _subnets(uplink.attrs)]
        uplink.reload()
        host_addresses = [
            entry["Gateway"].split("/")[0]
            for entry in uplink.attrs["IPAM"]["Config"] or []
            if entry.get("Gateway") and ":" not in entry["Gateway"]
        ]
        if not host_addresses:
            # The gateway lets only this address use the relay to the sandbox's proxy.
            raise EgressError(f"the Docker network {uplink.name} has no IPv4 gateway address")

        self._gateway = self.client.containers.create(
            self.image,
            name=f"airaider-gateway-{self.stack_id}",
            environment={
                "AIRAIDER_GATEWAY_CONFIG": json.dumps(
                    self._config(subnet, host_addresses, own_networks)
                )
            },
            network=uplink.name,
            ports={f"{self.relay_port}/tcp": ("127.0.0.1", None)},
            extra_hosts={"host.docker.internal": "host-gateway"},
            sysctls={"net.ipv4.ip_forward": "1", "net.ipv6.conf.all.disable_ipv6": "1"},
            cap_drop=["ALL"],
            cap_add=["NET_ADMIN", "NET_BIND_SERVICE"],
            security_opt=["no-new-privileges"],
            read_only=True,
            mem_limit="256m",
            pids_limit=128,
            # No restart policy: a gateway that stopped must not come back on its own with
            # what it learned gone. The log is read back, so it needs a readable driver.
            log_config=LogConfig(
                type=LogConfig.types.JSON, config={"max-size": "20m", "max-file": "3"}
            ),
            labels=self.labels,
        )
        internal.connect(self._gateway)
        self._gateway.start()
        self.gateway_ip = self._wait_ready()
        self._gateway.reload()
        self._started_at = str(self._gateway.attrs["State"]["StartedAt"])
        self._confirmed_at = time.monotonic()
        published = self._gateway.attrs["NetworkSettings"]["Ports"][f"{self.relay_port}/tcp"]
        self.relay_endpoint = ("127.0.0.1", int(published[0]["HostPort"]))

        descriptor, path = tempfile.mkstemp(prefix="airaider-resolv-")
        self._resolv_conf = Path(path)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(f"nameserver {self.gateway_ip}\noptions timeout:5 attempts:2\n")
        self._resolv_conf.chmod(0o644)
        logger.info("Egress gateway ready: stack=%s image=%s", self.stack_id, self.image)

    def _create_network(self, name: str, **settings: Any) -> Any:
        """Create a network of this scan in an address range that no target can be in.

        An address in the scan's own range never leaves the machine, so a target there would
        look dead. Docker's choice comes first, because it avoids the host's routes.
        """
        scope = [r.network for r in self.policy.rules.networks if r.network.version == 4]
        problem = ""
        for subnet in (None, *_spare_subnets(scope)):
            if subnet is not None:
                settings["ipam"] = IPAMConfig(pool_configs=[IPAMPool(subnet=subnet)])
            try:
                network = self.client.networks.create(name, labels=self.labels, **settings)
            except docker_errors.APIError as exc:
                if subnet is None:
                    raise
                problem = f" ({exc.explanation or exc})"
                continue  # Another Docker network has this range.
            network.reload()
            taken = _subnets(network.attrs)
            if not any(ours.overlaps(theirs) for ours in taken for theirs in scope):
                return network
            network.remove()
        raise EgressError(
            "no private address range is free for the scan's own Docker networks: scope.networks "
            f"covers those that were tried{problem}. List the client's networks more precisely"
        )

    def _check_engine(self) -> None:
        version = self.client.version()
        api = tuple(int(part) for part in str(version.get("ApiVersion", "0")).split(".")[:2])
        if api < MIN_API_VERSION:
            raise EgressError(
                f"--engagement needs Docker Engine 26 or newer (found {version.get('Version')}): "
                "older versions let DNS queries out of an internal network"
            )
        try:
            self.client.images.get(self.image)
        except docker_errors.ImageNotFound:
            if is_built_locally(self.image):
                raise EgressError(str(ImageNotBuiltError(self.image))) from None
            raise EgressError(
                f"the egress gateway image {self.image} is missing. AI-Raider does not download "
                f"it: pull it yourself, or unset {GATEWAY_IMAGE_ENV} to use the default image"
            ) from None

    @staticmethod
    def _check_internal(attrs: dict[str, Any]) -> str:
        """Confirm Docker made the network we asked for, and return its IPv4 subnet."""
        entries = attrs["IPAM"]["Config"] or []
        subnets = [entry["Subnet"] for entry in entries if ":" not in entry["Subnet"]]
        if (
            not attrs.get("Internal")
            or attrs.get("EnableIPv6")
            or attrs.get("Driver") != "macvlan"
            or (attrs.get("Options") or {}).get("parent")
            or len(entries) != 1
            or len(subnets) != 1
        ):
            raise EgressError("Docker did not create an IPv4-only internal network")
        return str(subnets[0])

    def _config(
        self, subnet: str, host_addresses: list[str], own_networks: list[str]
    ) -> dict[str, Any]:
        closes = self.policy.window_closes_at()
        return {
            "version": GATEWAY_CONFIG_VERSION,
            "rules": self.policy.rules.to_dict(),
            "allow_shared_excluded_ips": self.policy.document.network.allow_shared_excluded_ips,
            "sandbox_subnet": subnet,
            "sandbox_alias": self.sandbox_alias,
            "host_addresses": host_addresses,
            "own_networks": own_networks,
            "relay_port": self.relay_port,
            "rate": self.policy.max_requests_per_second,
            "deadline": closes.timestamp() if closes else None,
            # The gateway's clock may differ from ours, or be changed; elapsed time holds.
            "remaining_s": (closes - datetime.now(UTC)).total_seconds() if closes else None,
            "may_not_resolve": [*self.policy.accepted_unresolved, *self.policy.with_addresses],
        }

    def _wait_ready(self) -> str:
        deadline = time.monotonic() + _READY_TIMEOUT_S
        while time.monotonic() < deadline and not self._abort.is_set():
            self._gateway.reload()
            stopped = self._gateway.status in ("exited", "dead")
            for event in self._events():
                if event.get("event") == "ready" and not stopped:
                    return str(event["gateway"])
            if stopped:
                break
            time.sleep(0.2)
        raise EgressError(f"the egress gateway did not start: {self._last_words()}")

    def _events(self, tail: int | str = "all") -> list[dict[str, Any]]:
        return _parse_events(self._gateway.logs(tail=tail))

    def _last_words(self) -> str:
        """What the gateway said went wrong, or the end of its output."""
        for event in reversed(self._events(tail=20)):
            if event.get("event") == "fatal":
                return str(event.get("error"))
        tail: str = self._gateway.logs(tail=5).decode("utf-8", errors="replace").strip()
        return tail or "no output"

    def check(self) -> bool:
        """Confirm the gateway that started with this run still stands.

        Returns ``False`` when Docker does not answer, which a busy machine may cause for a
        while. Raises once enforcement is gone: the sandbox has no way out then, so every
        result after that moment says nothing about the targets. A paused gateway counts as
        gone, because its rules still forward but no longer follow DNS.
        """
        try:
            self._gateway.reload()
            state = self._gateway.attrs["State"]
            if state["Running"] and not state["Paused"] and state["StartedAt"] == self._started_at:
                self._confirmed_at = time.monotonic()
                return True
            if any(e.get("event") == "testing_window_closed" for e in self._events(tail=20)):
                raise TestingWindowClosedError("the testing window has closed")
            if state["Running"]:
                reason = "it was paused" if state["Paused"] else "it was restarted"
            else:
                reason = f"exit code {state['ExitCode']}, {self._last_words()}"
        except docker_errors.NotFound:
            reason = "its container is gone"
        except _DOCKER_ERRORS as exc:
            silent = time.monotonic() - self._confirmed_at
            if silent < _UNCONFIRMED_LIMIT_S:
                return False
            reason = f"Docker has not answered for {silent:.0f} s: {exc}"
        raise EnforcementLostError(
            f"network enforcement was lost during the scan ({reason}). Targets may have looked "
            "unreachable since then, so the results are incomplete"
        )

    def confine(self, create_kwargs: dict[str, Any]) -> None:
        """Rewrite sandbox container settings so its only network is the internal one."""
        create_kwargs.pop("ports", None)
        create_kwargs.pop("extra_hosts", None)
        create_kwargs["network"] = self.network_name
        create_kwargs["networking_config"] = {
            self.network_name: self.client.api.create_endpoint_config(aliases=[self.sandbox_alias])
        }
        # Docker's own resolver does not forward from an internal network, so the sandbox
        # asks the gateway directly. Mounted rather than written later because Caido reads
        # the file when it starts. Editing it inside the sandbox gains nothing.
        create_kwargs.setdefault("mounts", []).append(
            DockerMount(
                target="/etc/resolv.conf",
                source=str(self._resolv_conf),
                type="bind",
                read_only=True,
            )
        )
        create_kwargs.setdefault("labels", {}).update(self.labels)

    def attach(self, container_id: str) -> None:
        """Point the started sandbox at the gateway, after checking where it landed."""
        container = self.client.containers.get(container_id)
        networks = set(container.attrs["NetworkSettings"]["Networks"])
        if networks != {self.network_name} or container.attrs["HostConfig"].get("Privileged"):
            raise EgressError(f"the sandbox is not confined to its network (found {networks})")
        # Not containers.run: it pulls an image that went away since the start of the scan.
        run_without_pull(
            self.client,
            self.image,
            entrypoint=["ip"],
            command=["route", "replace", "default", "via", self.gateway_ip],
            network_mode=f"container:{container_id}",
            cap_drop=["ALL"],
            cap_add=["NET_ADMIN"],
            labels=self.labels,
        )

    def close(self, log_path: Path | None = None) -> None:
        """Remove everything this stack created. Safe to call more than once.

        ``log_path`` receives the gateway's event log: what was opened, refused and
        blocked during the run.
        """
        self._abort.set()
        with self._lock:
            self._close(log_path)

    def _close(self, log_path: Path | None) -> None:
        if self._closed:
            return
        if self._gateway is not None:
            with contextlib.suppress(*_DOCKER_ERRORS, OSError):
                # A clean stop makes the gateway write its closing summary.
                self._gateway.stop(timeout=5)
                logged = self._gateway.logs()
                self.final_events = _parse_events(logged)
                if log_path is not None:
                    with open_append(log_path) as handle:
                        handle.write(logged)
        self._closed = _remove_stack(self.client, self.stack_id)
        if not self._closed:
            logger.warning(
                "Egress stack %s was not fully removed; the next --engagement run retries, or "
                "remove what 'docker ps -a --filter label=%s=%s' lists",
                self.stack_id,
                STACK_LABEL,
                self.stack_id,
            )
        if self._resolv_conf is not None:
            with contextlib.suppress(OSError):
                self._resolv_conf.unlink(missing_ok=True)
        if self._closed:
            atexit.unregister(self.close)
            with contextlib.suppress(Exception):
                self.client.close()


def _remove_stack(client: DockerClient, stack_id: str) -> bool:
    """Remove one stack's containers, then its networks. Returns whether all went away."""
    selector = {"label": f"{STACK_LABEL}={stack_id}"}
    clean = True
    try:
        for container in client.containers.list(all=True, filters=selector, ignore_removed=True):
            try:
                container.remove(force=True, v=True)
            except docker_errors.NotFound:
                pass
            except _DOCKER_ERRORS:
                clean = False
        for network in client.networks.list(filters=selector):
            try:
                network.remove()
            except docker_errors.NotFound:
                pass
            except _DOCKER_ERRORS:
                clean = False
    except _DOCKER_ERRORS:
        return False
    return clean


def _pid_space() -> str:
    """Names what this process's ID is unique in: one boot, and one PID namespace of it.

    Two WSL distributions or containers can share a host name and a Docker daemon while each
    cannot see the other's processes. Empty where there are no such namespaces.
    """
    try:
        with Path("/proc/sys/kernel/random/boot_id").open(encoding="ascii") as handle:
            boot = handle.read().strip()
        return f"{boot}/{Path('/proc/self/ns/pid').stat().st_ino}"
    except OSError:
        return ""


def _is_abandoned(items: list[Any]) -> bool:
    """Whether a stack is of no use to anyone, for when its owner cannot be looked up.

    A run cannot go on without its gateway, and a stopped one does not start again.
    """
    now = datetime.now(UTC)
    for item in items:
        if (item.attrs.get("State") or {}).get("Running"):
            return False
        try:
            # Docker writes nanoseconds, which Python does not read.
            created = datetime.fromisoformat(f"{item.attrs['Created'][:19]}+00:00")
        except (KeyError, TypeError, ValueError):
            return False
        # Networks give local time with an offset. A day more than covers any of them.
        margin = 0 if str(item.attrs["Created"]).endswith("Z") else 86400
        if (now - created).total_seconds() < _STARTING_S + margin:
            return False
    return True


def _owner_is_alive(labels: dict[str, str], items: list[Any]) -> bool:
    """Whether the run that owns a stack may still be going. Unsure means yes."""
    if labels.get(OWNER_HOST_LABEL) != socket.gethostname():
        return True
    if labels.get(OWNER_SPACE_LABEL, "") != _pid_space():
        return not _is_abandoned(items)
    platform_name: str = sys.platform
    if platform_name == "win32":
        return True  # os.kill(pid, 0) is not a harmless probe there
    try:
        os.kill(int(labels.get(OWNER_PID_LABEL, "")), 0)
    except ProcessLookupError:
        return False
    except (OSError, ValueError, OverflowError):
        return True
    return True


def reap_orphans(client: DockerClient) -> list[str]:
    """Remove stacks whose run was killed before it could clean up."""
    owners: dict[str, dict[str, str]] = {}
    parts: dict[str, list[Any]] = {}
    found = [
        *client.containers.list(all=True, filters={"label": STACK_LABEL}, ignore_removed=True),
        *client.networks.list(filters={"label": STACK_LABEL}),
    ]
    for item in found:
        config = item.attrs.get("Config") or item.attrs
        labels = config.get("Labels") or {}
        owners.setdefault(str(labels.get(STACK_LABEL)), labels)
        parts.setdefault(str(labels.get(STACK_LABEL)), []).append(item)
    orphans = [
        stack for stack, labels in owners.items() if not _owner_is_alive(labels, parts[stack])
    ]
    for stack in orphans:
        logger.warning("Removing egress stack %s left behind by a killed run", stack)
        _remove_stack(client, stack)
    return orphans
