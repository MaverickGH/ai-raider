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
import json
import logging
import os
import socket
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from docker import errors as docker_errors
from docker.types import Mount as DockerMount  # type: ignore[import-untyped, unused-ignore]
from requests.exceptions import RequestException

from airaider.engagement.policy import EngagementError


if TYPE_CHECKING:
    from docker import DockerClient

    from airaider.engagement.policy import EngagementPolicy


logger = logging.getLogger(__name__)

# The tag's number is the gateway's config version; containers/egress-gateway/build.sh
# builds the same tag.
GATEWAY_CONFIG_VERSION = 1
DEFAULT_GATEWAY_IMAGE = f"ai-raider-egress-gateway:{GATEWAY_CONFIG_VERSION}"
GATEWAY_IMAGE_ENV = "AIRAIDER_EGRESS_GATEWAY_IMAGE"
UPLINK_NETWORK_ENV = "AIRAIDER_EGRESS_UPLINK_NETWORK"
SANDBOX_NETWORK_ENV = "AIRAIDER_DOCKER_SANDBOX_NETWORK"

STACK_LABEL = "airaider.egress.stack"
OWNER_HOST_LABEL = "airaider.egress.owner-host"
OWNER_PID_LABEL = "airaider.egress.owner-pid"

# Before Engine 26 (API 1.45), Docker's embedded resolver forwarded queries from internal
# networks to the outside (CVE-2024-29018), which is a way out.
MIN_API_VERSION = (1, 45)
_READY_TIMEOUT_S = 45
_DOCKER_ERRORS = (docker_errors.DockerException, RequestException)


class EgressError(EngagementError):
    """Network enforcement is unavailable, so the scan must not start."""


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
        self.labels = {
            STACK_LABEL: self.stack_id,
            OWNER_HOST_LABEL: socket.gethostname(),
            OWNER_PID_LABEL: str(os.getpid()),
        }

    @property
    def image(self) -> str:
        return os.environ.get(GATEWAY_IMAGE_ENV, "").strip() or DEFAULT_GATEWAY_IMAGE

    def start(self) -> None:
        """Create the networks and the gateway, or raise with nothing left behind."""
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

        internal = self.client.networks.create(
            self.network_name,
            driver="macvlan",
            internal=True,
            labels=self.labels,
        )
        internal.reload()
        subnet = self._check_internal(internal.attrs)

        uplink_name = os.environ.get(UPLINK_NETWORK_ENV, "").strip()
        if uplink_name:
            uplink = self.client.networks.get(uplink_name)
        else:
            uplink = self.client.networks.create(
                f"airaider-uplink-{self.stack_id}", driver="bridge", labels=self.labels
            )
        uplink.reload()
        host_addresses = [
            entry["Gateway"].split("/")[0]
            for entry in uplink.attrs["IPAM"]["Config"] or []
            if entry.get("Gateway") and ":" not in entry["Gateway"]
        ]

        self._gateway = self.client.containers.create(
            self.image,
            name=f"airaider-gateway-{self.stack_id}",
            environment={
                "AIRAIDER_GATEWAY_CONFIG": json.dumps(self._config(subnet, host_addresses))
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
            labels=self.labels,
        )
        internal.connect(self._gateway)
        self._gateway.start()
        self.gateway_ip = self._wait_ready()
        self._gateway.reload()
        published = self._gateway.attrs["NetworkSettings"]["Ports"][f"{self.relay_port}/tcp"]
        self.relay_endpoint = ("127.0.0.1", int(published[0]["HostPort"]))

        descriptor, path = tempfile.mkstemp(prefix="airaider-resolv-")
        self._resolv_conf = Path(path)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(f"nameserver {self.gateway_ip}\noptions timeout:5 attempts:2\n")
        self._resolv_conf.chmod(0o644)
        logger.info("Egress gateway ready: stack=%s image=%s", self.stack_id, self.image)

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
            raise EgressError(
                f"the egress gateway image {self.image} is missing. "
                "Build it with ./containers/egress-gateway/build.sh"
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

    def _config(self, subnet: str, host_addresses: list[str]) -> dict[str, Any]:
        closes = self.policy.window_closes_at()
        return {
            "version": GATEWAY_CONFIG_VERSION,
            "rules": self.policy.rules.to_dict(),
            "allow_shared_excluded_ips": self.policy.document.network.allow_shared_excluded_ips,
            "sandbox_subnet": subnet,
            "sandbox_alias": self.sandbox_alias,
            "host_addresses": host_addresses,
            "relay_port": self.relay_port,
            "rate": self.policy.max_requests_per_second,
            "deadline": closes.timestamp() if closes else None,
        }

    def _wait_ready(self) -> str:
        deadline = time.monotonic() + _READY_TIMEOUT_S
        while time.monotonic() < deadline:
            for line in self._gateway.logs().decode("utf-8", errors="replace").splitlines():
                with contextlib.suppress(json.JSONDecodeError):
                    event = json.loads(line)
                    if event.get("event") == "ready":
                        return str(event["gateway"])
            self._gateway.reload()
            if self._gateway.status in ("exited", "dead"):
                break
            time.sleep(0.2)
        tail = self._gateway.logs(tail=5).decode("utf-8", errors="replace").strip()
        raise EgressError(f"the egress gateway did not start: {tail or 'no output'}")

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
        self.client.containers.run(
            self.image,
            entrypoint=["ip"],
            command=["route", "replace", "default", "via", self.gateway_ip],
            network_mode=f"container:{container_id}",
            cap_drop=["ALL"],
            cap_add=["NET_ADMIN"],
            labels=self.labels,
            remove=True,
        )

    def close(self, log_path: Path | None = None) -> None:
        """Remove everything this stack created. Safe to call more than once.

        ``log_path`` receives the gateway's event log: what was opened, refused and
        blocked during the run.
        """
        if self._closed:
            return
        if self._gateway is not None:
            with contextlib.suppress(*_DOCKER_ERRORS, OSError):
                # A clean stop makes the gateway write its closing summary.
                self._gateway.stop(timeout=5)
                if log_path is not None:
                    with log_path.open("ab") as handle:
                        handle.write(self._gateway.logs())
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


def _owner_is_alive(labels: dict[str, str]) -> bool:
    """Whether the run that owns a stack may still be going. Unsure means yes."""
    if labels.get(OWNER_HOST_LABEL) != socket.gethostname():
        return True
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
    found = [
        *client.containers.list(all=True, filters={"label": STACK_LABEL}, ignore_removed=True),
        *client.networks.list(filters={"label": STACK_LABEL}),
    ]
    for item in found:
        config = item.attrs.get("Config") or item.attrs
        labels = config.get("Labels") or {}
        owners.setdefault(str(labels.get(STACK_LABEL)), labels)
    orphans = [stack for stack, labels in owners.items() if not _owner_is_alive(labels)]
    for stack in orphans:
        logger.warning("Removing egress stack %s left behind by a killed run", stack)
        _remove_stack(client, stack)
    return orphans
