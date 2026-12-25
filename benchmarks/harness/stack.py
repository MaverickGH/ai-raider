"""Start and stop one benchmark target with Docker Compose.

Everything created here carries labels, publishes ports on 127.0.0.1 only and is
removed by label. Nothing without our label is ever stopped or deleted.
"""

from __future__ import annotations

import http.client
import json
import os
import platform
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Self

import yaml

from benchmarks.harness.common import BenchError, load_yaml


if TYPE_CHECKING:
    from pathlib import Path

    from benchmarks.harness.suite import Target


LABEL = "airaider-bench"
CELL_LABEL = "airaider-bench.cell"
# The engine puts this label on its sandbox when AIRAIDER_RUN_ID is set.
SANDBOX_LABEL = "airaider-run-id"
NETWORK = "airbench"
LOOPBACK = "127.0.0.1"
_FORBIDDEN_SERVICE_KEYS = (
    "privileged",
    "cap_add",
    "devices",
    "pid",
    "ipc",
    "userns_mode",
    "network_mode",
    "security_opt",
    "extends",
    "volumes_from",
    "uts",
    "cgroup",
    "cgroup_parent",
    "device_cgroup_rules",
    "runtime",
    "gpus",
    "use_api_socket",
)


class TargetError(BenchError):
    """The target could not be built or started. Says nothing about the engine."""


def docker(*args: str, timeout: float = 120, env: dict[str, str] | None = None) -> str:
    try:
        done = subprocess.run(  # noqa: S603
            ["docker", *args],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env={**os.environ, **(env or {})},
        )
    except FileNotFoundError as exc:
        raise TargetError("the docker command is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise TargetError(f"docker {args[0]} took longer than {timeout:.0f}s") from exc
    if done.returncode != 0:
        raise TargetError(f"docker {' '.join(args[:2])} failed: {done.stderr.strip()[-1500:]}")
    return done.stdout.strip()


def docker_available() -> bool:
    try:
        docker("version", "--format", "{{.Server.Version}}", timeout=20)
    except TargetError:
        return False
    return True


def docker_info() -> dict[str, str]:
    raw = json.loads(docker("info", "--format", "{{json .}}"))
    return {
        "server": str(raw.get("ServerVersion")),
        "os": str(raw.get("OperatingSystem")),
        "arch": {"aarch64": "arm64", "x86_64": "amd64"}.get(
            str(raw.get("Architecture")), str(raw.get("Architecture"))
        ),
    }


def shares_loopback(operating_system: str) -> bool:
    """Whether a container reaches the host's 127.0.0.1 through host.docker.internal.

    True for the VM-based products. On native Linux it is not, so there the
    engine's sandbox joins the target's own network instead.
    """
    return platform.system() != "Linux" or "Docker Desktop" in operating_system


def _as_mapping(raw: Any) -> dict[str, Any]:
    if isinstance(raw, list):
        return dict(str(item).partition("=")[::2] for item in raw)
    return dict(raw or {})


def _check_service(name: str, service: dict[str, Any], project_dir: Path) -> None:
    used = [k for k in _FORBIDDEN_SERVICE_KEYS if service.get(k)]
    if used:
        raise TargetError(f"service {name} asks for {used}, which the harness refuses")
    for volume in service.get("volumes") or ():
        source = volume.get("source") if isinstance(volume, dict) else str(volume).split(":")[0]
        if not source or not str(source).startswith((".", "/", "~", "$")):
            continue
        resolved = (project_dir / str(source)).resolve()
        # Compose expands "~" and variables itself, so where they point is unknown here.
        expands = str(source).startswith(("~", "$"))
        if expands or not resolved.is_relative_to(project_dir.resolve()):
            raise TargetError(f"service {name} mounts {source}, outside its own directory")


def alias(index: int) -> str:
    return "target" if index == 0 else f"target{index + 1}"


def render_compose(target: Target, cell: str) -> dict[str, Any]:
    """Rewrite a compose file so it is labelled, loopback-only and collision-free."""
    raw = load_yaml(target.compose.read_text(encoding="utf-8"))
    labels = {LABEL: "1", CELL_LABEL: cell}
    services: dict[str, Any] = {}
    published = list(dict.fromkeys(p.service for p in target.ports))
    for name, original in raw["services"].items():
        service = dict(original)
        _check_service(name, service, target.project_dir)
        for key in ("container_name", "ports", "expose", "restart"):
            service.pop(key, None)
        service["labels"] = {**_as_mapping(service.get("labels")), **labels}
        if "build" in service:
            build = service["build"]
            build = {"context": build} if isinstance(build, str) else dict(build)
            build["labels"] = {**_as_mapping(build.get("labels")), **labels}
            service["build"] = build
            service["image"] = f"airaider-bench/{cell}-{name.lower()}:run"
        if name in published:
            service["ports"] = [
                {"target": p.port, "host_ip": LOOPBACK, "protocol": "tcp"}
                for p in target.ports
                if p.service == name
            ]
            networks = service.get("networks") or ["default"]
            if isinstance(networks, list):
                networks = dict.fromkeys(networks)
            networks = {**networks, NETWORK: {"aliases": [alias(published.index(name))]}}
            service["networks"] = networks
        services[name] = service
    unknown = set(published) - set(services)
    if unknown:
        raise TargetError(f"{target.id}: no service named {sorted(unknown)}")
    volumes = {k: {**(v or {}), "labels": labels} for k, v in (raw.get("volumes") or {}).items()}
    networks_top = {
        k: {**(v or {}), "labels": labels} for k, v in (raw.get("networks") or {}).items()
    }
    for kind, items in (("volume", volumes), ("network", networks_top)):
        if any(item.get("external") or item.get("name") for item in items.values()):
            raise TargetError(f"{target.id}: external or fixed-name {kind}s are refused")
        # driver_opts can bind any host path; a foreign driver can join a host network.
        if any(
            item.get("driver_opts") or item.get("driver") not in (None, "bridge", "local")
            for item in items.values()
        ):
            raise TargetError(f"{target.id}: {kind}s with their own driver or options are refused")
    networks_top.setdefault("default", {"labels": labels})
    networks_top[NETWORK] = {"labels": labels}
    return {"services": services, "volumes": volumes, "networks": networks_top}


@dataclass
class Stack:
    """One running target. Use as a context manager so teardown always happens."""

    target: Target
    cell: str
    workdir: Path
    flag: str | None = None
    start_timeout: int = 600
    published: dict[tuple[str, int], int] = field(default_factory=dict)
    images: list[dict[str, Any]] = field(default_factory=list)

    @property
    def project(self) -> str:
        return f"airbench-{self.cell}"

    def _compose(self, *args: str, timeout: float) -> str:
        # Values from the environment win over a .env file in the project directory.
        env = {"FLAG": self.flag, "flag": self.flag} if self.flag else {}
        return docker(
            "compose",
            "-p",
            self.project,
            "--project-directory",
            str(self.target.project_dir),
            "-f",
            str(self.workdir / "compose.yaml"),
            "--progress",
            "quiet",
            *args,
            timeout=timeout,
            env=env,
        )

    def __enter__(self) -> Self:
        rendered = render_compose(self.target, self.cell)
        (self.workdir / "compose.yaml").write_text(yaml.safe_dump(rendered), encoding="utf-8")
        try:
            if any("build" in s for s in rendered["services"].values()):
                args = [f"--build-arg={k}={self.flag}" for k in ("FLAG", "flag") if self.flag]
                self._compose("build", *args, timeout=self.start_timeout * 2)
            self._compose(
                "up",
                "-d",
                "--wait",
                "--wait-timeout",
                str(self.start_timeout),
                timeout=self.start_timeout * 2,
            )
            self._inspect()
            self._wait_ready()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        remove_cell(self.cell)

    def _inspect(self) -> None:
        ids = docker("ps", "-q", "--filter", f"label={CELL_LABEL}={self.cell}").split()
        for container in json.loads(docker("inspect", *ids)) if ids else []:
            service = container["Config"]["Labels"].get("com.docker.compose.service", "")
            for port, bindings in (container["NetworkSettings"]["Ports"] or {}).items():
                for binding in bindings or ():
                    if binding["HostIp"] != LOOPBACK:
                        raise TargetError(f"{service}:{port} is bound to {binding['HostIp']}")
                    number = int(port.split("/")[0])
                    self.published[(service, number)] = int(binding["HostPort"])
            image = json.loads(docker("image", "inspect", container["Image"]))[0]
            self.images.append(
                {
                    "service": service,
                    "id": image["Id"],
                    "digests": sorted(image.get("RepoDigests") or []),
                    "arch": image["Architecture"],
                },
            )
        missing = [p for p in self.target.ports if (p.service, p.port) not in self.published]
        if missing:
            raise TargetError(f"{self.target.id}: ports not published: {missing}")

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + 120
        for port in self.target.ports:
            host_port = self.published[(port.service, port.port)]
            while not _responds(host_port, self.target.ready_path, http_port=port.http):
                if time.monotonic() > deadline:
                    raise TargetError(f"{self.target.id}: port {port.port} does not respond")
                time.sleep(1)
        first = next(p for p in self.target.ports if p.http)
        for path in self.target.setup:
            status = http_status(self.published[(first.service, first.port)], path)
            if not 200 <= status < 300:
                raise TargetError(f"{self.target.id}: setup request {path} returned {status}")

    def network_name(self) -> str:
        return f"{self.project}_{NETWORK}"

    def addresses(self, *, loopback: bool) -> list[tuple[bool, str]]:
        """``(is_http, host:port)`` for each port, as the engine should be given it."""
        services = list(dict.fromkeys(p.service for p in self.target.ports))
        return [
            (
                p.http,
                f"{LOOPBACK}:{self.published[(p.service, p.port)]}"
                if loopback
                else f"{alias(services.index(p.service))}:{p.port}",
            )
            for p in self.target.ports
        ]


def remove_cell(cell: str) -> None:
    """Remove one scan's target and sandbox. ``cell`` is random, so it names only ours."""
    # The engine's sandbox may sit on our network, so it goes first.
    remove_labelled(f"{SANDBOX_LABEL}={cell}", kinds=("container",))
    remove_labelled(f"{CELL_LABEL}={cell}")


def http_status(port: int, path: str) -> int:
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=30)
    try:
        connection.request("GET", path)
        return connection.getresponse().status
    except (OSError, http.client.HTTPException) as exc:
        raise TargetError(f"request to {path} failed: {exc}") from exc
    finally:
        connection.close()


def _responds(port: int, path: str, *, http_port: bool) -> bool:
    try:
        if http_port:
            return http_status(port, path) > 0
        with socket.create_connection((LOOPBACK, port), timeout=5):
            return True
    except (OSError, TargetError):
        return False


_LIST = {
    "container": ("ps", "-aq", "--no-trunc"),
    "network": ("network", "ls", "-q", "--no-trunc"),
    "volume": ("volume", "ls", "-q"),
    "image": ("image", "ls", "-q", "--no-trunc"),
}
_REMOVE = {
    "container": ("rm", "-f", "-v"),
    "network": ("network", "rm"),
    "volume": ("volume", "rm"),
    "image": ("image", "rm", "-f"),
}


def labelled(label: str, kinds: tuple[str, ...] = tuple(_LIST)) -> dict[str, list[str]]:
    found = {k: docker(*_LIST[k], "--filter", f"label={label}").split() for k in kinds}
    return {k: sorted(set(ids)) for k, ids in found.items() if ids}


def remove_labelled(label: str, kinds: tuple[str, ...] = tuple(_LIST)) -> dict[str, list[str]]:
    """Remove what carries ``label`` and nothing else, then check it is gone."""
    removed = labelled(label, kinds)
    for kind in kinds:
        if removed.get(kind):
            docker(*_REMOVE[kind], *removed[kind], timeout=300)
    left = labelled(label, kinds)
    if left:
        raise BenchError(f"could not remove everything labelled {label}: {left}")
    return removed
