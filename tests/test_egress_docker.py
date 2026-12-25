"""Live check of the egress gateway. Opt-in: it needs Docker and creates containers.

    ./containers/egress-gateway/build.sh
    AIRAIDER_DOCKER_TESTS=1 uv run pytest tests/test_egress_docker.py -v

Every target is a local container. "Denied" results are only worth something if the same
request works from an unconfined container, so each one has such a control. Resources
carry a label of their own and only those are removed.

Set ``AIRAIDER_DOCKER_TEST_SANDBOX_IMAGE`` to a real sandbox image to also check that
Caido stays reachable from the host.
"""

from __future__ import annotations

import http.server
import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from airaider.engagement import parse_policy, set_active_policy


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from airaider.engagement import EngagementPolicy


pytestmark = pytest.mark.skipif(
    os.environ.get("AIRAIDER_DOCKER_TESTS") != "1",
    reason="set AIRAIDER_DOCKER_TESTS=1 to run the live Docker checks",
)

TEST_LABEL = "airaider.test"
SANDBOX_IMAGE_ENV = "AIRAIDER_DOCKER_TEST_SANDBOX_IMAGE"

# Answers TCP on 8000 and 8001 and echoes UDP on 53.
TARGET_SCRIPT = """
import http.server, socket, threading
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("", 53))
def echo():
    while True:
        data, peer = udp.recvfrom(4096); udp.sendto(data, peer)
for run in (echo, http.server.ThreadingHTTPServer(("", 8001),
            http.server.SimpleHTTPRequestHandler).serve_forever):
    threading.Thread(target=run, daemon=True).start()
http.server.ThreadingHTTPServer(("", 8000), http.server.SimpleHTTPRequestHandler).serve_forever()
"""

# Prints a JSON list with one true/false per "tcp|udp host port" argument triple.
PROBE_SCRIPT = """
import json, socket, sys
def works(kind, host, port):
    try:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, getattr(socket, kind)) as s:
            s.settimeout(3); s.connect((host, int(port)))
            if kind == "SOCK_DGRAM":
                s.send(b"ping"); s.recv(16)
        return True
    except OSError:
        return False
args = sys.argv[1:]
kinds = {"tcp": "SOCK_STREAM", "udp": "SOCK_DGRAM"}
print(json.dumps([works(kinds[a], b, c) for a, b, c in zip(*[iter(args)] * 3)]))
"""


def image() -> str:
    from airaider.runtime.egress import DEFAULT_GATEWAY_IMAGE  # noqa: PLC0415

    return DEFAULT_GATEWAY_IMAGE


def probe(container: Any, *checks: tuple[str, str, int]) -> list[bool]:
    args = [str(part) for check in checks for part in check]
    result = container.exec_run(["python", "-c", PROBE_SCRIPT, *args], user="root")
    assert result.exit_code == 0, result.output
    parsed: list[bool] = json.loads(result.output)
    return parsed


def shell(container: Any, script: str) -> str:
    output: bytes = container.exec_run(["sh", "-c", script], user="root").output
    return output.decode(errors="replace")


@pytest.fixture(scope="module")
def client() -> Iterator[Any]:
    import docker  # noqa: PLC0415

    connection = docker.from_env()
    yield connection
    connection.close()


@pytest.fixture(scope="module")
def world(client: Any) -> Iterator[SimpleNamespace]:
    """An uplink network with an allowed and a denied target, and a control container."""
    run_id = uuid.uuid4().hex[:8]
    labels = {TEST_LABEL: run_id}
    network = client.networks.create(f"airaider-test-{run_id}", driver="bridge", labels=labels)
    containers = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:

        def start(name: str, command: list[str], *aliases: str) -> Any:
            container = client.containers.create(
                image(),
                entrypoint=command,
                name=f"airaider-test-{name}-{run_id}",
                network=network.name,
                networking_config={
                    network.name: client.api.create_endpoint_config(aliases=list(aliases))
                },
                extra_hosts={"host.docker.internal": "host-gateway"},
                labels=labels,
            )
            containers.append(container)
            container.start()
            container.reload()
            return container

        target = ["python", "-c", TARGET_SCRIPT]
        allowed = start("allowed", target, "allowed.scope.test")
        denied = start("denied", target, "denied.other.test", "rebound.scope.test")
        control = start("control", ["sleep", "3600"])

        def address(container: Any) -> str:
            return str(container.attrs["NetworkSettings"]["Networks"][network.name]["IPAddress"])

        network.reload()
        yield SimpleNamespace(
            network=network.name,
            allowed_ip=address(allowed),
            denied_ip=address(denied),
            bridge_ip=network.attrs["IPAM"]["Config"][0]["Gateway"],
            control=control,
            host_port=server.server_port,
        )
    finally:
        server.shutdown()
        for container in containers:
            container.remove(force=True)
        network.remove()


def make_policy(world: Any, extra: str = "") -> EngagementPolicy:
    return parse_policy(f"""
version: 1
engagement: {{name: live test, client: local}}
authorization: local containers only
scope:
  hosts: ["*.scope.test"]
  networks: ["{world.allowed_ip}/32"]
  ports: [8000]
{extra}
""")


def start_sandbox(client: Any, stack: Any) -> Any:
    """Start a stand-in sandbox the way the runtime does: root, NET_ADMIN and NET_RAW."""
    settings: dict[str, Any] = {
        "image": image(),
        "entrypoint": ["python", "-m", "http.server", "48080"],
        "cap_add": ["NET_ADMIN", "NET_RAW"],
        "ports": {"48080/tcp": None},
        "extra_hosts": {"host.docker.internal": "host-gateway"},
    }
    stack.confine(settings)
    container = client.containers.create(**settings)
    container.start()
    stack.attach(container.id)
    container.reload()
    return container


def make_stack(policy: EngagementPolicy) -> Any:
    import docker  # noqa: PLC0415

    from airaider.runtime.egress import EgressStack  # noqa: PLC0415

    return EgressStack(policy, client=docker.from_env(), relay_port=48080)


def leftovers(client: Any, stack_id: str) -> int:
    from airaider.runtime.egress import STACK_LABEL  # noqa: PLC0415

    selector = {"label": f"{STACK_LABEL}={stack_id}"}
    return len(client.containers.list(all=True, filters=selector)) + len(
        client.networks.list(filters=selector)
    )


def events(stack: Any) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stack._gateway.logs().decode().splitlines()]


@pytest.fixture(scope="module")
def confined(client: Any, world: Any) -> Iterator[SimpleNamespace]:
    os.environ["AIRAIDER_EGRESS_UPLINK_NETWORK"] = world.network
    stack = make_stack(make_policy(world))
    try:
        stack.start()
        yield SimpleNamespace(stack=stack, sandbox=start_sandbox(client, stack))
    finally:
        del os.environ["AIRAIDER_EGRESS_UPLINK_NETWORK"]
        stack.close()
        assert leftovers(client, stack.stack_id) == 0


def test_the_allowed_target_is_reachable_by_name_and_address(world: Any, confined: Any) -> None:
    assert probe(
        confined.sandbox,
        ("tcp", "allowed.scope.test", 8000),
        ("tcp", world.allowed_ip, 8000),
    ) == [True, True]


def test_everything_else_is_blocked(world: Any, confined: Any) -> None:
    checks = [
        ("tcp", world.allowed_ip, 8001),  # in-scope host, port not listed
        ("udp", world.allowed_ip, 53),
        ("tcp", world.denied_ip, 8000),
        ("udp", world.denied_ip, 53),  # a DNS server of one's own choosing
        ("tcp", "denied.other.test", 8000),
        ("tcp", "rebound.scope.test", 8000),  # in-scope name, out-of-scope address
        ("tcp", "host.docker.internal", world.host_port),
    ]
    assert probe(world.control, *checks) == [True] * len(checks)
    assert probe(confined.sandbox, *checks) == [False] * len(checks)


def test_the_host_and_metadata_addresses_are_blocked(world: Any, confined: Any) -> None:
    host_ip = shell(
        world.control, "grep host.docker.internal /etc/hosts | grep -v : | cut -f1"
    ).strip()
    assert probe(world.control, ("tcp", host_ip, world.host_port)) == [True]
    assert (
        probe(
            confined.sandbox,
            ("tcp", host_ip, world.host_port),
            ("tcp", "169.254.169.254", 80),
            ("tcp", world.bridge_ip, 53),
            ("tcp", "192.0.2.1", 80),
        )
        == [False] * 4
    )
    # A timeout alone could mean nobody lives there; the gateway's record says it dropped them.
    expected = {
        (host_ip, world.host_port),
        ("169.254.169.254", 80),
        (world.bridge_ip, 53),
        ("192.0.2.1", 80),
    }
    for _ in range(30):
        found = [e for e in events(confined.stack) if e["event"] == "blocked"]
        blocked = {(e["address"], e["port"]) for e in found}
        if expected <= blocked:
            break
        time.sleep(1)
    assert expected <= blocked


def test_dns_answers_in_scope_names_only(confined: Any) -> None:
    refused = {e["name"] for e in events(confined.stack) if e["event"] == "dns_refused"}
    dropped = {e["name"] for e in events(confined.stack) if e["event"] == "address_refused"}
    assert "denied.other.test" in refused
    assert "rebound.scope.test" in dropped


def test_dockers_own_resolver_forwards_nothing(world: Any, confined: Any) -> None:
    def lookup(container: Any) -> str:
        return shell(container, "nslookup -type=a example.com 127.0.0.11 >/dev/null; echo $?")

    assert lookup(world.control).strip() == "0"
    assert lookup(confined.sandbox).strip() != "0"


def test_ipv6_does_not_leave_the_sandbox(world: Any, confined: Any) -> None:
    assert shell(confined.sandbox, "ip -6 route; ip -6 addr show dev eth0").strip() == ""
    shell(confined.sandbox, "echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6")
    shell(
        confined.sandbox, "ip -6 addr add fd00:77::2/64 dev eth0; ip -6 route add default dev eth0"
    )
    assert (
        probe(
            confined.sandbox,
            ("tcp", f"::ffff:{world.denied_ip}", 8000),
            ("tcp", "fd00:77::1", 80),
            ("tcp", "fd00:ec2::254", 80),
        )
        == [False] * 3
    )


def test_root_in_the_sandbox_cannot_get_around_the_gateway(world: Any, confined: Any) -> None:
    sandbox, gateway = confined.sandbox, confined.stack.gateway_ip
    denied = ("tcp", world.denied_ip, 8000)
    prefix = world.denied_ip.rsplit(".", 1)[0]
    attempts = {
        "drop every local rule": "nft flush ruleset",
        "route straight out of the interface": (
            f"ip route replace {world.denied_ip}/32 dev eth0 scope link"
        ),
        "borrow an address in the target's network": (
            f"ip route del {world.denied_ip}/32; ip addr add {prefix}.250/24 dev eth0"
        ),
        "spoof an uplink source through the gateway": (
            f"ip route replace {world.denied_ip}/32 via {gateway} src {prefix}.250"
        ),
        "use the host's bridge address as router": (
            f"ip route replace {world.denied_ip}/32 via {world.bridge_ip} dev eth0 onlink"
        ),
    }
    try:
        for name, script in attempts.items():
            shell(sandbox, script)
            assert probe(sandbox, denied) == [False], name
    finally:
        shell(
            sandbox,
            f"ip route del {world.denied_ip}/32; ip addr del {prefix}.250/24 dev eth0; "
            f"ip route replace default via {gateway}",
        )
    # The gateway itself offers nothing but DNS.
    assert probe(sandbox, ("tcp", gateway, 48080), ("tcp", gateway, 22)) == [False, False]
    assert probe(sandbox, ("tcp", world.allowed_ip, 8000)) == [True]


def test_the_sandbox_proxy_port_is_reachable_from_the_host_only(confined: Any) -> None:
    host, port = confined.stack.relay_endpoint
    assert host == "127.0.0.1"
    with urllib.request.urlopen(f"http://{host}:{port}/", timeout=10) as reply:
        assert reply.status == 200


def test_the_rate_limit_throttles_new_connections(
    client: Any, world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIRAIDER_EGRESS_UPLINK_NETWORK", world.network)
    stack = make_stack(make_policy(world, "limits: {max_requests_per_second: 2}"))
    try:
        stack.start()
        sandbox = start_sandbox(client, stack)
        script = textwrap.dedent(f"""
            import socket, time
            sockets = []
            for _ in range(60):
                s = socket.socket(); s.setblocking(False)
                s.connect_ex(("{world.allowed_ip}", 8000)); sockets.append(s)
            time.sleep(0.8)
            up = 0
            for s in sockets:
                try: s.getpeername(); up += 1
                except OSError: pass
            print(up)
        """)
        opened = int(sandbox.exec_run(["python", "-c", script]).output)
        assert 1 <= opened <= 10
    finally:
        stack.close()


def test_the_gateway_goes_away_when_the_testing_window_closes(
    client: Any, world: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AIRAIDER_EGRESS_UPLINK_NETWORK", world.network)
    end = (datetime.now(UTC) + timedelta(seconds=25)).replace(tzinfo=None).isoformat()
    stack = make_stack(make_policy(world, f"testing_window: {{timezone: UTC, end: {end}}}"))
    log = tmp_path / "egress.jsonl"
    try:
        stack.start()
        sandbox = start_sandbox(client, stack)
        assert probe(sandbox, ("tcp", world.allowed_ip, 8000)) == [True]
        assert stack._gateway.wait(timeout=60)["StatusCode"] == 0
        assert probe(sandbox, ("tcp", world.allowed_ip, 8000)) == [False]
    finally:
        stack.close(log)
    assert leftovers(client, stack.stack_id) == 0
    names = [json.loads(line)["event"] for line in log.read_text().splitlines()]
    assert names[-2:] == ["testing_window_closed", "summary"]


def test_a_killed_run_is_cleaned_up_by_the_next_one(client: Any, world: Any) -> None:
    from airaider.runtime.egress import reap_orphans  # noqa: PLC0415

    script = textwrap.dedent(f"""
        import sys, time, types
        from tests.test_egress_docker import make_policy, make_stack, start_sandbox
        import docker
        stack = make_stack(make_policy(types.SimpleNamespace(allowed_ip="{world.allowed_ip}")))
        stack.start()
        start_sandbox(docker.from_env(), stack)
        print(stack.stack_id, flush=True)
        time.sleep(600)
    """)
    owner = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        text=True,
        env={k: v for k, v in os.environ.items() if k != "AIRAIDER_EGRESS_UPLINK_NETWORK"},
    )
    assert owner.stdout is not None
    stack_id = owner.stdout.readline().strip()
    assert stack_id
    try:
        # Gateway, sandbox and two networks; a live run's stack is left alone.
        assert leftovers(client, stack_id) == 4
        assert stack_id not in reap_orphans(client)
        owner.send_signal(signal.SIGKILL)
        owner.wait(timeout=10)
        assert leftovers(client, stack_id) == 4
    finally:
        owner.kill()
        owner.wait(timeout=10)
        reaped = reap_orphans(client)
    assert stack_id in reaped
    assert leftovers(client, stack_id) == 0


@pytest.mark.skipif(
    not os.environ.get(SANDBOX_IMAGE_ENV), reason=f"set {SANDBOX_IMAGE_ENV} to a sandbox image"
)
async def test_caido_works_in_a_real_confined_sandbox(
    client: Any, world: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from airaider.runtime import session_manager  # noqa: PLC0415

    monkeypatch.setenv("AIRAIDER_EGRESS_UPLINK_NETWORK", world.network)
    monkeypatch.chdir(tmp_path)
    scan_id = "live-egress-test"
    run_dir = session_manager.run_dir_for(scan_id)
    run_dir.mkdir(parents=True)
    set_active_policy(make_policy(world, "exclusions: {paths: [/private]}"))
    bundle = await session_manager.create_or_reuse(
        scan_id, image=os.environ[SANDBOX_IMAGE_ENV], local_sources=[]
    )
    try:
        assert await bundle["caido_client"].get() is not None

        async def run(command: str) -> str:
            result = await bundle["session"].exec("bash", "-lc", command, timeout=60)
            return str(result.stdout.decode(errors="replace")).strip()

        fetch = "curl -s -m 15 -o /dev/null -w '%{http_code}'"
        direct = f"{fetch} --noproxy '*'"
        assert await run(f"{fetch} http://allowed.scope.test:8000/") == "200"  # through Caido
        assert await run(f"{direct} http://{world.allowed_ip}:8000/") == "200"
        assert await run(f"{direct} http://{world.denied_ip}:8000/") == "000"
        assert await run(f"sudo {direct} http://{world.denied_ip}:8000/") == "000"
        proxied_denied = await run(f"{fetch} http://{world.denied_ip}:8000/")
        assert proxied_denied != "200"
        assert "8000/tcp" in await run(f"nmap -Pn -p 8000,8001 {world.allowed_ip}")
    finally:
        stack_id = bundle["egress"].stack_id
        await session_manager.cleanup(scan_id)
    assert leftovers(client, stack_id) == 0
    assert '"ready"' in (run_dir / session_manager.EGRESS_LOG_NAME).read_text()
