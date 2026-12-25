# Egress gateway

The container that confines a sandbox to its engagement policy. AI-Raider starts one per scan
when `--engagement` is given; you only build the image:

```bash
./containers/egress-gateway/build.sh
```

- `gateway.py` runs in the container: nftables default deny, a DNS server that opens only
  checked addresses, and the relay that lets the host reach Caido in the sandbox.
- `airaider/engagement/matching.py` is copied in, so the host and the gateway match alike.
- `airaider/runtime/egress.py` creates and removes the networks and the container.

The gateway sits outside the sandbox because the agent has root and `NET_ADMIN` there and could
remove any rule. What is a hard boundary and what is not: [docs/usage/engagement.mdx](../../docs/usage/engagement.mdx).

Live test, using local containers only:

```bash
AIRAIDER_DOCKER_TESTS=1 uv run pytest tests/test_egress_docker.py -v
```

When the format of the gateway's configuration changes, raise `CONFIG_VERSION` in `gateway.py`,
`GATEWAY_CONFIG_VERSION` in `egress.py` and the tag in `build.sh` together.
