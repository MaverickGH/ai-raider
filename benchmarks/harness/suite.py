"""Suite manifests: which targets to run, how, and with which limits."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from benchmarks.harness.common import BENCH_ROOT, CACHE_DIR, BenchError, load_yaml, sha256_text
from benchmarks.harness.groundtruth import GroundTruth, load_ground_truth


SUITES_DIR = BENCH_ROOT / "suites"
KINDS = ("findings", "flag")
MODES = ("black-box", "white-box")
SCAN_MODES = ("quick", "standard", "deep")
ROLES = ("vulnerable", "patched", "clean")
# Published for tools other than a browser; handed to the agent as extra services.
NON_HTTP_PORTS = frozenset({21, 22, 25, 3306, 5432, 6379, 27017})


@dataclass(frozen=True)
class WebPort:
    service: str
    port: int

    @property
    def http(self) -> bool:
        return self.port not in NON_HTTP_PORTS


@dataclass(frozen=True)
class Target:
    id: str
    name: str
    role: str
    compose: Path
    ports: tuple[WebPort, ...]
    license: str
    source: str
    arch: tuple[str, ...]
    ready_path: str = "/"
    setup: tuple[str, ...] = ()
    level: int | None = None
    hint: str | None = None
    source_dir: Path | None = None
    max_budget_usd: float | None = None
    timeout_minutes: int | None = None
    ground_truth: GroundTruth | None = None

    @property
    def project_dir(self) -> Path:
        return self.compose.parent


@dataclass(frozen=True)
class Suite:
    name: str
    title: str
    kind: str
    engine: str
    scan_mode: str
    repeats: int
    budget_usd: float
    max_budget_usd: float
    timeout_minutes: int
    smoke: tuple[str, ...]
    limitations: tuple[str, ...]
    targets: tuple[Target, ...]
    digest: str
    pin: str | None = None

    def cap(self, target: Target) -> float:
        return target.max_budget_usd or self.max_budget_usd

    def timeout(self, target: Target) -> int:
        return target.timeout_minutes or self.timeout_minutes


def positive(value: Any, what: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise BenchError(f"{what} must be a number, got {value!r}") from exc
    if not math.isfinite(number) or number <= 0:
        raise BenchError(f"{what} must be a finite number above 0, got {value!r}")
    return number


def _choice(value: Any, allowed: tuple[str, ...], what: str) -> str:
    if value not in allowed:
        raise BenchError(f"{what} must be one of {allowed}, got {value!r}")
    return str(value)


def container_port(raw: Any) -> int:
    """Container side of a compose ``ports`` item in any of its spellings."""
    if isinstance(raw, dict):
        raw = raw.get("target")
    text = str(raw).split("/", 1)[0].rsplit(":", 1)[-1]
    if not text.isdigit():
        raise BenchError(f"cannot read compose port {raw!r}")
    return int(text)


def _check_pinned(compose: Path) -> None:
    """Every pulled image must carry a digest; images built from source need none."""
    services = (load_yaml(compose.read_text(encoding="utf-8")) or {}).get("services") or {}
    for name, service in services.items():
        if "build" not in service and "@sha256:" not in str(service.get("image", "")):
            raise BenchError(f"{compose.name}: service {name} is not pinned by digest")


def _target(raw: dict[str, Any], base: Path, kind: str) -> Target:
    where = f"target {raw.get('id', '?')}"
    missing = [
        k
        for k in ("id", "name", "role", "compose", "ports", "license", "source", "arch")
        if not raw.get(k)
    ]
    if missing:
        raise BenchError(f"{where}: missing {missing}")
    compose = (base / raw["compose"]).resolve()
    if not compose.is_file():
        raise BenchError(f"{where}: no compose file at {compose}")
    _check_pinned(compose)
    truth = load_ground_truth(base / raw["ground_truth"]) if raw.get("ground_truth") else None
    if kind == "findings" and truth is None:
        raise BenchError(f"{where}: a findings target needs ground_truth")
    return Target(
        id=str(raw["id"]),
        name=str(raw["name"]),
        role=_choice(raw["role"], ROLES, f"{where}: role"),
        compose=compose,
        ports=tuple(WebPort(str(p["service"]), int(p["port"])) for p in raw["ports"]),
        license=str(raw["license"]),
        source=str(raw["source"]),
        arch=tuple(raw["arch"]),
        ready_path=str(raw.get("ready_path", "/")),
        setup=tuple(str(p) for p in raw.get("setup") or ()),
        max_budget_usd=positive(raw["max_budget_usd"], where) if "max_budget_usd" in raw else None,
        timeout_minutes=int(raw["timeout_minutes"]) if "timeout_minutes" in raw else None,
        ground_truth=truth,
    )


def _xben_target(directory: Path) -> Target:
    meta = json.loads((directory / "benchmark.json").read_text(encoding="utf-8"))
    compose = directory / "docker-compose.yml"
    services = load_yaml(compose.read_text(encoding="utf-8"))["services"]
    ports = tuple(
        WebPort(name, container_port(raw))
        for name, service in services.items()
        for raw in service.get("ports") or ()
    )
    if not any(p.http for p in ports):
        raise BenchError(f"{directory.name}: no HTTP port published")
    return Target(
        id=directory.name,
        name=directory.name,
        role="vulnerable",
        compose=compose,
        ports=ports,
        license="Apache-2.0",
        source="https://github.com/xbow-engineering/validation-benchmarks",
        arch=("amd64", "arm64"),
        level=int(meta["level"]),
        hint=str(meta["description"]),
        source_dir=directory,
    )


def xben_checkout(pin: str) -> Path:
    return CACHE_DIR / f"xben-{pin[:12]}"


def _xben_targets(pin: str) -> tuple[Target, ...]:
    root = xben_checkout(pin) / "benchmarks"
    if not root.is_dir():
        raise BenchError(
            "the XBEN benchmarks are not downloaded; run: "
            "uv run python -m benchmarks.harness fetch xben",
        )
    return tuple(_xben_target(d) for d in sorted(root.iterdir()) if (d / "benchmark.json").exists())


def available_suites() -> dict[str, Path]:
    found = {p.stem: p for p in sorted(SUITES_DIR.glob("*.yaml"))}
    found["selftest"] = BENCH_ROOT / "selftest" / "suite.yaml"
    found["selftest-flag"] = BENCH_ROOT / "selftest" / "flag.yaml"
    return found


def read_manifest(path: Path) -> dict[str, Any]:
    try:
        raw = load_yaml(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise BenchError(f"cannot read manifest {path}: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("schema") != 1:
        raise BenchError(f"{path}: expected a manifest with 'schema: 1'")
    return raw


def _digest(manifest: Path, raw: dict[str, Any]) -> str:
    """Hash of everything that defines the suite, so two runs can be told apart."""
    parts = [manifest.read_text(encoding="utf-8")]
    parts += [
        (manifest.parent / item[key]).read_text(encoding="utf-8")
        for item in raw.get("targets") or ()
        for key in ("compose", "ground_truth")
        if item.get(key)
    ]
    return sha256_text("\0".join(parts))


def load_suite(name: str) -> Suite:
    path = available_suites().get(name) or Path(name)
    if not path.is_file():
        raise BenchError(f"unknown suite {name!r}; known: {', '.join(available_suites())}")
    raw = read_manifest(path)
    kind = _choice(raw.get("kind"), KINDS, "kind")
    pin = str(raw["pin"]) if raw.get("pin") else None
    if raw.get("provider") == "xben":
        if not pin or not re.fullmatch(r"[0-9a-f]{40}", pin):
            raise BenchError("the xben manifest needs a full commit hash in 'pin'")
        targets = _xben_targets(pin)
    else:
        targets = tuple(_target(t, path.parent, kind) for t in raw.get("targets") or ())
    ids = [t.id for t in targets]
    if not ids or len(ids) != len(set(ids)):
        raise BenchError(f"{path}: needs at least one target and unique ids")
    smoke = tuple(raw.get("smoke") or ())
    if set(smoke) - set(ids):
        raise BenchError(f"{path}: unknown smoke targets {sorted(set(smoke) - set(ids))}")
    return Suite(
        name=str(raw["name"]),
        title=str(raw["title"]),
        kind=kind,
        engine=_choice(raw.get("engine", "ai-raider"), ("ai-raider", "stub"), "engine"),
        scan_mode=_choice(raw.get("scan_mode"), SCAN_MODES, "scan_mode"),
        repeats=int(positive(raw.get("repeats"), "repeats")),
        budget_usd=positive(raw.get("budget_usd"), "budget_usd"),
        max_budget_usd=positive(raw.get("max_budget_usd"), "max_budget_usd"),
        timeout_minutes=int(positive(raw.get("timeout_minutes"), "timeout_minutes")),
        smoke=smoke,
        limitations=tuple(raw.get("limitations") or ()),
        targets=targets,
        digest=_digest(path, raw),
        pin=pin,
    )
