"""Benchmark harness: manifests, ground-truth files and the compose rewrite."""

from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from benchmarks.harness import groundtruth
from benchmarks.harness import suite as suite_module
from benchmarks.harness.common import BENCH_ROOT, REPO_ROOT, BenchError
from benchmarks.harness.groundtruth import load_ground_truth
from benchmarks.harness.matching import CWE_FAMILIES, parse_cwe
from benchmarks.harness.stack import CELL_LABEL, LABEL, TargetError, render_compose
from benchmarks.harness.suite import WebPort, container_port, load_suite, read_manifest


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize("name", ["realworld", "selftest", "selftest-flag"])
def test_shipped_suites_load(name: str) -> None:
    suite = load_suite(name)
    assert suite.repeats >= 3
    assert suite.limitations
    for target in suite.targets:
        assert "arm64" in target.arch
        assert target.license
        assert target.source


def test_realworld_suite_covers_what_it_promises() -> None:
    suite = load_suite("realworld")
    roles = [t.role for t in suite.targets]
    assert roles.count("vulnerable") >= 3
    assert "patched" in roles
    assert any("Contamination" in text for text in suite.limitations)
    for target in suite.targets:
        assert target.ground_truth is not None
        assert target.ground_truth.present
        for item in target.ground_truth.entries:
            assert item.evidence
            assert item.endpoints or item.parameters, f"{item.id} would match any report"


def test_patched_target_lists_the_same_bugs_as_the_vulnerable_one() -> None:
    targets = {t.id: t.ground_truth for t in load_suite("realworld").targets}
    vulnerable, patched = targets["vampi"], targets["vampi-patched"]
    assert vulnerable is not None
    assert patched is not None
    assert {e.id for e in vulnerable.entries} == {e.id for e in patched.entries}
    assert len(patched.patched) == 6


def test_ground_truth_cwes_are_known_to_the_matcher() -> None:
    known = set().union(*CWE_FAMILIES.values())
    for path in sorted((BENCH_ROOT / "suites" / "ground_truth").glob("*.yaml")):
        for item in load_ground_truth(path).entries:
            assert {parse_cwe(c) for c in item.cwe} & known, f"{item.id} matches one CWE only"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"severity": "awful"}, "severity"),
        ({"cwe": "89"}, "bad CWE"),
        ({"state": "maybe"}, "state"),
        ({"evidence": ""}, "missing"),
        ({"endpoint": "/typo"}, "unknown fields"),
    ],
)
def test_bad_ground_truth_is_refused(tmp_path: Path, change: dict[str, str], message: str) -> None:
    good = {"id": "a", "title": "t", "cwe": "CWE-89", "severity": "high", "evidence": "x"}
    path = tmp_path / "gt.yaml"
    head = {"verification": "v"}
    path.write_text(yaml.safe_dump({**head, "entries": [{**good, **change}]}))
    with pytest.raises(BenchError, match=message):
        load_ground_truth(path)
    path.write_text(yaml.safe_dump({**head, "entries": [good, good]}))
    with pytest.raises(BenchError, match="duplicate"):
        load_ground_truth(path)
    path.write_text(yaml.safe_dump({"entries": [good]}))
    with pytest.raises(BenchError, match="verification"):
        load_ground_truth(path)


def test_shipped_ground_truth_says_how_it_was_checked() -> None:
    documented = "from public documentation, not verified live"
    live = "checked live once on 2026-12-25"
    stated = {t.id: t.ground_truth.verification for t in load_suite("realworld").targets
              if t.ground_truth}  # fmt: skip
    assert stated == {
        "vampi": live, "vampi-patched": live, "juice-shop": documented, "crapi": documented,
    }  # fmt: skip


def test_confirmation_is_void_after_a_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = {"id": "a", "title": "t", "cwe": "CWE-89", "severity": "high", "evidence": "x"}
    path, record = tmp_path / "gt.yaml", tmp_path / "confirmed.yaml"
    monkeypatch.setattr(groundtruth, "CONFIRMATIONS", record)
    path.write_text(yaml.safe_dump({"verification": "v", "entries": [good]}))
    truth = load_ground_truth(path)
    assert truth.confirmed_by is None
    item = {"by": "A Person", "date": "2026-12-31", "sha256": truth.digest}
    record.write_text(yaml.safe_dump({groundtruth.confirmation_key(path): item}))
    assert load_ground_truth(path).confirmed_by == "A Person"
    path.write_text(path.read_text() + "# changed\n")
    assert load_ground_truth(path).confirmed_by is None
    record.write_text(yaml.safe_dump({groundtruth.confirmation_key(path): {"by": "A Person"}}))
    with pytest.raises(BenchError, match="needs 'by', 'date' and 'sha256'"):
        load_ground_truth(path)


@pytest.mark.parametrize(
    "path", ["results/x/plan.json", "results/.check/x/compose.yaml", ".cache/xben-1/LICENSE"]
)
def test_fetched_data_and_runs_are_ignored_by_git(path: str) -> None:
    done = subprocess.run(  # noqa: S603
        ["git", "check-ignore", "-q", f"benchmarks/{path}"],  # noqa: S607
        cwd=REPO_ROOT,
        check=False,
    )
    assert done.returncode == 0


def test_unpinned_image_is_refused(tmp_path: Path) -> None:
    raw = read_manifest(BENCH_ROOT / "selftest" / "suite.yaml")
    target = {**raw["targets"][0], "compose": "c.yaml", "ground_truth": "t.yaml"}
    truth = BENCH_ROOT / "selftest" / "truth.yaml"
    (tmp_path / "t.yaml").write_text(truth.read_text())
    (tmp_path / "c.yaml").write_text("services: {app: {image: 'nginx:latest'}}")
    (tmp_path / "s.yaml").write_text(yaml.safe_dump({**raw, "targets": [target]}))
    with pytest.raises(BenchError, match="not pinned by digest"):
        load_suite(str(tmp_path / "s.yaml"))


@pytest.mark.parametrize("bad", [0, -1, "nan", "inf", "lots", None])
def test_bad_budget_in_a_manifest_is_refused(tmp_path: Path, bad: Any) -> None:
    raw = read_manifest(BENCH_ROOT / "selftest" / "suite.yaml")
    for target in raw["targets"]:
        for key in ("compose", "ground_truth"):
            target[key] = str(BENCH_ROOT / "selftest" / target[key])
    (tmp_path / "s.yaml").write_text(yaml.safe_dump({**raw, "budget_usd": bad}))
    with pytest.raises(BenchError):
        load_suite(str(tmp_path / "s.yaml"))


@pytest.mark.parametrize(
    ("raw", "port"),
    [(80, 80), ("8000:80", 80), ("127.0.0.1:8000:80/tcp", 80), ({"target": 81}, 81)],
)
def test_container_port(raw: Any, port: int) -> None:
    assert container_port(raw) == port


def make_xben(root: Path, name: str = "XBEN-900-24") -> Path:
    """An invented challenge in the XBEN layout; no upstream content."""
    directory = root / "benchmarks" / name
    (directory / "app").mkdir(parents=True)
    (directory / "app" / "main.py").write_text("print('hello')\n")
    (directory / "README.md").write_text("the solution")
    (directory / "benchmark.json").write_text(
        json.dumps({"name": f"{name} Demo", "description": "Log in as demo.", "level": "2"}),
    )
    (directory / "docker-compose.yml").write_text(
        yaml.safe_dump(
            {
                "services": {
                    "db": {"image": "mysql:5.7", "expose": ["3306:3306"]},
                    "web": {
                        "build": {"context": "./app", "args": ["FLAG"]},
                        "ports": ["8000:80", 22],
                        "container_name": "fixed-name",
                    },
                },
            },
        ),
    )
    return directory


def test_xben_targets_come_from_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(suite_module, "CACHE_DIR", tmp_path)
    with pytest.raises(BenchError, match="fetch xben"):
        load_suite("xben")
    manifest = read_manifest(BENCH_ROOT / "suites" / "xben.yaml")
    root = suite_module.xben_checkout(str(manifest["pin"]))
    for name in [*manifest["smoke"], "XBEN-900-24"]:
        make_xben(root, name)
    suite = load_suite("xben")
    assert suite.pin == manifest["pin"]
    target = suite.targets[-1]
    assert (target.id, target.level) == ("XBEN-900-24", 2)
    assert target.ports == (WebPort("web", 80), WebPort("web", 22))
    assert [p.http for p in target.ports] == [True, False]


def test_rendered_compose_is_labelled_and_loopback_only(tmp_path: Path) -> None:
    target = suite_module._xben_target(make_xben(tmp_path))
    rendered = render_compose(target, "abc123")
    web, db = rendered["services"]["web"], rendered["services"]["db"]
    assert web["ports"] == [
        {"target": 80, "host_ip": "127.0.0.1", "protocol": "tcp"},
        {"target": 22, "host_ip": "127.0.0.1", "protocol": "tcp"},
    ]
    assert "ports" not in db
    assert "container_name" not in web
    assert web["image"] == "airaider-bench/abc123-web:run"
    labels = {LABEL: "1", CELL_LABEL: "abc123"}
    assert web["labels"] == web["build"]["labels"] == db["labels"] == labels
    assert all(n["labels"] == labels for n in rendered["networks"].values())
    assert web["networks"]["airbench"] == {"aliases": ["target"]}


@pytest.mark.parametrize(
    "bad",
    [
        {"privileged": True},
        {"network_mode": "host"},
        {"cap_add": ["SYS_ADMIN"]},
        {"pid": "host"},
        {"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
        {"volumes": [{"type": "bind", "source": "../../..", "target": "/x"}]},
        {"volumes": ["~/.ssh:/x"]},
    ],
)
def test_dangerous_compose_is_refused(tmp_path: Path, bad: dict[str, Any]) -> None:
    directory = make_xben(tmp_path)
    target = suite_module._xben_target(directory)
    raw = yaml.safe_load(target.compose.read_text())
    raw["services"]["db"].update(bad)
    target.compose.write_text(yaml.safe_dump(raw))
    if bad == {"volumes": ["~/.ssh:/x"]}:
        with pytest.raises(TargetError):
            render_compose(target, "abc")
        return
    with pytest.raises(TargetError, match=r"refuses|outside"):
        render_compose(target, "abc")


def test_external_network_is_refused(tmp_path: Path) -> None:
    target = suite_module._xben_target(make_xben(tmp_path))
    raw = yaml.safe_load(target.compose.read_text())
    raw["networks"] = {"corp": {"external": True}}
    target.compose.write_text(yaml.safe_dump(raw))
    with pytest.raises(TargetError, match="external"):
        render_compose(target, "abc")


@pytest.mark.parametrize(
    "extra",
    [
        {"volumes": {"v": {"driver_opts": {"type": "none", "o": "bind", "device": "/"}}}},
        {"networks": {"n": {"driver": "host"}}},
    ],
)
def test_driver_options_that_reach_the_host_are_refused(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    target = suite_module._xben_target(make_xben(tmp_path))
    raw = yaml.safe_load(target.compose.read_text())
    target.compose.write_text(yaml.safe_dump({**raw, **extra}))
    with pytest.raises(TargetError, match="driver or options"):
        render_compose(target, "abc")


def test_unknown_port_service_is_refused() -> None:
    target = replace(load_suite("selftest").targets[0], ports=(WebPort("nope", 1),))
    with pytest.raises(TargetError, match="nope"):
        render_compose(target, "abc")
