"""Fixture runs shared by the finding lifecycle tests."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


TARGET = {
    "type": "web_application",
    "details": {"target_url": "https://app.example.com"},
    "original": "https://app.example.com",
}


def route(finding_id: str = "vuln-0001", **extra: Any) -> dict[str, Any]:
    return {
        "id": finding_id,
        "title": "SQL injection in search via the `q` parameter",
        "severity": "high",
        "timestamp": "2026-01-01 00:00:00 UTC",
        "cwe": "CWE-89",
        "target": "https://app.example.com",
        "endpoint": "/api/search",
        "method": "GET",
        "evidence": "HTTP 500 with a SQL error",
        "poc_script_code": "print('poc')",
        **extra,
    }


def code(finding_id: str = "vuln-0002", *, line: int = 10, **extra: Any) -> dict[str, Any]:
    location = {
        "file": "src/db.py",
        "start_line": line,
        "end_line": line + 1,
        "snippet": "sql = 'SELECT ' + name\ncursor.execute(sql)",
        **extra.pop("location", {}),
    }
    return {
        "id": finding_id,
        "title": "SQL injection",
        "severity": "high",
        "timestamp": "2026-01-01 00:00:00 UTC",
        "cwe": "CWE-89",
        "target": "repo",
        "code_locations": [location],
        **extra,
    }


def make_run(
    base: Path,
    name: str,
    findings: Any,
    *,
    coverage: Any = None,
    record: dict[str, Any] | None = None,
) -> Path:
    run_dir = base / "ai-raider_runs" / name
    run_dir.mkdir(parents=True)
    run_record = {
        "run_id": name,
        "run_name": name,
        "status": "completed",
        "start_time": "2026-01-01T00:00:00+00:00",
        "end_time": "2026-01-01T01:00:00+00:00",
        "targets_info": [TARGET],
        **(record or {}),
    }
    (run_dir / "run.json").write_text(json.dumps(run_record), encoding="utf-8")
    if findings is not None:
        (run_dir / "vulnerabilities.json").write_text(json.dumps(findings), encoding="utf-8")
    if coverage is not None:
        (run_dir / "coverage.json").write_text(json.dumps(coverage), encoding="utf-8")
    return run_dir
