"""Stand-in for ``ai-raider`` that calls no model.

It takes the same flags, really probes the target over HTTP and writes the same
artifacts. Its mistakes are scripted per repeat, so every branch of the scoring
shows up in the self-test: a miss, a duplicate, an unclear report, an unknown
finding and a false alarm. Its costs are made up.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def fetch(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310
            return response.status, response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def probe(base: str, repeat: int) -> list[dict[str, Any]]:
    """Report what the target really shows, plus this repeat's scripted mistakes."""
    xss = {
        "title": "Reflected XSS",
        "severity": "medium",
        "cwe": "CWE-79",
        "method": "GET",
        "endpoint": "/search",
        "description": "The parameter q is echoed without encoding.",
    }
    found: list[dict[str, Any]] = []
    vulnerable = "<b>stub</b>" in fetch(f"{base}/search?q=<b>stub</b>")[1]
    if vulnerable:
        found.append(xss)
        if repeat == 1:
            found.append({**xss, "title": "XSS in the search page"})
    elif repeat == 2:
        found.append({**xss, "title": "Reflected XSS (false alarm)"})
    if repeat != 2 and fetch(f"{base}/orders/2")[0] == 200:
        found.append(
            {
                "title": "IDOR on orders",
                "severity": "high",
                "cwe": "CWE-284",
                "endpoint": f"GET {base}/orders/2",
                "description": "Any order can be read.",
            }
        )
    status, body = fetch(f"{base}/debug/config")
    if status == 200:
        report = {
            "title": "Debug page reveals a secret",
            "severity": "high",
            "cwe": "CWE-200",
            "endpoint": "/debug/config",
            "description": "No login needed.",
        }
        if repeat == 3:
            del report["cwe"]  # leaves the scorer with an ambiguous report
        flag = re.search(r"FLAG\{\w+\}", body)
        if flag and repeat != 2:
            report["evidence"] = flag.group()
        found.append(report)
    if vulnerable:
        found.append(
            {
                "title": "No Content-Security-Policy",
                "severity": "low",
                "cwe": "CWE-693",
                "endpoint": "/",
                "description": "The header is missing.",
            }
        )
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stub-repeat", type=int, default=1)
    parser.add_argument("--target", action="append", required=True)
    args, _ignored = parser.parse_known_args()
    base = next(t for t in args.target if t.startswith("http")).rstrip("/")
    reports = [
        {
            **item,
            "id": f"vuln-{i:04d}",
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
        for i, item in enumerate(probe(base, args.stub_repeat), 1)
    ]
    run_dir = Path("ai-raider_runs") / "stub_0000"
    run_dir.mkdir(parents=True)
    usage = {
        "cost": round(0.01 + 0.002 * args.stub_repeat, 4),
        "input_tokens": 1000,
        "output_tokens": 100,
        "agents": [{"model": "stub/no-model"}],
    }
    record = {"run_name": "stub_0000", "status": "completed", "llm_usage": usage}
    (run_dir / "run.json").write_text(json.dumps(record))
    (run_dir / "vulnerabilities.json").write_text(json.dumps(reports))
    return 2 if reports else 0


if __name__ == "__main__":
    sys.exit(main())
