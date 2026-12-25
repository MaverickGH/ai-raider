"""Map findings to security standards from versioned data files, never from model text.

The only inputs are the finding's CWE id, whether it is a vulnerable dependency, and
whether it names an API endpoint. The tables next to this module state their source,
edition and the date they were checked. A weakness without an entry is "not mapped":
an auditor can work with a gap, but not with a guessed reference.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any


TOP10, API, WSTG, ASVS, PCI = "owasp_top10", "owasp_api", "owasp_wstg", "owasp_asvs", "pci_dss"
_FILES = {
    TOP10: "owasp_top10_2025.json",
    API: "owasp_api_2023.json",
    WSTG: "owasp_wstg_4_2.json",
    ASVS: "owasp_asvs_5_0_0.json",
    PCI: "pci_dss_4_0_1.json",
}
#: "Dependency on Vulnerable Third-Party Component". A vulnerable package is mapped as such;
#: the CWE of the upstream bug describes somebody else's code.
_DEPENDENCY_CWE = "CWE-1395"
_CWE_RE = re.compile(r"^\s*CWE-0*(\d{1,6})\b", re.IGNORECASE)
_API_PATH_RE = re.compile(
    r"/(?:api|apis|rest|graphql|graphiql|jsonrpc|rpc|v\d{1,2})(?:[/?#.\s]|$)|://api\.",
    re.IGNORECASE,
)
_TEST_ID_RE = re.compile(r"\bWSTG-[A-Z]{4}-\d{2}\b", re.IGNORECASE)


@dataclass(frozen=True)
class Reference:
    id: str
    title: str


@dataclass(frozen=True)
class Mapping:
    standard: str
    name: str
    version: str
    references: tuple[Reference, ...]


@cache
def _load(filename: str) -> dict[str, Any]:
    path = Path(__file__).with_name(filename)
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def catalog(standard: str) -> dict[str, Any]:
    return _load(_FILES[standard])


def editions() -> list[tuple[str, str, str]]:
    """``(name, version, source URL)`` of every standard in use."""
    data = [catalog(standard) for standard in _FILES]
    return [(item["name"], item["version"], item["source"]) for item in data]


def cwe_of(report: dict[str, Any]) -> str | None:
    match = _CWE_RE.match(str(report.get("cwe") or ""))
    return f"CWE-{match.group(1)}" if match else None


def _is_dependency(report: dict[str, Any]) -> bool:
    return report.get("finding_class") == "dependency_cve" or bool(
        report.get("dependency_metadata")
    )


def _is_api(report: dict[str, Any]) -> bool:
    text = f"{report.get('endpoint') or ''} "
    return bool(report.get("endpoint")) and _API_PATH_RE.search(text) is not None


def _ids_for(standard: str, cwe: str) -> list[str]:
    """Identifiers for a CWE, or for its nearest parent that the standard knows."""
    table: dict[str, list[str]] = catalog(standard)["cwe"]
    parents: dict[str, str] = _load("cwe_parents.json")["parents"]
    current: str | None = cwe
    while current is not None:
        if current in table:
            return table[current]
        current = parents.get(current)
    return []


def map_finding(report: dict[str, Any]) -> list[Mapping]:
    """References of a finding for every standard; an empty tuple means not mapped."""
    cwe = _DEPENDENCY_CWE if _is_dependency(report) else cwe_of(report)
    mappings: list[Mapping] = []
    for standard in _FILES:
        data = catalog(standard)
        ids = _ids_for(standard, cwe) if cwe else []
        if standard == API and not _is_api(report):
            ids = []
        references = tuple(
            Reference(data["id_format"].format(id=item), data["items"][item]) for item in ids
        )
        mappings.append(Mapping(standard, data["name"], data["version"], references))
    return mappings


# --- risk areas of the coverage ledger ----------------------------------------------


@cache
def _phrases() -> list[tuple[tuple[str, ...], str, tuple[str, ...]]]:
    """``(words, category, test ids)``, longest phrase first."""
    data = catalog(WSTG)
    rows = [
        (tuple(phrase.split()), tests[0][5:9], tuple(tests))
        for phrase, tests in data["risk_areas"].items()
    ]
    rows += [
        (tuple(phrase.split()), category, ())
        for phrase, category in data["risk_areas_category_only"].items()
    ]
    return sorted(rows, key=lambda row: (-len(row[0]), row[0]))


def wstg_of_risk_area(text: str) -> dict[str, set[str]]:
    """WSTG categories named by a risk area, each with the tests it names exactly.

    Whole phrases only, and each word counts once, so "object level authorization" does not
    also count as general authorization, and "source" never reads as "rce".
    """
    tests: dict[str, str] = catalog(WSTG)["items"]
    found: dict[str, set[str]] = {}
    for match in _TEST_ID_RE.findall(text):
        test = match.upper()
        if test in tests:
            found.setdefault(test[5:9], set()).add(test)
    words: list[str | None] = [*re.findall(r"[a-z0-9]+", _TEST_ID_RE.sub(" ", text).lower())]
    for phrase, category, ids in _phrases():
        size = len(phrase)
        for start in range(len(words) - size + 1):
            if tuple(words[start : start + size]) == phrase:
                words[start : start + size] = [None] * size
                found.setdefault(category, set()).update(ids)
    return found


__all__ = [
    "API",
    "ASVS",
    "PCI",
    "TOP10",
    "WSTG",
    "Mapping",
    "Reference",
    "catalog",
    "cwe_of",
    "editions",
    "map_finding",
    "wstg_of_risk_area",
]
