"""Read the engagement policy recorded in run.json, if there is one.

This is the only place in the report code that knows its shape. ``airaider.engagement``
records the exact policy file as text; it is read here without importing that package, so
reports of older runs, or of a build without it, simply have no policy section. Anything
unexpected is left out rather than raised: the policy was enforced before the scan, and the
report only describes it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml


RUN_RECORD_KEY = "engagement"
_MAX_TEXT = 1_000_000


@dataclass
class EngagementView:
    name: str = ""
    client: str = ""
    reference: str = ""
    authorization: str = ""
    in_scope: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    window: str = ""
    forbidden: list[str] = field(default_factory=list)
    rate_limit: str = ""
    sha256: str = ""


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return "" if value is None or isinstance(value, dict | list | bool) else str(value).strip()


def _rule(entry: Any) -> str:
    """A host, network or path entry: a plain string, or a mapping with more detail."""
    if not isinstance(entry, dict):
        return _text(entry)
    what = _text(entry.get("host") or entry.get("cidr"))
    if path := _text(entry.get("path")):
        what = f"{what}{path}" if what else path
    ports = ", ".join(_text(port) for port in _list(entry.get("ports")))
    return f"{what}:{ports}" if what and ports else what


def _rules(section: dict[str, Any], *keys: str) -> list[str]:
    return [rule for key in keys for entry in _list(section.get(key)) if (rule := _rule(entry))]


def _ports(section: dict[str, Any]) -> list[str]:
    ports = ", ".join(_text(port) for port in _list(section.get("ports")))
    return [f"ports {ports}"] if ports else []


def _window(raw: Any) -> str:
    if not isinstance(raw, dict):
        return _text(raw)
    daily = _mapping(raw.get("daily"))
    parts = [
        " - ".join(filter(None, (_text(raw.get("start")), _text(raw.get("end"))))),
        " - ".join(filter(None, (_text(daily.get("start")), _text(daily.get("end"))))),
        ", ".join(_text(day) for day in _list(raw.get("days"))),
        _text(raw.get("timezone")),
    ]
    return "; ".join(part for part in parts if part)


def read_engagement(run_record: dict[str, Any]) -> EngagementView | None:
    record = run_record.get(RUN_RECORD_KEY)
    if not isinstance(record, dict) or not record:
        return None
    document: Any = record
    if isinstance(text := record.get("document"), str):
        try:
            document = yaml.safe_load(text[:_MAX_TEXT])
        except (yaml.YAMLError, ValueError, RecursionError):
            document = {}
    elif isinstance(text, dict):
        document = text
    document = _mapping(document)
    info = document.get("engagement")
    info = info if isinstance(info, dict) else document
    scope, exclusions = _mapping(document.get("scope")), _mapping(document.get("exclusions"))
    limits = _mapping(document.get("limits"))
    return EngagementView(
        name=_text(info.get("name")),
        client=_text(info.get("client")),
        reference=_text(info.get("reference")),
        authorization=_text(document.get("authorization")),
        in_scope=_rules(scope, "hosts", "networks", "repositories", "local_paths") + _ports(scope),
        excluded=_rules(exclusions, "hosts", "networks", "paths") + _ports(exclusions),
        window=_window(document.get("testing_window")),
        forbidden=[_text(action) for action in _list(document.get("forbidden_actions"))],
        rate_limit=_text(limits.get("max_requests_per_second")),
        sha256=_text(record.get("sha256")),
    )


__all__ = ["RUN_RECORD_KEY", "EngagementView", "read_engagement"]
