"""The life of a finding across runs: triage state, exit-code rules, run comparison.

Run directories hold text copied from scanned targets and may come from someone else,
so they are read as untrusted input: identities are recomputed rather than read back,
ids that could name a path are refused, and a malformed file is an error instead of
an empty result.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from airaider.core.paths import run_record_path
from airaider.core.run_files import read_text
from airaider.engagement.run import enforcement_was_lost
from airaider.report.coverage import COVERAGE_FILENAME, _entry_is_about, _skill_phrasings
from airaider.report.coverage_evidence import lacks_evidence
from airaider.report.fingerprint import (
    Identity,
    _family,
    _normalize_path,
    identify_all,
    match_identities,
)
from airaider.report.triage import (
    ACCEPTED_RISK,
    FIXED,
    OPEN,
    TriageEntry,
    TriageStore,
    utc_today,
)
from airaider.report.writer import is_safe_id


if TYPE_CHECKING:
    from datetime import date
    from pathlib import Path


# Keys this module derives. They are recomputed on every write, never trusted on read.
DERIVED_KEYS = ("fingerprint", "triage")

_MAX_JSON_BYTES = 200_000_000


class RunFilesError(ValueError):
    """A run directory is missing, malformed or unsafe to use."""


# --- triage state of findings -------------------------------------------------------

_active: TriageStore | None = None
_active_source: dict[str, Any] | None = None


def set_active_triage(store: TriageStore | None, source: dict[str, Any] | None = None) -> None:
    """Set the decisions this process applies, and where they came from (for run.json).

    Loaded once, before the scan starts: the agent may be able to write to the project
    directory, and must not be able to triage its own findings mid-run.
    """
    global _active, _active_source
    _active, _active_source = store, source


def active_triage() -> TriageStore | None:
    return _active


def active_triage_source() -> dict[str, Any] | None:
    return _active_source


_SEVERITIES = ("none", "info", "low", "medium", "high", "critical")


def _severity_objection(entry: TriageEntry, severity: Any) -> str | None:
    """Why the severity keeps a decision from hiding this finding, if it does.

    Someone who accepted a low finding did not accept a critical one in the same place.
    """
    decided, found = entry.severity.lower(), str(severity or "").strip().lower()
    if decided not in _SEVERITIES:
        return "severity_unknown"
    if found not in _SEVERITIES or _SEVERITIES.index(found) > _SEVERITIES.index(decided):
        return "severity_raised"
    return None


def _triage_view(entry: TriageEntry, today: date, severity: Any) -> dict[str, Any]:
    suppresses = entry.suppresses(today)
    objection = _severity_objection(entry, severity) if suppresses else None
    view: dict[str, Any] = {
        "state": entry.state,
        "active": not suppresses or objection is not None,
        "reason": entry.reason,
        "author": entry.author,
        "date": entry.decided.isoformat(),
        "fingerprint": entry.fingerprint,
    }
    if entry.expires:
        view["expires"] = entry.expires.isoformat()
    if entry.state == ACCEPTED_RISK and entry.expired(today):
        view["note"] = "expired"
    elif entry.state == FIXED:
        view["note"] = "observed_again"
    elif objection:
        view["note"] = objection
    return view


def annotate(
    reports: list[dict[str, Any]],
    store: TriageStore | None,
    *,
    today: date | None = None,
    run: str | None = None,
    started: str | None = None,
) -> list[dict[str, Any]]:
    """Return copies of *reports* carrying ``fingerprint`` and, with a store, ``triage``.

    Only a certain match takes over a decision. A possible match stays active and
    names the decision it resembles. With *run* and *started*, a decision made about a
    finding of that very run applies to it even if its identity is too weak to carry over
    to other runs. A run name alone can be used again, so it does not count.
    """
    identities = identify_all(reports)
    clean = [{k: v for k, v in report.items() if k not in DERIVED_KEYS} for report in reports]
    for report, identity in zip(clean, identities, strict=True):
        report["fingerprint"] = identity.fingerprint
    if store is None:
        return clean

    day = today or utc_today()
    same, possible = match_identities([entry.identity for entry in store.entries], identities)
    own: dict[tuple[str | None, str | None, str], int] = {
        (entry.run, entry.run_started, entry.fingerprint): n
        for n, entry in enumerate(store.entries)
    }
    for index, report in enumerate(clean):
        place = (f"{run}/{report.get('id')}", started, report["fingerprint"])
        if run and started and (hit := own.get(place)) is not None:
            same[index] = hit
        if index in same:
            entry = store.entries[same[index]]
            report["triage"] = _triage_view(entry, day, report.get("severity"))
            continue
        view: dict[str, Any] = {"state": OPEN, "active": True}
        if index in possible:
            view["possible_matches"] = [
                {
                    "fingerprint": store.entries[candidate].fingerprint,
                    "state": store.entries[candidate].state,
                    "reason": store.entries[candidate].reason,
                }
                for candidate in possible[index]
            ]
        report["triage"] = view
    return clean


def is_suppressed(report: dict[str, Any]) -> bool:
    """Whether an annotated finding is triaged out."""
    triage = report.get("triage")
    return isinstance(triage, dict) and triage.get("active") is False


def findings_counting_for_exit(
    reports: list[dict[str, Any]], store: TriageStore | None = None
) -> list[dict[str, Any]]:
    """The findings that may turn the exit code into 2.

    The single place for this rule. A severity threshold is a further filter over the
    returned list.
    """
    if store is None:
        return list(reports)
    annotated = annotate(reports, store)
    return [
        report for report, view in zip(reports, annotated, strict=True) if not is_suppressed(view)
    ]


def proves_absence(run_record: dict[str, Any]) -> bool:
    """Whether a finding this run did not see again may be called fixed or tested again.

    Not when the run was cut short, and not when it lost its network enforcement: every
    target looked dead from then on.
    """
    return run_record.get("status") == "completed" and not enforcement_was_lost(run_record)


# --- reading runs -------------------------------------------------------------------


@dataclass
class RunFiles:
    path: Path
    name: str
    record: dict[str, Any]
    findings: list[dict[str, Any]]
    coverage: dict[str, Any] | None
    warnings: list[str] = field(default_factory=list)
    #: Reports the agents withdrew as disproved: id to title and reason.
    withdrawn: dict[str, str] = field(default_factory=dict)

    @property
    def started(self) -> str:
        """The start time, which tells two runs with one name apart."""
        value = self.record.get("start_time")
        return value.strip()[:40] if isinstance(value, str) else ""


def _read_json(path: Path) -> Any:
    try:
        if path.stat().st_size > _MAX_JSON_BYTES:
            raise RunFilesError(f"{path} is too large")
        return json.loads(read_text(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise RunFilesError(f"Cannot read {path}: {exc}") from exc


def check_findings(data: Any, source: str) -> list[dict[str, Any]]:
    """Validate a findings list: objects with unique ids that are safe as file names."""
    if not isinstance(data, list):
        raise RunFilesError(f"{source} is not a list of findings")
    seen: set[str] = set()
    for index, finding in enumerate(data, start=1):
        if not isinstance(finding, dict):
            raise RunFilesError(f"{source}: finding {index} is not an object")
        finding_id = finding.get("id")
        if not is_safe_id(finding_id):
            raise RunFilesError(f"{source}: finding {index} has an unsafe or missing id")
        if finding_id in seen:
            raise RunFilesError(f"{source}: finding id {finding_id} appears twice")
        seen.add(str(finding_id))
    return data


def _withdrawn(record: dict[str, Any]) -> dict[str, str]:
    entries = record.get("deleted_vulnerability_reports")
    withdrawn: dict[str, str] = {}
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and is_safe_id(entry.get("id")):
            parts = (entry.get("title"), entry.get("reason"))
            withdrawn[entry["id"]] = ": ".join(str(part)[:300] for part in parts if part)
    return withdrawn


def without_withdrawn(
    record: dict[str, Any], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Drop reports an agent withdrew. Ids are never reissued, so a listed one is stale."""
    withdrawn = _withdrawn(record)
    return [finding for finding in findings if str(finding.get("id")) not in withdrawn]


def load_run(run_dir: Path) -> RunFiles:
    """Read a finished run's record, findings and coverage."""
    record_path = run_record_path(run_dir)
    if not record_path.is_file():
        raise RunFilesError(f"No run found at {run_dir} (missing run.json)")
    record = _read_json(record_path)
    if not isinstance(record, dict):
        raise RunFilesError(f"{record_path} is not an object")

    warnings: list[str] = []
    coverage: dict[str, Any] | None = None
    coverage_path = run_dir / COVERAGE_FILENAME
    if coverage_path.is_file():
        try:
            raw = _read_json(coverage_path)
        except RunFilesError as exc:
            warnings.append(str(exc))
        else:
            if isinstance(raw, dict) and isinstance(raw.get("entries"), list):
                coverage = raw
            else:
                warnings.append(f"{coverage_path} is malformed and was ignored")

    findings_path = run_dir / "vulnerabilities.json"
    findings: list[dict[str, Any]] = []
    if findings_path.is_file():
        findings = check_findings(_read_json(findings_path), str(findings_path))
    else:
        # A clean run writes no findings file, so its absence is normal unless the
        # coverage record says findings were filed.
        summary = (coverage or {}).get("summary")
        filed = summary.get("findings_filed") if isinstance(summary, dict) else 0
        if filed:
            raise RunFilesError(f"{findings_path} is missing, but the run filed {filed} finding(s)")
    return RunFiles(
        path=run_dir,
        name=str(record.get("run_name") or run_dir.name),
        record=record,
        findings=without_withdrawn(record, findings),
        coverage=coverage,
        warnings=warnings,
        withdrawn=_withdrawn(record),
    )


# --- was the area tested again? -----------------------------------------------------

TESTED = "tested_again"
PARTLY = "partly_tested"
NOT_TESTED = "not_tested"
NO_DATA = "no_coverage_data"

_FAMILY_SKILLS: dict[str, tuple[str, ...]] = {
    "access": ("idor", "broken_function_level_authorization", "authentication_jwt"),
    "sqli": ("sql_injection", "nosql_injection"),
    "xss": ("xss",),
    "path": ("path_traversal_lfi_rfi",),
    "exec": ("rce", "ssti", "argument_injection"),
    "info": ("information_disclosure",),
    "secret": ("weak_password_detection", "information_disclosure"),
    "ssrf": ("ssrf",),
    "redirect": ("open_redirect",),
    "CWE-352": ("csrf",),
    "CWE-362": ("race_conditions",),
    "CWE-434": ("insecure_file_uploads",),
    "CWE-444": ("http_request_smuggling",),
    "CWE-502": ("insecure_deserialization",),
    "CWE-611": ("xxe",),
    "CWE-840": ("business_logic",),
    "CWE-915": ("mass_assignment",),
    "CWE-1321": ("prototype_pollution",),
}
_PATH_TOKEN_RE = re.compile(r"(?:https?://[^\s/,;'\"`()]+)?(/[^\s,;'\"`()]*)")
_CLOSED = frozenset({"no_issue_found", "ruled_out", "reported"})


def _names_place(identity: Identity, surface: str) -> bool:
    """Whether a free-text coverage surface names the finding's own location."""
    if identity.endpoint:
        paths = {_normalize_path(match) for match in _PATH_TOKEN_RE.findall(surface)}
        if paths & set(identity.endpoint.split(",")):
            return True
    for name in (identity.file, identity.package):
        if name and re.search(rf"(?<![\w.-]){re.escape(name.lower())}(?![\w-])", surface.lower()):
            return True
    return False


def _about_weakness(identity: Identity, entry: dict[str, Any]) -> bool:
    if identity.kind == "dependency":
        phrasings = [["dependenc"], ["cve"], ["package"], ["component"]]
        return _entry_is_about(entry, phrasings)
    skills = _FAMILY_SKILLS.get(_family(identity.weakness))
    if skills:
        return _entry_is_about(entry, [p for skill in skills for p in _skill_phrasings(skill)])
    keyword = identity.weakness.removeprefix("class:").split()
    return bool(keyword) and _entry_is_about(entry, [[word.lower() for word in keyword]])


def retest_status(identity: Identity, coverage: dict[str, Any] | None) -> tuple[str, str]:
    """Say whether a run looked at this finding's area again: ``(status, evidence)``.

    The answer comes from the agents' own coverage notes, so even ``tested_again``
    means "looked and did not report it", never "fixed".
    """
    if coverage is None:
        return NO_DATA, ""
    best: tuple[str, str] = (NOT_TESTED, "")
    for entry in coverage.get("entries", []):
        if not isinstance(entry, dict):
            continue
        place = _names_place(identity, str(entry.get("surface", "")))
        weakness = _about_weakness(identity, entry)
        if not (place or weakness) or entry.get("outcome") == "not_applicable":
            continue
        note = " - ".join(
            str(entry.get(key))
            for key in ("surface", "risk_area", "outcome", "evidence")
            if entry.get(key)
        )[:500]
        if place and weakness and entry.get("outcome") in _CLOSED and not lacks_evidence(entry):
            return TESTED, note
        if best[0] == NOT_TESTED:
            best = (PARTLY, note)
    return best


# --- comparison ---------------------------------------------------------------------


def _summary(finding: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "title", "severity", "cwe", "cve", "target", "endpoint", "method")
    data = {key: finding[key] for key in (*keys, *DERIVED_KEYS) if finding.get(key)}
    locations = finding.get("code_locations")
    if isinstance(locations, list) and locations and isinstance(locations[0], dict):
        first = locations[0]
        data["location"] = f"{first.get('file', '')}:{first.get('start_line', '')}"
    return data


def _targets(record: dict[str, Any]) -> set[str]:
    targets = record.get("targets_info")
    return {
        str(target.get("original"))
        for target in (targets if isinstance(targets, list) else [])
        if isinstance(target, dict)
    }


def _comparison_caveats(old: RunFiles, new: RunFiles) -> list[str]:
    caveats = [*old.warnings, *new.warnings]
    if missing := sorted(_targets(old.record) - _targets(new.record)):
        caveats.append(f"The new run did not include these targets: {', '.join(missing)}")
    if new.record.get("status") != "completed":
        caveats.append(f"The new run did not complete (status: {new.record.get('status')}).")
    for label, run in (("old", old), ("new", new)):
        if enforcement_was_lost(run.record):
            caveats.append(
                f"The {label} run lost its network enforcement, so targets were out of reach for "
                "part of it. What it did not report was not necessarily absent."
            )
        caveats.extend(
            f"The {label} run withdrew {finding_id} as disproved ({detail})."
            for finding_id, detail in run.withdrawn.items()
        )
    completeness = (new.coverage or {}).get("completeness")
    if isinstance(completeness, dict) and isinstance(completeness.get("caveats"), list):
        caveats.extend(str(caveat) for caveat in completeness["caveats"])
    diff_scope = new.record.get("diff_scope")
    if isinstance(diff_scope, dict) and diff_scope.get("active"):
        caveats.append("The new run was limited to changed files.")
    return caveats


def compare_runs(
    old: RunFiles,
    new: RunFiles,
    *,
    store: TriageStore | None = None,
    verdicts: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Sort findings of two runs into new, still present, possible match, not observed.

    ``verdicts`` are the retest results of *new*, keyed by finding id of *old*, when
    *new* is a retest of *old*: such a run records verdicts instead of filing the old
    findings again.
    """
    verdicts = verdicts or {}
    old_findings, new_findings = annotate(old.findings, store), annotate(new.findings, store)
    old_ids, new_ids = identify_all(old.findings), identify_all(new.findings)
    same, possible = match_identities(old_ids, new_ids)

    present: list[dict[str, Any]] = [
        {"old": _summary(old_findings[o]), "new": _summary(new_findings[n])}
        for n, o in sorted(same.items())
    ]
    matched_old = set(same.values())
    possible_pairs: list[dict[str, Any]] = [
        {
            "new": _summary(new_findings[n]),
            "old": [_summary(old_findings[o]) for o in candidates if o not in matched_old],
        }
        for n, candidates in sorted(possible.items())
    ]
    possible_pairs = [pair for pair in possible_pairs if pair["old"]]
    paired_new = {pair["new"]["id"] for pair in possible_pairs}
    maybe_old = {candidate["id"] for pair in possible_pairs for candidate in pair["old"]}
    fresh = [
        _summary(finding)
        for index, finding in enumerate(new_findings)
        if index not in same and finding["id"] not in paired_new
    ]

    not_observed: list[dict[str, Any]] = []
    for index, finding in enumerate(old_findings):
        if index in matched_old or finding["id"] in maybe_old:
            continue
        item = _summary(finding)
        verdict = verdicts.get(finding["id"])
        if verdict and verdict.get("verdict") == "still_vulnerable":
            present.append({"old": item, "new": None, "retest": verdict})
            continue
        if enforcement_was_lost(new.record):
            status, evidence = NOT_TESTED, ""
        else:
            status, evidence = retest_status(old_ids[index], new.coverage)
        item["area"] = status
        if evidence:
            item["area_evidence"] = evidence
        if verdict:
            item["retest"] = verdict
        not_observed.append(item)

    return {
        "schema_version": 1,
        "old_run": old.name,
        "new_run": new.name,
        "summary": {
            "new": len(fresh),
            "still_present": len(present),
            "possible_match": len(possible_pairs),
            "not_observed": len(not_observed),
        },
        "new": fresh,
        "still_present": present,
        "possible_match": possible_pairs,
        "not_observed": not_observed,
        "caveats": _comparison_caveats(old, new),
    }
