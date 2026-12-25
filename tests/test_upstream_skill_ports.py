"""Skills ported from upstream load, and names already in use keep working."""

from __future__ import annotations

import subprocess
import sys

import pytest

from airaider.report.coverage import skill_coverage_gaps
from airaider.skills import get_all_skill_names, load_skills, validate_requested_skills


@pytest.mark.parametrize("name", ["internal_network", "query_language_injection", "opengrep"])
def test_ported_skill_loads_by_name(name: str) -> None:
    assert name in get_all_skill_names()
    assert validate_requested_skills([name]) is None
    [content] = load_skills([name]).values()
    assert "strix" not in content.lower()


@pytest.mark.parametrize("name", ["semgrep", "spring", "active_directory", "nosql_injection"])
def test_existing_skill_names_still_resolve(name: str) -> None:
    assert validate_requested_skills([name]) is None
    assert load_skills([name])


def test_opengrep_falls_back_to_the_scanner_the_image_ships() -> None:
    [content] = load_skills(["opengrep"]).values()
    assert "command -v opengrep" in content
    assert "`semgrep` skill" in content


def test_query_language_findings_count_as_coverage_of_the_skill() -> None:
    agents = [{"agent_id": "a1", "agent_name": "QL", "skills": ["query_language_injection"]}]
    entry = {"risk_area": "LDAP injection in /search", "surface": "/search", "outcome": "reported"}

    assert skill_coverage_gaps([], agents) != []
    assert skill_coverage_gaps([entry], agents) == []


def test_importing_the_package_keeps_litellm_from_loading_dotenv() -> None:
    code = "import airaider, os; print(os.environ['LITELLM_MODE'])"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, env={}
    )
    assert done.stdout.strip() == "PRODUCTION"
