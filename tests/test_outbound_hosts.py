"""Every host written into the package is known, and none belongs to upstream.

"Nothing leaves your machine" holds only while no code path has a destination the
operator did not choose. A new host in the source fails here until someone adds it
to ``ALLOWED_HOSTS`` with a reason and, when the program contacts it by itself, to
``docs/advanced/network.mdx``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Self

import pytest
import requests

from airaider.config import load_settings
from airaider.config.settings import TelemetrySettings
from airaider.telemetry import posthog, scarf


REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE = REPO_ROOT / "airaider"
NETWORK_DOC = REPO_ROOT / "docs/advanced/network.mdx"

# Hosts the program itself contacts. Each must be listed in the network page.
CONTACTED_HOSTS = {
    "api.exa.ai": "web search, only with EXA_API_KEY",
    "api.getpostman.com": "Postman targets, only with POSTMAN_API_KEY",
    "api.github.com": "update check of this project's releases",
    "api.openai.com": "token claim name of the ChatGPT sign-in",
    "api.perplexity.ai": "web search, only with PERPLEXITY_API_KEY",
    "auth.openai.com": "ChatGPT sign-in, only after `ai-raider auth login`",
    "chatgpt.com": "models of a ChatGPT subscription",
    "github.com": "release download on --update, and links to this project",
}

# Hosts that tools of the --tools image contact besides the account under test. They are not
# written in this package, so nothing finds a new one by itself: look again when a tool is updated.
IMAGE_TOOL_HOSTS = {
    "azcliprod.blob.core.windows.net": "az --version",
    "ip-ranges.amazonaws.com": "one AWS check of Prowler",
    "metadata.google.internal": "gcloud asks whether it runs on Google Cloud",
    "semgrep.dev": "opengrep with rules from the registry",
}

# Hosts that are only text: identifiers, link targets a person clicks, comments.
TEXT_ONLY_HOSTS = {
    "api-docs.deepseek.com": "source of a price in reference_prices.py",
    "api.novita.ai": "source of a price in reference_prices.py",
    "aws.amazon.com": "source of a price in reference_prices.py",
    "bitbucket.org": "viewer link to a scanned repository",
    "cloud.google.com": "source of a price in reference_prices.py",
    "cwe-api.mitre.org": "source of the bundled CWE table",
    "cwe.mitre.org": "SARIF help link",
    "docs.anthropic.com": "source of a price in reference_prices.py",
    "gitlab.com": "viewer link to a scanned repository",
    "json.schemastore.org": "SARIF schema identifier",
    "novita.ai": "source of a price in reference_prices.py",
    "openrouter.ai": "source of a price in reference_prices.py",
    "owasp.org": "source links of the bundled standards, printed in reports",
    "platform.kimi.ai": "source of a price in reference_prices.py",
    "react.dev": "message inside bundled React",
    "reactflow.dev": "attribution link inside bundled React Flow",
    "sw.kovidgoyal.net": "comment about the kitty image protocol",
    "tailwindcss.com": "license comment in the bundled CSS",
    "www.pcisecuritystandards.org": "source link of the bundled standards, printed in reports",
    "www.w3.org": "XML namespaces",
}

ALLOWED_HOSTS = CONTACTED_HOSTS | TEXT_ONLY_HOSTS

# Never allowed anywhere in the package, with or without a scheme.
FORBIDDEN = re.compile(
    r"strix\.ai|usestrix\.com|github\.com/usestrix|posthog\.com|scarf\.sh|phc_[A-Za-z0-9]{20}",
    re.IGNORECASE,
)

_URL_HOST = re.compile(r"(?:https?|wss?)://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
# Reserved for documentation and tests, or never routed off the machine.
_PLACEHOLDER = re.compile(
    r"(?:^|\.)(?:example\.(?:com|org|net)|example|test|local|internal)$|^127\.|^0\.0\.0\.0$|^app\.com$"
)
_TEXT_SUFFIXES = {
    *(".py", ".go", ".ts", ".tsx", ".js", ".css", ".html", ".md", ".jinja", ".json"),
    *(".yaml", ".yml", ".toml", ".sh", ".txt"),
}
_SKIPPED_DIRS = {"node_modules", "__pycache__", "bin"}


def _package_files() -> list[Path]:
    return [
        path
        for path in PACKAGE.rglob("*")
        if path.suffix in _TEXT_SUFFIXES
        and path.name != "package-lock.json"
        and not _SKIPPED_DIRS & set(path.relative_to(PACKAGE).parts)
    ]


def _hosts_by_file() -> dict[str, set[str]]:
    """Hosts in the program's own files; skills are reference text for the agent."""
    found: dict[str, set[str]] = {}
    for path in _package_files():
        relative = path.relative_to(PACKAGE)
        if relative.parts[0] == "skills" and path.suffix == ".md":
            continue
        if path.name.endswith("_test.go"):
            continue
        for host in _URL_HOST.findall(path.read_text(encoding="utf-8", errors="replace")):
            if not _PLACEHOLDER.search(host.lower()):
                found.setdefault(host.lower(), set()).add(str(relative))
    return found


def test_package_names_only_allowed_hosts() -> None:
    unknown = {
        host: sorted(files) for host, files in _hosts_by_file().items() if host not in ALLOWED_HOSTS
    }
    assert unknown == {}, "new hosts: document them, then add them to the allowlist"


def test_allowlist_has_no_stale_hosts() -> None:
    assert set(ALLOWED_HOSTS) - set(_hosts_by_file()) == set()


def test_package_never_names_upstream_or_analytics_hosts() -> None:
    offenders = [
        f"{path.relative_to(PACKAGE)}: {match.group(0)}"
        for path in _package_files()
        if (match := FORBIDDEN.search(path.read_text(encoding="utf-8", errors="replace")))
    ]
    assert offenders == []


def test_network_page_lists_every_contacted_host() -> None:
    page = NETWORK_DOC.read_text(encoding="utf-8")
    assert [host for host in [*CONTACTED_HOSTS, *IMAGE_TOOL_HOSTS] if host not in page] == []


def test_url_host_pattern_sees_a_planted_host() -> None:
    assert _URL_HOST.findall('default="https://app.upstream.dev/x"') == ["app.upstream.dev"]
    assert FORBIDDEN.search("https://app.strix.ai")


@pytest.mark.parametrize("configured", [False, True])
def test_telemetry_needs_a_destination(monkeypatch: pytest.MonkeyPatch, configured: bool) -> None:
    urls: list[str] = []

    class _Response:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    def fake_post(url: str, **_kwargs: object) -> _Response:
        urls.append(url)
        return _Response()

    monkeypatch.setattr(requests, "post", fake_post)
    telemetry = load_settings().telemetry
    monkeypatch.setattr(telemetry, "enabled", True)
    monkeypatch.setattr(
        telemetry, "posthog_host", "https://hog.example.com/" if configured else None
    )
    monkeypatch.setattr(telemetry, "posthog_api_key", "key" if configured else None)
    monkeypatch.setattr(
        telemetry, "scarf_endpoint", "https://scarf.example.com" if configured else None
    )

    posthog.error("scan_failed")
    scarf.error("scan_failed")

    if not configured:
        assert urls == []
        return
    assert urls[0] == "https://hog.example.com/capture/"
    assert urls[1].startswith("https://scarf.example.com/error/")


def test_telemetry_is_off_with_no_destination_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("TELEMETRY", "POSTHOG_HOST", "POSTHOG_API_KEY", "SCARF_ENDPOINT"):
        monkeypatch.delenv(f"AIRAIDER_{name}", raising=False)
    settings = TelemetrySettings()
    assert settings.enabled is False
    assert settings.posthog_host is None
    assert settings.posthog_api_key is None
    assert settings.scarf_endpoint is None
