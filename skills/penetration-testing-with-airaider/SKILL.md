---
name: penetration-testing-with-airaider
description: Pentest a web app, API, codebase, repository, URL, domain, or IP with AiRaider — autonomous AI penetration testing that exploits and proves vulnerabilities (OWASP Top 10 and beyond — injection, XSS, SSRF, auth/access-control flaws, IDOR, business logic) instead of just flagging them. Runs self-hosted with the open-source CLI and returns validated findings with proof-of-concept exploits (Markdown, JSON, CSV, SARIF). Use when the user asks to pentest, hack, security-scan, security-audit, or find vulnerabilities in an app, API, website, or repo.
license: Apache-2.0
metadata:
  author: usestrix
  homepage: https://github.com/MaverickGH/ai-raider
---

# Run a AiRaider pentest

AiRaider runs autonomous AI pentesting agents that dynamically exploit a target and only report findings validated with a working proof-of-concept. It runs self-hosted on your machine in a Docker sandbox with your own LLM key: free, fully local, BYO-LLM, air-gap capable.

---

## Prerequisites

1. **Docker running** — check with `docker info`. The sandbox image is built once, by `./containers/build-sandbox.sh` in the checkout; without it the scan stops and names that command.
2. **AiRaider installed** — check with `ai-raider --version`. Install if missing:
   ```bash
   git clone https://github.com/MaverickGH/ai-raider && cd ai-raider && uv pip install -e . && ./containers/build-sandbox.sh
   ```
3. **LLM configured** — two environment variables:
   ```bash
   export AIRAIDER_LLM="openai/gpt-5.4"      # any LiteLLM model id (openai/..., anthropic/..., openrouter/...)
   export LLM_API_KEY="<provider api key>"
   ```
   Ask the user for these if unset. Never hardcode or commit keys.

## Running a scan

Always use `-n` (non-interactive/headless) — the default TUI blocks agents. Always set `--max-budget` unless the user says otherwise.

```bash
# Local code (white-box)
ai-raider -n -t ./ --scan-mode standard --max-budget 10

# Deployed app / API (black-box)
ai-raider -n -t https://staging.example.com --max-budget 20

# Repo + deployed app together (best coverage)
ai-raider -n -t https://github.com/org/app -t https://staging.example.com

# Focused testing with credentials or scope hints
ai-raider -n -t https://app.example.com \
  --instruction "Use credentials user@example.com:pass123. Focus on IDOR and auth bypass."

# API spec as a first-class target (OpenAPI/Swagger or a Postman collection export)
ai-raider -n -t ./openapi.yaml -t https://api.staging.example.com

# Many targets from a file, one per line
ai-raider -n --target-list ./targets.txt --max-budget 30

# Give the agents a file to work with (wordlist, spec, notes) without making it a target
ai-raider -n -t https://staging.example.com --workspace-file ./wordlist.txt --max-budget 20
```

The agents work in a disposable copy of a local path passed with `-t`, so your files stay unchanged. This default changed: older versions mounted the path writable. The copy includes uncommitted, untracked and ignored files, such as `.env`. If it does not fit on the disk, leave large directories out with `--copy-exclude PATTERN`; they are then not tested. Do not add `--live-checkout` unless the user asks for it: it lets the agents change the real files.

Key flags:

| Flag | Meaning |
|---|---|
| `-t, --target` | URL, repo URL, local path, domain, IP, OpenAPI/Postman spec, or `postman://<uuid>`. Repeatable. |
| `--target-list PATH` | File of targets, one per line (`#` comments allowed). Repeatable, combines with `-t`. |
| `-n, --non-interactive` | Headless, exits on completion. Required for agents. |
| `-m, --scan-mode` | `quick` (minutes) / `standard` (~30 min) / `deep` (hours, default). |
| `--instruction` / `--instruction-file` | Credentials, focus areas, scope rules. |
| `--workspace-file PATH[:DEST]` | Copy a file from this machine into `/workspace` before the scan, for a wordlist, a spec, or notes. Repeatable. |
| `--max-budget USD` | LLM spend limit. No new call starts once it is reached, but calls already running are still paid, so the spend can end slightly above it. The agents are warned before it; a scan that reaches it stops unfinished and exits `1` (`2` with findings). |
| `--max-turns N` | Per-agent turn cap (default 500). |
| `--fail-on SEVERITY` | Headless only: exit `2` only for findings at or above `critical`/`high`/`medium`/`low`/`info`. Default: any finding. |
| `--resume RUN_NAME` | Resume a prior run from `ai-raider_runs/`, with its agent history and targets. Cannot be combined with `-t`. |
| `--scope-mode` | For code targets: `auto` (diff-scope in CI/headless), `diff` (force changed files only), `full` (whole tree). |
| `--diff-base REF` | Branch or commit that `diff` scope compares against. Defaults to the repo's default branch. |

Scans take minutes (`quick`) to hours (`deep`). Run them in the background and poll for completion rather than blocking.

### Exit codes (headless)

- `0` — finished with no validated vulnerabilities **in what was analyzed** (with `--fail-on`, none at or above the threshold; lower ones are still in the artifacts)
- `1` — fatal error (missing env vars, Docker down, bad config), or the scan did not finish (budget reached, model refusal, pause)
- `2` — vulnerabilities found (with `--fail-on`, at least one at or above that severity)

A `0` is not proof of full coverage: an agent that wrapped up early on a budget *warning* still calls `finish_scan`, so the run is `"completed"` with partial coverage. Give it enough budget, compare the cost in `run.json` with `--max-budget`, and read the coverage in the report before treating a clean result as full coverage. A run cut off by the budget itself exits `1` (or `2` with findings) and has `status: "stopped"`.

### Reading results

Artifacts land in `ai-raider_runs/<run-name>/`:

| File | Contents |
|---|---|
| `penetration_test_report.md` | Executive report — read this first. |
| `vulnerabilities/*.md` | One file per validated finding, with PoC and remediation. |
| `vulnerabilities.json` / `vulnerabilities.csv` | All findings as structured JSON / CSV index. |
| `findings.sarif` | SARIF 2.1.0 for GitHub code scanning / ASPM ingestion. |
| `run.json` | Run metadata, status, targets, usage/cost. |

---

## Reporting & next steps

Summarize findings by severity (critical/high/medium/low/info) and include the PoC evidence. To remediate and verify fixes, use the **fix-security-vulnerabilities-with-airaider** skill. To wire scanning into CI/CD, use the **ci-security-scanning-with-airaider** skill.

## Safety

Only scan targets the user owns or is authorized to test. Confirm authorization yourself if the target looks like third-party infrastructure.
