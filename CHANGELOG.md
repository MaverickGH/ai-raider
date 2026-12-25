# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project is an Apache-2.0 fork of
[Strix](https://github.com/usestrix/strix).

## [Unreleased]

### Added
- `--engagement <file.yaml>`: rules of engagement with scope, exclusions, testing window, rate
  limit and forbidden actions. The sandbox then reaches only what the policy allows, enforced by
  a per-scan gateway container (`containers/egress-gateway/`). See `docs/usage/engagement.mdx`.
  A run that lost this enforcement exits 1 whatever it found, and never proves a fix. `retest`
  uses the original run's policy unless `--engagement` names another.
- `--action-approvals`: risky agent actions are asked about, judged by a model or blocked before
  they run, and actions the engagement policy forbids are refused. On by default with
  `--engagement`, off otherwise. See `docs/usage/action-approvals.mdx`. (upstream #1731, #1879, #1959)
- Audit log: every run writes `audit.jsonl`, a hash-chained record of each tool call, the decision
  about it and the gateway's events. `ai-raider audit verify` finds later changes, and
  `ai-raider audit export` writes CSV or JSON. With `--engagement` a run stops when the log cannot
  be written. See `docs/usage/audit-log.mdx`.
- Content from targets is treated as data: tool results that can hold it are marked with a random
  per-run boundary, and the agents are told that nothing inside can instruct them. Files such as
  `AGENTS.md` in a tested repository are no longer obeyed; the agent SDK's base prompt said to.
  See `docs/usage/untrusted-content.mdx`.
- Finding lifecycle: stable fingerprints, a triage file (`.ai-raider/triage.yaml`), and the
  `findings`, `compare` and `retest` commands. Triaged-out findings stay in every report and no
  longer cause exit code 2; retest verdicts get their own report section (en, ru).
- GitHub Action (`action.yml`) — run a scan in CI with `uses: MaverickGH/ai-raider@v1`.
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, and this `CHANGELOG.md`.
- gRPC / Protobuf security knowledge pack (`airaider/skills/protocols/grpc.md`).
- DefectDojo findings export (`scripts/export-defectdojo.py`, SARIF → import-scan).
- Bilingual reports via `--report-lang` (en default, ru) across markdown, vuln cards and
  the viewer PDF; Cyrillic-safe PDF (registers a system Unicode font).
- Self-host onboarding: `setup.sh`, `env.example`, `SELF-HOST.md`.
- CI: `pytest` on pull requests and pushes to `main`.
- `--fail-on <severity>`: a headless run exits `2` only for findings at or above that
  severity. Without the flag any finding still exits `2`. The GitHub Action has a matching
  `fail-on` input. (upstream #1399)
- `--skills-dir` / `AIRAIDER_SKILLS_DIR` load private skill packs, and `--skills` puts named
  skills in the root agent's prompt from the start. (upstream #1779)
- `--budget-policy pause` parks every agent at `--max-budget` instead of ending the scan, and
  a scan whose LLM account runs out of quota or credits pauses instead of failing. Headless
  runs end with status `paused`, exit code `1` and a resume command.
  `AIRAIDER_PAUSE_ON_PROVIDER_QUOTA=false` restores the old quota behaviour.
  (upstream #1387, #1536, #1826)
- `AIRAIDER_EFFORT_LLMS` lists cheaper and stronger models for sub-agents; agents pick an
  effort level per task, and `run.json` splits the scan cost by model price.
  (upstream #1899, #1902)
- Agents can withdraw a report they disproved (`delete_vulnerability_report`). `run.json`
  records who withdrew it and why, and the write-up moves to `.state/withdrawn/`.
  (upstream #1354)
- Skills `internal_network`, `query_language_injection` and `opengrep`. The default sandbox
  image still ships Semgrep, so `semgrep` stays the default and `opengrep` falls back to it.
  (upstream #1897, #1720, #1625)

### Changed
- Rebranded from Strix to **AI-Raider**: package `airaider/`, CLI `ai-raider`, config
  `~/.ai-raider`, env `AIRAIDER_*`.
- Documentation is English-first with Russian kept as `*.ru.md` and a language switcher.
- `benchmarks/README.md` attributes the inherited XBEN results to Strix; AI-Raider has no
  published results of its own yet.
- Telemetry off by default; the upstream managed-cloud client and its UI were removed.

### Fixed
- A sandbox command that timed out could kill every process in the sandbox. Only that command
  ends now. The sandbox also runs an init process, so orphaned processes no longer pile up.
- When Caido fails to start, a pass-through proxy keeps the sandbox's traffic working, and the
  failure is logged.
- Cancelling a scan while its sandbox is being created no longer leaves the container behind.
- A finding is suppressed as a duplicate only when the judge's answer is well-formed and
  names a report that exists; reports filed at the same time are checked against each other.
  (upstream #1634, #1912)
- Tool calls with blank ids or malformed JSON arguments no longer break every later request;
  a tool error is returned to the agent on the Responses API too.
- Estimating the cost of a model LiteLLM has no price for no longer starts a GitHub Copilot
  login and freezes the scan while it waits.
- Models on OpenRouter get their earlier reasoning back on the next step instead of starting
  each one without it. (upstream #2022)
- Images are stripped from an agent's history only when the provider rejects images, not on
  any 400, 404 or 422.
- HTTP exchange evidence stays on a finding when the proxy is slow to confirm it, and Caido
  errors are logged as warnings without a traceback.
- Token usage no longer rewrites every artifact after each model reply; saves are spaced out.
- `exec_command` tells agents about the 30-second output wait and refuses a runaway `workdir`.
- An API key or extra header with a non-ASCII character is named before the scan starts.
- MCP connection failures say what failed, target lists may start with a byte-order mark, and
  SARIF code regions keep their indentation.
- GitHub Action: the `sarif` and `run-dir` outputs are written when the scan exits non-zero,
  `fail-on-findings: "false"` works, and only the run created by the step is reported.
- Docs, skills and `scripts/install.sh` point at this repository instead of upstream Strix, and
  name the command `ai-raider`. The installer puts the binary there under that name and no longer
  deletes an `ai-raider` that another package manager installed.
- Shell completion registers for `ai-raider`; it was registered for a command that does not exist.
- The test suite no longer writes run directories into the repository's `ai-raider_runs/`.
- TUI: loading or resuming a long history no longer stalls the interface on text clean-up; each
  event is also processed once instead of twice.

### Security
- LiteLLM no longer loads a `.env` file from the scanned directory at import.
- Other web pages can no longer frame the local run viewer.
- GitHub Action: inputs reach the scripts through `env:` instead of being pasted into shell code.
- Reports keep provider keys out of the tool (entered via env/Keychain, never printed).
