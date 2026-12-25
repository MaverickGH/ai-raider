# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project is an Apache-2.0 fork of
[Strix](https://github.com/usestrix/strix).

## [Unreleased]

### Added
- GitHub Action (`action.yml`) — run a scan in CI with `uses: MaverickGH/ai-raider@v1`.
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, and this `CHANGELOG.md`.
- gRPC / Protobuf security knowledge pack (`airaider/skills/protocols/grpc.md`).
- DefectDojo findings export (`scripts/export-defectdojo.py`, SARIF → import-scan).
- Bilingual reports via `--report-lang` (en default, ru) across markdown, vuln cards and
  the viewer PDF; Cyrillic-safe PDF (registers a system Unicode font).
- Self-host onboarding: `setup.sh`, `env.example`, `SELF-HOST.md`.
- CI: `pytest` on pull requests and pushes to `main`.
- `--fail-on <severity>`: a headless run exits `2` only for findings at or above that
  severity. Without the flag any finding still exits `2`. (upstream #1399)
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

### Changed
- Rebranded from Strix to **AI-Raider**: package `airaider/`, CLI `ai-raider`, config
  `~/.ai-raider`, env `AIRAIDER_*`.
- Documentation is English-first with Russian kept as `*.ru.md` and a language switcher.
- Telemetry off by default; the upstream managed-cloud client and its UI were removed.

### Fixed
- A finding is suppressed as a duplicate only when the judge's answer is well-formed and
  names a report that exists; reports filed at the same time are checked against each other.
  (upstream #1634, #1912)

### Security
- Reports keep provider keys out of the tool (entered via env/Keychain, never printed).
