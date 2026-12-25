# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project is an Apache-2.0 fork of
[Strix](https://github.com/usestrix/strix).

## [Unreleased]

### Added
- Audit-ready reports (en, ru; Markdown, HTML, PDF): a summary for management, engagement and
  methodology, a WSTG coverage matrix, mapping to OWASP Top 10, API Top 10, WSTG, ASVS and PCI DSS
  from fixed tables, and client and tester branding. `ai-raider report sign` and `verify` record a
  tester's review; unsigned reports say "Not reviewed by a human tester".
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

### Changed
- Rebranded from Strix to **AI-Raider**: package `airaider/`, CLI `ai-raider`, config
  `~/.ai-raider`, env `AIRAIDER_*`.
- Documentation is English-first with Russian kept as `*.ru.md` and a language switcher.
- Telemetry off by default; the upstream managed-cloud client and its UI were removed.

### Security
- A pull request can no longer triage its own findings: scans of a proposed change read
  `.ai-raider/triage.yaml` from the base revision, list decisions that exist only in the change as
  ignored, and apply none when the base revision cannot be read.
- Reports keep provider keys out of the tool (entered via env/Keychain, never printed).
