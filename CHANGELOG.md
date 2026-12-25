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
- Benchmark harness (`python -m benchmarks.harness`) for known vulnerable apps and XBEN, with
  spending limits, resume, scoring against ground truth and a free self-test. A result is
  release quality only after a person has confirmed the ground truth. No results yet.

### Changed
- Rebranded from Strix to **AI-Raider**: package `airaider/`, CLI `ai-raider`, config
  `~/.ai-raider`, env `AIRAIDER_*`.
- Documentation is English-first with Russian kept as `*.ru.md` and a language switcher.
- `benchmarks/README.md` attributes the inherited XBEN results to Strix; AI-Raider has no
  published results of its own yet.
- Telemetry off by default; the upstream managed-cloud client and its UI were removed.

### Fixed
- GitHub Action: the `sarif` and `run-dir` outputs are written when the scan exits non-zero,
  `fail-on-findings: "false"` works, and only the run created by the step is reported.
- The test suite no longer writes run directories into the repository's `ai-raider_runs/`.

### Security
- GitHub Action: inputs reach the scripts through `env:` instead of being pasted into shell code.
- Reports keep provider keys out of the tool (entered via env/Keychain, never printed).
