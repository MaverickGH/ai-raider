# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project is an Apache-2.0 fork of
[Strix](https://github.com/usestrix/strix).

## [Unreleased]

### Added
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
- `--max-budget` no longer fails open. A run whose model has no known cost is refused before it
  starts, and stops or pauses when calls keep coming back without a cost. `--model-price`,
  `AIRAIDER_MODEL_PRICES` or `--allow-unpriced` (action: `model-price`, `allow-unpriced`) let it
  run; local endpoints count as free. `run.json` counts priced and unpriced requests.
- A small price list of our own for the models named in the documentation, used only when the
  provider, `--model-price` and LiteLLM give no price. Newer LiteLLM versions have none for
  `openrouter/z-ai/glm-5.3`. Such a cost is marked as an estimate in `run.json`, the console and
  the HTML report.
- One sandbox image everywhere: `setup.sh`, `scripts/install.sh` and the GitHub Action build
  `ai-raider-sandbox:0.1.0` locally, which the program uses by default. The action could not run
  on a clean runner before. A missing image stops the scan with the build command instead of
  asking Docker Hub for it. `containers/build-images.sh` builds every image of the project.
- Images carry a hash of their build files. The CLI and `build-images.sh --if-missing` warn, with
  the exact rebuild command, when the local image is older than the checkout. Images built before
  this change have no hash and count as old.
- Optional sandbox image with tools for internal networks, Active Directory and cloud accounts,
  and Opengrep: `./containers/build-sandbox.sh --tools`. Versions are pinned and checksums
  verified. Skills check that a tool exists, and a check whose tool is missing is recorded as
  "not tested: tool unavailable"; the coverage ledger refuses to close it as clean.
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
- LiteLLM 1.111 or 1.112 is required; 1.111 keeps parallel tool calls of Ollama models apart.
  (upstream #1931)
- The sandbox image gets the brotli fix for CVE-2026-111497. The Kali build (`--full`) installs
  fixed versions with checksums instead of the latest ones, and compiles katana and gitleaks
  from source. (upstream 48d93cd, 9798ecc, 5943988, 394a652)
- Rebranded from Strix to **AI-Raider**: package `airaider/`, CLI `ai-raider`, config
  `~/.ai-raider`, env `AIRAIDER_*`.
- Documentation is English-first with Russian kept as `*.ru.md` and a language switcher.
- `benchmarks/README.md` attributes the inherited XBEN results to Strix; AI-Raider has no
  published results of its own yet.
- Telemetry off by default; the upstream managed-cloud client and its UI were removed.
- The run viewer contacts no server by default and shows past runs without an email address.
  Email verification, report sending and feedback appear only with your own relay in
  `AIRAIDER_APP_URL`; the default used to be upstream's server.
- Telemetry has no built-in destination: upstream's PostHog key and the Scarf address are gone.
  `AIRAIDER_TELEMETRY=1` sends events only to the PostHog or Scarf you configure.
- The update check asks only this project's GitHub releases, and the upgrade commands install from
  this repository instead of a PyPI name the project does not publish.
- New docs page "What leaves your machine" lists every connection and how to turn it off.

### Fixed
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
- `scripts/install.sh` points to the source install when a release has no binary for the platform,
  and leaves an existing installation alone. The v1.0.1 release has none under the expected name.
- Shell completion registers for `ai-raider`; it was registered for a command that does not exist.
- The test suite no longer writes run directories into the repository's `ai-raider_runs/`.
- TUI: loading or resuming a long history no longer stalls the interface on text clean-up; each
  event is also processed once instead of twice.

### Security
- LiteLLM no longer loads a `.env` file from the scanned directory at import.
- Other web pages can no longer frame the local run viewer.
- The viewer loads nothing from other servers: an image URL in scan output is shown as a link, and
  a content security policy blocks the rest.
- Semgrep and Trivy in the sandbox no longer report usage to their vendors.
- GitHub Action: inputs reach the scripts through `env:` instead of being pasted into shell code.
- Reports keep provider keys out of the tool (entered via env/Keychain, never printed).
