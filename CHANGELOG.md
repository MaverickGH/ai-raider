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
- `--fail-on <severity>`: a headless run exits `2` only for findings at or above that
  severity. Without the flag any finding still exits `2`. The GitHub Action has a matching
  `fail-on` input. (upstream #1399)
- `--skills-dir` / `AIRAIDER_SKILLS_DIR` load private skill packs, and `--skills` puts named
  skills in the root agent's prompt from the start. (upstream #1779)
- `--max-budget` no longer fails open. A run whose model has no known cost is refused before it
  starts, and stops or pauses when calls keep coming back without a cost. `--model-price`,
  `AIRAIDER_MODEL_PRICES` or `--allow-unpriced` (action: `model-price`, `allow-unpriced`) let it
  run; local endpoints count as free. `run.json` counts priced and unpriced requests.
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
- `--live-checkout` and `AIRAIDER_LIVE_CHECKOUT` mount local directories themselves (see Changed), and
  `--copy-exclude` leaves files out of the disposable copy.
- Benchmark harness (`python -m benchmarks.harness`) for known vulnerable apps and XBEN, with
  spending limits, resume, scoring against ground truth and a free self-test. A result is
  release quality only after a person has confirmed the ground truth. No results yet.

### Changed
- **Local directories are scanned in a disposable copy.** Before, the agents worked in your real files.
  Edits they make are now saved as `workspace-changes.patch` in the run directory, and your files stay
  as they are. The copy holds uncommitted, untracked and ignored files too. `--live-checkout` restores
  the old behaviour, except in scans of a pull request. `--protect-checkout` still works and is the default.
- `--copy-exclude` with a pattern that matches nothing stops a headless scan with exit code `1`, and the
  option is refused together with `--live-checkout`.
- Parts of a target that are not in the copy are named in `run.json` (`not_tested`) and in the limitations
  of every report, and keep the coverage matrix from showing a category as fully tested.
- Runs that Git tracks came with the project, so `--resume` refuses them unless a scan of yours made them.
- `--resume` places `--workspace-file` files of the earlier run without asking only if that run worked in a
  copy and was started with this version. For `--live-checkout` and older runs, headless resumes must name
  them again.
- **Exit codes:** a headless scan exits `0` only when it finished with a final report. A scan that
  stopped at `--max-budget`, was refused by the model, failed or ended early now exits `1` (`2` with
  findings that count). Before, a budget stop or a refusal exited `0`. The console and the report
  give the cause in one line.
- **Triage:** only a certain match inherits a decision, and only up to the severity it was made for.
  Part of a snippet, a bare line number, or a broad CWE on the same endpoint is now a possible match
  and stays active. Some existing entries need to be confirmed again.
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
- A severity that is not on the scale fails the build, but was shown as "info" or "low". It is now
  "Unknown" in the console and every report, and `warning` in SARIF. The PDF counts "info" findings
  separately. `informational` is the same as `info` for `--fail-on`.
- Two runs that save their settings at the same moment no longer break each other's
  `cli-config.json`.
- The benchmark harness records every setting that changes results, including
  `AIRAIDER_EFFORT_LLMS`.
- The docs name the real configuration directory, `~/.ai-raider/`, and messages no longer suggest a
  `--run-name` option that does not exist.
- One broken character (half of a UTF-16 pair) in a finding stopped every report from being written.
- Control codes in a finding no longer reach the terminal of a headless scan.
- `report sign` also covers `retest_findings.json`, and `--replace` works when the earlier
  `signoff.json` is damaged. Sign retested runs again.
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
- After a scan of a live checkout, `--resume` and `retest` refuse runs that the agents may have forged,
  and commands that read runs warn. A changed `.git` file is put back.
- In a live checkout, MCP launchers behind `cmd /c`, `env` or `sh -c`, and `corepack` and `poetry`, start in
  an empty directory like `npx`. Other local servers that start in the target are named in a warning.
- Files in a run directory are read and written without following links, in any part of their path
  below the runs directory, and only when they are regular files. A sandbox that can write to a
  scanned checkout could redirect reports, logs, databases and the patch to other files of the user.
  `.ai-raider/triage.yaml` behind a link is refused too.
- The sandbox sees an empty read-only directory in place of `ai-raider_runs`, whichever mounted
  target it lies in. A target inside the runs directory is mounted read-only.
- Git on the host runs no program that a scanned repository names and fetches nothing for it. A
  sandbox could make a repository claim missing objects whose "remote" is a command, which ran at
  the next diff scope or triage lookup. Partial clones get a diff scope without rename detection.
- In a scan of a live checkout, `npx`, `uvx` and other launchers of MCP servers start in an empty
  directory, because the agents can write an `.npmrc` or `uv.toml` to the current one. Keep such
  settings in your home directory. Skills inside the target are read from a copy made at the start,
  and links in them that leave the target are ignored.
- `.ai-raider/` of a target is read-only in the sandbox. A `.git`, `.agents`, `.codex` or
  `.ai-raider` that appears during a scan is reported, and so are configuration files that the
  agents can edit.
- API specifications and Postman collections are staged in a directory only you can enter.
- The web viewer shows a severity off the scale as unknown instead of low.
- Raw HTML and images in agent text no longer work in the Markdown report and the finding cards.
- Only the agent that filed a report, or the root agent, can withdraw it if it was high or critical at
  any time. The console summary and the report list these withdrawals with the reason.
- The same rule and lists now cover lowering such a report below high, and changing it so that a
  triage decision covers it. A high or critical finding is no longer dropped as a duplicate of a
  report that is rated lower or triaged.
- A triage decision no longer covers a snippet of two or three lines elsewhere in the file, an access
  control finding on the same endpoint when no method was recorded, or a finding of another run that
  has the same name. They show as a possible match.
- Masking and finding identity no longer get slow on text with thousands of question marks or similar.
- The management summary says again how many findings its table leaves out.
- User info and secret-looking query values in URLs are masked in every report, finding card, CSV,
  JSON and SARIF file, and the generated run name leaves user info out. All files of a run, including
  the log, databases and patch, are readable only by their owner. `run.json` keeps the real target.
- GitHub Action: `setup-uv` is pinned to a commit and installs a fixed version of uv.
- The disposable copy holds only the parts of `.git` that git needs, without hooks, backups and logs.
- A damaged git configuration in a project's test data no longer stops a pull request scan; it is
  left out of the copy with a warning.
- Resuming in a pull request scan says clearly when the runs directory is outside of the checkout.
- The disposable copy gets a new git configuration built from a short list of harmless settings.
  Tokens in URL rewrites, proxies or included files no longer reach the sandbox, and the scan stops
  if the configuration cannot be rewritten.
- Every CI build except a push build of the default branch now counts as a scan of a proposed change:
  merge queues, comment triggers, manual and scheduled runs were not covered.
- In such a scan, a target, API specification or workspace file that a symbolic link sends out of the
  checkout is refused, and so is `--resume` of a run the change added. `--workspace-file` no longer
  reads `/proc`, `/sys` or `/dev`.
- `ignore = all` in `.gitmodules` no longer hides a submodule update from the diff scope, and changes
  with more than 120 files hand the agents the complete list.
- A pull request can no longer triage its own findings: scans of a proposed change read
  `.ai-raider/triage.yaml` from the base revision, list decisions that exist only in the change as
  ignored, and apply none when the base revision cannot be read.
- GitHub Action: a pull request could make the install step use its own package index through
  `uv.toml` or `pyproject.toml`, and so run code on the runner. The install now ignores them and
  uses a virtual environment outside of the checkout. If you install with `uv` in your own workflow,
  add `--no-config`.
- A change can no longer hide its files from diff-scope with a git repository committed as plain
  files, or add lines to the agents' instructions through file names.
- Pull request scans refuse an MCP configuration or `--config` that lies inside the change (exit
  code `1`), unless `--dangerously-trust-config-from-change` is given. They read instruction files
  and skills there from the base revision.
- In pull request scans the agents work in a disposable copy, so they can no longer change files
  that later CI steps run. Git access tokens are removed from the copy, `ai-raider_runs` is not
  shown to the agents, and reports are not written through a symbolic link.
- In pull request scans, local MCP servers start in an empty directory, so an `.npmrc` or `uv.toml` of
  the change cannot steer `npx` or `uvx`. A target list or API specification inside the change can no
  longer add hosts to the scan.
- LiteLLM no longer loads a `.env` file from the scanned directory at import.
- Other web pages can no longer frame the local run viewer.
- The viewer loads nothing from other servers: an image URL in scan output is shown as a link, and
  a content security policy blocks the rest.
- Semgrep and Trivy in the sandbox no longer report usage to their vendors.
- GitHub Action: inputs reach the scripts through `env:` instead of being pasted into shell code.
- Reports keep provider keys out of the tool (entered via env/Keychain, never printed).
