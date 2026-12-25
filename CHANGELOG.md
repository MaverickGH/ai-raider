# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project is an Apache-2.0 fork of
[Strix](https://github.com/usestrix/strix).

## [Unreleased]

### Added
- `ai-raider report sign` also covers the final hash of `audit.jsonl`, and refuses a run whose audit
  log was changed. Existing sign-offs stay valid.
- `--engagement <file.yaml>`: rules of engagement with scope, exclusions, testing window, rate
  limit and forbidden actions. The sandbox then reaches only what the policy allows, enforced by
  a per-scan gateway container (`containers/egress-gateway/`). See `docs/usage/engagement.mdx`.
  A run that lost this enforcement exits 1 whatever it found, and never proves a fix. `retest`
  uses the original run's policy unless `--engagement` names another.
  Logins of `--auth-profile` run on the host and follow the policy too: hosts, ports, exclusions,
  addresses and the testing window. `network.login_hosts` allows a login server that is not a
  target, and OTP and magic link commands must name the `hosts` they contact.
- `--action-approvals`: risky agent actions are asked about, judged by a model or blocked before
  they run, and actions the engagement policy forbids are refused. On by default with
  `--engagement`, off otherwise. When the judge fails, a scan without findings exits 1. See `docs/usage/action-approvals.mdx`. (upstream #1731, #1879, #1959)
- Audit log: every run writes `audit.jsonl`, a hash-chained record of each tool call, the decision
  about it, the logins of test identities and the gateway's events. `ai-raider audit verify` finds later changes, and
  `ai-raider audit export` writes CSV or JSON. With `--engagement` a run stops when the log cannot
  be written. See `docs/usage/audit-log.mdx`.
- Content from targets is treated as data: tool results that can hold it are marked with a random
  per-run boundary, and the agents are told that nothing inside can instruct them. Files such as
  `AGENTS.md` in a tested repository are no longer obeyed; the agent SDK's base prompt said to.
  See `docs/usage/untrusted-content.mdx`.
- `--auth-profile <file.yaml>`: several test identities (form, JSON, browser, basic, bearer, API
  key, cookies, storage state, OAuth2) with TOTP and OTP commands. Secrets are references, agents
  get sessions instead of passwords, and known secrets are masked in every artifact, in the console
  output and in the terminal interface. Identities
  are checked before and during a scan; a lost one makes the coverage incomplete and the exit
  code `1`. `ai-raider auth-check` tries a profile without a scan or an LLM. Coverage entries can
  name the identities used, and the IDOR and BFLA skills compare access between them. A retest
  takes the profile too, and never calls a finding fixed when a login failed. Results recorded
  while a session did not work stay open until they are repeated. Pull request scans refuse a
  profile or secret file from the change, and commands in a profile. Scans in which the agents
  can write to the target refuse a profile command that uses a file in it. A browser login types
  secrets only on a declared origin and into the password field of the login form.
- Audit-ready reports (en, ru; Markdown, HTML, PDF): a summary for management, engagement and
  methodology, a WSTG coverage matrix, mapping to OWASP Top 10, API Top 10, WSTG, ASVS and PCI DSS
  from fixed tables, and client and tester branding. `ai-raider report sign` and `verify` record a
  tester's review; unsigned reports say "Not reviewed by a human tester".
- Finding lifecycle: stable fingerprints, a triage file (`.ai-raider/triage.yaml`), and the
  `findings`, `compare` and `retest` commands. Triaged-out findings stay in every report and no
  longer cause exit code 2; retest verdicts get their own report section (en, ru). A proof that the
  policy or the approvals stopped, or may have stopped, never counts as a fix.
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
  `openrouter/z-ai/glm-5.3`. Such a cost is marked as an estimate in `run.json`, the console, the
  web viewer, and reports that show the cost.
- One sandbox image everywhere: `setup.sh`, `scripts/install.sh` and the GitHub Action build
  `ai-raider-sandbox:0.1.0` locally, which the program uses by default. The action could not run
  on a clean runner before. A missing image stops the scan with the build command instead of
  asking Docker Hub for it. `containers/build-images.sh` builds every image of the project.
- Images carry a hash of their build files. The CLI and `build-images.sh --if-missing` warn, with
  the exact rebuild command, when the local image is older than the checkout. Images built before
  this change have no hash and count as old. `scripts/install.sh` sets the same hash.
  The egress gateway image has the hash as well, and its base image is pinned by digest.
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
- Reports follow the engagement policy: work outside of the scope, or stopped by the policy or by
  action approvals, is never shown as tested in the coverage matrix, and the limitations name what was
  forbidden, what was stopped and whether network enforcement was lost.
- **Reports no longer state the LLM cost or the AI model names by default**, because they go to
  clients. `report.html` showed the cost before. `AIRAIDER_REPORT_SHOW_COST=true` (environment or
  config file) or `ai-raider report render --show-cost` puts both into Markdown, HTML and PDF. The
  console, `run.json` and the local web viewer still show them, and every report still says that
  the test was AI-assisted.
- **Exit codes:** a headless scan exits `0` only when it finished with a final report. A scan that
  stopped at `--max-budget`, was refused by the model, failed or ended early now exits `1` (`2` with
  findings that count). Before, a budget stop or a refusal exited `0`. The console and the report
  give the cause in one line.
- **Triage:** only a certain match inherits a decision, and only up to the severity it was made for.
  Part of a snippet, a bare line number, or a broad CWE on the same endpoint is now a possible match
  and stays active. Some existing entries need to be confirmed again.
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

### Removed
- Ready packages for Intel Macs. `cryptography` has had none for them since 49.0.0, and the last
  version with one, 48.0.1, has known vulnerabilities. `scripts/install.sh` and `ai-raider --update`
  say so there; an install from source may work but is not supported. A program or shell that runs
  under Rosetta on Apple Silicon gets the arm64 package.

### Fixed
- Cleaning up after killed runs no longer removes the gateway of a run in another PID namespace with the
  same host name, such as a second WSL distribution.
- A scan's own Docker networks no longer overlap `scope.networks`. Docker may pick the client's range,
  and every target there then looked dead without a word. If no private range is free, or a scope name
  resolves into one of these networks, the scan does not start.
- The egress gateway answers queries for names with non-ASCII bytes (refused) instead of raising an
  error.
- Engagement policy: ports that YAML reads as another number (`20:25`, `010`) and dates or times that
  are only digits are refused. They silently meant port 1225, port 8 or a moment in 1970.
- Audit log: more forms of a credential are replaced, among them `--password X`, `mysql -pX`,
  `hydra -p X`, `curl -b`, `pass=`, `AWS_SECRET_ACCESS_KEY=`, session headers, known key formats and
  private key blocks. A value in quotes is replaced up to the closing quote.
- A request for approval shows the working directory, the shell and the text of the scripts a command
  runs. The action is blocked if one of its files changes before the answer. The model is told about
  every file it does not see, also beyond the eighth.
- Action approval rules see everyday forms they missed: commands after a `#` or `<<<`, combined short
  options (`curl -sX DELETE`), wrappers with options (`sudo -u root hydra`), substitutions,
  here-documents, shell scripts and tools started through `tmux`, `ssh` or `find -exec`. A command
  that cannot be parsed counts as risky when it names a known tool.
- Audit log: a last line cut off by a crash no longer counts as a change. `audit verify` calls the
  log incomplete, and `--resume` removes the line and notes it. A log whose record was removed from
  the `run.json` of a finished run counts as changed (exit code 1).
- A sandbox command that timed out could kill every process in the sandbox. Only that command
  ends now. The sandbox also runs an init process, so orphaned processes no longer pile up.
- When Caido fails to start, a pass-through proxy keeps the sandbox's traffic working, and the
  failure is logged.
- Cancelling a scan while its sandbox is being created no longer leaves the container behind.
- A streamed model answer that stalls, breaks off or is cancelled counts toward `--max-budget`, as an
  estimate from its input and the text received so far, or as a call without a cost when no price is
  known. Such calls were missing completely while the turn was repeated. `run.json` has them in
  `llm_usage.unfinished_requests` and `unfinished_cost`.
- The coverage ledger refuses to close a check as clean when its evidence says, in the usual English
  or Russian wording, that the check did not run or its tool was missing. It knew one exact phrase.
  "No issue found" without evidence is shown as "no evidence given" in the reports, SARIF, the TUI
  and the web viewer, and does not count as tested; this also applies to existing runs.
- A scan that is already at `--max-budget`, for example a resume with a lower limit, no longer pays
  for one more call per agent before it stops. The docs, `--help` and the action call the budget a
  limit that running calls can exceed, not a hard cap.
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
- `web_get_contents` is refused under an engagement policy unless `network.allow_page_fetch` is set, and
  never fetches in-scope or excluded hosts, also when the address has no scheme or stands inside another one.
- Other containers on `AIRAIDER_EGRESS_UPLINK_NETWORK` can no longer connect to the sandbox's Caido
  through the gateway. The gateway image changes: build `ai-raider-egress-gateway:5`.
- On a network with NAT64, logins of `--auth-profile` no longer reach a closed or excluded IPv4 address
  through its IPv6 form (`64:ff9b::/96`). Addresses of the local prefix `64:ff9b:1::/48` are always refused.
- The GitHub Action installs from its own `uv.lock` and checks the hashes, the build backend included.
  Before, a scan with the caller's secrets took the newest matching version of every dependency.
- A release build stops when the tag is not `v` and the version in `pyproject.toml`.
- The title of an API specification reaches the agents as one short quoted line that names the file as
  its source, and a base URL with spaces or line breaks is ignored. Both could pose as instructions.
- Pull request scans read `--engagement` from the base revision, and refuse a policy that only the
  change has, or a recorded run that the change committed. Its author could otherwise widen the scope.
- After a scan of a live checkout, `--resume` and `retest` refuse runs that the agents may have forged,
  and commands that read runs warn. A changed `.git` file is put back.
- In a live checkout, MCP launchers behind `cmd /c`, `env` or `sh -c`, and `corepack` and `poetry`, start in
  an empty directory like `npx`. Other local servers that start in the target are named in a warning.
- In the `--tools` image the Azure CLI no longer downloads and runs the newest version of an extension
  for a command it does not know, which it does without asking when there is no terminal. It and
  `prowler --version` no longer ask for newer versions of themselves. The network page lists what the
  cloud tools still contact.
- An image name that the project's build scripts produce is never pulled, in any spelling and with any
  tag. `scripts/install.sh` ran `docker pull` for `ai-raider-sandbox:0.1.0-tools` and other own tags,
  and the CLI did so for `docker.io/library/ai-raider-sandbox`. Nobody publishes these names, so
  anyone could have put an image there. The installer prints the build command instead. The egress
  gateway image is never pulled either, also when it disappears during the start of a scan.
- The `--tools` image builds Python packages from source only when `containers/Dockerfile.tools` names
  them, and only with build tools that have a checksum in `containers/tools/build.txt`. The build
  tools came from PyPI in their newest version, unchecked, and ran as root.
- `scripts/install.sh` and the update of the standalone binary compare the archive with the sha256
  checksum GitHub publishes, and install nothing when it differs or is missing. The installer
  downloads over HTTPS only, and lists the files a release does have when the expected one is
  missing.
- The upgrade commands for `pipx`, `uv` and `pip` install the tag of the announced release. They
  installed the current state of the default branch.
- A skill and a docs page ran `trufflehog` without `--no-update` and `--no-verification`, so it
  could replace its own binary and log in to providers with the secrets it found.
- Files in a run directory are read and written without following links, in any part of their path
  below the runs directory, and only when they are regular files. A sandbox that can write to a
  scanned checkout could redirect reports, logs, databases, the audit log, the list of test objects
  and the patch to other files of the user.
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
