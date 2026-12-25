# AiRaider — Agent Guide

AiRaider is an open-source autonomous AI pentesting tool. This file is for AI coding agents that want to **use** AiRaider (run security scans) or **contribute** to it.

## Using AiRaider from an agent

Install the agent skills for step-by-step workflows:

```bash
npx skills add MaverickGH/ai-raider
```

- `penetration-testing-with-airaider` — run a headless pentest against code, URLs, domains, or IPs and read results
- `fix-security-vulnerabilities-with-airaider` — remediate findings and re-run AiRaider to verify
- `ci-security-scanning-with-airaider` — add PR scanning to CI/CD (self-hosted CLI in your runner)

Target-specific workflows built on the same engine:

- `application-security-testing` — whole-product AppSec review: pick the right test per asset, then rank the results
- `web-app-penetration-testing` — black-box pentest of a live web app or staging site
- `api-security-testing` — REST/GraphQL APIs and the OWASP API Security Top 10 (BOLA/IDOR, authz)
- `owasp-top-10-testing` — systematic OWASP Top 10 assessment with honest per-category coverage
- `find-security-vulnerabilities-in-code` — white-box review of a repo or working tree

**Run it self-hosted with the open-source CLI:** free, fully local, BYO LLM key, needs Docker. Best for local dev loops, air-gapped/offline, and full control.
  ```bash
  git clone https://github.com/MaverickGH/ai-raider && cd ai-raider && uv pip install -e . && ./containers/build-sandbox.sh        # install
  export AIRAIDER_LLM="openrouter/z-ai/glm-5.3"        # any LiteLLM model id
  export LLM_API_KEY="<key>"
  ai-raider -n -t ./ --scan-mode quick --max-budget 10  # headless scan; always use -n
  ```
  - Requires Docker running. Scans take minutes (`quick`) to hours (`deep`) — run in the background.
  - Exit codes (headless): `0` finished and clean, `1` fatal error or a scan that did not finish (budget, refusal, pause), `2` vulnerabilities found. A `0` only covers what was analyzed — check the coverage in the report before calling a run clean.
  - Artifacts in `ai-raider_runs/<run-name>/`: `penetration_test_report.md`, `report.html` (self-contained, shareable), `vulnerabilities/*.md`, `vulnerabilities.json`, `findings.sarif` (SARIF 2.1.0), `run.json`.

  - Enable tab completion with `source <(ai-raider completions zsh)` (or `bash`), or `ai-raider completions fish | source`.

- Docs: https://github.com/MaverickGH/ai-raider
- Only scan targets the user is authorized to test.

## Contributing to this repo

- Python 3.12+, managed with `uv`. Install dev deps: `make dev-install`.
- Lint/format/type-check/security, all in one: `make check-all` (ruff, mypy, bandit).
- Tests: `uv run pytest`.
- Run from source: `uv run ai-raider --target <target>`.
- Layout: `airaider/agents` (agent graph + prompts), `airaider/tools` (proxy, browser, terminal, scanners), `airaider/runtime` (Docker sandbox), `airaider/report` (findings, SARIF), `airaider/skills` (internal knowledge packs the pentest agents load — different from the consumer skills in `skills/`), `airaider/interface` (CLI/TUI), `containers/` (sandbox image).
- Pre-commit hooks: `make pre-commit` (or `uv run pre-commit install`).

## Claude + Codex: working together

This file holds the shared rules for both agents. Codex reads `AGENTS.md` directly; Claude Code loads it through `CLAUDE.md` (the `@AGENTS.md` line). Change project rules here, not in two places.

**Hand-offs go through Orca.** Both agents have Orca's `orchestration` and `orca-cli` skills.
- To give work to the other agent and get the result back, ask "have Codex review…" or "have Claude do…". The agent starts an Orca worker (`orca orchestration worker-start --environment local --agent codex --worktree current --spec "<task>"`, or `--agent claude`) and waits for its `worker_done`.
- To hand work over with nothing expected back, use the `orca-cli` hand-off (`orca agent send`).

**Splitting the work.**
- Whoever got the task from the owner leads it: splits it, hands parts out, collects the result and reports back. The other agent works or reviews.
- A reviewer sends a list of findings; the author makes the changes unless agreed otherwise.
- Never edit the same branch or the same files at once: each agent works in its own worktree and branch.

**Limits.**
- Run the checks above before every commit. Keep commits small and say why in the message.
- Pushing to `main`, releases, publishing and deleting data need the owner's explicit yes.
- Never commit secrets and never read `.env*` files.
