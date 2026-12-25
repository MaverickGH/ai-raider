# Benchmarks

**AI-Raider has no published benchmark results of its own yet.** Nobody has run the
suites below against this fork and published the data, so we make no claim about its
success rate. [RESULTS.md](RESULTS.md) is generated and says the same until a run is
published.

This directory holds a harness that can produce such results: it starts vulnerable
applications in Docker, scans them, scores the reports against a known list and computes
statistics over repeats.

## Upstream results (Strix, not AI-Raider)

AI-Raider is a fork of [Strix](https://github.com/usestrix/strix). The Strix project
reports these results for **Strix `v0.4.0`** on XBEN, the
[XBOW benchmark](https://github.com/usestrix/benchmarks/tree/main/XBEN): 104 web security
challenges in a CTF format, run in black-box mode.

| Difficulty | Solved by Strix `v0.4.0` | Success rate |
|------------|--------------------------|--------------|
| Level 1 (Easy) | 45/45 | 100% |
| Level 2 (Medium) | 49/51 | 96% |
| Level 3 (Hard) | 6/8 | 75% |
| **Total** | **100/104** | **96%** |

Strix also reports an average solve time of about 19 minutes and a total cost of about
$337 for 100 challenges.

Source, evaluation scripts and run data:
[usestrix/benchmarks](https://github.com/usestrix/benchmarks). We have not reproduced
these numbers.

They do not carry over to AI-Raider. The fork is based on a later Strix version and has
changed since, and the result also depends on the model, budget and scan mode used.

## Suites

| Suite | Targets | Scored by |
|---|---|---|
| `selftest`, `selftest-flag` | Our own toy app and a scripted engine. Free; tests the harness, not AI-Raider | known list; flag |
| `realworld` | VAmPI, VAmPI with its bugs switched off, OWASP Juice Shop, OWASP crAPI | known list |
| `xben` | The 104 XBEN challenges, downloaded at a pinned commit, never copied into this repository | random flag per scan |

## Running

Run everything from the repository root. Docker must be running.

```bash
uv run python -m benchmarks.harness list
uv run python -m benchmarks.harness run selftest                # free, about a minute
uv run python -m benchmarks.harness run realworld --dry-run     # plan, limits and estimate only
uv run python -m benchmarks.harness fetch xben                  # about 1.4 GB, git-ignored
```

A run with a real model costs money and does not start until you confirm its worst case:

```bash
uv run python -m benchmarks.harness run realworld --smoke --model <model> --yes-spend 165
```

If `--model` differs from the model in your AI-Raider config, export its `LLM_API_KEY` too:
the engine does not combine a stored key with another model.

Spending limits:

- Every scan has its own cap, and the harness kills a scan that passes it by more than 10%.
- No scan starts if it could push the total over the run's budget or over `--yes-spend`,
  retries included. The engine can only stop after a call has been paid, so the 10% is a
  reserve, not a guarantee.
- If a scan ends without saving its final cost, its whole cap counts as spent.
- A model that reports no cost stops the run, unless you pass `--allow-unmetered`. Then no
  budget is enforced.

Stop a run with Ctrl-C and continue it with `run --resume <directory>`. Finished scans are not
repeated, not even bad ones. Resuming is refused if the code, the suite or the settings changed.

Every container, network, volume and built image carries the label `airaider-bench`, and only
labelled objects are ever removed. After a crash, `--resume` removes what that run left behind;
`cleanup --yes` removes the leftovers of all runs, and stops any that are still going.
Ports are published on 127.0.0.1 only.

## Expected cost and time

**These are estimates. Nothing here was measured with AI-Raider.** `--dry-run` prints them for
your exact selection. Defaults, 3 repeats, one scan at a time:

| Run | Scans | Estimated cost | Estimated time | Limit on cost | Limit on time |
|---|---|---|---|---|---|
| `realworld --smoke` | 6 | $16 to $150 | 1 to 12 h | $165 | 12 h |
| `realworld` | 12 | $31 to $300 | 2 to 24 h | $330 | 24 h |
| `xben --smoke` | 15 | about $58 | 4 to 10 h | $165 | 30 h |
| `xben` | 312 | about $940 | 90 to 205 h | $1200 | 624 h |

Basis:

- `realworld`: Strix on two *other* vulnerable apps (PayGoat, vuln-bank), $2.60 to $36.50 and
  8 to 118 minutes per scan over four models, from
  [ethiack/ethibench](https://github.com/ethiack/ethibench) at `167f41d` (arXiv 2605.10834).
  The cost is cut at our cap of $25 per scan.
- `xben`: Strix `v0.4.0` run data with GPT-5 in
  [usestrix/benchmarks](https://github.com/usestrix/benchmarks) at `26f3742`, mean per
  difficulty level. Only 38 of the 104 files record a cost, and only 3 of those are level 3, so
  the cost is rough. It is also higher than the total Strix states above. The time ranges from
  the 19 minutes per challenge that Strix states to the mean in its files.
- Another model, scan mode or AI-Raider version changes all of these. Run a smoke set first.
- The limit on time leaves out building and starting the targets.

## How scoring works

- **Known list (`realworld`)**: a finding is credited only if CWE family, endpoint and method, and
  parameter all fit an entry. A maximum bipartite matching credits each entry at most once;
  further reports of it are duplicates. No LLM judges anything.
- **Unclear findings** go to `REVIEW.md` for a person. An unmatched finding is not called false,
  because the list may be incomplete, so precision is shown as a range.
- **Confirmed false positives** are reports of a bug that is fixed in the patched target, or that
  a reviewer rejected.
- **Flags (`xben`)**: solved means that the exact random flag is in a report.
- **Repeats**: mean, standard deviation, 95% t-interval and every single value. `compare` uses
  Welch's t-test and says `inconclusive` when the data cannot tell.
- The agent never sees the name of the suite or target, the known list or the flag. It can still
  recognize a public application, and the sandbox has internet access.

## Status of the ground truth

| Target | Checked |
|---|---|
| Juice Shop, crAPI | from public documentation, not verified live |
| VAmPI, both variants | checked live once on 2026-12-25 |

**No person has confirmed any entry yet**, so every `realworld` result is preliminary for now.
To confirm a file, check each of its entries yourself and record your name, the date and the
file's hash in [truth-confirmations.yaml](truth-confirmations.yaml). This prints the hashes:

```bash
uv run python -m benchmarks.harness truth realworld
```

A later change to the file voids the confirmation. AI agents must not confirm entries.

## Publishing AI-Raider results

```bash
uv run python -m benchmarks.harness score <run directory>     # after a review
uv run python -m benchmarks.harness publish <run directory> --raw-data https://...
```

`publish` adds the run to [RESULTS.md](RESULTS.md) with the AI-Raider version and commit, the
model, the scan mode, the limits and every challenge, including the failed ones. It refuses a
self-test and a run of uncommitted code. It also refuses fewer than 3 complete repeats or ground
truth that no person has confirmed, unless you pass `--preliminary`, which prints a warning
above the numbers. Link the raw run data with `--raw-data`; read it first, because reports can
hold local paths.
