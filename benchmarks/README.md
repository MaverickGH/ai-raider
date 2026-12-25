# Benchmarks

**AI-Raider has no published benchmark results of its own yet.** Nobody has run the
suite below against this fork and published the data, so we make no claim about its
success rate.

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

## Publishing AI-Raider results

A result belongs on this page once it names the AI-Raider version or commit, the model,
the scan mode and budget, and links to the raw run data, including the failed challenges.
