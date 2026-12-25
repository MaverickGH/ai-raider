# Telemetry

AI-Raider sends no telemetry. It is off by default, and the package contains no destination and no
key, so turning it on is not enough to send anything.

The code stays for teams that run many scans and want usage events in their own analytics. An event
leaves the machine only when both conditions hold:

1. `AIRAIDER_TELEMETRY=1` is set.
2. You name a destination that you control:

| Variable | Destination |
|----------|-------------|
| `AIRAIDER_POSTHOG_HOST` and `AIRAIDER_POSTHOG_API_KEY` | Your PostHog project ([posthog.py](posthog.py)) |
| `AIRAIDER_SCARF_ENDPOINT` | Your Scarf gateway ([scarf.py](scarf.py)) |

## What an event contains

- **System:** OS, architecture, Python version, AI-Raider version, and a random id for the process.
- **Scan:** mode, whitebox or blackbox, interactive or not, whether instructions were given, whether
  this is the first run on the machine, duration, and how the scan ended.
- **Model:** the model name, whether it runs on an API key or a subscription, request and token
  counts, and cost.
- **Findings:** severity, CWE, whether the finding has a CVE, and counts by severity.
- **Skills:** names of the skills the scan loaded, including your own private skills.
- **Errors:** category, scan phase, and exception class names.
- **Viewer** (PostHog only): that it was opened, steered an agent, or used an email feature.

Events never contain targets, file paths, finding text, code, prompts, model responses, exception
messages or stack traces.

[logging.py](logging.py) writes logs to the run directory on your disk. It sends nothing.

Everything else that can leave the machine is listed in
[What leaves your machine](../../docs/advanced/network.mdx).
