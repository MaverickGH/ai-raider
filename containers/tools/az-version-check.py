"""Stop the Azure CLI from asking for a newer version of itself.

The first command in a new ~/.azure, and later some help pages, ask
azcliprod.blob.core.windows.net. There is no setting for it, but nothing is asked while
versionCheck.json names the installed version and a check that is recent enough.
"""

import importlib.metadata
import json
from pathlib import Path


PACKAGES = {
    "azure-cli": "azure-cli",
    "core": "azure-cli-core",
    "telemetry": "azure-cli-telemetry",
}
NEVER = "2999-01-01 00:00:00.000000"

state = {
    "versions": {
        name: {"local": importlib.metadata.version(package)} for name, package in PACKAGES.items()
    },
    "update_time": NEVER,
    "check_time": NEVER,
}
path = Path.home() / ".azure/versionCheck.json"
path.parent.mkdir(mode=0o700, exist_ok=True)
path.write_text(json.dumps(state), encoding="utf-8")
