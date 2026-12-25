#!/usr/bin/env bash
# Rebuild the lock files of the --tools image after editing a version in *.in. Needs uv.
#
#   ./containers/tools/update-locks.sh            every lock file
#   ./containers/tools/update-locks.sh prowler    one of them
#
# 3.13 is TOOLS_PYTHON in containers/Dockerfile.tools. azure.in names the pre-release packages that
# azure-cli itself requires, so that no other package may resolve to a pre-release.
set -euo pipefail
cd "$(dirname "$0")"
export POETRY_DYNAMIC_VERSIONING_BYPASS=1.6.0

if [ "$#" -eq 0 ]; then
  set -- *.in
fi
for name in "$@"; do
  name="${name%.in}"
  options=()
  if [ -f "$name.override" ]; then
    options=(--override "$name.override")
  fi
  uv pip compile --universal --python-version 3.13 --generate-hashes --no-header \
    --no-annotate --quiet ${options[@]+"${options[@]}"} "$name.in" -o "$name.txt"
done
