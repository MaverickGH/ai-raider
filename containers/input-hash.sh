#!/usr/bin/env bash
# Print a hash of the files an image is built from. The build scripts put it on the
# image as the label ai-raider.build.NAME, and check-image.sh compares it later.
#
#   ./containers/input-hash.sh sandbox         build-sandbox.sh
#   ./containers/input-hash.sh sandbox-full    build-sandbox.sh --full
#   ./containers/input-hash.sh sandbox-tools   build-sandbox.sh --tools, without its base
#   ./containers/input-hash.sh egress-gateway  egress-gateway/build.sh
#   ./containers/input-hash.sh NAME            every file in containers/NAME/
#
# A file that a Dockerfile starts to use has to be added here;
# tests/test_stale_image.py compares the two.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  sandbox)
    files=(containers/Dockerfile.airaider)
    ;;
  sandbox-full)
    files=(containers/Dockerfile containers/docker-entrypoint.sh
      airaider/tools/proxy/caido_api.py)
    ;;
  sandbox-tools)
    files=(containers/Dockerfile.tools containers/tools/install-env.sh
      containers/tools/check-tools.sh containers/tools/az-version-check.py
      containers/tools/prowler.sh containers/tools/*.txt)
    ;;
  egress-gateway)
    files=(containers/egress-gateway/Dockerfile containers/egress-gateway/gateway.py
      airaider/engagement/matching.py)
    ;;
  "" | */* | .*)
    sed -n '2,12p' "$0" >&2
    exit 2
    ;;
  *)
    files=("containers/$1"/*)
    ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sum=(sha256sum)
else
  sum=(shasum -a 256)
fi
# Hashing the list also notices a renamed, added or removed file.
list="$("${sum[@]}" "${files[@]}")"
printf '%s\n' "$list" | LC_ALL=C sort -k 2 | "${sum[@]}" | cut -d ' ' -f 1
