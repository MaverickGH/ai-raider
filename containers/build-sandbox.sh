#!/usr/bin/env bash
# Build the sandbox image the agents run in. No image is published, so this local
# build is how every install gets it.
#
#   ./containers/build-sandbox.sh           default image, on top of the upstream sandbox
#   ./containers/build-sandbox.sh --full    the same tools from Kali packages, without the
#                                           upstream image (several GB, slow)
#
# TAG names the result. The default is what the program looks for
# (AIRAIDER_IMAGE in airaider/config/settings.py).
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${TAG:-ai-raider-sandbox:0.1.0}"

case "${1:-}" in
  "")
    docker build -f containers/Dockerfile.airaider -t "$TAG" containers/
    ;;
  --full)
    docker build -f containers/Dockerfile -t "$TAG" .
    ;;
  *)
    sed -n '2,10p' "$0" >&2
    exit 2
    ;;
esac
echo "Built $TAG"
