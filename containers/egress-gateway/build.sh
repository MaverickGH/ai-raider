#!/usr/bin/env bash
# Build the egress gateway image that --engagement scans need.
# The tag's number is the gateway config version (airaider/runtime/egress.py).
set -euo pipefail
cd "$(dirname "$0")/../.."
TAG="${TAG:-ai-raider-egress-gateway:3}"
# check-image.sh compares this label with the checkout.
label="ai-raider.build.egress-gateway=$(./containers/input-hash.sh egress-gateway)"
docker build -f containers/egress-gateway/Dockerfile --label "$label" -t "$TAG" .
echo "Built $TAG"
