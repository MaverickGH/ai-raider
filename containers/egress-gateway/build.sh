#!/usr/bin/env bash
# Build the egress gateway image that --engagement scans need.
# The tag's number is the gateway config version (airaider/runtime/egress.py).
set -euo pipefail
cd "$(dirname "$0")/../.."
TAG="${TAG:-ai-raider-egress-gateway:2}"
docker build -f containers/egress-gateway/Dockerfile -t "$TAG" .
echo "Built $TAG"
