#!/usr/bin/env bash
# Build the sandbox image the agents run in. No image is published, so this local
# build is how every install gets it.
#
#   ./containers/build-sandbox.sh           default image, on top of the upstream sandbox
#   ./containers/build-sandbox.sh --full    the same tools from Kali packages, without the
#                                           upstream image (several GB, slow)
#   ./containers/build-sandbox.sh --tools   the default image plus client tools for internal
#                                           networks, cloud accounts and Opengrep, as a
#                                           second image whose tag ends in -tools
#
# --tools passes further arguments to docker build, for example --build-arg WITH_GCLOUD=0
# (see containers/Dockerfile.tools). It builds the default image first if that is missing;
# BASE_IMAGE names another one to build on.
#
# TAG names the result. The default is what the program looks for
# (AIRAIDER_IMAGE in airaider/config/settings.py).
set -euo pipefail
cd "$(dirname "$0")/.."
given_tag="${TAG:-}"
TAG="${TAG:-ai-raider-sandbox:0.1.0}"

# check-image.sh compares this label with the checkout.
labelled() {
  echo "ai-raider.build.$1=$(./containers/input-hash.sh "$1")"
}

option="${1:-}"
case "$option" in
  "")
    label="$(labelled sandbox)"
    docker build -f containers/Dockerfile.airaider --label "$label" -t "$TAG" containers/
    ;;
  --full)
    label="$(labelled sandbox-full)"
    docker build -f containers/Dockerfile --label "$label" -t "$TAG" .
    ;;
  --tools)
    shift
    label="$(labelled sandbox-tools)"
    arguments=""
    [ "$#" -eq 0 ] || arguments="$(printf '%q ' "$@")"
    base="${BASE_IMAGE:-}"
    if [ -z "$base" ]; then
      base="$(sed -n 's/^TAG="${TAG:-\(.*\)}"$/\1/p' containers/build-sandbox.sh)"
      if ! docker image inspect "$base" >/dev/null 2>&1; then
        TAG="$base" ./containers/build-sandbox.sh
      fi
    fi
    TAG="${given_tag:-$base-tools}"
    docker build -f containers/Dockerfile.tools --build-arg BASE_IMAGE="$base" "$@" \
      --label "$label" --label "ai-raider.build.arguments=${arguments% }" \
      --label "ai-raider.build.base=${BASE_IMAGE:-}" -t "$TAG" containers/
    ;;
  *)
    sed -n '2,19p' "$0" >&2
    exit 2
    ;;
esac
echo "Built $TAG"
