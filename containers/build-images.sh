#!/usr/bin/env bash
# Build the images AI-Raider runs. setup.sh and the GitHub Action call this.
#
#   ./containers/build-images.sh                         every image
#   ./containers/build-images.sh sandbox                 only the named ones
#   ./containers/build-images.sh --if-missing sandbox    skip what is already built
#
# To add an image, add a build script; nothing here changes. An image NAME is built by
# containers/build-NAME.sh or containers/NAME/build.sh. The script takes its image name
# from a line of the form TAG="${TAG:-<name>:<version>}".
set -euo pipefail
cd "$(dirname "$0")"

# One TAG must not name every image.
unset TAG

if_missing=false
if [ "${1:-}" = "--if-missing" ]; then
  if_missing=true
  shift
fi

script_for() {
  local path
  for path in "build-$1.sh" "$1/build.sh"; do
    if [ -f "$path" ] && [ "$1" != "images" ]; then
      echo "$path"
      return 0
    fi
  done
  echo "Unknown image: $1" >&2
  return 2
}

if [ "$#" -eq 0 ]; then
  names=()
  for path in build-*.sh */build.sh; do
    case "$path" in
      "build-images.sh" | "*/build.sh") ;;
      build-*.sh) path="${path#build-}"; names+=("${path%.sh}") ;;
      *) names+=("${path%/build.sh}") ;;
    esac
  done
  set -- "${names[@]}"
fi

for name in "$@"; do
  script="$(script_for "$name")"
  image="$(sed -n 's/^TAG="${TAG:-\(.*\)}"$/\1/p' "$script")"
  if [ -z "$image" ]; then
    echo "$script does not name its image" >&2
    exit 2
  fi
  if [ "$if_missing" = true ] && docker image inspect "$image" >/dev/null 2>&1; then
    echo "$image is already built"
    continue
  fi
  bash "$script"
done
