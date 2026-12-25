#!/usr/bin/env bash
# Compare a local image with the files in this checkout.
#
#   ./containers/check-image.sh IMAGE [NAME]
#
# Prints the command that rebuilds IMAGE and exits with 3 if it was built from other
# files, or has no label that tells. Prints nothing and exits with 0 if it is current or
# not on this machine. NAME is the image's name for build-images.sh (default: sandbox).
# Nothing is built or changed.
set -euo pipefail
cd "$(dirname "$0")"

image="${1:?usage: check-image.sh IMAGE [NAME]}"
name="${2:-sandbox}"

label() {
  docker image inspect --format "{{index .Config.Labels \"ai-raider.build.$1\"}}" "$image"
}
is_stale() {
  [ "$(label "$1")" != "$(./input-hash.sh "$1")" ]
}

docker image inspect "$image" >/dev/null 2>&1 || exit 0

if [ "$name" != sandbox ]; then
  is_stale "$name" || exit 0
  # build-images.sh knows one tag for each image. Another one needs the image's own script.
  own="$name/build.sh"
  if [ -f "$own" ] && [ "$(sed -n 's/^TAG="${TAG:-\(.*\)}"$/\1/p' "$own")" != "$image" ]; then
    printf 'TAG=%q %q\n' "$image" "$PWD/$own"
  else
    printf '%q %s\n' "$PWD/build-images.sh" "$name"
  fi
  exit 3
fi

script="$(printf '%q' "$PWD/build-sandbox.sh")"
default="$(sed -n 's/^TAG="${TAG:-\(.*\)}"$/\1/p' build-sandbox.sh)"

# TAG=... in front of a command, unless the script picks this tag by itself.
tag_for() {
  [ "$image" = "$1" ] || printf 'TAG=%q ' "$image"
}

# An image inherits the labels of the one it is built on, so the tools variant tells
# what its base was built from as well.
base=sandbox
build_base="$script"
if [ -n "$(label sandbox-full)" ]; then
  base=sandbox-full
  build_base="$script --full"
fi

case "$image" in *-tools) tools=true ;; *) tools=false ;; esac
[ -z "$(label sandbox-tools)" ] || tools=true

if [ "$tools" = false ]; then
  is_stale "$base" || exit 0
  printf '%s%s\n' "$(tag_for "$default")" "$build_base"
  exit 3
fi

own_base="$(label base)"
build_tools="$(tag_for "${own_base:-$default}-tools")$script --tools"
# Arguments the image was built with, already quoted by build-sandbox.sh.
arguments="$(label arguments)"
[ -z "$arguments" ] || build_tools="$build_tools $arguments"

if [ -n "$own_base" ]; then
  # Built on an image of the operator, which only they can judge.
  is_stale sandbox-tools || exit 0
  printf 'BASE_IMAGE=%q %s\n' "$own_base" "$build_tools"
elif is_stale "$base"; then
  printf '%s && %s\n' "$build_base" "$build_tools"
elif is_stale sandbox-tools; then
  printf '%s\n' "$build_tools"
else
  exit 0
fi
exit 3
