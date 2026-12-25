#!/bin/bash
# install-env.sh NAME LOCKFILE COMMAND...
# Install a hashed lock file into /opt/tools/NAME and link its commands into the PATH.
#
# Only wheels are accepted, except for the packages in SOURCE_BUILDS (names separated by
# spaces): those may be built from source. Building runs code of the build tools, so these
# come from BUILD_LOCK, with hashes too, and nothing else is downloaded for a build. A new
# package without a wheel, or one that needs another build tool, therefore stops the image.
set -euo pipefail
name="$1" lock="$2"
shift 2
# The sandbox points these at its own Python environment.
unset VIRTUAL_ENV PYTHONPATH
export UV_CACHE_DIR=/tmp/uv-cache UV_LINK_MODE=copy
# An interpreter of their own (checked by uv against its built-in sums): the locks are
# made for this version, and the one of the rolling base image changes.
export UV_PYTHON_INSTALL_DIR=/opt/tools/python
uv venv --quiet --managed-python --python "$TOOLS_PYTHON" "/opt/tools/$name"
# The lock is complete, so dependencies are not resolved again.
options=(--compile-bytecode)
if [ "${COMPILE:-1}" = 0 ]; then
  options=()
fi
python="/opt/tools/$name/bin/python"
packages() { sed -En 's/^([A-Za-z0-9][A-Za-z0-9._-]*)(==| @ ).*/\1/p' "$1"; }

build_tools=()
if [ -n "${SOURCE_BUILDS:-}" ]; then
  uv pip install --quiet --python "$python" --require-hashes --no-deps \
    --only-binary :all: -r "$BUILD_LOCK"
  # Without isolation a build sees exactly these. uv would fetch the ones that a
  # --build-constraints file does not list without a hash.
  options+=(--no-build-isolation)
  while read -r package; do
    grep -Eq "^$package(==| @ )" "$lock" || build_tools+=("$package")
  done < <(packages "$BUILD_LOCK")
fi
while read -r package; do
  case " ${SOURCE_BUILDS:-} " in
    *" $package "*) ;;
    *) options+=(--only-binary "$package") ;;
  esac
done < <(packages "$lock")

uv pip install --quiet --python "$python" \
  --require-hashes --no-deps "${options[@]}" -r "$lock"
if [ "${#build_tools[@]}" -gt 0 ]; then
  uv pip uninstall --quiet --python "$python" "${build_tools[@]}"
fi
rm -rf "$UV_CACHE_DIR" /tmp/uv-*.lock
for command in "$@"; do
  ln -s "/opt/tools/$name/bin/$command" "/usr/local/bin/$command"
done
