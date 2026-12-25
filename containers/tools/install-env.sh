#!/bin/bash
# install-env.sh NAME LOCKFILE COMMAND...
# Install a hashed lock file into /opt/tools/NAME and link its commands into the PATH.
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
uv pip install --quiet --python "/opt/tools/$name/bin/python" \
  --require-hashes --no-deps "${options[@]}" -r "$lock"
rm -rf "$UV_CACHE_DIR" /tmp/uv-*.lock
for command in "$@"; do
  ln -s "/opt/tools/$name/bin/$command" "/usr/local/bin/$command"
done
