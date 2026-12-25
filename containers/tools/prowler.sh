#!/bin/sh
# prowler, except that "prowler --version" does not ask api.github.com for a newer
# release. Prowler has no setting for that; a scan does not ask.
env=/opt/tools/prowler/bin
case "$#:${1:-}" in
  1:-v | 1:--version)
    exec "$env/python" -c 'import importlib.metadata as m; print("Prowler", m.version("prowler"))'
    ;;
esac
exec "$env/prowler" "$@"
