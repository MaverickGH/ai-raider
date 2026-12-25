#!/bin/bash
# Start every tool of the --tools image once and print "name<TAB>version".
# Exits 1 if a tool of an included group is missing or does not start.
set -uo pipefail
failed=0

# check NAME COMMAND...: the first output line that contains a digit is the version.
check() {
  local name="$1" output line
  shift
  if ! command -v "$1" >/dev/null; then
    echo "$name: not installed" >&2
    failed=1
    return
  fi
  if ! output="$("$@" 2>&1 </dev/null)"; then
    printf '%s: does not start\n%s\n' "$name" "$output" >&2
    failed=1
    return
  fi
  output="$(sed $'s/\033\\[[0-9;]*m//g' <<<"$output")"
  line="$(grep -m1 '[0-9]' <<<"$output" | tr -s '[:space:]' ' ')"
  line="${line% }"
  printf '%s\t%s\n' "$name" "${line:-started}"
}

# For tools without a version option: the program must start, the version comes from its package.
package() {
  local command="$1" name="$2"
  if command -v "$command" >/dev/null; then
    printf '%s\t%s\n' "$command" "$(dpkg-query -W -f='${Package} ${Version}' "$name")"
  else
    echo "$command: not installed" >&2
    failed=1
  fi
}

# The version of a Python tool is that of its distribution.
python_tool() {
  local env="$1" dist="$2" command="$3"
  if "$command" --help >/dev/null 2>&1 </dev/null; then
    printf '%s\t%s\n' "$command" \
      "$("/opt/tools/$env/bin/python" -c 'import sys, importlib.metadata as m; print(m.version(sys.argv[1]))' "$dist")"
  else
    echo "$command: does not start" >&2
    failed=1
  fi
}

if [ "${WITH_AD:-1}" = 1 ]; then
  # NetExec exits with 1 after printing its version.
  check netexec bash -c 'netexec --version | grep "^[0-9]"'
  check nxc bash -c 'nxc --version | grep "^[0-9]"'
  python_tool impacket impacket secretsdump.py
  python_tool impacket impacket impacket-GetUserSPNs
  python_tool impacket ldapdomaindump ldapdomaindump
  python_tool certipy certipy-ad certipy
  python_tool bloodhound bloodhound-ce bloodhound-ce-python
  check enum4linux-ng enum4linux-ng --help
  check ldapsearch ldapsearch -VV
  check smbclient smbclient --version
  check rpcclient rpcclient --version
  package kinit krb5-user
  check snmpget snmpget --version
  package showmount nfs-common
  check rsync rsync --version
  check tcpdump tcpdump --version
  check faketime faketime --version
  check lsof lsof -v
fi
if [ "${WITH_CLOUD:-1}" = 1 ]; then
  check aws aws --version
  check az az version --output tsv
  check kubectl kubectl version --client
fi
if [ "${WITH_PROWLER:-1}" = 1 ]; then
  check prowler prowler --version
fi
if [ "${WITH_GCLOUD:-1}" = 1 ]; then
  check gcloud gcloud --version
  check gsutil gsutil version
fi
if [ "${WITH_OPENGREP:-1}" = 1 ]; then
  check opengrep opengrep --version
fi
exit "$failed"
