#!/usr/bin/env bash
# Verify a Basanos deployment end to end on aristoteles-netcup (BAS-FIX-05).
#
#   scripts/verify_netcup_basanos_e2e.sh                 on the server, as root
#   scripts/verify_netcup_basanos_e2e.sh --local         a rehearsal on any host
#
# --local leaves out the slices, the OOM accounting and the strict toolchain. It shows
# that the script works. It does not accept a deployment, and says so at the end.
#
# Needs: VAMPI_DIR and DVD_DIR (checkouts), bwrap, forge, slither, aderyn, and VAMPI_PYTHON,
# an interpreter with VAmPI's requirements.txt installed. PYTHON is audit-core's own. On the
# server it and the tools are those of the basanos-mcp unit, so run this after the deployment.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(dirname "$here")
: "${VAMPI_DIR:=$repo/../VAmPI}"
: "${DVD_DIR:=$repo/../damn-vulnerable-defi}"
: "${VAMPI_PYTHON:?an interpreter with the requirements.txt of VAmPI installed}"
: "${CELL_SLICE:=praxis-cells.slice}"
: "${SOLVER_SLICE:=oikos-solvers.slice}"

mode=netcup
case "${1:-}" in
  "") ;;
  --local) mode=local ;;
  *) echo "usage: $0 [--local]" >&2; exit 64 ;;
esac

if [ "$mode" = netcup ]; then
  # Root's PATH has none of these tools on NixOS, and other ones would prove nothing.
  unit_path=$(systemctl show basanos-mcp.service --property=Environment --value |
    tr ' ' '\n' | sed -n 's/^PATH=//p')
  [ -n "$unit_path" ] || { echo "no basanos-mcp.service here" >&2; exit 1; }
  PATH=$unit_path:$PATH
  : "${PYTHON:=$(PATH=$unit_path command -v python3)}"
fi
: "${PYTHON:=$repo/.venv/bin/python}"

oom_kills() {  # the sum over both slices
  local total=0 slice file n
  for slice in "$CELL_SLICE" "$SOLVER_SLICE"; do
    file=$(find /sys/fs/cgroup -maxdepth 4 -type d -name "$slice" -print -quit)/memory.events
    [ -r "$file" ] || { echo "no cgroup for $slice" >&2; return 1; }
    n=$(awk '$1 == "oom_kill" { print $2 }' "$file")
    total=$((total + n))
  done
  echo "$total"
}

work=$(mktemp -d "${TMPDIR:-/var/tmp}/basanos-e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT

args=(--mode "$mode" --work "$work" --vampi "$VAMPI_DIR" --vampi-python "$VAMPI_PYTHON" --dvd "$DVD_DIR")
run=("$PYTHON" "$here/netcup_e2e/verify.py" "${args[@]}")

if [ "$mode" = local ]; then
  env -u XDG_RUNTIME_DIR PYTHONPATH="$repo/src" "${run[@]}"
  echo "LOCAL REHEARSAL PASSED. This does not accept the Netcup deployment."
  exit 0
fi

[ "$(id -u)" = 0 ] || { echo "run it as root: it starts a unit in $CELL_SLICE" >&2; exit 77; }
before=$(oom_kills)
# A system unit starts without XDG_RUNTIME_DIR, which is the condition that broke p1.
systemd-run --quiet --wait --pipe --collect --slice="$CELL_SLICE" \
  --setenv=PATH="$PATH" --setenv=PYTHONPATH="$repo/src" --setenv=HOME="$HOME" \
  --setenv=LOGOS_ENDPOINT="${LOGOS_ENDPOINT:-http://127.0.0.1:8300}" \
  --setenv=LOGOS_TOKEN="${LOGOS_TOKEN:-}" \
  --setenv=LOGOS_ROOT="${LOGOS_ROOT:-}" --setenv=LOGOS_TOOLCHAIN="${LOGOS_TOOLCHAIN:-}" \
  --setenv=BASANOS_SOUFFLE_AOT_CACHE="${BASANOS_SOUFFLE_AOT_CACHE:-/var/cache/basanos/souffle-aot}" \
  --setenv=OIKOS_HEAVY_FLOCK_PATH="${OIKOS_HEAVY_FLOCK_PATH:-/run/oikos/locks/heavy_solver.flock}" \
  -- "${run[@]}"
after=$(oom_kills)
[ "$before" = "$after" ] || { echo "FAIL $((after - before)) OOM kill(s) in the slices" >&2; exit 1; }
echo "NETCUP VERIFICATION PASSED"
