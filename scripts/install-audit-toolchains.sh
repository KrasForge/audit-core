#!/usr/bin/env bash
# Install the OPTIONAL external toolchains that upgrade audit-core's gated
# analysis paths from a degraded ("unknown" / scaffold-only) result to a real
# run. Every path is import-/PATH-guarded in code, so audit-core works without
# any of these — this script just un-degrades them.
#
# Grouped by the pipeline phase each toolchain serves:
#   Static analysis (p1/p3/p4): slither, mythril, semgrep, solhint, aderyn, wake
#                               -> the automated-triage detectors actually run
#                               instead of no-oping with a skippedReason.
#   Fuzzing (p2/p5/p6):         foundry (forge/anvil/cast), echidna, medusa
#                               -> invariant/property fuzzing + fork harness run.
#   Formal / symbolic (p2/p5):  halmos  (+ mythril above doubles as symbolic)
#                               -> the formal-verification harnesses run.
#   Bytecode (p1/p3):           evm-cfg-builder, evmole, heimdall -> CFG / selector +
#                               ABI recovery for verified-source-less targets.
#   Visualization (p1/p3):      sol2uml, surya (npm), sol2seq (cargo) ->
#                               call/inherit graphs, UML, sequence diagrams.
#   Economic sim (p5/p6):       nashpy, radcad (pip) -> equilibrium mixed-strategy
#                               enrichment + radCAD economic sweeps run.
#   zk-provenance (p1):         circom + snarkjs -> VK reproduction + ceremony
#                               verification (needs BOTH).
#
# Idempotent: skips anything already on PATH. Best-effort: a blocked download
# (e.g. a restricted network policy) is reported, not fatal — install what you
# can and the rest stays gracefully degraded. Re-run after fixing network/PATH.
#
# Architecture-aware (#3328): the script detects `uname -s`/`uname -m` and every
# prebuilt release asset it downloads names THIS machine's architecture, so an
# aarch64 host never gets an x86_64 binary that cannot exec. It also writes a
# per-tool install record (default
# $XDG_STATE_HOME/audit-core/toolchain-install.json, overridable with
# AUDIT_CORE_TOOLCHAIN_REPORT) so `audit-core tools` can tell "absent" from
# "absent because this architecture has no build".
#
# Usage:
#   bash scripts/install-audit-toolchains.sh              # everything below
#   bash scripts/install-audit-toolchains.sh --pip-only   # just Python (pip) tools
#   bash scripts/install-audit-toolchains.sh --analysis   # static+fuzzing+formal only
#                                                          # (skip sim/zk enrichment)
set -uo pipefail

mode="all"
case "${1:-}" in
  --pip-only)  mode="pip-only" ;;
  --analysis)  mode="analysis" ;;
  "")          mode="all" ;;
  *) echo "unknown option: $1 (use --pip-only | --analysis)"; exit 2 ;;
esac

ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; }
skip() { printf '  \033[33m•\033[0m %s\n' "$1"; }
warn() { printf '  \033[31m✗\033[0m %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ── Architecture detection (#3328) ───────────────────────────────────────────
# There was no `uname` anywhere in this script and the echidna asset URL was a
# hardcoded `-linux-x86_64` tarball. On an aarch64 host (Hetzner CAX, Oracle
# Ampere, AWS Graviton) that fetches nothing usable — and because every wrapper
# no-ops with a `skippedReason` when its binary is absent, nothing failed
# loudly. `scan_all` still returned, p5 still emitted results, and Echidna
# simply never ran: a quietly weaker audit, which is worse than a broken one.
uname_s="$(uname -s 2>/dev/null || echo unknown)"
uname_m="$(uname -m 2>/dev/null || echo unknown)"
case "$uname_s" in
  Linux)  OSK=linux ;;
  Darwin) OSK=darwin ;;
  *)      OSK="$(printf '%s' "$uname_s" | tr '[:upper:]' '[:lower:]')" ;;
esac
# arm64 and aarch64 are the same silicon under two spellings, as are amd64 and
# x86_64; anything else is passed through rather than guessed at.
case "$uname_m" in
  x86_64|amd64|x64)  ARCH=x86_64 ;;
  aarch64|arm64)     ARCH=aarch64 ;;
  *)                 ARCH="$uname_m" ;;
esac
PLATFORM="$OSK-$ARCH"

# ── Install record (#3328) ───────────────────────────────────────────────────
# `audit-core tools` shows a bare ✗ for every absent binary, which conflates
# three worlds: never requested, install attempted and failed, and no build
# exists for this machine. Only the last is un-fixable by re-running this
# script, so the pre-flight has to be able to tell it apart. This script is the
# only thing that ever *observes* which one applies, so it writes down what it
# saw and `audit_core.toolchain_arch` reads it back. Nothing is asserted: a
# "no build for this arch" verdict means every arch-specific asset URL was
# probed and github answered 404 to all of them.
RECORD_PATH="${AUDIT_CORE_TOOLCHAIN_REPORT:-${XDG_STATE_HOME:-$HOME/.local/state}/audit-core/toolchain-install.json}"
RECORD_ROWS=""

json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/ /g' | tr -d '\000-\037'; }

# record <binary> <status> [reason]
# status: present | installed | failed | skipped | no-build-for-arch
record() {
  RECORD_ROWS="${RECORD_ROWS}${RECORD_ROWS:+,}
    {\"binary\": \"$(json_escape "$1")\", \"status\": \"$(json_escape "$2")\", \"reason\": \"$(json_escape "${3:-}")\", \"platform\": \"$PLATFORM\"}"
}

write_record() {
  local dir
  dir="$(dirname "$RECORD_PATH")"
  mkdir -p "$dir" 2>/dev/null || { skip "could not write the install record to $RECORD_PATH"; return 0; }
  # Best-effort like everything else here: a record we cannot write costs a
  # reason string in `audit-core tools`, never an install.
  printf '{\n  "platform": "%s",\n  "os": "%s",\n  "arch": "%s",\n  "tools": [%s\n  ]\n}\n' \
    "$PLATFORM" "$OSK" "$ARCH" "$RECORD_ROWS" > "$RECORD_PATH" 2>/dev/null \
    || skip "could not write the install record to $RECORD_PATH"
}

# Fetch the first release asset that exists. $1 = destination file, the rest are
# candidate URLs tried in order. EVERY candidate must name THIS machine's
# architecture: falling back to another arch's asset is what produced a binary
# that could not exec.
#   0 = downloaded, 2 = github answered but no candidate exists (no build for
#   this platform), 1 = github unreachable (proxy / network policy).
fetch_release_asset() {
  local dest="$1"; shift
  local url rc answered=1
  for url in "$@"; do
    [ -n "$url" ] || continue
    # `&&`, not `if`: an `if` whose condition is false and which has no `else`
    # exits 0, so reading `$?` after it reported success for every 404 and the
    # arch verdict could never fire.
    curl -fsSL "$url" -o "$dest" 2>/dev/null && return 0
    rc=$?
    # curl exit 22 = the server answered with an HTTP >= 400. That means github
    # is reachable and the asset is simply not published, which is the verdict
    # worth recording; anything else is a transport failure and must not be
    # reported as "no build for this arch".
    [ "$rc" = 22 ] && answered=0
  done
  [ "$answered" = 0 ] && return 2
  return 1
}

# The tag of a repo's latest github release, via the /releases/latest redirect,
# so no API token is needed. Empty when the redirect cannot be resolved.
gh_latest_tag() {
  curl -fsSLI -o /dev/null -w '%{url_effective}' \
    "https://github.com/$1/releases/latest" 2>/dev/null | sed -n 's#.*/tag/##p'
}

# The first writable directory to drop a downloaded binary into. A container
# running as root gets /usr/local/bin exactly as before; an unprivileged host
# used to fail the `tar -C /usr/local/bin` and report "release unreachable",
# blaming the network for a permission problem. (#3328)
writable_bindir() {
  local d
  for d in /usr/local/bin "$HOME/.local/bin"; do
    mkdir -p "$d" 2>/dev/null
    [ -w "$d" ] && { printf '%s' "$d"; return 0; }
  done
  return 1
}

# ── Why an install failed (#3837) ────────────────────────────────────────────
# py_cli and npm_cli used to send the package manager's stderr to /dev/null and
# record a fixed guess in its place: "pipx/pip install of $pkg failed (network
# policy? pip/pipx present?)". That is not a hedge. It is written into
# toolchain-install.json, and `audit-core tools` prints it as
# `unavailableReason`, where a reader takes it as a measured cause. For sol2seq
# the network was fine, pipx was fine, and the package was never on PyPI at all
# — all three of the string's claims were false, and it sent the reader to
# debug a proxy that was working. This script is the only thing that ever sees
# WHY an install failed, so it now reads the real output and says which of
# "no such package" / "cannot reach the registry" / something else happened.
#
# install_failure_reason <manager> <registry> <package> <output>
# Prints one short line. The reason is read under pressure by someone deciding
# whether a phase really ran, so it stays plain and bounded: a package manager
# can print thousands of lines, and all of them would land in one JSON field.
install_failure_reason() {
  local manager="$1" registry="$2" pkg="$3" raw="$4" flat lower detail
  flat="$(printf '%s' "$raw" | tr '\r\n\t' '   ' | tr -s ' ' | sed -e 's/^ //' -e 's/ $//')"
  lower="$(printf '%s' "$flat" | tr '[:upper:]' '[:lower:]')"
  # The last line that names an error is the one that says what went wrong;
  # everything above it is usually resolver progress.
  detail="$(printf '%s\n' "$raw" \
            | grep -aiE 'error|not found|no matching|no solution|unable|cannot|failed' \
            | tail -1)"
  [ -z "$detail" ] && detail="$flat"
  detail="$(printf '%s' "$detail" | tr '\r\n\t' '   ' | tr -s ' ' \
            | sed -e 's/^ //' -e 's/ $//' | cut -c1-120)"
  # Transport is tested BEFORE "no such package", not after, and the order is
  # load-bearing. pip answers an unreachable index with "Could not find a
  # version that satisfies the requirement X" — the same sentence it prints for
  # a name that does not exist. Reading that first would record "PyPI has no
  # package named X" during a proxy outage, which is the original defect again
  # with the blame pointing the other way. Any sign of a transport failure wins.
  case "$lower" in
    *"could not resolve host"*|*"temporary failure in name resolution"*|\
    *"name or service not known"*|*"network is unreachable"*|\
    *"connection refused"*|*"connection reset"*|*"read timed out"*|\
    *"timed out"*|*"proxyerror"*|*"certificate verify failed"*|\
    *"getaddrinfo"*|*"enotfound"*|*"etimedout"*|*"econnrefused"*|*"eai_again"*)
      printf '%s could not reach %s: %s' "$manager" "$registry" "$detail" ;;
    *"not found in the package registry"*|*"no matching distribution"*|\
    *"could not find a version that satisfies"*|*"404 not found"*|*"e404"*|\
    *"could not be found in registry"*|*"is not in the registry"*)
      printf '%s has no package named %s' "$registry" "$pkg" ;;
    "")
      printf '%s install of %s failed and printed nothing' "$manager" "$pkg" ;;
    *)
      printf '%s install of %s failed: %s' "$manager" "$pkg" "$detail" ;;
  esac
}

# Install a Python-based CLI tool. Prefer pipx (isolated), fall back to pip into
# the current environment. $1 = binary probed on PATH, $2 = pip/pipx package.
py_cli() {
  local bin="$1" pkg="$2" out="" err="" reason=""
  if have "$bin"; then ok "$bin already on PATH"; record "$bin" present ""; return 0; fi
  if have pipx; then
    if out="$(pipx install "$pkg" 2>&1)"; then
      ok "installed $pkg (pipx)"; record "$bin" installed ""; return 0
    fi
    err="$out"
  fi
  if have python; then
    if out="$(python -m pip install --quiet "$pkg" 2>&1)"; then
      ok "installed $pkg (pip)"; record "$bin" installed ""; return 0
    fi
    err="${err:+$err }$out"
  fi
  if ! have pipx && ! have python; then
    reason="pipx and python are both absent"
  else
    reason="$(install_failure_reason "pipx/pip" PyPI "$pkg" "$err")"
  fi
  warn "failed to install $pkg — $bin stays degraded: $reason"
  record "$bin" failed "$reason"
  return 1
}

# Install a global npm CLI tool. $1 = binary probed on PATH, $2 = npm package.
npm_cli() {
  local bin="$1" pkg="$2" out="" reason=""
  if have "$bin"; then ok "$bin already on PATH"; record "$bin" present ""; return 0; fi
  if ! have npm; then
    reason="npm is not installed"
  elif out="$(npm install -g "$pkg" 2>&1)"; then
    ok "installed $pkg (npm)"; record "$bin" installed ""; return 0
  else
    reason="$(install_failure_reason npm "the npm registry" "$pkg" "$out")"
  fi
  warn "$bin not installed — $reason"
  record "$bin" failed "$reason"
  return 1
}

echo "== audit-core optional toolchains =="
echo "   platform: $PLATFORM  (uname -s '$uname_s', uname -m '$uname_m')"

# 1. Static analysis (Phase 1/3/4) --------------------------------------------
# The automated-triage workhorses. Each is import-/PATH-guarded; missing ones
# just no-op with a skippedReason, thinning triage.
echo "[static] slither / mythril / semgrep / wake  (pip)  + solhint (npm) + aderyn (cargo)"
py_cli slither slither-analyzer   # also provides slither-prop + slither-check-erc (erc20-verifier)
py_cli myth    mythril            # doubles as the symbolic-execution engine (Formal, below)
py_cli semgrep semgrep
py_cli wake    eth-wake
npm_cli solhint solhint
# cargo builds from source, so it serves every architecture rustc does — an
# aarch64 host gets aderyn, just slower. Nothing arch-specific to select here.
if have aderyn; then ok "aderyn already on PATH"; record aderyn present ""
elif have cargo && cargo install aderyn >/dev/null 2>&1; then
  ok "installed aderyn (cargo)"; record aderyn installed ""
else
  skip "aderyn skipped (needs cargo) — Rust-based AST detectors stay degraded"
  record aderyn skipped "cargo absent or \`cargo install aderyn\` failed"
fi

# 4naly3er ships no `bin` entry (package.json exposes only `yarn analyze`) and
# writes its markdown to ./report.md instead of stdout, so cloning it is not
# enough to satisfy a PATH probe — the launcher below supplies both the missing
# executable and the missing stdout. npm is used over yarn because ts-node is a
# regular dependency; --legacy-peer-deps is required because the pinned eslint
# plugins do not resolve under npm's stricter peer rules.
if have 4naly3er; then ok "4naly3er already on PATH"; record 4naly3er present ""
elif have npm && have git; then
  a3_home="$HOME/.local/lib/4naly3er"
  [ -d "$a3_home/.git" ] || git clone --depth 1 https://github.com/Picodes/4naly3er "$a3_home" >/dev/null 2>&1
  if (cd "$a3_home" && npm install --legacy-peer-deps --no-audit --no-fund >/dev/null 2>&1); then
    mkdir -p "$HOME/.local/bin"
    cat > "$HOME/.local/bin/4naly3er" <<'A3EOF'
#!/bin/sh
set -e
ROOT="${FOUR_NALY3ER_HOME:-$HOME/.local/lib/4naly3er}"
cd "$ROOT"
rm -f report.md
./node_modules/.bin/ts-node src/index.ts "$@" >&2
cat report.md
A3EOF
    chmod +x "$HOME/.local/bin/4naly3er"
    ok "installed 4naly3er (git + npm + launcher)"
    record 4naly3er installed ""
  else
    warn "4naly3er deps failed to install — gas/QA report stays degraded"
    record 4naly3er failed "npm install in \$HOME/.local/lib/4naly3er failed"
  fi
else
  skip "4naly3er skipped (needs npm + git)"
  record 4naly3er skipped "needs npm + git, one of which is absent"
fi

# 2. Formal / symbolic (Phase 2/5) --------------------------------------------
echo "[formal] halmos  (pip)   (mythril above covers symbolic execution)"
py_cli halmos halmos

# z3 — the SMT solver behind invariant_discharge (#2014), reachability (#2096)
# and storage-slot aliasing (#2097). Without it those tools no-op with a
# "z3 not installed" skippedReason. Installed into the interpreter that runs
# the framework (audit-core[solvers]), not an isolated pipx env.
echo "[formal] z3      (pip)   (invariant_discharge / CHC reachability solver)"
if python -c "import z3" 2>/dev/null; then
  ok "z3 already importable"
elif python -m pip install --quiet z3-solver || python -m pip install --quiet --user z3-solver; then
  ok "installed z3-solver (pip install audit-core[solvers])"
else
  warn "pip install z3-solver failed (network policy?) — invariant_discharge stays skipped"
fi

# 3. Python economic-sim enrichment (pip / PyPI) ------------------------------
if [ "$mode" != "analysis" ]; then
  echo "[pip] equilibrium + radCAD enrichment (nashpy, radcad)"
  if python -c "import nashpy, radcad" 2>/dev/null; then
    ok "nashpy + radcad already importable"
  elif python -m pip install --quiet nashpy radcad; then
    ok "installed nashpy + radcad (pip install audit-core[sim])"
  else
    warn "pip install nashpy radcad failed (network policy?)"
  fi
fi

if [ "$mode" = "pip-only" ]; then write_record; echo "done (--pip-only)"; exit 0; fi

# 4. Fuzzing — Foundry (forge / anvil / cast) ---------------------------------
# Two acquisition paths, tried in order:
#   (a) foundryup — the official installer (needs foundry.paradigm.xyz).
#   (b) cargo build from source (needs github.com + index.crates.io) — the
#       fallback validated behind a proxy that refuses foundry.paradigm.xyz but
#       permits `git clone`. Recent Foundry has an MSRV of rustc >= 1.95; run
#       `rustup update stable` (needs static.rust-lang.org) if the build rejects
#       an older toolchain.
# NOTE: either path still needs solc from binaries.soliditylang.org at BUILD
# time (svm-rs-builds) AND at RUN time (forge compiles the harness). If that
# host is blocked, forge cannot build or run and dynamic analysis stays degraded
# regardless of which acquisition path succeeds. See docs/external-tools.md
# ("Required network hosts").
# foundryup selects its own asset from `uname`, and the cargo fallback builds
# from source, so both paths already serve aarch64. Only the outcome is recorded.
echo "[foundry] forge/anvil/cast (compile + invariant fuzz + fork harness)"
if have forge; then
  ok "forge already on PATH"
  record forge present ""; record anvil present ""; record cast present ""
elif curl -fsSL https://foundry.paradigm.xyz | bash >/dev/null 2>&1 \
     && { export PATH="$HOME/.foundry/bin:$PATH"; have foundryup; } \
     && foundryup >/dev/null 2>&1 && have forge; then
  ok "installed foundry via foundryup (add \$HOME/.foundry/bin to PATH)"
  record forge installed ""; record anvil installed ""; record cast installed ""
elif have cargo; then
  skip "foundryup unreachable — trying source build (git clone + cargo)"
  tmp="$(mktemp -d)"
  if git clone --depth 1 https://github.com/foundry-rs/foundry.git "$tmp/foundry" >/dev/null 2>&1 \
     && cargo install --path "$tmp/foundry/crates/forge" --locked >/dev/null 2>&1 \
     && cargo install --path "$tmp/foundry/crates/anvil" --locked >/dev/null 2>&1 \
     && cargo install --path "$tmp/foundry/crates/cast" --locked >/dev/null 2>&1; then
    ok "built + installed forge/anvil/cast from source"
    record forge installed ""; record anvil installed ""; record cast installed ""
  else
    warn "foundry source build failed (rustc >= 1.95? solc host binaries.soliditylang.org reachable?)"
    record forge failed "foundryup unreachable and the cargo source build failed (rustc >= 1.95? binaries.soliditylang.org reachable?)"
  fi
  rm -rf "$tmp"
else
  warn "foundry unreachable: foundryup blocked and cargo absent (install Rust to build from source)"
  record forge failed "foundry.paradigm.xyz unreachable and cargo is absent, so neither acquisition path is available"
fi

# 5. Fuzzing — Echidna (release binary) ---------------------------------------
# The ONLY prebuilt release binary this script downloads itself, and therefore
# the only place an x86_64 assumption could be baked in — which it was. Echidna
# names its assets `echidna-<version>-<machine>-<os>.tar.gz` (and, in older
# releases, `echidna-<os>-<machine>.tar.gz`), so both candidates below carry
# THIS machine's architecture and neither can hand an aarch64 host an x86_64
# binary. When every candidate 404s the verdict is "no build published for this
# platform" and it is recorded as such, which is the one gap re-running this
# script can never close. (#3328)
echo "[release] echidna (property/economic fuzzing)"
if have echidna; then
  ok "echidna already on PATH"
  record echidna present ""
else
  ech_tag="$(gh_latest_tag crytic/echidna)"
  ech_ver="${ech_tag#v}"
  ech_urls=""
  [ -n "$ech_ver" ] && ech_urls="https://github.com/crytic/echidna/releases/download/${ech_tag}/echidna-${ech_ver}-${ARCH}-${OSK}.tar.gz"
  ech_urls="$ech_urls https://github.com/crytic/echidna/releases/latest/download/echidna-${OSK}-${ARCH}.tar.gz"
  # shellcheck disable=SC2086 — the candidate list is intentionally word-split.
  fetch_release_asset /tmp/echidna.tgz $ech_urls
  case "$?" in
    0)
      ech_bin="$(writable_bindir)"
      if [ -n "$ech_bin" ] && tar -xzf /tmp/echidna.tgz -C "$ech_bin" echidna 2>/dev/null; then
        ok "installed echidna ($PLATFORM) to $ech_bin"
        record echidna installed ""
      else
        # Separated from the download failure on purpose: this used to report
        # "release unreachable (github releases blocked?)", blaming the network
        # for a directory it could not write to.
        warn "echidna downloaded but could not be unpacked into a writable bin dir"
        record echidna failed "downloaded the $PLATFORM asset but no writable bin dir (/usr/local/bin, \$HOME/.local/bin)"
      fi
      ;;
    2)
      warn "echidna: no $PLATFORM release asset published (see crytic/echidna releases)"
      record echidna no-build-for-arch "no $PLATFORM release asset published; probed $ech_urls"
      ;;
    *)
      warn "echidna release unreachable (github releases blocked?) — see crytic/echidna"
      record echidna failed "github releases unreachable (network policy?)"
      ;;
  esac
  rm -f /tmp/echidna.tgz
fi

# crytic-compile is what BOTH fuzz engines build the target with, and neither
# ships it. `pipx install slither-analyzer` pulls it in as a dependency, but pipx
# only exposes the package's own entry points — so the binary ends up inside
# ~/.local/share/pipx/venvs/slither-analyzer/bin/ and never on PATH. echidna and
# medusa then report ready and die at compile time, which is the failure this
# whole block exists to prevent. Try a standalone install first (it is a
# published package in its own right), then fall back to symlinking the copy the
# slither venv already has. (#3433)
echo "[compile] crytic-compile (the driver echidna/medusa build with)"
if have crytic-compile; then
  ok "crytic-compile already on PATH"
  record crytic-compile present ""
elif have pipx && pipx install crytic-compile >/dev/null 2>&1 && have crytic-compile; then
  ok "installed crytic-compile (pipx)"
  record crytic-compile installed ""
else
  cc_src="$HOME/.local/share/pipx/venvs/slither-analyzer/bin/crytic-compile"
  cc_bin="$(writable_bindir)"
  if [ -x "$cc_src" ] && [ -n "$cc_bin" ] && ln -sf "$cc_src" "$cc_bin/crytic-compile" 2>/dev/null; then
    ok "exposed crytic-compile from the slither-analyzer venv at $cc_bin"
    record crytic-compile installed ""
  elif python -m pip install --quiet crytic-compile >/dev/null 2>&1 && have crytic-compile; then
    ok "installed crytic-compile (pip)"
    record crytic-compile installed ""
  else
    warn "crytic-compile not on PATH — echidna and medusa cannot compile anything"
    record crytic-compile failed "pipx/pip install failed and no crytic-compile in the slither-analyzer venv to link"
  fi
fi

# 6. Fuzzing — Medusa (go install / release) ----------------------------------
echo "[go] medusa (coverage-guided invariant fuzzing)"
# `go install` compiles for the host's own GOARCH, so this path is arch-neutral.
if have medusa; then
  ok "medusa already on PATH"
  record medusa present ""
elif have go && go install github.com/crytic/medusa@latest >/dev/null 2>&1 \
     && { export PATH="$(go env GOPATH)/bin:$PATH"; have medusa; }; then
  ok "installed medusa (go install; add \$(go env GOPATH)/bin to PATH)"
  record medusa installed ""
else
  warn "medusa not installed (go toolchain present?) — see crytic/medusa releases"
  record medusa failed "go toolchain absent or \`go install github.com/crytic/medusa@latest\` failed"
fi

# 7. Bytecode (Phase 1/3) -----------------------------------------------------
# Decompilers / CFG / selector+ABI recovery — used when the target has no
# verified source. Lightweight (pip/npm) except heimdall (its own installer).
echo "[bytecode] evm-cfg-builder (pip) + evmole (npm) + heimdall"
py_cli  evm-cfg-builder evm-cfg-builder
npm_cli evmole          evmole
# bifrost picks its own asset from `uname`, so heimdall needs no arch handling
# here; it either has a build for this platform or its own installer says so.
if have heimdall; then
  ok "heimdall already on PATH"
  record heimdall present ""
elif curl -fsSL https://get.heimdall.rs | bash >/dev/null 2>&1 \
     && { export PATH="$HOME/.bifrost/bin:$PATH"; have bifrost; } \
     && bifrost >/dev/null 2>&1 && have heimdall; then
  ok "installed heimdall via bifrost (add \$HOME/.bifrost/bin to PATH)"
  record heimdall installed ""
else
  warn "heimdall not installed (get.heimdall.rs reachable?) — bytecode decompile stays degraded"
  record heimdall failed "get.heimdall.rs unreachable, or bifrost published no $PLATFORM build"
fi

# 7b. Mutation engine (Phase 5) -----------------------------------------------
# Without one of these `mutation_test` can only ever emit a plan, so test
# adequacy is reported as unmeasured. The RareSkills fork is installed rather
# than PyPI's eth-vertigo, which was last released in 2021; it keeps upstream's
# dist name and `vertigo` console script, so `vertigo` is the binary to probe.
echo "[mutation] vertigo-rs (pipx, RareSkills fork)"
py_cli vertigo "git+https://github.com/RareSkills/vertigo-rs"

# 8. Visualization (Phase 1/3) ------------------------------------------------
echo "[viz] sol2uml / surya (npm) + sol2seq (cargo)"
npm_cli sol2uml  sol2uml
npm_cli surya    surya
# sol2seq was installed with `py_cli sol2seq sol2seq`, which could never work:
# there is no sol2seq on PyPI (the name 404s) and pipx answered "sol2seq was
# not found in the package registry" on every host this script has ever run on.
# sol2seq is a Rust crate — `cargo install sol2seq` builds v0.2.5 into
# ~/.cargo/bin in about 20 seconds — so the entry looked installed-by-default
# while p1 lost its sequence diagrams every single run, and the pre-flight
# blamed the network for it. Shaped like the aderyn branch above: cargo builds
# from source, so it serves every architecture rustc does. (#3836)
if have sol2seq; then ok "sol2seq already on PATH"; record sol2seq present ""
elif have cargo; then
  if sol2seq_out="$(cargo install sol2seq 2>&1)"; then
    ok "installed sol2seq (cargo)"; record sol2seq installed ""
  else
    sol2seq_reason="$(install_failure_reason cargo crates.io sol2seq "$sol2seq_out")"
    warn "sol2seq not installed — $sol2seq_reason"
    record sol2seq failed "$sol2seq_reason"
  fi
else
  skip "sol2seq skipped (needs cargo) — p1 sequence diagrams stay degraded"
  record sol2seq skipped "cargo is not installed"
fi

if [ "$mode" = "analysis" ]; then
  echo
  echo "done (--analysis: static + fuzzing + formal + bytecode + viz; skipped sim/zk enrichment)"
else
  # 9. snarkjs (npm) — zk-provenance ------------------------------------------
  echo "[npm] snarkjs (zk-provenance ceremony verify)"
  if have snarkjs; then
    ok "snarkjs already on PATH ($(snarkjs --version 2>/dev/null | head -1))"
    record snarkjs present ""
  elif have npm; then
    if npm install -g snarkjs >/dev/null 2>&1; then
      ok "installed snarkjs"; record snarkjs installed ""
    else
      warn "npm install -g snarkjs failed"; record snarkjs failed "npm install -g snarkjs failed"
    fi
  else
    warn "npm not found — install Node.js to get snarkjs"
    record snarkjs skipped "npm is absent (install Node.js 18+)"
  fi

  # 10. circom (cargo build from source) — zk-provenance ----------------------
  echo "[cargo] circom (zk-provenance VK regeneration)"
  if have circom; then
    ok "circom already on PATH"
    record circom present ""
  elif have cargo; then
    tmp="$(mktemp -d)"
    if git clone --depth 1 https://github.com/iden3/circom.git "$tmp/circom" >/dev/null 2>&1 \
       && cargo install --path "$tmp/circom/circom" >/dev/null 2>&1; then
      ok "built + installed circom"
      record circom installed ""
    else
      warn "circom build failed (github reachable? cargo present?)"
      record circom failed "git clone or the cargo source build of circom failed"
    fi
    rm -rf "$tmp"
  else
    warn "cargo not found — install Rust to build circom"
    record circom skipped "cargo is absent (install Rust to build circom from source)"
  fi
fi

echo
echo "Summary (PATH now, $PLATFORM):"
for t in slither:bin myth:bin semgrep:bin solhint:bin aderyn:bin wake:bin \
         halmos:bin forge:bin anvil:bin echidna:bin medusa:bin \
         evm-cfg-builder:bin evmole:bin \
         vertigo:bin 4naly3er:bin \
         heimdall:bin sol2uml:bin surya:bin sol2seq:bin; do
  name="${t%%:*}"
  have "$name" && ok "$name" || skip "$name — gated path stays degraded"
done
if [ "$mode" != "analysis" ]; then
  for t in nashpy radcad; do
    python -c "import $t" 2>/dev/null && ok "$t (python)" || skip "$t (python) — degraded"
  done
  for t in snarkjs circom; do
    have "$t" && ok "$t" || skip "$t — gated path stays degraded"
  done
fi
write_record
echo "audit-core degrades gracefully for anything still missing — re-run tools_report / '/doctor' to confirm."
echo "Per-tool install verdicts (incl. any 'no build for $PLATFORM') recorded in $RECORD_PATH;"
echo "'audit-core tools' reads them so an architecture gap is not shown as a plain ✗."
