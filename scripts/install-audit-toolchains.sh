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
#   Bytecode (p1/p3):           ethpector, evm-cfg-builder, erever,
#                               evmole, heimdall -> decompile / CFG / selector +
#                               ABI recovery for verified-source-less targets.
#   Visualization (p1/p3):      sol2uml, surya, sol2seq -> call/inherit
#                               graphs, UML, sequence diagrams.
#   Economic sim (p5/p6):       nashpy, radcad (pip) -> equilibrium mixed-strategy
#                               enrichment + radCAD economic sweeps run.
#   zk-provenance (p1):         circom + snarkjs -> VK reproduction + ceremony
#                               verification (needs BOTH).
#
# Idempotent: skips anything already on PATH. Best-effort: a blocked download
# (e.g. a restricted network policy) is reported, not fatal — install what you
# can and the rest stays gracefully degraded. Re-run after fixing network/PATH.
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

# Install a Python-based CLI tool. Prefer pipx (isolated), fall back to pip into
# the current environment. $1 = binary probed on PATH, $2 = pip/pipx package.
py_cli() {
  local bin="$1" pkg="$2"
  if have "$bin"; then ok "$bin already on PATH"; return 0; fi
  if have pipx && pipx install "$pkg" >/dev/null 2>&1; then
    ok "installed $pkg (pipx)"; return 0
  fi
  if python -m pip install --quiet "$pkg" >/dev/null 2>&1; then
    ok "installed $pkg (pip)"; return 0
  fi
  warn "failed to install $pkg (network policy? pip/pipx present?) — $bin stays degraded"
  return 1
}

# Install a global npm CLI tool. $1 = binary probed on PATH, $2 = npm package.
npm_cli() {
  local bin="$1" pkg="$2"
  if have "$bin"; then ok "$bin already on PATH"; return 0; fi
  if have npm && npm install -g "$pkg" >/dev/null 2>&1; then
    ok "installed $pkg (npm)"; return 0
  fi
  warn "$bin not installed (npm present?) — $bin stays degraded"
  return 1
}

echo "== audit-core optional toolchains =="

# 1. Static analysis (Phase 1/3/4) --------------------------------------------
# The automated-triage workhorses. Each is import-/PATH-guarded; missing ones
# just no-op with a skippedReason, thinning triage.
echo "[static] slither / mythril / semgrep / wake  (pip)  + solhint (npm) + aderyn (cargo)"
py_cli slither slither-analyzer   # also provides slither-prop + slither-check-erc (erc20-verifier)
py_cli myth    mythril            # doubles as the symbolic-execution engine (Formal, below)
py_cli semgrep semgrep
py_cli wake    eth-wake
npm_cli solhint solhint
if have aderyn; then ok "aderyn already on PATH"
elif have cargo && cargo install aderyn >/dev/null 2>&1; then ok "installed aderyn (cargo)"
else skip "aderyn skipped (needs cargo) — Rust-based AST detectors stay degraded"; fi

# 4naly3er ships no `bin` entry (package.json exposes only `yarn analyze`) and
# writes its markdown to ./report.md instead of stdout, so cloning it is not
# enough to satisfy a PATH probe — the launcher below supplies both the missing
# executable and the missing stdout. npm is used over yarn because ts-node is a
# regular dependency; --legacy-peer-deps is required because the pinned eslint
# plugins do not resolve under npm's stricter peer rules.
if have 4naly3er; then ok "4naly3er already on PATH"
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
  else
    warn "4naly3er deps failed to install — gas/QA report stays degraded"
  fi
else
  skip "4naly3er skipped (needs npm + git)"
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

if [ "$mode" = "pip-only" ]; then echo "done (--pip-only)"; exit 0; fi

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
echo "[foundry] forge/anvil/cast (compile + invariant fuzz + fork harness)"
if have forge; then
  ok "forge already on PATH"
elif curl -fsSL https://foundry.paradigm.xyz | bash >/dev/null 2>&1 \
     && { export PATH="$HOME/.foundry/bin:$PATH"; have foundryup; } \
     && foundryup >/dev/null 2>&1 && have forge; then
  ok "installed foundry via foundryup (add \$HOME/.foundry/bin to PATH)"
elif have cargo; then
  skip "foundryup unreachable — trying source build (git clone + cargo)"
  tmp="$(mktemp -d)"
  if git clone --depth 1 https://github.com/foundry-rs/foundry.git "$tmp/foundry" >/dev/null 2>&1 \
     && cargo install --path "$tmp/foundry/crates/forge" --locked >/dev/null 2>&1 \
     && cargo install --path "$tmp/foundry/crates/anvil" --locked >/dev/null 2>&1 \
     && cargo install --path "$tmp/foundry/crates/cast" --locked >/dev/null 2>&1; then
    ok "built + installed forge/anvil/cast from source"
  else
    warn "foundry source build failed (rustc >= 1.95? solc host binaries.soliditylang.org reachable?)"
  fi
  rm -rf "$tmp"
else
  warn "foundry unreachable: foundryup blocked and cargo absent (install Rust to build from source)"
fi

# 5. Fuzzing — Echidna (release binary) ---------------------------------------
echo "[release] echidna (property/economic fuzzing)"
if have echidna; then
  ok "echidna already on PATH"
else
  url="https://github.com/crytic/echidna/releases/latest/download/echidna-linux-x86_64.tar.gz"
  if curl -fsSL "$url" -o /tmp/echidna.tgz 2>/dev/null \
     && tar -xzf /tmp/echidna.tgz -C /usr/local/bin echidna 2>/dev/null; then
    ok "installed echidna"
  else
    warn "echidna release unreachable (github releases blocked?) — see crytic/echidna"
  fi
  rm -f /tmp/echidna.tgz
fi

# 6. Fuzzing — Medusa (go install / release) ----------------------------------
echo "[go] medusa (coverage-guided invariant fuzzing)"
if have medusa; then
  ok "medusa already on PATH"
elif have go && go install github.com/crytic/medusa@latest >/dev/null 2>&1 \
     && { export PATH="$(go env GOPATH)/bin:$PATH"; have medusa; }; then
  ok "installed medusa (go install; add \$(go env GOPATH)/bin to PATH)"
else
  warn "medusa not installed (go toolchain present?) — see crytic/medusa releases"
fi

# 7. Bytecode (Phase 1/3) -----------------------------------------------------
# Decompilers / CFG / selector+ABI recovery — used when the target has no
# verified source. Lightweight (pip/npm) except heimdall (its own installer).
echo "[bytecode] ethpector / evm-cfg-builder / erever (pip) + evmole (npm) + heimdall"
py_cli  ethpector       ethpector
py_cli  evm-cfg-builder evm-cfg-builder
py_cli  erever          erever
npm_cli evmole          evmole
if have heimdall; then
  ok "heimdall already on PATH"
elif curl -fsSL https://get.heimdall.rs | bash >/dev/null 2>&1 \
     && { export PATH="$HOME/.bifrost/bin:$PATH"; have bifrost; } \
     && bifrost >/dev/null 2>&1 && have heimdall; then
  ok "installed heimdall via bifrost (add \$HOME/.bifrost/bin to PATH)"
else
  warn "heimdall not installed (get.heimdall.rs reachable?) — bytecode decompile stays degraded"
fi

# 7b. Mutation engine (Phase 5) -----------------------------------------------
# Without one of these `mutation_test` can only ever emit a plan, so test
# adequacy is reported as unmeasured. The RareSkills fork is installed rather
# than PyPI's eth-vertigo, which was last released in 2021; it keeps upstream's
# dist name and `vertigo` console script, so `vertigo` is the binary to probe.
echo "[mutation] vertigo-rs (pipx, RareSkills fork)"
py_cli vertigo "git+https://github.com/RareSkills/vertigo-rs"

# 8. Visualization (Phase 1/3) ------------------------------------------------
echo "[viz] sol2uml / surya (npm) + sol2seq (pip)"
npm_cli sol2uml  sol2uml
npm_cli surya    surya
# solgraph is deliberately not installed: 1.0.2 (npm, 2022-12-04) is the last
# release and its shipped dist calls `commander.version()`, removed in
# commander 7, so it dies at module load on any current Node. Installing it
# only produces a binary that answers PATH and then crashes. sol2uml and surya
# cover the same p1 call graphs.
py_cli  sol2seq  sol2seq

if [ "$mode" = "analysis" ]; then
  echo
  echo "done (--analysis: static + fuzzing + formal + bytecode + viz; skipped sim/zk enrichment)"
else
  # 9. snarkjs (npm) — zk-provenance ------------------------------------------
  echo "[npm] snarkjs (zk-provenance ceremony verify)"
  if have snarkjs; then
    ok "snarkjs already on PATH ($(snarkjs --version 2>/dev/null | head -1))"
  elif have npm; then
    if npm install -g snarkjs >/dev/null 2>&1; then ok "installed snarkjs"; else warn "npm install -g snarkjs failed"; fi
  else
    warn "npm not found — install Node.js to get snarkjs"
  fi

  # 10. circom (cargo build from source) — zk-provenance ----------------------
  echo "[cargo] circom (zk-provenance VK regeneration)"
  if have circom; then
    ok "circom already on PATH"
  elif have cargo; then
    tmp="$(mktemp -d)"
    if git clone --depth 1 https://github.com/iden3/circom.git "$tmp/circom" >/dev/null 2>&1 \
       && cargo install --path "$tmp/circom/circom" >/dev/null 2>&1; then
      ok "built + installed circom"
    else
      warn "circom build failed (github reachable? cargo present?)"
    fi
    rm -rf "$tmp"
  else
    warn "cargo not found — install Rust to build circom"
  fi
fi

echo
echo "Summary (PATH now):"
for t in slither:bin myth:bin semgrep:bin solhint:bin aderyn:bin wake:bin \
         halmos:bin forge:bin anvil:bin echidna:bin medusa:bin \
         ethpector:bin evm-cfg-builder:bin erever:bin evmole:bin \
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
echo "audit-core degrades gracefully for anything still missing — re-run tools_report / '/doctor' to confirm."
