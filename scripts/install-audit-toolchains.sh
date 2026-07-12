#!/usr/bin/env bash
# Install the OPTIONAL external toolchains that upgrade audit-core's gated
# analysis paths from a degraded ("unknown" / scaffold-only) result to a real
# run. Every path is import-/PATH-guarded in code, so audit-core works without
# any of these — this script just un-degrades them.
#
# What each toolchain un-degrades:
#   nashpy, radcad (pip)      -> equilibrium solver mixed-strategy enrichment
#                               (Phase 5D) and the radCAD economic sweep runner
#                               (Phase 6D.7) actually run instead of falling back
#                               to the pure-Python verdict / scaffold-only.
#   foundry (forge/anvil)     -> Phase-5D posture-B fork-validation of surfaced
#                               incentive strategies (forkValidation != unknown).
#   echidna                   -> the property/economic harnesses can be fuzzed.
#   circom + snarkjs          -> Phase-1 zk-provenance VK reproduction + ceremony
#                               verification (needs BOTH; snarkjs alone is not
#                               enough for the VK-regeneration step).
#
# Idempotent: skips anything already on PATH. Best-effort: a blocked download
# (e.g. a restricted network policy) is reported, not fatal — install what you
# can and the rest stays gracefully degraded.
#
# Usage:  bash scripts/install-audit-toolchains.sh [--pip-only]
set -uo pipefail

only_pip=0
[ "${1:-}" = "--pip-only" ] && only_pip=1

ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; }
skip() { printf '  \033[33m•\033[0m %s\n' "$1"; }
warn() { printf '  \033[31m✗\033[0m %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

echo "== audit-core optional toolchains =="

# 1. Python economic-sim enrichment (pip / PyPI) --------------------------------
echo "[pip] equilibrium + radCAD enrichment (nashpy, radcad)"
if python -c "import nashpy, radcad" 2>/dev/null; then
  ok "nashpy + radcad already importable"
else
  if python -m pip install --quiet nashpy radcad; then
    ok "installed nashpy + radcad (pip install audit-core[sim])"
  else
    warn "pip install nashpy radcad failed (network policy?)"
  fi
fi

if [ "$only_pip" = 1 ]; then echo "done (--pip-only)"; exit 0; fi

# 2. snarkjs (npm) -------------------------------------------------------------
echo "[npm] snarkjs (zk-provenance ceremony verify)"
if have snarkjs; then
  ok "snarkjs already on PATH ($(snarkjs --version 2>/dev/null | head -1))"
elif have npm; then
  if npm install -g snarkjs >/dev/null 2>&1; then ok "installed snarkjs"; else warn "npm install -g snarkjs failed"; fi
else
  warn "npm not found — install Node.js to get snarkjs"
fi

# 3. circom (cargo build from source) -----------------------------------------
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

# 4. Foundry (forge / anvil / cast) -------------------------------------------
echo "[foundryup] forge/anvil (posture-B fork-validation)"
if have forge; then
  ok "forge already on PATH"
else
  if curl -fsSL https://foundry.paradigm.xyz | bash >/dev/null 2>&1; then
    # foundryup lands in ~/.foundry/bin
    export PATH="$HOME/.foundry/bin:$PATH"
    if have foundryup && foundryup >/dev/null 2>&1 && have forge; then
      ok "installed foundry (add \$HOME/.foundry/bin to PATH)"
    else
      warn "foundryup ran but forge not on PATH"
    fi
  else
    warn "foundry installer unreachable (network policy blocks foundry.paradigm.xyz?)"
  fi
fi

# 5. Echidna (release binary) --------------------------------------------------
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

echo
echo "Summary (PATH now):"
for t in nashpy:python-mod radcad:python-mod snarkjs circom forge anvil echidna; do
  name="${t%%:*}"
  if [ "${t##*:}" = "python-mod" ]; then
    python -c "import $name" 2>/dev/null && ok "$name (python)" || skip "$name (python) — degraded"
  else
    have "$name" && ok "$name" || skip "$name — gated path stays degraded"
  fi
done
echo "audit-core degrades gracefully for anything still missing."
