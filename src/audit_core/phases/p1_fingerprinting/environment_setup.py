"""
Phase 1.1 — Environment Setup

Detects framework, builds, runs tests, collects coverage → environment.json
"""

from __future__ import annotations

import contextlib
import json
import os
import re
from pathlib import Path

from audit_core.models import Environment, Optimizer
from audit_core.redact import redact
from audit_core.runner import log, run, save_raw, which

PHASE = "1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── framework detection ────────────────────────────────────────────────────

def detect_framework(repo: Path, scope_framework: str) -> str:
    """
    Detect whether the repo uses Foundry, Hardhat, Soroban, or both Foundry+Hardhat.
    Honour the hint from scope.json if present.
    """
    has_foundry = (repo / "foundry.toml").exists()
    has_hardhat = any(
        (repo / f"hardhat.config.{ext}").exists()
        for ext in ("js", "ts", "cjs", "mjs")
    )

    if has_foundry and has_hardhat:
        return "mixed"
    if has_foundry:
        return "foundry"
    if has_hardhat:
        return "hardhat"

    # Soroban / Stellar smart contracts (Rust + soroban-sdk)
    if _is_soroban_project(repo):
        return "soroban"

    if scope_framework:
        return scope_framework

    pkg = repo / "package.json"
    if pkg.exists():
        # ``errors="replace"`` so a non-UTF8 byte can't raise UnicodeDecodeError;
        # ``isinstance`` guards so a non-object top level or a ``"dependencies":
        # null`` value degrades to "unknown" instead of a TypeError. (#1800)
        try:
            data = json.loads(pkg.read_text(errors="replace"))
        except (json.JSONDecodeError, OSError, ValueError):
            data = None
        if isinstance(data, dict):
            deps = data.get("dependencies")
            dev = data.get("devDependencies")
            all_deps = {
                **(deps if isinstance(deps, dict) else {}),
                **(dev if isinstance(dev, dict) else {}),
            }
            if "hardhat" in all_deps:
                return "hardhat"

    return "unknown"


def _is_soroban_project(repo: Path) -> bool:
    """Return True when the repo (or a sub-crate) uses the soroban-sdk."""
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        if any(part in rel for part in ("target/", ".cargo/", "node_modules/")):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "stellar-strkey" in text:
            return True
    return False


# ── Foundry helpers ─────────────────────────────────────────────────────────

def _parse_foundry_config(repo: Path) -> dict:
    r = run(["forge", "config", "--json"], cwd=repo)
    if r.returncode != 0:
        return {}
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return {}


def _extract_foundry_compiler_settings(env: Environment, repo: Path) -> None:
    cfg = _parse_foundry_config(repo)

    solc = cfg.get("solc_version") or cfg.get("solc")
    if solc:
        env.compilerVersions = [solc]

    profile = cfg.get("optimizer", cfg.get("optimizer_runs"))
    if isinstance(profile, dict):
        env.optimizer.enabled = profile.get("enabled", False)
        env.optimizer.runs = profile.get("runs", 200)
    elif isinstance(cfg.get("optimizer"), bool):
        env.optimizer.enabled = cfg["optimizer"]
        env.optimizer.runs = cfg.get("optimizer_runs", 200)
    else:
        env.optimizer.enabled = cfg.get("optimizer", False)
        env.optimizer.runs = cfg.get("optimizer_runs", 200)

    env.viaIR = cfg.get("via_ir", False)


def _foundry_install(repo: Path) -> None:
    _log("forge install")
    run(["forge", "install", "--no-commit"], cwd=repo, timeout=300)


def _foundry_build(env: Environment, repo: Path) -> str:
    _log("forge build")
    r = run(["forge", "build"], cwd=repo, timeout=300)
    env.buildSuccess = r.returncode == 0

    for line in (r.stderr or "").splitlines():
        stripped = line.strip()
        if stripped and "warning" in stripped.lower():
            env.buildWarnings.append(stripped)

    if not env.buildSuccess:
        _log(f"build failed:\n{r.stderr}")

    return (r.stdout or "") + "\n" + (r.stderr or "")


def _foundry_test(env: Environment, repo: Path) -> str:
    _log("forge test -vvv")
    r = run(
        ["forge", "test", "-vvv", "--no-match-test", "DOESNOTEXIST_PLACEHOLDER_xyz"],
        cwd=repo,
        timeout=600,
    )

    stdout = r.stdout or ""
    stderr = r.stderr or ""
    combined = stdout + "\n" + stderr

    # Forge prints one "N passed; M failed; K skipped" line PER suite. Sum ONLY
    # those per-suite "Suite result:" lines — the final grand-total line
    # ("N tests passed, M failed, K skipped") would otherwise double-count the
    # failed/skipped tallies on top of the per-suite lines. (#923)
    passed = failed = skipped = 0
    for line in combined.splitlines():
        if "Suite result:" not in line:
            continue
        mp = re.search(r"(\d+)\s+passed", line, re.IGNORECASE)
        mf = re.search(r"(\d+)\s+failed", line, re.IGNORECASE)
        ms = re.search(r"(\d+)\s+skipped", line, re.IGNORECASE)
        passed += int(mp.group(1)) if mp else 0
        failed += int(mf.group(1)) if mf else 0
        skipped += int(ms.group(1)) if ms else 0
    # Accumulate (``+=``) rather than assign so a mixed Foundry+Hardhat repo sums
    # both toolchains' tallies instead of the second run overwriting the first.
    # For a single-framework repo the counters start at 0, so this is unchanged.
    # (#1800)
    env.testResults.passed += passed
    env.testResults.failed += failed
    env.testResults.skipped += skipped

    for m_fail in re.finditer(r"\[FAIL[^\]]*\]\s+(\S+)", combined):
        env.testResults.brokenTests.append(m_fail.group(1))

    # forge's real message is `environment variable "X" not found`; accept the
    # shorter `env var "X"` form too. The old `env var` only regex never matched
    # forge, so missingEnvVars was always empty for Foundry. (#922)
    for m_env in re.finditer(
        r"(?:environment variable|env\s+var)\s+[`'\"](\w+)[`'\"]",
        combined, re.IGNORECASE,
    ):
        var = m_env.group(1)
        if var not in env.testResults.missingEnvVars:
            env.testResults.missingEnvVars.append(var)

    for mock_signal in (
        "MockOracle", "MockToken", "MockBridge", "MockPriceFeed", "mock",
    ):
        if mock_signal.lower() in combined.lower():
            env.testResults.mocksCriticalDeps = True
            break

    return combined


def _foundry_coverage(env: Environment, repo: Path) -> str:
    _log("forge coverage")
    r = run(["forge", "coverage"], cwd=repo, timeout=600)

    # Reuse forge_coverage._COV_LINE, which parses the `NN.NN% (x/y)` cell shape.
    # The old `float(parts[2].replace("%",""))` choked on `85.71% (6/7)` and
    # `continue`d every row, leaving coverage.zero / lowBranch always empty. (#920)
    from audit_core.phases.p1_fingerprinting.forge_coverage import _COV_LINE

    for line in (r.stdout or "").splitlines():
        m = _COV_LINE.search(line)
        if not m:
            continue
        fname = m.group(1)
        pct_lines = float(m.group(2))     # % Lines
        pct_branches = float(m.group(4))  # % Branches

        if pct_lines == 0.0:
            env.coverage.zeroCoverage.append(fname)
        elif pct_branches < 20.0:
            env.coverage.lowBranchCoverage.append(fname)

    return r.stdout or ""


# ── Hardhat helpers ─────────────────────────────────────────────────────────

def _detect_pkg_manager(repo: Path) -> str:
    if (repo / "pnpm-lock.yaml").exists():
        return "pnpm"
    if (repo / "yarn.lock").exists():
        return "yarn"
    return "npm"


def _hardhat_install(repo: Path) -> None:
    mgr = _detect_pkg_manager(repo)
    _log(f"{mgr} install --ignore-scripts")
    # --ignore-scripts blocks the target's (untrusted) pre/post-install lifecycle
    # scripts — a common arbitrary-code-execution vector via a malicious
    # package.json or any transitive dependency. npm/yarn/pnpm all honour it.
    # (#1800)
    run([mgr, "install", "--ignore-scripts"], cwd=repo, timeout=300)


def _extract_hardhat_compiler_settings(env: Environment, repo: Path) -> None:
    build_info = repo / "artifacts" / "build-info"
    if build_info.is_dir():
        for bi_file in sorted(build_info.glob("*.json"))[:3]:
            # ``errors="replace"`` (non-UTF8 build-info) + ``isinstance`` guards
            # (a null / non-object ``input`` or ``settings``) so a malformed
            # build-info file is skipped rather than raising past the except. (#1800)
            try:
                data = json.loads(bi_file.read_text(errors="replace"))
            except (json.JSONDecodeError, OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            input_cfg = data.get("input")
            settings = input_cfg.get("settings") if isinstance(input_cfg, dict) else None
            if isinstance(settings, dict):
                opt = settings.get("optimizer")
                if not isinstance(opt, dict):
                    opt = {}
                env.optimizer.enabled = opt.get("enabled", False)
                env.optimizer.runs = opt.get("runs", 200)
                env.viaIR = settings.get("viaIR", False)

            solc_ver = data.get("solcVersion") or data.get("solcLongVersion", "")
            if isinstance(solc_ver, str) and solc_ver and solc_ver not in env.compilerVersions:
                env.compilerVersions.append(solc_ver.split("+")[0])

    if not env.compilerVersions:
        for ext in ("js", "ts", "cjs", "mjs"):
            cfg_file = repo / f"hardhat.config.{ext}"
            if cfg_file.exists():
                # ``errors="replace"`` so a non-UTF8 config can't raise
                # UnicodeDecodeError past the ``except OSError``. (#1800)
                try:
                    text = cfg_file.read_text(errors="replace")
                except OSError:
                    continue
                for m in re.finditer(
                    r"""version\s*:\s*["'](\d+\.\d+\.\d+)["']""", text
                ):
                    ver = m.group(1)
                    if ver not in env.compilerVersions:
                        env.compilerVersions.append(ver)


def _hardhat_build(env: Environment, repo: Path) -> str:
    _log("npx hardhat compile")
    r = run(["npx", "hardhat", "compile"], cwd=repo, timeout=300)
    env.buildSuccess = r.returncode == 0

    for line in (r.stderr or "").splitlines() + (r.stdout or "").splitlines():
        stripped = line.strip()
        if stripped and "warning" in stripped.lower():
            env.buildWarnings.append(stripped)

    if not env.buildSuccess:
        _log(f"build failed:\n{r.stderr}")

    return (r.stdout or "") + "\n" + (r.stderr or "")


def _hardhat_test(env: Environment, repo: Path) -> str:
    _log("npx hardhat test")
    r = run(["npx", "hardhat", "test"], cwd=repo, timeout=600)

    combined = (r.stdout or "") + "\n" + (r.stderr or "")

    m_pass = re.search(r"(\d+)\s+passing", combined)
    m_fail = re.search(r"(\d+)\s+failing", combined)
    m_pend = re.search(r"(\d+)\s+pending", combined)

    # Accumulate (``+=``) so a mixed repo sums Foundry + Hardhat tallies rather
    # than Hardhat overwriting Foundry's counts. Counters start at 0 for a
    # single-framework repo, so this is unchanged there. (#1800)
    env.testResults.passed += int(m_pass.group(1)) if m_pass else 0
    env.testResults.failed += int(m_fail.group(1)) if m_fail else 0
    env.testResults.skipped += int(m_pend.group(1)) if m_pend else 0

    for m_name in re.finditer(r"^\s+\d+\)\s+(.+)$", combined, re.MULTILINE):
        env.testResults.brokenTests.append(m_name.group(1).strip())

    for m_env in re.finditer(
        r"(?:process\.env\.(\w+)|env\s+var\s+[`'\"](\w+)[`'\"])",
        combined,
        re.IGNORECASE,
    ):
        var = m_env.group(1) or m_env.group(2)
        if var and var not in env.testResults.missingEnvVars:
            env.testResults.missingEnvVars.append(var)

    for mock_signal in (
        "MockOracle", "MockToken", "MockBridge", "MockPriceFeed", "mock",
    ):
        if mock_signal.lower() in combined.lower():
            env.testResults.mocksCriticalDeps = True
            break

    return combined


def _hardhat_coverage(env: Environment, repo: Path) -> str:
    _log("npx hardhat coverage")
    r = run(["npx", "hardhat", "coverage"], cwd=repo, timeout=900)

    combined = (r.stdout or "") + "\n" + (r.stderr or "")

    for line in combined.splitlines():
        if not line.startswith(" ") and "|" not in line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 6:
            continue

        fname = parts[1] if parts[0] == "" else parts[0]
        fname = fname.strip()
        if not fname or fname.startswith("-") or fname == "File" or "%" in fname:
            continue

        try:
            pct_stmts = float(parts[2] if parts[0] == "" else parts[1])
            pct_branch = float(parts[3] if parts[0] == "" else parts[2])
        except (ValueError, IndexError):
            continue

        if pct_stmts == 0.0:
            env.coverage.zeroCoverage.append(fname)
        elif pct_branch < 20.0:
            env.coverage.lowBranchCoverage.append(fname)

    return combined


# ── Soroban / Stellar helpers ───────────────────────────────────────────────

def _find_soroban_workspace(repo: Path) -> Path:
    """Return the directory containing the root Cargo.toml with soroban deps."""
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        if any(part in rel for part in ("target/", ".cargo/", "node_modules/")):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "[workspace]" in text:
            return cargo.parent
    return repo


def _soroban_build(env: Environment, repo: Path) -> str:
    """Build Soroban contracts via stellar contract build or cargo build."""
    ws = _find_soroban_workspace(repo)

    # Prefer `stellar contract build` when available
    if which("stellar"):
        _log("stellar contract build")
        r = run(["stellar", "contract", "build"], cwd=ws, timeout=600)
    else:
        _log("cargo build --target wasm32-unknown-unknown --release (stellar-cli not found)")
        r = run(
            ["cargo", "build", "--target", "wasm32-unknown-unknown", "--release"],
            cwd=ws, timeout=600,
        )

    stdout = r.stdout or ""
    stderr = r.stderr or ""
    env.buildSuccess = r.returncode == 0

    for line in stderr.splitlines():
        stripped = line.strip()
        if stripped and "warning" in stripped.lower():
            env.buildWarnings.append(stripped)

    if not env.buildSuccess:
        _log(f"build failed:\n{stderr}")

    return stdout + "\n" + stderr


def _extract_soroban_compiler_settings(env: Environment, repo: Path) -> None:
    """Extract Rust toolchain version used for compilation."""
    r = run(["rustc", "--version"], cwd=repo, timeout=10)
    if r.returncode == 0 and r.stdout:
        env.compilerVersions = [r.stdout.strip()]

    # Soroban doesn't use a Solidity optimizer, but record edition/profile
    env.optimizer = Optimizer(enabled=False, runs=0)
    env.viaIR = False


def _soroban_test(env: Environment, repo: Path) -> str:
    """Run ``cargo test`` for Soroban projects."""
    ws = _find_soroban_workspace(repo)
    _log("cargo test")
    r = run(["cargo", "test"], cwd=ws, timeout=600)

    stdout = r.stdout or ""
    stderr = r.stderr or ""
    combined = stdout + "\n" + stderr

    # Parse Rust test output: "test result: ok. 42 passed; 0 failed; 0 ignored".
    # A cargo workspace reports one such line PER test binary, so always
    # accumulate across all of them — a single re.search counted only the first
    # binary and dropped the rest. (#924)
    for m_sub in re.finditer(
        r"test result:.*?(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored",
        combined,
    ):
        env.testResults.passed += int(m_sub.group(1))
        env.testResults.failed += int(m_sub.group(2))
        env.testResults.skipped += int(m_sub.group(3))

    # Collect individual failures: "test <name> ... FAILED"
    for m_fail in re.finditer(r"test\s+(\S+)\s+\.\.\.\s+FAILED", combined):
        env.testResults.brokenTests.append(m_fail.group(1))

    # Mock detection (common Soroban test patterns)
    for mock_signal in (
        "MockEnv", "mock_env", "mock_auth", "register_stellar_asset",
        "MockPriceOracle", "mock",
    ):
        if mock_signal.lower() in combined.lower():
            env.testResults.mocksCriticalDeps = True
            break

    return combined


def _soroban_coverage(env: Environment, repo: Path) -> str:
    """Run coverage for Soroban via cargo-tarpaulin if available."""
    ws = _find_soroban_workspace(repo)

    if not which("cargo-tarpaulin"):
        _log("cargo-tarpaulin not found — skipping Soroban coverage")
        env.notes += (
            "cargo-tarpaulin not found. Install: cargo install cargo-tarpaulin\n"
        )
        return ""

    _log("cargo tarpaulin")
    r = run(
        ["cargo", "tarpaulin", "--out", "Stdout", "--skip-clean"],
        cwd=ws, timeout=900,
    )

    combined = (r.stdout or "") + "\n" + (r.stderr or "")

    # Parse tarpaulin output: "src/foo.rs: 0/20 lines, 0.00%"
    for m_line in re.finditer(
        r"([\w/.-]+\.rs):\s+\d+/\d+\s+lines?,?\s+([\d.]+)%", combined,
    ):
        fname = m_line.group(1)
        pct = float(m_line.group(2))
        if pct == 0.0:
            env.coverage.zeroCoverage.append(fname)
        elif pct < 20.0:
            env.coverage.lowBranchCoverage.append(fname)

    return combined


# ── 1.1.3 L2 / chain-specific behavior check ────────────────────────────────

# Chains whose VM does not implement PUSH0 — compiling for Shanghai+ and
# deploying here bricks the bytecode (docs 1.1.3). Names are normalised (lower,
# no separators) before lookup.
_NO_PUSH0_CHAINS = {"zksync", "zksyncera", "polygonzkevm", "zkevm"}
# EVM versions whose solc output includes the PUSH0 opcode (Shanghai onward).
_PUSH0_EVM_VERSIONS = {"shanghai", "cancun", "prague", "osaka"}

_BLOCK_PROP_RE = re.compile(
    r"block\.(number|timestamp|basefee|difficulty|prevrandao|chainid|gaslimit"
    r"|coinbase)"
)
_SEQUENCER_RE = re.compile(
    r"sequencer|isSequencerUp|sequencerUptimeFeed|SEQUENCER_GRACE", re.IGNORECASE
)
_HARDCODED_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}\b")
_GAS_MODEL_RE = re.compile(
    r"gasleft\s*\(\s*\)|tx\.gasprice|\.call\s*\{[^}]*\bgas\s*:"
)


def _norm_chain(name: str) -> str:
    return name.lower().replace(" ", "").replace("-", "").replace("_", "")


def _foundry_evm_version(repo: Path) -> str:
    """Read ``evm_version`` from foundry.toml directly (no forge subprocess, so
    it works offline and for hardhat-only repos)."""
    toml = repo / "foundry.toml"
    if not toml.is_file():
        return ""
    try:
        text = toml.read_text(errors="replace")
    except OSError:
        return ""
    m = re.search(r'(?m)^\s*evm_version\s*=\s*["\']([^"\']+)["\']', text)
    return m.group(1) if m else ""


def _solc_emits_push0(versions: list[str]) -> bool:
    """solc >= 0.8.20 defaults to the shanghai target, which emits PUSH0."""
    for v in versions:
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", v)
        if m and tuple(int(x) for x in m.groups()) >= (0, 8, 20):
            return True
    return False


def _within(child: Path, parent: Path) -> bool:
    """True when *child* resolves to a path inside *parent* (blocks ``../``
    traversal and symlink escapes from an untrusted scope). (#1800)"""
    try:
        return child.resolve().is_relative_to(parent.resolve())
    except (OSError, ValueError):
        return False


def _evm_source_files(repo: Path, scope: dict) -> list[Path]:
    in_scope = scope.get("inScope", [])
    if in_scope:
        # scope.inScope may be untrusted; keep every entry contained under repo
        # so an ``../../etc/hosts`` entry can't be read into the chain checks.
        # (#1800)
        out: list[Path] = []
        for f in in_scope:
            if not str(f).endswith(".sol"):
                continue
            cand = repo / f
            if _within(cand, repo) and cand.is_file():
                out.append(cand)
        return out
    files: list[Path] = []
    for d in ("src", "contracts", "solidity", "protocol"):
        sub = repo / d
        if sub.is_dir():
            files.extend(sorted(sub.rglob("*.sol")))
    return files


def _chain_checks(env: Environment, repo: Path, scope: dict) -> None:
    """Populate env.chainChecks — the 1.1.3 L2/chain-specific checklist.

    Previously the field was never assigned, so Phase 2's L2/PUSH0/sequencer
    analysis (which reads chainChecks) was permanently empty. (#913)
    """
    cc = env.chainChecks
    chains = scope.get("chains", [])
    cc.targetChains = [
        c.get("name", "") if isinstance(c, dict) else str(c) for c in chains
    ]
    cc.targetChains = [c for c in cc.targetChains if c]

    cc.evmVersion = _foundry_evm_version(repo)

    block_props: dict[str, int] = {}
    hardcoded: set[str] = set()
    gas_risks: list[str] = []
    for f in _evm_source_files(repo, scope):
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            rel = f.name
        for m in _BLOCK_PROP_RE.finditer(text):
            block_props[m.group(1)] = block_props.get(m.group(1), 0) + 1
        for m in _HARDCODED_ADDR_RE.finditer(text):
            hardcoded.add(m.group(0))
        if _SEQUENCER_RE.search(text):
            cc.sequencerAware = True
        if _GAS_MODEL_RE.search(text):
            gas_risks.append(f"{rel}: gas-dependent logic (gasleft/tx.gasprice/call gas:)")

    cc.blockPropertyUsage = [
        f"block.{k} ({v} site{'s' if v != 1 else ''})"
        for k, v in sorted(block_props.items())
    ]
    cc.hardcodedAddresses = sorted(hardcoded)[:50]
    cc.gasModelRisks = list(dict.fromkeys(gas_risks))

    # PUSH0 risk: compiling for a PUSH0-emitting EVM version while a target chain
    # lacks PUSH0.
    emits_push0 = (
        cc.evmVersion.lower() in _PUSH0_EVM_VERSIONS
        or (not cc.evmVersion and _solc_emits_push0(env.compilerVersions))
    )
    if emits_push0 and any(
        _norm_chain(c) in _NO_PUSH0_CHAINS for c in cc.targetChains
    ):
        cc.push0Risk = True


# ── untrusted-build safety ──────────────────────────────────────────────────
# Building/testing the target executes ITS build, test, and dependency scripts
# on this host — arbitrary code execution with the auditor's environment
# (`forge test`/`vm.ffi`, `npm` postinstall, `hardhat.config.js`, `build.rs`).
# The build is therefore gated behind explicit operator consent and, once
# allowed, runs with a minimized/secret-free environment and forge FFI off.
# (#1800)

def _untrusted_build_allowed() -> bool:
    """Whether the operator explicitly opted into building/testing the untrusted
    target. Off by default; enabled via ``AUDIT_CORE_ALLOW_UNTRUSTED_BUILD``
    (ideally inside a container/VM/unprivileged sandbox)."""
    return os.environ.get(
        "AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", ""
    ).strip().lower() in ("1", "true", "on", "yes", "allow")


# Variables a build toolchain genuinely needs. Everything else in os.environ
# (ETHERSCAN/GITHUB tokens, private RPC URLs, seed mnemonics, …) is withheld
# from the untrusted build. run() (runner.py) merges over os.environ, so the
# only way to *minimize* what a child sees is to narrow os.environ itself for
# the duration of the executing steps.
_ENV_KEEP = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "TERM",
    "TMPDIR", "TMP", "TEMP", "TZ", "LANG", "LANGUAGE",
    # TLS trust stores so dependency downloads can verify certificates
    "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    # toolchain install roots / caches (locations, not secrets)
    "FOUNDRY_DIR", "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN",
    "NVM_DIR", "FNM_DIR", "VOLTA_HOME", "NPM_CONFIG_PREFIX", "NODE_PATH",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    # proxy / ssh-agent so dependency fetch still works behind a corporate proxy
    # or for git+ssh deps when the operator has opted into the untrusted build;
    # these are connectivity locations (a socket path / proxy host), not keys.
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "SSH_AUTH_SOCK",
})
# Locale variables (LC_ALL, LC_CTYPE, …) are safe and affect tool output.
_ENV_KEEP_PREFIX = ("LC_",)


def _env_is_safe(name: str) -> bool:
    return name in _ENV_KEEP or name.startswith(_ENV_KEEP_PREFIX)


@contextlib.contextmanager
def _scrubbed_environ():
    """Temporarily narrow os.environ to a minimal, secret-free build environment
    (forge cheatcode FFI forced off, overriding any ``ffi = true`` in the
    target's foundry.toml), restoring the full environment afterwards. (#1800)"""
    saved = dict(os.environ)
    minimal = {k: v for k, v in saved.items() if _env_is_safe(k)}
    minimal["FOUNDRY_FFI"] = "false"
    try:
        os.environ.clear()
        os.environ.update(minimal)
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _node_version_key(entry: Path) -> tuple[int, int, int]:
    """Numeric sort key for a node install dir like ``v20.5.0`` so v20 outranks
    v8 — a lexicographic ``sorted`` ranked ``v8.17.0`` above ``v20.5.0`` and
    prepended a stale major to PATH. Non-version names sort last. (#1800)"""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", entry.name)
    if not m:
        return (-1, -1, -1)
    a, b, c = (int(x) for x in m.groups())
    return (a, b, c)


# ── orchestration ───────────────────────────────────────────────────────────

def run_environment_setup(
    repo: Path,
    scope: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    skip_tests: bool = False,
    skip_coverage: bool = False,
) -> Environment:
    env = Environment()

    scope_framework = scope.get("target", {}).get("framework", "")
    env.framework = detect_framework(repo, scope_framework)
    _log(f"detected framework: {env.framework}")

    if env.framework == "unknown":
        env.notes = (
            "Could not detect build framework. "
            "Populate scope.json target.framework."
        )
        return env

    is_foundry = env.framework in ("foundry", "mixed")
    is_hardhat = env.framework in ("hardhat", "mixed")
    is_soroban = env.framework == "soroban"

    # prerequisite checks
    if is_foundry and not which("forge"):
        env.notes += (
            "forge not found on PATH. "
            "Install Foundry: curl -L https://foundry.paradigm.xyz | bash && foundryup\n"
        )
        is_foundry = False
    if is_hardhat and not which("npx"):
        # Try to find npx via nvm, fnm, or volta before giving up
        _node_found = False
        for node_mgr_dir in (
            Path.home() / ".nvm" / "versions" / "node",
            Path(os.environ.get("NVM_DIR", "")) / "versions" / "node" if os.environ.get("NVM_DIR") else None,
            Path.home() / ".fnm" / "node-versions",
            Path.home() / ".volta" / "bin",
        ):
            if node_mgr_dir is None or not node_mgr_dir.is_dir():
                continue
            # For nvm/fnm: find latest installed version's bin/
            if "volta" in str(node_mgr_dir):
                npx_path = node_mgr_dir / "npx"
                if npx_path.exists():
                    os.environ["PATH"] = f"{node_mgr_dir}:{os.environ.get('PATH', '')}"
                    env.notes += f"npx found via volta: {node_mgr_dir}\n"
                    _node_found = True
                    break
            else:
                # Sort node versions numerically (v20 > v8), not lexically. (#1800)
                versions = sorted(
                    node_mgr_dir.iterdir(), key=_node_version_key, reverse=True
                )
                for ver_dir in versions:
                    bin_dir = ver_dir / "bin"
                    if (bin_dir / "npx").exists():
                        os.environ["PATH"] = f"{bin_dir}:{os.environ.get('PATH', '')}"
                        env.notes += f"npx found via node manager: {bin_dir}\n"
                        _node_found = True
                        break
            if _node_found:
                break

        if not _node_found:
            env.notes += "npx not found on PATH. Install Node.js.\n"
            is_hardhat = False
    if is_soroban and not which("cargo"):
        env.notes += (
            "cargo not found on PATH. "
            "Install Rust: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh\n"
        )
        is_soroban = False

    # Building/testing the target executes its (untrusted) build, test, and
    # dependency scripts on this host. Gate it behind explicit operator consent
    # (default off) and, when allowed, run every tool with a minimized/secret-
    # free environment and forge FFI disabled. Raw captures are redacted before
    # they touch disk. (#1800)
    want_build = is_foundry or is_hardhat or is_soroban
    if want_build and not _untrusted_build_allowed():
        env.notes += (
            "Untrusted-build execution is DISABLED (default). Building/testing "
            "the target runs its build, test, and dependency (postinstall) "
            "scripts on this host with your environment — arbitrary code "
            "execution. Set AUDIT_CORE_ALLOW_UNTRUSTED_BUILD=1 to opt in, "
            "ideally inside a container/VM/unprivileged sandbox.\n"
        )
    elif want_build:
        with _scrubbed_environ():
            # install dependencies (npm lifecycle scripts suppressed)
            if is_foundry:
                _foundry_install(repo)
            if is_hardhat:
                _hardhat_install(repo)

            # build — track each toolchain's result so a mixed repo's
            # buildSuccess reflects ALL toolchains, not just the last. (#1800)
            soroban_ok = foundry_ok = hardhat_ok = None
            if is_soroban:
                save_raw(output_dir, "soroban-build",
                         redact(_soroban_build(env, repo)))
                soroban_ok = env.buildSuccess
                _extract_soroban_compiler_settings(env, repo)
            if is_foundry:
                save_raw(output_dir, "forge-build",
                         redact(_foundry_build(env, repo)))
                foundry_ok = env.buildSuccess
                _extract_foundry_compiler_settings(env, repo)
            if is_hardhat:
                save_raw(output_dir, "hardhat-compile",
                         redact(_hardhat_build(env, repo)))
                hardhat_ok = env.buildSuccess
                _extract_hardhat_compiler_settings(env, repo)
            oks = [ok for ok in (soroban_ok, foundry_ok, hardhat_ok)
                   if ok is not None]
            if oks:
                env.buildSuccess = all(oks)

            # tests
            if not skip_tests:
                if is_soroban:
                    save_raw(output_dir, "cargo-test",
                             redact(_soroban_test(env, repo)))
                if is_foundry:
                    save_raw(output_dir, "forge-test",
                             redact(_foundry_test(env, repo)))
                if is_hardhat:
                    save_raw(output_dir, "hardhat-test",
                             redact(_hardhat_test(env, repo)))

            # coverage
            if not skip_coverage:
                if is_soroban:
                    save_raw(output_dir, "cargo-tarpaulin",
                             redact(_soroban_coverage(env, repo)))
                elif is_foundry:
                    save_raw(output_dir, "forge-coverage",
                             redact(_foundry_coverage(env, repo)))
                elif is_hardhat:
                    save_raw(output_dir, "hardhat-coverage",
                             redact(_hardhat_coverage(env, repo)))

    # submodule notes
    submodules = provenance.get("submodules", [])
    if submodules:
        unpinned = [s["path"] for s in submodules if not s.get("verified")]
        if unpinned:
            env.notes += f"Unverified submodules: {', '.join(unpinned)}\n"

    gitmodules = repo / ".gitmodules"
    if gitmodules.exists() and not submodules:
        env.notes += (
            ".gitmodules present but provenance.json has no submodule entries.\n"
        )

    # 1.1.3 L2 / chain-specific behavior check (EVM only). (#913)
    if env.framework in ("foundry", "hardhat", "mixed"):
        _chain_checks(env, repo, scope)

    return env
