"""
Phase 5A — Automated Test Prep

Runs three unattended modules:
  5A.1 — Existing Test Suite Execution  (forge test / npx hardhat test / ape test
                                         / cargo test for Soroban)
  5A.2 — Automated Invariant Discovery  (trace2inv / invcon-plus / invsol
                                         / kani for Soroban)
  5A.3 — Differential Test Scaffold Gen (ERC-4626 preview-vs-execution stubs
                                         / SEP-41 token differential for Soroban)

Pass ``fingerprint={"framework": "soroban"}`` to activate Soroban paths.
→ writes ``test-prep.json``
"""

from __future__ import annotations

import json
import re
import textwrap
from pathlib import Path

from audit_core.models import (
    DifferentialScaffold,
    DiscoveredInvariant,
    ExistingSuiteResults,
    SuitePrep,
)
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    parse_forge_coverage,
    records_to_test_coverage,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "5A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 5A.1  Existing Test Suite Execution ──────────────────────────────────


def _detect_framework(repo: Path, scope: dict) -> str:
    """Detect the test framework from scope.json or filesystem heuristics.

    Returns ``"soroban"`` when a ``Cargo.toml`` containing ``soroban-sdk``
    is found; ``"cargo"`` for generic Rust crates without soroban-sdk.
    """
    framework = (scope.get("target") or {}).get("framework", "").lower()
    if framework:
        return framework

    if (repo / "foundry.toml").exists():
        return "foundry"
    if (repo / "hardhat.config.ts").exists() or (repo / "hardhat.config.js").exists():
        return "hardhat"
    if (repo / "ape-config.yaml").exists():
        return "ape"
    cargo_toml = repo / "Cargo.toml"
    if cargo_toml.exists():
        try:
            content = cargo_toml.read_text(errors="replace")
        except OSError:
            content = ""
        if "soroban-sdk" in content:
            return "soroban"
        return "cargo"
    return ""


def _forge_gas(t: dict) -> int:
    """Gas for a forge test result, read from the tagged ``kind`` enum.

    forge nests gas under ``kind`` — ``{"Unit": {"gas": N}}``,
    ``{"Standard": N}``, ``{"Fuzz": {"mean_gas": N, …}}`` — not a top-level
    ``gas`` field. Falls back to a top-level ``gas`` for older shapes. (#1109)
    """
    kind = t.get("kind")
    if isinstance(kind, dict):
        for v in kind.values():
            if isinstance(v, dict):
                for key in ("gas", "mean_gas", "median_gas"):
                    g = v.get(key)
                    if isinstance(g, (int, float)) and g > 0:
                        return int(g)
            elif isinstance(v, (int, float)) and v > 0:
                return int(v)
    g = t.get("gas", 0)
    return int(g) if isinstance(g, (int, float)) and g > 0 else 0


def parse_forge_test_json(raw: str) -> ExistingSuiteResults:
    """Parse ``forge test --json`` output into *ExistingSuiteResults*."""
    results = ExistingSuiteResults(framework="foundry")
    if not raw or not raw.strip():
        return results

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return results

    gas_entries: dict[str, int] = {}

    # forge --json is single-nested: {"path:Contract": {"test_results": {...},
    # "duration": …, "warnings": […]}}. The previous double loop consumed the
    # suite id in the outer loop and then iterated the suite's OWN fields
    # (test_results/duration/warnings) — so test_results was never found and
    # totalTests stayed 0. (#1109)
    for _suite_id, suite in data.items():
        if not isinstance(suite, dict):
            continue
        test_results = suite.get("test_results") or {}
        if isinstance(test_results, dict):
            # forge maps "testName()" → result; a list is also tolerated.
            items = [
                {**v, "test": v.get("test") or v.get("name") or k}
                for k, v in test_results.items() if isinstance(v, dict)
            ]
        elif isinstance(test_results, list):
            items = [t for t in test_results if isinstance(t, dict)]
        else:
            items = []
        for t in items:
            results.totalTests += 1
            status = t.get("status", "")
            name = t.get("test", "") or t.get("name", "")
            if status == "Success":
                results.passed += 1
            elif status == "Failure":
                results.failed += 1
                if name:
                    results.failedTests.append(name)
            elif status == "Skipped":
                results.skipped += 1

            gas = _forge_gas(t)
            if name and gas > 0:
                gas_entries[name] = gas

    if gas_entries:
        results.gasReport = gas_entries

    return results


def parse_hardhat_test_json(raw: str) -> ExistingSuiteResults:
    """Parse Hardhat mocha JSON reporter output."""
    results = ExistingSuiteResults(framework="hardhat")
    if not raw or not raw.strip():
        return results

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return results

    stats = data.get("stats") or {}
    results.totalTests = stats.get("tests", 0)
    results.passed = stats.get("passes", 0)
    results.failed = stats.get("failures", 0)
    results.skipped = stats.get("pending", 0)

    for failure in data.get("failures") or []:
        title = failure.get("fullTitle", "") or failure.get("title", "")
        if title:
            results.failedTests.append(title)

    return results


def parse_ape_test_json(raw: str) -> ExistingSuiteResults:
    """Parse ``ape test`` output (line-based, not JSON)."""
    results = ExistingSuiteResults(framework="ape")
    if not raw or not raw.strip():
        return results

    # pytest/ape lists outcomes in an arbitrary order (failures come first on
    # a failing run, e.g. "1 failed, 4 passed, 2 skipped"), so match each
    # keyword independently rather than assuming passed appears first.
    def _count(keyword: str) -> int:
        m = re.search(rf"(\d+)\s+{keyword}", raw)
        return int(m.group(1)) if m else 0

    results.passed = _count("passed")
    results.failed = _count("failed")
    results.skipped = _count("skipped")
    results.totalTests = results.passed + results.failed + results.skipped

    # Collect FAILED lines
    for line in raw.splitlines():
        if line.strip().startswith("FAILED"):
            results.failedTests.append(line.strip())

    return results


def parse_cargo_test_output(raw: str) -> ExistingSuiteResults:
    """Parse ``cargo test`` text output into *ExistingSuiteResults*.

    Handles the standard cargo test output format::

        test token::tests::test_transfer ... ok
        test token::tests::test_auth ... FAILED
        test result: FAILED. 1 passed; 1 failed; 0 ignored; ...
    """
    results = ExistingSuiteResults(framework="soroban")
    if not raw or not raw.strip():
        return results

    # Parse individual test lines
    test_re = re.compile(r"^test (.+?) \.\.\.\s+(ok|FAILED|ignored)$", re.MULTILINE)
    for m in test_re.finditer(raw):
        name, status = m.group(1).strip(), m.group(2)
        results.totalTests += 1
        if status == "ok":
            results.passed += 1
        elif status == "FAILED":
            results.failed += 1
            results.failedTests.append(name)
        else:
            results.skipped += 1

    # Fall back to summary line when individual lines aren't present
    if results.totalTests == 0:
        summary = re.search(
            r"test result:.*?(\d+) passed.*?(\d+) failed.*?(\d+) ignored",
            raw,
        )
        if summary:
            results.passed = int(summary.group(1))
            results.failed = int(summary.group(2))
            results.skipped = int(summary.group(3))
            results.totalTests = results.passed + results.failed + results.skipped

    return results


# ── 5A.1  Coverage collection (feeds the 5B coverage-gap aggregation) ─────

# Istanbul / solidity-coverage (`hardhat coverage`) summary row, e.g.
#   " contracts/Vault.sol |  85.71 |  66.67 |  50.00 |  85.71 |  42,43 |"
# columns: File | % Stmts | % Branch | % Funcs | % Lines | Uncovered Lines.
# Separator/header rows never match — their metric cells carry no digits.
_ISTANBUL_ROW = re.compile(
    r"^\s*([^|]+?)\s*\|"
    r"\s*([\d.]+)\s*\|"   # % statements
    r"\s*([\d.]+)\s*\|"   # % branches
    r"\s*([\d.]+)\s*\|"   # % functions
    r"\s*([\d.]+)\s*\|",  # % lines
    re.MULTILINE,
)


def parse_hardhat_coverage(raw: str) -> dict:
    """Reduce ``hardhat coverage`` (solidity-coverage) table output to a summary.

    Returns overall line/statement/branch/function percentages (from the
    ``All files`` row) plus the per-file paths at 0% line coverage under
    ``zeroCoverage``.  Empty dict when the table cannot be parsed.
    """
    overall: dict = {}
    zero_cov: list[str] = []
    for m in _ISTANBUL_ROW.finditer(raw):
        name = m.group(1).strip()
        stmt, branch, func, line = (float(m.group(i)) for i in (2, 3, 4, 5))
        if name.lower().startswith("all files"):
            overall = {
                "line": line, "statement": stmt,
                "branch": branch, "function": func,
            }
        elif name.endswith(".sol") and line == 0.0:
            zero_cov.append(name)
    if not overall and not zero_cov:
        return {}
    overall["zeroCoverage"] = zero_cov
    return overall


def _collect_coverage(
    repo: Path,
    framework: str,
    *,
    output_dir: Path | None = None,
) -> dict:
    """5A.1 — run the framework's coverage tool, reduce it to a summary dict.

    doc 5A.1 mandates a coverage report whose zero-coverage entries feed the 5B
    coverage-gap aggregation; without this ``ExistingSuiteResults.coverage``
    stayed ``{}`` and that feed was always empty. Foundry uses
    ``forge coverage --report summary`` and Hardhat ``npx hardhat coverage``.

    Gated on tool availability: when the coverage tool (or a supported
    framework) is unavailable this degrades to a flagged, empty dict
    (``{"collected": False}``) carrying no numeric coverage — so 5B can tell
    "no data" from a genuine 0% — and never crashes. (#1122)
    """
    if framework == "foundry" and which("forge"):
        cmd = ["forge", "coverage", "--report", "summary"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "forge-coverage", combined)
        cov = records_to_test_coverage(parse_forge_coverage(result.stdout or ""))[0]
        return {
            "tool": "forge coverage",
            "collected": True,
            "line": cov.linePercent,
            "statement": cov.statementPercent,
            "branch": cov.branchPercent,
            "function": cov.functionPercent,
            "zeroCoverage": cov.zeroCoverage,
            "lowBranchCoverage": cov.lowBranchCoverage,
        }

    if framework == "hardhat" and which("npx"):
        cmd = ["npx", "hardhat", "coverage"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "hardhat-coverage", combined)
        summary = parse_hardhat_coverage(combined)
        summary.update({"tool": "hardhat coverage", "collected": True})
        return summary

    _log(f"coverage tool unavailable for framework {framework or '(none)'}")
    return {"tool": f"{framework or 'unknown'} coverage", "collected": False}


def run_existing_test_suite(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ExistingSuiteResults:
    """5A.1 — Run the project's own test suite, return structured results.

    After the suite runs, the framework's coverage tool is invoked and the
    reduced report attached to ``results.coverage`` (doc 5A.1) — its
    zero-coverage entries feed the 5B coverage-gap aggregation. Coverage
    collection gates on tool availability and degrades to a flagged, empty
    dict when unavailable. (#1122)
    """
    framework = _detect_framework(repo, scope)
    _log(f"detected framework: {framework or '(none)'}")

    if skip_tools or not framework:
        return ExistingSuiteResults(framework=framework)

    results: ExistingSuiteResults | None = None
    if framework == "foundry" and which("forge"):
        cmd = ["forge", "test", "--json"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "forge-test", combined)
        results = parse_forge_test_json(result.stdout or "")

    elif framework == "hardhat" and which("npx"):
        cmd = ["npx", "hardhat", "test", "--reporter", "json"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "hardhat-test", combined)
        results = parse_hardhat_test_json(result.stdout or "")

    elif framework == "ape" and which("ape"):
        cmd = ["ape", "test", "-q"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "ape-test", combined)
        results = parse_ape_test_json(combined)

    elif framework in ("soroban", "cargo") and which("cargo"):
        cmd = ["cargo", "test", "--all", "--", "--test-output", "immediate"]
        _log(f"running: {' '.join(cmd)}")
        result = run(cmd, cwd=repo, timeout=300)
        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        save_raw(output_dir, "cargo-test", combined)
        results = parse_cargo_test_output(combined)

    if results is None:
        _log(f"framework {framework} detected but tool not on PATH")
        return ExistingSuiteResults(framework=framework)

    # A non-zero exit with zero parsed tests means the build/test tool errored —
    # a compile failure (or hardhat's "Compiled…" preamble breaking json.loads) —
    # rather than a clean run. Without this, 0 tests = 0 failed reads as a passing
    # baseline: a false all-clear into 5B/5C. A non-zero exit *with* parsed tests
    # is just a normal failing run (captured in `failed`), so it stays "ok".
    # `result` is bound here: reaching this point means one branch above ran. (#1123)
    if result.returncode != 0 and results.totalTests == 0:
        results.status = "compile-failed"
        _log(f"suite tool exited {result.returncode} with no parsed tests → compile-failed")

    # Coverage report (doc 5A.1): zero-coverage entries feed 5B's gap agg.
    results.coverage = _collect_coverage(repo, framework, output_dir=output_dir)
    return results


# ── 5A.2  Automated Invariant Discovery ─────────────────────────────────


def parse_trace2inv_output(raw: str) -> list[DiscoveredInvariant]:
    """Parse trace2inv JSON output into discovered invariants."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    items = data if isinstance(data, list) else data.get("invariants", [])
    result = []
    for item in items:
        if not isinstance(item, dict):
            continue
        result.append(
            DiscoveredInvariant(
                source="trace2inv",
                property=item.get("property", "") or item.get("invariant", ""),
                confidence=item.get("confidence", "medium"),
                category=item.get("category", ""),
            )
        )
    return result


def parse_invcon_plus_output(raw: str) -> list[DiscoveredInvariant]:
    """Parse invcon-plus JSON output into discovered invariants."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    items = data if isinstance(data, list) else data.get("invariants", [])
    result = []
    for item in items:
        if not isinstance(item, dict):
            continue
        verified = item.get("verified", False)
        result.append(
            DiscoveredInvariant(
                source="invcon-plus",
                property=item.get("property", "") or item.get("invariant", ""),
                confidence="high" if verified else "medium",
                category=item.get("category", ""),
            )
        )
    return result


def parse_invsol_output(raw: str) -> list[DiscoveredInvariant]:
    """Parse invsol JSON output into discovered invariants."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    items = data if isinstance(data, list) else data.get("invariants", [])
    result = []
    for item in items:
        if not isinstance(item, dict):
            continue
        result.append(
            DiscoveredInvariant(
                source="invsol",
                property=item.get("property", "") or item.get("invariant", ""),
                confidence=item.get("confidence", "low"),
                category=item.get("category", ""),
            )
        )
    return result


def _scope_deployment_target(scope: dict) -> tuple[str, str]:
    """Return ``(address, rpc_url)`` for post-deploy inference from scope.json.

    Deployed contract addresses live under ``scope.chains[].addresses`` and the
    RPC endpoint under ``scope.chains[].rpcUrl`` — the same source the boa
    scaffold (``_scope_boa_addresses``) and ``provenance_check`` read. They are
    NOT on ``TargetRepo`` (which has no address/rpcUrl fields). Returns the first
    chain entry carrying at least one address; ``rpc_url`` is empty when that
    chain declares no ``rpcUrl``. Returns ``("", "")`` for source-only scopes.
    """
    for chain in scope.get("chains", []) or []:
        if not isinstance(chain, dict):
            continue
        rpc_url = chain.get("rpcUrl", "") or ""
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            candidates = list(addrs.values())
        elif isinstance(addrs, list):
            candidates = addrs
        else:
            candidates = []
        for addr in candidates:
            if isinstance(addr, str) and addr:
                return addr, rpc_url
    return "", ""


def run_invariant_discovery(
    repo: Path,
    fingerprint: dict,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[DiscoveredInvariant]:
    """5A.2 — Run invariant-discovery tools, return candidate invariants."""
    all_invariants: list[DiscoveredInvariant] = []

    if skip_tools:
        return all_invariants

    # Determine if post-deployment (address available) or pre-deployment.
    # The deployed address + RPC live on scope.chains[] (same source as the boa
    # scaffold and provenance_check), NOT on TargetRepo — which carries no
    # address/rpcUrl, so the old `target.address`/`target.rpcUrl` gate was always
    # False and trace2inv/invcon-plus never ran. (#1114)
    target = scope.get("target") or {}
    src_dir = target.get("srcDir", "") or "src"
    address, rpc_url = _scope_deployment_target(scope)

    # Post-deployment tools: trace2inv needs a live RPC; invcon-plus needs only
    # the deployed address. Both stay skipped for source-only (no-address) scopes.
    if address:
        if rpc_url and which("trace2inv"):
            cmd = ["trace2inv", "--contract", address, "--rpc", rpc_url, "--json"]
            _log(f"running: trace2inv for {address}")
            result = run(cmd, cwd=repo, timeout=300)
            save_raw(output_dir, "trace2inv", result.stdout or "")
            all_invariants.extend(parse_trace2inv_output(result.stdout or ""))
            _log(f"trace2inv: {len(all_invariants)} invariants")

        if which("invcon-plus"):
            cmd = ["invcon-plus", "--contract", address, "--json"]
            _log(f"running: invcon-plus for {address}")
            result = run(cmd, cwd=repo, timeout=300)
            save_raw(output_dir, "invcon-plus", result.stdout or "")
            invs = parse_invcon_plus_output(result.stdout or "")
            all_invariants.extend(invs)
            _log(f"invcon-plus: {len(invs)} invariants")

    # Pre-deployment tools (source only)
    if which("invsol"):
        src_path = repo / src_dir
        if src_path.is_dir():
            cmd = ["invsol", "--src", str(src_path), "--json"]
            _log(f"running: invsol on {src_dir}")
            result = run(cmd, cwd=repo, timeout=300)
            save_raw(output_dir, "invsol", result.stdout or "")
            invs = parse_invsol_output(result.stdout or "")
            all_invariants.extend(invs)
            _log(f"invsol: {len(invs)} invariants")

    # Soroban: Kani model checker (source-level formal verification).
    # framework lives on scope.target / the filesystem, not the fingerprint —
    # reading it off the fingerprint kept is_soroban False so Kani never ran. (#1111)
    is_soroban = _detect_framework(repo, scope) == "soroban"
    if is_soroban and which("kani"):
        cmd = ["kani", "--output-format", "json"]
        _log("running: kani on Rust source")
        result = run(cmd, cwd=repo, timeout=300)
        save_raw(output_dir, "kani", result.stdout or "")
        try:
            kani_data = json.loads(result.stdout or "")
            items = kani_data if isinstance(kani_data, list) else kani_data.get("results", [])
            for item in items:
                if not isinstance(item, dict):
                    continue
                all_invariants.append(DiscoveredInvariant(
                    source="kani",
                    property=item.get("property", "") or item.get("description", ""),
                    confidence=("high" if str(item.get("status") or "").upper()
                                == "SATISFIED" else "medium"),
                    category=item.get("category", "formal"),
                ))
        except (json.JSONDecodeError, TypeError):
            pass
        _log(f"kani: {len(all_invariants)} total invariants now")

    return all_invariants


# ── 5A.3  Differential Test Scaffold Generation ─────────────────────────

_ERC4626_SCAFFOLD = textwrap.dedent("""\
    // SPDX-License-Identifier: MIT
    // Auto-generated: ERC-4626 preview vs execution differential tests
    pragma solidity ^0.8.0;

    import "forge-std/Test.sol";

    interface IERC4626 {{
        function deposit(uint256 assets, address receiver) external returns (uint256 shares);
        function mint(uint256 shares, address receiver) external returns (uint256 assets);
        function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares);
        function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets);
        function previewDeposit(uint256 assets) external view returns (uint256);
        function previewMint(uint256 shares) external view returns (uint256);
        function previewWithdraw(uint256 assets) external view returns (uint256);
        function previewRedeem(uint256 shares) external view returns (uint256);
        function balanceOf(address account) external view returns (uint256);
    }}

    interface IERC20 {{
        function balanceOf(address account) external view returns (uint256);
        function approve(address spender, uint256 amount) external returns (bool);
    }}

    contract DiffPreviewVsExecution_{target_name} is Test {{
        IERC4626 vault = IERC4626({vault_address});
        IERC20 token = IERC20({token_address});

        function test_diff_previewDeposit(uint256 assets) public {{
            assets = bound(assets, 1, token.balanceOf(address(this)));
            uint256 preview = vault.previewDeposit(assets);
            token.approve(address(vault), assets);
            uint256 actual = vault.deposit(assets, address(this));
            // ERC-4626 previewDeposit rounds DOWN: deposit must mint no fewer
            // shares than previewed, so actual >= preview.
            assertGe(actual, preview, "previewDeposit must round down (actual >= preview)");
        }}

        function test_diff_previewMint(uint256 shares) public {{
            shares = bound(shares, 1, 1e24);
            uint256 preview = vault.previewMint(shares);
            token.approve(address(vault), preview);
            // previewMint returns the assets needed; mint returns assets pulled.
            uint256 actual = vault.mint(shares, address(this));
            // ERC-4626 previewMint rounds UP: mint must consume no more assets
            // than previewed, so actual <= preview.
            assertLe(actual, preview, "previewMint must round up (actual <= preview)");
        }}

        function test_diff_previewRedeem(uint256 shares) public {{
            shares = bound(shares, 1, vault.balanceOf(address(this)));
            uint256 preview = vault.previewRedeem(shares);
            uint256 actual = vault.redeem(shares, address(this), address(this));
            // ERC-4626 previewRedeem rounds DOWN: redeem must return no fewer
            // assets than previewed, so actual >= preview.
            assertGe(actual, preview, "previewRedeem must round down (actual >= preview)");
        }}

        function test_diff_previewWithdraw(uint256 assets) public {{
            assets = bound(assets, 1, 1e24);
            uint256 preview = vault.previewWithdraw(assets);
            // previewWithdraw returns the shares needed; withdraw returns shares burned.
            uint256 actual = vault.withdraw(assets, address(this), address(this));
            // ERC-4626 previewWithdraw rounds UP: withdraw must burn no more
            // shares than previewed, so actual <= preview.
            assertLe(actual, preview, "previewWithdraw must round up (actual <= preview)");
        }}
    }}
""")

# ── SEP-41 Soroban token differential scaffold ───────────────────────────

_SEP41_SCAFFOLD = textwrap.dedent("""\
    // Auto-generated: SEP-41 token differential tests for {crate_name}
    // Run with: cargo test
    #[cfg(test)]
    mod sep41_diff_tests_{safe_name} {{
        use super::*;
        use soroban_sdk::{{testutils::{{Address as _, Ledger}}, Address, Env}};

        /// Verify transfer(from, to, amount) is consistent with balance changes.
        #[test]
        fn test_transfer_balance_invariant() {{
            let env = Env::default();
            env.mock_all_auths();
            let from = Address::generate(&env);
            let to = Address::generate(&env);
            // TODO: initialise contract and fund `from` with tokens
            let amount: i128 = 1_000_000;
            // let client = {crate_name}Client::new(&env, &contract_id);
            // let before_from = client.balance(&from);
            // let before_to = client.balance(&to);
            // client.transfer(&from, &to, &amount);
            // assert_eq!(client.balance(&from), before_from - amount);
            // assert_eq!(client.balance(&to), before_to + amount);
        }}

        /// Verify approve + transfer_from respects allowance.
        #[test]
        fn test_approve_transfer_from_invariant() {{
            let env = Env::default();
            env.mock_all_auths();
            let owner = Address::generate(&env);
            let spender = Address::generate(&env);
            let amount: i128 = 500_000;
            let expiry: u32 = 100;
            // let client = {crate_name}Client::new(&env, &contract_id);
            // client.approve(&owner, &spender, &amount, &expiry);
            // assert_eq!(client.allowance(&owner, &spender), amount);
            // client.transfer_from(&spender, &owner, &spender, &(amount / 2));
            // assert_eq!(client.allowance(&owner, &spender), amount / 2);
        }}

        /// Verify total_supply == sum of all balances after mint + burn ops.
        #[test]
        fn test_total_supply_conservation() {{
            let env = Env::default();
            env.mock_all_auths();
            // let client = {crate_name}Client::new(&env, &contract_id);
            // let supply_before = client.total_supply();
            // let mint_amount: i128 = 1_000;
            // client.mint(&admin, &mint_amount);
            // assert_eq!(client.total_supply(), supply_before + mint_amount);
        }}
    }}
""")


def _is_sep41(fingerprint: dict) -> bool:
    """Return True if the fingerprint indicates an SEP-41 / Soroban token."""
    return any(
        s in (fingerprint.get("ercsDetected") or [])
        for s in ("SEP-41", "SEP41", "sep-41", "sep41")
    )


def _extract_erc4626_targets(fingerprint: dict) -> list[str]:
    """Extract contract names that implement ERC-4626 from fingerprint data."""
    ercs = fingerprint.get("ercsDetected") or []
    targets: list[str] = []

    # Check at top level
    if "ERC-4626" in ercs or "ERC4626" in ercs:
        category = fingerprint.get("category", "")
        targets.append(category or "Vault")

    # Check per-contract
    for contract in fingerprint.get("topRiskContracts") or []:
        if isinstance(contract, dict):
            name = contract.get("name", "")
            contract_ercs = contract.get("ercsDetected") or []
            if ("ERC-4626" in contract_ercs or "ERC4626" in contract_ercs) and name:
                if name not in targets:
                    targets.append(name)

    return targets


def _extract_vendored_diffs(provenance: dict) -> list[dict]:
    """Extract vendored deps that differ from reference."""
    diffs: list[dict] = []
    for dep in provenance.get("vendoredDeps") or []:
        if not isinstance(dep, dict):
            continue
        if dep.get("modified", False) or dep.get("diffAvailable", False):
            diffs.append(dep)
    return diffs


def generate_erc4626_scaffold(
    target_name: str,
    vault_address: str = "address(0)",
    token_address: str = "address(0)",
) -> str:
    """Generate a Solidity differential test scaffold for an ERC-4626 vault."""
    safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", target_name)
    return _ERC4626_SCAFFOLD.format(
        target_name=safe_name,
        vault_address=vault_address,
        token_address=token_address,
    )


# ── Titanoboa fork-state scaffold for address-only targets ────────────────

_BOA_FORK_SCAFFOLD = textwrap.dedent("""\
    # Auto-generated: Titanoboa fork-state test scaffold
    # Prerequisites: pip install titanoboa
    # Usage: FORK_URL=https://mainnet.infura.io/v3/KEY python {filename}
    import os
    import boa

    # Fork the network at the latest block
    FORK_URL = os.environ.get("FORK_URL", "")
    if not FORK_URL:
        raise EnvironmentError("Set FORK_URL to an RPC endpoint (e.g. Infura/Alchemy)")

    boa.set_network_env(FORK_URL)

    # Load each in-scope contract directly from Etherscan (requires ETHERSCAN_API_KEY)
{contract_lines}

    def test_basics():
        \"\"\"Sanity-check all fetched contracts.\"\"\"
        contracts = [{contract_vars}]
        for c in contracts:
            print(f"  {{type(c).__name__}} @ {{c.address}}")

    if __name__ == "__main__":
        test_basics()
        print("Titanoboa fork scaffold OK")
""")


def _scope_boa_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] for Boa scaffold."""
    entries: list[dict] = []
    for chain in scope.get("chains", []):
        chain_id = chain.get("chainId", 0)
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append({"name": name, "address": addr, "chainId": chain_id})
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({"name": addr[:8], "address": addr, "chainId": chain_id})
    return entries


def generate_boa_fork_scaffold(entries: list[dict]) -> str:
    """Return Python source for a ``boa.from_etherscan`` fork scaffold."""
    contract_lines = []
    var_names = []
    for e in entries:
        safe_var = re.sub(r"[^a-zA-Z0-9_]", "_", e["name"]) or "contract_0"
        line = f"    {safe_var} = boa.from_etherscan(\"{e['address']}\")"
        contract_lines.append(line)
        var_names.append(safe_var)

    filename = "boa_fork_scaffold.py"
    return _BOA_FORK_SCAFFOLD.format(
        filename=filename,
        contract_lines="\n".join(contract_lines) if contract_lines else "    pass  # add addresses",
        contract_vars=", ".join(var_names),
    )


def run_differential_scaffold_generation(
    repo: Path,
    fingerprint: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
) -> list[DifferentialScaffold]:
    """5A.3 — Generate differential test scaffolds from fingerprint/provenance.

    For Soroban repos with SEP-41 tokens, generates a Rust ``#[test]``
    scaffold covering transfer/approve invariants.  For EVM repos, generates
    ERC-4626 preview-vs-execution Solidity scaffolds.

    For address-only engagements (no local ``.sol`` files), also generates a
    ``boa_fork_scaffold.py`` using ``boa.from_etherscan`` for each in-scope
    address so that analysts can immediately run fork-state property tests.
    """
    scaffolds: list[DifferentialScaffold] = []
    fp = fingerprint or {}
    # framework lives on scope.target / the filesystem, not the fingerprint (#1111)
    is_soroban = _detect_framework(repo, scope or {}) == "soroban"

    # ── Titanoboa fork scaffold for address-only (EVM) engagements ──────
    if not is_soroban and scope:
        has_sol = any(True for _ in repo.rglob("*.sol"))
        boa_entries = _scope_boa_addresses(scope)
        if not has_sol and boa_entries:
            scaffold_code = generate_boa_fork_scaffold(boa_entries)
            scaffold_filename = "boa_fork_scaffold.py"
            if output_dir:
                scaffold_dir = output_dir / "scaffolds"
                scaffold_dir.mkdir(parents=True, exist_ok=True)
                scaffold_path = scaffold_dir / scaffold_filename
                scaffold_path.write_text(scaffold_code)
                _log(f"wrote Titanoboa fork scaffold: {scaffold_filename}")
            else:
                scaffold_path = Path(scaffold_filename)
            scaffolds.append(DifferentialScaffold(
                target=", ".join(e["address"] for e in boa_entries),
                previewFn="boa.from_etherscan (fork-state load)",
                executionFn="property tests against live state",
                scaffoldPath=str(scaffold_path),
            ))

    if is_soroban:
        # SEP-41 differential scaffold (one per detected SEP-41 token)
        if _is_sep41(fp):
            crate_name = fp.get("category", "token") or "token"
            safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", crate_name)
            scaffold_code = _SEP41_SCAFFOLD.format(
                crate_name=crate_name,
                safe_name=safe_name,
            )
            scaffold_filename = f"sep41_diff_{safe_name}.rs"
            if output_dir:
                scaffold_dir = output_dir / "scaffolds"
                scaffold_dir.mkdir(parents=True, exist_ok=True)
                scaffold_path = scaffold_dir / scaffold_filename
                scaffold_path.write_text(scaffold_code)
                _log(f"wrote SEP-41 differential scaffold: {scaffold_filename}")
            else:
                scaffold_path = Path(scaffold_filename)
            scaffolds.append(DifferentialScaffold(
                target=crate_name,
                previewFn="balance/allowance (read)",
                executionFn="transfer/transfer_from/approve",
                scaffoldPath=str(scaffold_path),
            ))

        # Vendored dep diff targets still apply
        for dep in _extract_vendored_diffs(provenance):
            name = dep.get("name", "") or dep.get("package", "")
            scaffolds.append(DifferentialScaffold(
                target=name,
                previewFn=dep.get("originalPath", ""),
                executionFn=dep.get("modifiedPath", ""),
                scaffoldPath="",
            ))
            _log(f"vendored diff target: {name}")

        return scaffolds

    # ERC-4626 preview-vs-execution scaffolds
    erc4626_targets = _extract_erc4626_targets(fingerprint)
    for target_name in erc4626_targets:
        scaffold_code = generate_erc4626_scaffold(target_name)
        scaffold_filename = f"DiffPreviewVsExecution_{re.sub(r'[^a-zA-Z0-9_]', '_', target_name)}.t.sol"

        if output_dir:
            scaffold_dir = output_dir / "scaffolds"
            scaffold_dir.mkdir(parents=True, exist_ok=True)
            scaffold_path = scaffold_dir / scaffold_filename
            scaffold_path.write_text(scaffold_code)
            _log(f"wrote ERC-4626 scaffold: {scaffold_filename}")
        else:
            scaffold_path = Path(scaffold_filename)

        scaffolds.append(
            DifferentialScaffold(
                target=target_name,
                previewFn="previewDeposit/previewMint/previewRedeem/previewWithdraw",
                executionFn="deposit/mint/redeem/withdraw",
                scaffoldPath=str(scaffold_path),
            )
        )

    # Vendored dep diff targets
    vendored = _extract_vendored_diffs(provenance)
    for dep in vendored:
        name = dep.get("name", "") or dep.get("package", "")
        original = dep.get("originalPath", "")
        modified = dep.get("modifiedPath", "")
        scaffolds.append(
            DifferentialScaffold(
                target=name,
                previewFn=original,
                executionFn=modified,
                scaffoldPath="",
            )
        )
        _log(f"vendored diff target: {name}")

    return scaffolds


# ── 5A.4  LLM Fuzz-Handler Synthesis (fuzz-utils-llm) ────────────────────

_FUZZ_LLM_SYSTEM = (
    "You are a smart-contract fuzzing expert. Given a protocol's discovered "
    "invariants and fingerprint, propose additional concrete fuzz handlers and "
    "invariant properties a Foundry/Echidna campaign should assert — richer than "
    "template scaffolds. Prefer accounting-conservation, monotonicity, and "
    "authorization properties with realistic bound/seed hints. Respond with JSON "
    '{"handlers": [{"property": str, "category": str, "confidence": '
    '"high|medium|low"}]}.'
)


def enrich_fuzz_handlers_llm(
    prep: SuitePrep,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> int:
    """5A.4 — synthesize richer fuzz handlers/invariants via LLM.

    Appends LLM-proposed properties to ``prep.discoveredInvariants`` tagged
    ``source="llm"``. Returns the number added; a no-op (0) when no backend is
    configured or the call fails, leaving the template-discovered set intact.
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, skipping fuzz-handler synthesis")
        return 0

    fp_summary = {
        k: fingerprint[k]
        for k in ("category", "type", "standards", "patterns", "name")
        if k in fingerprint
    }
    existing = [
        {"property": i.property, "category": i.category}
        for i in prep.discoveredInvariants
    ]
    user_prompt = (
        "## Fingerprint\n\n```json\n" + json.dumps(fp_summary, indent=2) + "\n```\n\n"
        "## Already-discovered invariants\n\n```json\n"
        + json.dumps(existing, indent=2)[:8000] + "\n```"
    )

    try:
        result = complete_json(
            _FUZZ_LLM_SYSTEM, user_prompt,
            model=model_for_task("poc_scaffolding"),
        )
    except Exception:  # noqa: BLE001 — LLM failure must degrade gracefully
        _log("LLM fuzz-handler synthesis failed")
        return 0

    added = 0
    for h in result.get("handlers", []):
        if not isinstance(h, dict):
            continue
        prop = h.get("property") or h.get("handler")
        if not prop:
            continue
        prep.discoveredInvariants.append(DiscoveredInvariant(
            source="llm",
            property=str(prop)[:400],
            confidence=str(h.get("confidence", "medium")),
            category=str(h.get("category", "fuzz-handler")),
        ))
        added += 1

    if output_dir:
        save_raw(output_dir, "llm-fuzz-handlers", json.dumps(result, indent=2))
    return added


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_automated_test_prep(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    llm: bool = False,
) -> SuitePrep:
    """Phase 5A orchestrator — run all automated test prep modules.

    When *llm* is set and an LLM backend is configured, the 5A.4 fuzz-utils-llm
    step synthesizes richer fuzz handler / invariant candidates on top of the
    template-discovered ones (tagged ``source: "llm"``); it is a no-op otherwise.
    """
    _log("starting automated test prep")

    # 5A.1
    _log("── 5A.1 Existing Test Suite Execution ──")
    suite_results = run_existing_test_suite(
        repo, scope, output_dir=output_dir, skip_tools=skip_tools
    )
    _log(
        f"suite: {suite_results.passed} passed, {suite_results.failed} failed, "
        f"{suite_results.skipped} skipped"
    )

    # 5A.2
    _log("── 5A.2 Automated Invariant Discovery ──")
    invariants = run_invariant_discovery(
        repo, fingerprint, scope, output_dir=output_dir, skip_tools=skip_tools
    )
    _log(f"discovered {len(invariants)} candidate invariants")

    # 5A.3
    _log("── 5A.3 Differential Test Scaffold Generation ──")
    scaffolds = run_differential_scaffold_generation(
        repo, fingerprint, provenance, output_dir=output_dir, scope=scope,
    )
    _log(f"generated {len(scaffolds)} differential scaffolds")

    prep = SuitePrep(
        existingSuiteResults=suite_results,
        discoveredInvariants=invariants,
        differentialScaffolds=scaffolds,
    )

    # 5A.4 — optional LLM fuzz-handler synthesis (fuzz-utils-llm).
    if llm:
        _log("── 5A.4 LLM Fuzz-Handler Synthesis ──")
        added = enrich_fuzz_handlers_llm(prep, fingerprint, output_dir=output_dir)
        _log(f"LLM added {added} fuzz handler/invariant candidate(s)")

    if output_dir:
        save_raw(output_dir, "test-prep-summary", json.dumps(prep.to_dict(), indent=2))

    _log("automated test prep complete")
    return prep
