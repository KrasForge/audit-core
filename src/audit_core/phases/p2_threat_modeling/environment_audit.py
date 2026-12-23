"""
Phase 2.1.3 — Environment and Assumption Audit

Checks what the code silently assumes about token behaviour, oracle
freshness, sequencing, governance honesty, bridge guarantees, etc.

→ populates ``threat-model.json  environmentAssumptions[]``
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core.models import EnvironmentAssumption, ExternalStateDependency, ThreatModel
from audit_core.runner import log, save_raw, which

PHASE = "2.1.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _mentions_erc20(ercs_lower: list[str]) -> bool:
    """Whether the detected-ERC list names ERC-20 specifically.

    A plain ``"20" in e`` substring test misclassifies ERC-1820 / ERC-820 (and
    any other ``*20`` standard) as ERC-20. Match the standard *number* after the
    ``erc`` prefix instead, so only the literal ``20`` counts. (latent nit)
    """
    for e in ercs_lower:
        for m in re.finditer(r"erc[-\s_]?0*(\d+)", e):
            if m.group(1) == "20":
                return True
    return False


# ── weird-erc20 token behaviour checklist ─────────────────────────────────

_WEIRD_ERC20_BEHAVIOURS: list[tuple[str, str, str]] = [
    # (behaviour, assumption, breakage consequence)
    (
        "fee-on-transfer",
        "ERC-20 tokens do not charge fee on transfer",
        "Accounting mismatch: actual received ≠ amount sent",
    ),
    (
        "rebasing",
        "ERC-20 token balances do not change between transactions",
        "Phantom gains or losses in protocol accounting",
    ),
    (
        "multiple-entry-points",
        "Each ERC-20 token has a single contract address",
        "Same token reachable via different addresses causes double-counting",
    ),
    (
        "missing-return-values",
        "ERC-20 transfer() and approve() return bool",
        "Unchecked return value causes silent transfer failure",
    ),
    (
        "upgradeable",
        "ERC-20 token behaviour is immutable",
        "Token upgrade changes transfer semantics post-deployment",
    ),
    (
        "pausable",
        "ERC-20 transfers cannot be paused by token admin",
        "Paused token blocks protocol withdrawals",
    ),
    (
        "blocklist",
        "ERC-20 transfers are not subject to address blocklisting",
        "Blocklisted address cannot withdraw deposited funds",
    ),
    (
        "flash-mintable",
        "ERC-20 totalSupply does not spike within a transaction",
        "Flash-minted supply manipulates share price or governance votes",
    ),
    (
        "low-decimals",
        "ERC-20 token uses 18 or standard decimals",
        "Low-decimal (0-6) token causes rounding issues and precision loss",
    ),
    (
        "high-decimals",
        "ERC-20 token decimals do not exceed 18",
        "High-decimal (24-36+) token causes overflow in multiplication",
    ),
    (
        "revert-on-zero",
        "ERC-20 transfer(0) does not revert",
        "Zero-amount transfer reverts blocking batch operations",
    ),
    (
        "revert-on-large-approval",
        "ERC-20 approve(type(uint256).max) does not revert",
        "Max approval pattern fails breaking infinite-approval workflows",
    ),
]


def _assumptions_from_weird_erc20(fingerprint: dict) -> list[EnvironmentAssumption]:
    """Generate assumptions from weird-erc20 checklist when tokens are detected."""
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]
    has_erc20 = _mentions_erc20(erc_lower)

    if not has_erc20:
        return results

    for _behaviour, assumption, consequence in _WEIRD_ERC20_BEHAVIOURS:
        results.append(EnvironmentAssumption(
            assumption=assumption,
            enforcedInCode=False,
            breakageConsequence=consequence,
        ))

    return results


# ── typed-decision model: which weird-ERC20 behaviours matter here (#3749) ──
#
# The checklist above is emitted whole as soon as ERC-20 is detected, so a
# target that only moves whitelisted tokens through SafeERC20 carries the same
# twelve assumptions as one that trusts `amount` on any token. With the model
# on, one request asks a Noul per behaviour over the value-moving functions and
# the p1 token-compatibility rows. A "no" moves the assumption to
# threat-model.json `jev.suppressedAssumptions` with its probability and
# decision id, so nothing is lost; any other answer keeps it, with the record.


def _value_moving_refs(repo: Path, scope: dict, value_flow: dict | None) -> list:
    from audit_core.phases.p2_threat_modeling import jev_p2

    rows = [r for r in (value_flow or {}).get("tokenCompatibilityMatrix") or []
            if isinstance(r, dict)]
    wanted = {(str(r.get("file") or ""), str(r.get("function") or "")) for r in rows}
    refs = [r for r in jev_p2.source_index(repo, scope) if (r.file, r.name) in wanted]
    if not refs:
        refs = jev_p2.candidate_functions(
            repo, ["safetransferfrom", "transferfrom", "safetransfer", "transfer"], scope=scope)
    return refs[:jev_p2.MAX_FUNCTIONS]


def _jev_weird_erc20(
    assumptions: list[EnvironmentAssumption],
    repo: Path,
    scope: dict,
    value_flow: dict | None,
    output_dir: Path | None,
    suppressed: list[dict],
) -> list[EnvironmentAssumption]:
    """The weird-ERC20 assumptions the token code depends on. Unchanged when off."""
    from audit_core import jev
    from audit_core.jev import Noul

    if not assumptions or not jev.enabled():
        return assumptions
    from audit_core.phases.p2_threat_modeling import jev_p2

    by_text = {a: b for b, a, _c in _WEIRD_ERC20_BEHAVIOURS}
    questions = {
        by_text[a.assumption]: Noul(
            f"Does the token-handling code shown depend on this assumption "
            f"holding: '{a.assumption}'? It does when a token that breaks it "
            f"would break this code; it does not when the code already handles "
            f"such a token or cannot receive one.")
        for a in assumptions if a.assumption in by_text
    }
    if not questions:
        return assumptions
    rows = [r for r in (value_flow or {}).get("tokenCompatibilityMatrix") or []
            if isinstance(r, dict)][:12]
    state = jev_p2.code_state(repo, _value_moving_refs(repo, scope, value_flow),
                              context={"tokenCompatibility": rows})
    r = jev_p2.session(output_dir).ask(
        state, questions, f"{jev_p2.THREAT_MODEL}#environmentAssumptions[weird-erc20]")
    if not r:
        return assumptions
    kept: list[EnvironmentAssumption] = []
    for a in assumptions:
        ans = r.get(by_text.get(a.assumption, ""))
        if ans is None:
            kept.append(a)
            continue
        if jev.noul_state(ans) == "no":
            suppressed.append({"assumption": a.assumption, **ans.record()})
            continue
        a.jev = {**a.jev, "dependsOn": ans.record()}
        kept.append(a)
    return kept


def _run_erc20_verifier(
    repo: Path,
    output_dir: Path,
    fingerprint: dict,
) -> list[EnvironmentAssumption]:
    """Run ``erc20-verifier`` if available and tokens detected."""
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]
    has_erc20 = _mentions_erc20(erc_lower)

    if not has_erc20:
        return results

    if not which("erc20-verifier"):
        _log("erc20-verifier not found, adding default conformance assumptions")
        results.append(EnvironmentAssumption(
            assumption="External ERC-20 tokens conform to the ERC-20 standard",
            enforcedInCode=False,
            breakageConsequence="Non-conformant token breaks transfer/approval logic",
        ))
        return results

    from audit_core.runner import run as _run  # aliased to avoid shadowing

    source_root = _find_source_root(repo)
    sol_files = list(source_root.rglob("*.sol"))
    token_files = [f for f in sol_files if any(
        kw in f.name.lower() for kw in ("token", "erc20")
    )]

    if not token_files:
        return results

    for tf in token_files[:5]:
        result = _run(
            ["erc20-verifier", "--contract", str(tf)],
            cwd=repo,
            timeout=60,
        )
        save_raw(output_dir, f"erc20-verifier-{tf.stem}", result.stdout + result.stderr)
        if "non-conformant" in result.stdout.lower() or "fail" in result.stdout.lower():
            results.append(EnvironmentAssumption(
                assumption=f"Token {tf.name} may not fully conform to ERC-20",
                enforcedInCode=False,
                breakageConsequence="Non-conformant token behaviour causes transfer/approval failures",
            ))

    return results


def _find_source_root(repo: Path) -> Path:
    for d in ("src", "contracts", "solidity", "protocol"):
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _find_rs_source_root(repo: Path) -> Path:
    for d in ("contracts", "crates", "src", "programs"):
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    if any(repo.rglob("*.rs")):
        return repo
    return repo


# Directory components and filename shapes that mark Rust test / bench /
# example code rather than the contract under audit.
_RS_SKIP_DIRS: frozenset[str] = frozenset({
    "target", "tests", "test", "benches", "bench", "examples",
})
_RS_TEST_FILENAMES: frozenset[str] = frozenset({"test.rs", "tests.rs"})


def _collect_rs_source_files(root: Path) -> list[Path]:
    """Collect .rs source files, excluding target/ and test directories.

    The docstring already promised the test exclusion but the body only skipped
    ``target``, so ``test.rs`` / ``tests/`` were read like production code. That
    was enough for ``_find_enforcement`` to satisfy "all token mutation
    functions call require_auth" from a test helper that calls it while the real
    entry point does not — and to report the *test* file as the enforcement
    location. Skip on the path components below *root* so the check does not
    depend on where the repo happens to be checked out. (#2514)
    """
    rs_files: list[Path] = []
    for f in sorted(root.rglob("*.rs")):
        try:
            rel_parts = f.relative_to(root).parts
        except ValueError:
            rel_parts = f.parts
        if any(p.lower() in _RS_SKIP_DIRS for p in rel_parts[:-1]):
            continue
        name = f.name.lower()
        if name in _RS_TEST_FILENAMES or name.endswith(("_test.rs", "_tests.rs")):
            continue
        rs_files.append(f)
    return rs_files


_RS_TEST_MOD_RE = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", re.DOTALL)


def _strip_rs_test_modules(content: str) -> str:
    """Drop a trailing ``#[cfg(test)] mod … { … }`` block from Rust *content*.

    Only the tail is removed, so the line numbers of the production code above
    it stay valid for an enforcement location. Shared by the dependency scan and
    the enforcement reader, which previously only stripped in the former. (#2514)
    """
    return _RS_TEST_MOD_RE.sub("", content)


# ── engagement-scope narrowing ─────────────────────────────────────────────


def _scope_path_filters(scope: dict) -> tuple[set[str], set[str]]:
    """Return the lower-cased ``(inScope, outOfScope)`` path fragments.

    The Phase-0 ``scope.json`` artifact (``ScopeArtefact``) has no ``files``
    key — it carries ``inScope`` / ``outOfScope``, which is what every other
    scope-consuming module reads. Keying the filters on ``files`` meant they
    never fired, so the scans covered every source file under the source root,
    including the ones Phase 0 explicitly put out of scope (a mock oracle then
    lands in threat-model.json as a critical price-feed dependency). ``files``
    stays as a legacy fallback for hand-written scopes; non-string entries are
    dropped rather than crashing the scan. (#2513)
    """
    src = scope or {}

    def _strs(key: str) -> list[str]:
        return [s.lower() for s in (src.get(key) or []) if isinstance(s, str) and s]

    return set(_strs("inScope") or _strs("files")), set(_strs("outOfScope"))


def _keep_in_scope(files: list[Path], scope: dict) -> list[Path]:
    """Narrow *files* to the engagement scope (in-scope kept, out-of-scope dropped)."""
    in_set, out_set = _scope_path_filters(scope)
    if not in_set and not out_set:
        return files
    kept: list[Path] = []
    for f in files:
        path = str(f).lower()
        if in_set and not any(s in path for s in in_set):
            continue
        if any(s in path for s in out_set):
            continue
        kept.append(f)
    return kept


# ── Soroban token behaviour checklist ──────────────────────────────────────

_SOROBAN_TOKEN_BEHAVIOURS: list[tuple[str, str, str]] = [
    (
        "missing-require-auth",
        "All token mutation functions call require_auth on the appropriate Address",
        "Unauthorized transfers or approvals: anyone can move tokens",
    ),
    (
        "ttl-expiry",
        "Token balance ledger entries have sufficient TTL and are extended",
        "Token balances expire and are permanently lost from the ledger",
    ),
    (
        "storage-type-mismatch",
        "Token balances use persistent storage (not temporary or instance)",
        "Temporary storage expiry silently deletes user balances",
    ),
    (
        "panic-in-transfer",
        "Token transfer/approve/burn do not panic on valid inputs",
        "Panic in token path blocks dependent contract operations (DoS)",
    ),
    (
        "overflow-in-math",
        "Token arithmetic uses checked math and handles edge cases",
        "Overflow panic causes transaction revert (DoS) or incorrect accounting",
    ),
    (
        "cross-contract-callback",
        "Cross-contract token callbacks do not re-enter protocol state",
        "Re-entrancy via invoke_contract callback corrupts state",
    ),
    (
        "decimal-mismatch",
        "Token decimals are consistent across all contracts that reference the token",
        "Decimal mismatch causes incorrect value calculations",
    ),
    (
        "admin-mint-burn",
        "Token admin cannot arbitrarily mint or burn user balances",
        "Admin rug-pull via unlimited minting or burning user funds",
    ),
]


def _assumptions_from_soroban_token(fingerprint: dict) -> list[EnvironmentAssumption]:
    """Generate assumptions from Soroban token behaviour checklist."""
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]
    has_token = any("sep-41" in e or "sep41" in e or "token" in e for e in erc_lower)

    # Also check if there are token-related patterns
    unusual = fingerprint.get("unusualPatterns", [])
    has_token = has_token or any("token" in p.lower() for p in unusual)

    if not has_token:
        return results

    for _behaviour, assumption, consequence in _SOROBAN_TOKEN_BEHAVIOURS:
        results.append(EnvironmentAssumption(
            assumption=assumption,
            enforcedInCode=False,
            breakageConsequence=consequence,
        ))

    return results


# ── Soroban-specific assumptions ──────────────────────────────────────────

def _assumptions_from_soroban_fingerprint(
    fingerprint: dict,
) -> list[EnvironmentAssumption]:
    """Assumptions specific to Soroban/Stellar Rust contracts."""
    results: list[EnvironmentAssumption] = []

    # Ledger storage TTL
    storage = fingerprint.get("storagePatterns", {})
    if storage.get("persistent", 0) > 0 or storage.get("temporary", 0) > 0:
        results.append(EnvironmentAssumption(
            assumption="Ledger entry TTLs are extended before expiry for all critical data",
            enforcedInCode=False,
            breakageConsequence="Expired ledger entries permanently lost: state corruption or fund loss",
        ))

    if storage.get("temporary", 0) > 0:
        results.append(EnvironmentAssumption(
            assumption="Temporary storage is only used for data that is safe to lose",
            enforcedInCode=False,
            breakageConsequence="Critical data stored as temporary can vanish causing protocol breakage",
        ))

    if storage.get("instance", 0) > 0:
        results.append(EnvironmentAssumption(
            assumption="Instance storage does not grow unboundedly",
            enforcedInCode=False,
            breakageConsequence="Unbounded instance storage increases contract rent cost indefinitely",
        ))

    # Panic / unwrap
    panic_count = fingerprint.get("panicCount", 0)
    unwrap_count = fingerprint.get("unwrapCount", 0)
    if panic_count + unwrap_count > 0:
        results.append(EnvironmentAssumption(
            assumption=f"All {panic_count + unwrap_count} panic/unwrap sites are unreachable from untrusted input",
            enforcedInCode=False,
            breakageConsequence="Reachable panic in public function causes transaction revert (DoS)",
        ))

    # WASM upgrade
    upgrade = (fingerprint.get("upgradeModel") or "").lower()
    if "wasm" in upgrade or "update_current_contract_wasm" in upgrade:
        results.append(EnvironmentAssumption(
            assumption="WASM upgrade is auth-gated and cannot be called by unauthorized addresses",
            enforcedInCode=False,
            breakageConsequence="Unauthorized contract replacement: complete takeover",
        ))
        results.append(EnvironmentAssumption(
            assumption="Storage layout is compatible across WASM upgrades",
            enforcedInCode=False,
            breakageConsequence="DataKey enum changes cause storage read failures post-upgrade",
        ))

    # Soroban resource limits
    results.append(EnvironmentAssumption(
        assumption="Contract operations fit within Soroban CPU and memory instruction budgets",
        enforcedInCode=False,
        breakageConsequence="Transaction exceeds resource limits and is rejected by validators",
    ))

    # Cross-contract invocations
    unusual = fingerprint.get("unusualPatterns", [])
    if any("invoke_contract" in p.lower() for p in unusual):
        results.append(EnvironmentAssumption(
            assumption="Cross-contract invoke targets are trusted and return expected values",
            enforcedInCode=False,
            breakageConsequence="Malicious callee returns crafted data corrupting caller state",
        ))

    return results


# ── Soroban external state dependency scanning ─────────────────────────────

_RS_DEPENDENCY_PATTERNS: list[tuple[re.Pattern[str], str, str, bool, str]] = [
    # (pattern, dep_type, description, in_tx_manipulable, risk_note)
    (
        re.compile(r"token::Client"),
        "token-client",
        "Token client instantiation: cross-contract token operation",
        True,
        "cross-contract token call: callee can be attacker-controlled if address is user-supplied",
    ),
    (
        re.compile(r"token::StellarAssetClient"),
        "stellar-asset-client",
        "Stellar asset client: native asset operations",
        True,
        "Stellar asset interaction: ensure mint/burn/clawback admin trust is verified",
    ),
    (
        re.compile(r"env\.invoke_contract"),
        "cross-contract-invoke",
        "Raw cross-contract invocation",
        True,
        "raw invoke: return value must be validated, callee address must be trusted",
    ),
    (
        # `token::Client::new(&env, &addr)` — the canonical Soroban idiom — also
        # matched this generic probe, and because the dedup key is
        # (file, function, dep_type) the one call site was emitted twice with
        # contradictory fields (`token-client`/manipulable/critical *and*
        # `client-instantiation`/not-manipulable/high). The lookbehind keeps
        # this probe for genuinely generic clients. (#2546)
        re.compile(r"(?<!token::)\bClient::new\b"),
        "client-instantiation",
        "Contract client instantiation",
        False,
        "client from address: verify address source is trusted (not user-supplied)",
    ),
    (
        re.compile(r"env\.storage\(\)\.persistent\(\)\.get"),
        "persistent-storage-read",
        "Persistent ledger storage read",
        False,
        "persistent storage: may return None if TTL expired",
    ),
    (
        re.compile(r"env\.storage\(\)\.temporary\(\)\.get"),
        "temporary-storage-read",
        "Temporary ledger storage read",
        False,
        "temporary storage: expected to expire, must handle None/missing case",
    ),
    (
        re.compile(r"env\.ledger\(\)\.timestamp\(\)"),
        "ledger-timestamp",
        "Ledger timestamp dependency",
        False,
        "ledger timestamp: validator-controlled, ±5s accuracy, do not use for fine-grained timing",
    ),
    (
        re.compile(r"env\.ledger\(\)\.sequence\(\)"),
        "ledger-sequence",
        "Ledger sequence number dependency",
        False,
        "ledger sequence: block-based ordering, not guaranteed to be monotonic intervals",
    ),
]

_RS_VALIDATION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\brequire_auth\b"),
    re.compile(r"\bpanic!\b"),
    re.compile(r"\bassert!"),
    re.compile(r"\bif\b.*\bis_none\(\)"),
    # NOTE: the `?` operator and `.unwrap_or` are deliberately NOT here. Both are
    # ubiquitous Rust idioms (`foo()?;` sits within ±10 lines of almost every
    # call; `.unwrap_or` supplies a default and swallows the error rather than
    # checking it) — treating them as "validation" collapsed nearly every
    # Soroban call site to `low` risk. Validation must be an actual trust/return
    # check, not error propagation. See #965.
]


def _extract_rs_function_name(lines: list[str], line_idx: int) -> str:
    """Walk backwards from *line_idx* to find the enclosing Rust ``fn`` declaration."""
    for i in range(line_idx, -1, -1):
        m = re.match(r"\s*(?:pub\s+)?fn\s+(\w+)", lines[i])
        if m:
            return m.group(1)
    return "<unknown>"


def _has_rs_validation(lines: list[str], line_idx: int) -> bool:
    """Check whether any validation pattern appears near the call site (±10 lines)."""
    start = max(0, line_idx - 10)
    end = min(len(lines), line_idx + 11)
    window = "\n".join(lines[start:end])
    return any(p.search(window) for p in _RS_VALIDATION_PATTERNS)


def _scan_soroban_external_state_dependencies(
    repo: Path,
    scope: dict,
) -> list[ExternalStateDependency]:
    """Scan Rust sources for external state dependencies in Soroban contracts."""
    source_root = _find_rs_source_root(repo)
    rs_files = _keep_in_scope(_collect_rs_source_files(source_root), scope)

    results: list[ExternalStateDependency] = []
    seen: set[tuple[str, str, str]] = set()

    for rs_file in rs_files:
        try:
            content = rs_file.read_text(errors="replace")
        except OSError:
            continue

        # Strip test modules
        content = _strip_rs_test_modules(content)

        rel = str(rs_file.relative_to(repo))
        lines = content.splitlines()

        for line_idx, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue

            for pattern, dep_type, _desc, manipulable, risk_note in _RS_DEPENDENCY_PATTERNS:
                if not pattern.search(line):
                    continue

                func_name = _extract_rs_function_name(lines, line_idx)
                call_str = stripped.strip()
                if len(call_str) > 80:
                    call_str = call_str[:77] + "..."

                key = (rel, func_name, dep_type)
                if key in seen:
                    continue
                seen.add(key)

                validated = _has_rs_validation(lines, line_idx)
                risk = "low" if validated else ("critical" if manipulable else "high")

                note_parts: list[str] = [risk_note]
                if validated:
                    note_parts.append("validation pattern found near call site")
                elif manipulable:
                    note_parts.append("no validation detected")

                results.append(ExternalStateDependency(
                    file=rel,
                    function=func_name,
                    externalCall=call_str,
                    dependencyType=dep_type,
                    inTxManipulable=manipulable,
                    validationFound=validated,
                    risk=risk,
                    note=". ".join(p for p in note_parts if p),
                ))

    return results


# ── assumption-extraction heuristics ───────────────────────────────────────

def _assumptions_from_fingerprint(fingerprint: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]

    # Token behaviour assumptions
    if _mentions_erc20(erc_lower):
        results.append(EnvironmentAssumption(
            assumption="ERC-20 tokens have standard transfer behaviour (no fee-on-transfer, no rebasing)",
            enforcedInCode=False,
            breakageConsequence="Accounting mismatch: actual balance differs from expected",
        ))

    if any("777" in e or "1363" in e for e in erc_lower):
        results.append(EnvironmentAssumption(
            assumption="Token callbacks (ERC-777/1363) do not re-enter protocol state",
            enforcedInCode=False,
            breakageConsequence="Reentrancy: state corruption before settlement",
        ))

    if any("4626" in e for e in erc_lower):
        results.append(EnvironmentAssumption(
            assumption="ERC-4626 share price is resistant to donation/inflation attacks",
            enforcedInCode=False,
            breakageConsequence="First-depositor attack or share price manipulation",
        ))

    # Compiler/optimiser assumptions
    compiler = fingerprint.get("compiler", {})
    # `optimizer: null` is "not measured"; it supports no assumption either way.
    if (compiler.get("optimizer") or {}).get("enabled"):
        results.append(EnvironmentAssumption(
            assumption="Compiler optimiser does not remove safety-critical checks",
            enforcedInCode=False,
            breakageConsequence="Optimised-out checks lead to bypasses",
        ))

    if compiler.get("viaIR") or fingerprint.get("viaIR"):
        results.append(EnvironmentAssumption(
            assumption="via-IR pipeline produces equivalent code to legacy pipeline",
            enforcedInCode=False,
            breakageConsequence="IR codegen bugs introduce subtle differences",
        ))

    # Upgrade assumptions
    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    if upgrade_model and upgrade_model != "none":
        results.append(EnvironmentAssumption(
            assumption="Storage layout is compatible across upgrade",
            enforcedInCode=False,
            breakageConsequence="Storage collision corrupts state",
        ))
        results.append(EnvironmentAssumption(
            assumption="Initialiser cannot be re-called after upgrade",
            enforcedInCode=False,
            breakageConsequence="State re-initialisation resets critical variables",
        ))

    # Assembly
    if fingerprint.get("assemblyUsed"):
        results.append(EnvironmentAssumption(
            assumption="Inline assembly operates within expected memory/stack bounds",
            enforcedInCode=False,
            breakageConsequence="Memory corruption or incorrect return data",
        ))

    return results


def _assumptions_from_attack_surface(attack_surface: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    # Timing dependencies
    for td in attack_surface.get("timingDeps", []):
        pattern = td.get("pattern", "")
        if "block.timestamp" in pattern.lower() or "timestamp" in pattern.lower():
            results.append(EnvironmentAssumption(
                assumption="block.timestamp is accurate within acceptable bounds",
                enforcedInCode=False,
                breakageConsequence="Timestamp manipulation opens deadline/expiry exploits",
            ))
        if "block.number" in pattern.lower():
            results.append(EnvironmentAssumption(
                assumption="Block production rate is stable and predictable",
                enforcedInCode=False,
                breakageConsequence="Block-time-dependent logic misbehaves on chains with variable block times",
            ))

    # Encoding risks
    for er in attack_surface.get("encodingRisks", []):
        pattern = er.get("pattern", "")
        if "abi.decode" in pattern.lower() or "abi.encode" in pattern.lower():
            results.append(EnvironmentAssumption(
                assumption="ABI-encoded calldata matches expected schema",
                enforcedInCode=False,
                breakageConsequence="Malformed calldata passes validation and corrupts state",
            ))

    # Dependencies
    for dep in attack_surface.get("dependencies", []):
        dep_name = dep.get("name", "")
        if dep_name:
            results.append(EnvironmentAssumption(
                assumption=f"External dependency '{dep_name}' behaves as expected and remains available",
                enforcedInCode=False,
                breakageConsequence="Dependency failure cascades into protocol failure",
            ))

    # Async boundaries
    for ab in attack_surface.get("asyncBoundaries", []):
        pattern = ab.get("pattern", "")
        if pattern:
            results.append(EnvironmentAssumption(
                assumption=f"Async boundary '{pattern}' settles in the expected order",
                enforcedInCode=False,
                breakageConsequence="Out-of-order settlement leads to state inconsistency",
            ))

    return results


def _assumptions_from_value_flow(value_flow: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    token = value_flow.get("tokenSurface", {})
    if token.get("feeOnTransfer"):
        results.append(EnvironmentAssumption(
            assumption="Fee-on-transfer tokens are handled: actual received ≠ amount sent",
            enforcedInCode=False,
            breakageConsequence="Balance discrepancy leads to insolvency or stuck funds",
        ))

    if token.get("rebasing"):
        results.append(EnvironmentAssumption(
            assumption="Rebasing token balance changes between transactions are accounted for",
            enforcedInCode=False,
            breakageConsequence="Phantom gains or losses in protocol accounting",
        ))

    if token.get("nativeEth"):
        results.append(EnvironmentAssumption(
            assumption="Native ETH handling accounts for selfdestruct/force-send edge cases",
            enforcedInCode=False,
            breakageConsequence="Unexpected ETH balance breaks accounting invariants",
        ))

    mev = value_flow.get("mevExposure", {})
    if mev.get("sequencerRisk"):
        results.append(EnvironmentAssumption(
            assumption="L2 sequencer is available and operating honestly",
            enforcedInCode=False,
            breakageConsequence="Sequencer downtime or reordering breaks time-sensitive operations",
        ))

    slippage = mev.get("slippageProtection", "")
    if slippage:
        results.append(EnvironmentAssumption(
            assumption=f"Slippage protection ({slippage}) is sufficient against MEV",
            enforcedInCode=False,
            breakageConsequence="Sandwich attacks extract value from swaps",
        ))

    return results


def _assumptions_from_actors(actors: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        trust = (actor.get("trustLevel") or "").lower()
        powers = actor.get("powers", [])

        if trust in ("trusted", "admin") and powers:
            results.append(EnvironmentAssumption(
                assumption=f"Privileged actor '{name}' acts honestly and does not abuse powers: {', '.join(powers[:5])}",
                enforcedInCode=False,
                breakageConsequence=f"Malicious {name} can abuse {', '.join(powers[:3])}",
            ))

    auth_model = actors.get("authModel", "")
    if "signature" in auth_model.lower() or "permit" in auth_model.lower():
        results.append(EnvironmentAssumption(
            assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
            enforcedInCode=False,
            breakageConsequence="Signature replay across chains or past expiry",
        ))

    return results


def _assumptions_from_scope(scope: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    chains = scope.get("chains", [])
    if len(chains) > 1:
        results.append(EnvironmentAssumption(
            assumption="Cross-chain message delivery is reliable and ordered",
            enforcedInCode=False,
            breakageConsequence="Out-of-order or dropped messages corrupt cross-chain state",
        ))

    for chain in chains:
        chain_name = chain.get("name", chain.get("chainId", ""))
        if chain_name:
            results.append(EnvironmentAssumption(
                assumption=f"Chain '{chain_name}' EVM behaviour matches Ethereum mainnet",
                enforcedInCode=False,
                breakageConsequence="Chain-specific quirks (gas, precompiles, opcodes) cause unexpected behaviour",
            ))

    return results


def _assumptions_from_chain_checks(
    fingerprint: dict, environment: dict | None = None,
) -> list[EnvironmentAssumption]:
    """Generate assumptions from Phase 1 chainChecks and transient storage signals.

    ``chainChecks`` is a field of ``environment.json`` (the Environment model),
    not ``fingerprint.json`` — reading it off the fingerprint left this whole
    body dead. Fall back to the fingerprint for older artifacts. (#913)
    """
    results: list[EnvironmentAssumption] = []

    cc = (environment or {}).get("chainChecks") or fingerprint.get("chainChecks", {})
    if cc:
        if cc.get("push0Risk"):
            results.append(EnvironmentAssumption(
                assumption="Target chain supports PUSH0 opcode (EIP-3855)",
                enforcedInCode=False,
                breakageConsequence="Deployment fails or runtime revert on chains without PUSH0 support",
            ))
        # ``.get(k, [])`` only defaults when the key is *absent*; an explicit
        # ``gasModelRisks: null`` / ``targetChains: null`` returns None and
        # would crash the iteration / len(). Coerce to a list. (#1825)
        for risk in (cc.get("gasModelRisks") or []):
            results.append(EnvironmentAssumption(
                assumption=f"Gas model assumption: {risk}",
                enforcedInCode=False,
                breakageConsequence="Gas-dependent logic misbehaves on chains with different gas pricing",
            ))
        if len(cc.get("targetChains") or []) > 1:
            results.append(EnvironmentAssumption(
                assumption="All target chains have identical EVM opcode behaviour",
                enforcedInCode=False,
                breakageConsequence="Chain-specific opcode differences cause unexpected behaviour",
            ))

    # Transient storage (EIP-1153)
    unusual = fingerprint.get("unusualPatterns", [])
    if any("tload" in p.lower() or "tstore" in p.lower() or "transient" in p.lower()
           for p in unusual):
        results.append(EnvironmentAssumption(
            assumption="Transient storage (EIP-1153) clears at transaction end and is not shared across calls",
            enforcedInCode=False,
            breakageConsequence="Transient state persists within sub-calls enabling cross-function reentrancy via transient slots",
        ))
        # EIP-1153 the other way round: a frame's TSTORE writes ARE rolled back
        # when that frame reverts, so "stale transient data observable by the
        # caller after a reverted sub-call" cannot happen on a compliant EVM and
        # the p4 lane it drove always closed as a non-finding. The real hazard is
        # the discard itself — a lock or cache set in a frame that later reverts
        # is silently released. (#2515)
        results.append(EnvironmentAssumption(
            assumption="Transient storage writes are reverted with the frame that made them",
            enforcedInCode=False,
            breakageConsequence=(
                "A transient reentrancy lock or cached value set in a frame that "
                "later reverts is silently discarded; a caller try/catching a "
                "sub-call cannot observe transient state the callee wrote"
            ),
        ))

    # CREATE2 / metamorphic
    if any("create2" in p.lower() or "metamorphic" in p.lower() for p in unusual):
        results.append(EnvironmentAssumption(
            assumption="Code at CREATE2-deployed address is immutable after deployment",
            enforcedInCode=False,
            breakageConsequence="SELFDESTRUCT + CREATE2 redeployment replaces contract code at trusted address",
        ))

    return results


# ── external state dependency scanning ─────────────────────────────────────

_EXT_CALL_RE = re.compile(r"(\b\w+)\.(\w+)\s*\(")
# Interface-cast external read: IOracle(feed).latestRoundData() /
# IERC20(token).balanceOf(x) — the `)` before the dot means _EXT_CALL_RE can't
# see it, yet this is the most common oracle/token read form. (#981)
_EXT_CALL_CAST_RE = re.compile(r"\b(\w+)\s*\(\s*[^()]*\)\s*\.\s*(\w+)\s*\(")

_DEPENDENCY_METHODS: dict[str, str] = {
    # price-feed
    "latestAnswer": "price-feed",
    "latestRoundData": "price-feed",
    "getPrice": "price-feed",
    "latestPrice": "price-feed",
    "getRoundData": "price-feed",
    # reserve-query
    "getReserves": "reserve-query",
    "slot0": "reserve-query",
    "observe": "reserve-query",
    "getAmountOut": "reserve-query",
    "getAmountsOut": "reserve-query",
    # vault-state
    "totalAssets": "vault-state",
    "convertToAssets": "vault-state",
    "convertToShares": "vault-state",
    "pricePerShare": "vault-state",
    "exchangeRate": "vault-state",
    "exchangeRateCurrent": "vault-state",
    "exchangeRateStored": "vault-state",
    # balance-check
    "balanceOf": "balance-check",
    # registry-lookup
    "getAddress": "registry-lookup",
    "getPool": "registry-lookup",
    "getVault": "registry-lookup",
}

_IN_TX_MANIPULABLE: frozenset[str] = frozenset({
    "latestAnswer", "latestRoundData", "getPrice", "latestPrice",
    "getRoundData",
    "getReserves", "slot0", "observe", "getAmountOut", "getAmountsOut",
    "totalAssets", "convertToAssets", "convertToShares",
    "pricePerShare", "exchangeRate", "exchangeRateCurrent",
    "exchangeRateStored",
    "balanceOf",
})

_HIGH_RISK_METHODS: frozenset[str] = frozenset({
    "latestAnswer", "latestRoundData", "getPrice", "latestPrice",
    "getRoundData",
    "getReserves", "slot0",
})

_VALIDATION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bupdatedAt\b"),
    re.compile(r"\broundId\b"),
    re.compile(r"\bansweredInRound\b"),
    re.compile(r"\bstale\b", re.IGNORECASE),
    re.compile(r"\btwap\b", re.IGNORECASE),
    re.compile(r"\bobserve\b"),
    re.compile(r"\bheartbeat\b", re.IGNORECASE),
    re.compile(r"\bmaxDelay\b"),
    re.compile(r"\bmaxAge\b"),
    re.compile(r"\brequire\s*\(\s*block\.timestamp\b"),
]

_RISK_NOTES: dict[str, str] = {
    "price-feed": "spot price: flash-loan manipulable if single source, no staleness check",
    "reserve-query": "pool reserves: sandwichable, should not be used for pricing",
    "vault-state": "vault share price: donation-attackable, needs time-weighted protection",
    "balance-check": "raw balance: force-send ETH / airdrop can inflate, avoid for accounting invariants",
    "registry-lookup": "registry address: governance-mutable, verify returned address is a contract",
}


# Multi-block protection: guards that defeat cross-block / single-block
# manipulation (time-weighted reads, staleness bounds, commit-reveal, delays).
_MULTIBLOCK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\btwap\b", re.IGNORECASE),
    re.compile(r"\bobserve\b"),
    re.compile(r"\bconsult\b"),
    re.compile(r"\bsecondsAgo\b"),
    re.compile(r"\bupdatedAt\b"),
    re.compile(r"\bheartbeat\b", re.IGNORECASE),
    re.compile(r"\bmaxAge\b|\bmaxDelay\b|\bstalePeriod\b", re.IGNORECASE),
    re.compile(r"\bcommit\w*\b.*\breveal\w*\b", re.IGNORECASE | re.DOTALL),
    # NOTE: a bare ``block.number`` read is deliberately NOT a protection
    # pattern. Merely reading the block height near a spot oracle read does not
    # defend against flash-loan / single-block manipulation, yet its presence
    # flipped ``_classify_temporal`` to "validated" and suppressed the
    # multi-block remediation note while ``risk`` stayed "critical" — a
    # self-contradictory record. Real multi-block guards (TWAP / observe /
    # staleness bound / commit-reveal) remain above. (#1825)
]


def _has_multiblock_protection(lines: list[str], line_idx: int) -> bool:
    """Whether a multi-block / staleness guard appears near the call site."""
    start = max(0, line_idx - 15)
    end = min(len(lines), line_idx + 16)
    window = "\n".join(lines[start:end])
    return any(p.search(window) for p in _MULTIBLOCK_PATTERNS)


def _classify_temporal(
    method: str, validated: bool, multiblock: bool,
) -> str:
    """Classify the temporal manipulation window of an external read."""
    if validated or multiblock:
        return "validated"
    if method in _IN_TX_MANIPULABLE:
        return "in-tx"
    return "cross-block"


def _extract_function_name(lines: list[str], line_idx: int) -> str:
    """Walk backwards from *line_idx* to find the enclosing ``function`` declaration.

    Capture the *name* only. Requiring the parameter list ``(...)`` on the same
    line as ``function`` (the old ``\\w+\\s*\\([^)]*\\)`` form) never matched a
    multi-line signature, so the walk fell back to an earlier single-line
    function or ``<unknown>`` — and because the name is part of the dedup key,
    two multi-line functions that both fell back to the same name collided and
    the second dependency was silently dropped. Matching just ``function\\s+
    (\\w+)`` mirrors the Rust extractor and ``cross_chain_code_scan``. (#1825)
    """
    for i in range(line_idx, -1, -1):
        m = re.match(r"\s*function\s+(\w+)", lines[i])
        if m:
            return m.group(1)
    return "<unknown>"


def _has_validation(lines: list[str], line_idx: int) -> bool:
    """Check whether any validation pattern appears near the call site (±15 lines)."""
    start = max(0, line_idx - 15)
    end = min(len(lines), line_idx + 16)
    window = "\n".join(lines[start:end])
    return any(p.search(window) for p in _VALIDATION_PATTERNS)


def _classify_risk(method: str, validated: bool) -> str:
    if validated:
        return "low"
    if method in _HIGH_RISK_METHODS:
        return "critical"
    return "high"


_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _blank_block_comments(content: str) -> str:
    """Blank out ``/* … */`` block comments while preserving line count.

    Each comment span is replaced by spaces with its newlines kept, so line
    indices stay aligned for the backward function-name walk and the
    validation-window lookups, while any code-like text *inside* a block
    comment (e.g. a commented-out ``oracle.latestAnswer()``) no longer produces
    a spurious dependency. This also lets the per-line scan drop its old
    ``startswith("*")`` skip, which was blind to real ``*``-led continuation
    lines (e.g. a multiplication split across lines) and dropped real calls.
    (#1825)

    Accepted limitation (matches ``fork_delta``'s regex-based comment handling):
    the ``/\\* … *\\/`` match is not string-/line-comment-aware, so a literal
    ``/*`` appearing inside a string literal or after a ``//`` — with a later
    ``*/`` — can blank a real read that lies between them. This is a rare,
    pathological source shape; the phase degrades to a missed dependency (a
    false negative), never a crash.
    """
    def _blank(m: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in m.group(0))

    return _BLOCK_COMMENT_RE.sub(_blank, content)


def _scan_external_state_dependencies(
    repo: Path,
    scope: dict,
) -> list[ExternalStateDependency]:
    """Scan Solidity sources for external view/pure calls that match dependency patterns."""
    source_root = _find_source_root(repo)
    sol_files = _keep_in_scope(sorted(source_root.rglob("*.sol")), scope)

    results: list[ExternalStateDependency] = []
    seen: set[tuple[str, str, str]] = set()

    for sol_file in sol_files:
        try:
            content = sol_file.read_text(errors="replace")
        except OSError:
            continue

        # Blank /* … */ block comments (multi-line included) before scanning so
        # commented-out calls inside them don't produce false positives.
        content = _blank_block_comments(content)

        rel = str(sol_file.relative_to(repo))
        lines = content.splitlines()

        for line_idx, line in enumerate(lines):
            # Skip single-line comments. Block comments are already blanked
            # above, so a line that merely begins with ``*`` is real code (e.g.
            # a multiplication continuation) and must not be dropped.
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue

            matches = [
                *_EXT_CALL_RE.finditer(line),
                *_EXT_CALL_CAST_RE.finditer(line),
            ]
            for m in matches:
                receiver = m.group(1)
                method = m.group(2)

                dep_type = _DEPENDENCY_METHODS.get(method)
                if dep_type is None:
                    continue

                # Skip self-calls (this, super, internal type names starting lowercase)
                if receiver in ("this", "super"):
                    continue

                func_name = _extract_function_name(lines, line_idx)
                call_str = f"{receiver}.{method}()"

                key = (rel, func_name, call_str)
                if key in seen:
                    continue
                seen.add(key)

                validated = _has_validation(lines, line_idx)
                manipulable = method in _IN_TX_MANIPULABLE
                multiblock = _has_multiblock_protection(lines, line_idx)
                temporal = _classify_temporal(method, validated, multiblock)
                risk = _classify_risk(method, validated)

                note_parts: list[str] = [_RISK_NOTES.get(dep_type, "")]
                if validated:
                    note_parts.append("validation pattern found near call site")
                if not validated and manipulable:
                    note_parts.append("no validation detected")
                if temporal == "cross-block" and not multiblock:
                    note_parts.append(
                        "cross-block manipulable: add multi-block protection "
                        "(TWAP / commit-reveal / staleness bound)"
                    )

                results.append(ExternalStateDependency(
                    file=rel,
                    function=func_name,
                    externalCall=call_str,
                    dependencyType=dep_type,
                    inTxManipulable=manipulable,
                    validationFound=validated,
                    temporalWindow=temporal,
                    multiBlockProtected=multiblock,
                    risk=risk,
                    note=". ".join(p for p in note_parts if p),
                ))

    return results


# ── typed-decision model: classify each read from its body (#3746) ─────────
#
# The labels above come from a ±15-line window: a bare ``block.number`` nearby
# once flipped a read to validated (#1825). With the model on, each read site
# is asked four questions in one request over the reading function's body and
# its contract skeleton. A label replaces the regex label only when its answer
# clears the bar, a Noul "validated" replaces ``validationFound`` only when it
# reads yes or no, and the regex values stay beside them as heuristicValue.
# The note text is the regex's and is left alone: it explains the regex value.

_READ_TYPES: tuple[str, ...] = tuple(sorted(set(_DEPENDENCY_METHODS.values())))
_TEMPORAL_WINDOWS: dict[str, str] = {
    "in-tx": "manipulable within one transaction (spot value, flash-loanable)",
    "cross-block": "needs multi-block protection (TWAP, commit-reveal, staleness bound)",
    "validated": "a multi-block or staleness guard protects this read",
}
_READ_RISK_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")


def _read_questions(dep: ExternalStateDependency) -> dict:
    from audit_core.jev import Choice, Noul, Score

    call = dep.externalCall
    return {
        "dependencyType": Choice.of(
            f"What kind of external state does {call} in {dep.function} read?",
            _READ_TYPES),
        "temporalWindow": Choice.of(
            f"Over what window can an attacker manipulate the value {call} "
            f"returns, as {dep.function} uses it?", _TEMPORAL_WINDOWS),
        "validated": Noul(
            f"Is the value {call} returns validated before {dep.function} uses "
            f"it (staleness, round completeness, bounds or deviation checked "
            f"on THIS value, not an unrelated check nearby)?"),
        "risk": Score(
            f"How much can manipulating the value {call} returns move funds "
            f"through {dep.function}?", _READ_RISK_LEVELS),
    }


def _jev_external_reads(
    deps: list[ExternalStateDependency], repo: Path, output_dir: Path | None,
) -> None:
    """Ask the four questions per read site. In place; nothing with the model off."""
    from audit_core import jev

    if not deps or not jev.enabled():
        return
    from audit_core.jev_state import function_state
    from audit_core.phases.p2_threat_modeling import jev_p2

    requests = []
    asked: list[ExternalStateDependency] = []
    for dep in deps:
        if not dep.function or dep.function == "<unknown>":
            continue
        state = function_state(repo, dep.file, dep.function, context={
            "externalCall": dep.externalCall, "regexDependencyType": dep.dependencyType})
        if "skippedReason" in state:
            continue
        requests.append((state, _read_questions(dep),
                         f"{jev_p2.THREAT_MODEL}#externalStateDependencies"
                         f"[{dep.file}:{dep.function}:{dep.externalCall}]"))
        asked.append(dep)
    results = jev_p2.session(output_dir).ask_many(requests)
    for dep, r in zip(asked, results, strict=True):
        if r:
            _apply_read_answers(dep, r)


def _apply_read_answers(dep: ExternalStateDependency, result) -> None:
    from audit_core import jev
    from audit_core.phases.p2_threat_modeling import jev_p2

    rec: dict = {}
    a = result.get("dependencyType")
    if a is not None:
        label = jev.choice_label(a)
        rec["dependencyType"] = a.record(heuristicValue=dep.dependencyType)
        if label in _READ_TYPES:
            dep.dependencyType = label
    a = result.get("temporalWindow")
    if a is not None:
        label = jev.choice_label(a)
        rec["temporalWindow"] = a.record(heuristicValue=dep.temporalWindow)
        if label in _TEMPORAL_WINDOWS:
            dep.temporalWindow = label
    a = result.get("validated")
    if a is not None:
        st = jev.noul_state(a)
        rec["validationFound"] = a.record(heuristicValue=dep.validationFound, state=st)
        if st != "unknown":
            dep.validationFound = st == "yes"
    a = result.get("risk")
    if a is not None:
        label = jev_p2.score_label(a, _READ_RISK_LEVELS)
        rec["risk"] = a.record(heuristicValue=dep.risk)
        if label:
            dep.risk = label
    dep.jev = rec


def _dedup_assumptions(
    assumptions: list[EnvironmentAssumption],
) -> list[EnvironmentAssumption]:
    seen: set[str] = set()
    result: list[EnvironmentAssumption] = []
    for a in assumptions:
        if a.assumption not in seen:
            seen.add(a.assumption)
            result.append(a)
    return result


# ── in-code enforcement detection ──────────────────────────────────────────
#
# Procedure 2.1.3 requires each assumption to be resolved to enforced/unenforced
# *with a location*. Generators default every assumption to ``enforcedInCode =
# False``; this pass looks for a real guard in the scanned source that enforces a
# specific assumption and, only when one is found, flips it to ``True`` and
# records ``enforcementLocation``. It is deliberately conservative: an assumption
# is marked enforced only when a distinctive *anchor* (the operation the
# assumption is about) sits within a small line window of a matching *guard* (the
# check that enforces it) in the same file. Anything unmatched stays unenforced —
# we never fabricate enforcement. (#978)

_ENFORCEMENT_WINDOW = 12

# (assumption-text trigger substrings, anchor regex, guard regex)
_ENFORCEMENT_PROBES: list[tuple[tuple[str, ...], re.Pattern[str], re.Pattern[str]]] = [
    # Soroban: token mutation functions gated by require_auth.
    (
        ("call require_auth",),
        re.compile(
            r"\bfn\s+(?:transfer|transfer_from|mint|burn|burn_from|"
            r"approve|clawback|set_admin)\b"
        ),
        re.compile(r"require_auth"),
    ),
    # Soroban: WASM upgrade guarded by an auth check.
    (
        ("wasm upgrade is auth-gated", "unauthorized contract replacement"),
        re.compile(r"update_current_contract_wasm"),
        re.compile(r"require_auth"),
    ),
    # EVM: signature replay protection. Only a NONCE actually prevents replay —
    # a deadline merely bounds the window, so a deadline-but-no-nonce signature
    # is still replayable until expiry. Gating on `deadline` flipped exactly that
    # bug to "enforced", masking the replay hazard the assumption exists to catch.
    #
    # A nonce also only stops replay when it is CONSUMED: the bare `nonces`
    # identifier is satisfied by a declared-but-never-incremented
    # `mapping(address => uint256) public nonces;` sitting near an `ecrecover`,
    # which flipped a fully replayable signature to "enforced". Require a
    # mutation of the counter. (#2491)
    (
        ("signatures include domain separator",),
        re.compile(r"\becrecover\b|_hashTypedDataV4|\bpermit\b", re.IGNORECASE),
        re.compile(
            r"_useNonce\s*\(|\+\+\s*_?nonces?\b|"
            r"\b_?nonces?\b\s*(?:\[[^\]]*\])?\s*(?:\+\+|\+=)|"
            r"\b_?nonces?\b\s*(?:\[[^\]]*\])?\s*=\s*[^;]*\+\s*1"
        ),
    ),
    # EVM: initialiser cannot be re-called after upgrade. Enforcement is the
    # `initializer` / `reinitializer` modifier on the signature, a constructor
    # `_disableInitializers()`, or an explicit re-entry check on a hand-rolled
    # flag. The bare `\binitiali[sz]ed\b` matched an unused `bool public
    # initialized;` declaration and reported a genuinely re-callable initialiser
    # as enforced — the exact bug the assumption exists to catch. (#2491)
    (
        ("initialiser cannot be re-called", "initializer cannot be re-called"),
        re.compile(r"\bfunction\s+initiali[sz]e\b", re.IGNORECASE),
        re.compile(
            r"\)[^;{]*\b(?:re)?initiali[sz]er\b|_disableInitiali[sz]ers|"
            r"require\s*\(\s*!\s*_?initiali[sz]ed\b|"
            r"if\s*\(\s*_?initiali[sz]ed\s*\)",
            re.IGNORECASE,
        ),
    ),
    # EVM: fee-on-transfer handled via a measured balance delta.
    (
        ("fee-on-transfer tokens are handled",),
        re.compile(r"\.transferFrom\b|safeTransferFrom\b"),
        # Enforcement here is a MEASURED balance delta. The bare `received`
        # substring matched incidental prose ("// amount received") and flipped a
        # genuinely-vulnerable deposit that trusts `amount` to "enforced";
        # `amountReceived` (a real delta variable) stays.
        re.compile(
            r"balanceOf\s*\(\s*address\(this\)\)|balanceAfter|"
            r"balanceBefore|amountReceived"
        ),
    ),
]


def _collect_enforcement_sources(
    repo: Path, scope: dict, *, is_soroban: bool,
) -> list[tuple[str, list[str]]]:
    """Read the in-scope source files once as ``(relative_path, lines)`` pairs."""
    if is_soroban:
        candidates = _collect_rs_source_files(_find_rs_source_root(repo))
    else:
        candidates = sorted(_find_source_root(repo).rglob("*.sol"))

    sources: list[tuple[str, list[str]]] = []
    for f in _keep_in_scope(candidates, scope):
        try:
            content = f.read_text(errors="replace")
        except OSError:
            continue
        if is_soroban:
            # Enforcement must come from production code — a `#[cfg(test)]` mod
            # that calls require_auth does not gate the real entry point. (#2514)
            content = _strip_rs_test_modules(content)
        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            rel = str(f)
        sources.append((rel, content.splitlines()))
    return sources


def _find_enforcement(
    anchor_re: re.Pattern[str],
    guard_re: re.Pattern[str],
    sources: list[tuple[str, list[str]]],
) -> str | None:
    """Return ``file:line`` of the first anchor with a guard in its window, else None."""
    for rel, lines in sources:
        for idx, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            if not anchor_re.search(line):
                continue
            start = max(0, idx - _ENFORCEMENT_WINDOW)
            end = min(len(lines), idx + _ENFORCEMENT_WINDOW + 1)
            window = "\n".join(lines[start:end])
            if guard_re.search(window):
                return f"{rel}:{idx + 1}"
    return None


def _detect_enforcement(
    assumptions: list[EnvironmentAssumption],
    repo: Path,
    scope: dict,
    *,
    is_soroban: bool,
) -> None:
    """Flip assumptions to enforced in place when a matching in-code guard is found."""
    if not assumptions:
        return
    sources = _collect_enforcement_sources(repo, scope, is_soroban=is_soroban)
    if not sources:
        return
    for a in assumptions:
        if a.enforcedInCode:
            continue
        subject = a.assumption.lower()
        for triggers, anchor_re, guard_re in _ENFORCEMENT_PROBES:
            if not any(t in subject for t in triggers):
                continue
            loc = _find_enforcement(anchor_re, guard_re, sources)
            if loc:
                a.enforcedInCode = True
                a.enforcementLocation = loc
                break


# ── typed-decision model: is the assumption enforced, and where? (#3744) ────
#
# The five probes above cover five assumptions, and everything else defaulted
# to ``enforcedInCode=False``, which reads as "unenforced" when it means
# "unmeasured" (#978); a bare ``nonces`` mapping once flipped one to enforced
# (#2491). With the model on, each assumption gets a deterministic candidate
# list (the probe's anchor when a probe covers it, else the functions its words
# point at) and one request: a Noul per candidate ("does this body enforce
# it?") and a Choice of the enforcement site. A "yes" anywhere sets enforced
# with that site, "no" on every candidate clears a regex "enforced", and
# anything else leaves the regex answer standing with the model's state
# recorded as ``unknown``. The model never invents a candidate.

_SITE_NONE = "none of these"


def _enforcement_candidates(a: EnvironmentAssumption, repo: Path, scope: dict) -> list:
    from audit_core.phases.p2_threat_modeling import jev_p2

    subject = a.assumption.lower()
    index = jev_p2.source_index(repo, scope)
    for triggers, anchor_re, _guard in _ENFORCEMENT_PROBES:
        if any(t in subject for t in triggers):
            pat = re.compile(anchor_re.pattern, re.IGNORECASE)
            hits = [r for r in index if pat.search(r.text)]
            if hits:
                return hits[:jev_p2.MAX_FUNCTIONS]
    return jev_p2.candidate_functions(repo, jev_p2.terms_of(a.assumption), scope=scope)


def _site_label(ref) -> str:
    return f"{ref.file}:{ref.line} {ref.name}"


def _jev_enforcement(
    assumptions: list[EnvironmentAssumption],
    repo: Path,
    scope: dict,
    output_dir: Path | None,
    *,
    is_soroban: bool,
) -> None:
    """Ask, per assumption, which candidate body enforces it. In place."""
    from audit_core import jev
    from audit_core.jev import Choice, Noul

    if is_soroban or not assumptions or not jev.enabled():
        return
    from audit_core.phases.p2_threat_modeling import jev_p2

    requests = []
    asked: list[tuple[EnvironmentAssumption, list]] = []
    for a in assumptions:
        cands = _enforcement_candidates(a, repo, scope)
        if not cands:
            continue
        questions: dict = {
            f"enforces{i}": Noul(
                f"Does the body of {c.name} enforce this assumption in code: "
                f"'{a.assumption}'? A guard that only mentions it, or a "
                f"variable declared but never checked or updated, does not "
                f"enforce it.")
            for i, c in enumerate(cands)
        }
        questions["site"] = Choice.of(
            f"Which function is where the code enforces '{a.assumption}'?",
            [*(_site_label(c) for c in cands), _SITE_NONE])
        state = jev_p2.code_state(repo, cands, context={
            "assumption": a.assumption, "breakageConsequence": a.breakageConsequence})
        requests.append((state, questions,
                         f"{jev_p2.THREAT_MODEL}#environmentAssumptions[{a.assumption}]"))
        asked.append((a, cands))
    results = jev_p2.session(output_dir).ask_many(requests)
    for (a, cands), r in zip(asked, results, strict=True):
        if r:
            _apply_enforcement(a, cands, r)


def _apply_enforcement(a: EnvironmentAssumption, cands: list, result) -> None:
    from audit_core import jev

    per: dict[str, dict] = {}
    yes: list[tuple[float, Any]] = []
    states: list[str] = []
    for i, c in enumerate(cands):
        ans = result.get(f"enforces{i}")
        if ans is None:
            states.append("unknown")
            continue
        st = jev.noul_state(ans)
        states.append(st)
        per[_site_label(c)] = ans.record()
        if st == "yes":
            yes.append((ans.probability, c))
    h_enforced, h_loc = a.enforcedInCode, a.enforcementLocation
    site = result.get("site")
    if yes:
        state = "yes"
        best = max(yes, key=lambda t: t[0])[1]
        picked = jev.choice_label(site) if site is not None else "unknown"
        by_label = {_site_label(c): c for _p, c in yes}
        chosen = by_label.get(picked, best)
        a.enforcedInCode = True
        a.enforcementLocation = f"{chosen.file}:{chosen.line}"
    elif states and all(s == "no" for s in states):
        state = "no"
        a.enforcedInCode = False
        a.enforcementLocation = ""
    else:
        state = "unknown"
    a.jev = {**a.jev, "enforcedInCode": {
        "state": state, "heuristicValue": h_enforced,
        "heuristicLocation": h_loc, "perSite": per,
    }}
    if site is not None:
        a.jev["enforcementSite"] = site.record(heuristicValue=h_loc)


# ── orchestrator ────────────────────────────────────────────────────────────

def run_environment_audit(
    repo: Path,
    fingerprint: dict,
    attack_surface: dict,
    value_flow: dict,
    actors: dict,
    scope: dict,
    existing_tm: dict,
    *,
    environment: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ThreatModel:
    """Phase 2.1.3 — environment and assumption audit.

    Returns a :class:`ThreatModel` with ``environmentAssumptions``
    populated.  Other fields preserved from *existing_tm*.
    """
    _log("starting environment and assumption audit")

    assumptions: list[EnvironmentAssumption] = []
    suppressed: list[dict] = []
    assumptions.extend(_assumptions_from_fingerprint(fingerprint))
    assumptions.extend(_assumptions_from_attack_surface(attack_surface))
    assumptions.extend(_assumptions_from_value_flow(value_flow))
    assumptions.extend(_assumptions_from_actors(actors))
    assumptions.extend(_assumptions_from_scope(scope))

    # Framework lives in environment.json (detect_framework → env.framework),
    # not the Fingerprint — reading it off the fingerprint always came back
    # empty, so the whole Soroban branch was dead in a real pipeline run and a
    # Rust target silently got the EVM path (chain checks, the weird-ERC20
    # checklist, erc20-verifier, and a `*.sol` scan that matches nothing) with
    # zero TTL/panic/require_auth assumptions. Read environment first, fall back
    # to the fingerprint for older artifacts; substring match mirrors
    # trust_boundaries. (#2490)
    framework = (
        (environment or {}).get("framework")
        or fingerprint.get("framework")
        or ""
    ).lower()
    is_soroban = "soroban" in framework

    if is_soroban:
        _log("Soroban target detected: using Soroban assumption heuristics")
        assumptions.extend(_assumptions_from_soroban_fingerprint(fingerprint))
        assumptions.extend(_assumptions_from_soroban_token(fingerprint))
    else:
        assumptions.extend(_assumptions_from_chain_checks(fingerprint, environment))
        # Weird-ERC20 checklist
        assumptions.extend(_jev_weird_erc20(
            _assumptions_from_weird_erc20(fingerprint), repo, scope, value_flow,
            output_dir, suppressed))
        # ERC-20 verifier tool
        if not skip_tools:
            tool_dir = output_dir / "env-tools" if output_dir else repo / "env-tools"
            tool_dir.mkdir(parents=True, exist_ok=True)
            assumptions.extend(_run_erc20_verifier(repo, tool_dir, fingerprint))

    assumptions = _dedup_assumptions(assumptions)

    # Resolve each assumption to enforced/unenforced with a location (2.1.3).
    _detect_enforcement(assumptions, repo, scope, is_soroban=is_soroban)
    _jev_enforcement(assumptions, repo, scope, output_dir, is_soroban=is_soroban)
    enforced_count = sum(1 for a in assumptions if a.enforcedInCode)

    _log(
        f"identified {len(assumptions)} environment assumptions "
        f"({enforced_count} enforced in code)"
    )

    # External state dependency scan
    if is_soroban:
        ext_deps = _scan_soroban_external_state_dependencies(repo, scope)
    else:
        ext_deps = _scan_external_state_dependencies(repo, scope)
        _jev_external_reads(ext_deps, repo, output_dir)
    _log(f"identified {len(ext_deps)} external state dependencies")

    result = ThreatModel(
        environmentAssumptions=assumptions,
        externalStateDependencies=ext_deps,
    )

    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "riskClusters", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)
    if suppressed:
        from audit_core.phases.p2_threat_modeling.jev_p2 import merge_tm_jev

        merge_tm_jev(result, existing_tm, "suppressedAssumptions", suppressed)

    lines = [
        "=== Phase 2.1.3: Environment and Assumption Audit ===",
        "",
        f"Total assumptions: {len(assumptions)}",
        f"Total external state dependencies: {len(ext_deps)}",
        "",
    ]
    for i, a in enumerate(assumptions, 1):
        enforced = "YES" if a.enforcedInCode else "NO"
        lines.append(f"  {i}. [{enforced}] {a.assumption}")
        if a.enforcedInCode and a.enforcementLocation:
            lines.append(f"     Enforced at: {a.enforcementLocation}")
        lines.append(f"     Breakage: {a.breakageConsequence}")
    if ext_deps:
        lines.append("")
        lines.append("--- External State Dependencies ---")
        lines.append("")
        for i, dep in enumerate(ext_deps, 1):
            validated = "YES" if dep.validationFound else "NO"
            lines.extend([
                f"  {i}. [{dep.risk.upper()}] {dep.file}:{dep.function}",
                f"     Call: {dep.externalCall}  Type: {dep.dependencyType}  Validated: {validated}",
                f"     Note: {dep.note}",
            ])
    save_raw(output_dir, "environment-audit", "\n".join(lines))

    _log("done")
    return result
