"""Phase 2.5 — VM semantic diff: cross-chain boundary-condition mismatch detection."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from audit_core.models import (
    ChainSemanticProfile,
    SemanticMismatch,
    SuggestedHarness,
    SuggestedInvariant,
    VmSemanticDiffInput,
    VmSemanticDiffReport,
)
from audit_core.runner import log, save_raw

PHASE = "2.5"

_CATEGORIES = [
    "address",
    "integers",
    "auth",
    "replay",
    "storage",
    "callback",
    "ordering",
    "fees",
    "encoding",
    "failure",
    "upgrade",
]

# Map category -> profile field name
_CATEGORY_FIELD: dict[str, str] = {
    "address": "addressFormat",
    "integers": "integerModel",
    "auth": "authModel",
    "replay": "replayProtection",
    "storage": "storageModel",
    "callback": "callbackModel",
    "ordering": "txOrdering",
    "fees": "feeModel",
    "encoding": "encodingModel",
    "failure": "failureModel",
    "upgrade": "upgradeModel",
}


def _log(msg: str) -> None:
    log(PHASE, msg)


# ---------------------------------------------------------------------------
#  Normalisation
# ---------------------------------------------------------------------------

def _normalise(value: str) -> str:
    """Normalise a field value for comparison (lowercase, strip whitespace)."""
    return value.strip().lower()


def _fields_match(src_val: str, dst_val: str) -> bool:
    """Return True when two field values are semantically equivalent."""
    return _normalise(src_val) == _normalise(dst_val)


# ---------------------------------------------------------------------------
#  Framework registry — known chain profiles
# ---------------------------------------------------------------------------

_FRAMEWORK_PROFILES: dict[str, ChainSemanticProfile] = {}


def register_framework_profile(name: str, profile: ChainSemanticProfile) -> None:
    """Register a known chain profile by name (case-insensitive key)."""
    _FRAMEWORK_PROFILES[name.lower()] = profile


#: What an auditor calls a chain, mapped to the VM profile that models it. The
#: registry is keyed by VM ("evm", "cosmwasm"), but a threat model names the
#: CHAIN ("ethereum", "cosmos"), so the obvious input was rejected and the lane
#: had to be driven with a name nobody would guess. An unknown framework returns
#: None and the diff silently has nothing to compare. (#3313)
_FRAMEWORK_ALIASES: dict[str, str] = {
    "ethereum": "evm", "eth": "evm", "mainnet": "evm", "l1": "evm",
    "arbitrum": "evm", "optimism": "evm", "base": "evm", "polygon": "evm",
    "bsc": "evm", "avalanche": "evm", "solidity": "evm",
    "cosmos": "cosmwasm", "cosmos-sdk": "cosmwasm", "cosmossdk": "cosmwasm",
    "tendermint": "cosmwasm", "wasm": "cosmwasm",
    "stellar": "soroban",
    "svm": "solana",
}


def resolve_framework_name(name: str) -> str:
    """Normalise a chain or VM name to a registered profile key."""
    key = (name or "").strip().lower()
    return _FRAMEWORK_ALIASES.get(key, key)


def get_framework_profile(name: str) -> ChainSemanticProfile | None:
    """Return a registered profile or ``None``."""
    return _FRAMEWORK_PROFILES.get(resolve_framework_name(name))


def list_framework_profiles() -> list[str]:
    """Return the names of all registered framework profiles."""
    return sorted(_FRAMEWORK_PROFILES)


# Built-in profiles
register_framework_profile("evm", ChainSemanticProfile(
    chain="EVM",
    addressFormat="20-byte hex (address)",
    integerModel="uint256 / int256, unchecked wrapping in Solidity <0.8",
    authModel="msg.sender / tx.origin",
    replayProtection="account nonce",
    storageModel="256-bit storage slots, SLOAD/SSTORE",
    callbackModel="external calls may re-enter (reentrancy possible)",
    txOrdering="miner/validator ordered (MEV possible)",
    feeModel="gas (21 000 base + opcode costs)",
    encodingModel="ABI encoding (abi.encode / abi.encodePacked)",
    failureModel="revert with reason, gas consumed on failure",
    upgradeModel="proxy patterns (delegatecall)",
))

register_framework_profile("soroban", ChainSemanticProfile(
    chain="Soroban",
    addressFormat="32-byte Ed25519 / contract address",
    integerModel="i128 / u128, checked arithmetic (traps on overflow)",
    authModel="require_auth() / require_auth_for_args()",
    replayProtection="sequence number on account",
    storageModel="instance / persistent / temporary storage with TTL",
    callbackModel="no reentrancy (single execution context)",
    txOrdering="validator-ordered (SCP consensus)",
    feeModel="resource fees (CPU + memory + ledger IO + bandwidth)",
    encodingModel="XDR (de)serialisation",
    failureModel="trap + full rollback",
    # Soroban has no "set_upgrade flag": the running Wasm is swapped by the
    # contract calling ``env.deployer().update_current_contract_wasm``, gated
    # only by whatever ``require_auth`` its own body performs. The old string
    # sent auditors hunting a nonexistent flag instead of that call site — the
    # mechanism the Soroban pack detectors actually search for (#2555).
    upgradeModel=(
        "env.deployer().update_current_contract_wasm(wasm_hash), guarded by "
        "the contract's own require_auth"
    ),
))

register_framework_profile("cosmwasm", ChainSemanticProfile(
    chain="CosmWasm",
    addressFormat="bech32 address (variable length)",
    integerModel="Uint128 / Uint256, checked arithmetic",
    authModel="info.sender",
    replayProtection="account sequence",
    storageModel="key-value store (prefix-based)",
    callbackModel="no reentrancy (actor model, messages dispatched after)",
    txOrdering="proposer-ordered (Tendermint/CometBFT)",
    feeModel="gas (configurable per chain)",
    encodingModel="JSON messages + Protobuf state (cosmwasm_std)",
    failureModel="error return + full rollback",
    upgradeModel="migrate entry point + admin governance",
))

register_framework_profile("solana", ChainSemanticProfile(
    chain="Solana",
    addressFormat="32-byte Ed25519 public key (base58)",
    integerModel="u64 / i64 native, checked via anchor constraints",
    authModel="signer account + PDA derivation",
    replayProtection="recent blockhash + nonce accounts",
    storageModel="account-based (rent-exempt, fixed-size serialised)",
    callbackModel="CPI (cross-program invocation), no reentrancy guard by default",
    txOrdering="leader-scheduled (proof-of-history)",
    feeModel="fixed base fee + priority (compute units)",
    encodingModel="Borsh serialisation",
    failureModel="error code + full rollback",
    upgradeModel="BPF loader upgrade authority",
))


# ---------------------------------------------------------------------------
#  Comparator registry
# ---------------------------------------------------------------------------

ComparatorFn = Callable[
    [ChainSemanticProfile, ChainSemanticProfile, str, int],
    list[SemanticMismatch],
]

_COMPARATORS: dict[str, ComparatorFn] = {}


def register_comparator(category: str, fn: ComparatorFn) -> None:
    """Register a custom comparator for *category*."""
    _COMPARATORS[category] = fn


def _diff_categories() -> list[str]:
    """Return every category the diff walks, built-ins first.

    The diff used to iterate ``_CATEGORIES`` alone, so a comparator registered
    under any other name — the extension point for opcode/precompile
    availability and friends — was stored and never invoked, and the caller got
    an apparently clean report that silently omitted it. Registered extras are
    appended (sorted, so IDs don't depend on registration order) rather than
    dropped (#2536).
    """
    return _CATEGORIES + sorted(c for c in _COMPARATORS if c not in _CATEGORIES)


def _default_comparator(
    src: ChainSemanticProfile,
    dst: ChainSemanticProfile,
    category: str,
    idx: int,
) -> list[SemanticMismatch]:
    """Generic comparator: flag a mismatch when fields differ."""
    field_name = _CATEGORY_FIELD.get(category, "")
    src_val = getattr(src, field_name, "")
    dst_val = getattr(dst, field_name, "")

    # Skip when either side has no data
    if not src_val.strip() or not dst_val.strip():
        return []

    if _fields_match(src_val, dst_val):
        return []

    confidence = "heuristic"
    # If both originate from the framework registry, mark as observed
    if (
        get_framework_profile(src.chain) is not None
        and get_framework_profile(dst.chain) is not None
    ):
        confidence = "observed"

    return [SemanticMismatch(
        id=f"VM-DIFF-{idx:03d}",
        category=category,
        sourceEnv=f"{src.chain}: {src_val}",
        destEnv=f"{dst.chain}: {dst_val}",
        difference=f"{category} model differs between {src.chain} and {dst.chain}",
        impact=_impact_hint(category),
        invariants=[_invariant_hint(category, src.chain, dst.chain)],
        testIdeas=[_test_hint(category, src.chain, dst.chain)],
        confidence=confidence,
        riskScore=_base_risk(category),
    )]


# Category-specific impact / invariant / test hints
_IMPACT_HINTS: dict[str, str] = {
    "address": "Address truncation or misinterpretation across chains",
    "integers": "Overflow/underflow behaves differently; silent vs trap",
    "auth": "Authorization model gap may allow privilege escalation",
    "replay": "Different replay protection may leave bridge messages replayable",
    "storage": "Storage layout mismatch may corrupt state after migration",
    "callback": "Reentrancy assumptions differ; source-safe code may be unsafe on dest",
    "ordering": "Tx ordering assumptions differ; MEV exposure may change",
    "fees": "Fee model difference may cause out-of-gas or economic griefing",
    "encoding": "Encoding mismatch may cause data corruption in cross-chain payloads",
    "failure": "Failure semantics differ; partial vs full rollback",
    "upgrade": "Upgrade mechanism difference may break migration path",
}

_BASE_RISK: dict[str, float] = {
    "address": 0.7,
    "integers": 0.9,
    "auth": 0.9,
    "replay": 0.8,
    "storage": 0.8,
    "callback": 0.9,
    "ordering": 0.6,
    "fees": 0.5,
    "encoding": 0.7,
    "failure": 0.7,
    "upgrade": 0.6,
}


def _impact_hint(category: str) -> str:
    return _IMPACT_HINTS.get(category, f"Semantic mismatch in {category}")


def _base_risk(category: str) -> float:
    return _BASE_RISK.get(category, 0.5)


def _invariant_hint(category: str, src: str, dst: str) -> str:
    return f"Verify {category} semantics are equivalent between {src} and {dst}"


def _test_hint(category: str, src: str, dst: str) -> str:
    return f"Fuzz {category} boundary values on both {src} and {dst}"


# ---------------------------------------------------------------------------
#  Risk scoring
# ---------------------------------------------------------------------------

def _comparable_categories(
    src: ChainSemanticProfile,
    dst: ChainSemanticProfile,
) -> list[str]:
    """Categories where BOTH profiles carry data, so a comparison happened."""
    return [
        cat for cat in _diff_categories()
        if getattr(src, _CATEGORY_FIELD.get(cat, ""), "").strip()
        and getattr(dst, _CATEGORY_FIELD.get(cat, ""), "").strip()
    ]


def _vacuous_reason(
    src: ChainSemanticProfile,
    dst: ChainSemanticProfile,
    requested: tuple[str, str] | None = None,
) -> str:
    """Why this diff could not reach a verdict, or ``""`` when it could.

    A diff that compares a profile with ITSELF returns zero mismatches by
    construction, and the old summary turned that into an affirmative
    "low cross-chain semantic risk". The registry holds four profiles (evm,
    cosmwasm, solana, soroban) and the alias table maps every EVM chain name
    onto the single `evm` one, so an EVM-to-EVM pair — `ethereum` to
    `arbitrum`, the common case for a multi-chain deployment — always took
    that branch. The reader could not tell "compared and close" from "nothing
    was compared". Zero mismatches is a verdict only when two DIFFERENT
    profiles were actually compared. (#3697)
    """
    compared = _comparable_categories(src, dst)
    if not compared:
        return (
            "unknown: no category carried data on both sides, so the diff "
            "compared nothing. This is NOT 'low cross-chain semantic risk': "
            "the analysis had nothing to assess. Populate both chain "
            "profiles and run the diff again"
        )
    if all(
        _fields_match(
            getattr(src, _CATEGORY_FIELD[cat], ""),
            getattr(dst, _CATEGORY_FIELD[cat], ""),
        )
        for cat in compared
    ) and _normalise(src.chain) == _normalise(dst.chain):
        asked = ""
        if requested and _normalise(requested[0]) != _normalise(requested[1]):
            asked = (
                f" Source {requested[0]!r} and destination {requested[1]!r} "
                f"both resolve to the registered profile "
                f"{resolve_framework_name(requested[0])!r}."
            )
        return (
            f"unknown: source and destination are the same profile "
            f"{src.chain!r}, so the diff compared that profile with itself "
            f"and the empty mismatch list is guaranteed by construction, not "
            f"measured. This is NOT 'low cross-chain semantic risk': nothing "
            f"was compared.{asked} audit-core holds profiles for "
            f"{', '.join(list_framework_profiles())} only, so a pair of chains "
            f"on the same VM cannot produce a mismatch. Compare the "
            f"chain-specific deltas (EIP and opcode availability, ordering, "
            f"fee model, finality) by hand"
        )
    return ""


def _compute_risk_summary(
    mismatches: list[SemanticMismatch],
    src: ChainSemanticProfile | None = None,
    dst: ChainSemanticProfile | None = None,
    requested: tuple[str, str] | None = None,
) -> str:
    """Heuristic risk summary (clearly labeled as heuristic)."""
    if not mismatches:
        if src is not None and dst is not None:
            reason = _vacuous_reason(src, dst, requested)
            if reason:
                return reason
            n = len(_comparable_categories(src, dst))
            return (
                f"No mismatches detected across the {n} category(ies) that "
                f"carried data on both sides, of {len(_diff_categories())}: "
                f"low cross-chain semantic risk (heuristic)."
            )
        return "No mismatches detected: low cross-chain semantic risk (heuristic)."
    scores = [m.riskScore for m in mismatches]
    avg = sum(scores) / len(scores)
    high = [m for m in mismatches if m.riskScore >= 0.8]
    level = "HIGH" if high else ("MEDIUM" if avg >= 0.5 else "LOW")
    return (
        f"Heuristic risk: {level}, "
        f"{len(mismatches)} mismatch(es), "
        f"{len(high)} high-risk, "
        f"avg score {avg:.2f}. "
        "Scores are heuristic estimates, not formal risk assessments."
    )


# ---------------------------------------------------------------------------
#  Invariant / harness generation
# ---------------------------------------------------------------------------

def _generate_invariants(
    mismatches: list[SemanticMismatch],
) -> list[SuggestedInvariant]:
    out: list[SuggestedInvariant] = []
    for m in mismatches:
        for i, inv in enumerate(m.invariants):
            out.append(SuggestedInvariant(
                id=f"INV-{m.id}-{i}",
                mismatchId=m.id,
                description=inv,
                category=m.category,
            ))
    return out


def _generate_harnesses(
    mismatches: list[SemanticMismatch],
) -> list[SuggestedHarness]:
    out: list[SuggestedHarness] = []
    for m in mismatches:
        for i, t in enumerate(m.testIdeas):
            out.append(SuggestedHarness(
                id=f"HARNESS-{m.id}-{i}",
                mismatchId=m.id,
                description=t,
                targetFunction="",
                testStrategy=f"{m.category} boundary fuzz",
            ))
    return out


# ---------------------------------------------------------------------------
#  Markdown rendering
# ---------------------------------------------------------------------------

def _escape_cell(value: str) -> str:
    """Escape a value for safe interpolation into a Markdown table cell.

    A literal ``|`` in a cell is otherwise parsed as a column separator and
    breaks the rendered table's column structure, so it is backslash-escaped.
    """
    return str(value).replace("|", "\\|")


def _render_markdown(report: VmSemanticDiffReport) -> str:
    """Render the diff report as a Markdown document."""
    lines: list[str] = []
    src, dst = report.source, report.dest

    lines.append("# VM Semantic Diff Report")
    lines.append("")

    if report.skippedReason:
        lines.append(f"**Skipped:** {report.skippedReason}")
        lines.append("")

    # Environment summary table
    lines.append("## Environment Summary")
    lines.append("")
    lines.append("| Category | Source | Destination |")
    lines.append("|----------|--------|-------------|")
    for cat in _CATEGORIES:
        fn = _CATEGORY_FIELD[cat]
        sv = getattr(src, fn, "") or "not declared"
        dv = getattr(dst, fn, "") or "not declared"
        lines.append(f"| {cat} | {_escape_cell(sv)} | {_escape_cell(dv)} |")
    lines.append("")

    # Mismatch table
    lines.append("## Mismatches")
    lines.append("")
    if not report.mismatches:
        # `_vacuous_reason` decides here too, so the table a human reads and the
        # `riskSummary` a tool reads cannot disagree about whether the empty
        # list is a measurement or an artefact of comparing a profile with
        # itself. (#3697)
        reason = _vacuous_reason(src, dst)
        lines.append(reason if reason else "No semantic mismatches detected.")
    else:
        lines.append("| ID | Category | Risk | Confidence | Difference |")
        lines.append("|----|----------|------|------------|------------|")
        for m in report.mismatches:
            lines.append(
                f"| {_escape_cell(m.id)} | {_escape_cell(m.category)} "
                f"| {m.riskScore:.1f} | {_escape_cell(m.confidence)} "
                f"| {_escape_cell(m.difference)} |"
            )
    lines.append("")

    # Highest-risk clusters
    high = [m for m in report.mismatches if m.riskScore >= 0.8]
    if high:
        lines.append("## Highest-Risk Clusters")
        lines.append("")
        for m in high:
            lines.append(f"### {m.id}: {m.category} (risk {m.riskScore:.1f})")
            lines.append("")
            lines.append(f"**Source:** {m.sourceEnv}")
            lines.append("")
            lines.append(f"**Dest:** {m.destEnv}")
            lines.append("")
            lines.append(f"**Impact:** {m.impact}")
            lines.append("")
        lines.append("")

    # Suggested invariants
    if report.suggestedInvariants:
        lines.append("## Suggested Invariants")
        lines.append("")
        for inv in report.suggestedInvariants:
            lines.append(f"- **{inv.id}** ({inv.category}): {inv.description}")
        lines.append("")

    # Suggested test harnesses
    if report.suggestedHarnesses:
        lines.append("## Suggested Test Harnesses")
        lines.append("")
        for h in report.suggestedHarnesses:
            lines.append(f"- **{h.id}**: {h.description}")
        lines.append("")

    # Risk summary
    lines.append("## Risk Summary")
    lines.append("")
    lines.append(report.riskSummary)
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
#  Main entry point
# ---------------------------------------------------------------------------

def build_vm_semantic_diff(
    inp: VmSemanticDiffInput,
    *,
    output_dir: Path | None = None,
    requested_names: tuple[str, str] | None = None,
) -> VmSemanticDiffReport:
    """Compare two chain semantic profiles and return a mismatch report.

    Parameters
    ----------
    inp:
        Input containing *source* and *dest* :class:`ChainSemanticProfile`.
    output_dir:
        Optional directory for raw output artefacts.
    requested_names:
        The ``(source, dest)`` chain names the caller asked for, before alias
        resolution. Used only to name them when both resolve to one profile.

    Returns
    -------
    VmSemanticDiffReport
        Populated report with mismatches, invariants, harnesses, and risk
        summary.
    """
    _log("starting VM semantic diff")
    src = inp.source
    dst = inp.dest
    _log(f"comparing {src.chain or '(unnamed)'} to {dst.chain or '(unnamed)'}")

    mismatches: list[SemanticMismatch] = []
    idx = 1

    categories = _diff_categories()
    extra = [c for c in categories if c not in _CATEGORIES]
    if extra:
        _log(f"including registered extension category(ies): {', '.join(extra)}")

    for category in categories:
        comparator = _COMPARATORS.get(category, _default_comparator)
        hits = comparator(src, dst, category, idx)
        for h in hits:
            # Ensure sequential IDs regardless of comparator output
            h.id = f"VM-DIFF-{idx:03d}"
            mismatches.append(h)
            idx += 1

    _log(f"found {len(mismatches)} mismatch(es)")

    invariants = _generate_invariants(mismatches)
    harnesses = _generate_harnesses(mismatches)
    risk_summary = _compute_risk_summary(mismatches, src, dst, requested_names)

    report = VmSemanticDiffReport(
        source=src,
        dest=dst,
        mismatches=mismatches,
        suggestedInvariants=invariants,
        suggestedHarnesses=harnesses,
        riskSummary=risk_summary,
        notes=inp.notes,
    )

    # Write raw artefacts
    md = _render_markdown(report)
    save_raw(output_dir, "vm-semantic-diff", md)

    _log("done")
    return report


# ---------------------------------------------------------------------------
#  Convenience: build from chain names (uses framework registry)
# ---------------------------------------------------------------------------

def _profile_or_placeholder(name: str) -> ChainSemanticProfile:
    """The registered profile, or a name-only placeholder. (#3855)

    The placeholder carries the requested name and nothing else, so the artefact
    records what was asked without asserting semantics audit-core does not have.
    Inventing plausible field values here would be worse than the crash it
    replaces: the diff would then report confident mismatches against a
    fabricated VM. The side that IS registered keeps its real profile, so the
    artefact shows exactly which half of the comparison was available.
    """
    profile = get_framework_profile(name)
    if profile is not None:
        return profile
    return ChainSemanticProfile(
        chain=name,
        notes="no registered semantic profile for this chain",
    )


def _unprofiled_chain_skip(
    source_chain: str,
    dest_chain: str,
    unknown: list[str],
    *,
    output_dir: Path | None,
    notes: str,
) -> VmSemanticDiffReport:
    """The graceful-degradation report for an unregistered chain name. (#3855)"""
    named = ", ".join(f"'{n}'" for n in unknown)
    reason = (
        f"No VM semantic profile is registered for {named}. "
        f"Registered chains: {', '.join(list_framework_profiles())}. "
        f"The source and the destination were not compared."
    )
    _log(f"skipped: {reason}")
    report = VmSemanticDiffReport(
        source=_profile_or_placeholder(source_chain),
        dest=_profile_or_placeholder(dest_chain),
        skippedReason=reason,
        notes=notes,
    )
    save_raw(output_dir, "vm-semantic-diff", _render_markdown(report))
    return report


def build_vm_semantic_diff_from_names(
    source_chain: str,
    dest_chain: str,
    *,
    output_dir: Path | None = None,
    notes: str = "",
) -> VmSemanticDiffReport:
    """Look up *source_chain* and *dest_chain* in the framework registry and diff.

    A name with no registered profile is a **skip**, not a failure. This used to
    raise ``ValueError``, and because neither entrypoint caught it the exception
    left ``main()`` as a traceback: exit 1, no artefact on disk, and no phase
    ledger row. Nothing downstream could then tell "this tool does not apply to
    this target" from "this tool crashed" from "this tool was never run", which
    is the one distinction the ledger exists to make. An unregistered chain is
    the same class of condition as an absent binary (:data:`phase_closure.SKIPPED`
    covers "a binary **or a capability** is absent"), so it degrades the same
    way: a written artefact carrying ``skippedReason``, exit 0, ledger row
    ``skipped``. Two *known* chains behave exactly as before. (#3855)
    """
    src = get_framework_profile(source_chain)
    dst = get_framework_profile(dest_chain)
    if src is None or dst is None:
        unknown = [
            name for name, profile in ((source_chain, src), (dest_chain, dst))
            if profile is None
        ]
        return _unprofiled_chain_skip(
            source_chain, dest_chain, unknown,
            output_dir=output_dir, notes=notes,
        )
    inp = VmSemanticDiffInput(source=src, dest=dst, notes=notes)
    return build_vm_semantic_diff(
        inp, output_dir=output_dir,
        requested_names=(source_chain, dest_chain),
    )
