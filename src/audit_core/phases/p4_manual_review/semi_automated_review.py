"""
Phase 4B — Semi-Automated Review

Tool-assisted analysis producing structured output requiring auditor triage:
  4B.1 — Accounting Equation Extraction   (rg + slither-prop)
  4B.2 — Differential Review Prep         (diff + diffusc scaffold)
  4B.3 — MEV Surface Detection            (rg + semgrep; N/A for Soroban)
  4B.4 — Coverage-Gap Aggregation          (data aggregation)
  4B.5 — Fuzz Scaffold Generation          (fuzz-utils, slither-prop /
                                            proptest, cargo-fuzz for Soroban)
  4B.6 — Attack Checklist Generation       (12-objective × topRiskContracts)
  4B.7 — Off-Chain Actor Mapping           (rg)

Soroban/Rust support: pass ``fingerprint={"framework": "soroban"}`` to
``run_semi_automated_review`` to activate Rust-specific code paths.

→ writes ``review-workspace.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    AccountingEquation,
    AccountingVar,
    AttackChecklistItem,
    CoverageGapAgg,
    DiffTarget,
    FuzzScaffold,
    MevSurface,
    OffChainActorEntry,
    ReviewWorkspace,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "4B"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────


def _sol_dirs(repo: Path) -> list[Path]:
    """Return existing Solidity source directories."""
    candidates = ["src", "contracts", "solidity", "protocol"]
    return [repo / d for d in candidates if (repo / d).is_dir()]


def _sol_files(dirs: list[Path]) -> list[Path]:
    """Return all .sol files under the given directories."""
    files: list[Path] = []
    for d in dirs:
        files.extend(sorted(d.rglob("*.sol")))
    return files


def _rs_source_files(repo: Path) -> list[Path]:
    """Return non-test .rs files under the repo."""
    return sorted(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )


# ── 4B.1  Accounting Equation Extraction ────────────────────────────────

_ACCOUNTING_RE = re.compile(
    r"\b(totalAssets|totalSupply|balanceOf|convertToShares|convertToAssets"
    r"|previewDeposit|previewRedeem|previewMint|previewWithdraw"
    r"|totalDebt|totalBorrowed|totalCollateral)\b",
)

_FEE_RE = re.compile(
    r"\b(fee|reward|accrued|pending|debt|liability|index)\b",
    re.IGNORECASE,
)

_ROUNDING_RE = re.compile(r"/\s*\d+|/\s*\w+")

# Regex to extract Solidity types from state variable declarations and
# function return types.  Matches patterns like:
#   uint256 public totalAssets;
#   mapping(address => uint256) balanceOf;
#   function totalAssets() ... returns (uint256)
_STATE_VAR_TYPE_RE = re.compile(
    r"^\s*(uint\d*|int\d*|address|bool|bytes\d*|string"
    r"|mapping\s*\([^)]+\))\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+)*(\w+)",
)
_RETURNS_TYPE_RE = re.compile(
    r"returns\s*\(\s*(uint\d*|int\d*|address|bool|bytes\d*|string)\s*\)",
)

# Regex to detect share-price equations: numerator * or / denominator
# covering patterns like  amount * totalSupply / totalAssets()
_SHARE_EQUATION_RE = re.compile(
    r"((?:totalAssets|totalSupply|convertToShares|convertToAssets"
    r"|previewDeposit|previewRedeem|previewMint|previewWithdraw"
    r"|balanceOf)\b[^;]*(?:\*|/)[^;]*"
    r"(?:totalAssets|totalSupply|convertToShares|convertToAssets"
    r"|previewDeposit|previewRedeem|previewMint|previewWithdraw"
    r"|balanceOf)\b)",
)


def _extract_sol_type(line: str, var_name: str) -> str:
    """Try to extract the Solidity type for *var_name* from *line*."""
    # State variable declaration
    m = _STATE_VAR_TYPE_RE.match(line)
    if m and m.group(2) == var_name:
        return m.group(1).strip()
    # Function return type (e.g. function totalAssets() ... returns (uint256))
    if f"function {var_name}" in line or f"function {var_name}(" in line:
        rm = _RETURNS_TYPE_RE.search(line)
        if rm:
            return rm.group(1).strip()
    return ""


def extract_accounting_equations(
    repo: Path,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    fingerprint: dict | None = None,
) -> list[AccountingEquation]:
    """4B.1 — Find accounting-related variables and flag rounding.

    For Soroban repos scans ``.rs`` files for ``i128``/``u128`` amount
    variables, ``token::Client`` interactions, and arithmetic operations.
    For EVM repos scans ``.sol`` files.
    """
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"

    if is_soroban:
        equations = _extract_rs_accounting(repo, value_flow, invariants)
        _log(f"extracted accounting equations from {len(equations)} Soroban crates")
        return equations

    dirs = _sol_dirs(repo)
    per_contract: dict[str, AccountingEquation] = {}

    for sol in _sol_files(dirs):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue

        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        contract_name = sol.stem

        acct_hits: list[AccountingVar] = []
        rounding_hits: list[str] = []
        share_equations: list[str] = []

        for i, line in enumerate(text.splitlines(), 1):
            if _ACCOUNTING_RE.search(line):
                m = _ACCOUNTING_RE.search(line)
                name = m.group(1) if m else ""
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=name,
                    varType=_extract_sol_type(line, name),
                    role=_classify_accounting_role(name),
                ))
            if _FEE_RE.search(line) and "=" in line:
                m = _FEE_RE.search(line)
                name = m.group(1) if m else ""
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=name,
                    varType=_extract_sol_type(line, name),
                    role="fee-reward",
                ))
            if _ROUNDING_RE.search(line) and not line.strip().startswith("//"):
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")
            # Detect share-price equations (e.g. amount * totalSupply / totalAssets)
            seq = _SHARE_EQUATION_RE.search(line)
            if seq:
                share_equations.append(seq.group(1).strip())

        if acct_hits or rounding_hits:
            eq = per_contract.setdefault(
                contract_name,
                AccountingEquation(contract=contract_name),
            )
            eq.variables.extend(acct_hits)
            eq.suspiciousRounding.extend(rounding_hits)
            if share_equations and not eq.shareEquation:
                eq.shareEquation = share_equations[0]

    equations = list(per_contract.values())
    _log(f"extracted accounting equations from {len(equations)} contracts")
    return equations


def _classify_accounting_role(name: str) -> str:
    mapping = {
        "totalAssets": "totalAssets",
        "totalSupply": "totalSupply",
        "balanceOf": "balance",
        "convertToShares": "sharePrice",
        "convertToAssets": "sharePrice",
        "previewDeposit": "sharePrice",
        "previewRedeem": "sharePrice",
        "previewMint": "sharePrice",
        "previewWithdraw": "sharePrice",
        "totalDebt": "debt",
        "totalBorrowed": "debt",
        "totalCollateral": "totalAssets",
    }
    return mapping.get(name, "")


# Rust/Soroban accounting keyword patterns
_RS_ACCOUNTING_RE = re.compile(
    r"\b(total_supply|total_assets|balance|amount|shares|tokens"
    r"|total_balance|reserve|deposit|withdraw|fee|reward)\b",
)
_RS_ROUNDING_RE = re.compile(r"/\s*[a-zA-Z0-9_]+\s*[;\)]")
_RS_SHARE_EQ_RE = re.compile(
    r"((?:total_supply|total_assets|balance|shares)\b[^;]*(?:\*|/)[^;]*"
    r"(?:total_supply|total_assets|balance|shares)\b)",
)


def _extract_rs_accounting(
    repo: Path,
    value_flow: dict | None = None,
    invariants: dict | None = None,
) -> list[AccountingEquation]:
    """Scan Rust sources for token/share accounting variables."""
    per_crate: dict[str, AccountingEquation] = {}

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        # Use crate name from directory structure
        parts = rs.parts
        crate_name = parts[-2] if len(parts) >= 2 else rs.stem

        acct_hits: list[AccountingVar] = []
        rounding_hits: list[str] = []
        share_equations: list[str] = []

        for i, line in enumerate(text.splitlines(), 1):
            if _RS_ACCOUNTING_RE.search(line):
                m = _RS_ACCOUNTING_RE.search(line)
                name = m.group(1) if m else ""
                # Determine type from i128/u128 annotations
                var_type = "i128" if "i128" in line else ("u128" if "u128" in line else "")
                acct_hits.append(AccountingVar(
                    contract=crate_name,
                    name=name,
                    varType=var_type,
                    role=_classify_rs_accounting_role(name),
                ))
            if _RS_ROUNDING_RE.search(line) and "/=" not in line and not line.strip().startswith("//"):
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")
            seq = _RS_SHARE_EQ_RE.search(line)
            if seq:
                share_equations.append(seq.group(1).strip())

        if acct_hits or rounding_hits:
            eq = per_crate.setdefault(
                crate_name,
                AccountingEquation(contract=crate_name),
            )
            eq.variables.extend(acct_hits)
            eq.suspiciousRounding.extend(rounding_hits)
            if share_equations and not eq.shareEquation:
                eq.shareEquation = share_equations[0]

    return list(per_crate.values())


def _classify_rs_accounting_role(name: str) -> str:
    mapping = {
        "total_supply": "totalSupply",
        "total_assets": "totalAssets",
        "balance": "balance",
        "amount": "balance",
        "shares": "sharePrice",
        "tokens": "balance",
        "total_balance": "totalAssets",
        "reserve": "totalAssets",
        "deposit": "balance",
        "withdraw": "balance",
        "fee": "fee-reward",
        "reward": "fee-reward",
    }
    return mapping.get(name, "")


# ── 4B.2  Differential Review Prep ──────────────────────────────────────


def prepare_diff_targets(
    repo: Path,
    provenance: dict | None = None,
    target_profile: dict | None = None,
) -> list[DiffTarget]:
    """4B.2 — Identify vendored deps that were modified from reference."""
    targets: list[DiffTarget] = []
    vendored = (provenance or {}).get("vendoredDeps", [])

    for dep in vendored:
        if not isinstance(dep, dict):
            continue
        ref = dep.get("reference", dep.get("repo", ""))
        modified = dep.get("modified", dep.get("modifiedFiles", []))
        if isinstance(modified, list):
            mod_files = modified
        else:
            mod_files = []
        added = dep.get("addedLines", 0)
        removed = dep.get("removedLines", 0)
        # If counts not in provenance, estimate from file count
        if not added and not removed and mod_files:
            added = len(mod_files)
            removed = len(mod_files)
        targets.append(DiffTarget(
            reference=ref,
            modifiedFiles=mod_files,
            addedLines=added,
            removedLines=removed,
        ))

    _log(f"identified {len(targets)} diff targets")
    return targets


# ── 4B.3  MEV Surface Detection ────────────────────────────────────────

_MEV_FUNC_RE = re.compile(
    r"function\s+(\w*(?:swap|exchange|trade|redeem|withdraw|deposit|mint|liquidat)\w*)"
    r"\s*\(",
    re.IGNORECASE,
)

_SLIPPAGE_RE = re.compile(
    r"\b(minOut|minAmount|minReturn|deadline|maxSlippage|slippage)\b",
    re.IGNORECASE,
)


def detect_mev_surfaces(
    repo: Path,
    review_prep: dict | None = None,
    fingerprint: dict | None = None,
) -> list[MevSurface]:
    """4B.3 — Find value-changing functions missing slippage/deadline.

    MEV (miner/validator-extracted value) is an EVM-specific concern.
    For Soroban repos this function always returns an empty list — there
    is no mempool or front-running surface on Stellar.
    """
    fp = fingerprint or {}
    if (fp.get("framework") or "").lower() == "soroban":
        _log("MEV surface detection skipped (Soroban — no mempool)")
        return []

    dirs = _sol_dirs(repo)
    surfaces: list[MevSurface] = []

    for sol in _sol_files(dirs):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        for i, line in enumerate(text.splitlines(), 1):
            m = _MEV_FUNC_RE.search(line)
            if not m:
                continue

            func_name = m.group(1)
            # Look ahead ~30 lines for slippage/deadline params
            window = "\n".join(text.splitlines()[i - 1:i + 30])
            has_slippage = bool(_SLIPPAGE_RE.search(window))
            has_deadline = "deadline" in window.lower()

            if has_slippage and has_deadline:
                continue

            missing = "both"
            if has_slippage:
                missing = "deadline"
            elif has_deadline:
                missing = "slippage"

            surfaces.append(MevSurface(
                function=func_name,
                file=rel,
                line=i,
                missingProtection=missing,
                isValueChanging=True,
            ))

    _log(f"found {len(surfaces)} MEV surfaces")
    return surfaces


# ── 4B.4  Coverage-Gap Aggregation ──────────────────────────────────────


def aggregate_coverage_gaps(
    triage: dict | None = None,
    threat_model: dict | None = None,
    attack_surface: dict | None = None,
    review_prep: dict | None = None,
    coverage_analysis: dict | None = None,
) -> CoverageGapAgg:
    """4B.4 — Aggregate blind spots from all prior phases."""
    gaps = CoverageGapAgg()

    # Unresolved suspicious items from Phase 3 (sorted by confidence desc)
    suspicious = list((triage or {}).get("suspicious", []))
    suspicious.sort(key=lambda x: x.get("confidence", 0) if isinstance(x, dict) else 0, reverse=True)
    for item in suspicious:
        label = item.get("title", item.get("detector", str(item)))
        if isinstance(label, str):
            cat = item.get("category", "")
            if cat:
                label = f"{label} [{cat}]"
            gaps.unresolvedSuspicious.append(label)

    # Risk clusters with no matching findings
    for cluster in (threat_model or {}).get("riskClusters", []):
        name = cluster.get("name", str(cluster)) if isinstance(cluster, dict) else str(cluster)
        gaps.untestedRiskClusters.append(name)

    # Zero-coverage functions from Phase 3.3
    for fn in (coverage_analysis or {}).get("zeroCoverageFunctions", []):
        label = fn.get("function", str(fn)) if isinstance(fn, dict) else str(fn)
        gaps.zeroCoverageFunctions.append(label)

    # Untraced transfer sites from 4A
    for site in (review_prep or {}).get("transferSites", []):
        if isinstance(site, dict):
            label = f"{site.get('file', '')}:{site.get('line', '')}"
            gaps.untracedTransferSites.append(label)

    # Unguarded functions from 4A auth surface
    for entry in (review_prep or {}).get("authSurface", []):
        if isinstance(entry, dict) and not entry.get("modifiers"):
            gaps.unguardedStateWriters.append(
                f"{entry.get('file', '')}:{entry.get('function', '')}"
            )

    _log(
        f"aggregated coverage gaps: {len(gaps.unresolvedSuspicious)} suspicious, "
        f"{len(gaps.untestedRiskClusters)} untested clusters, "
        f"{len(gaps.zeroCoverageFunctions)} zero-coverage"
    )
    return gaps


# ── 4B.5  Fuzz Scaffold Generation ─────────────────────────────────────


def generate_fuzz_scaffolds(
    repo: Path,
    invariants: dict | None = None,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
) -> list[FuzzScaffold]:
    """4B.5 — Generate fuzz harness scaffolds from invariants.

    For Soroban repos emits ``proptest`` and ``cargo-fuzz`` scaffolds
    targeting public ``pub fn`` entry points.  For EVM repos uses
    ``slither-prop`` if available.
    """
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"
    scaffolds: list[FuzzScaffold] = []

    if is_soroban:
        # Emit one scaffold per Rust crate containing pub fn entry points
        fn_re = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(")
        crates_seen: set[str] = set()
        for rs in _rs_source_files(repo):
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            parts = rs.parts
            crate_name = parts[-2] if len(parts) >= 2 else rs.stem
            if crate_name in crates_seen:
                continue
            if fn_re.search(text):
                crates_seen.add(crate_name)
                tool = "cargo-fuzz" if which("cargo-fuzz") else "proptest"
                scaffolds.append(FuzzScaffold(
                    contract=crate_name,
                    tool=tool,
                ))
    else:
        if not skip_tools and which("slither"):
            dirs = _sol_dirs(repo)
            for d in dirs:
                for sol in sorted(d.rglob("*.sol")):
                    contract_name = sol.stem
                    scaffolds.append(FuzzScaffold(
                        contract=contract_name,
                        tool="slither-prop",
                    ))

    # Map invariants to their matching contracts/crates
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in (invariants or {}).get(category, []):
            if isinstance(inv, dict):
                inv_id = inv.get("id", "")
                inv_desc = inv.get("description", "").lower()
                inv_related = [r.lower() for r in inv.get("related", [])]
                if inv_id:
                    for sc in scaffolds:
                        sc_name = sc.contract.lower()
                        if (
                            sc_name in inv_desc
                            or sc_name in inv_id.lower()
                            or any(sc_name in r for r in inv_related)
                        ):
                            sc.invariantsCovered.append(inv_id)

    _log(f"generated {len(scaffolds)} fuzz scaffolds")
    return scaffolds


# ── 4B.6  Attack Checklist Generation ───────────────────────────────────

_OBJECTIVES: list[tuple[int, str]] = [
    (1, "steal-funds"),
    (2, "freeze-funds"),
    (3, "manipulate-state"),
    (4, "bypass-access-control"),
    (5, "break-invariants"),
    (6, "exploit-economic-flaws"),
    (7, "exploit-timing-ordering"),
    (8, "exploit-upgradeability"),
    (9, "leak-information"),
    (10, "exploit-error-handling"),
    (11, "exploit-cross-system"),
    (12, "exploit-deployment-init"),
]


# Mapping from DASP-10 category keywords to relevant objective numbers.
_CATEGORY_TO_OBJECTIVES: dict[str, set[int]] = {
    "reentrancy":       {1, 2, 7},   # steal-funds, freeze-funds, timing-ordering
    "access-control":   {4, 9},       # bypass-access-control, leak-information
    "arithmetic":       {1, 3, 5, 6}, # steal-funds, manipulate-state, break-invariants, economic
    "unchecked":        {1, 10},      # steal-funds, error-handling
    "dos":              {2, 13},      # freeze-funds (13 maps to no objective but signals DoS)
    "bad-randomness":   {3, 7},       # manipulate-state, timing-ordering
    "front-running":    {7, 6},       # timing-ordering, economic-flaws
    "time-manipulation":{7},          # timing-ordering
    "short-address":    {10},         # error-handling
    "unknown":          set(),
    "upgrade":          {8},          # exploit-upgradeability
    "oracle":           {6, 11},      # economic-flaws, cross-system
    "flash-loan":       {6, 1},       # economic-flaws, steal-funds
    "mev":              {7, 1},       # timing-ordering, steal-funds
}


def _infer_relevant_objectives(
    contract_name: str,
    threat_model: dict | None,
    triage: dict | None,
) -> set[int]:
    """Return the set of objective numbers relevant to *contract_name*."""
    relevant: set[int] = set()

    # From threat-model risk clusters
    for cluster in (threat_model or {}).get("riskClusters", []):
        if not isinstance(cluster, dict):
            continue
        cluster_name = cluster.get("name", "").lower()
        contracts = cluster.get("contracts", [])
        # Check if this contract is in the cluster
        if contracts and not any(
            contract_name.lower() in str(c).lower() for c in contracts
        ):
            continue
        # Map cluster name keywords to objectives
        for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
            if cat_key in cluster_name:
                relevant.update(obj_set)

    # From threat-model hypotheses mentioning this contract
    for hyp in (threat_model or {}).get("hypotheses", []):
        if not isinstance(hyp, dict):
            continue
        desc = hyp.get("description", hyp.get("hypothesis", "")).lower()
        if contract_name.lower() not in desc:
            continue
        for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
            if cat_key in desc:
                relevant.update(obj_set)

    # From Phase 3 triage confirmed leads with DASP categories
    for lead in (triage or {}).get("confirmedLeads", []):
        if not isinstance(lead, dict):
            continue
        file_field = lead.get("file", "")
        if contract_name.lower() not in file_field.lower():
            continue
        category = lead.get("category", "").lower()
        for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
            if cat_key in category:
                relevant.update(obj_set)

    # From Phase 3 suspicious items with categories
    for item in (triage or {}).get("suspicious", []):
        if not isinstance(item, dict):
            continue
        file_field = item.get("file", "")
        if contract_name.lower() not in file_field.lower():
            continue
        category = item.get("category", "").lower()
        for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
            if cat_key in category:
                relevant.update(obj_set)

    return relevant


def generate_attack_checklist(
    attack_surface: dict | None = None,
    threat_model: dict | None = None,
    target_profile: dict | None = None,
    triage: dict | None = None,
) -> list[AttackChecklistItem]:
    """4B.6 — Generate 12-objective × topRiskContracts checklist."""
    top_contracts = (attack_surface or {}).get("topRiskContracts", [])
    checklist: list[AttackChecklistItem] = []

    for contract in top_contracts:
        name = contract.get("name", str(contract)) if isinstance(contract, dict) else str(contract)
        relevant_objs = _infer_relevant_objectives(name, threat_model, triage)
        for obj_num, obj_label in _OBJECTIVES:
            checklist.append(AttackChecklistItem(
                contract=name,
                objective=obj_num,
                objectiveLabel=obj_label,
                relevant=obj_num in relevant_objs if relevant_objs else True,
            ))

    _log(f"generated attack checklist: {len(checklist)} items")
    return checklist


# ── 4B.7  Off-Chain Actor Mapping ───────────────────────────────────────

_OFFCHAIN_PATTERNS: list[tuple[str, str]] = [
    (r"\bkeeper\b", "keeper"),
    (r"\brelayer\b", "relayer"),
    (r"\bsigner\b", "signer"),
    (r"\boracle\b.*\bupdate\b|\bupdate\b.*\boracle\b", "oracle-updater"),
    (r"\bbackend\b|\boffchain\b|\boff-chain\b", "backend"),
    (r"\bbot\b", "keeper"),
    (r"\bautomation\b|\bautomate\b", "keeper"),
]

# Soroban-specific off-chain role patterns (added to EVM patterns for .rs scans)
_RS_OFFCHAIN_PATTERNS: list[tuple[str, str]] = [
    (r"\boracle\b", "oracle-updater"),
    (r"\bsequencer\b", "sequencer"),
    (r"\brelayer\b|\bbridge\b", "relayer"),
    (r"\badmin\b|\bowner\b|\bauthority\b", "admin"),
    (r"\bkeeper\b|\bautomation\b", "keeper"),
    (r"\bwatcher\b|\bguardian\b", "watcher"),
]

# Default trust assumptions per off-chain role.  These are conservative —
# an auditor can override them during 4C review.
_DEFAULT_TRUST: dict[str, str] = {
    "keeper": "assumed honest but non-privileged; may be MEV-frontrun or delayed",
    "relayer": "untrusted relay; verify signatures on-chain, check replay/expiry",
    "signer": "semi-trusted; assume key compromise is possible",
    "oracle-updater": "trusted for liveness, untrusted for value; validate bounds on-chain",
    "backend": "untrusted; all backend inputs must be verifiable on-chain",
    "sequencer": "trusted for ordering; validate inclusion proofs on-chain",
    "admin": "semi-trusted; require_auth must gate all admin entry points",
    "watcher": "untrusted observer; any on-chain reaction must be self-contained",
}


def map_offchain_actors(
    repo: Path,
    actors: dict | None = None,
    fingerprint: dict | None = None,
) -> list[OffChainActorEntry]:
    """4B.7 — Extract keeper/signer/relayer/oracle patterns from source.

    For Soroban repos scans ``.rs`` files using Soroban-specific role
    patterns.  For EVM repos scans ``.sol`` files.
    """
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"

    entries: list[OffChainActorEntry] = []

    if is_soroban:
        compiled = [(re.compile(p, re.IGNORECASE), role) for p, role in _RS_OFFCHAIN_PATTERNS]
        for rs in _rs_source_files(repo):
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            try:
                rel = str(rs.relative_to(repo))
            except ValueError:
                rel = rs.name
            for i, line in enumerate(text.splitlines(), 1):
                for regex, role in compiled:
                    if regex.search(line):
                        entries.append(OffChainActorEntry(
                            role=role,
                            file=rel,
                            line=i,
                            pattern=line.strip(),
                            trustAssumption=_DEFAULT_TRUST.get(role, ""),
                        ))
                        break
        _log(f"found {len(entries)} off-chain actor references (Soroban)")
        return entries

    dirs = _sol_dirs(repo)
    compiled_sol = [(re.compile(p, re.IGNORECASE), role) for p, role in _OFFCHAIN_PATTERNS]

    for sol in _sol_files(dirs):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        for i, line in enumerate(text.splitlines(), 1):
            for regex, role in compiled_sol:
                if regex.search(line):
                    entries.append(OffChainActorEntry(
                        role=role,
                        file=rel,
                        line=i,
                        pattern=line.strip(),
                        trustAssumption=_DEFAULT_TRUST.get(role, ""),
                    ))
                    break  # one match per line

    _log(f"found {len(entries)} off-chain actor references")
    return entries


# ── orchestrator ────────────────────────────────────────────────────────


def run_semi_automated_review(
    repo: Path,
    *,
    review_prep: dict | None = None,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    provenance: dict | None = None,
    target_profile: dict | None = None,
    threat_model: dict | None = None,
    attack_surface: dict | None = None,
    triage: dict | None = None,
    actors: dict | None = None,
    coverage_analysis: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
) -> ReviewWorkspace:
    """Phase 4B — Semi-Automated Review → ReviewWorkspace.

    Runs seven tool-assisted modules before manual code review:
      4B.1 — Accounting Equation Extraction
      4B.2 — Differential Review Prep
      4B.3 — MEV Surface Detection (skipped for Soroban — no mempool)
      4B.4 — Coverage-Gap Aggregation
      4B.5 — Fuzz Scaffold Generation
      4B.6 — Attack Checklist Generation
      4B.7 — Off-Chain Actor Mapping

    Pass ``fingerprint={"framework": "soroban"}`` to activate Soroban paths
    throughout all sub-modules.
    """
    _log("starting semi-automated review")

    ws = ReviewWorkspace()

    # 4B.1
    ws.accountingEquations = extract_accounting_equations(
        repo, value_flow=value_flow, invariants=invariants, fingerprint=fingerprint,
    )

    # 4B.2
    ws.diffTargets = prepare_diff_targets(
        repo, provenance=provenance, target_profile=target_profile,
    )

    # 4B.3
    ws.mevSurfaces = detect_mev_surfaces(repo, review_prep=review_prep, fingerprint=fingerprint)

    # 4B.4
    ws.coverageGaps = aggregate_coverage_gaps(
        triage=triage,
        threat_model=threat_model,
        attack_surface=attack_surface,
        review_prep=review_prep,
        coverage_analysis=coverage_analysis,
    )

    # 4B.5
    ws.fuzzScaffolds = generate_fuzz_scaffolds(
        repo, invariants=invariants, skip_tools=skip_tools, fingerprint=fingerprint,
    )

    # 4B.6
    ws.attackChecklist = generate_attack_checklist(
        attack_surface=attack_surface,
        threat_model=threat_model,
        target_profile=target_profile,
        triage=triage,
    )

    # 4B.7
    ws.offChainActors = map_offchain_actors(repo, actors=actors, fingerprint=fingerprint)

    if output_dir:
        save_raw(output_dir, "review-workspace", json.dumps(
            ws.to_dict(), indent=2,
        ))

    _log("done")
    return ws
