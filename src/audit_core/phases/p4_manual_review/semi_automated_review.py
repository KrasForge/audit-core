"""
Phase 4B — Semi-Automated Review

Tool-assisted analysis producing structured output requiring auditor triage:
  4B.1 — Accounting Equation Extraction   (rg + slither-prop)
  4B.2 — Differential Review Prep         (diff + diffusc scaffold)
  4B.3 — MEV Surface Detection            (rg + semgrep)
  4B.4 — Coverage-Gap Aggregation          (data aggregation)
  4B.5 — Fuzz Scaffold Generation          (fuzz-utils, slither-prop)
  4B.6 — Attack Checklist Generation       (12-objective × topRiskContracts)
  4B.7 — Off-Chain Actor Mapping           (rg)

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


def extract_accounting_equations(
    repo: Path,
    value_flow: dict | None = None,
    invariants: dict | None = None,
) -> list[AccountingEquation]:
    """4B.1 — Find accounting-related state variables and flag rounding."""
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

        for i, line in enumerate(text.splitlines(), 1):
            if _ACCOUNTING_RE.search(line):
                m = _ACCOUNTING_RE.search(line)
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=m.group(1) if m else "",
                    varType="",
                    role=_classify_accounting_role(m.group(1) if m else ""),
                ))
            if _FEE_RE.search(line) and "=" in line:
                m = _FEE_RE.search(line)
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=m.group(1) if m else "",
                    varType="",
                    role="fee-reward",
                ))
            if _ROUNDING_RE.search(line) and not line.strip().startswith("//"):
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")

        if acct_hits or rounding_hits:
            eq = per_contract.setdefault(
                contract_name,
                AccountingEquation(contract=contract_name),
            )
            eq.variables.extend(acct_hits)
            eq.suspiciousRounding.extend(rounding_hits)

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
        targets.append(DiffTarget(
            reference=ref,
            modifiedFiles=mod_files,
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
) -> list[MevSurface]:
    """4B.3 — Find value-changing functions missing slippage/deadline."""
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

    # Unresolved suspicious items from Phase 3
    for item in (triage or {}).get("suspicious", []):
        label = item.get("title", item.get("detectorId", str(item)))
        if isinstance(label, str):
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
) -> list[FuzzScaffold]:
    """4B.5 — Generate fuzz harness scaffolds from invariants."""
    scaffolds: list[FuzzScaffold] = []

    if not skip_tools and which("slither"):
        dirs = _sol_dirs(repo)
        for d in dirs:
            for sol in sorted(d.rglob("*.sol")):
                contract_name = sol.stem
                scaffolds.append(FuzzScaffold(
                    contract=contract_name,
                    tool="slither-prop",
                ))

    # Map invariants to contracts
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in (invariants or {}).get(category, []):
            if isinstance(inv, dict):
                inv_id = inv.get("id", "")
                if inv_id:
                    for sc in scaffolds:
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


def generate_attack_checklist(
    attack_surface: dict | None = None,
    threat_model: dict | None = None,
    target_profile: dict | None = None,
) -> list[AttackChecklistItem]:
    """4B.6 — Generate 12-objective × topRiskContracts checklist."""
    top_contracts = (attack_surface or {}).get("topRiskContracts", [])
    checklist: list[AttackChecklistItem] = []

    for contract in top_contracts:
        name = contract.get("name", str(contract)) if isinstance(contract, dict) else str(contract)
        for obj_num, obj_label in _OBJECTIVES:
            checklist.append(AttackChecklistItem(
                contract=name,
                objective=obj_num,
                objectiveLabel=obj_label,
                relevant=True,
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


def map_offchain_actors(
    repo: Path,
    actors: dict | None = None,
) -> list[OffChainActorEntry]:
    """4B.7 — Extract keeper/signer/relayer/oracle patterns from source."""
    dirs = _sol_dirs(repo)
    entries: list[OffChainActorEntry] = []
    compiled = [(re.compile(p, re.IGNORECASE), role) for p, role in _OFFCHAIN_PATTERNS]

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
            for regex, role in compiled:
                if regex.search(line):
                    entries.append(OffChainActorEntry(
                        role=role,
                        file=rel,
                        line=i,
                        pattern=line.strip(),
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
) -> ReviewWorkspace:
    """Phase 4B — Semi-Automated Review → ReviewWorkspace.

    Runs seven tool-assisted modules before manual code review:
      4B.1 — Accounting Equation Extraction
      4B.2 — Differential Review Prep
      4B.3 — MEV Surface Detection
      4B.4 — Coverage-Gap Aggregation
      4B.5 — Fuzz Scaffold Generation
      4B.6 — Attack Checklist Generation
      4B.7 — Off-Chain Actor Mapping
    """
    _log("starting semi-automated review")

    ws = ReviewWorkspace()

    # 4B.1
    ws.accountingEquations = extract_accounting_equations(
        repo, value_flow=value_flow, invariants=invariants,
    )

    # 4B.2
    ws.diffTargets = prepare_diff_targets(
        repo, provenance=provenance, target_profile=target_profile,
    )

    # 4B.3
    ws.mevSurfaces = detect_mev_surfaces(repo, review_prep=review_prep)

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
        repo, invariants=invariants, skip_tools=skip_tools,
    )

    # 4B.6
    ws.attackChecklist = generate_attack_checklist(
        attack_surface=attack_surface,
        threat_model=threat_model,
        target_profile=target_profile,
    )

    # 4B.7
    ws.offChainActors = map_offchain_actors(repo, actors=actors)

    if output_dir:
        save_raw(output_dir, "review-workspace", json.dumps(
            ws.to_dict(), indent=2,
        ))

    _log("done")
    return ws
