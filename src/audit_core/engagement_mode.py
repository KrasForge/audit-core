"""Engagement modes, and what a phase does not owe under one. (AUDIT-206)

Two questions an agent used to answer by reading checklists, answered here from
data instead:

* **What does this kind of engagement not need?** A contest has no client to
  sign terms and nothing to monitor afterwards. ``bounty`` waives that ceremony.
* **What does this target have no surface for?** :func:`auto_na` reads it off
  artifacts that already exist.

Both are computed each time the ledger is read and never written to it. A stored
N/A would outlive its evidence: re-run ``skeleton`` on a wider scope that has a
Vyper file, and ``vyper_scan`` must be open again.

A rule fires only on a positive statement. A missing, degraded or limited
artifact says nothing about the target, so it leaves the tool open.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Mode:
    """What an engagement of this kind waives, and why."""

    name: str
    reason: str = ""
    tools: frozenset[str] = frozenset()
    phases: frozenset[str] = frozenset()

    def waives(self, tool: str, phase: str) -> bool:
        return tool in self.tools or phase in self.phases


_CEREMONY = frozenset(
    {"engagement_terms", "intake", "sbom", "effort_estimate", "disclosure"})

_DOGFOOD_CEREMONY = frozenset(
    {"engagement_terms", "scope_signoff", "intake", "effort_estimate", "disclosure"})

MODES: dict[str, Mode] = {
    "formal": Mode("formal"),
    "bounty": Mode(
        "bounty", "a contest has no client terms, estimate, embargo or deployment to monitor",
        _CEREMONY, frozenset({"p10"})),
    "pr-diff": Mode(
        "pr-diff", "a diff review runs inside an engagement whose terms already exist",
        _CEREMONY | {"scope_signoff"}, frozenset({"p10"})),
    "internal_dogfood": Mode(
        "internal_dogfood",
        "internal Aristoteles self-assurance waives external client ceremony while keeping p9 and p10 required",
        _DOGFOOD_CEREMONY, frozenset()),
}
DEFAULT_MODE = "formal"


def get_mode(name: object) -> Mode:
    """The mode called *name*. An unknown name waives nothing."""
    return MODES.get(str(name or DEFAULT_MODE), MODES[DEFAULT_MODE])


# ── N/A from evidence ────────────────────────────────────────────────────────


def _said(artifact: dict | None) -> dict | None:
    """*artifact* when it is a complete statement about the target, else None."""
    if not artifact or any(artifact.get(k) for k in (
            "degraded", "coverageLimitation", "skippedReason", "diagnostic")):
        return None
    return artifact


def _framework_is(other: str) -> Callable[[dict], str]:
    def rule(fp: dict) -> str:
        found = str(fp.get("framework") or "").strip().lower()
        return f"the project builds with {found}" if found == other else ""
    return rule


def _no_cross_chain(scan: dict) -> str:
    if not scan.get("totalFilesScanned"):
        return ""
    if any(scan.get(k) for k in (
            "messagePatterns", "configSurfaces", "oappFeatures", "bugCandidates")):
        return ""
    return f"no cross-chain surface in {scan['totalFilesScanned']} scanned file(s)"


_P1_FP = "p1_fingerprinting/fingerprint.json"
_P2_XC = "p2_threat_modeling/cross-chain-code-scan.json"

#: tool → (artifact that decides it, rule returning the reason it is N/A or "").
RULES: dict[str, tuple[str, Callable[[dict], str]]] = {
    "hardhat_coverage": (_P1_FP, _framework_is("foundry")),
    "forge_coverage": (_P1_FP, _framework_is("hardhat")),
    **dict.fromkeys(("message_catalog", "message_lifecycle_analysis", "oapp_integration_misuse_analysis", "vm_semantic_diff", "bridge_contracts"), (_P2_XC, _no_cross_chain)),
}

#: Source language → tools that read nothing else.
_LANGUAGE_TOOLS: dict[str, tuple[str, ...]] = {
    ".circom": ("zk_provenance",),
    ".vy": ("vyper_scan",),
}


def _read(root: Path, name: str) -> dict | None:
    try:
        data = json.loads((root / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _languages(root: Path) -> tuple[set[str], int]:
    """``(suffixes present, files seen)`` from the p1 skeleton's file list."""
    skeleton = _said(_read(root, "p1_fingerprinting/skeleton.json")) or {}
    paths = [str(f.get("path") or "") for f in skeleton.get("files") or []
             if isinstance(f, dict)]
    return {Path(p).suffix.lower() for p in paths}, len(paths)


_P0_PROFILE = "p0_scoping/target-profile.json"
_P0_SCOPE = "p0_scoping/scope.json"
_P4_ASSUMPTIONS = "p4_manual_review/safety-assumptions.json"

_SUFFIX_TO_SUBSTRATE: dict[str, str] = {
    ".sol": "evm_protocol",
    ".vy": "evm_protocol",
    ".yul": "evm_protocol",
    ".rs": "systems_native",
    ".c": "systems_native",
    ".h": "systems_native",
    ".cc": "systems_native",
    ".cpp": "systems_native",
    ".cxx": "systems_native",
    ".hpp": "systems_native",
    ".hh": "systems_native",
    ".go": "systems_native",
    ".py": "app_service",
    ".java": "app_service",
    ".kt": "app_service",
    ".ts": "app_service",
    ".tsx": "app_service",
    ".js": "app_service",
    ".jsx": "app_service",
    ".mjs": "app_service",
    ".sql": "app_service",
    ".yaml": "infra_policy",
    ".yml": "infra_policy",
    ".rego": "infra_policy",
    ".tf": "infra_policy",
    ".hcl": "infra_policy",
    ".nix": "infra_policy",
    ".service": "infra_policy",
    ".slice": "infra_policy",
    ".socket": "infra_policy",
    ".nft": "infra_policy",
    ".bwrap": "infra_policy",
    ".sv": "hw_rtl",
    ".svh": "hw_rtl",
    ".v": "hw_rtl",
    ".vh": "hw_rtl",
    ".il": "hw_rtl",
    ".rtlil": "hw_rtl",
}
_LOCKFILE_NAMES = frozenset({
    "Cargo.lock", "uv.lock", "package-lock.json", "pom.xml",
    "gradle.lockfile", "compile_commands.json", ".terraform.lock.hcl",
})


def _scope_and_skeleton_substrates(root: Path) -> set[str]:
    """Infer substrates dynamically from ``scope.json`` and ``skeleton.json`` paths."""
    found: set[str] = set()
    scope = _said(_read(root, _P0_SCOPE))
    paths: list[str] = []
    if scope:
        for key in ("inScope", "files", "lockfiles"):
            items = scope.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, str):
                        paths.append(item)
                    elif isinstance(item, dict) and isinstance(item.get("path"), str):
                        paths.append(item["path"])
        subs = scope.get("substrates")
        if isinstance(subs, list):
            for s in subs:
                if isinstance(s, str) and s:
                    found.add(s)
    skeleton = _said(_read(root, "p1_fingerprinting/skeleton.json"))
    if skeleton:
        for f in skeleton.get("files") or []:
            if isinstance(f, dict) and isinstance(f.get("path"), str):
                paths.append(f["path"])

    for p in paths:
        path_obj = Path(p)
        if path_obj.name in _LOCKFILE_NAMES:
            found.add("supply_chain")
        if path_obj.name.startswith("Dockerfile"):
            found.add("infra_policy")
        sub = _SUFFIX_TO_SUBSTRATE.get(path_obj.suffix.lower())
        if sub:
            found.add(sub)
    return found


def _multi_substrate_auto_na(root: Path) -> dict[str, str]:
    """Dynamic multi-substrate tool rule-outs (ADR-0015 / BASANOS-211).

    Computed on read from ``target-profile.json``, ``scope.json``,
    ``skeleton.json``, and ``safety-assumptions.json``—never written into
    ``phase-ledger.json``. Returns ``{}`` on legacy single-substrate EVM
    fixtures so existing golden ledgers stay byte-for-byte identical.
    """
    out: dict[str, str] = {}

    # 1. p4 -> p5 assumption challenges rule-out (iff safety-assumptions.json count == 0)
    assumptions = _said(_read(root, _P4_ASSUMPTIONS))
    if assumptions is not None:
        items = assumptions.get("assumptions")
        count = assumptions.get("count")
        zero_assumptions = (
            (isinstance(items, list) and len(items) == 0)
            or (isinstance(count, int) and not isinstance(count, bool) and count == 0)
        )
        if zero_assumptions:
            reason = f"safety-assumptions.json records 0 assumptions ({_P4_ASSUMPTIONS})"
            out["prepare_assumption_challenges"] = reason
            out["apply_assumption_challenges"] = reason

    # 2. Target-profile multi-substrate rule-outs (only when explicitly multi-substrate)
    raw_profile = _said(_read(root, _P0_PROFILE))
    if raw_profile is None:
        return out

    from audit_core.substrates.protocol import UnknownSubstrateError, normalize_target_profile

    try:
        profile = normalize_target_profile(raw_profile)
    except (ValueError, UnknownSubstrateError):
        return out

    if not profile.multi_substrate_declared:
        return out

    declared_subs = {s.value for s in profile.substrates}
    scope_subs = _scope_and_skeleton_substrates(root)
    active_subs = declared_subs | scope_subs
    sig = profile.signals

    # unsafe_ffi_scan: ruled out iff systems_native not active, OR unsafe == 0
    # (when systems_native was not newly expanded via scope.json beyond target-profile).
    if "systems_native" not in active_subs:
        out["unsafe_ffi_scan"] = f"systems_native not active ({_P0_PROFILE})"
    elif "systems_native" in declared_subs and sig.unsafe_block_count == 0 and "systems_native" not in (scope_subs - declared_subs):
        out["unsafe_ffi_scan"] = f"systems_native has unsafe == 0 ({_P0_PROFILE})"

    # tenant_rls_scan: ruled out iff app_service not active or has zero multi-principal storage
    if "app_service" not in active_subs:
        out["tenant_rls_scan"] = f"app_service not active ({_P0_PROFILE})"
    elif sig.multi_principal_storage_count == 0 and "app_service" not in (scope_subs - declared_subs):
        out["tenant_rls_scan"] = f"app_service has zero multi-principal storage ({_P0_PROFILE})"

    # conservation_scan / pause_coverage_scan: ruled out iff zero ledger/value/pool state machines
    if sig.has_ledger_state_machine is False or (
        "evm_protocol" not in active_subs and sig.has_ledger_state_machine is not True
    ):
        reason = f"zero ledger/value/pool state machines ({_P0_PROFILE})"
        out["conservation_scan"] = reason
        out["pause_coverage_scan"] = reason

    # hw_rtl tools: ruled out iff hw_rtl not active (reopens dynamically if .sv/.v/.il enters scope)
    if "hw_rtl" not in active_subs:
        hw_reason = f"hw_rtl not active ({_P0_PROFILE})"
        out["cdc_and_reset_graph_lens"] = hw_reason
        out["hw_security_datalog_scan"] = hw_reason

    # laplace_trace_inspect / fault_schedule_probe: ruled out iff none of systems_native, supply_chain, or hw_rtl active
    if (
        "systems_native" not in active_subs
        and "supply_chain" not in active_subs
        and "hw_rtl" not in active_subs
    ):
        reason = f"neither systems_native, supply_chain, nor hw_rtl active ({_P0_PROFILE})"
        out["laplace_trace_inspect"] = reason
        out["fault_schedule_probe"] = reason

    # chora_sweep: ruled out iff zero oracle/collateral/curve AND zero coupled queue/retry/lease feedback dynamics
    no_oracle_curve = sig.oracle_or_curve_present is False or (
        "evm_protocol" not in active_subs and sig.oracle_or_curve_present is not True
    )
    no_coupled_feedback = sig.coupled_feedback_dynamics is False or (
        sig.coupled_feedback_dynamics is not True and "evm_protocol" not in active_subs
    )
    if no_oracle_curve and no_coupled_feedback:
        out["chora_sweep"] = (
            f"zero oracle/collateral/curve and zero coupled feedback dynamics ({_P0_PROFILE})"
        )

    # EVM-only tools dynamically ruled out when evm_protocol is absent from active substrates (BASANOS-227).
    # Automatically reopen if scope.json expands to include .sol/.vy files.
    if "evm_protocol" not in active_subs:
        from audit_core.phase_surface import SATISFIED_BY

        evm_reason = f"evm_protocol not active ({_P0_PROFILE})"
        evm_only = (
            # p1 EVM-only fingerprinting
            "abi_fingerprint", "bytecode_arch_viz", "composability_scan",
            "erc_compliance", "forge_coverage", "hardhat_coverage",
            "integration_packs_scan", "metadata_fingerprint", "permit2_scan",
            "read_only_reentrancy", "return_value_assumptions",
            "selector_fingerprint", "storage_layout_diff", "storage_layout_viz",
            "storage_slot_map", "token_compatibility_matrix", "zk_provenance",
            # p2 EVM-only threat modeling
            "cross_chain_code_scan", "cross_instance_invariants",
            "economic_attack_paths", "message_catalog",
            "message_lifecycle_analysis", "oapp_integration_misuse_analysis",
            "scenario_harness_generator", "vm_semantic_diff",
            # p3 EVM-only scanners & aggregate
            "vyper_scan", "bytecode_evm_analysis", "mythril_analysis",
            "smtcheck", "solql_query", "reentrancy", "monotonicity",
            "negative_space", "scan_all",
            *SATISFIED_BY.get("scan_all", ()),
        )
        for tool_name in evm_only:
            out.setdefault(tool_name, evm_reason)

    return out


def auto_na(root: Path) -> dict[str, str]:
    """``{tool: reason}`` for every tool the artifacts under *root* rule out."""
    out: dict[str, str] = {}
    cache: dict[str, dict | None] = {}
    for tool, (name, rule) in RULES.items():
        if name not in cache:
            cache[name] = _said(_read(root, name))
        reason = rule(cache[name] or {})
        if reason:
            out[tool] = f"{reason} ({name})"
    suffixes, seen = _languages(root)
    if seen:
        for suffix, tools in _LANGUAGE_TOOLS.items():
            if suffix not in suffixes:
                out.update(dict.fromkeys(tools, f"no {suffix} source among {seen} file(s) " f"(p1_fingerprinting/skeleton.json)"))
    out.update(_multi_substrate_auto_na(root))
    return out
