"""
Phase 3.1.2 — Custom Pattern Matching

Selects and runs Semgrep custom rule sets and custom Slither detectors
based on fingerprint category, attack-surface dependencies, and
threat-model top bug classes.

→ appends ``runs[]`` and ``customRuleSets[]`` to ``static-analysis.json``
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "3.1.2"


# ── SARIF parsing (shared) ────────────────────────────────────────────────

_SARIF_LEVEL_MAP: dict[str, str] = {
    "error": "High",
    "warning": "Medium",
    "note": "Low",
    "none": "Informational",
}


def parse_sarif(raw: str) -> list[StaticAnalysisFinding]:
    """Parse a SARIF JSON string into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    for sarif_run in data.get("runs", []):
        tool_name = (
            sarif_run.get("tool", {}).get("driver", {}).get("name", "")
        )
        for result in sarif_run.get("results", []):
            rule_id = result.get("ruleId", "")
            level = result.get("level", "warning")
            message = result.get("message", {}).get("text", "")
            file_path = ""
            line_no = 0
            locations = result.get("locations", [])
            if locations:
                phys = locations[0].get("physicalLocation", {})
                file_path = phys.get("artifactLocation", {}).get("uri", "")
                line_no = phys.get("region", {}).get("startLine", 0)
            findings.append(StaticAnalysisFinding(
                detector=rule_id or tool_name,
                severity=_SARIF_LEVEL_MAP.get(level, "Medium"),
                file=file_path,
                line=line_no,
                description=message[:500],
                confidence="",
            ))

    return findings

# ── rule-category activation mapping ──────────────────────────────────────

#: Maps fingerprint categories / dependency types / bug classes to
#: Semgrep rule sub-directories under ``$SEMGREP_RULES_DIR/solidity/``.
CATEGORY_TRIGGERS: dict[str, set[str]] = {
    "oracle": {
        # fingerprint.category
        "oracle", "lending", "perp", "derivatives", "yield",
        # dependency types
        "chainlink", "pyth", "band", "api3", "tellor",
        # bug classes
        "oracle-manipulation", "price-manipulation", "stale-price",
    },
    "erc4626": {
        "vault", "erc4626", "yield", "yield-aggregator",
        "first-depositor", "inflation-attack",
    },
    "bridge": {
        "bridge", "cross-chain", "layerzero", "wormhole", "axelar",
        "hyperlane", "ccip",
        "cross-chain-replay", "message-replay",
        "relay", "relayer", "token-bridge", "rate-limit",
        "daily-limit", "withdrawal-limit", "lock-and-mint",
        "burn-and-release",
    },
    "signature": {
        "permit", "meta-tx", "gasless", "eip712", "eip2612",
        "signature-replay", "signature-mallability", "ecrecover",
    },
    "zk": {
        "zk", "zk-snark", "zk-stark", "plonk", "groth16", "circom",
        "noir", "halo2",
        "under-constrained", "fiat-shamir",
    },
    "defi-math": {
        "amm", "dex", "lending", "yield", "staking",
        "rounding", "precision-loss", "first-depositor",
    },
    "evm-edge": {
        "proxy", "upgradeable", "diamond", "transient-storage",
        "storage-collision", "encodepacked",
    },
    "token": {
        "erc20", "erc721", "erc1155", "fee-on-transfer", "rebasing",
        "merkle", "airdrop",
    },
    "access-control": {
        "access-control", "rbac", "ownable", "initializer",
        "uninitialized-proxy", "tx-origin",
    },
    "cross-chain": {
        "bridge", "cross-chain", "layerzero", "wormhole", "axelar",
        "hyperlane", "ccip",
        "nonce-reuse", "gas-limit-manipulation",
    },
    "dos-griefing": {
        "dos", "griefing", "gas-griefing", "block-stuffing",
        "unbounded-loop", "return-bomb", "oog",
        "dos-griefing", "liveness",
    },
    "flash-loan": {
        "flash-loan", "flashloan", "flash", "flash-mint",
        "aave", "dydx", "balancer",
        "flash-loan-manipulation", "callback",
    },
    "read-only-reentrancy": {
        "read-only-reentrancy", "view-reentrancy",
        "cross-contract-reentrancy", "cross-function-reentrancy",
        "reentrancy",
    },
    "accumulation": {
        "accumulation", "fee-accumulation", "rounding-accumulation",
        "donation-attack", "interest-accumulation",
        "dust", "precision-loss",
    },
    "metamorphic": {
        "metamorphic", "create2", "selfdestruct-redeploy",
        "deterministic-deploy", "create2-redeploy",
        "code-replacement",
    },
    "accounting": {
        "lending", "vault", "staking", "yield", "amm", "dex",
        "liquidation", "auction", "bond", "proxy",
        "one-sided-accounting", "mint-burn-mismatch", "counter-desync",
        "accounting-divergence",
    },
    "emergency": {
        "emergency", "pause", "guardian", "timelock",
        "emergency-withdrawal", "emergency-shutdown",
        "dual-path-conflict", "ghost-entry",
    },
}

#: Maps activated categories → slither-audit-core plugin detector names.
#: These run automatically when the category is activated AND the plugin
#: is installed.  Add new detectors here as they are written.
CATEGORY_SLITHER_DETECTORS: dict[str, list[str]] = {
    "emergency": ["audit-core-dual-path-conflict"],
    "bridge": ["audit-core-sliding-window-rate-limit"],
}

#: Default semgrep rules base directory.
DEFAULT_SEMGREP_RULES_DIR = os.path.expanduser("~/semgrep-rules")

#: Bundled rules shipped with the package (fallback).
_BUNDLED_SEMGREP_RULES_DIR = Path(__file__).resolve().parents[4] / "semgrep-rules"


def _slither_plugin_installed() -> bool:
    """Return True if slither-audit-core plugin is importable."""
    try:
        import slither_audit_core  # noqa: F401
        return True
    except Exception:
        return False


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── activation logic ──────────────────────────────────────────────────────

def _collect_tokens(
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
) -> set[str]:
    """Collect all activation tokens from input artefacts (lowercased)."""
    tokens: set[str] = set()

    # fingerprint.category
    cat = fingerprint.get("category", "")
    if cat:
        tokens.add(cat.lower())

    # fingerprint.ercsDetected
    for erc in fingerprint.get("ercsDetected", []):
        if isinstance(erc, str):
            tokens.add(erc.lower())

    # fingerprint.upgradeModel
    um = fingerprint.get("upgradeModel", "")
    if um:
        tokens.add(um.lower())

    # attack-surface dependencies
    for dep in attack_surface.get("dependencies", []):
        dep_type = dep.get("type", "")
        if dep_type:
            tokens.add(dep_type.lower())
        for bf in dep.get("bugFamilies", []):
            if isinstance(bf, str):
                tokens.add(bf.lower())
        # activatedBugFamilies (spec uses this name)
        for bf in dep.get("activatedBugFamilies", []):
            if isinstance(bf, str):
                tokens.add(bf.lower())

    # threat-model topBugClasses
    for bc in threat_model.get("topBugClasses", []):
        if isinstance(bc, dict):
            name = bc.get("bugClass", bc.get("name", ""))
        else:
            name = str(bc)
        if name:
            tokens.add(name.lower())

    return tokens


def select_rule_categories(
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
) -> list[dict]:
    """Determine which custom rule categories to activate.

    Returns a list of ``{"category": str, "reason": str}`` dicts.
    """
    tokens = _collect_tokens(fingerprint, attack_surface, threat_model)
    activated: list[dict] = []

    for category, triggers in sorted(CATEGORY_TRIGGERS.items()):
        hit = tokens & triggers
        if hit:
            activated.append({
                "category": category,
                "reason": f"matched tokens: {', '.join(sorted(hit))}",
            })

    return activated


# ── semgrep custom runner ─────────────────────────────────────────────────

def _parse_semgrep_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse semgrep ``--json`` output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    for r in data.get("results", []):
        findings.append(StaticAnalysisFinding(
            detector=r.get("check_id", ""),
            severity=r.get("extra", {}).get("severity", ""),
            file=r.get("path", ""),
            line=r.get("start", {}).get("line", 0),
            description=r.get("extra", {}).get("message", "")[:500],
            confidence="",
        ))
    return findings


def run_semgrep_category(
    repo: Path,
    category: str,
    rules_dir: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run semgrep with a specific rule category directory."""
    config_path = rules_dir / "solidity" / category
    cmd = ["semgrep", "--config", str(config_path), "--json", "."]

    _log(f"semgrep --config {config_path}")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, f"semgrep-custom-{category}", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep/{category}: {len(findings)} findings")

    return StaticAnalysisRun(
        tool=f"semgrep-custom/{category}",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── custom slither detectors ──────────────────────────────────────────────

def _parse_slither_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse slither JSON output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if isinstance(data, dict):
        detectors = data.get("results", {}).get("detectors", [])
    elif isinstance(data, list):
        detectors = data
    else:
        return findings

    for det in detectors:
        desc = det.get("description", "").strip()
        elements = det.get("elements", [])
        src_file = ""
        src_line = 0
        if elements:
            src_map = elements[0].get("source_mapping", {})
            src_file = src_map.get("filename_relative", "")
            lines = src_map.get("lines", [])
            if lines:
                src_line = lines[0]
        findings.append(StaticAnalysisFinding(
            detector=det.get("check", ""),
            severity=det.get("impact", ""),
            file=src_file,
            line=src_line,
            description=desc[:500],
            confidence=det.get("confidence", ""),
        ))
    return findings


def run_slither_custom_detector(
    repo: Path,
    detector_name: str,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``slither . --detect <detector>`` and parse findings."""
    cmd = ["slither", ".", "--detect", detector_name, "--json", "-", "--no-fail"]

    _log(f"slither --detect {detector_name}")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, f"slither-custom-{detector_name}", combined)

    findings = _parse_slither_json(result.stdout)
    _log(f"slither/{detector_name}: {len(findings)} findings")

    return StaticAnalysisRun(
        tool=f"slither-custom/{detector_name}",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── orchestrator ──────────────────────────────────────────────────────────

# ── CodeQL ────────────────────────────────────────────────────────────────


def run_codeql(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run CodeQL analysis and parse SARIF output."""
    db_dir = repo / "codeql-db"
    sarif_path = repo / "codeql-results.sarif"

    # Create database
    _log("codeql database create")
    create_cmd = [
        "codeql", "database", "create", str(db_dir),
        "--language=solidity", f"--source-root={repo}",
        "--overwrite",
    ]
    result = run(create_cmd, cwd=repo, timeout=600)
    save_raw(output_dir, "codeql-create", (result.stdout or "") + "\n" + (result.stderr or ""))

    if result.returncode != 0:
        _log(f"codeql database create failed (exit {result.returncode})")
        return StaticAnalysisRun(
            tool="codeql", command=" ".join(create_cmd), pathFilters=[], findings=[],
        )

    # Analyze
    _log("codeql database analyze")
    analyze_cmd = [
        "codeql", "database", "analyze", str(db_dir),
        "--format=sarif-latest",
        f"--output={sarif_path}",
    ]
    result = run(analyze_cmd, cwd=repo, timeout=600)
    save_raw(output_dir, "codeql-analyze", (result.stdout or "") + "\n" + (result.stderr or ""))

    findings: list[StaticAnalysisFinding] = []
    if sarif_path.is_file():
        raw = sarif_path.read_text()
        save_raw(output_dir, "codeql-sarif", raw)
        findings = parse_sarif(raw)

    _log(f"codeql: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="codeql",
        command=" ".join(analyze_cmd),
        pathFilters=[],
        findings=findings,
    )

def run_custom_pattern_matching(
    repo: Path,
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    semgrep_rules_dir: str | None = None,
    custom_slither_detectors: list[str] | None = None,
) -> StaticAnalysis:
    """Phase 3.1.2 — run custom pattern matching.

    Selects rule categories based on fingerprint/attack-surface/threat-model,
    runs semgrep with category-specific configs and optional custom slither
    detectors, returns a :class:`StaticAnalysis` with appended runs.
    """
    _log("starting custom pattern matching")

    # ── select categories ───────────────────────────────────────────────
    activated = select_rule_categories(fingerprint, attack_surface, threat_model)
    _log(f"activated categories: {len(activated)}")

    runs: list[StaticAnalysisRun] = []
    custom_rule_sets: list[str] = [a["category"] for a in activated]

    # ── build notes ─────────────────────────────────────────────────────
    note_parts: list[str] = []
    for a in activated:
        note_parts.append(f"{a['category']}: {a['reason']}")
    notes = "; ".join(note_parts) if note_parts else "no custom categories activated"

    if skip_tools:
        _log("skip_tools=True — skipping all external tools")
        return StaticAnalysis(
            runs=runs,
            customRuleSets=custom_rule_sets,
            notes=notes,
        )

    # ── resolve rules dir ───────────────────────────────────────────────
    if semgrep_rules_dir:
        rules_dir = Path(semgrep_rules_dir)
    elif Path(DEFAULT_SEMGREP_RULES_DIR).is_dir():
        rules_dir = Path(DEFAULT_SEMGREP_RULES_DIR)
    elif _BUNDLED_SEMGREP_RULES_DIR.is_dir():
        rules_dir = _BUNDLED_SEMGREP_RULES_DIR
        _log(f"using bundled semgrep rules: {rules_dir}")
    else:
        rules_dir = Path(DEFAULT_SEMGREP_RULES_DIR)

    if not rules_dir.is_dir():
        _log(f"semgrep rules directory not found: {rules_dir} — custom semgrep rules will be skipped")

    # ── semgrep custom rules per category ───────────────────────────────
    if which("semgrep"):
        for a in activated:
            cat = a["category"]
            config_path = rules_dir / "solidity" / cat
            if config_path.is_dir():
                runs.append(
                    run_semgrep_category(repo, cat, rules_dir, output_dir=output_dir)
                )
            else:
                _log(f"semgrep rules dir not found: {config_path} — skipping {cat}")
    else:
        _log("semgrep not found — skipping custom semgrep rules")

    # ── custom slither detectors ────────────────────────────────────────
    detectors = list(custom_slither_detectors or [])

    # Auto-add plugin detectors for activated categories
    if _slither_plugin_installed():
        for a in activated:
            for det in CATEGORY_SLITHER_DETECTORS.get(a["category"], []):
                if det not in detectors:
                    detectors.append(det)
                    _log(f"auto-added slither plugin detector: {det} (via {a['category']})")
    else:
        plugin_dets = {d for dets in CATEGORY_SLITHER_DETECTORS.values() for d in dets}
        needed = {d for a in activated for d in CATEGORY_SLITHER_DETECTORS.get(a["category"], [])}
        if needed:
            _log(f"slither-audit-core plugin not installed — skipping: {', '.join(needed)}")

    if detectors and which("slither"):
        for det in detectors:
            runs.append(
                run_slither_custom_detector(repo, det, output_dir=output_dir)
            )
    elif detectors:
        _log("slither not found — skipping custom detectors")

    # ── CodeQL SARIF analysis ───────────────────────────────────────────
    if which("codeql"):
        runs.append(run_codeql(repo, output_dir=output_dir))
        custom_rule_sets.append("codeql/solidity")
    else:
        _log("codeql not found — skipping")

    total = sum(len(r.findings) for r in runs)
    _log(f"total: {len(runs)} custom runs, {total} findings")

    result = StaticAnalysis(
        runs=runs,
        customRuleSets=custom_rule_sets,
        notes=notes,
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.1.2 — Custom Pattern Matching ===",
        "",
        f"Activated categories: {len(activated)}",
    ]
    for a in activated:
        summary_lines.append(f"  {a['category']}: {a['reason']}")
    summary_lines.append(f"Custom runs: {len(runs)}")
    summary_lines.append(f"Total findings: {total}")
    for r in runs:
        summary_lines.append(f"  {r.tool}: {len(r.findings)} findings")
    summary_lines.append("")
    save_raw(output_dir, "phase-3.1.2-summary", "\n".join(summary_lines))

    return result
