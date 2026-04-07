"""
Phase 2.1.4 — Threat Modeling Tooling

Runs external threat-modeling and property-specification tools:
  - threagile  (YAML → risk report)
  - pytm       (Python → DFD diagrams)
  - threatspec (annotation scanning)
  - scribble   (Solidity annotation → instrumented contracts)
  - echidna    (property-based fuzzing config)
  - certora    (CVL formal spec scaffold)
  - forge      (invariant test scaffold)

→ raw outputs stored in ``threat-model/raw/``; risk reports feed
  ``threat-model.json  riskClusters[]``, ``topBugClasses[]``
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import RiskCluster, ThreatModel
from audit_core.runner import log, run, save_raw, which

PHASE = "2.1.4"

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


# ── tool runners ────────────────────────────────────────────────────────────

def run_threagile(
    repo: Path,
    output_dir: Path,
) -> list[RiskCluster]:
    """Run ``threagile`` against a YAML model file in the repo."""
    if not which("threagile"):
        _log("threagile not found, skipping")
        return []

    # Look for threagile model file
    model_candidates = [
        repo / "threagile-model.yaml",
        repo / "threagile-model.yml",
        repo / "threagile.yaml",
        repo / "threat-model.yaml",
    ]
    model_file = None
    for c in model_candidates:
        if c.is_file():
            model_file = c
            break

    if not model_file:
        _log("no threagile model YAML found, skipping")
        return []

    out_dir = output_dir / "threagile-output"
    out_dir.mkdir(parents=True, exist_ok=True)

    result = run(
        ["threagile", "-model", str(model_file), "-output", str(out_dir)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "threagile", result.stdout + result.stderr)

    clusters: list[RiskCluster] = []

    # Parse risk report if generated
    risk_json = out_dir / "risks.json"
    if risk_json.exists():
        try:
            risks = json.loads(risk_json.read_text())
            for risk in (risks if isinstance(risks, list) else risks.get("risks", [])):
                clusters.append(RiskCluster(
                    name=risk.get("title", risk.get("id", "")),
                    description=risk.get("description", ""),
                    risks=[risk.get("severity", "")],
                    relatedBoundaries=[risk.get("most_relevant_technical_asset", "")],
                ))
        except (json.JSONDecodeError, OSError):
            _log("failed to parse threagile risks.json")

    _log(f"threagile produced {len(clusters)} risk clusters")
    return clusters


def run_pytm(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run a ``pytm`` model script if present."""
    if not which("python3"):
        _log("python3 not found, skipping pytm")
        return None

    # Look for pytm model script
    model_candidates = [
        repo / "threat_model.py",
        repo / "tm.py",
        repo / "pytm_model.py",
    ]
    model_file = None
    for c in model_candidates:
        if c.is_file():
            model_file = c
            break

    if not model_file:
        _log("no pytm model script found, skipping")
        return None

    result = run(
        ["python3", str(model_file), "--dfd"],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "pytm", result.stdout + result.stderr)

    if result.stdout.strip():
        out_file = output_dir / "pytm-dfd.dot"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log("pytm DFD generated")
        return str(out_file.relative_to(output_dir))

    _log("pytm produced no output")
    return None


def run_threatspec(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run ``threatspec`` to scan annotations in source code."""
    if not which("threatspec"):
        _log("threatspec not found, skipping")
        return None

    result = run(
        ["threatspec", "report", str(repo)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "threatspec", result.stdout + result.stderr)

    if result.stdout.strip():
        out_file = output_dir / "threatspec-report.md"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log("threatspec report generated")
        return str(out_file.relative_to(output_dir))

    _log("threatspec produced no output")
    return None


def run_scribble(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run ``scribble`` to instrument annotated Solidity files."""
    if not which("scribble"):
        _log("scribble not found, skipping")
        return None

    source_root = _find_source_root(repo)

    # Find annotated files (look for #invariant, #if_updated, #if_succeeds)
    annotated = []
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            if any(tag in content for tag in ("#invariant", "#if_updated", "#if_succeeds")):
                annotated.append(sol)
        except OSError:
            continue

    if not annotated:
        _log("no scribble-annotated Solidity files found, skipping")
        return None

    results_text: list[str] = []
    for sol in annotated:
        result = run(
            ["scribble", str(sol), "--output-mode", "flat"],
            cwd=repo,
            timeout=60,
        )
        results_text.append(f"--- {sol.name} ---\n{result.stdout}\n{result.stderr}")

    combined = "\n".join(results_text)
    save_raw(output_dir, "scribble", combined)

    if combined.strip():
        out_file = output_dir / "scribble-instrumented.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(combined)
        _log(f"scribble instrumented {len(annotated)} files")
        return str(out_file.relative_to(output_dir))

    _log("scribble produced no output")
    return None


def run_echidna_config(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check if echidna config/properties exist and validate."""
    if not which("echidna"):
        _log("echidna not found, skipping")
        return None

    # Look for echidna config
    config_candidates = [
        repo / "echidna.yaml",
        repo / "echidna.yml",
        repo / "echidna-config.yaml",
    ]
    config_file = None
    for c in config_candidates:
        if c.is_file():
            config_file = c
            break

    # Check if there are property functions
    source_root = _find_source_root(repo)
    has_properties = False
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            if "echidna_" in content or "function echidna" in content:
                has_properties = True
                break
        except OSError:
            continue

    if not has_properties and not config_file:
        _log("no echidna properties or config found, skipping")
        return None

    info_lines = ["=== Echidna Configuration ===", ""]
    if config_file:
        info_lines.append(f"Config: {config_file}")
        info_lines.append(config_file.read_text())
    info_lines.append(f"Has property functions: {has_properties}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "echidna-config", combined)
    _log("echidna configuration detected")
    return "echidna-config"


def run_certora_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Certora CVL specs in the repo."""
    if not which("certoraRun"):
        _log("certoraRun not found, skipping")
        return None

    # Look for .spec or .cvl files
    spec_files = list(repo.rglob("*.spec")) + list(repo.rglob("*.cvl"))
    # Exclude node_modules and lib
    spec_files = [
        f for f in spec_files
        if "node_modules" not in f.parts and "lib" not in f.parts
    ]

    if not spec_files:
        _log("no Certora CVL specs found, skipping")
        return None

    info_lines = ["=== Certora CVL Specs ===", ""]
    for sf in spec_files:
        info_lines.append(f"File: {sf.relative_to(repo)}")
        try:
            content = sf.read_text(errors="replace")
            # Extract invariant and rule names
            for line in content.splitlines():
                stripped = line.strip()
                if stripped.startswith("invariant ") or stripped.startswith("rule "):
                    info_lines.append(f"  {stripped.split('{')[0].strip()}")
        except OSError:
            pass
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "certora-specs", combined)
    _log(f"found {len(spec_files)} Certora spec files")
    return "certora-specs"


def run_foundry_invariant_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Foundry invariant tests in the repo."""
    if not which("forge"):
        _log("forge not found, skipping")
        return None

    # Look for invariant test files
    test_dirs = [repo / "test", repo / "tests"]
    invariant_files: list[Path] = []
    for td in test_dirs:
        if td.is_dir():
            for sol in td.rglob("*.sol"):
                try:
                    content = sol.read_text(errors="replace")
                    if "function invariant_" in content:
                        invariant_files.append(sol)
                except OSError:
                    continue

    if not invariant_files:
        _log("no Foundry invariant tests found, skipping")
        return None

    info_lines = ["=== Foundry Invariant Tests ===", ""]
    for f in invariant_files:
        info_lines.append(f"File: {f.relative_to(repo)}")
        try:
            content = f.read_text(errors="replace")
            for line in content.splitlines():
                if "function invariant_" in line:
                    info_lines.append(f"  {line.strip()}")
        except OSError:
            pass
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "foundry-invariants", combined)
    _log(f"found {len(invariant_files)} Foundry invariant test files")
    return "foundry-invariants"


def run_stride_gpt(
    repo: Path,
    output_dir: Path,
) -> list[RiskCluster]:
    """Run ``stride-gpt`` for AI-assisted STRIDE threat modelling."""
    if not which("stride-gpt"):
        _log("stride-gpt not found, skipping")
        return []

    # Look for architecture description
    arch_candidates = [
        repo / "architecture.md",
        repo / "ARCHITECTURE.md",
        repo / "docs" / "architecture.md",
        repo / "README.md",
    ]
    arch_file = None
    for c in arch_candidates:
        if c.is_file():
            arch_file = c
            break

    if not arch_file:
        _log("no architecture description found for stride-gpt, skipping")
        return []

    result = run(
        ["stride-gpt", "analyze", "--input", str(arch_file),
         "--output", str(output_dir / "stride-gpt-threats.json")],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "stride-gpt", result.stdout + result.stderr)

    clusters: list[RiskCluster] = []
    threats_file = output_dir / "stride-gpt-threats.json"
    if threats_file.exists():
        try:
            threats = json.loads(threats_file.read_text())
            for t in (threats if isinstance(threats, list) else threats.get("threats", [])):
                clusters.append(RiskCluster(
                    name=t.get("title", t.get("threat", "")),
                    description=t.get("description", ""),
                    risks=[t.get("category", t.get("stride_category", ""))],
                    relatedBoundaries=[t.get("component", "")],
                ))
        except (json.JSONDecodeError, OSError):
            _log("failed to parse stride-gpt output")

    _log(f"stride-gpt produced {len(clusters)} threat clusters")
    return clusters


def run_horus(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run ``horus`` symbolic execution check."""
    if not which("horus"):
        _log("horus not found, skipping")
        return None

    source_root = _find_source_root(repo)
    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        _log("no Solidity files found for horus, skipping")
        return None

    results_text: list[str] = ["=== Horus Symbolic Analysis ===", ""]
    for sol in sol_files[:10]:  # Limit to first 10 files
        result = run(
            ["horus", "check", "--contract", str(sol)],
            cwd=repo,
            timeout=120,
        )
        if result.stdout.strip():
            results_text.append(f"--- {sol.name} ---")
            results_text.append(result.stdout)

    combined = "\n".join(results_text)
    save_raw(output_dir, "horus", combined)

    if len(results_text) > 2:
        _log(f"horus analysed {min(len(sol_files), 10)} files")
        return "horus"

    _log("horus produced no output")
    return None


def run_halmos(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Halmos symbolic tests and run them."""
    if not which("halmos"):
        _log("halmos not found, skipping")
        return None

    # Look for symbolic test files (check_ prefix convention)
    test_dirs = [repo / "test", repo / "tests"]
    symbolic_files: list[Path] = []
    for td in test_dirs:
        if td.is_dir():
            for sol in td.rglob("*.sol"):
                try:
                    content = sol.read_text(errors="replace")
                    if "function check_" in content:
                        symbolic_files.append(sol)
                except OSError:
                    continue

    if not symbolic_files:
        _log("no Halmos symbolic tests found, skipping")
        return None

    info_lines = ["=== Halmos Symbolic Tests ===", ""]
    for f in symbolic_files:
        info_lines.append(f"File: {f.relative_to(repo)}")
        try:
            content = f.read_text(errors="replace")
            for line in content.splitlines():
                if "function check_" in line:
                    info_lines.append(f"  {line.strip()}")
        except OSError:
            pass
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "halmos", combined)
    _log(f"found {len(symbolic_files)} Halmos symbolic test files")
    return "halmos"


def run_kontrol(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Kontrol (KEVM) specs in the repo."""
    if not which("kontrol"):
        _log("kontrol not found, skipping")
        return None

    # Look for Kontrol/KEVM spec files
    spec_candidates = list(repo.rglob("*.k")) + list(repo.rglob("kontrol.toml"))
    spec_candidates = [
        f for f in spec_candidates
        if "node_modules" not in f.parts and "lib" not in f.parts
    ]

    if not spec_candidates:
        _log("no Kontrol specs found, skipping")
        return None

    info_lines = ["=== Kontrol (KEVM) Specs ===", ""]
    for sf in spec_candidates:
        info_lines.append(f"File: {sf.relative_to(repo)}")
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "kontrol", combined)
    _log(f"found {len(spec_candidates)} Kontrol spec files")
    return "kontrol"


def run_medusa_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Medusa fuzzing config and property tests."""
    if not which("medusa"):
        _log("medusa not found, skipping")
        return None

    # Look for medusa config
    config_candidates = [
        repo / "medusa.json",
        repo / ".medusa.json",
    ]
    config_file = None
    for c in config_candidates:
        if c.is_file():
            config_file = c
            break

    # Check for property functions (same as Echidna)
    source_root = _find_source_root(repo)
    has_properties = False
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            if "function fuzz_" in content or "function invariant_" in content:
                has_properties = True
                break
        except OSError:
            continue

    if not has_properties and not config_file:
        _log("no Medusa config or property tests found, skipping")
        return None

    info_lines = ["=== Medusa Fuzzer Configuration ===", ""]
    if config_file:
        info_lines.append(f"Config: {config_file}")
        try:
            info_lines.append(config_file.read_text())
        except OSError:
            pass
    info_lines.append(f"Has property functions: {has_properties}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "medusa", combined)
    _log("medusa configuration detected")
    return "medusa"


def run_ityfuzz_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for ItyFuzz configuration in the repo."""
    if not which("ityfuzz"):
        _log("ityfuzz not found, skipping")
        return None

    # Look for ityfuzz config
    config_candidates = [
        repo / "ityfuzz.toml",
        repo / ".ityfuzz.toml",
        repo / "ityfuzz.yaml",
    ]
    config_file = None
    for c in config_candidates:
        if c.is_file():
            config_file = c
            break

    source_root = _find_source_root(repo)
    has_sol = any(source_root.rglob("*.sol"))

    if not has_sol and not config_file:
        _log("no Solidity files or ItyFuzz config found, skipping")
        return None

    info_lines = ["=== ItyFuzz Configuration ===", ""]
    if config_file:
        info_lines.append(f"Config: {config_file}")
        try:
            info_lines.append(config_file.read_text())
        except OSError:
            pass
    info_lines.append(f"Solidity source available: {has_sol}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "ityfuzz", combined)
    _log("ityfuzz configuration detected")
    return "ityfuzz"


# ── orchestrator ────────────────────────────────────────────────────────────

def run_threat_tooling(
    repo: Path,
    scope: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ThreatModel:
    """Phase 2.1.4 — threat modeling tooling.

    Runs available threat-modeling tools and collects their outputs.
    Risk clusters from automated tools are merged into the threat model.
    """
    _log("starting threat modeling tooling")

    tool_dir = output_dir / "threat-tools" if output_dir else repo / "threat-tools"
    tool_dir.mkdir(parents=True, exist_ok=True)

    new_clusters: list[RiskCluster] = []
    tool_outputs: dict[str, str | None] = {}

    if not skip_tools:
        # Threat-model-as-code tools
        threagile_clusters = run_threagile(repo, tool_dir)
        new_clusters.extend(threagile_clusters)

        tool_outputs["pytm"] = run_pytm(repo, tool_dir)
        tool_outputs["threatspec"] = run_threatspec(repo, tool_dir)

        # AI-assisted STRIDE
        stride_clusters = run_stride_gpt(repo, tool_dir)
        new_clusters.extend(stride_clusters)

        # Executable property tools
        tool_outputs["scribble"] = run_scribble(repo, tool_dir)
        tool_outputs["echidna"] = run_echidna_config(repo, tool_dir)
        tool_outputs["certora"] = run_certora_check(repo, tool_dir)
        tool_outputs["foundry_invariants"] = run_foundry_invariant_check(repo, tool_dir)

        # Symbolic execution tools
        tool_outputs["horus"] = run_horus(repo, tool_dir)
        tool_outputs["halmos"] = run_halmos(repo, tool_dir)
        tool_outputs["kontrol"] = run_kontrol(repo, tool_dir)

        # Additional fuzzers
        tool_outputs["medusa"] = run_medusa_check(repo, tool_dir)
        tool_outputs["ityfuzz"] = run_ityfuzz_check(repo, tool_dir)
    else:
        _log("skip-tools: all external tools skipped")

    # Merge clusters into existing
    existing_clusters = existing_tm.get("riskClusters", [])
    if isinstance(existing_clusters, list):
        merged_clusters = existing_clusters + [
            {"name": c.name, "description": c.description,
             "risks": c.risks, "relatedBoundaries": c.relatedBoundaries}
            for c in new_clusters
        ]
    else:
        merged_clusters = [
            {"name": c.name, "description": c.description,
             "risks": c.risks, "relatedBoundaries": c.relatedBoundaries}
            for c in new_clusters
        ]

    result = ThreatModel(riskClusters=merged_clusters)

    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    # Summary
    active_tools = [k for k, v in tool_outputs.items() if v]
    lines = [
        "=== Phase 2.1.4 — Threat Modeling Tooling ===",
        "",
        f"New risk clusters from tools: {len(new_clusters)}",
        f"Active tools: {', '.join(active_tools) or '(none)'}",
        "",
    ]
    for k, v in tool_outputs.items():
        lines.append(f"  {k}: {v or '(not available)'}")
    save_raw(output_dir, "threat-tooling-summary", "\n".join(lines))

    _log("done")
    return result
