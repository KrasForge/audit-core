"""
Phase 1.7.2 — Storage Layout Visualization

Runs storage-layout tools against Solidity contracts to produce storage
maps that reveal slot assignments, gap arrays, and upgrade-safety status.

→ populates ``visualizations.json  storageMaps[]``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import StorageMapEntry, Visualizations
from audit_core.runner import log, run, save_raw, which

PHASE = "1.7.2"

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────────

def _find_source_root(repo: Path, environment: dict | None = None) -> Path:
    """Locate the main Solidity source directory."""
    if environment:
        env_root = environment.get("sourceRoot") or ""
        if env_root:
            candidate = repo / env_root
            if candidate.is_dir():
                return candidate
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _is_upgradeable(fingerprint: dict) -> bool:
    """Check if the target uses an upgradeable proxy pattern."""
    model = (fingerprint.get("upgradeModel") or "").lower()
    return bool(model) and model != "none"


def _scope_contracts(scope: dict) -> list[str]:
    """Extract target contract names from scope.json."""
    contracts = scope.get("target", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("scope", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("contracts", [])
    return contracts


def _detect_framework(scope: dict, environment: dict) -> str:
    """Detect build framework (foundry / hardhat)."""
    fw = (environment.get("framework") or "").lower()
    if fw:
        return fw
    fw = (scope.get("target", {}).get("framework") or "").lower()
    return fw


def _contract_names_from_files(source_root: Path, repo: Path) -> list[str]:
    """Extract contract-style names from .sol filenames in source root."""
    names: list[str] = []
    for sol in source_root.rglob("*.sol"):
        rel = sol.relative_to(repo)
        parts = rel.parts
        # Skip test/script/dep files
        if any(p in ("test", "tests", "mock", "mocks", "script", "scripts",
                      "lib", "node_modules") for p in parts):
            continue
        if sol.name.endswith(".t.sol") or sol.name.startswith("Test"):
            continue
        names.append(sol.stem)
    return names


# ── tool runners ────────────────────────────────────────────────────────────

def run_sol2uml_storage(
    repo: Path,
    source_root: Path,
    output_dir: Path,
    contract_names: list[str],
) -> list[StorageMapEntry]:
    """Run ``sol2uml storage`` per contract to generate storage layout SVGs."""
    if not which("sol2uml"):
        _log("sol2uml not found, skipping storage diagrams")
        return []

    entries: list[StorageMapEntry] = []
    targets = contract_names or _contract_names_from_files(source_root, repo)

    for name in targets:
        out_file = output_dir / f"sol2uml-storage-{name}.svg"
        result = run(
            ["sol2uml", "storage", str(source_root), "-c", name, "-o", str(out_file)],
            cwd=repo,
            timeout=120,
        )
        save_raw(output_dir, f"sol2uml-storage-{name}",
                 result.stdout + result.stderr)

        if out_file.exists() and out_file.stat().st_size > 0:
            entries.append(StorageMapEntry(
                tool="sol2uml",
                contract=name,
                format="svg",
                path=str(out_file.relative_to(output_dir)),
            ))
            _log(f"sol2uml storage diagram for {name}")

    if not entries:
        _log("sol2uml storage produced no diagrams")
    return entries


def run_hardhat_storage_layout(
    repo: Path,
    output_dir: Path,
    contract_names: list[str],
) -> list[StorageMapEntry]:
    """Run ``npx hardhat storage-layout`` per contract."""
    if not which("npx"):
        _log("npx not found, skipping hardhat storage-layout")
        return []

    # Check if hardhat.config exists
    has_config = any(
        (repo / name).exists()
        for name in ("hardhat.config.ts", "hardhat.config.js", "hardhat.config.cjs")
    )
    if not has_config:
        _log("no hardhat config found, skipping hardhat storage-layout")
        return []

    entries: list[StorageMapEntry] = []

    for name in contract_names:
        out_file = output_dir / f"hardhat-storage-{name}.json"
        result = run(
            ["npx", "hardhat", "storage-layout", "--contract", name],
            cwd=repo,
            timeout=120,
        )
        save_raw(output_dir, f"hardhat-storage-{name}",
                 result.stdout + result.stderr)

        if result.stdout.strip():
            # Try to validate JSON output
            try:
                json.loads(result.stdout)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(result.stdout)
                entries.append(StorageMapEntry(
                    tool="hardhat-storage-layout",
                    contract=name,
                    format="json",
                    path=str(out_file.relative_to(output_dir)),
                ))
                _log(f"hardhat storage layout for {name}")
            except json.JSONDecodeError:
                # Not JSON — save raw text anyway
                out_file = output_dir / f"hardhat-storage-{name}.txt"
                out_file.write_text(result.stdout)
                entries.append(StorageMapEntry(
                    tool="hardhat-storage-layout",
                    contract=name,
                    format="text",
                    path=str(out_file.relative_to(output_dir)),
                ))
                _log(f"hardhat storage layout for {name} (text fallback)")

    if not entries:
        _log("hardhat storage-layout produced no output")
    return entries


def run_oz_upgrades_validate(
    repo: Path,
    output_dir: Path,
) -> StorageMapEntry | None:
    """Run ``npx @openzeppelin/upgrades-core validate``."""
    if not which("npx"):
        _log("npx not found, skipping OZ upgrades validate")
        return None

    result = run(
        ["npx", "@openzeppelin/upgrades-core", "validate"],
        cwd=repo,
        timeout=180,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "oz-upgrades-validate", combined)

    if combined.strip():
        out_file = output_dir / "oz-upgrades-validate.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(combined)
        _log("OZ upgrades validate completed")
        return StorageMapEntry(
            tool="oz-upgrades-core",
            contract="(all)",
            format="text",
            path=str(out_file.relative_to(output_dir)),
            upgradeBaseline=True,
        )

    _log("OZ upgrades validate produced no output")
    return None


def run_slither_storage_order(
    repo: Path,
    output_dir: Path,
) -> StorageMapEntry | None:
    """Run ``slither . --print variable-order``."""
    if not which("slither"):
        _log("slither not found, skipping variable-order printer")
        return None

    result = run(
        ["slither", ".", "--print", "variable-order"],
        cwd=repo,
        timeout=300,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "slither-variable-order", combined)

    if combined.strip():
        out_file = output_dir / "slither-variable-order.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(combined)
        _log("slither variable-order output saved")
        return StorageMapEntry(
            tool="slither",
            contract="(all)",
            format="text",
            path=str(out_file.relative_to(output_dir)),
        )

    _log("slither variable-order produced no output")
    return None


# ── Soroban / Rust storage scanning ───────────────────────────────────────

_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs")

_RS_PERSISTENT = re.compile(r"\.persistent\(\)")
_RS_TEMPORARY = re.compile(r"\.temporary\(\)")
_RS_INSTANCE = re.compile(r"\.instance\(\)")
_RS_STORAGE_GET = re.compile(r"\.get\s*[:<]")
_RS_STORAGE_SET = re.compile(r"\.set\s*\(")
_RS_STORAGE_HAS = re.compile(r"\.has\s*\(")
_RS_STORAGE_REMOVE = re.compile(r"\.(remove|bump)\s*\(")
_RS_STORAGE_EXTEND_TTL = re.compile(r"\.extend_ttl\s*\(")
_RS_DATAKEY_ENUM = re.compile(
    r"enum\s+(\w*[Kk]ey\w*)\s*\{([^}]*)\}", re.DOTALL
)


def _find_rs_source_root_storage(repo: Path) -> Path:
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _run_soroban_storage_viz(
    repo: Path,
    scope: dict,
    environment: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
) -> Visualizations:
    """Storage layout visualization for Soroban/Rust projects.

    Scans for persistent/temporary/instance storage usage and DataKey enums.
    """
    _log("soroban storage layout visualization")

    source_root = _find_rs_source_root_storage(repo)
    _log(f"source root: {source_root}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    storage_maps: list[StorageMapEntry] = []

    # Scan all .rs files
    rs_files: list[Path] = []
    for rs in source_root.rglob("*.rs"):
        parts = rs.relative_to(repo).parts
        if "target" in parts:
            continue
        rs_files.append(rs)

    persistent_files: list[str] = []
    temporary_files: list[str] = []
    instance_files: list[str] = []
    data_keys: dict[str, list[str]] = {}

    for fpath in rs_files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(fpath.relative_to(repo))
        except ValueError:
            rel = fpath.name

        if _RS_PERSISTENT.search(text):
            persistent_files.append(rel)
        if _RS_TEMPORARY.search(text):
            temporary_files.append(rel)
        if _RS_INSTANCE.search(text):
            instance_files.append(rel)

        for m in _RS_DATAKEY_ENUM.finditer(text):
            enum_name = m.group(1)
            variants = [
                v.strip().split("(")[0].strip()
                for v in m.group(2).split(",")
                if v.strip() and not v.strip().startswith("//")
            ]
            data_keys[f"{rel}::{enum_name}"] = variants

    # Build Mermaid storage diagram
    mermaid_lines = ["classDiagram"]
    if persistent_files or temporary_files or instance_files:
        mermaid_lines.append("    class PersistentStorage {")
        for f in persistent_files:
            mermaid_lines.append(f"        +{f}")
        mermaid_lines.append("    }")
        mermaid_lines.append("    class TemporaryStorage {")
        for f in temporary_files:
            mermaid_lines.append(f"        +{f}")
        mermaid_lines.append("    }")
        mermaid_lines.append("    class InstanceStorage {")
        for f in instance_files:
            mermaid_lines.append(f"        +{f}")
        mermaid_lines.append("    }")

    for key_path, variants in data_keys.items():
        enum_id = key_path.replace("/", "_").replace("::", "_").replace(".", "_")
        mermaid_lines.append(f"    class {enum_id} {{")
        for v in variants:
            mermaid_lines.append(f"        {v}")
        mermaid_lines.append("    }")

    if len(mermaid_lines) > 1:
        mermaid_text = "\n".join(mermaid_lines)
        out_path = viz_dir / "soroban-storage-layout.mmd"
        out_path.write_text(mermaid_text)
        storage_maps.append(StorageMapEntry(
            tool="source-parse",
            contract="soroban-ledger-storage",
            format="mermaid",
            path=str(out_path.relative_to(repo) if output_dir else out_path),
        ))
        _log("generated Mermaid storage diagram")

    result = Visualizations(storageMaps=storage_maps)

    if existing_viz:
        for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams", "notes"):
            val = existing_viz.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 1.7.2 — Soroban Storage Layout ===",
        "",
        f"Source root: {source_root}",
        f"Persistent storage files: {len(persistent_files)}",
        f"Temporary storage files: {len(temporary_files)}",
        f"Instance storage files: {len(instance_files)}",
        f"DataKey enums found: {len(data_keys)}",
        "",
    ]
    for key_path, variants in data_keys.items():
        lines.append(f"  {key_path}: {', '.join(variants)}")
    save_raw(output_dir, "storage-layout-viz", "\n".join(lines))

    _log("done")
    return result


# ── orchestrator ────────────────────────────────────────────────────────────

def run_storage_layout_viz(
    repo: Path,
    scope: dict,
    environment: dict,
    fingerprint: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Visualizations:
    """Phase 1.7.2 — storage layout visualization.

    Returns a :class:`Visualizations` with ``storageMaps`` populated.
    Other Visualizations fields are preserved from *existing_viz*.
    """
    _log("starting storage layout visualization")

    # Soroban dispatch
    framework_env = environment.get("framework", "")
    if framework_env == "soroban":
        return _run_soroban_storage_viz(
            repo, scope, environment, existing_viz,
            output_dir=output_dir,
        )

    source_root = _find_source_root(repo, environment)
    upgradeable = _is_upgradeable(fingerprint)
    contract_names = _scope_contracts(scope)
    framework = _detect_framework(scope, environment)

    _log(f"source root: {source_root}")
    _log(f"upgradeable: {upgradeable}, framework: {framework or '(unknown)'}")
    _log(f"target contracts: {contract_names or '(auto-detect)'}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    storage_maps: list[StorageMapEntry] = []

    if not skip_tools:
        # sol2uml storage — works with any framework
        sol2uml_entries = run_sol2uml_storage(
            repo, source_root, viz_dir, contract_names,
        )
        storage_maps.extend(sol2uml_entries)

        # Hardhat storage layout inspector
        if framework in ("hardhat", ""):
            hh_entries = run_hardhat_storage_layout(repo, viz_dir, contract_names)
            storage_maps.extend(hh_entries)

        # Slither variable-order printer
        entry = run_slither_storage_order(repo, viz_dir)
        if entry:
            storage_maps.append(entry)

        # OZ Upgrades validate — only for upgradeable contracts
        if upgradeable:
            entry = run_oz_upgrades_validate(repo, viz_dir)
            if entry:
                storage_maps.append(entry)
        else:
            _log("not upgradeable, skipping OZ upgrades validate")

        # Mark all entries as upgrade baseline if upgradeable
        if upgradeable:
            for sm in storage_maps:
                sm.upgradeBaseline = True
    else:
        _log("skip-tools: all external tools skipped")

    # Build result, preserving existing viz fields
    result = Visualizations(storageMaps=storage_maps)

    if existing_viz:
        for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams", "notes"):
            val = existing_viz.get(key)
            if val is not None:
                setattr(result, key, val)

    # Raw summary
    lines = [
        "=== Phase 1.7.2 — Storage Layout Visualization ===",
        "",
        f"Source root: {source_root}",
        f"Upgradeable: {upgradeable}",
        f"Framework: {framework or '(unknown)'}",
        f"Target contracts: {contract_names or '(auto-detect)'}",
        f"Storage maps generated: {len(storage_maps)}",
        "",
    ]
    for i, sm in enumerate(storage_maps, 1):
        lines.extend([
            f"--- Storage Map {i} ---",
            f"  Tool: {sm.tool}",
            f"  Contract: {sm.contract}",
            f"  Format: {sm.format}",
            f"  Path: {sm.path}",
            f"  Upgrade baseline: {sm.upgradeBaseline}",
            "",
        ])
    if not storage_maps:
        lines.append("  (no storage maps generated)")
        lines.append("")
    save_raw(output_dir, "storage-layout-viz", "\n".join(lines))

    _log("done")
    return result
