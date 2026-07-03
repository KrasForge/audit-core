"""
Phase 1.7.3 — Bytecode-Side Architecture Visualization

Runs bytecode-level tools against deployed contract addresses to produce
CFGs and decompilations. Used when source is unavailable.

→ populates ``visualizations.json  cfgs[]`` and ``decompilations[]``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import CfgEntry, DecompilationEntry, Visualizations
from audit_core.runner import log, run, save_raw, which

PHASE = "1.7.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────────

def _extract_addresses(scope: dict) -> list[dict]:
    """Extract deployed addresses from scope.json.

    Returns a list of dicts with ``address`` and ``chainId``.
    Looks in ``scope.chains[].addresses`` or ``scope.target.addresses``.
    """
    results: list[dict] = []

    # scope.chains[].addresses pattern
    chains = scope.get("chains", [])
    for chain in chains:
        chain_id = chain.get("chainId", chain.get("id", 0))
        for addr in chain.get("addresses", []):
            if isinstance(addr, str):
                results.append({"address": addr, "chainId": chain_id})
            elif isinstance(addr, dict):
                results.append({
                    "address": addr.get("address", ""),
                    "chainId": chain_id,
                })

    # scope.target.addresses fallback
    if not results:
        target_addrs = scope.get("target", {}).get("addresses", [])
        for addr in target_addrs:
            if isinstance(addr, str):
                results.append({"address": addr, "chainId": 0})
            elif isinstance(addr, dict):
                results.append({
                    "address": addr.get("address", ""),
                    "chainId": addr.get("chainId", 0),
                })

    # Flat addresses[] fallback
    if not results:
        for addr in scope.get("addresses", []):
            if isinstance(addr, str):
                results.append({"address": addr, "chainId": 0})
            elif isinstance(addr, dict):
                results.append({
                    "address": addr.get("address", ""),
                    "chainId": addr.get("chainId", 0),
                })

    return [r for r in results if r.get("address")]


def _extract_proxy_pattern(fingerprint: dict) -> str:
    """Pull proxy pattern from fingerprint.json (from Phase 1.3.3)."""
    # Check abiFingerprints for proxyPattern
    for abi_fp in fingerprint.get("abiFingerprints", []):
        pattern = abi_fp.get("proxyPattern", "")
        if pattern:
            return pattern
    return fingerprint.get("proxyPattern", "")


def _extract_recovered_selectors(fingerprint: dict, address: str) -> dict[str, str]:
    """Pull selector→name mapping from fingerprint.json for labeling."""
    mapping: dict[str, str] = {}
    for abi_fp in fingerprint.get("abiFingerprints", []):
        if abi_fp.get("address", "").lower() == address.lower() or not abi_fp.get("address"):
            for entry in abi_fp.get("recoveredABI", []):
                sel = entry.get("selector", "")
                name = entry.get("name", "")
                if sel and name:
                    mapping[sel] = name
    return mapping


# ── tool runners ────────────────────────────────────────────────────────────

def run_evm_cfg_builder(
    repo: Path,
    output_dir: Path,
    address: str,
    bytecode_path: Path | None = None,
) -> CfgEntry | None:
    """Run ``evm-cfg-builder`` to extract a CFG from bytecode."""
    if not which("evm-cfg-builder"):
        _log("evm-cfg-builder not found, skipping")
        return None

    target = str(bytecode_path) if bytecode_path else address
    out_file = output_dir / f"evm-cfg-{address}.dot"

    result = run(
        ["evm-cfg-builder", target, "-o", str(out_file)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, f"evm-cfg-builder-{address}",
             result.stdout + result.stderr)

    if out_file.exists() and out_file.stat().st_size > 0:
        _log(f"evm-cfg-builder CFG for {address}")
        return CfgEntry(
            tool="evm-cfg-builder",
            address=address,
            format="dot",
            path=str(out_file.relative_to(output_dir)),
        )

    # Some versions write to stdout
    if result.stdout.strip() and "digraph" in result.stdout.lower():
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log(f"evm-cfg-builder CFG for {address} (stdout)")
        return CfgEntry(
            tool="evm-cfg-builder",
            address=address,
            format="dot",
            path=str(out_file.relative_to(output_dir)),
        )

    _log(f"evm-cfg-builder produced no CFG for {address}")
    return None


def run_ethersolve(
    repo: Path,
    output_dir: Path,
    address: str,
    bytecode_path: Path | None = None,
) -> CfgEntry | None:
    """Run ``ethersolve`` to reconstruct a CFG."""
    if not which("ethersolve"):
        _log("ethersolve not found, skipping")
        return None

    target = str(bytecode_path) if bytecode_path else address
    out_file = output_dir / f"ethersolve-{address}.json"

    result = run(
        ["ethersolve", "-r", target, "-o", str(out_file)],
        cwd=repo,
        timeout=180,
    )
    save_raw(output_dir, f"ethersolve-{address}",
             result.stdout + result.stderr)

    if out_file.exists() and out_file.stat().st_size > 0:
        _log(f"ethersolve CFG for {address}")
        return CfgEntry(
            tool="ethersolve",
            address=address,
            format="json",
            path=str(out_file.relative_to(output_dir)),
        )

    _log(f"ethersolve produced no CFG for {address}")
    return None


def run_ghidra_evm(
    repo: Path,
    output_dir: Path,
    address: str,
    bytecode_path: Path | None = None,
) -> tuple[CfgEntry | None, DecompilationEntry | None]:
    """Run ``ghidra-evm`` for CFG + decompilation."""
    if not which("analyzeHeadless"):
        _log("ghidra (analyzeHeadless) not found, skipping")
        return None, None

    target = str(bytecode_path) if bytecode_path else address
    project_dir = output_dir / "ghidra-projects"
    project_dir.mkdir(parents=True, exist_ok=True)
    project_name = f"evm-{address[:10]}"

    result = run(
        [
            "analyzeHeadless", str(project_dir), project_name,
            "-import", target,
            "-postScript", "EVMDecompile.py",
            "-deleteProject",
        ],
        cwd=repo,
        timeout=300,
    )
    save_raw(output_dir, f"ghidra-evm-{address}",
             result.stdout + result.stderr)

    cfg_entry: CfgEntry | None = None
    decomp_entry: DecompilationEntry | None = None

    # Check for generated files
    cfg_file = output_dir / f"ghidra-cfg-{address}.dot"
    decomp_file = output_dir / f"ghidra-decomp-{address}.c"

    if result.stdout.strip():
        # Save decompilation output
        decomp_file.parent.mkdir(parents=True, exist_ok=True)
        decomp_file.write_text(result.stdout)
        decomp_entry = DecompilationEntry(
            tool="ghidra-evm",
            address=address,
            format="c",
            path=str(decomp_file.relative_to(output_dir)),
        )
        _log(f"ghidra-evm decompilation for {address}")

    if cfg_file.exists() and cfg_file.stat().st_size > 0:
        cfg_entry = CfgEntry(
            tool="ghidra-evm",
            address=address,
            format="dot",
            path=str(cfg_file.relative_to(output_dir)),
        )
        _log(f"ghidra-evm CFG for {address}")

    if not cfg_entry and not decomp_entry:
        _log(f"ghidra-evm produced no output for {address}")

    return cfg_entry, decomp_entry


def run_ethersplay_disasm(
    repo: Path,
    output_dir: Path,
    address: str,
    bytecode_path: Path | None = None,
) -> DecompilationEntry | None:
    """Run ``ethersplay`` (Binary Ninja) for disassembly output."""
    if not which("ethersplay"):
        _log("ethersplay not found, skipping")
        return None

    target = str(bytecode_path) if bytecode_path else address
    out_file = output_dir / f"ethersplay-{address}.txt"

    result = run(
        ["ethersplay", target, "-o", str(out_file)],
        cwd=repo,
        timeout=180,
    )
    save_raw(output_dir, f"ethersplay-{address}",
             result.stdout + result.stderr)

    if out_file.exists() and out_file.stat().st_size > 0:
        _log(f"ethersplay disassembly for {address}")
        return DecompilationEntry(
            tool="ethersplay",
            address=address,
            format="text",
            path=str(out_file.relative_to(output_dir)),
        )

    if result.stdout.strip():
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log(f"ethersplay disassembly for {address} (stdout)")
        return DecompilationEntry(
            tool="ethersplay",
            address=address,
            format="text",
            path=str(out_file.relative_to(output_dir)),
        )

    _log(f"ethersplay produced no output for {address}")
    return None


# ── bytecode file helpers ───────────────────────────────────────────────────

def find_bytecode_file(repo: Path, address: str) -> Path | None:
    """Try to locate a local bytecode file for the given address."""
    candidates = [
        repo / "bytecode" / f"{address}.bin",
        repo / "bytecode" / f"{address}.hex",
        repo / f"{address}.bin",
        repo / f"{address}.hex",
    ]
    for c in candidates:
        if c.is_file():
            return c
    # Search in common artifact directories
    for pattern in (f"*{address[-8:]}*.bin", f"*{address[-8:]}*.hex"):
        found = list(repo.rglob(pattern))
        if found:
            return found[0]
    return None


# ── orchestrator ────────────────────────────────────────────────────────────

def run_bytecode_arch_viz(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Visualizations:
    """Phase 1.7.3 — bytecode-side architecture visualization.

    Returns a :class:`Visualizations` with ``cfgs`` and
    ``decompilations`` populated.  Other Visualizations fields are
    preserved from *existing_viz*.
    """
    _log("starting bytecode-side architecture visualization")

    addresses = _extract_addresses(scope)
    proxy_pattern = _extract_proxy_pattern(fingerprint)

    _log(f"addresses: {len(addresses)}, proxy pattern: {proxy_pattern or '(none)'}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    cfgs: list[CfgEntry] = []
    decompilations: list[DecompilationEntry] = []

    if not skip_tools and addresses:
        for addr_info in addresses:
            addr = addr_info["address"]
            bytecode_file = find_bytecode_file(repo, addr)

            if bytecode_file:
                _log(f"found local bytecode for {addr}: {bytecode_file}")
            else:
                _log(f"no local bytecode for {addr}, tools will use address")

            # CFG extraction
            entry = run_evm_cfg_builder(repo, viz_dir, addr, bytecode_file)
            if entry:
                cfgs.append(entry)

            entry = run_ethersolve(repo, viz_dir, addr, bytecode_file)
            if entry:
                cfgs.append(entry)

            # Decompilation / advanced analysis
            cfg_e, decomp_e = run_ghidra_evm(
                repo, viz_dir, addr, bytecode_file,
            )
            if cfg_e:
                cfgs.append(cfg_e)
            if decomp_e:
                decompilations.append(decomp_e)

            disasm_entry = run_ethersplay_disasm(repo, viz_dir, addr, bytecode_file)
            if disasm_entry:
                decompilations.append(disasm_entry)
    elif skip_tools:
        _log("skip-tools: all external tools skipped")
    else:
        _log("no addresses to analyse")

    # Build result, preserving existing viz fields
    result = Visualizations(cfgs=cfgs, decompilations=decompilations)

    if existing_viz:
        for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams",
                     "storageMaps", "notes"):
            val = existing_viz.get(key)
            if val is not None:
                setattr(result, key, val)

    # Raw summary
    lines = [
        "=== Phase 1.7.3 — Bytecode-Side Architecture Visualization ===",
        "",
        f"Addresses analysed: {len(addresses)}",
        f"Proxy pattern: {proxy_pattern or '(none)'}",
        f"CFGs generated: {len(cfgs)}",
        f"Decompilations generated: {len(decompilations)}",
        "",
    ]
    sections: list[tuple[str, list]] = [("CFGs", cfgs), ("Decompilations", decompilations)]
    for label, items in sections:
        lines.append(f"--- {label} ---")
        for e in items:
            lines.append(f"  [{e.tool}] {e.address} → {e.path} ({e.format})")
        if not items:
            lines.append("  (none)")
        lines.append("")
    save_raw(output_dir, "bytecode-arch-viz", "\n".join(lines))

    _log("done")
    return result
