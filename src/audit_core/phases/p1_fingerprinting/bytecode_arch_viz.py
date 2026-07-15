"""
Phase 1.7.3 — Bytecode-Side Architecture Visualization

Runs bytecode-level tools against deployed contract addresses to produce
CFGs and decompilations. Used when source is unavailable.

→ populates ``visualizations.json  cfgs[]`` and ``decompilations[]``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import CfgEntry, DecompilationEntry, Visualizations
from audit_core.runner import log, run, save_raw, which

PHASE = "1.7.3"

#: A canonical ``0x``-prefixed 20-byte hex EVM address. The ``address`` comes
#: from (semi-trusted) ``scope.json`` and is interpolated into artifact
#: filenames; ``Path.relative_to`` only resolves lexically, so a crafted value
#: such as ``"../../x"`` would otherwise let a tool write outside the output
#: directory. Validate before using an address in a path. (#1823)
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _valid_address(address: object) -> bool:
    """True when *address* is a canonical ``0x``-prefixed 20-byte hex string.

    Guards every path built from an address so a crafted value can't escape the
    visualization directory (path traversal).
    """
    return isinstance(address, str) and bool(_ADDRESS_RE.match(address))


# ── helpers ─────────────────────────────────────────────────────────────────

def _extract_addresses(scope: dict) -> list[dict]:
    """Extract deployed addresses from scope.json.

    Returns a list of dicts with ``address`` and ``chainId``.
    Looks in ``scope.chains[].addresses`` or ``scope.target.addresses``.
    ``addresses`` is canonically a ``{name: address}`` dict (see
    ``ChainEntry.addresses``); a list of strings/dicts is also tolerated.
    """
    results: list[dict] = []

    def _collect(addrs: object, chain_id: int) -> None:
        # A dict is the canonical {name: address} form; iterate its values.
        if isinstance(addrs, dict):
            seq: list = list(addrs.values())
        elif isinstance(addrs, (list, tuple)):
            seq = list(addrs)
        else:
            return
        for addr in seq:
            if isinstance(addr, str):
                results.append({"address": addr, "chainId": chain_id})
            elif isinstance(addr, dict):
                results.append({
                    "address": addr.get("address", ""),
                    "chainId": addr.get("chainId", chain_id),
                })

    # scope.chains[].addresses pattern
    for chain in scope.get("chains", []):
        _collect(chain.get("addresses", {}), chain.get("chainId", chain.get("id", 0)))

    # scope.target.addresses fallback
    if not results:
        _collect(scope.get("target", {}).get("addresses", {}), 0)

    # Flat addresses[] fallback
    if not results:
        _collect(scope.get("addresses", {}), 0)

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

    if not _valid_address(address):
        _log(f"evm-cfg-builder: invalid address, skipping: {address!r}")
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

    if not _valid_address(address):
        _log(f"ethersolve: invalid address, skipping: {address!r}")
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


#: Prefixes of ``analyzeHeadless`` progress-log lines. Ghidra prints its
#: INFO/WARN analysis log to stdout even when ``EVMDecompile.py`` recovers no
#: source, so these lines must never be mistaken for decompiled C. (#1823)
_GHIDRA_LOG_RE = re.compile(
    r"^\s*(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL"
    r"|analyzeHeadless|HEADLESS|REPORT:)\b"
)


def _decompilation_from_stdout(stdout: str) -> str:
    """Extract genuine decompiled C from ``analyzeHeadless`` stdout, or ``""``.

    ``analyzeHeadless`` writes its INFO/WARN progress log to stdout regardless of
    whether the post-script produced any decompilation. Strip those log lines and
    only accept what remains when it still carries a C-like token — mirroring the
    ``"digraph"`` marker gate in :func:`run_evm_cfg_builder` — so pure log noise
    is never recorded as recovered source. (#1823)
    """
    if not stdout:
        return ""
    code_lines = [
        line for line in stdout.splitlines()
        if line.strip() and not _GHIDRA_LOG_RE.match(line)
    ]
    code = "\n".join(code_lines).strip()
    if code and any(token in code for token in ("{", "}", ";")):
        return code
    return ""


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

    if not _valid_address(address):
        _log(f"ghidra-evm: invalid address, skipping: {address!r}")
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

    # Decompilation: prefer the file the ``EVMDecompile.py`` post-script writes
    # (parallel to the CFG file handled below). ``analyzeHeadless`` prints its
    # INFO/WARN progress log to stdout even when nothing is decompiled, so only
    # fall back to stdout when it carries a genuine decompilation marker — never
    # record raw headless log noise as recovered source. (#1823)
    if decomp_file.exists() and decomp_file.stat().st_size > 0:
        decomp_entry = DecompilationEntry(
            tool="ghidra-evm",
            address=address,
            format="c",
            path=str(decomp_file.relative_to(output_dir)),
        )
        _log(f"ghidra-evm decompilation for {address}")
    else:
        recovered = _decompilation_from_stdout(result.stdout)
        if recovered:
            decomp_file.parent.mkdir(parents=True, exist_ok=True)
            decomp_file.write_text(recovered)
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

    if not _valid_address(address):
        _log(f"ethersplay: invalid address, skipping: {address!r}")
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


# ── labeling ─────────────────────────────────────────────────────────────────

def _write_cfg_labels(viz_dir: Path, label_index: dict[str, dict]) -> Path | None:
    """Persist the recovered selector/proxy labels used to annotate the CFGs.

    The bytecode CFG/decompilation artifacts are raw (``0x…`` selectors, no
    names). This sidecar maps each recovered selector to its function name and
    records the proxy pattern per address, so the graphs produced by the tool
    runners can be read back with meaningful labels. Returns the written path, or
    ``None`` when there is nothing to label. (#1823)
    """
    if not label_index:
        return None
    labels_file = viz_dir / "cfg-labels.json"
    labels_file.write_text(json.dumps(label_index, indent=2, sort_keys=True))
    return labels_file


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
    # address → {proxyPattern, selectors} used to label the raw CFGs. (#1823)
    label_index: dict[str, dict] = {}

    if not skip_tools and addresses:
        for addr_info in addresses:
            addr = addr_info["address"]
            # ``addr`` comes from (semi-trusted) scope.json and is interpolated
            # into artifact filenames below; skip anything that isn't a canonical
            # address before it can escape ``viz_dir``. (#1823)
            if not _valid_address(addr):
                _log(f"skipping malformed address: {addr!r}")
                continue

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

            # Enrichment: recovered selector→name mapping + proxy pattern, so the
            # raw CFGs above can be read with meaningful labels. (#1823)
            selectors = _extract_recovered_selectors(fingerprint, addr)
            if selectors or proxy_pattern:
                label_index[addr] = {
                    "proxyPattern": proxy_pattern,
                    "selectors": selectors,
                }
    elif skip_tools:
        _log("skip-tools: all external tools skipped")
    else:
        _log("no addresses to analyse")

    labels_file = _write_cfg_labels(viz_dir, label_index)
    if labels_file:
        _log(f"wrote CFG labels for {len(label_index)} address(es): {labels_file.name}")

    # Build result, preserving existing viz fields
    result = Visualizations(cfgs=cfgs, decompilations=decompilations)

    if existing_viz:
        for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams",
                     "storageMaps", "notes"):
            val = existing_viz.get(key)
            if val is not None:
                setattr(result, key, val)

    # Raw summary
    labelled_selectors = sum(len(v["selectors"]) for v in label_index.values())
    lines = [
        "=== Phase 1.7.3 — Bytecode-Side Architecture Visualization ===",
        "",
        f"Addresses analysed: {len(addresses)}",
        f"Proxy pattern: {proxy_pattern or '(none)'}",
        f"CFGs generated: {len(cfgs)}",
        f"Decompilations generated: {len(decompilations)}",
        f"Selectors labelled: {labelled_selectors}",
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
