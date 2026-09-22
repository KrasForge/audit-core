"""
Phase 1.7.3 — Bytecode-Side Architecture Visualization

Runs bytecode-level tools against deployed contract addresses to produce
CFGs and decompilations. Used when source is unavailable.

→ populates ``visualizations.json  cfgs[]`` and ``decompilations[]``
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from audit_core import bytecode_source
from audit_core.models import CfgEntry, DecompilationEntry, Visualizations
from audit_core.phases.p1_fingerprinting._viz_merge import merge_visualizations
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
    #
    # A non-EVM chain entry — a dual-VM bridge names its Tron/Solana side in
    # the same list, with a chainId like "network_id 1 (TVM)" — is skipped, not
    # coerced. Passing it through raw made the `int()` below raise and killed
    # the whole pass. `numeric_chain_id` is the shared reader. (#3801)
    for chain in scope.get("chains") or []:
        if not isinstance(chain, dict):
            continue
        raw = chain.get("chainId") if chain.get("chainId") is not None else chain.get("id", 0)
        cid = bytecode_source.numeric_chain_id(raw)
        if cid is None:
            continue
        _collect(chain.get("addresses", {}), cid)

    # The fallbacks are gated on what SURVIVES the final filter, not on the raw
    # list: a placeholder chain entry (`addresses: {"vault": ""}` — the p0
    # template ships `addresses: {}`, and partly-filled placeholders are common)
    # appended an empty-address row, which suppressed both fallbacks and was then
    # removed by the filter, leaving Phase 1.7.3 with nothing to analyse. (#3006)
    def _kept() -> list[dict]:
        return [r for r in results if r.get("address")]

    # scope.target.addresses fallback
    if not _kept():
        _collect((scope.get("target") or {}).get("addresses", {}), 0)

    # Flat addresses[] fallback
    if not _kept():
        _collect(scope.get("addresses", {}), 0)

    return _kept()


def _extract_proxy_pattern(fingerprint: dict, address: str = "") -> str:
    """The proxy pattern recorded for *address* (from Phase 1.3.3).

    Per address, not global: the first non-empty `proxyPattern` found across ALL
    `abiFingerprints` used to be stamped onto every address in cfg-labels.json,
    so a reviewer reading the labelled CFG of a plain implementation contract was
    told it is a UUPS proxy. With no *address* (the summary line) the first
    pattern is still reported, since that is a whole-target statement. (#3024)
    """
    entries = [e for e in (fingerprint.get("abiFingerprints") or [])
               if isinstance(e, dict)]
    if not address:
        for entry in entries:
            if entry.get("proxyPattern"):
                return str(entry["proxyPattern"])
        return str(fingerprint.get("proxyPattern") or "")

    own = [e for e in entries if _same_address(e.get("address"), address)]
    for entry in own:
        if entry.get("proxyPattern"):
            return str(entry["proxyPattern"])
    # A `proxyPattern` key PRESENT and empty is a positive "not a proxy" for
    # this address; only when nothing is known about it does the target-wide
    # value apply.
    if any("proxyPattern" in e for e in own):
        return ""
    return str(fingerprint.get("proxyPattern") or "")


def _same_address(candidate: object, address: str) -> bool:
    """Case-insensitive address match.

    `.get("address", "")` returns the default only when the KEY IS ABSENT, so a
    present-but-null address returned None and `.lower()` raised — aborting the
    phase during label enrichment, i.e. *after* minutes of ghidra work, with
    visualizations.json never written. (#3009)

    A blank candidate no longer matches everything: artefact-derived
    `AbiFingerprint`s have no address (they carry `name` instead), and treating
    that as a wildcard merged every artefact's selectors into every address's
    label map and let one dependency artefact's `proxyPattern` become the whole
    target's verdict. (#2757)
    """
    if not isinstance(candidate, str) or not candidate:
        return False
    return candidate.lower() == address.lower()


def _extract_recovered_selectors(fingerprint: dict, address: str) -> dict[str, str]:
    """Pull selector→name mapping from fingerprint.json for labeling."""
    mapping: dict[str, str] = {}
    for abi_fp in fingerprint.get("abiFingerprints") or []:
        if not isinstance(abi_fp, dict) or not _same_address(
            abi_fp.get("address"), address
        ):
            continue
        for entry in abi_fp.get("recoveredABI") or []:
            if not isinstance(entry, dict):
                continue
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

    # ``-j`` is required, not optional: EtherSolve's CLI takes the export format as
    # a mandatory exclusive group ``(-j | -H | -s | -d)`` and exits with a usage
    # error if none is given. Omitting it made every real run fail the argument
    # parse, write no ``out_file``, and report the benign-looking "produced no CFG"
    # — the p1 CFG step was a silent no-op even with ethersolve installed. The
    # tests mock ``run`` and fabricate ``out_file``, so they could not catch it.
    result = run(
        ["ethersolve", "-r", "-j", target, "-o", str(out_file)],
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
#
# `REPORT:` is matched WITHOUT a trailing `\b`: `:` is a non-word character, so
# the boundary only held when the next character was a word one — and the normal
# `REPORT: <text>` form has a space there. The line therefore survived, and
# since it contains `;` and `:` it passed the C-like-token gate below, so
# visualizations.json claimed a decompilation for an address where nothing was
# decompiled. (#3012)
_GHIDRA_LOG_RE = re.compile(
    r"^\s*(?:(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL"
    r"|analyzeHeadless|HEADLESS)\b|REPORT:)"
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

    # Gate the stdout fallback on the exit code AND on the text actually looking
    # like a disassembly, as the sibling runners do (`digraph` marker, log-line
    # stripping). Accepting any stdout meant an `ethersplay: error: unrecognized
    # arguments` usage message was written out and recorded as a
    # `DecompilationEntry`, so Phase 1.7.3 reported a disassembly that is an
    # error string — and p1.7.5 / the report then counted it as recovered
    # bytecode coverage. (#3015)
    if result.returncode == 0 and _looks_like_disassembly(result.stdout):
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log(f"ethersplay disassembly for {address} (stdout)")
        return DecompilationEntry(
            tool="ethersplay",
            address=address,
            format="text",
            path=str(out_file.relative_to(output_dir)),
        )

    if result.returncode != 0:
        _log(f"ethersplay exited {result.returncode} for {address}")
    else:
        _log(f"ethersplay produced no output for {address}")
    return None


#: EVM mnemonics that any real disassembly contains within its first lines.
_DISASM_MARKERS = (
    "PUSH", "JUMPDEST", "SSTORE", "SLOAD", "CALLDATALOAD", "MSTORE", "STOP",
    "RETURN", "REVERT",
)


def _looks_like_disassembly(text: str) -> bool:
    """True when *text* carries EVM mnemonics rather than usage/error prose."""
    if not text or not text.strip():
        return False
    if re.search(r"(?im)^\s*(?:usage:|error:|traceback)", text):
        return False
    return any(marker in text for marker in _DISASM_MARKERS)


# ── bytecode file helpers ───────────────────────────────────────────────────

#: Never searched for bytecode: vendored deps and VCS metadata. Build output
#: (`out/`, `artifacts/`) IS searched — that is where compiled bytecode lives.
_SKIP_SEARCH_DIRS = frozenset({
    "node_modules", "lib", "libs", ".git", "vendor",
})


def find_bytecode_file(repo: Path, address: str) -> Path | None:
    """Try to locate a local bytecode file for the given address.

    Deterministic and cheap. `list(repo.rglob(p))[0]` picked an arbitrary match —
    `rglob` yields `os.scandir` order — so a repo holding both
    `deployments/mainnet/0x…12345678.bin` and `test/fixtures/stub-12345678.bin`
    produced the CFG of the real contract on one machine and of the test stub on
    another, with nothing in the artifact saying which. The two rglobs also
    walked the entire tree once per pattern per address. One sorted walk now
    covers both suffixes and skips vendored/build directories. (#3018)
    """
    candidates = [
        repo / "bytecode" / f"{address}.bin",
        repo / "bytecode" / f"{address}.hex",
        repo / f"{address}.bin",
        repo / f"{address}.hex",
    ]
    for c in candidates:
        if c.is_file():
            return c

    suffix = address[-8:].lower()
    matches: list[Path] = []
    for path in repo.rglob("*"):
        if path.suffix.lower() not in (".bin", ".hex") or not path.is_file():
            continue
        rel = path.relative_to(repo)
        if any(part in _SKIP_SEARCH_DIRS for part in rel.parts[:-1]):
            continue
        if suffix in path.name.lower():
            matches.append(path)
    return sorted(matches)[0] if matches else None


def fetch_bytecode(
    address: str, chain_id: int, dest: Path, *, skip_tools: bool = False,
) -> Path | None:
    """Fetch runtime bytecode for *address* via ``cast code``, or ``None``.

    Every tool this module drives — ``evm-cfg-builder``, ``ethersolve -r``,
    ``analyzeHeadless -import``, ``ethersplay`` — takes a FILE path, but with no
    local `.bin`/`.hex` the module handed them the bare 42-char address. Ghidra
    reported "import file does not exist", exited non-zero, and the empty result
    was logged as "produced no CFG" rather than as an input error — so every
    bytecode-only target, exactly the case this phase exists for, yielded an
    empty Phase 1.7.3. The sibling p1 modules already fetch this way. (#2761)
    """
    if skip_tools or not which("cast"):
        return None
    rpc = _rpc_url(chain_id)
    cmd = ["cast", "code", address]
    if rpc:
        cmd += ["--rpc-url", rpc]
    result = run(cmd, cwd=dest.parent if dest.parent.is_dir() else Path.cwd(),
                 timeout=60)
    code = (result.stdout or "").strip()
    if result.returncode != 0 or not code.startswith("0x") or len(code) <= 2:
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(code)
    return dest


def _rpc_url(chain_id: int) -> str:
    """An RPC URL for *chain_id* from the environment, or ``""``."""
    for var in (f"AUDIT_CORE_RPC_{chain_id}", "AUDIT_CORE_RPC_URL", "ETH_RPC_URL"):
        url = os.environ.get(var, "").strip()
        if url:
            return url
    return ""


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
    notes: list[str] = []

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

            # Already normalised by the reader above; the guard keeps a
            # hand-written scope entry from raising here. (#3801)
            chain_id = bytecode_source.numeric_chain_id(
                addr_info.get("chainId")) or 0
            # Per-(address, chain) artifact key: keying on the address alone made
            # the same contract on two chains — an ordinary CREATE2 deploy —
            # overwrite its own outputs while still emitting two entries, so a
            # reviewer comparing mainnet and Optimism CFGs to spot a
            # chain-specific divergence saw the same graph twice. (#3021)
            slot = f"{addr}-chain{chain_id}" if chain_id else addr

            bytecode_file = find_bytecode_file(repo, addr)

            if bytecode_file:
                _log(f"found local bytecode for {addr}: {bytecode_file}")
            else:
                bytecode_file = fetch_bytecode(
                    addr, chain_id, viz_dir / "bytecode" / f"{slot}.hex",
                )
                if bytecode_file:
                    _log(f"fetched bytecode for {addr} (chain {chain_id})")
                else:
                    # Every tool below takes a FILE; handing them a bare address
                    # is an input error, not an empty result. (#2761)
                    msg = (f"no bytecode for {addr}: no local .bin/.hex and "
                           f"`cast code` unavailable or returned none. The "
                           f"tools take a file, so this address was skipped")
                    _log(msg)
                    notes.append(msg)
                    continue

            # CFG extraction
            entry = run_evm_cfg_builder(repo, viz_dir, slot, bytecode_file)
            if entry:
                cfgs.append(entry)

            entry = run_ethersolve(repo, viz_dir, slot, bytecode_file)
            if entry:
                cfgs.append(entry)

            # Decompilation / advanced analysis
            cfg_e, decomp_e = run_ghidra_evm(
                repo, viz_dir, slot, bytecode_file,
            )
            if cfg_e:
                cfgs.append(cfg_e)
            if decomp_e:
                decompilations.append(decomp_e)

            disasm_entry = run_ethersplay_disasm(repo, viz_dir, slot, bytecode_file)
            if disasm_entry:
                decompilations.append(disasm_entry)

            # Enrichment: recovered selector→name mapping + proxy pattern, so the
            # raw CFGs above can be read with meaningful labels. (#1823) The
            # pattern is looked up PER ADDRESS — a global one told the reader
            # that a plain implementation contract is a UUPS proxy. (#3024)
            selectors = _extract_recovered_selectors(fingerprint, addr)
            addr_proxy = _extract_proxy_pattern(fingerprint, addr)
            if selectors or addr_proxy:
                label_index[slot] = {
                    "address": addr,
                    "chainId": chain_id,
                    "proxyPattern": addr_proxy,
                    "selectors": selectors,
                }
    elif skip_tools:
        _log("skip-tools: all external tools skipped")
        notes.append("skip-tools: no bytecode tool ran, so cfgs/decompilations "
                     "are UNKNOWN, not empty")
    else:
        _log("no addresses to analyse")
        notes.append("no on-chain addresses in scope.json: nothing to analyse")

    labels_file = _write_cfg_labels(viz_dir, label_index)
    if labels_file:
        _log(f"wrote CFG labels for {len(label_index)} address(es): {labels_file.name}")

    # Build result, preserving existing viz fields. `flattenedFiles` and `dfgs`
    # were silently dropped from the preservation loop despite the docstring's
    # "Other Visualizations fields are preserved", and `cfgs`/`decompilations`
    # were replaced with the (usually empty) fresh result and written back to the
    # same path — so a re-run with the four binaries absent, or the `--skip-tools`
    # the p1 lead uses routinely, wiped everything a previous run produced. The
    # emptiness also carried no reason, so a consumer could not tell "no tools"
    # from "nothing found" — the "empty ≠ clean" guarantee. (#3028)
    result = Visualizations(cfgs=cfgs, decompilations=decompilations)

    # The hand-maintained list this replaced omitted `storageSlotMap`, so on a
    # source-only target this producer — which has NOTHING to contribute there,
    # and says so two lines up — zeroed the six-key slot map `storage_slot_map`
    # had just written. A tool with nothing to say must never destroy the output
    # of a tool that had something to say; writing zero is not a way to express
    # "not applicable". The shared merge derives the field set from the
    # dataclass, so it cannot omit one. (#3504)
    for key in ("cfgs", "decompilations"):
        if not getattr(result, key) and (existing_viz or {}).get(key):
            notes.append(f"{key} carried forward from the previous run "
                         f"(this run produced none)")
    result = merge_visualizations(
        existing_viz, result, producer="bytecode_arch_viz")

    prior_notes = (existing_viz or {}).get("notes") or ""
    result.notes = "; ".join(x for x in [prior_notes, *notes] if x)

    # Raw summary
    labelled_selectors = sum(len(v["selectors"]) for v in label_index.values())
    lines = [
        "=== Phase 1.7.3: Bytecode-Side Architecture Visualization ===",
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
            lines.append(f"  [{e.tool}] {e.address}: {e.path} ({e.format})")
        if not items:
            lines.append("  (none)")
        lines.append("")
    save_raw(output_dir, "bytecode-arch-viz", "\n".join(lines))

    _log("done")
    return result
