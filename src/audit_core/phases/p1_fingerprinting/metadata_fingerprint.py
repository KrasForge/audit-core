"""
Phase 1.3.1 — Metadata & Compiler Fingerprinting

Bytecode-only path: decode CBOR metadata footer, query Sourcify,
parse local build artifacts → populates fingerprint.metadataFingerprints[]
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path

from audit_core.build_roots import (
    foundry_out_dirs,
    hardhat_build_info_dirs,
    roots_searched_note,
)
from audit_core.models import CborMetadata, ContractMetadataFingerprint, Optimizer
from audit_core.runner import build_info_input_files, log, run, save_raw, which

PHASE = "1.3.1"

#: Raw-output filenames are built from free-text ``scope.json`` labels and
#: addresses; anything outside this class is collapsed so the name can never
#: contain a path separator. (#2855)
_SLUG_RE = re.compile(r"[^a-z0-9]+")

#: A canonical ``0x``-prefixed 20-byte hex EVM address. Used to guard the value
#: before it is interpolated into the Sourcify query string. (#2855)
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

#: The Swarm metadata-hash keys solc has emitted: ``bzzr0`` in 0.4.x (and early
#: 0.5.x), ``bzzr1`` from 0.5.x on. Only ``bzzr1`` was recognised, so a legacy
#: 0.4.x footer — where the Swarm hash is the *only* metadata the contract
#: carries — decoded to an entirely empty CborMetadata, which downstream reads
#: as "metadata stripped / unverifiable deployment". (#3069)
_SWARM_KEYS = ("bzzr1", "bzzr0")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _slug(text: str) -> str:
    """Filename-safe slug for a scope address label. (#2855)

    ``scope.chains[].addresses`` keys are free text — a hierarchical label such
    as ``periphery/Router`` is the natural form. Interpolating one straight into
    the ``save_raw`` filename made the write target a non-existent directory, so
    ``FileNotFoundError`` aborted the whole of Phase 1.3.1 (and a label like
    ``../../pwned`` could write outside ``output_dir``).
    """
    return _SLUG_RE.sub("-", str(text or "").lower()).strip("-")


def _valid_address(address: object) -> bool:
    """True when *address* is a canonical ``0x``-prefixed 20-byte hex string.

    ``scope.json`` is only semi-trusted, so an address that reaches a URL is
    validated first — the same guard ``bytecode_arch_viz`` applies before an
    address reaches a path (#1823). (#2855)
    """
    return isinstance(address, str) and bool(_ADDRESS_RE.match(address))


# ── CBOR footer parsing ────────────────────────────────────────────────────


def _strip_0x(hex_str: str) -> str:
    s = hex_str.strip()
    return s[2:] if s.startswith("0x") or s.startswith("0X") else s


def decode_cbor_metadata(bytecode_hex: str) -> CborMetadata:
    """Decode the CBOR metadata footer appended by solc.

    The last 2 bytes encode the footer length.  We then do minimal
    CBOR map parsing — enough for the fields solc actually emits
    (solc, ipfs, bzzr1/bzzr0, experimental).  This avoids a third-party
    CBOR dependency while covering the real-world encoding.
    """
    return _decode_cbor_metadata_typed(bytecode_hex)[0]


def _decode_cbor_metadata_typed(bytecode_hex: str) -> tuple[CborMetadata, str]:
    """Decode the footer, also reporting which Swarm key carried the hash.

    ``CborMetadata`` has a single Swarm-hash slot, so both ``bzzr0`` (solc
    0.4.x) and ``bzzr1`` (0.5.x+) land in ``bzzr1Hash``; the caller needs the
    key that actually produced it to label ``metadataHashType`` honestly rather
    than reporting every legacy footer as ``bzzr1``. Empty when the footer
    carried no Swarm hash. (#3069)
    """
    raw = _strip_0x(bytecode_hex)
    if len(raw) < 4:
        return CborMetadata(), ""

    try:
        data = bytes.fromhex(raw)
    except ValueError:
        return CborMetadata(), ""

    if len(data) < 2:
        return CborMetadata(), ""

    footer_len = struct.unpack(">H", data[-2:])[0]
    if footer_len == 0 or footer_len + 2 > len(data):
        return CborMetadata(), ""

    cbor_bytes = data[-(footer_len + 2) : -2]
    return _parse_cbor_map(cbor_bytes)


def _parse_cbor_map(data: bytes) -> tuple[CborMetadata, str]:
    """Minimal CBOR map parser for solc metadata footer.

    Solc emits a small top-level map with text-string keys.
    We parse just enough CBOR to extract the known fields.  Returns the
    metadata plus the Swarm key it was keyed under (see
    ``_decode_cbor_metadata_typed``). (#3069)
    """
    result = CborMetadata()
    swarm_key = ""
    if not data:
        return result, swarm_key

    pos = 0

    def _read_uint(b: int, p: int) -> tuple[int, int]:
        """Read a CBOR unsigned integer."""
        additional = b & 0x1F
        if additional < 24:
            return additional, p
        if additional == 24:
            return data[p], p + 1
        if additional == 25:
            return struct.unpack(">H", data[p : p + 2])[0], p + 2
        if additional == 26:
            return struct.unpack(">I", data[p : p + 4])[0], p + 4
        if additional == 27:
            return struct.unpack(">Q", data[p : p + 8])[0], p + 8
        return 0, p

    try:
        first = data[pos]
        pos += 1
        major = first >> 5
        if major != 5:  # not a map
            return result, swarm_key

        n_items, pos = _read_uint(first, pos)

        for _ in range(n_items):
            # key — expect text string (major 3)
            kb = data[pos]
            pos += 1
            k_major = kb >> 5
            if k_major != 3:
                break
            k_len, pos = _read_uint(kb, pos)
            key = data[pos : pos + k_len].decode("utf-8", errors="replace")
            pos += k_len

            # value
            vb = data[pos]
            pos += 1
            v_major = vb >> 5

            if key == "solc" and v_major == 2:  # byte string
                v_len, pos = _read_uint(vb, pos)
                ver_bytes = data[pos : pos + v_len]
                pos += v_len
                if v_len == 3:
                    result.solcVersion = (
                        f"{ver_bytes[0]}.{ver_bytes[1]}.{ver_bytes[2]}"
                    )
                else:
                    # Non-release (nightly/pre-release) solc encodes the
                    # version as a UTF-8 string rather than 3 bytes.
                    result.solcVersion = ver_bytes.decode(
                        "utf-8", errors="replace"
                    )
            elif key == "ipfs" and v_major == 2:
                v_len, pos = _read_uint(vb, pos)
                result.ipfsHash = data[pos : pos + v_len].hex()
                pos += v_len
            elif key in _SWARM_KEYS and v_major == 2:
                v_len, pos = _read_uint(vb, pos)
                # Both Swarm variants share the one bzzr1Hash slot; remember
                # which key it came from so the type isn't invented. (#3069)
                result.bzzr1Hash = data[pos : pos + v_len].hex()
                swarm_key = key
                pos += v_len
            elif key == "experimental" and v_major == 7:
                # simple value: true (0xf5) / false (0xf4)
                additional = vb & 0x1F
                result.experimental = additional == 21  # true
            else:
                # skip unknown value (best effort)
                if v_major in (2, 3):  # byte/text string
                    v_len, pos = _read_uint(vb, pos)
                    pos += v_len
                elif v_major == 0:  # uint
                    _, pos = _read_uint(vb, pos)
                elif v_major == 7:  # simple
                    pass  # already consumed the byte
                else:
                    break  # unknown major type, bail
    except (IndexError, struct.error):
        pass

    return result, swarm_key


# ── bytecode fetching ──────────────────────────────────────────────────────


def _fetch_bytecode_cast(
    address: str, rpc_url: str, repo: Path
) -> str:
    """Fetch runtime bytecode via ``cast code``."""
    cmd = ["cast", "code", address, "--rpc-url", rpc_url]
    result = run(cmd, cwd=repo, timeout=30)
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


# ── Sourcify lookup ────────────────────────────────────────────────────────


def _query_sourcify(
    address: str, chain_id: int, repo: Path
) -> dict:
    """Query Sourcify verification API via curl.

    Returns parsed JSON on success, empty dict on failure.
    """
    url = (
        f"https://sourcify.dev/server/check-by-addresses"
        f"?addresses={address}&chainIds={chain_id}"
    )
    result = run(
        ["curl", "-sf", url],
        cwd=repo,
        timeout=15,
    )
    if result.returncode != 0 or not result.stdout:
        return {}
    try:
        data = json.loads(result.stdout)
        if isinstance(data, list) and data:
            return data[0]
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, IndexError):
        return {}


def _sourcify_match_status(sourcify_data: dict) -> str:
    """Extract match status from Sourcify response.

    Handles both shapes the API returns: the older
    ``chainIds: [{chainId, status}]`` (list of objects) and the current
    ``chainIds: ["1", "5"]`` (list of chain-id strings, with the match status
    at the top level). A string entry must not be treated as an object.
    """
    chain_ids = sourcify_data.get("chainIds", [])
    if not chain_ids:
        status = sourcify_data.get("status", "")
        return status if isinstance(status, str) else ""
    for entry in chain_ids:
        if isinstance(entry, dict):
            status = entry.get("status", "")
            if status:
                return status
        elif isinstance(entry, str):
            # chainIds is a list of chain-id strings; status lives at the top level.
            top = sourcify_data.get("status", "")
            if isinstance(top, str) and top:
                return top
    return ""


# ── local build artifact parsing ───────────────────────────────────────────


def parse_foundry_artifact(artifact_path: Path) -> ContractMetadataFingerprint:
    """Parse a Foundry ``out/`` artifact JSON for compiler metadata."""
    fp = ContractMetadataFingerprint()
    try:
        data = json.loads(artifact_path.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return fp
    if not isinstance(data, dict):
        return fp

    # rawMetadata is a JSON string
    raw_meta = data.get("rawMetadata") or data.get("metadata")
    if isinstance(raw_meta, str):
        try:
            meta = json.loads(raw_meta)
        except json.JSONDecodeError:
            meta = {}
        # a scalar rawMetadata (e.g. "123") parses to a non-dict — coerce to {}
        if not isinstance(meta, dict):
            meta = {}
    elif isinstance(raw_meta, dict):
        meta = raw_meta
    else:
        meta = {}

    if meta:
        # Each nested object may be present-but-null in a malformed artifact;
        # ``or {}`` degrades that to an empty map instead of crashing on ``.get``.
        compiler = meta.get("compiler") or {}
        fp.compilerVersion = compiler.get("version", "")
        fp.language = meta.get("language", "")

        settings = meta.get("settings") or {}
        fp.evmVersion = settings.get("evmVersion", "")

        opt = settings.get("optimizer") or {}
        fp.optimizer = Optimizer(
            enabled=opt.get("enabled", False),
            runs=opt.get("runs", 0),
        )
        # A reading, not a default: this artifact carries the full metadata
        # JSON, where an absent `optimizer` key really does mean solc's default
        # (off). Say so, because the same struct means "unmeasured" on the
        # bytecode-only path. (#3698)
        fp.optimizerSource = "foundry-artifact"

        meta_settings = settings.get("metadata") or {}
        bch = meta_settings.get("bytecodeHash", "")
        if bch:
            fp.metadataHashType = bch

    return fp


def _sibling_build_info_output(build_info_path: Path) -> dict:
    """The compiler output for a build-info *input* file, Hardhat-3 layout.

    Hardhat 3 stopped inlining the standard-json output under ``"output"`` and
    writes it to ``<id>.output.json`` beside the input. Without following that,
    the per-contract loop below never fires on a v3 project and a whole
    compilation unit collapses to one nameless fallback entry — which is how
    the sidecars came to be globbed as build-info files in their own right,
    minting a fingerprint per contract that knew the contract's name and
    nothing else (compiler ``""``, evmVersion ``""``, optimizer off).
    """
    sidecar = build_info_path.with_suffix(".output.json")
    if not sidecar.is_file():
        return {}
    try:
        data = json.loads(sidecar.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return {}
    out = data.get("output") if isinstance(data, dict) else None
    return out if isinstance(out, dict) else {}


def parse_hardhat_build_info(build_info_path: Path) -> list[ContractMetadataFingerprint]:
    """Parse a Hardhat ``artifacts/build-info/*.json`` for compiler metadata."""
    results: list[ContractMetadataFingerprint] = []
    try:
        data = json.loads(build_info_path.read_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return results
    if not isinstance(data, dict):
        return results

    solc_version = data.get("solcVersion", "")
    # Nested objects may be present-but-null in a malformed build-info file;
    # ``or {}`` degrades that to an empty map instead of crashing on ``.get``.
    inp = data.get("input") or {}
    settings = inp.get("settings") or {}
    evm_version = settings.get("evmVersion", "")
    opt = settings.get("optimizer") or {}
    # Keep the settings, not one shared Optimizer: a single instance handed to
    # every fingerprint from this build-info aliased them all, so a later
    # per-contract normalisation (``fp.optimizer.runs = 0``) rewrote the
    # optimizer settings of every other contract in the same compilation unit —
    # exactly the aliasing ContractMetadataFingerprint's default_factory is
    # there to prevent. (#3246)
    opt_enabled = opt.get("enabled", False)
    opt_runs = opt.get("runs", 0)

    # Create one fingerprint per contract in output
    output = data.get("output") or _sibling_build_info_output(build_info_path)
    contracts = output.get("contracts")
    if isinstance(contracts, dict):
        for source_file, file_contracts in contracts.items():
            if not isinstance(file_contracts, dict):
                continue
            for contract_name in file_contracts:
                fp = ContractMetadataFingerprint(
                    compilerVersion=solc_version,
                    evmVersion=evm_version,
                    optimizer=Optimizer(enabled=opt_enabled, runs=opt_runs),
                    optimizerSource="hardhat-build-info",
                    language="Solidity",
                    notes=f"{source_file}:{contract_name}",
                )
                results.append(fp)

    # If no output contracts found, return a single entry with input settings
    if not results:
        fp = ContractMetadataFingerprint(
            compilerVersion=solc_version,
            evmVersion=evm_version,
            optimizer=Optimizer(enabled=opt_enabled, runs=opt_runs),
            optimizerSource="hardhat-build-info",
            language="Solidity",
        )
        results.append(fp)

    return results


def _opt_label(opt: Optimizer | None) -> str:
    """Optimizer settings for a raw-output line, or ``unknown`` when unmeasured.

    ``None`` is not "off": it is a fingerprint whose optimizer settings were
    never recoverable (the bytecode-only path). (#3698)
    """
    if opt is None:
        return "unknown"
    return f"{'on' if opt.enabled else 'off'}({opt.runs})"


# ── local artifact discovery ───────────────────────────────────────────────


def _find_foundry_artifacts(repo: Path) -> list[Path]:
    """Find Foundry build artifacts in out/.

    Every build root's ``out/``, not ``<repo>/out`` alone. A workspace whose
    Foundry projects are all one level down answered the old probe with a
    directory that does not exist, and the phase reported zero compiler
    versions, zero optimizer settings and zero evmVersions for a target that
    pins three different solc profiles. (#3744)
    """
    artifacts = []
    for p in _foundry_artifact_paths(repo):
        # Skip the debug sidecar (``Foo.dbg.json``) and cache. The substring
        # test ``"debug" in p.name.lower()`` that used to sit here also dropped
        # every real in-scope contract whose name contains "debug"
        # (DebugToken.sol, Debuggable.sol, SafeDebug.sol), silently omitting it
        # — and any compiler/optimizer divergence it carried — from the
        # metadata inventory. The precise ``.dbg.`` check already covers the
        # genuine sidecar. (#3070)
        if ".dbg." in p.name or "cache" in p.parts:
            continue
        artifacts.append(p)
    return sorted(set(artifacts))


def _foundry_artifact_paths(repo: Path) -> list[Path]:
    """Every ``*.json`` under every build root's ``out/``. (#3744)"""
    return [p for base in foundry_out_dirs(repo) for p in base.rglob("*.json")]


def _find_hardhat_build_info(repo: Path) -> list[Path]:
    """Find Hardhat build-info files.

    Only the *input* halves. The raw ``*.json`` glob that used to sit here also
    matched Hardhat 3's ``<id>.output.json`` sidecars, which carry
    ``output.contracts`` but neither ``solcVersion`` nor ``input.settings`` — so
    ``parse_hardhat_build_info`` minted a second fingerprint for every contract
    reporting compiler ``""``, evmVersion ``""`` and the optimizer off, and
    stamped it ``buildArtifactMatch=True``.

    Every build root's ``artifacts/build-info``, not ``<repo>/artifacts``
    alone — the Hardhat half of the same root-only blind spot. (#3744)
    """
    files: list[Path] = []
    for bi_dir in hardhat_build_info_dirs(repo):
        files.extend(build_info_input_files(bi_dir))
    return sorted(set(files))


# ── orchestrator ────────────────────────────────────────────────────────────


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure.

    Returns list of dicts: {address, chainId, name?, rpcUrl}

    Each entry also carries its chain's ``rpcUrl`` (``scope.chains[].rpcUrl``,
    the field the p0 provenance/deployment steps already read). The endpoint the
    orchestrator used to read — ``environment["rpcEndpoints"]`` — is a key the
    ``Environment`` model and the environment.json template never contain, so it
    was always empty and the whole documented bytecode-only path was dead code:
    every on-chain address was emitted with an empty CBOR footer, i.e. a
    contract whose metadata is intact read exactly like one whose metadata was
    stripped. Carrying the per-chain URL also stops a multi-chain scope from
    querying an L2 address against the L1 endpoint. (#2732)
    """
    entries: list[dict] = []
    # ``or []`` — an explicit null chains is not covered by get()'s default.
    chains = scope.get("chains") or []
    for chain in chains:
        # scope.json is hand-editable and /scope accepts partial input, so an
        # entry may be a bare address string or null; ``chain.get`` then raised
        # an AttributeError that killed Phase 1.3.1 before the local
        # build-artifact parsing — which needs no scope at all — could run.
        # Skip the malformed entry and keep going, as abi_fingerprint
        # already does. (#3071)
        if not isinstance(chain, dict):
            continue
        chain_id = chain.get("chainId", 0)
        # ``or ""`` — an explicit null rpcUrl is not covered by get()'s default.
        rpc_url = chain.get("rpcUrl", "") or ""
        if not isinstance(rpc_url, str):
            rpc_url = ""
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append({
                        "address": addr, "chainId": chain_id,
                        "name": name, "rpcUrl": rpc_url,
                    })
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({
                        "address": addr, "chainId": chain_id,
                        "rpcUrl": rpc_url,
                    })
    return entries


def run_metadata_fingerprint(
    repo: Path,
    scope: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[ContractMetadataFingerprint]:
    """Phase 1.3.1 — Metadata & Compiler Fingerprinting.

    For bytecode-only targets: fetch bytecode, decode CBOR footer,
    query Sourcify, and compare against local build artifacts.
    """
    _log("starting metadata & compiler fingerprinting")

    results: list[ContractMetadataFingerprint] = []
    # RPC comes from scope.chains[].rpcUrl (see _extract_addresses); the legacy
    # environment["rpcEndpoints"] key — never populated on the Environment model
    # — is kept only as a backward-compatible fallback. (#2732)
    rpc_endpoints = environment.get("rpcEndpoints", []) or []
    default_rpc = rpc_endpoints[0] if rpc_endpoints else ""
    has_cast = not skip_tools and which("cast")
    has_curl = not skip_tools and which("curl")

    # ── on-chain targets ────────────────────────────────────────────────
    addr_entries = _extract_addresses(scope)
    _log(f"found {len(addr_entries)} on-chain addresses")

    for entry in addr_entries:
        address = entry["address"]
        chain_id = entry.get("chainId", 0)
        name = entry.get("name", "")
        _log(f"processing {name or address} (chain {chain_id})")

        # Raw-output filename stem. Both the label and the address are free text
        # out of scope.json, so slug them: a "/" in a label (a hierarchical name
        # such as "periphery/Router") aimed save_raw at a directory that does not
        # exist and the FileNotFoundError killed the whole phase. (#2855)
        raw_label = _slug(name) or _slug(address) or "unnamed"

        fp = ContractMetadataFingerprint(
            address=address,
            chainId=chain_id,
        )

        # Fetch bytecode — prefer this chain's own rpcUrl from scope.json,
        # falling back to the legacy environment endpoint. (#2732)
        bytecode = ""
        rpc_url = entry.get("rpcUrl") or default_rpc
        if has_cast and rpc_url:
            bytecode = _fetch_bytecode_cast(address, rpc_url, repo)
            save_raw(
                output_dir,
                f"bytecode-{raw_label}",
                bytecode,
            )

        # Decode CBOR metadata footer
        if bytecode:
            # The Swarm key travels with the metadata so a solc-0.4.x footer is
            # reported as bzzr0, not relabelled bzzr1. (#3069)
            cbor, swarm_key = _decode_cbor_metadata_typed(bytecode)
            fp.cbor = cbor
            # The footer answers the compiler version and the metadata hash.
            # It does not encode the optimizer settings — they are only in the
            # metadata JSON behind that hash — so this entry's `optimizer`
            # stays None (unmeasured) rather than serialising an unset struct
            # as `{"enabled": false, "runs": 0}`. (#3698)
            fp.optimizerSource = "not-encoded-in-cbor"
            if cbor.solcVersion:
                fp.compilerVersion = cbor.solcVersion
                fp.language = "Solidity"
            if cbor.ipfsHash:
                fp.metadataHash = cbor.ipfsHash
                fp.metadataHashType = "ipfs"
            elif cbor.bzzr1Hash:
                fp.metadataHash = cbor.bzzr1Hash
                fp.metadataHashType = swarm_key or "bzzr1"

            save_raw(
                output_dir,
                f"cbor-{raw_label}",
                (
                    f"solcVersion: {cbor.solcVersion}\n"
                    f"ipfsHash: {cbor.ipfsHash}\n"
                    f"{swarm_key or 'bzzr1'}Hash: {cbor.bzzr1Hash}\n"
                    f"experimental: {cbor.experimental}\n"
                ),
            )

        # Query Sourcify. The address is interpolated into the query string, so
        # only a canonical 0x address is sent: a crafted scope value such as
        # "0xabc&chainIds=137" would otherwise rewrite the chain the lookup asks
        # about, and its answer would be recorded against the wrong one. (#2855)
        if has_curl and chain_id and _valid_address(address):
            sourcify = _query_sourcify(address, chain_id, repo)
            match_status = _sourcify_match_status(sourcify)
            fp.sourcifyMatch = match_status
            save_raw(
                output_dir,
                f"sourcify-{raw_label}",
                json.dumps(sourcify, indent=2),
            )
            if match_status:
                _log(f"  Sourcify: {match_status}")
        elif has_curl and chain_id:
            # Not queried ≠ "not verified": say why, so an empty sourcifyMatch
            # can't be read as a real negative result. (#2855)
            fp.notes = "sourcify not queried: address is not a canonical 0x address"
            _log(f"  skipping Sourcify: non-canonical address {address}")

        results.append(fp)

    # ── local build artifacts ───────────────────────────────────────────
    foundry_artifacts = _find_foundry_artifacts(repo)
    if foundry_artifacts:
        _log(f"found {len(foundry_artifacts)} Foundry artifacts")
        artifact_lines: list[str] = []
        for art in foundry_artifacts:
            art_fp = parse_foundry_artifact(art)
            if art_fp.compilerVersion:
                try:
                    rel = str(art.relative_to(repo))
                except ValueError:
                    rel = art.name
                art_fp.notes = rel
                art_fp.buildArtifactMatch = True
                results.append(art_fp)
                artifact_lines.append(
                    f"{rel}: solc {art_fp.compilerVersion}, "
                    f"evm={art_fp.evmVersion}, "
                    f"opt={_opt_label(art_fp.optimizer)}"
                )
        save_raw(output_dir, "foundry-artifacts", "\n".join(artifact_lines))

    hardhat_infos = _find_hardhat_build_info(repo)
    if hardhat_infos:
        _log(f"found {len(hardhat_infos)} Hardhat build-info files")
        info_lines: list[str] = []
        for bi in hardhat_infos:
            bi_fps = parse_hardhat_build_info(bi)
            for bi_fp in bi_fps:
                bi_fp.buildArtifactMatch = True
                results.append(bi_fp)
                info_lines.append(
                    f"{bi.name}: solc {bi_fp.compilerVersion}, "
                    f"evm={bi_fp.evmVersion}, "
                    f"opt={_opt_label(bi_fp.optimizer)}"
                )
        save_raw(output_dir, "hardhat-build-info", "\n".join(info_lines))

    _log(f"done: {len(results)} fingerprint entries")
    return results


# ── bytecode-tier coverage (#3311) ─────────────────────────────────────────

#: The five Phase-1 fingerprint producers that need deployed bytecode.
BYTECODE_FINGERPRINT_FIELDS = (
    "metadataFingerprints",
    "selectorFingerprints",
    "abiFingerprints",
    "structuralFingerprints",
    "similarityFingerprints",
)


#: The reason four of the five fields carry when the scope declares no address.
_NO_BYTECODE_REASON = (
    "no deployed bytecode in scope (scope.chains[] declares no address), "
    "so this producer had no input. Empty is UNKNOWN, not clean"
)


# How many non-bytecode inputs ``similarity_fingerprint`` actually read.
#
# That producer is registered as "Phase 1.3.5 — Cross-contract similarity
# detection" and runs four buckets: source clones over ``src``/``contracts``,
# self-comparison of the local build artefacts, slither-simil, and the on-chain
# layer. Only the last one needs a deployed address, so stamping the whole field
# with "no deployed bytecode in scope … so this producer had no input" was false
# on every source-only target. On a Hardhat repo with 20 `.sol` files and 11
# first-party artefacts it ran the entire cross-contract comparison and reported
# the wrong one of the two states this stamp exists to tell apart: "did not run"
# instead of "ran and found nothing". (#3690)
def _similarity_local_inputs(
    repo: Path | None, scope: dict | None = None,
) -> tuple[int, int]:
    """``(source files, first-party build artefacts)`` the producer read.

    Counted with the producer's OWN helpers — and with the same *scope*, so the
    stamp cannot drift from what the buckets enumerate. Returns ``(0, 0)`` when
    no repo is available.
    """
    if repo is None:
        return (0, 0)
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        _build_local_registry,
        _find_solidity_sources,
    )

    try:
        return (
            len(_find_solidity_sources(repo, scope)),
            len(_build_local_registry(repo)),
        )
    except OSError:
        return (0, 0)


def _similarity_empty_reason(repo: Path | None, scope: dict | None = None) -> str:
    """Why ``similarityFingerprints`` is empty on an address-free scope. (#3690)"""
    sources, artefacts = _similarity_local_inputs(repo, scope)
    if not sources and not artefacts:
        return _NO_BYTECODE_REASON
    return (
        "no deployed bytecode in scope (scope.chains[] declares no address), so "
        "the on-chain bucket had no input and is UNKNOWN. The source-clone and "
        f"build-artefact buckets DID run, over {sources} source file(s) and "
        f"{artefacts} first-party build artefact(s), and matched nothing at "
        "their thresholds (whole-file normalised-source identity, and 0.5 "
        "selector-set Jaccard between artefacts). Neither bucket measures "
        "near-duplication inside a function body, so a repeated expression or a "
        "copied routine is out of scope for this producer, not absent"
    )


def _no_input_reason(repo: Path | None) -> str:
    """Why a bytecode-tier producer is empty on an address-free scope. (#3744)

    Four of the five producers ALSO have a local-build bucket, so
    :data:`_NO_BYTECODE_REASON` — "this producer had no input" — was only ever
    half the story, and on a workspace with a populated ``out/`` in every
    project root it was the wrong half: the run that prompted this stamped
    "no input" over three build trees holding 491 artefacts, because the finders
    looked in ``<repo>/out`` and the projects are one level down. The stamp now
    names what the artefact search actually covered, so "built, and there is
    nothing of this kind in it" and "the build output was never located" stop
    reading identically.

    Falls back to the bare reason when no *repo* is available, which is what a
    caller that cannot say where it looked should report.
    """
    if repo is None:
        return _NO_BYTECODE_REASON
    return f"{_NO_BYTECODE_REASON}. Local build artefacts: {roots_searched_note(repo)}"


def record_fingerprint_coverage(
    fingerprint: dict, field: str, results: list, scope: dict,
    repo: Path | None = None,
) -> dict:
    """Stamp *why* a bytecode-tier fingerprint list came back empty.

    An empty list is byte-identical to "analysed the bytecode and found nothing
    to report", so on a source-only engagement a whole tier of Phase 1 read as
    covered when it never had an input: five producers wrote ``[]`` and the
    artifact offered no way to tell that apart from a clean survey.

    Writes ``fingerprint.fingerprintCoverage[field]`` when the list is empty, and
    clears the key when it is not, so a later re-run against a scope that *does*
    declare an address does not leave a stale excuse behind. Mutates and returns
    *fingerprint*.

    Also appends *field* to ``fingerprintCoverage["stamped"]``. `{}` legitimately
    means "all five producers reported output" — and it was ALSO what you got
    when the stamp never ran, because none of the five ``run_*_fingerprint``
    functions calls this; all ten call sites are in the CLI/MCP wrapper layer. A
    caller that invokes ``run_abi_fingerprint(...)`` directly — a test, a pack, an
    orchestrator that bypasses both — got `[]` results and `{}` coverage, so the
    artefact said "fully covered" when nothing was recorded. With `stamped`, a
    bare `{}` can only mean "never stamped". (#3566)

    *repo* lets the reason distinguish a producer that had no input at all from
    one whose non-bytecode buckets ran. Only ``similarityFingerprints`` has such
    buckets; the other four in :data:`BYTECODE_FINGERPRINT_FIELDS` are
    bytecode-only, so the argument is optional and changes nothing for them.
    (#3690)
    """
    coverage = fingerprint.get("fingerprintCoverage")
    if not isinstance(coverage, dict):
        coverage = {}
    stamped = coverage.get("stamped")
    stamped = list(stamped) if isinstance(stamped, list) else []
    if field not in stamped:
        stamped.append(field)
    coverage["stamped"] = sorted(stamped)
    if results:
        coverage.pop(field, None)
    else:
        chains = scope.get("chains") or []
        addressed = any(
            isinstance(c, dict) and (c.get("addresses") or c.get("address"))
            for c in chains
        )
        if addressed:
            coverage[field] = (
                "ran against the declared on-chain target(s) and recovered nothing"
            )
        elif field == "similarityFingerprints":
            coverage[field] = _similarity_empty_reason(repo, scope)
        else:
            coverage[field] = _no_input_reason(repo)
    fingerprint["fingerprintCoverage"] = coverage
    return fingerprint
