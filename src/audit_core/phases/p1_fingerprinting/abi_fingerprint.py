"""
Phase 1.3.3 — ABI Fingerprinting

Recovers the most plausible contract interface from bytecode, build
artefacts, and on-chain data.  Populates fingerprint.abiFingerprints[]
with recoveredABI, mutability, and proxyPattern.

Three sub-layers:
  1. Selector data from 1.3.2 (offline signature DBs and online resolvers)
  2. Bytecode-to-ABI inference (EVMole, Heimdall)
  3. Build-artefact extraction (Foundry / Hardhat)

The header used to advertise a fourth "Calldata/revert decoders (cast
4byte-decode)" sub-layer plus solc source extraction. Neither exists — ``cast``
is only ever invoked here as ``cast code``, and ``_extract_abi_solc`` was
deleted — so an operator reading this header (or a checklist derived from it)
could close Phase 1 believing revert data had been decoded and solc ABIs
extracted, without running an equivalent step. (#3222)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.build_roots import foundry_out_dirs, hardhat_artifact_dirs
from audit_core.keccak import function_selector, keccak256
from audit_core.models import AbiEntry, AbiFingerprint
from audit_core.runner import log, run, save_raw, which

PHASE = "1.3.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── proxy-pattern detection constants ──────────────────────────────────────

_PROXY_SELECTORS = {
    "5c60da1b": "implementation()",
    "3659cfe6": "upgradeTo(address)",
    "4f1ef286": "upgradeToAndCall(address,bytes)",
    "f851a440": "admin()",
    "8f283970": "changeAdmin(address)",
}

_DIAMOND_SELECTORS = {
    "1f931c1c": "diamondCut((address,uint8,bytes4[])[],address,bytes)",
    "7a0ed627": "facets()",
    "adfca15e": "facetFunctionSelectors(address)",
    "52ef6b2c": "facetAddresses()",
    "cdffacc6": "facetAddress(bytes4)",
}

#: The OpenZeppelin ``UpgradeableBeacon`` shape: implementation() + the
#: upgradeTo(address) it exposes to its owner. `implementation()` on its own is
#: NOT a beacon signal — every factory/registry with a public `implementation`
#: variable has that getter. (#2753)
_BEACON_SELECTORS = {
    "5c60da1b": "implementation()",
    "3659cfe6": "upgradeTo(address)",
}

#: owner() — an `UpgradeableBeacon` is `Ownable`; required alongside
#: `_BEACON_SELECTORS` so the triple is beacon-specific. (#2753)
_OWNER_SELECTOR = "8da5cb5b"

#: ERC-1967 beacon storage slot, keccak256("eip1967.proxy.beacon") - 1. A
#: `BeaconProxy` carries it as a PUSH32 constant, which is the one hard on-chain
#: signal that a contract really is a beacon proxy. (#2753)
_ERC1967_BEACON_SLOT = (
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
)

_UUPS_SELECTORS = {
    "3659cfe6": "upgradeTo(address)",
    "4f1ef286": "upgradeToAndCall(address,bytes)",
    "52d1902d": "proxiableUUID()",
}

#: Raw-output filenames are built from free-text ``scope.json`` labels; anything
#: outside this class is collapsed so the name can never contain a path
#: separator. (#2751)
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    """Filename-safe slug for a scope address label. (#2751)

    ``scope.chains[].addresses`` keys are free text — a forge fully-qualified
    name (``src/Vault.sol:Vault``) is the natural label form. Interpolating one
    straight into the ``save_raw`` filename made the write target a non-existent
    directory, so ``FileNotFoundError`` aborted the entire phase (and a label
    like ``x/../../pwned`` could write outside ``output_dir``).
    """
    return _SLUG_RE.sub("-", str(text or "").lower()).strip("-")


# ── Foundry artefact ABI extraction ───────────────────────────────────────


#: A per-contract forge/hardhat artefact is kilobytes; a solc *build-info* JSON
#: (the whole standard-json input+output for the source tree) routinely runs to
#: tens or hundreds of MB and carries no top-level "abi" key at all. Reading one
#: whole — read_text() plus the parsed object graph — only to return [] is pure
#: memory cost, so anything above the cap is refused before the read. (#2746)
_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024


def _artifact_exceeds_size_cap(artifact_path: Path) -> bool:
    """Whether ``artifact_path`` is too large to be a contract ABI artefact.

    An unstattable path reports False so the reader's own ``except OSError``
    still degrades it to ``[]`` — the size check must never be the thing that
    raises. (#2746)
    """
    try:
        return artifact_path.stat().st_size > _MAX_ARTIFACT_BYTES
    except OSError:
        return False


def extract_abi_from_foundry_artifact(artifact_path: Path) -> list[dict]:
    """Extract the ABI array from a Foundry build artefact JSON."""
    if _artifact_exceeds_size_cap(artifact_path):
        return []
    # Files under out/ are attacker-plantable: a non-UTF8 payload raises
    # UnicodeDecodeError from read_text() and a top-level JSON array (e.g. [])
    # makes data.get() an AttributeError — both must degrade, not crash. (#1796)
    try:
        data = json.loads(artifact_path.read_text())
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    abi = data.get("abi")
    if isinstance(abi, list):
        return abi
    return []


# ── Hardhat artefact ABI extraction ───────────────────────────────────────



def _artifact_contract_name(artifact_path: Path) -> str:
    """The contract name a build artefact declares, or its file stem.

    Hardhat writes `contractName`; Foundry records the source→contract mapping in
    `metadata.settings.compilationTarget`. Without a name an artefact-derived
    fingerprint carried only an empty `address`, which consumers read as a
    wildcard. (#2757)
    """
    try:
        data = json.loads(artifact_path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return artifact_path.stem
    if not isinstance(data, dict):
        return artifact_path.stem
    name = data.get("contractName")
    if isinstance(name, str) and name:
        return name
    metadata = data.get("metadata")
    if isinstance(metadata, dict):
        settings = metadata.get("settings")
        if isinstance(settings, dict):
            target = settings.get("compilationTarget")
            if isinstance(target, dict) and target:
                first = next(iter(target.values()))
                if isinstance(first, str) and first:
                    return first
    return artifact_path.stem

def extract_abi_from_hardhat_artifact(artifact_path: Path) -> list[dict]:
    """Extract the ABI array from a Hardhat build artefact JSON."""
    # Same build-info size guard as the Foundry reader — hardhat writes its
    # build-info under artifacts/ too. (#2746)
    if _artifact_exceeds_size_cap(artifact_path):
        return []
    # Same defensive posture as the Foundry reader: a non-UTF8 file
    # (UnicodeDecodeError) or a non-object top-level JSON must degrade to []
    # rather than escape the except and crash run_abi_fingerprint. (#1796)
    try:
        data = json.loads(artifact_path.read_text())
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    abi = data.get("abi")
    if isinstance(abi, list):
        return abi
    return []


# ── ABI → AbiEntry conversion ─────────────────────────────────────────────


def _canonical_type(param: dict) -> str:
    """Return the canonical type string for a single ABI parameter.

    Expands ``tuple`` / ``tuple[]`` / ``tuple[N]`` into their parenthesised
    component types (recursively, for nested tuples) so the derived selector /
    topic0 matches the real on-chain value. Joining the raw ``type`` strings
    instead emits the literal word ``tuple`` — e.g. ``swap(tuple)`` or
    ``diamondCut(tuple[],address,bytes)`` — which hashes to the wrong 4-byte
    selector and corrupts the selector-keyed dedup / proxy intersection. (#1796)
    """
    typ = param.get("type", "")
    if isinstance(typ, str) and typ.startswith("tuple"):
        components = param.get("components")
        if not isinstance(components, list):
            components = []
        inner = ",".join(
            _canonical_type(c) for c in components if isinstance(c, dict)
        )
        suffix = typ[len("tuple"):]  # "" | "[]" | "[N]"
        return f"({inner}){suffix}"
    return typ if isinstance(typ, str) else ""


def abi_to_entries(abi: list[dict], source: str) -> list[AbiEntry]:
    """Convert a standard Solidity ABI array to a list of AbiEntry."""
    entries: list[AbiEntry] = []
    for item in abi:
        # ABI arrays from non-authoritative sources (Heimdall, hand-crafted)
        # can carry non-dict members / null "inputs" / bare-string params;
        # normalise defensively instead of crashing the phase. (#1796)
        if not isinstance(item, dict):
            continue
        typ = item.get("type", "function")
        if typ not in ("function", "event", "error", "receive", "fallback"):
            continue

        name = item.get("name", "")
        raw_inputs = item.get("inputs")
        if not isinstance(raw_inputs, list):
            raw_inputs = []
        raw_outputs = item.get("outputs")
        if not isinstance(raw_outputs, list):
            raw_outputs = []
        inputs = [
            {"name": inp.get("name", ""), "type": inp.get("type", "")}
            for inp in raw_inputs
            if isinstance(inp, dict)
        ]
        outputs = [
            {"name": out.get("name", ""), "type": out.get("type", "")}
            for out in raw_outputs
            if isinstance(out, dict)
        ]
        mutability = item.get("stateMutability", "")

        # Build the canonical text signature. Indexed params still count toward
        # an event's canonical signature, so all input types are included; tuple
        # params are expanded to their component types (see _canonical_type).
        sig_text = ""
        topic0 = ""
        if name and typ in ("function", "event", "error"):
            param_types = ",".join(
                _canonical_type(inp) for inp in raw_inputs if isinstance(inp, dict)
            )
            canonical = f"{name}({param_types})"
            if typ == "function":
                # Store the real 4-byte selector (8 hex chars) so proxy-pattern
                # detection and recoveredABI intersect the hex selector tables —
                # the canonical signature text never did. (#911)
                sig_text = function_selector(canonical)
            elif typ == "event":
                # topic0 = keccak256(eventSignature), full 32 bytes — but only
                # for a non-anonymous event. An anonymous event emits no topic0
                # at all (its first log topic is the first indexed argument), so
                # recording the hash fabricates a value that can never match a
                # real receipt log; withhold it instead. (#2992)
                if not item.get("anonymous"):
                    topic0 = keccak256(canonical.encode("utf-8")).hex()
            else:  # error → 4-byte selector, same derivation as functions.
                sig_text = function_selector(canonical)

        entries.append(
            AbiEntry(
                selector=sig_text,
                topic0=topic0,
                name=name,
                type=typ,
                inputs=inputs,
                outputs=outputs,
                mutability=mutability,
                source=source,
            )
        )
    return entries


# ── selectors → ABI entries (from 1.3.2 data) ─────────────────────────────


def _split_param_types(params: str) -> list[str]:
    """Split a canonical parameter list on *top-level* commas. (#2747)

    A struct parameter renders as a parenthesised component list — the normal
    4byte-directory / selector-database form — so a plain ``split(",")`` shreds
    ``(address,uint8,bytes4[])[]`` into three bogus types. Commas nested inside
    parentheses (or array brackets) belong to the enclosing type and must not
    split it. Unbalanced closers clamp at depth 0 rather than going negative, so
    a malformed signature degrades instead of splitting at the wrong place.
    """
    types: list[str] = []
    current: list[str] = []
    depth = 0
    for ch in params:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(depth - 1, 0)
        if ch == "," and depth == 0:
            types.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    types.append("".join(current).strip())
    return [t for t in types if t]


def selectors_to_abi_entries(
    selector_fingerprints: list[dict],
) -> list[AbiEntry]:
    """Build AbiEntry stubs from 1.3.2 detectedSelectors.

    Each resolved selector becomes an entry with name parsed from signature.
    """
    entries: list[AbiEntry] = []
    seen: set[str] = set()

    for sf in selector_fingerprints:
        for ds in sf.get("detectedSelectors", []):
            sel = ds.get("selector", "")
            if sel in seen:
                continue
            seen.add(sel)

            sigs = ds.get("signatures", [])
            if not sigs:
                entries.append(
                    AbiEntry(
                        selector=sel,
                        name="",
                        type="function",
                        source="selector-only",
                    )
                )
                continue

            # Use first signature
            sig = sigs[0]
            name_match = re.match(r"^([^(]+)\(", sig)
            name = name_match.group(1) if name_match else sig

            # Parse parameter types from the signature: everything between the
            # first "(" and the LAST ")", split on top-level commas. The old
            # r"\(([^)]*)\)" stopped at the first inner ")", so a struct param —
            # diamondCut((address,uint8,bytes4[])[],address,bytes) — captured
            # only "(address,uint8,bytes4[]" and yielded a bogus "(address" type
            # with the trailing ",address,bytes" silently dropped. (#2747)
            open_at = sig.find("(")
            close_at = sig.rfind(")")
            param_types = (
                sig[open_at + 1 : close_at] if 0 <= open_at < close_at else ""
            )
            inputs = [
                {"name": "", "type": t} for t in _split_param_types(param_types)
            ]

            entries.append(
                AbiEntry(
                    selector=sel,
                    name=name,
                    type="function",
                    inputs=inputs,
                    source=ds.get("source", "selector-lookup"),
                )
            )

    return entries


# ── mutability inference from bytecode ─────────────────────────────────────


def infer_mutability_from_bytecode(bytecode_hex: str) -> dict:
    """Infer a rough mutability summary from bytecode opcodes.

    Iterates real opcodes via :func:`disassemble` (which skips PUSH immediate
    data) rather than scanning raw bytes — otherwise a 0x55 / 0xf4 / 0xfa / 0x34
    byte sitting *inside a PUSH constant* (present in nearly every contract) is
    mistaken for an SSTORE / DELEGATECALL / STATICCALL / CALLVALUE opcode, so a
    pure-view contract falsely reports state writes and a false delegatecall
    flips proxy detection to "transparent". (#908)

    Returns {"hasStateWrite": bool, "hasPayable": bool,
             "hasDelegatecall": bool, "hasStaticcall": bool}.
    """
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        disassemble,
    )

    _SSTORE, _CALLVALUE, _DELEGATECALL, _STATICCALL = 0x55, 0x34, 0xF4, 0xFA
    opcodes = {op for _off, op, _imm in disassemble(bytecode_hex)}
    return {
        "hasStateWrite": _SSTORE in opcodes,
        "hasPayable": _CALLVALUE in opcodes,
        "hasDelegatecall": _DELEGATECALL in opcodes,
        "hasStaticcall": _STATICCALL in opcodes,
    }


# ── proxy pattern detection ───────────────────────────────────────────────


def detect_proxy_pattern(
    selectors: list[str],
    bytecode_hex: str = "",
    bytecode_info: dict | None = None,
) -> str:
    """Detect proxy pattern from selectors and bytecode.

    ``bytecode_info`` is an already-computed
    :func:`infer_mutability_from_bytecode` result for ``bytecode_hex``. Pass it
    when the caller already holds one so the runtime is not disassembled a
    second time for the single delegatecall flag the fallback below reads.
    (#3220)

    Returns one of: 'transparent', 'uups', 'beacon', 'diamond',
                    'minimal-proxy', 'none'.
    """
    sel_set = set(selectors)

    raw_code = bytecode_hex.strip()
    if raw_code.startswith(("0x", "0X")):
        raw_code = raw_code[2:]
    raw_code = raw_code.lower()

    # Diamond (EIP-2535)
    diamond_overlap = sel_set & set(_DIAMOND_SELECTORS.keys())
    if len(diamond_overlap) >= 2:
        return "diamond"

    proxy_overlap = sel_set & set(_PROXY_SELECTORS.keys())

    # Beacon (ERC-1967) — keyed on a beacon-specific signal, not on the absence
    # of other proxy selectors. The old rule ("implementation() present and no
    # more than one proxy selector") degenerated to "implementation() and
    # nothing else", so every factory/registry with a public `implementation`
    # variable was declared a beacon proxy, while the canonical OpenZeppelin
    # `UpgradeableBeacon` — which also exposes upgradeTo(address) — was missed
    # entirely. Require either the ERC-1967 beacon slot in the bytecode or the
    # full UpgradeableBeacon triple; a lone getter now yields no proxy verdict
    # at all. (#2753)
    if _ERC1967_BEACON_SLOT in raw_code:
        return "beacon"
    if (
        sel_set >= set(_BEACON_SELECTORS) | {_OWNER_SELECTOR}
        and "52d1902d" not in sel_set  # proxiableUUID → UUPS, not a beacon
        and "f851a440" not in sel_set  # admin() → transparent, not a beacon
    ):
        return "beacon"

    # Transparent proxy — has admin + implementation + upgrade but NOT proxiableUUID
    if len(proxy_overlap) >= 3 and "52d1902d" not in sel_set:
        return "transparent"

    # UUPS — has proxiableUUID or upgrade selectors without admin
    uups_overlap = sel_set & set(_UUPS_SELECTORS.keys())
    if "52d1902d" in sel_set:  # proxiableUUID
        return "uups"
    if len(uups_overlap) >= 2 and "f851a440" not in sel_set:
        return "uups"

    # Minimal proxy (EIP-1167) from bytecode
    if raw_code.startswith("363d3d373d3d3d363d73"):
        return "minimal-proxy"

    # Check bytecode for delegatecall as a fallback hint. Reuse the caller's
    # disassembly when it has one: run_abi_fingerprint computes the identical
    # dict for its mutability summary, so a 24 KB runtime matching no proxy
    # selector table — the common case, which is exactly what reaches this
    # line — was walked twice per address, materialising ~20 000 instruction
    # tuples each pass for a result that could not differ. A falsy dict counts
    # as "not precomputed" and is recomputed, so an empty mapping can never
    # silently suppress the delegatecall check. (#3220)
    if bytecode_hex:
        info = bytecode_info or infer_mutability_from_bytecode(bytecode_hex)
        if info.get("hasDelegatecall") and proxy_overlap:
            return "transparent"

    return "none"


# ── EVMole integration ─────────────────────────────────────────────────────


def evmole_available() -> bool:
    """Whether the EVMole bindings are importable."""
    from importlib.util import find_spec

    try:
        return find_spec("evmole") is not None
    except (ImportError, ValueError):
        return False


def _run_evmole(bytecode_hex: str) -> list[AbiEntry]:
    """Recover selectors, argument types and mutability with EVMole.

    Consumed as a **library**, not a subprocess. EVMole has never published an
    executable — its npm, PyPI and crates.io packages are all bindings, and
    ``cargo install evmole`` fails outright with "has no binaries" — so the
    previous ``evmole -s -a <hex>`` subprocess (and the ``which("evmole")`` gate
    in front of it) could never fire on any machine, however the tool was
    installed. Going through the bindings also yields ``mutability``, which the
    line-oriented stdout parse threw away.

    Note EVMole cannot recover *names* — they are not in the bytecode — so
    entries carry a selector, argument types and mutability, and are merged with
    a name-bearing source (heimdall, a fetched ABI) downstream.
    """
    try:
        from evmole import contract_info
    except ImportError:
        return []

    raw = bytecode_hex.strip()
    if not raw:
        return []
    if not raw.startswith(("0x", "0X")):
        raw = f"0x{raw}"

    try:
        info = contract_info(
            raw, selectors=True, arguments=True, state_mutability=True
        )
    except Exception:  # malformed bytecode — degrade, never crash
        return []

    entries: list[AbiEntry] = []
    for fn in getattr(info, "functions", None) or []:
        sel = str(getattr(fn, "selector", "") or "").strip().lower()
        # Strip a 0x prefix without lstrip("0x"), which would also eat leading
        # 0/x chars of selectors like 06fdde03 (name()).
        if sel[:2] == "0x":
            sel = sel[2:]
        if not sel:
            continue

        args = str(getattr(fn, "arguments", "") or "")
        inputs = [
            {"name": "", "type": t.strip()} for t in args.split(",") if t.strip()
        ]

        entries.append(
            AbiEntry(
                selector=sel,
                name="",
                type="function",
                inputs=inputs,
                mutability=str(getattr(fn, "state_mutability", "") or ""),
                source="evmole",
            )
        )

    return entries


# ── Heimdall integration ──────────────────────────────────────────────────


def _run_heimdall_abi(bytecode_hex: str, repo: Path) -> list[AbiEntry]:
    """Run Heimdall decompile to recover ABI entries."""
    raw = bytecode_hex.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]

    result = run(
        ["heimdall", "decompile", "--abi-out", raw],
        cwd=repo,
        timeout=60,
    )
    if result.returncode != 0 or not result.stdout:
        return []

    # Heimdall --abi-out outputs JSON ABI
    try:
        abi = json.loads(result.stdout)
        if isinstance(abi, list):
            return abi_to_entries(abi, "heimdall")
    except json.JSONDecodeError:
        pass

    return []


# ── file finders ───────────────────────────────────────────────────────────


#: Build-artefact source paths that are never the audit target: dependency
#: trees, tests, mocks and scripts. A forge/hardhat artefact records the source
#: it was compiled from, and those compiled from these paths must not become an
#: AbiFingerprint. (#2646)
_NON_TARGET_ARTIFACT_PARTS = frozenset({
    "lib", "libs", "node_modules", "test", "tests", "mock", "mocks",
    "script", "scripts", "forge-std",
})


def _artifact_is_in_scope(path: Path, root: Path, scope: dict) -> bool:
    """Whether a build artefact belongs to the audited source. (#2646)

    ``run_abi_fingerprint`` receives ``scope`` and never consulted it, so every
    artefact under ``out/`` — including everything compiled from ``lib/``,
    ``node_modules/``, ``test/`` and explicitly out-of-scope paths — became an
    ``AbiFingerprint``, drowning the real contracts and attributing third-party
    ABI surface to the target.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = Path(path.name)
    parts = list(rel.parts)
    # forge lays out `out/<Source.sol>/<Contract>.json`, so the source file name
    # (and any directory above it) carries the provenance.
    if any(part.split(".")[0] in _NON_TARGET_ARTIFACT_PARTS for part in parts):
        return False
    if any(part in _NON_TARGET_ARTIFACT_PARTS for part in parts):
        return False
    if any(part.endswith(".t.sol") or part.startswith("Test") for part in parts):
        return False
    name = str(rel)
    out_scope = [str(x) for x in (scope.get("outOfScope") or []) if x]
    if any(_stem(o) and _stem(o) == _stem(name) for o in out_scope):
        return False
    in_scope = [str(x) for x in (scope.get("inScope") or []) if x]
    if in_scope:
        stems = {_stem(s) for s in in_scope if _stem(s)}
        return not stems or _stem(name) in stems
    return True


def _stem(ref: str) -> str:
    """Bare contract/source name for an artefact path or scope entry. (#2646)"""
    s = str(ref or "").strip().rsplit("/", 1)[-1]
    for suffix in (".json", ".sol"):
        if s.lower().endswith(suffix):
            s = s[: -len(suffix)]
    return s.lower()


#: Directories under out/ and artifacts/ that never hold a per-contract ABI
#: artefact. ``build-info`` holds the solc standard-json input+output for the
#: whole source tree (tens to hundreds of MB, no top-level "abi" key), and
#: ``node_modules`` is a dependency tree; both were rglob'd and read whole.
#: (#2746)
_NON_ARTIFACT_DIRS = frozenset({"build-info", "cache", "node_modules"})


def _is_artifact_candidate(path: Path) -> bool:
    """Whether a discovered JSON can be a per-contract build artefact. (#2746)

    ``.dbg.json`` is the Hardhat debug-sidecar convention and is matched
    exactly. The old finders additionally dropped anything whose *filename*
    contained the substring "debug", which silently excluded every legitimately
    named contract — ``DebugToken``, ``Debugger``, ``DebugHelper`` — from the
    phase with no log line and no skippedReason. (#2995)
    """
    if ".dbg." in path.name:
        return False
    return not any(part in _NON_ARTIFACT_DIRS for part in path.parts)


def _collect_artifacts(dirs: list[Path], scope: dict | None) -> list[Path]:
    """In-scope build artefacts under each of *dirs*. (#2646, #3744)

    Scope is tested against the path relative to the artefact directory it was
    found in, so a multi-root workspace filters each root against its own
    ``out/`` rather than against the first one.
    """
    artifacts = []
    for base in dirs:
        for p in base.rglob("*.json"):
            if not _is_artifact_candidate(p):
                continue
            if not _artifact_is_in_scope(p, base, scope or {}):
                continue
            artifacts.append(p)
    return sorted(set(artifacts))


def _find_foundry_artifacts(repo: Path, scope: dict | None = None) -> list[Path]:
    """Find Foundry build artifacts in out/, restricted to in-scope source. (#2646)

    Every build root's ``out/``, not ``<repo>/out`` alone. A workspace of
    sibling Foundry projects keeps no project at the repo root, so the old probe
    opened a directory that does not exist and returned ``[]`` — and an empty
    ABI fingerprint is not an error here, it is a target that reads as having no
    external surface at all. (#3744)
    """
    return _collect_artifacts(foundry_out_dirs(repo), scope)


def _find_hardhat_artifacts(repo: Path, scope: dict | None = None) -> list[Path]:
    """Find Hardhat build artifacts in artifacts/, restricted to in-scope. (#2646)

    Every build root's artefact directory, for the reason in
    :func:`_find_foundry_artifacts`. (#3744)
    """
    return _collect_artifacts(hardhat_artifact_dirs(repo), scope)


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure.

    Each entry also carries the chain's ``rpcUrl`` (``scope.chains[].rpcUrl``,
    the same field the p0 provenance/deployment steps read) so the on-chain
    bytecode sub-layer can actually fetch code — the ``Environment`` model has
    no ``rpcEndpoints`` field, so that key was always empty. (#1796)
    """
    entries: list[dict] = []
    chains = scope.get("chains", [])
    for chain in chains:
        if not isinstance(chain, dict):
            continue
        chain_id = chain.get("chainId", 0)
        rpc_url = chain.get("rpcUrl", "") or ""
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append(
                        {
                            "address": addr,
                            "chainId": chain_id,
                            "name": name,
                            "rpcUrl": rpc_url,
                        }
                    )
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append(
                        {"address": addr, "chainId": chain_id, "rpcUrl": rpc_url}
                    )
    return entries


def _fetch_bytecode_cast(address: str, rpc_url: str, repo: Path) -> str:
    """Fetch runtime bytecode via ``cast code``.

    A codeless address yields "" rather than the literal ``"0x"`` cast prints
    for an EOA or a not-yet-deployed contract (exit 0, stdout ``0x\\n``). That
    truthy string made the caller take the bytecode branch: ``evmole -s -a ""``
    burned a 30s timeout, ``heimdall decompile --abi-out ""`` a 60s one, and an
    all-false ``bytecode-analysis-*.txt`` was written that reads as a real
    result instead of "no code at this address". (#2998)
    """
    result = run(
        ["cast", "code", address, "--rpc-url", rpc_url],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return ""
    code = result.stdout.strip()
    body = code[2:] if code[:2].lower() == "0x" else code
    return code if body else ""


# ── mutability summary ────────────────────────────────────────────────────


def compute_mutability_summary(entries: list[AbiEntry]) -> dict:
    """Count mutability types across recovered ABI entries."""
    summary: dict[str, int] = {}
    for e in entries:
        if e.type != "function":
            continue
        m = e.mutability or "unknown"
        summary[m] = summary.get(m, 0) + 1
    return summary


# ── confidence scoring ─────────────────────────────────────────────────────


def _score_confidence(entries: list[AbiEntry]) -> str:
    """Score confidence based on primary ABI source.

    high   — build artefact (Foundry, Hardhat)
    medium — bytecode inference (EVMole, Heimdall)
    low    — selector-only mapping

    ``solc`` and ``etherscan`` used to sit in ``authoritative`` beside the two
    artefact readers, but this module has no producer for either source, so
    those members were unreachable and the docstring overstated the sub-layers
    that can earn a "high". (#3222)
    """
    if not entries:
        return "low"

    sources = {e.source for e in entries}
    authoritative = {
        "foundry-artifact",
        "hardhat-artifact",
    }
    inferential = {"evmole", "heimdall"}

    if sources & authoritative:
        return "high"
    if sources & inferential:
        return "medium"
    return "low"


# ── orchestrator ────────────────────────────────────────────────────────────


def run_abi_fingerprint(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[AbiFingerprint]:
    """Phase 1.3.3 — ABI Fingerprinting.

    Recovers contract ABIs from build artefacts, bytecode inference,
    and selector data from 1.3.2.  Detects proxy patterns and
    mutability characteristics.
    """
    _log("starting ABI fingerprinting")

    results: list[AbiFingerprint] = []
    # RPC comes from scope.chains[].rpcUrl (see _extract_addresses); the legacy
    # environment["rpcEndpoints"] key — never populated on the Environment model
    # — is kept only as a backward-compatible fallback. (#1796)
    rpc_endpoints = environment.get("rpcEndpoints", [])
    default_rpc = rpc_endpoints[0] if rpc_endpoints else ""
    has_cast = not skip_tools and which("cast")
    # Library, not a binary — a PATH probe can never succeed (see _run_evmole).
    has_evmole = not skip_tools and evmole_available()
    has_heimdall = not skip_tools and which("heimdall")

    selector_fps = fingerprint.get("selectorFingerprints", [])

    # ── on-chain targets ────────────────────────────────────────────────
    addr_entries = _extract_addresses(scope)
    _log(f"found {len(addr_entries)} on-chain addresses")

    for entry in addr_entries:
        address = entry["address"]
        chain_id = entry.get("chainId", 0)
        name = entry.get("name", "")
        _log(f"processing {name or address} (chain {chain_id})")

        # Raw-output filename stem. Both the label and the address are free text
        # out of scope.json, so slug them: a "/" in a label (a forge
        # fully-qualified name such as "src/Vault.sol:Vault") aimed save_raw at
        # a directory that does not exist and the FileNotFoundError killed the
        # whole phase. (#2751)
        raw_label = _slug(name) or _slug(address) or "unnamed"

        af = AbiFingerprint(address=address, chainId=chain_id)
        all_entries: list[AbiEntry] = []

        # Get selector data from 1.3.2 for this address
        addr_sfs = [
            sf for sf in selector_fps if sf.get("address") == address
        ]
        if addr_sfs:
            sel_entries = selectors_to_abi_entries(addr_sfs)
            all_entries.extend(sel_entries)

        # Fetch bytecode — prefer this chain's own rpcUrl from scope.json,
        # falling back to the legacy environment endpoint. (#1796)
        bytecode = ""
        rpc_url = entry.get("rpcUrl") or default_rpc
        if has_cast and rpc_url:
            bytecode = _fetch_bytecode_cast(address, rpc_url, repo)

        if bytecode:
            # Bytecode-to-ABI inference tools
            if has_evmole:
                evmole_entries = _run_evmole(bytecode)
                if evmole_entries:
                    _log(f"  EVMole recovered {len(evmole_entries)} entries")
                    all_entries = _merge_entries(all_entries, evmole_entries)
                    save_raw(
                        output_dir,
                        f"evmole-{raw_label}",
                        "\n".join(
                            f"{e.selector}: {e.name}({','.join(i.get('type','') for i in e.inputs)})"
                            for e in evmole_entries
                        ),
                    )

            if has_heimdall:
                heimdall_entries = _run_heimdall_abi(bytecode, repo)
                if heimdall_entries:
                    _log(f"  Heimdall recovered {len(heimdall_entries)} entries")
                    all_entries = _merge_entries(all_entries, heimdall_entries)

            # Infer mutability from bytecode once. Proxy detection needs only
            # the delegatecall flag out of this very disassembly, so hand it the
            # computed dict rather than letting it walk the runtime again —
            # otherwise every on-chain address costs two full pure-Python
            # disassembly passes over the same string. (#3220)
            bytecode_info = infer_mutability_from_bytecode(bytecode)

            # Detect proxy pattern
            sel_list = [e.selector for e in all_entries if e.selector]
            af.proxyPattern = detect_proxy_pattern(
                sel_list, bytecode, bytecode_info
            )

            save_raw(
                output_dir,
                f"bytecode-analysis-{raw_label}",
                json.dumps(bytecode_info, indent=2),
            )
        else:
            # No bytecode — detect proxy from selectors only
            sel_list = [e.selector for e in all_entries if e.selector]
            af.proxyPattern = detect_proxy_pattern(sel_list)

        af.recoveredABI = all_entries
        af.mutabilitySummary = compute_mutability_summary(all_entries)
        af.confidence = _score_confidence(all_entries)
        af.source = _primary_source(all_entries)

        # Raw output
        abi_lines = [
            f"{e.selector}: {e.name} [{e.type}] mutability={e.mutability} source={e.source}"
            for e in all_entries
        ]
        save_raw(output_dir, f"abi-{raw_label}", "\n".join(abi_lines))

        results.append(af)

    # ── Foundry artefacts (source-available path) ───────────────────────
    foundry_artifacts = _find_foundry_artifacts(repo, scope)
    if foundry_artifacts:
        _log(f"found {len(foundry_artifacts)} Foundry artefacts")
        artifact_lines: list[str] = []

        for art in foundry_artifacts:
            abi = extract_abi_from_foundry_artifact(art)
            if not abi:
                continue

            try:
                rel = str(art.relative_to(repo))
            except ValueError:
                rel = art.name

            entries = abi_to_entries(abi, "foundry-artifact")
            if not entries:
                continue

            af = AbiFingerprint(
                name=_artifact_contract_name(art), notes=rel)
            af.recoveredABI = entries
            af.mutabilitySummary = compute_mutability_summary(entries)
            af.confidence = "high"
            af.source = "foundry-artifact"

            # Proxy pattern from ABI selectors
            sel_list = [e.selector for e in entries if e.selector]
            af.proxyPattern = detect_proxy_pattern(sel_list)

            results.append(af)
            artifact_lines.append(
                f"{rel}: {len(entries)} ABI entries, proxy={af.proxyPattern}"
            )

        save_raw(output_dir, "foundry-abi", "\n".join(artifact_lines))

    # ── Hardhat artefacts ───────────────────────────────────────────────
    hardhat_artifacts = _find_hardhat_artifacts(repo, scope)
    if hardhat_artifacts:
        _log(f"found {len(hardhat_artifacts)} Hardhat artefacts")
        artifact_lines = []

        for art in hardhat_artifacts:
            abi = extract_abi_from_hardhat_artifact(art)
            if not abi:
                continue

            try:
                rel = str(art.relative_to(repo))
            except ValueError:
                rel = art.name

            entries = abi_to_entries(abi, "hardhat-artifact")
            if not entries:
                continue

            af = AbiFingerprint(
                name=_artifact_contract_name(art), notes=rel)
            af.recoveredABI = entries
            af.mutabilitySummary = compute_mutability_summary(entries)
            af.confidence = "high"
            af.source = "hardhat-artifact"

            sel_list = [e.selector for e in entries if e.selector]
            af.proxyPattern = detect_proxy_pattern(sel_list)

            results.append(af)
            artifact_lines.append(
                f"{rel}: {len(entries)} ABI entries, proxy={af.proxyPattern}"
            )

        save_raw(output_dir, "hardhat-abi", "\n".join(artifact_lines))

    _log(f"done: {len(results)} ABI fingerprint entries")
    return results


# ── merge helpers ──────────────────────────────────────────────────────────

# Source priority: higher value = more authoritative. Only sources this module
# can actually produce appear here — the "solc": 5 / "etherscan": 4 /
# "cast-4byte-decode": 2 rows named sub-layers that were never implemented, so
# no lookup could ever reach them; they read as capability the phase has. The
# surviving levels keep their original numbering, so relative ordering between
# the reachable sources is unchanged. (#3222)
_SOURCE_PRIORITY = {
    "foundry-artifact": 5,
    "hardhat-artifact": 5,
    "evmole": 3,
    "heimdall": 3,
    "offline": 1,
    "selector-lookup": 1,
    "selector-only": 0,
}


def _merge_key(entry: AbiEntry) -> tuple[str, str]:
    """Dedup key for an ABI entry: (type, selector/topic0/name). (#3000)

    Keying on ``selector or name`` alone conflated a function with a same-named
    event and gave a ``fallback`` / ``receive`` — which carry neither, by
    construction in :func:`abi_to_entries` — an empty key.
    """
    return (entry.type, entry.selector or entry.topic0 or entry.name)


def _merge_entries(
    existing: list[AbiEntry], new: list[AbiEntry]
) -> list[AbiEntry]:
    """Merge new ABI entries into existing, preferring higher-authority sources.

    Entries with nothing at all to key on pass through unmerged instead of being
    dropped: the result used to be built solely from the dedup dict, so a
    Heimdall-recovered payable ``fallback`` disappeared from ``recoveredABI``
    the moment any merge ran — a security-relevant fact silently deleted, not
    merely left un-deduped. (#3000)
    """
    merged: dict[tuple[str, str], AbiEntry] = {}
    keyless: list[AbiEntry] = []

    for e in existing:
        key = _merge_key(e)
        if any(key):
            merged[key] = e
        else:
            keyless.append(e)

    for e in new:
        key = _merge_key(e)
        if not any(key):
            keyless.append(e)
            continue
        if key in merged:
            old = merged[key]
            old_prio = _SOURCE_PRIORITY.get(old.source, 0)
            new_prio = _SOURCE_PRIORITY.get(e.source, 0)
            if new_prio > old_prio:
                merged[key] = e
            elif new_prio == old_prio:
                # Prefer entries with more information
                if (e.name and not old.name) or (e.mutability and not old.mutability):
                    merged[key] = e
        else:
            merged[key] = e

    return list(merged.values()) + keyless


def _primary_source(entries: list[AbiEntry]) -> str:
    """Determine the primary source of the ABI data.

    The tie-break is on the source name, making the result total and stable.
    Scanning the raw ``{e.source for e in entries}`` set kept whichever
    equal-priority source happened to come first in set-iteration order, so an
    ABI recovered by both EVMole and Heimdall (both priority 3) reported
    "evmole" on one run and "heimdall" on the next for byte-identical input —
    string-hash randomisation churning the committed artifact. Same for the
    priority-5 {foundry-artifact, hardhat-artifact, solc} group and for any
    unknown source, which maps to 0 and ties with "selector-only". (#3003)
    """
    if not entries:
        return ""
    sources = {e.source for e in entries}
    return max(sources, key=lambda s: (_SOURCE_PRIORITY.get(s, 0), s))
