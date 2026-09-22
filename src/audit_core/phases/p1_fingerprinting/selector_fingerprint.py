"""
Phase 1.3.2 — Interface & Selector Fingerprinting

Bytecode-only path: extract function selectors from bytecode,
resolve signatures via cast/4byte.directory, identify candidate
interfaces (ERC-20, ERC-721, etc.) → populates fingerprint.selectorFingerprints[]
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path

from audit_core.build_roots import foundry_out_dirs
from audit_core.models import (
    CandidateInterface,
    DetectedSelector,
    ErcComplianceDiff,
    SelectorFingerprint,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "1.3.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── known ERC interface selectors ──────────────────────────────────────────
# Canonical selectors for standard interfaces — used to classify contracts.

_ERC20_SELECTORS = {
    "06fdde03": "name()",
    "95d89b41": "symbol()",
    "313ce567": "decimals()",
    "18160ddd": "totalSupply()",
    "70a08231": "balanceOf(address)",
    "a9059cbb": "transfer(address,uint256)",
    "23b872dd": "transferFrom(address,address,uint256)",
    "095ea7b3": "approve(address,uint256)",
    "dd62ed3e": "allowance(address,address)",
}

_ERC721_SELECTORS = {
    "6352211e": "ownerOf(uint256)",
    "42842e0e": "safeTransferFrom(address,address,uint256)",
    "b88d4fde": "safeTransferFrom(address,address,uint256,bytes)",
    "095ea7b3": "approve(address,uint256)",
    "a22cb465": "setApprovalForAll(address,bool)",
    "e985e9c5": "isApprovedForAll(address,address)",
    "081812fc": "getApproved(uint256)",
    "70a08231": "balanceOf(address)",
}

_ERC1155_SELECTORS = {
    "00fdd58e": "balanceOf(address,uint256)",
    "4e1273f4": "balanceOfBatch(address[],uint256[])",
    "a22cb465": "setApprovalForAll(address,bool)",
    "e985e9c5": "isApprovedForAll(address,address)",
    "f242432a": "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "2eb2c2d6": "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
}

_ERC4626_SELECTORS = {
    "c6e6f592": "convertToShares(uint256)",
    "07a2d13a": "convertToAssets(uint256)",
    "b3d7f6b9": "previewMint(uint256)",
    "402d267d": "maxDeposit(address)",
    "c63d75b6": "maxMint(address)",
    "6e553f65": "deposit(uint256,address)",
    "b460af94": "withdraw(uint256,address,address)",
    "ef8b30f7": "previewDeposit(uint256)",
    "4cdad506": "previewRedeem(uint256)",
    "38d52e0f": "asset()",
    "01e1d114": "totalAssets()",
}

_PROXY_SELECTORS = {
    "5c60da1b": "implementation()",
    "3659cfe6": "upgradeTo(address)",
    "4f1ef286": "upgradeToAndCall(address,bytes)",
    "f851a440": "admin()",
    "8f283970": "changeAdmin(address)",
}

_OWNABLE_SELECTORS = {
    "8da5cb5b": "owner()",
    "715018a6": "renounceOwnership()",
    "f2fde38b": "transferOwnership(address)",
}

_KNOWN_INTERFACES: dict[str, dict[str, str]] = {
    "ERC-20": _ERC20_SELECTORS,
    "ERC-721": _ERC721_SELECTORS,
    "ERC-1155": _ERC1155_SELECTORS,
    "ERC-4626": _ERC4626_SELECTORS,
    "Proxy": _PROXY_SELECTORS,
    "Ownable": _OWNABLE_SELECTORS,
}


# ── selector extraction from bytecode ──────────────────────────────────────


def extract_selectors_from_bytecode(bytecode_hex: str) -> list[str]:
    """Extract 4-byte function selectors from raw bytecode.

    Disassembles the bytecode and collects PUSH4 (0x63) immediates. A raw hex
    regex scan matched a 0x63 byte *inside* a PUSH constant or across a
    non-byte-aligned boundary, emitting spurious selectors that polluted
    detectedSelectors[] and deflated the 1.3.5 Jaccard similarity. Disassembly
    is byte-aligned and skips PUSH operand bytes, so those false hits vanish.
    (#909)
    """
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        _OPCODE_PUSH4,
        disassemble,
    )

    selectors: set[str] = set()
    for _off, op, imm in disassemble(bytecode_hex):
        if op == _OPCODE_PUSH4 and len(imm) == 4:
            sel = imm.hex().lower()
            # Filter out obvious non-selectors (all zeros, all f's)
            if sel not in ("00000000", "ffffffff"):
                selectors.add(sel)

    return sorted(selectors)


# ── signature resolution ──────────────────────────────────────────────────


def _resolve_selector_cast(
    selector: str, repo: Path
) -> list[str]:
    """Resolve a selector via ``cast 4byte``."""
    result = run(
        ["cast", "4byte", f"0x{selector}"],
        cwd=repo,
        timeout=10,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    # cast 4byte returns one signature per line
    sigs = [
        line.strip()
        for line in result.stdout.strip().splitlines()
        if line.strip()
    ]
    return sigs


def _resolve_selector_4byte_directory(
    selector: str, repo: Path
) -> list[str]:
    """Resolve a selector via 4byte.directory API."""
    url = (
        f"https://www.4byte.directory/api/v1/signatures/"
        f"?hex_signature=0x{selector}"
    )
    result = run(
        ["curl", "-sf", url],
        cwd=repo,
        timeout=10,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
        results = data.get("results", [])
        return [r["text_signature"] for r in results if "text_signature" in r]
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
        return []


def _resolve_selector_openchain(
    selector: str, repo: Path,
) -> list[str]:
    """Resolve a selector via openchain.xyz API."""
    url = (
        f"https://api.openchain.xyz/signature-database/v1/lookup"
        f"?function=0x{selector}"
    )
    result = run(["curl", "-sf", url], cwd=repo, timeout=10)
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
        # A rate-limited/error payload is ``{"ok":false,"result":null}`` and a
        # bare JSON array is also served on occasion; ``.get(k, {})`` only covers
        # an *absent* key, so an explicit ``null`` (or a list) made ``.get``
        # raise AttributeError. That escaped the per-selector loop in
        # ``run_selector_fingerprint``, which has no try/except, and killed the
        # whole phase before fingerprint.json was written — the same bug already
        # fixed for the 4byte resolver. Coerce each level and catch
        # AttributeError as a backstop. (#3073)
        if not isinstance(data, dict):
            return []
        res = data.get("result") or {}
        fns = res.get("function") or {} if isinstance(res, dict) else {}
        fn_results = fns.get(f"0x{selector}") or [] if isinstance(fns, dict) else []
        if isinstance(fn_results, list):
            return [
                r.get("name", "")
                for r in fn_results
                if isinstance(r, dict) and r.get("name")
            ]
        return []
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
        return []


def _resolve_selector_etherface(
    selector: str, repo: Path,
) -> list[str]:
    """Resolve a selector via etherface API."""
    url = (
        f"https://api.etherface.io/v1/signatures/hash/function/"
        f"{selector}/1"
    )
    result = run(["curl", "-sf", url], cwd=repo, timeout=10)
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
        if isinstance(data, list):
            # A list of scalars (``[1,2,3]``) made ``r.get`` raise
            # AttributeError, which aborted the whole phase rather than
            # degrading this one lookup to "unresolved". (#3073)
            return [
                r.get("text", "")
                for r in data
                if isinstance(r, dict) and r.get("text")
            ]
        return []
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
        return []


def resolve_selectors_offline(
    selectors: list[str],
) -> dict[str, list[str]]:
    """Resolve selectors against the built-in known interface database.

    Returns {selector: [signature, ...]} for any matches.
    """
    # Build reverse lookup: selector → list of known signatures.
    # A selector carried by two interface tables under the *same* signature
    # (``approve(address,uint256)`` is in both ERC-20 and ERC-721, likewise
    # ``balanceOf``/``setApprovalForAll``/``isApprovedForAll``) used to be
    # appended once per table, so DetectedSelector.signatures and the raw dump
    # read ``0x095ea7b3: approve(address,uint256), approve(address,uint256)``.
    # De-duplicate on append rather than sorting at the end, which keeps
    # insertion order and so keeps the output deterministic. (#3074)
    all_known: dict[str, list[str]] = {}
    for _iface_name, sigs in _KNOWN_INTERFACES.items():
        for sel, sig in sigs.items():
            known = all_known.setdefault(sel, [])
            if sig not in known:
                known.append(sig)

    resolved: dict[str, list[str]] = {}
    for sel in selectors:
        if sel in all_known:
            resolved[sel] = all_known[sel]
    return resolved


# ── interface matching ────────────────────────────────────────────────────


def match_candidate_interfaces(
    selectors: list[str],
) -> list[CandidateInterface]:
    """Match extracted selectors against known ERC interfaces.

    Returns interfaces with overlap ratio → confidence (high/medium/low).
    """
    sel_set = set(selectors)
    candidates: list[CandidateInterface] = []

    for iface_name, iface_sels in _KNOWN_INTERFACES.items():
        iface_set = set(iface_sels.keys())
        overlap = sel_set & iface_set
        if not overlap:
            continue

        ratio = len(overlap) / len(iface_set)
        if ratio >= 0.8:
            confidence = "high"
        elif ratio >= 0.5:
            confidence = "medium"
        else:
            confidence = "low"

        candidates.append(
            CandidateInterface(
                name=iface_name,
                selectors=sorted(overlap),
                confidence=confidence,
            )
        )

    # Sort by confidence: high first
    order = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda c: order.get(c.confidence, 3))
    return candidates


# ── selector collision & shadow detection ─────────────────────────────────

#: Signature sources trustworthy enough to found a collision claim on. The
#: directory resolvers (``cast``/``4byte-api``/``openchain``/``etherface``)
#: return *every* published preimage of a selector, so two signatures from them
#: mean "the directory knows two candidates", not "this deployment dispatches
#: two functions to one selector" — asserting a collision from a directory guess
#: would fire on every selector anyone ever registered a second preimage for.
_AUTHORITATIVE_SIGNATURE_SOURCES = frozenset({"foundry-artifact", "offline"})


def detect_selector_collisions(
    results: list[SelectorFingerprint],
) -> list[dict]:
    """Detect 4-byte selector collisions and proxy-shadowed functions.

    Phase 1.3.2 is advertised — in the MCP tool and the generated reference — as
    "function-selector collision & shadow detection", but the module only
    extracted, resolved and interface-matched selectors; the sole cross-selector
    operation was ``set`` de-duplication. So an auditor running ``/fingerprint``
    on a transparent proxy whose implementation collides with ``admin()`` /
    ``upgradeTo(address)`` got two ordinary selector rows, no finding, and a
    phase checklist that recorded the bug class as covered while nothing had
    looked for it. (#3160)

    Two signals, both drawn only from authoritative signatures so that an
    unresolved or directory-guessed selector yields silence rather than a guess:

    * ``signature-collision`` — one selector, two or more *distinct* signatures
      across the fingerprinted set. The dispatcher can only reach one of them;
      the other is unreachable/shadowed.
    * ``proxy-shadow`` — an entry that is not itself proxy-shaped exposing a
      canonical proxy-admin selector under a *different* signature. Behind a
      transparent proxy the admin branch consumes that call and the
      implementation's function is never reached. A signature that *equals* the
      canonical one is a genuine implementation of it (UUPS), not a clash, and
      is not reported.
    """
    # selector → {signature: [owning entry labels]}
    by_selector: dict[str, dict[str, list[str]]] = {}
    for sf in results:
        label = sf.notes or sf.address or "?"
        for ds in sf.detectedSelectors:
            if ds.source not in _AUTHORITATIVE_SIGNATURE_SOURCES:
                continue
            for sig in ds.signatures:
                owners = by_selector.setdefault(ds.selector, {}).setdefault(sig, [])
                if label not in owners:
                    owners.append(label)

    collisions: list[dict] = []
    for selector, sigs in sorted(by_selector.items()):
        if len(sigs) > 1:
            collisions.append({
                "kind": "signature-collision",
                "selector": selector,
                "signatures": sorted(sigs),
                "contracts": sorted({o for owners in sigs.values() for o in owners}),
                "risk": "high",
                "detail": (
                    f"selector 0x{selector} resolves to {len(sigs)} distinct "
                    "signatures; only one can be dispatched, the rest are shadowed"
                ),
            })

    proxy_shaped = {
        sf.notes or sf.address or "?"
        for sf in results
        if any(ci.name == "Proxy" for ci in sf.candidateInterfaces)
    }
    for sf in results:
        label = sf.notes or sf.address or "?"
        if label in proxy_shaped:
            continue
        for ds in sf.detectedSelectors:
            if ds.source not in _AUTHORITATIVE_SIGNATURE_SOURCES:
                continue
            canonical = _PROXY_SELECTORS.get(ds.selector)
            if not canonical:
                continue
            clashing = [s for s in ds.signatures if s != canonical]
            if not clashing:
                continue
            collisions.append({
                "kind": "proxy-shadow",
                "selector": ds.selector,
                "signatures": sorted(clashing),
                "contracts": [label],
                "risk": "high",
                "detail": (
                    f"0x{ds.selector} is the proxy-admin selector for "
                    f"{canonical}; behind a transparent proxy the admin branch "
                    f"consumes the call and {clashing[0]} is unreachable"
                ),
            })

    return collisions


# ── Foundry artifact selector extraction ──────────────────────────────────


def extract_selectors_from_foundry_artifact(
    artifact_path: Path,
) -> dict[str, str]:
    """Extract methodIdentifiers from a Foundry artifact JSON.

    Returns {selector: signature} from the authoritative compiler output.
    """
    # ``out/`` is globbed indiscriminately, so a truncated or latin-1 ``.json``
    # lands here too. ``read_text()`` decoded with the platform default and
    # ``UnicodeDecodeError`` is a ValueError, not an OSError, so one corrupt
    # artifact escaped this handler and aborted the phase instead of degrading
    # to "no selectors from this file". ``errors="replace"`` matches
    # ``scan_erc_compliance_diff``; ValueError covers JSONDecodeError too.
    # (#3075)
    try:
        data = json.loads(artifact_path.read_text(errors="replace"))
    except (ValueError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}

    method_ids = data.get("methodIdentifiers", {})
    if isinstance(method_ids, dict):
        # Foundry stores as {signature: selector}. Guard against non-string
        # selector values (malformed artifact) that would crash ``.lower()``.
        return {
            v.lower(): k
            for k, v in method_ids.items()
            if isinstance(v, str)
        }
    return {}


# ── orchestrator ────────────────────────────────────────────────────────────


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure.

    Each entry also carries the chain's ``rpcUrl`` (``scope.chains[].rpcUrl``).
    The RPC used to be taken solely from ``environment["rpcEndpoints"]``, a key
    the ``Environment`` model and ``environment.json`` template never define —
    so ``default_rpc`` was always "" and the whole bytecode path silently
    produced empty ``detectedSelectors[]`` for live, verified contracts. The
    sibling ``abi_fingerprint`` already reads the scope field. (#2871)
    """
    entries: list[dict] = []
    chains = scope.get("chains") or []
    for chain in chains:
        if not isinstance(chain, dict):
            continue
        chain_id = chain.get("chainId", 0)
        rpc_url = chain.get("rpcUrl") or ""
        addrs = chain.get("addresses") or {}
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


#: Raw-output filenames are built from free-text ``scope.json`` labels; anything
#: outside this class is collapsed so the name can never carry a path
#: separator. (#3162)
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    """Filename-safe slug for a scope address label. (#3162)

    ``scope.chains[].addresses`` keys are free text — a forge fully-qualified
    name (``src/Vault.sol:Vault``) is the natural label form — and they used to
    be interpolated straight into the ``save_raw`` filename. ``save_raw`` only
    creates ``raw/``, so a ``/`` in a label aimed the write at a directory that
    does not exist: the uncaught ``FileNotFoundError`` aborted the phase after
    every selector had already been resolved (and a label like ``x/../pwned``
    could write outside ``output_dir``). Mirrors the sibling
    ``abi_fingerprint._slug``. (#3162)
    """
    return _SLUG_RE.sub("-", str(text or "").lower()).strip("-")


#: A per-contract Foundry artifact is at most a few MB (bytecode + ABI + AST).
#: Anything far past that under ``out/`` is a whole-project blob, not a
#: contract artifact, and json-parsing it costs several GB of peak RSS for a
#: dict that is discarded a line later. Skipping is logged, never silent.
_MAX_ARTIFACT_BYTES = 64 * 1024 * 1024


def _find_foundry_artifacts(repo: Path) -> list[Path]:
    """Find Foundry build artifacts in out/.

    ``out/build-info/*.json`` is excluded: those are the standard-JSON compiler
    input+output for the *whole project*, routinely tens to hundreds of MB, and
    they carry no ``methodIdentifiers`` — every byte read was thrown away. They
    matched none of the ``.dbg.``/``debug``/``cache`` filters, so on a project
    built with ``forge build --build-info`` (standard for verification/CI) the
    phase read a ~200 MB blob into a dict and could be OOM-killed on a
    memory-capped runner. (#3082)

    Every build root's ``out/`` is searched, not ``<repo>/out`` alone. A
    workspace of sibling Foundry projects has no ``out/`` at the repo root, so
    the old probe returned ``[]`` and the phase reported zero selectors for a
    target with 40 in-scope contracts — which reads downstream as a contract
    with no external surface, not as a search that opened nothing. (#3744)
    """
    artifacts = []
    for p in _foundry_artifact_paths(repo):
        if ".dbg." in p.name or "debug" in p.name.lower() or "cache" in p.parts:
            continue
        if "build-info" in p.parts:
            continue
        try:
            if p.stat().st_size > _MAX_ARTIFACT_BYTES:
                _log(f"skipping oversized artifact {p.name} ({p.stat().st_size} bytes)")
                continue
        except OSError:
            continue
        artifacts.append(p)
    return sorted(set(artifacts))


def _foundry_artifact_paths(repo: Path) -> list[Path]:
    """Every ``*.json`` under every build root's ``out/``. (#3744)"""
    return [p for base in foundry_out_dirs(repo) for p in base.rglob("*.json")]


def _fetch_bytecode_cast(address: str, rpc_url: str, repo: Path) -> str:
    """Fetch runtime bytecode via ``cast code``."""
    result = run(["cast", "code", address, "--rpc-url", rpc_url], cwd=repo, timeout=30)
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


# ── ERC compliance diff ────────────────────────────────────────────────────

# ``\)\s*([^{;]*?)\{`` — allow zero whitespace between ``)`` and ``{`` so a
# no-qualifier declaration (``function _bar(){ … }``) still matches, and keep
# the qualifier capture non-greedy so it stops at the body's opening brace.
_RE_FUNC_DECL = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s*"
    r"([^{;]*?)\{",
)

# Same shape but terminated by ``{`` *or* ``;``, so a bodiless declaration
# (``function transfer(address,uint256) external returns (bool);`` in an
# interface or abstract contract) is matched too. ``_has_return_bool`` used
# ``_RE_FUNC_DECL`` alone and was therefore structurally unable to see an
# interface's ``returns (bool)`` — every canonical ``IERC20.sol`` in a repo
# manufactured three HIGH "does not return bool" false positives. (#2737)
_RE_FUNC_DECL_ANY = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s*"
    r"([^{;]*?)[{;]",
)


@lru_cache(maxsize=8)
def _blank_cached(src: str) -> str:
    """Memoized ``_blank_noncode``.

    ``scan_erc_compliance_diff`` blanks a file once, then hands the *blanked*
    text to the checkers — and every ``_extract_function_bodies`` /
    ``_has_return_bool`` call blanked that same string all over again, ~20-50
    full ``list(src)`` rebuilds per file (3.4 s for a single 300 KB flattened
    contract, minutes on a realistic multi-MB target). Caching on the string
    itself is behaviour-preserving by construction — it returns exactly what a
    recomputation would — and CPython caches a str's hash after the first
    lookup, so the repeated hits are essentially free. The cache is small on
    purpose: it only has to span one file's checkers. (#3088)
    """
    from audit_core.phases.p1_fingerprinting.skeleton import _blank_noncode

    return _blank_noncode(src)


def _strip_comments(src: str) -> str:
    """Blank Solidity comments *and* string literals to spaces.

    Delegates to skeleton.py's string-aware ``_blank_noncode`` so that a ``//``
    or ``/*`` appearing *inside* a string literal (``"https://x.io/a"``) is
    treated as string content, not a comment delimiter — the old
    ``//[^\\n]*|/\\*.*?\\*/`` regex truncated the rest of the line and unbalanced
    braces. Blanking preserves length and newlines, so downstream offsets and
    line counts stay valid.
    """
    return _blank_cached(src)


#: Path components that are never the audit target: vendored dependency trees,
#: build output, tests and mocks. Matched on *every* component rather than as a
#: repo-root prefix — a monorepo/workspace keeps its dependencies in
#: ``packages/*/node_modules`` and ``contracts/lib``, and the old root-anchored
#: ``repo/"lib"`` / ``repo/"node_modules"`` check let those through, so every
#: vendored OpenZeppelin interface was run through the ERC compliance checkers
#: and reported against a dependency the auditor cannot change. (#2858)
_NON_TARGET_PARTS = frozenset({
    "lib", "libs", "node_modules", "dependencies", "forge-std",
    "out", "cache", "test", "tests", "mock", "mocks",
})


def _collect_sol_files(repo: Path) -> list[Path]:
    """Collect in-scope .sol files, excluding tests and deps."""
    all_sol = list(repo.rglob("*.sol"))
    source_files: list[Path] = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(p in _NON_TARGET_PARTS for p in parts):
            continue
        if f.name.endswith(".t.sol") or f.name.startswith("Test"):
            continue
        source_files.append(f)
    return sorted(source_files)


def _detect_ercs_in_source(src: str) -> set[str]:
    """Detect ERC standards claimed in a single source file."""
    ercs: set[str] = set()
    low = src.lower()
    # ERC-20 indicators
    if re.search(r"\b(?:erc20|ierc20|erc-20)\b", low):
        ercs.add("ERC-20")
    elif all(
        re.search(rf"\bfunction\s+{fn}\b", src)
        for fn in ("transfer", "approve", "balanceOf", "totalSupply")
    ):
        ercs.add("ERC-20")
    # ERC-721
    if re.search(r"\b(?:erc721|ierc721|erc-721)\b", low):
        ercs.add("ERC-721")
    # ERC-1155
    if re.search(r"\b(?:erc1155|ierc1155|erc-1155)\b", low):
        ercs.add("ERC-1155")
    # ERC-4626
    if re.search(r"\b(?:erc4626|ierc4626|erc-4626)\b", low):
        ercs.add("ERC-4626")
    elif all(
        re.search(rf"\bfunction\s+{fn}\b", src)
        for fn in ("convertToShares", "convertToAssets", "deposit", "withdraw", "totalAssets")
    ):
        ercs.add("ERC-4626")
    # ERC-2612
    if re.search(r"\b(?:erc2612|ierc2612|erc-2612)\b", low):
        ercs.add("ERC-2612")
    elif re.search(r"\bfunction\s+permit\b", src) and re.search(r"\bDOMAIN_SEPARATOR\b", src):
        ercs.add("ERC-2612")
    # ERC-165
    if re.search(r"\b(?:erc165|ierc165|erc-165)\b", low):
        ercs.add("ERC-165")
    elif re.search(r"\bfunction\s+supportsInterface\b", src):
        ercs.add("ERC-165")
    # ERC-7540 (async ERC-4626 vault)
    if re.search(r"\b(?:erc7540|ierc7540|erc-7540)\b", low):
        ercs.add("ERC-7540")
    elif re.search(r"\bfunction\s+request(Deposit|Redeem)\b", src):
        ercs.add("ERC-7540")
    # ERC-6909 (minimal multi-token)
    if re.search(r"\b(?:erc6909|ierc6909|erc-6909)\b", low):
        ercs.add("ERC-6909")
    elif re.search(r"\bfunction\s+setOperator\b", src) and re.search(
        r"\bfunction\s+transferFrom\b", src,
    ) and re.search(r"\buint256\s+id\b", src):
        ercs.add("ERC-6909")
    # ERC-7683 (cross-chain intents)
    if re.search(r"\b(?:erc7683|ierc7683|erc-7683)\b", low):
        ercs.add("ERC-7683")
    elif re.search(r"\bCrossChainOrder\b|\bfillDeadline\b", src):
        ercs.add("ERC-7683")
    # ERC-2771 (meta-tx / trusted forwarder)
    if re.search(r"\b(?:erc2771|erc-2771)\b", low):
        ercs.add("ERC-2771")
    elif re.search(r"\bERC2771Context\b|\btrustedForwarder\b", src):
        ercs.add("ERC-2771")
    # Restaking / LST-LRT domain (not an ERC, but a recognised domain pack).
    # EigenLayer-style strategy/delegation managers, a withdrawal queue, operator
    # or AVS registration, or a liquid-(re)staking exchange rate.
    if re.search(
        r"EigenLayer|IStrategyManager|IDelegationManager|DelegationManager"
        r"|\bdelegateTo\b|queueWithdrawal|completeQueuedWithdrawal"
        r"|sharesToUnderlying|underlyingToShares|operatorShares|delegatedShares"
        r"|registerOperator|\bAVS\b|EigenPod|LiquidRestaking|\bLRT\b"
        r"|totalPooledEther|getPooledEthByShares|stEthPerToken", src,
    ):
        ercs.add("Restaking")
    return ercs


def _extract_function_bodies(src: str, func_name: str) -> list[str]:
    """Extract the body of *every* overload of a named function.

    Solidity overloads the exact function names these checkers care about
    (``safeTransferFrom``, ``deposit``, ``withdraw``, ``permit``), and the
    canonical shape delegates: ``safeTransferFrom(a,b,c)`` forwards to
    ``safeTransferFrom(a,b,c,"")`` which holds the receiver check and the
    event. Inspecting only the first match reported HIGH "does not call
    onERC721Received" on a correct contract while never looking at the overload
    that carries the logic. (#2639)

    The declaration match and the brace-depth scan both run over
    string/comment-blanked code, so a ``{`` or ``}`` inside a string literal
    (``require(a > 0, "bad }")``) can't prematurely close the body. The returned
    slices are taken from the original ``src`` to preserve real content; offsets
    line up because blanking keeps length identical.
    """
    blanked = _strip_comments(src)
    bodies: list[str] = []
    for m in _RE_FUNC_DECL.finditer(blanked):
        if m.group(1) != func_name:
            continue
        start = m.end() - 1  # the opening {
        depth = 0
        for i in range(start, len(blanked)):
            if blanked[i] == "{":
                depth += 1
            elif blanked[i] == "}":
                depth -= 1
                if depth == 0:
                    bodies.append(src[start : i + 1])
                    break
    return bodies


def _extract_function_body(src: str, func_name: str) -> str | None:
    """Extract the body of the first declaration of a named function."""
    bodies = _extract_function_bodies(src, func_name)
    return bodies[0] if bodies else None


def _all_overload_bodies(src: str, func_name: str) -> str | None:
    """Every overload's body joined, or ``None`` when the function has none.

    The compliance checkers ask "does this function do X?"; with overloads the
    honest answer is "does *any* overload do X?" — flagging because the thin
    delegating overload doesn't is a false alarm, and a false alarm costs an
    auditor as much as a missed bug. (#2639)
    """
    bodies = _extract_function_bodies(src, func_name)
    if not bodies:
        return None
    return "\n".join(bodies)


def _has_return_bool(src: str, func_name: str) -> bool:
    """Check whether a function's signature declares ``returns (bool)``.

    Considers bodiless declarations too (``_RE_FUNC_DECL_ANY``) so an interface
    or abstract member counts, and accepts *any* overload declaring it. (#2737)
    """
    # Match over blanked code so a ``function`` keyword inside a string/comment
    # isn't mistaken for a real declaration.
    for m in _RE_FUNC_DECL_ANY.finditer(_strip_comments(src)):
        if m.group(1) != func_name:
            continue
        qualifiers = m.group(3)
        if re.search(r"returns\s*\(\s*bool\b", qualifiers):
            return True
    return False


# ── per-ERC compliance rules ──────────────────────────────────────────────

def _check_erc20(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-20 behavioral compliance."""
    diffs: list[ErcComplianceDiff] = []

    # transfer must return bool
    if re.search(r"\bfunction\s+transfer\s*\(", src):
        if not _has_return_bool(src, "transfer"):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-20",
                function="transfer(address,uint256)",
                issue="does not return bool",
                specRequirement="MUST return bool (EIP-20)",
                composabilityImpact="SafeERC20 wrappers revert; raw callers silently fail",
                risk="high",
            ))

    # transferFrom must return bool
    if re.search(r"\bfunction\s+transferFrom\s*\(", src):
        if not _has_return_bool(src, "transferFrom"):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-20",
                function="transferFrom(address,address,uint256)",
                issue="does not return bool",
                specRequirement="MUST return bool (EIP-20)",
                composabilityImpact="SafeERC20 wrappers revert; raw callers silently fail",
                risk="high",
            ))

    # approve must return bool
    if re.search(r"\bfunction\s+approve\s*\(", src):
        if not _has_return_bool(src, "approve"):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-20",
                function="approve(address,uint256)",
                issue="does not return bool",
                specRequirement="MUST return bool (EIP-20)",
                composabilityImpact="SafeERC20 wrappers revert; raw callers silently fail",
                risk="high",
            ))

    # approve requires zero-first (USDT-style)
    body = _all_overload_bodies(src, "approve")
    if body and re.search(r"require\s*\(.*(?:==\s*0|allowance)", body):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-20",
            function="approve(address,uint256)",
            issue="requires current allowance be zero before setting new value",
            specRequirement="approve SHOULD allow overwrite (EIP-20); zero-first is non-standard",
            composabilityImpact="composing contracts that approve(newAmount) directly get reverts",
            risk="medium",
        ))

    # transfer fee-on-transfer detection
    body = _all_overload_bodies(src, "transfer") or ""
    body_from = _all_overload_bodies(src, "transferFrom") or ""
    combined = body + body_from
    if re.search(r"\b(?:fee|tax|burn)\b", combined, re.IGNORECASE) and re.search(
        r"balances?\s*\[", combined
    ):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-20",
            function="transfer/transferFrom",
            issue="implements fee-on-transfer",
            specRequirement="EIP-20 expects exact amount delivered; fee breaks this assumption",
            composabilityImpact="composing protocols receive less than expected; accounting errors",
            risk="medium",
        ))

    # ── event emission checks ──────────────────────────────────────────
    # ERC-20: MUST emit Transfer event on transfer/transferFrom
    for fn in ("transfer", "transferFrom"):
        fn_body = _all_overload_bodies(src, fn)
        if fn_body and not re.search(r"\bemit\s+Transfer\b|Transfer\s*\(", fn_body):
            # Exclude if it delegates to a helper that likely emits
            if not re.search(r"\b_transfer\b|\bsuper\.", fn_body):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-20",
                    function=fn,
                    issue="does not emit Transfer event",
                    specRequirement="MUST emit Transfer event (EIP-20)",
                    composabilityImpact="composing protocols monitoring Transfer events miss state changes",
                    risk="medium",
                ))

    # ERC-20: MUST emit Approval event on approve
    approve_body = _all_overload_bodies(src, "approve")
    if approve_body and not re.search(r"\bemit\s+Approval\b|Approval\s*\(", approve_body):
        if not re.search(r"\b_approve\b|\bsuper\.", approve_body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-20",
                function="approve(address,uint256)",
                issue="does not emit Approval event",
                specRequirement="MUST emit Approval event (EIP-20)",
                composabilityImpact="composing protocols tracking allowances via events see stale data",
                risk="medium",
            ))

    # ── decimals() hardcoding check ────────────────────────────────────
    # Detect hardcoded 1e18 scaling without decimals() call — breaks with
    # non-18-decimal tokens (USDC=6, WBTC=8, etc.)
    if re.search(r"\b1e18\b|10\s*\*\*\s*18", src):
        if not re.search(r"\bdecimals\s*\(\s*\)", src):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-20",
                function="(contract-level)",
                issue="hardcoded 1e18 scaling without decimals() call",
                specRequirement="decimals() is optional; callers MUST NOT assume 18 (EIP-20)",
                composabilityImpact="breaks with USDC (6), WBTC (8), or other non-18-decimal tokens",
                risk="medium",
            ))

    return diffs


#: Round-up idioms inside a converter/preview body. The old
#: ``\b(?:roundUp|[Rr]ound[Uu]p|mulDivUp|\+\s*1\b|\+\s*(?:rounding|1))`` put the
#: word boundary in front of the *whole* group, so it was evaluated immediately
#: before ``+`` and the ``+1`` offset only matched when a word character
#: directly preceded the operator: ``(a*b+1)/c`` fired while the identical
#: ``(a * b + 1) / c`` did not — the verdict depended on the project's spacing
#: style. The boundary now belongs to the identifier alternatives only. (#2861)
_RE_ROUND_UP = re.compile(
    r"\b[Rr]ound[Uu]p\b|\bmulDiv[Uu]p\b|\+\s*1\b|\+\s*rounding\b"
)

#: First-depositor / inflation protection: virtual shares, a decimals offset, or
#: the canonical ``totalAssets() + 1`` / ``totalSupply() + 1`` offset. The old
#: alternative spelled that offset backwards (``1\s*[+*]``, digit-then-operator)
#: so ``totalAssets() + 1`` never matched and a properly protected vault was
#: reported HIGH, while unrelated arithmetic such as ``1*x`` suppressed the
#: check on a vault with no protection at all. (#2867)
_RE_VIRTUAL_OFFSET = re.compile(
    r"\b_?[Vv]irtual[Ss]hares\b"
    r"|\b_?[Vv]irtual[Aa]ssets\b"
    r"|\b_DECIMALS_OFFSET\b"
    r"|\b_?decimalsOffset\b"
    r"|(?:totalAssets|totalSupply)\s*\(\s*\)\s*\+\s*(?:1\b|10\s*\*\*)"
)


def _check_erc4626(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-4626 behavioral compliance."""
    diffs: list[ErcComplianceDiff] = []

    # convertToAssets / convertToShares should not revert
    for fn in ("convertToAssets", "convertToShares"):
        body = _all_overload_bodies(src, fn)
        if body and re.search(r"\brevert\b|\brequire\s*\(", body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-4626",
                function=f"{fn}(uint256)",
                issue="may revert",
                specRequirement="MUST NOT revert (EIP-4626)",
                composabilityImpact="composing routers that preview amounts will revert unexpectedly",
                risk="medium",
            ))

    # roundUp in convertToAssets → should round down
    body = _all_overload_bodies(src, "convertToAssets")
    if body and _RE_ROUND_UP.search(body):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-4626",
            function="convertToAssets(uint256)",
            issue="rounds up instead of down",
            specRequirement="MUST round down (EIP-4626 security considerations)",
            composabilityImpact="composing routers over-estimate withdrawal amounts",
            risk="medium",
        ))

    # convertToShares → should round down
    body = _all_overload_bodies(src, "convertToShares")
    if body and _RE_ROUND_UP.search(body):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-4626",
            function="convertToShares(uint256)",
            issue="rounds up instead of down",
            specRequirement="MUST round down (EIP-4626 security considerations)",
            composabilityImpact="composing depositors over-estimate shares received",
            risk="medium",
        ))

    # previewMint → should round up
    body = _all_overload_bodies(src, "previewMint")
    if body and re.search(r"\b(?:roundDown|[Rr]ound[Dd]own|mulDivDown|mulDiv\b)", body):
        if not _RE_ROUND_UP.search(body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-4626",
                function="previewMint(uint256)",
                issue="rounds down instead of up",
                specRequirement="MUST round up (EIP-4626: favor vault)",
                composabilityImpact="composing minters under-pay for shares; dust extraction",
                risk="medium",
            ))

    # previewWithdraw → should round up
    body = _all_overload_bodies(src, "previewWithdraw")
    if body and re.search(r"\b(?:roundDown|[Rr]ound[Dd]own|mulDivDown|mulDiv\b)", body):
        if not _RE_ROUND_UP.search(body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-4626",
                function="previewWithdraw(uint256)",
                issue="rounds down instead of up",
                specRequirement="MUST round up (EIP-4626: favor vault)",
                composabilityImpact="composing withdrawers burn fewer shares than needed; share inflation",
                risk="medium",
            ))

    # maxDeposit returns type(uint256).max when vault has cap logic
    body = _all_overload_bodies(src, "maxDeposit")
    if body:
        has_max = re.search(r"type\s*\(\s*uint256\s*\)\s*\.\s*max", body)
        has_cap = re.search(r"\b(?:cap|limit|max[Ss]upply|depositLimit)\b", src)
        if has_max and has_cap:
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-4626",
                function="maxDeposit(address)",
                issue="returns type(uint256).max despite vault cap",
                specRequirement="MUST return actual max deposit considering limits (EIP-4626)",
                composabilityImpact="composing routers deposit too much; transaction reverts",
                risk="medium",
            ))

    # deposit/mint/withdraw/redeem missing revert on zero shares or zero assets
    for fn in ("deposit", "mint", "withdraw", "redeem"):
        if not re.search(rf"\bfunction\s+{fn}\b", src):
            continue
        body = _all_overload_bodies(src, fn)
        if body and not re.search(r"\brequire\s*\(|revert\b|assert\b", body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-4626",
                function=f"{fn}",
                issue="no revert conditions found",
                specRequirement=f"MUST revert when {fn} would result in zero output (EIP-4626)",
                composabilityImpact="composing protocols may silently accept zero-value operations",
                risk="low",
            ))

    # ── event emission: Deposit / Withdraw ─────────────────────────────
    for fn, event in (("deposit", "Deposit"), ("mint", "Deposit"),
                      ("withdraw", "Withdraw"), ("redeem", "Withdraw")):
        fn_body = _all_overload_bodies(src, fn)
        if fn_body and not re.search(
            rf"\bemit\s+{event}\b|{event}\s*\(", fn_body
        ):
            if not re.search(r"\b_deposit\b|\b_withdraw\b|\bsuper\.", fn_body):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-4626",
                    function=fn,
                    issue=f"does not emit {event} event",
                    specRequirement=f"MUST emit {event} event (EIP-4626)",
                    composabilityImpact=f"composing protocols monitoring {event} events miss vault state changes",
                    risk="medium",
                ))

    # ── converter function purity ──────────────────────────────────────
    # ERC-4626 converters MUST be deterministic view functions that do not
    # depend on external mutable state. If they call external contracts,
    # the return value is donation-attackable / manipulable.
    for fn in ("convertToAssets", "convertToShares"):
        fn_body = _all_overload_bodies(src, fn)
        if fn_body and re.search(
            r"\.\w+\s*\(|I\w+\s*\(\s*\w+\s*\)\s*\.\w+",
            fn_body,
        ):
            # Exclude *self* calls (bare ``totalAssets()``/``totalSupply()``)
            # which are expected. The old ``\b(?:…)\s*\(`` strip also removed
            # the qualified ``asset.balanceOf(`` / ``vault.totalAssets(`` heads,
            # so the ``balanceOf`` and ``totalAssets`` alternatives of the search
            # below could never match — the textbook donation-attackable
            # converter (``shares * asset.balanceOf(address(this)) / _supply``)
            # was never flagged. A lookbehind keeps qualified calls intact.
            # (#2864)
            stripped = re.sub(
                r"(?<![.\w])(?:totalAssets|totalSupply|balanceOf)\s*\(",
                "",
                fn_body,
            )
            if re.search(
                r"\.(?:latestAnswer|getReserves|balanceOf|totalAssets|getRate|exchangeRate)\s*\(",
                stripped,
            ):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-4626",
                    function=f"{fn}(uint256)",
                    issue="calls external state in converter",
                    specRequirement="converters SHOULD be deterministic view functions (EIP-4626 security considerations)",
                    composabilityImpact="composing routers get manipulable preview values; donation/oracle attack vector",
                    risk="high",
                ))

    # ── first-depositor / inflation attack protection ──────────────────
    # ERC-4626 vaults without virtual shares/assets or minimum deposit are
    # vulnerable to share-price inflation (first depositor donates to vault).
    has_virtual = bool(_RE_VIRTUAL_OFFSET.search(src))
    has_min_deposit = bool(re.search(
        r"\brequire\s*\(.*(?:shares|assets)\s*(?:>=\s*[2-9]\d*|>=\s*1[0-9]+|>\s*[1-9]\d*)",
        src,
    ))
    if not has_virtual and not has_min_deposit:
        # Only flag if it actually implements deposit
        if re.search(r"\bfunction\s+deposit\b", src):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-4626",
                function="deposit(uint256,address)",
                issue="no first-depositor / inflation attack protection",
                specRequirement="EIP-4626 security considerations: vaults SHOULD use virtual shares/assets offset",
                composabilityImpact="first depositor can inflate share price via donation; subsequent depositors lose funds via rounding",
                risk="high",
            ))

    return diffs


def _check_erc2612(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-2612 (permit) behavioral compliance."""
    diffs: list[ErcComplianceDiff] = []

    body = _all_overload_bodies(src, "permit")
    if body:
        # Must check deadline
        if not re.search(r"\bdeadline\b", body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-2612",
                function="permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                issue="does not check deadline",
                specRequirement="MUST revert if block.timestamp > deadline (EIP-2612)",
                composabilityImpact="signatures valid forever; replay risk across composing protocols",
                risk="high",
            ))

        # Must check nonce
        if not re.search(r"\bnonce", body, re.IGNORECASE):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-2612",
                function="permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                issue="does not check nonce",
                specRequirement="MUST use and increment nonce (EIP-2612)",
                composabilityImpact="signature replay allows repeated approvals",
                risk="high",
            ))

        # Must use ecrecover or ECDSA library for signature verification
        if not re.search(r"\becrecover\b|\bECDSA\.recover\b|\bSignatureChecker\b", body):
            if not re.search(r"\bsuper\.\s*permit\b", body):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-2612",
                    function="permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                    issue="no ecrecover or ECDSA.recover in permit body",
                    specRequirement="MUST verify signature via ecrecover (EIP-2612)",
                    composabilityImpact="forged permit signatures accepted; unauthorized approvals via composing protocols",
                    risk="critical",
                ))

    # DOMAIN_SEPARATOR should incorporate chainId to prevent cross-chain replay
    ds_body = _all_overload_bodies(src, "DOMAIN_SEPARATOR")
    if ds_body:
        if not re.search(r"\bchainId\b|\bblock\.chainid\b|chain_id", ds_body, re.IGNORECASE):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-2612",
                function="DOMAIN_SEPARATOR()",
                issue="DOMAIN_SEPARATOR does not include chainId",
                specRequirement="DOMAIN_SEPARATOR MUST include chainId (EIP-712)",
                composabilityImpact="permit signatures valid on forked chains; cross-chain replay",
                risk="high",
            ))
    elif re.search(r"\bDOMAIN_SEPARATOR\b", src):
        # Check if DOMAIN_SEPARATOR is an immutable that doesn't recompute
        # on chain fork (should recompute when block.chainid changes)
        if re.search(r"\bimmutable\b[^;]*\bDOMAIN_SEPARATOR\b", src):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-2612",
                function="DOMAIN_SEPARATOR",
                issue="DOMAIN_SEPARATOR stored as immutable without recomputation on chainId change",
                specRequirement="DOMAIN_SEPARATOR SHOULD be recomputed if chainId changes (EIP-712 fork protection)",
                composabilityImpact="post-fork permit signatures remain valid on both chains",
                risk="medium",
            ))

    return diffs


#: ``contract Vault is ERC165`` / ``is ERC165Upgradeable`` — a *concrete*
#: ERC-165 base whose ``supportsInterface`` this file inherits and therefore
#: never declares itself. ``\bERC165`` deliberately does not match ``IERC165``:
#: inheriting the bare interface leaves the member abstract, so that contract
#: really must implement it and is still flagged.
_RE_INHERITS_ERC165 = re.compile(r"\bcontract\s+\w+\s+is\b[^{]*\bERC165\w*")

#: A ``supportsInterface`` body that hands the question to its base.
#:
#: The canonical compliant override is ``return <own ids> ||
#: super.supportsInterface(interfaceId);`` — the base (OpenZeppelin's
#: ``ERC165``, ``AccessControlUpgradeable``, …) is what answers
#: ``0x01ffc9a7``, and the overriding file never names the constant. That base
#: body is not visible from this file, so whether ``0x01ffc9a7`` is answered
#: cannot be established here either way, and #3094 already settled which way
#: this checker resolves an invisible base: withhold the claim rather than
#: guess it. The ``0xffffffff`` check below has carried this same escape since
#: it was written; only the ``0x01ffc9a7`` check above lacked it, so five
#: correct delegating overrides on one run were each reported as
#: "does not check for ERC-165 interface ID". A body that *shadows* the base
#: without calling it — ``return interfaceId == 0xdeadbeef;`` — matches nothing
#: here and is still flagged, which is the whole point of keeping the escape
#: pinned to the call rather than to the word ``super``. (#3697)
_RE_DELEGATES_SUPPORTS_INTERFACE = re.compile(r"\bsuper\.\s*supportsInterface\b")

#: ``type(IERC165).interfaceId`` — the other spelling of ``0x01ffc9a7``. A body
#: comparing against it satisfies the requirement as squarely as the hex
#: literal does; matching only the literal made the idiomatic form a false
#: positive. (#3697)
_RE_IERC165_TYPE_ID = re.compile(
    r"\btype\s*\(\s*IERC165\s*\)\s*\.\s*interfaceId\b",
)


def _check_erc165(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-165 behavioral compliance."""
    diffs: list[ErcComplianceDiff] = []

    # If contract claims ERC-165 but has no supportsInterface.
    # ``_detect_ercs_in_source`` flags ERC-165 on any file that merely *mentions*
    # erc165 — including via ``import ".../ERC165.sol"`` and the inheritance
    # list — and this check then demanded the declaration in the same file. So
    # ``contract Vault is ERC165 {}``, a correct consumer of OpenZeppelin's
    # implementation, was reported medium-risk "missing supportsInterface". The
    # inherited body is not visible here, so the claim cannot be established
    # soundly and is withheld rather than guessed. Only this one diff is
    # withheld — a file that *does* declare supportsInterface is still checked
    # for the 0x01ffc9a7 / 0xffffffff bodies below. (#3094)
    if not re.search(r"\bfunction\s+supportsInterface\b", src):
        if _RE_INHERITS_ERC165.search(src):
            return diffs
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-165",
            function="supportsInterface(bytes4)",
            issue="missing supportsInterface implementation",
            specRequirement="MUST implement supportsInterface (EIP-165)",
            composabilityImpact="composing protocols cannot detect capabilities; fall back to wrong path",
            risk="medium",
        ))
    else:
        body = _all_overload_bodies(src, "supportsInterface")
        if body:
            # Must return true for 0x01ffc9a7 (ERC-165 interface ID) — named
            # as the literal, as ``type(IERC165).interfaceId``, or answered by
            # the base through ``super.supportsInterface`` (#3697).
            if not (
                re.search(r"0x01ffc9a7", body)
                or _RE_IERC165_TYPE_ID.search(body)
                or _RE_DELEGATES_SUPPORTS_INTERFACE.search(body)
            ):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-165",
                    function="supportsInterface(bytes4)",
                    issue="does not check for ERC-165 interface ID (0x01ffc9a7)",
                    specRequirement="MUST return true for 0x01ffc9a7 (EIP-165)",
                    composabilityImpact="ERC-165 detection itself fails",
                    risk="low",
                ))

            # Must return false for 0xffffffff
            if not re.search(r"0xffffffff", body) and not _RE_DELEGATES_SUPPORTS_INTERFACE.search(body):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-165",
                    function="supportsInterface(bytes4)",
                    issue="does not explicitly return false for 0xffffffff",
                    specRequirement="MUST return false for 0xffffffff (EIP-165)",
                    composabilityImpact="composing protocols may misidentify supported interfaces",
                    risk="low",
                ))

    return diffs


def _check_erc721(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-721 behavioral compliance."""
    diffs: list[ErcComplianceDiff] = []

    # safeTransferFrom must check onERC721Received. The delegation escape the
    # event checks below already had was missing here, so an overload that
    # simply forwards (``super.safeTransferFrom(...)`` / ``_safeTransfer(...)``
    # / the other overload) was reported HIGH. (#2639)
    body = _all_overload_bodies(src, "safeTransferFrom")
    delegates = bool(
        body
        and re.search(
            r"\bsuper\.|\b_safeTransfer\b|\bsafeTransferFrom\s*\(", body,
        )
    )
    if body and not delegates and not re.search(
        r"onERC721Received|_checkOnERC721Received", body,
    ):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-721",
            function="safeTransferFrom(address,address,uint256)",
            issue="does not call onERC721Received",
            specRequirement="MUST call onERC721Received on receiver (EIP-721)",
            composabilityImpact="tokens sent to contracts without handler are permanently lost",
            risk="high",
        ))

    # safeTransferFrom — verify return selector is checked
    if body and re.search(r"onERC721Received|_checkOnERC721Received", body):
        if not re.search(
            r"onERC721Received\.selector|0x150b7a02|_checkOnERC721Received|(?:require|revert).*(?:selector|0x150b7a02)",
            body,
        ):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-721",
                function="safeTransferFrom(address,address,uint256)",
                issue="calls onERC721Received but does not verify return selector",
                specRequirement="MUST check that onERC721Received returns 0x150b7a02 (EIP-721)",
                composabilityImpact="tokens accepted by contracts that don't properly implement the receiver interface",
                risk="medium",
            ))

    # transferFrom must validate ownership / approval
    body = _all_overload_bodies(src, "transferFrom")
    if body and not re.search(r"\b(?:require|revert|assert)\b", body):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-721",
            function="transferFrom(address,address,uint256)",
            issue="no validation found in transferFrom",
            specRequirement="MUST revert unless caller is owner/approved (EIP-721)",
            composabilityImpact="unauthorized transfers possible through composing protocols",
            risk="high",
        ))

    # Transfer event emission
    for fn in ("transferFrom", "safeTransferFrom"):
        fn_body = _all_overload_bodies(src, fn)
        if fn_body and not re.search(r"\bemit\s+Transfer\b|Transfer\s*\(", fn_body):
            if not re.search(r"\b_transfer\b|\b_safeTransfer\b|\bsuper\.", fn_body):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-721",
                    function=fn,
                    issue="does not emit Transfer event",
                    specRequirement="MUST emit Transfer event on any NFT transfer (EIP-721)",
                    composabilityImpact="composing protocols (marketplaces, indexers) monitoring Transfer events miss ownership changes",
                    risk="medium",
                ))

    # Approval event emission
    approve_body = _all_overload_bodies(src, "approve")
    if approve_body and not re.search(r"\bemit\s+Approval\b|Approval\s*\(", approve_body):
        if not re.search(r"\b_approve\b|\bsuper\.", approve_body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-721",
                function="approve(address,uint256)",
                issue="does not emit Approval event",
                specRequirement="MUST emit Approval event (EIP-721)",
                composabilityImpact="composing protocols tracking approvals via events see stale data",
                risk="medium",
            ))

    return diffs


def _check_erc1155(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-1155 behavioral compliance."""
    diffs: list[ErcComplianceDiff] = []

    # safeTransferFrom must check onERC1155Received
    body = _all_overload_bodies(src, "safeTransferFrom")
    if body and not re.search(r"onERC1155Received|_doSafeTransferAcceptanceCheck", body):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-1155",
            function="safeTransferFrom(address,address,uint256,uint256,bytes)",
            issue="does not call onERC1155Received",
            specRequirement="MUST call onERC1155Received on receiver (EIP-1155)",
            composabilityImpact="tokens sent to contracts without handler are permanently lost",
            risk="high",
        ))

    # safeTransferFrom — verify return selector is checked
    if body and re.search(r"onERC1155Received|_doSafeTransferAcceptanceCheck", body):
        if not re.search(
            r"onERC1155Received\.selector|0xf23a6e61|_doSafeTransferAcceptanceCheck|(?:require|revert).*(?:selector|0xf23a6e61)",
            body,
        ):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-1155",
                function="safeTransferFrom(address,address,uint256,uint256,bytes)",
                issue="calls onERC1155Received but does not verify return selector",
                specRequirement="MUST check that onERC1155Received returns 0xf23a6e61 (EIP-1155)",
                composabilityImpact="tokens accepted by contracts that don't properly implement the receiver interface",
                risk="medium",
            ))

    # safeBatchTransferFrom must check onERC1155BatchReceived
    body = _all_overload_bodies(src, "safeBatchTransferFrom")
    if body and not re.search(r"onERC1155BatchReceived|_doSafeBatchTransferAcceptanceCheck", body):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-1155",
            function="safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            issue="does not call onERC1155BatchReceived",
            specRequirement="MUST call onERC1155BatchReceived on receiver (EIP-1155)",
            composabilityImpact="batch-transferred tokens to contracts without handler are permanently lost",
            risk="high",
        ))

    # safeBatchTransferFrom — verify return selector is checked
    if body and re.search(r"onERC1155BatchReceived|_doSafeBatchTransferAcceptanceCheck", body):
        if not re.search(
            r"onERC1155BatchReceived\.selector|0xbc197c81|_doSafeBatchTransferAcceptanceCheck|(?:require|revert).*(?:selector|0xbc197c81)",
            body,
        ):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-1155",
                function="safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
                issue="calls onERC1155BatchReceived but does not verify return selector",
                specRequirement="MUST check that onERC1155BatchReceived returns 0xbc197c81 (EIP-1155)",
                composabilityImpact="batch tokens accepted by contracts that don't properly implement the receiver interface",
                risk="medium",
            ))

    # TransferSingle / TransferBatch event emission
    st_body = _all_overload_bodies(src, "safeTransferFrom")
    if st_body and not re.search(r"\bemit\s+TransferSingle\b|TransferSingle\s*\(", st_body):
        if not re.search(r"\b_safeTransferFrom\b|\b_doSafe|\bsuper\.", st_body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-1155",
                function="safeTransferFrom",
                issue="does not emit TransferSingle event",
                specRequirement="MUST emit TransferSingle event (EIP-1155)",
                composabilityImpact="composing protocols monitoring ERC-1155 events miss transfers",
                risk="medium",
            ))

    bt_body = _all_overload_bodies(src, "safeBatchTransferFrom")
    if bt_body and not re.search(r"\bemit\s+TransferBatch\b|TransferBatch\s*\(", bt_body):
        if not re.search(r"\b_safeBatchTransferFrom\b|\b_doSafe|\bsuper\.", bt_body):
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-1155",
                function="safeBatchTransferFrom",
                issue="does not emit TransferBatch event",
                specRequirement="MUST emit TransferBatch event (EIP-1155)",
                composabilityImpact="composing protocols monitoring ERC-1155 events miss batch transfers",
                risk="medium",
            ))

    return diffs


def _check_erc7540(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-7540 (async ERC-4626 vault) behavioral compliance.

    Async vaults split deposit/redeem into a request step and a later
    claim step. The composability hazards are missing pending/claimable
    accounting and missing operator authorization on the request/claim path
    (anyone claiming or front-running another controller's request).
    """
    src = _strip_comments(src)
    diffs: list[ErcComplianceDiff] = []

    has_req_deposit = bool(re.search(r"\bfunction\s+requestDeposit\b", src))
    has_req_redeem = bool(re.search(r"\bfunction\s+requestRedeem\b", src))
    if not (has_req_deposit or has_req_redeem):
        return diffs

    # Pending-request accounting must exist for the claimable lifecycle.
    if has_req_deposit and not re.search(r"\bpendingDepositRequest\b", src):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-7540",
            function="pendingDepositRequest(uint256,address)",
            issue="requestDeposit present but no pendingDepositRequest accounting",
            specRequirement="MUST expose pending/claimable request state (EIP-7540)",
            composabilityImpact="composing routers cannot tell when a request is claimable; funds stuck or double-claimed",
            risk="medium",
        ))
    if has_req_redeem and not re.search(r"\bpendingRedeemRequest\b", src):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-7540",
            function="pendingRedeemRequest(uint256,address)",
            issue="requestRedeem present but no pendingRedeemRequest accounting",
            specRequirement="MUST expose pending/claimable request state (EIP-7540)",
            composabilityImpact="composing protocols cannot tell when a redeem is claimable",
            risk="medium",
        ))

    # Operator model: request/claim on behalf of a controller must be gated
    # by an operator/controller authorization check *inside the function*.
    # A file-wide ``setOperator``/``isOperator`` presence check used to suppress
    # this unconditionally — but EIP-7540 *mandates* those, so every
    # spec-shaped async vault silenced the detector and the exact bug it
    # describes (an unauthorized requestDeposit) could never be reported.
    # ``gates_owner`` already accepts ``isOperator``/``_checkOperator`` in the
    # body, which is the sound signal. (#2644)
    for fn in ("requestDeposit", "requestRedeem"):
        body = _all_overload_bodies(src, fn)
        if not body:
            continue
        gates_owner = re.search(
            r"\b(msg\.sender\s*==\s*owner|owner\s*==\s*msg\.sender"
            r"|isOperator|_checkOperator|require\s*\(\s*controller)\b",
            body,
        )
        if not gates_owner:
            diffs.append(ErcComplianceDiff(
                contract=contract,
                standard="ERC-7540",
                function=f"{fn}(uint256,address,address)",
                issue=f"{fn} has no operator/controller authorization",
                specRequirement="request MUST be authorized by owner or an approved operator (EIP-7540)",
                composabilityImpact="anyone can open or front-run another controller's async request",
                risk="high",
            ))

    return diffs


def _check_erc6909(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-6909 (minimal multi-token) behavioral compliance.

    ERC-6909 carries a per-id allowance plus an operator model. The classic
    composability bug is a transferFrom that honors neither, or that confuses
    operator approval with per-id allowance.
    """
    src = _strip_comments(src)
    diffs: list[ErcComplianceDiff] = []

    body = _all_overload_bodies(src, "transferFrom")
    if body is None:
        return diffs

    honors_allowance = bool(re.search(r"\ballowance\b", body))
    honors_operator = bool(re.search(r"\b(isOperator|operator)\b", body))
    if not honors_allowance and not honors_operator:
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-6909",
            function="transferFrom(address,address,uint256,uint256)",
            issue="transferFrom checks neither per-id allowance nor operator approval",
            specRequirement="MUST decrement per-id allowance unless caller isOperator (EIP-6909)",
            composabilityImpact="unauthorized transfers of any id; approval model bypassed",
            risk="high",
        ))
    elif honors_operator and not honors_allowance:
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-6909",
            function="transferFrom(address,address,uint256,uint256)",
            issue="transferFrom honors operator but never consumes per-id allowance",
            specRequirement="MUST decrement per-id allowance for non-operator callers (EIP-6909)",
            composabilityImpact="a bounded per-id approval is treated as unlimited",
            risk="medium",
        ))

    return diffs


def _check_erc7683(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-7683 (cross-chain intents) behavioral compliance.

    Cross-chain orders must bind a fill deadline and, for gasless (signed)
    orders opened on behalf of a user, a nonce to prevent replay by fillers.
    """
    src = _strip_comments(src)
    diffs: list[ErcComplianceDiff] = []

    has_open = bool(re.search(r"\bfunction\s+open(For)?\b", src))
    has_resolve = bool(re.search(r"\bfunction\s+resolve(For)?\b", src))
    if not (has_open or has_resolve or re.search(r"\bCrossChainOrder\b", src)):
        return diffs

    if not re.search(r"\bfillDeadline\b|\bopenDeadline\b", src):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-7683",
            function="open(OnchainCrossChainOrder)",
            issue="cross-chain order flow has no fill/open deadline",
            specRequirement="orders MUST carry fillDeadline / openDeadline (EIP-7683)",
            composabilityImpact="fillers can settle stale orders; origin/destination settlement drift",
            risk="high",
        ))

    if re.search(r"\bfunction\s+openFor\b|\bfunction\s+resolveFor\b", src):
        for fn in ("openFor", "resolveFor"):
            body = _all_overload_bodies(src, fn)
            if body and not re.search(r"\bnonce\b", body):
                diffs.append(ErcComplianceDiff(
                    contract=contract,
                    standard="ERC-7683",
                    function=f"{fn}(GaslessCrossChainOrder,bytes,bytes)",
                    issue=f"{fn} (gasless signed order) does not bind a nonce",
                    specRequirement="gasless orders MUST bind a nonce to prevent replay (EIP-7683)",
                    composabilityImpact="a signed cross-chain order can be replayed by a filler",
                    risk="high",
                ))

    return diffs


def _check_erc2771(contract: str, src: str) -> list[ErcComplianceDiff]:
    """Check ERC-2771 (meta-transaction / trusted forwarder) compliance.

    A contract that resolves the sender through a forwarder must validate the
    forwarder, and must not mix raw ``msg.sender`` into access control while
    also honoring ``_msgSender()`` (sender-spoofing when composed).
    """
    src = _strip_comments(src)
    diffs: list[ErcComplianceDiff] = []

    uses_2771 = bool(re.search(
        r"\bERC2771Context\b|\b_msgSender\b|\btrustedForwarder\b", src,
    ))
    if not uses_2771:
        return diffs

    if not re.search(r"\bisTrustedForwarder\b|\btrustedForwarder\b", src):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-2771",
            function="_msgSender()",
            issue="meta-tx sender resolution without trusted-forwarder validation",
            specRequirement="MUST verify the caller is a trusted forwarder before trusting appended sender (EIP-2771)",
            composabilityImpact="any caller can spoof _msgSender() and impersonate arbitrary users",
            risk="high",
        ))

    # Raw msg.sender used for authorization while ERC-2771 is in play.
    if re.search(r"\b_msgSender\b", src) and re.search(
        r"require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*==", src,
    ):
        diffs.append(ErcComplianceDiff(
            contract=contract,
            standard="ERC-2771",
            function="(access control)",
            issue="raw msg.sender used for authorization in an ERC-2771 context",
            specRequirement="SHOULD use _msgSender() consistently for authorization (EIP-2771)",
            composabilityImpact="forwarded calls bypass or mismatch the intended caller identity",
            risk="medium",
        ))

    return diffs


_ERC_CHECKERS: dict[str, Callable[..., list]] = {
    "ERC-20": _check_erc20,
    "ERC-4626": _check_erc4626,
    "ERC-2612": _check_erc2612,
    "ERC-165": _check_erc165,
    "ERC-721": _check_erc721,
    "ERC-1155": _check_erc1155,
    "ERC-7540": _check_erc7540,
    "ERC-6909": _check_erc6909,
    "ERC-7683": _check_erc7683,
    "ERC-2771": _check_erc2771,
}


def scan_erc_compliance_diff(
    repo: Path,
    fingerprint: dict,
) -> list[ErcComplianceDiff]:
    """Scan source files for ERC behavioral non-compliance.

    Each file is judged only against the standards *it* names or implements.
    ``fingerprint.ercsDetected`` is a repo-wide set, so unioning it into every
    file cross-contaminated unrelated contracts: one vault mentioning
    ``totalAssets`` made surface_scan report ERC-4626 repo-wide and a plain
    staking contract was then flagged HIGH "no first-depositor / inflation
    attack protection"; the near-universal ERC-20 hit turned an internal
    ``library SafeTransferLib`` into HIGH "transfer does not return bool". It is
    now only a hint — upstream ERCs no evidence was found for are logged, not
    applied. (#2650)
    """
    _log("starting ERC compliance diff scan")

    sol_files = _collect_sol_files(repo)
    if not sol_files:
        _log("no .sol files found")
        return []

    # ERCs from upstream fingerprint
    upstream_ercs: set[str] = set()
    for e in fingerprint.get("ercsDetected") or []:
        normed = str(e).upper().replace("ERC", "ERC-").replace("ERC--", "ERC-")
        if not normed.startswith("ERC-"):
            normed = f"ERC-{normed}"
        upstream_ercs.add(normed)

    diffs: list[ErcComplianceDiff] = []
    seen: set[tuple[str, str, str]] = set()
    evidenced_ercs: set[str] = set()

    for f in sol_files:
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue

        src = _strip_comments(raw)
        if not src.strip():
            continue

        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            rel = f.name

        # Per-file evidence only — see the docstring for why upstream is not
        # unioned in here. (#2650)
        file_ercs = _detect_ercs_in_source(src)
        evidenced_ercs |= file_ercs

        for erc in file_ercs:
            checker = _ERC_CHECKERS.get(erc)
            if not checker:
                continue
            for d in checker(rel, src):
                key = (d.contract, d.function, d.issue)
                if key not in seen:
                    seen.add(key)
                    diffs.append(d)

    # Surface the gap rather than silently applying (or silently dropping) an
    # upstream standard no source file corroborates. (#2650)
    unevidenced = sorted(
        e for e in upstream_ercs - evidenced_ercs if e in _ERC_CHECKERS
    )
    if unevidenced:
        _log(
            "upstream ercsDetected with no per-file evidence, not applied: "
            + ", ".join(unevidenced)
        )

    _log(f"done: {len(diffs)} compliance issues found")
    return diffs


def run_selector_fingerprint(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[SelectorFingerprint]:
    """Phase 1.3.2 — Interface & Selector Fingerprinting.

    For bytecode-only targets: extract selectors from bytecode dispatch
    table, resolve signatures, match candidate interfaces.
    For source-available: also reads Foundry artifact methodIdentifiers.
    """
    _log("starting interface & selector fingerprinting")

    results: list[SelectorFingerprint] = []
    # RPC comes from scope.chains[].rpcUrl (see _extract_addresses); the legacy
    # environment["rpcEndpoints"] key — never populated on the Environment model
    # — is kept only as a backward-compatible fallback. (#2871)
    rpc_endpoints = environment.get("rpcEndpoints") or []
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

        # Raw-output filename stem. The label and the address are free text out
        # of scope.json, so slug them, and lead with the chain id: a "/" in a
        # label (a forge fully-qualified name such as "src/Vault.sol:Vault")
        # aimed save_raw at a non-existent directory and the FileNotFoundError
        # killed the whole phase, while the *same* label on two chains silently
        # left only the last chain's dump on disk. (#3162)
        chain_slug = _slug(str(chain_id)) or "0"
        addr_slug = _slug(name) or _slug(address) or "unnamed"
        raw_label = f"{chain_slug}-{addr_slug}"

        sf = SelectorFingerprint(address=address, chainId=chain_id)

        # Fetch bytecode and extract selectors
        rpc_url = entry.get("rpcUrl") or default_rpc
        bytecode = ""
        if has_cast and rpc_url:
            bytecode = _fetch_bytecode_cast(address, rpc_url, repo)

        if bytecode:
            raw_selectors = extract_selectors_from_bytecode(bytecode)
            _log(f"  extracted {len(raw_selectors)} selectors from bytecode")

            # Resolve via offline DB first
            offline = resolve_selectors_offline(raw_selectors)

            # Resolve remaining via cast / 4byte.directory. Track the source as
            # whichever resolver actually returned the signatures — not just
            # "cast" whenever cast happens to be installed.
            for sel in raw_selectors:
                sigs = list(offline.get(sel, []))
                source = "offline" if sigs else "unknown"

                if not sigs and has_cast:
                    resolved = _resolve_selector_cast(sel, repo)
                    if resolved:
                        sigs, source = resolved, "cast"

                if not sigs and has_curl:
                    resolved = _resolve_selector_4byte_directory(sel, repo)
                    if resolved:
                        sigs, source = resolved, "4byte-api"

                if not sigs and has_curl:
                    resolved = _resolve_selector_openchain(sel, repo)
                    if resolved:
                        sigs, source = resolved, "openchain"

                if not sigs and has_curl:
                    resolved = _resolve_selector_etherface(sel, repo)
                    if resolved:
                        sigs, source = resolved, "etherface"

                sf.detectedSelectors.append(
                    DetectedSelector(
                        selector=sel,
                        signatures=sigs,
                        source=source,
                    )
                )

            # Match candidate interfaces
            sf.candidateInterfaces = match_candidate_interfaces(raw_selectors)

            # Raw output
            sel_lines = [
                f"0x{ds.selector}: {', '.join(ds.signatures) or '?'}"
                for ds in sf.detectedSelectors
            ]
            save_raw(
                output_dir,
                f"selectors-{raw_label}",
                "\n".join(sel_lines),
            )

            iface_lines = [
                f"{ci.name} ({ci.confidence}): {', '.join(ci.selectors)}"
                for ci in sf.candidateInterfaces
            ]
            save_raw(
                output_dir,
                f"interfaces-{raw_label}",
                "\n".join(iface_lines),
            )

        results.append(sf)

    # ── Foundry artifacts (source-available path) ───────────────────────
    foundry_artifacts = _find_foundry_artifacts(repo)
    if foundry_artifacts:
        _log(f"found {len(foundry_artifacts)} Foundry artifacts")
        artifact_lines: list[str] = []

        for art in foundry_artifacts:
            method_ids = extract_selectors_from_foundry_artifact(art)
            if not method_ids:
                continue

            try:
                rel = str(art.relative_to(repo))
            except ValueError:
                rel = art.name

            sf = SelectorFingerprint(notes=rel)
            for sel, sig in sorted(method_ids.items()):
                sf.detectedSelectors.append(
                    DetectedSelector(
                        selector=sel,
                        signatures=[sig],
                        source="foundry-artifact",
                    )
                )

            all_sels = list(method_ids.keys())
            sf.candidateInterfaces = match_candidate_interfaces(all_sels)

            results.append(sf)
            artifact_lines.append(
                f"{rel}: {len(method_ids)} selectors, "
                f"interfaces={[ci.name for ci in sf.candidateInterfaces]}"
            )

        save_raw(output_dir, "foundry-selectors", "\n".join(artifact_lines))

    # ── selector collision & shadow detection ───────────────────────────
    # The capability this phase is advertised as providing; it ran nowhere
    # before. Reported through the raw artifact and the log because
    # SelectorFingerprint has no field to carry it. (#3160)
    collisions = detect_selector_collisions(results)
    if collisions:
        _log(f"found {len(collisions)} selector collisions / shadowed functions")
        save_raw(
            output_dir,
            "selector-collisions",
            "\n".join(
                f"[{c['kind']}] 0x{c['selector']} "
                f"({', '.join(c['signatures'])}) in {', '.join(c['contracts'])}: "
                f"{c['detail']}"
                for c in collisions
            ),
        )
    else:
        _log("no selector collisions detected")

    _log(f"done: {len(results)} selector fingerprint entries")
    return results
