"""
Phase 1.3.5 — Similarity & Clone Fingerprinting

Terminal layer of the bytecode-only pipeline.  Answers *"have I seen
this contract before?"* by comparing bytecode hashes, selector overlap,
and normalised code to known contracts and local artefacts.

Four tool buckets:
  1. Source clones — hash / normalised comparison of Solidity files
  2. Function-level similarity — selector-set overlap ratio
  3. Deployed-bytecode similarity — exact / stripped-metadata matching
  4. Family classification — reuse from 1.3.4

Populates: ``cloneOf``, ``similarTo[]``, ``confidenceScore``.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from audit_core.build_roots import (
    artifact_contract_name,
    foundry_out_dirs,
    hardhat_artifact_dirs,
    source_dirs,
)
from audit_core.keccak import function_selector
from audit_core.models import SimilarityFingerprint, SimilarityMatch

# One diffyscan-output vocabulary for both phases that drive the binary; p0
# owns it because p0 is where the verdict has to be a verdict. (#3697)
from audit_core.phases.p0_scoping.provenance_check import (
    diffyscan_failure_reason,
    parse_diffyscan,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "1.3.5"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── bytecode normalisation ────────────────────────────────────────────────


def strip_0x(hexstr: str) -> str:
    """Remove optional ``0x`` prefix and lowercase."""
    raw = hexstr.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]
    return raw.lower()


def canon_selector(sel: str) -> str:
    """Canonicalise a 4-byte selector to lowercase 8-hex with no ``0x``.

    Lets on-chain selectors (often ``0x...``) compare equal to selectors
    derived from ABI signatures via :func:`audit_core.keccak.function_selector`.
    """
    return strip_0x(sel)


def strip_cbor_metadata(bytecode_hex: str) -> str:
    """Strip the trailing CBOR metadata block from runtime bytecode.

    Solidity appends a CBOR-encoded metadata block whose last two bytes
    encode its length.  Removing it allows two contracts compiled from
    the same source with different metadata to compare equal.
    """
    raw = strip_0x(bytecode_hex)
    if len(raw) < 4:
        return raw

    try:
        meta_len = int(raw[-4:], 16) * 2  # length in hex chars
    except ValueError:
        return raw

    # Reject a length that would strip the whole string (or past its start):
    # the slice removes ``meta_len + 4`` chars, so it must leave something.
    # Guarding only ``meta_len >= len(raw)`` still lets ``meta_len + 4 >
    # len(raw)`` slice past the start and silently return "" (dropping normHash).
    if meta_len < 4 or len(raw) - meta_len - 4 <= 0:
        return raw

    return raw[: -meta_len - 4]  # strip metadata + length suffix


def strip_constructor_args(bytecode_hex: str) -> str:
    """Trim trailing ABI-encoded constructor-argument words.

    Constructor args are appended after the code section as 32-byte-aligned
    words; the zero-padded ones are trimmed here so a clone that differs only in
    trailing (zero) argument words still matches on ``normHash``. Only trailing
    all-zero 32-byte words are removed — never code — so this is safe.

    NOTE: inline *immutables* (non-zero PUSH values baked into runtime code) are
    not neutralised; masking those would require operand-level normalisation and
    risks false matches, so it is deliberately out of scope. (#961)
    """
    raw = strip_0x(bytecode_hex)
    # Strip trailing all-zero 32-byte (64 hex char) words.
    while len(raw) >= 64 and raw[-64:] == "0" * 64:
        raw = raw[:-64]
    return raw


def normalise_bytecode(bytecode_hex: str) -> str:
    """Normalise bytecode for comparison: strip 0x prefix, CBOR metadata."""
    raw = strip_cbor_metadata(bytecode_hex)
    return strip_constructor_args(raw)


def bytecode_hash(bytecode_hex: str) -> str:
    """SHA-256 hash of raw bytecode (after 0x strip)."""
    raw = strip_0x(bytecode_hex)
    if not raw:
        return ""
    try:
        return hashlib.sha256(bytes.fromhex(raw)).hexdigest()
    except ValueError:
        # Non-hex content (e.g. unresolved library link placeholders __$..$__
        # in Foundry artifacts) — mirror normalised_bytecode_hash.
        return ""


def normalised_bytecode_hash(bytecode_hex: str) -> str:
    """SHA-256 hash of normalised bytecode (metadata stripped)."""
    norm = normalise_bytecode(bytecode_hex)
    if not norm:
        return ""
    try:
        return hashlib.sha256(bytes.fromhex(norm)).hexdigest()
    except ValueError:
        return ""


# ── selector overlap similarity ───────────────────────────────────────────


def _selector_overlap_sets(sa: set[str], sb: set[str]) -> float:
    """Jaccard index of two pre-built selector sets.  Returns 0.0–1.0.

    Split out so callers that compare one set against many (the O(n²) registry
    self-comparison) can build each set once instead of rebuilding it on every
    pairwise call.
    """
    if not sa and not sb:
        return 0.0
    intersection = sa & sb
    union = sa | sb
    return len(intersection) / len(union) if union else 0.0


def selector_overlap(a_sels: list[str], b_sels: list[str]) -> float:
    """Jaccard index of two selector sets.  Returns 0.0–1.0."""
    return _selector_overlap_sets(set(a_sels), set(b_sels))


# ── source-code normalisation & hashing ───────────────────────────────────


def _strip_comments(text: str) -> str:
    """Strip Solidity comments, leaving string literals intact. (#2874)

    The old ``re.sub(r"//[^\\n]*", "", text)`` was not literal-aware, so any
    URI inside a string (``"ipfs://Qm…"``, ``"https://…"``) swallowed the rest
    of that line — closing quote, value and ``;`` included. Two token contracts
    differing only in their base URI then normalised to identical text and were
    reported as a 1.0-confidence ``source-clone``; via :func:`source_hash`,
    ``fork_delta`` likewise ranked a fork modified only after such a URI as an
    unmodified fork base. One pass that tracks string state drops ``//`` and
    ``/* … */`` only when they really are comments.
    """
    out: list[str] = []
    quote = ""  # active string delimiter, "" when outside a literal
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            # An escape consumes the next char, so ``"a\\"b"`` stays one literal.
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            # A newline closes the state too: Solidity literals never span
            # lines, so an unterminated quote must not swallow the whole file.
            if ch == quote or ch == "\n":
                quote = ""
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl  # keep the newline as a token separator
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")  # separator, so ``uint/*c*/x`` never becomes ``uintx``
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def normalise_source(source_text: str) -> str:
    """Normalise Solidity source for clone comparison.

    Strips comments, pragmas, whitespace, and import paths to produce a
    canonical token stream that is resilient to formatting changes.
    """
    # Comments first, string-literal aware (#2874).
    text = _strip_comments(source_text)
    # Remove pragma lines
    text = re.sub(r"pragma\s+[^;]+;", "", text)
    # Remove import lines
    text = re.sub(r"import\s+[^;]+;", "", text)
    # Collapse whitespace
    text = re.sub(r"\s+", " ", text).strip()
    return text


def source_hash(source_text: str) -> str:
    """SHA-256 of normalised source text."""
    norm = normalise_source(source_text)
    if not norm:
        return ""
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


# ── Foundry / Hardhat artefact helpers ────────────────────────────────────


#: Directories under an artefact root that hold something other than contract
#: build artefacts. ``build-info/`` is where both toolchains dump the full solc
#: standard-json input/output (``out/build-info/``, ``artifacts/build-info/``) —
#: 50-500 MB per file on a mid-size project, and with no top-level
#: ``bytecode``/``deployedBytecode`` key, so ``_build_local_registry`` read and
#: ``json.loads``-ed every one of them only to discard it. The Hardhat
#: ``artifacts/`` fallback (taken whenever ``paths.sources`` is not
#: ``contracts/``) walked straight into it. (#3112)
_ARTEFACT_SKIP_DIRS = frozenset({"build-info"})


def _collect_artefacts(root: Path) -> list[Path]:
    """Collect contract build artefacts under *root*. (#3109, #3112)

    Two things are excluded, and only two: Hardhat's ``<Name>.dbg.json`` debug
    sidecars and the ``build-info/`` dumps above.

    The debug exclusion used to be the substring test ``"debug" in
    p.name.lower()``, which silently dropped every legitimately named contract —
    ``DebugToken.json``, ``SafeCastDebugger.json`` — from the clone registry, so
    a ``DebugToken`` that is a byte-identical copy of an upstream contract was
    never flagged, and p9's expected-bytecode baseline had no entry for it
    either. The companion ``"cache" in p.parts`` test went with it: it never
    matched a real Foundry cache (that lives at ``<repo>/cache``, never under
    ``out/``) but *did* match any repo checked out below a directory called
    ``cache``, dropping the whole registry. Skip-dirs are therefore matched on
    the path *relative to the artefact root*, never on the absolute parts.
    (#3109)
    """
    arts: list[Path] = []
    for p in root.rglob("*.json"):
        if p.name.endswith(".dbg.json"):
            continue
        if _ARTEFACT_SKIP_DIRS.intersection(p.relative_to(root).parts):
            continue
        arts.append(p)
    return sorted(arts)


def _find_foundry_artifacts(repo: Path) -> list[Path]:
    """Find Foundry build artefacts in out/, under every build root. (#3744)

    ``<repo>/out`` alone is right only when the Solidity project IS the repo
    root. On a workspace of sibling projects the local registry came back empty,
    which zeroes the artefact-comparison bucket AND makes the coverage stamp say
    the producer "had no input".
    """
    return _collect_many(foundry_out_dirs(repo))


def _find_hardhat_artifacts(repo: Path) -> list[Path]:
    """Find Hardhat build artefacts in artifacts/, under every build root. (#3744)"""
    return _collect_many(hardhat_artifact_dirs(repo))


def _collect_many(dirs: list[Path]) -> list[Path]:
    """:func:`_collect_artefacts` over several artefact roots, deduped. (#3744)"""
    found: list[Path] = []
    for base in dirs:
        found.extend(_collect_artefacts(base))
    return sorted(set(found))


def _extract_bytecode_from_data(data: dict) -> str:
    """Extract deployed bytecode from an already-parsed artefact object.

    Handles both artefact shapes, preferring ``deployedBytecode`` over
    ``bytecode``:

    * Foundry / solc standard-json — a dict ``{"object": "0x…"}``.
    * Standard Hardhat (``hh-sol-artifact-1``) — a hex **string**.
    """
    if not isinstance(data, dict):
        return ""
    for key in ("deployedBytecode", "bytecode"):
        value = data.get(key, {})
        if isinstance(value, dict):
            obj = value.get("object", "")
            if obj:
                return obj
        elif isinstance(value, str) and value:
            return value
    return ""


def _extract_bytecode_from_artifact(artifact_path: Path) -> str:
    """Extract deployed bytecode from a Foundry or Hardhat artefact."""
    try:
        data = json.loads(artifact_path.read_text())
    except (json.JSONDecodeError, OSError):
        return ""
    return _extract_bytecode_from_data(data)


# ── Solidity source file finder ───────────────────────────────────────────


def _out_of_scope_prefixes(scope: dict | None) -> tuple[str, ...]:
    """``scope.outOfScope`` as posix path prefixes. Pure. (#3691)"""
    if not isinstance(scope, dict):
        return ()
    entries = scope.get("outOfScope") or []
    if not isinstance(entries, list):
        return ()
    return tuple(
        s.replace("\\", "/").lstrip("./")
        for s in entries
        if isinstance(s, str) and s.strip()
    )


def _find_solidity_sources(
    repo: Path, scope: dict | None = None,
) -> list[Path]:
    """Find first-party *.sol files in src/ or contracts/ directories.

    ``lib/`` is deliberately not walked (#2879). The list is sorted, so vendored
    dependencies sorted ahead of ``src/`` and made ``sol_sources[0]`` (diffyscan's
    comparison target) and ``sol_sources[:5]`` (slither-simil's inputs) forge-std
    / OpenZeppelin files rather than the audited contracts — a guaranteed
    meaningless "deployed != source" verdict and a wasted similarity budget.
    Foundry also vendors nested copies of the same dependency, which surfaced as
    confidence-1.0 ``source-clone`` entries burying real first-party duplicates.

    A path the engagement lists in ``scope.outOfScope`` is dropped. The artefact
    half of this same producer has excluded vendored and test trees since #3558
    (:data:`_VENDORED_SOURCE_SEGMENTS`) while the source half excluded nothing,
    so one run compared 11 first-party artefacts and 42 source files — the extra
    22 being a vendored PancakeSwap V2 mock tree the auditor had already put out
    of scope. Two normalised-identical mocks are then emitted as a
    confidence-1.0 ``source-clone`` finding about code nobody is auditing, and
    the same list feeds diffyscan's target and slither-simil's inputs. The
    engagement's own ``outOfScope`` is used rather than a ``test/`` path
    heuristic, which would silently zero a target whose real sources live under
    such a segment (#3498). (#3691)

    ``src``/``contracts`` are resolved under EVERY build root, not under the
    repo root alone. A workspace of sibling projects keeps its Solidity in
    ``<member>/src``, so the old two-directory probe found nothing — and this
    list is what the coverage stamp counts when it decides whether to say the
    producer "had no input", so a zero here made a target with 40 contracts
    report as having no source to compare. (#3744)
    """
    sources: list[Path] = []
    for sdir in source_dirs(repo):
        sources.extend(sdir.rglob("*.sol"))
    sources = sorted(set(sources))
    excluded = _out_of_scope_prefixes(scope)
    if not excluded:
        return sources

    def in_scope(path: Path) -> bool:
        try:
            rel = path.relative_to(repo).as_posix()
        except ValueError:
            rel = path.as_posix()
        return not any(rel == e or rel.startswith(e.rstrip("/") + "/")
                       for e in excluded)

    kept = [p for p in sources if in_scope(p)]
    # Never let the filter empty the corpus: a scope that (mis)names the whole
    # tree would otherwise turn "nothing was compared" into a clean-looking [].
    return kept or sources


# ── address extraction (shared pattern) ───────────────────────────────────


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure.

    Each entry also carries the chain's ``rpcUrl`` (``scope.chains[].rpcUrl``,
    the field p0 actually writes and ``abi_fingerprint`` already reads) so the
    on-chain sub-layer can fetch bytecode. The RPC used to come solely from
    ``environment["rpcEndpoints"]`` — a key the ``Environment`` model and the
    environment.json template do not have, so it was always empty and the whole
    on-chain layer (bytecode fetch, clone comparison, Sourcify/Etherscan,
    source-write-to-disk, diffyscan) silently never ran. (#2655)
    """
    entries: list[dict] = []
    chains = scope.get("chains", []) or []
    # Nothing guaranteed ``chains`` was a list, only that its elements were
    # dicts, so a hand-edited scope.json carrying a non-iterable shape raised
    # TypeError straight out of the orchestrator and phase 1.3.5 produced
    # nothing at all. Degrade the way the hardened siblings do
    # (``structural_fingerprint``, ``abi_fingerprint``) — no on-chain targets —
    # and log it, so an unreadable scope is a recorded decision rather than a
    # silently empty layer. (#3113)
    if not isinstance(chains, list):
        _log(
            f"scope.chains is {type(chains).__name__}, not a list, so "
            "no on-chain targets were extracted"
        )
        return entries
    for chain in chains:
        # A malformed scope.json may carry a non-dict chain entry; skip it
        # rather than raising ``AttributeError`` out of the phase. (#2655)
        if not isinstance(chain, dict):
            continue
        chain_id = chain.get("chainId", 0)
        rpc_url = chain.get("rpcUrl", "") or ""
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append({
                        "address": addr,
                        "chainId": chain_id,
                        "name": name,
                        "rpcUrl": rpc_url,
                    })
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({
                        "address": addr, "chainId": chain_id, "rpcUrl": rpc_url,
                    })
    return entries


def _fetch_bytecode_cast(address: str, rpc_url: str, repo: Path) -> str:
    """Fetch runtime bytecode via ``cast code``."""
    result = run(
        ["cast", "code", address, "--rpc-url", rpc_url],
        cwd=repo,
        timeout=30,
    )
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


# ── cross-contract comparison helpers ─────────────────────────────────────


#: Per-entry ceiling on the emitted ``similarTo`` list. The artefact
#: self-comparison is O(n²) and nothing bounded the matches it appended, so a
#: registry holding a large selector-similar cluster (token adapters/mocks, or a
#: compiled ``lib/`` tree — Foundry ``out/`` routinely has 1000-5000 artefacts)
#: emitted quadratically many matches: 1200 artefacts produced 1,438,800
#: SimilarityMatch objects and a 199 MB fingerprint.json that every later phase
#: re-reads. Only the strongest matches carry signal, so the list is capped and
#: the number dropped is recorded rather than silently lost. (#2886)
_MAX_MATCHES_PER_ENTRY = 25

#: Registry size above which the artefact self-comparison drops the *pairwise
#: selector-overlap* scan — the quadratic set work (500→0.18 s, 4000→11.41 s) —
#: and keeps the cheap exact/normalised hash comparisons, which are the signal
#: an auditor actually wants. The skip is recorded in every emitted entry's
#: notes: a comparison that did not run must never read as "nothing similar".
#: (#2886)
_MAX_SELECTOR_OVERLAP_ARTEFACTS = 750


def _cap_matches(
    matches: list[SimilarityMatch], cap: int = 0,
) -> tuple[list[SimilarityMatch], int]:
    """Keep the ``cap`` strongest matches; return ``(kept, dropped)``. (#2886)

    Ranked by similarity so an exact/normalised clone can never be evicted by a
    crowd of 0.5-overlap selector matches, which would understate the verdict.
    """
    cap = cap or _MAX_MATCHES_PER_ENTRY
    if len(matches) <= cap:
        return matches, 0
    ranked = sorted(matches, key=lambda m: m.similarity, reverse=True)
    return ranked[:cap], len(matches) - cap


#: Path segments that mark a build artefact as vendored dependency output.
#:
#: `_find_solidity_sources` already refuses to walk `lib/` (#2879). The artefact
#: layer never got the same treatment, and a Foundry `out/` holds an artefact for
#: EVERYTHING compiled — so `lib/forge-std` (`console`, `stdJson`, `stdMath`,
#: `stdStorage`) and OpenZeppelin (`Address`, `Math`, `Strings`) all entered the
#: clone registry as first-party contracts. The run then reported OpenZeppelin's
#: `Address` as an in-scope contract with clone relations, which is not a
#: statement about the audited code at all. (#3558)
_VENDORED_SOURCE_SEGMENTS = ("lib/", "node_modules/", "dependencies/", "test/")


def _artefact_source_path(data: dict) -> str:
    """The `.sol` path an artefact was compiled from, or ``""``. Pure. (#3558)"""
    if not isinstance(data, dict):
        return ""
    ast = data.get("ast")
    if isinstance(ast, dict):
        p = ast.get("absolutePath")
        if isinstance(p, str) and p:
            return p
    meta = data.get("metadata")
    if isinstance(meta, dict):
        settings = meta.get("settings")
        if isinstance(settings, dict):
            target = settings.get("compilationTarget")
            if isinstance(target, dict) and target:
                first = next(iter(target), "")
                if isinstance(first, str):
                    return first
    # Hardhat's `hh-sol-artifact-1` shape.
    p = data.get("sourceName")
    return p if isinstance(p, str) else ""


def is_vendored_artefact(data: dict) -> bool:
    """True when a build artefact came from a vendored tree. Pure. (#3558)

    Decided from the source path the artefact carries. An artefact that names no
    source path is kept: dropping the whole registry on an unrecognised toolchain
    is the worse error, and it is the shape `_collect_artefacts` already guards
    against (#3109).
    """
    src = _artefact_source_path(data)
    if not src:
        return False
    norm = "/" + src.replace("\\", "/").lstrip("./")
    return any(f"/{seg}" in norm for seg in _VENDORED_SOURCE_SEGMENTS)


#: Below this, a "deployed bytecode" is a non-functional stub, not code.
#:
#: An internal-only library's DEPLOYED bytecode is a ~50-byte revert stub, and
#: `_extract_bytecode_from_data` prefers `deployedBytecode` over `bytecode`. So
#: after metadata normalisation every pure library compared equal to every other
#: pure library, and 21 mutually unrelated contracts — `Address` ↔ `Float` ↔
#: `Math` ↔ `Rlp` ↔ `MerklePatriciaVerifier` — clustered into one "clone" blob
#: at a flat 0.95. 426 of 464 pairs on that run were that one score. A ~50-byte
#: stub is not evidence of anything. (#3558)
_MIN_CLONE_CODE_SIZE = 64


def _build_local_registry(
    repo: Path,
) -> list[dict]:
    """Build a local registry of contract bytecodes for comparison.

    Scans Foundry / Hardhat artefacts and returns
    [{"label": str, "contract": str, "bytecodeHash": str, "normHash": str,
      "selectors": [str], "codeSize": int, "alsoBuiltAs": [str]}].

    Artefacts that are the *same contract* built twice — the Foundry and Hardhat
    outputs of one source file, say — are folded into a single entry, with the
    alternate paths kept on ``alsoBuiltAs``. (#2883)
    """
    registry: list[dict] = []

    for arts, src in (
        (_find_foundry_artifacts(repo), "foundry"),
        (_find_hardhat_artifacts(repo), "hardhat"),
    ):
        for art in arts:
            # Read + parse the artefact once, then reuse it for both bytecode
            # and ABI extraction (previously the file was read twice).
            try:
                data = json.loads(art.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            if is_vendored_artefact(data):
                continue
            bc = _extract_bytecode_from_data(data)
            if not bc:
                continue
            raw = strip_0x(bc)
            # An interface or abstract contract compiles to the *truthy* string
            # "0x", so ``not bc`` above never filtered it: it joined the
            # registry with bytecodeHash="", normHash="" and codeSize=0 but a
            # full ABI selector set, and then matched its own implementation at
            # ~0.86 selector-overlap. Every project therefore shipped a batch of
            # "this contract resembles a known contract" hits that were only its
            # own interface declarations. No deployed code, no clone candidate.
            # (#3117)
            if not raw:
                continue
            try:
                rel = str(art.relative_to(repo))
            except ValueError:
                rel = art.name

            # Extract selectors from ABI
            sels: list[str] = []
            abi = data.get("abi", []) if isinstance(data, dict) else []
            if isinstance(abi, list):
                for item in abi:
                    # An adversarial/malformed artefact may carry a non-dict ABI
                    # element (e.g. ``"abi": [null]``); guard so ``item.get`` /
                    # ``inp.get`` cannot raise AttributeError and abort the phase.
                    if not isinstance(item, dict):
                        continue
                    if item.get("type") == "function":
                        inputs = item.get("inputs", [])
                        if not isinstance(inputs, list):
                            inputs = []
                        inp_types = ",".join(
                            inp.get("type", "")
                            for inp in inputs
                            if isinstance(inp, dict)
                        )
                        name = item.get("name", "")
                        if not name:
                            continue
                        sig = f"{name}({inp_types})"
                        # 4-byte selector = keccak256(signature)[:4], so it
                        # compares directly against on-chain selectors.
                        sels.append(function_selector(sig))

            registry.append({
                "label": rel,
                # Contract identity, not artefact path: both toolchains name the
                # artefact after the contract (out/Token.sol/Token.json,
                # artifacts/contracts/Token.sol/Token.json). (#2883)
                # `.stem` alone is that name only under a SINGLE compiler
                # profile. A multi-profile build writes
                # `BitcoinLightClient.0.8.30.json` and `…0.8.35.json`, whose
                # stems differ — and identity is what the self-exclusion in
                # `_find_similar_contracts` keys on, so one contract compiled
                # twice would be emitted as a clone of itself. (#3744)
                "contract": artifact_contract_name(art),
                "bytecodeHash": bytecode_hash(raw),
                "normHash": normalised_bytecode_hash(raw),
                "selectors": sels,
                # Cached set of the selectors above, so the O(n²) registry
                # self-comparison builds each entry's set once, not per pair.
                "_selectorSet": set(sels),
                "codeSize": len(raw) // 2,
                "source": src,
                "alsoBuiltAs": [],
            })

    return _dedupe_registry(registry)


def _dedupe_registry(registry: list[dict]) -> list[dict]:
    """Fold repeated builds of one contract into a single entry. (#2883)

    Self-exclusion in :func:`_compare_to_registry` keys on the artefact *path*,
    so the Foundry and Hardhat builds of the same contract were two distinct
    registry entries and each was reported as a 0.95-confidence
    ``normalised-bytecode`` clone of the other — a "clone detected" verdict
    where nothing was cloned. Identity here is (contract name, normalised code,
    selector set): two artefacts agreeing on all three are one contract built
    twice, never two contracts worth comparing. Anything that differs — two
    genuinely different ``Token`` implementations, say — stays a separate entry
    and is still compared, so no real near-clone signal is lost.
    """
    by_identity: dict[tuple, dict] = {}
    deduped: list[dict] = []
    for entry in registry:
        key = (
            entry["contract"],
            entry["normHash"],
            tuple(sorted(entry["selectors"])),
        )
        first = by_identity.get(key)
        if first is None:
            by_identity[key] = entry
            deduped.append(entry)
            continue
        first["alsoBuiltAs"].append(entry["label"])
    return deduped


def _compare_to_registry(
    target_hash: str,
    target_norm_hash: str,
    target_selectors: list[str],
    registry: list[dict],
    exclude_label: str = "",
    *,
    skip_selector_overlap: bool = False,
) -> tuple[str, list[SimilarityMatch]]:
    """Compare a target contract against the local registry.

    Returns (cloneOf, similarTo). With *skip_selector_overlap* the pairwise
    Jaccard scan is dropped and only the hash comparisons run — how the
    self-comparison degrades on a huge registry instead of paying the quadratic
    set work; callers must record the skip so it does not read as "no
    similarity found". (#2886)
    """
    clone_of = ""
    similar_to: list[SimilarityMatch] = []

    # Build the target selector set once (not once per registry entry).
    target_sel_set = set(target_selectors)

    # Self-exclusion keyed on the artefact PATH let 27 of 41 entries report a
    # contract as a clone of itself: `_dedupe_registry` folds two entries only
    # when contract name, normHash AND selector set all agree, so any route by
    # which one contract reaches the registry under two non-identical labels
    # survived as a pair. Exclude by contract identity too. (#2883, #3558)
    exclude_contract = next(
        (e.get("contract", "") for e in registry
         if e["label"] == exclude_label), "")

    for entry in registry:
        if entry["label"] == exclude_label:
            continue
        if exclude_contract and entry.get("contract") == exclude_contract:
            continue

        # Exact bytecode match
        if target_hash and entry["bytecodeHash"] == target_hash:
            clone_of = entry["label"]
            similar_to.append(SimilarityMatch(
                name=entry["label"],
                matchType="exact-bytecode",
                similarity=1.0,
                source=entry["source"],
            ))
            continue

        # Normalised bytecode match (metadata-stripped). Skipped below the stub
        # floor: two internal-only libraries agree there because neither has
        # deployed code, not because one is a clone of the other. (#3558)
        if (
            target_norm_hash
            and entry["normHash"] == target_norm_hash
            and entry.get("codeSize", 0) >= _MIN_CLONE_CODE_SIZE
        ):
            similar_to.append(SimilarityMatch(
                name=entry["label"],
                matchType="normalised-bytecode",
                similarity=0.95,
                source=entry["source"],
            ))
            if not clone_of:
                clone_of = entry["label"]
            continue

        # Selector overlap — only when both have selectors. Reuse the entry's
        # cached selector set when present (``_build_local_registry`` supplies
        # it); fall back to building it for a manually-assembled registry.
        if skip_selector_overlap:
            continue
        entry_sel_set = entry.get("_selectorSet")
        if entry_sel_set is None:
            entry_sel_set = set(entry.get("selectors", []))
        if target_sel_set and entry_sel_set:
            overlap = _selector_overlap_sets(target_sel_set, entry_sel_set)
            if overlap >= 0.5:
                similar_to.append(SimilarityMatch(
                    name=entry["label"],
                    matchType="selector-overlap",
                    similarity=round(overlap, 4),
                    source=entry["source"],
                ))

    # The selector-overlap branch never touched `clone_of`, yet emission is
    # gated only on `if similar_to` — so 14 of 41 entries were emitted with an
    # empty `cloneOf`, and `SimilarityFingerprint` names the SUBJECT contract
    # nowhere but free-text `notes`. A selector-overlap relation therefore had
    # neither side readable from a structured field. That unreadable set is
    # exactly where the Mochi answer lived: the two genuine ~99% clone pairs
    # (`UniswapV2CSSR` ↔ `SushiswapV2CSSR`, and their LP adapters) matched at
    # selector-overlap 1.0 with `cloneOf: ""`. Fall back to the strongest
    # match, so the headline field always names the other side. (#3558)
    if not clone_of and similar_to:
        clone_of = max(similar_to, key=lambda m: m.similarity).name

    return clone_of, similar_to


# ── Sourcify similarity lookup ────────────────────────────────────────────


def _run_sourcify_lookup(
    address: str, chain_id: int, repo: Path, output_dir: Path | None,
) -> dict:
    """Query Sourcify for a verified source match."""
    result = run(
        [
            "curl", "-sf",
            f"https://sourcify.dev/server/check-by-addresses"
            f"?addresses={address}&chainIds={chain_id}",
        ],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return {}

    save_raw(output_dir, f"sourcify-{address}", result.stdout)

    try:
        data = json.loads(result.stdout)
        if isinstance(data, list) and data:
            return data[0]
    except json.JSONDecodeError:
        pass
    return {}


# ── Etherscan similar-match lookup ────────────────────────────────────────


def _run_etherscan_lookup(
    address: str, repo: Path, output_dir: Path | None,
) -> dict:
    """Check Etherscan for verified source code of an address."""
    result = run(
        [
            "cast", "etherscan-source", "--json", address,
        ],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return {}

    save_raw(output_dir, f"etherscan-{address}", result.stdout)

    try:
        data = json.loads(result.stdout)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    return {}


def _is_source_content_map(obj: object) -> bool:
    """True when *obj* is a ``{path: {"content": "…"}}`` verified-source map.

    Tells Etherscan's standard-json ``sources`` block apart from its legacy
    multi-file payload, which is that same map at the top level with no
    wrapper. ``any`` rather than ``all``: a standard-json ``sources`` may mix
    ``content`` entries with ``urls``-only ones, and the ``content`` ones are
    still the files worth writing. (#3120)
    """
    if not isinstance(obj, dict):
        return False
    return any(
        isinstance(v, dict) and isinstance(v.get("content"), str) and v["content"]
        for v in obj.values()
    )


def _write_etherscan_source_to_disk(
    repo: Path,
    contract_name: str,
    source_code: str,
) -> list[str]:
    """Write Etherscan-verified source files from *source_code* into ``repo/src/``.

    Handles the three formats returned by ``cast etherscan-source --json``:

    1. Plain Solidity string → written as ``src/<ContractName>.sol``.
    2. Standard JSON input  → ``{"language": "Solidity", "sources": {...}}``,
       optionally wrapped in the extra braces Etherscan adds (``{{…}}``).
    3. Legacy multi-file map → ``{"Path.sol": {"content": "…"}}``, the same
       source map with no ``"sources"`` wrapper.

    Returns a list of relative paths written (e.g. ``["src/Vault.sol"]``).
    """
    src_dir = repo / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    if not source_code:
        return written

    # Strip optional outer double-braces from Etherscan multi-file format
    stripped = source_code.strip()
    if stripped.startswith("{{") and stripped.endswith("}}"):
        stripped = stripped[1:-1]

    # Attempt to parse as JSON (multi-file or standard JSON input)
    try:
        obj = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        obj = None

    if isinstance(obj, dict):
        # Standard JSON input: {"language": "Solidity", "sources": {"path": {"content": "..."}}}
        sources = obj.get("sources")
        if not _is_source_content_map(sources):
            # Legacy multi-file: the payload *is* the {path: {"content": …}}
            # map. The docstring always promised this third format but only two
            # were implemented — it fell into this branch, found no "sources"
            # key and returned [] having written nothing and warned nobody. The
            # source-clone comparison then found no local source for the address
            # and reported no match: a silent false negative on the clone
            # detector, which reads exactly like a clean result. (#3120)
            sources = obj if _is_source_content_map(obj) else {}
        if not isinstance(sources, dict):
            sources = {}          # a null/non-object "sources" is "none written"
        if not sources:
            _log("etherscan verified source carried no writable sources map")
        src_root = src_dir.resolve()
        for path_key, file_obj in sources.items():
            content = file_obj.get("content", "") if isinstance(file_obj, dict) else ""
            if not content:
                continue
            # Preserve directory structure under src/, but confine the write:
            # an absolute or ``../``-containing path_key from an adversarial
            # verified-source payload would otherwise escape src/ and write an
            # arbitrary file. (#932)
            dest = (src_dir / path_key).resolve()
            if not dest.is_relative_to(src_root):
                continue
            # A key that names no file — "", "." or "./" — resolves to src/
            # itself, and a path *is* relative to itself, so the containment
            # check above passed and ``write_text`` then targeted a directory:
            # an uncaught IsADirectoryError straight out of the p1.3.5
            # orchestrator, so fingerprint.json was never written and the whole
            # phase was lost. A trailing-slash key ("contracts/") is the same
            # mistake one level down — it wrote a *file* named ``contracts``
            # where a directory was meant, which then broke every later
            # ``contracts/Foo.sol`` key with NotADirectoryError. Require the key
            # to actually name a Solidity file. (#3137)
            if dest == src_root or dest.is_dir() or not dest.name.endswith(".sol"):
                _log(f"skipping verified-source key {path_key!r}: names no .sol file")
                continue
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
            except OSError as exc:
                # One unwritable key must not abort the phase — the remaining
                # files are still worth having on disk. (#3137)
                _log(f"could not write verified source {path_key!r}: {exc}")
                continue
            written.append(str(dest.relative_to(repo.resolve())))
    else:
        # Plain source string — write as single file
        safe_name = contract_name.replace("/", "_").strip() or "Contract"
        if not safe_name.endswith(".sol"):
            safe_name += ".sol"
        dest = src_dir / safe_name
        dest.write_text(source_code, encoding="utf-8")
        written.append(str(dest.relative_to(repo)))

    return written


# ── Slither-simil integration ────────────────────────────────────────────


def _run_slither_simil(
    target: str, repo: Path, output_dir: Path | None,
) -> list[dict]:
    """Run slither-simil for function-level ML similarity."""
    result = run(
        ["slither-simil", "info", target, "--json", "-"],
        cwd=repo,
        timeout=120,
    )
    if result.returncode != 0 or not result.stdout:
        return []

    save_raw(output_dir, f"slither-simil-{Path(target).name}", result.stdout)

    try:
        data = json.loads(result.stdout)
        if isinstance(data, list):
            return data
    except json.JSONDecodeError:
        pass
    return []


#: Keys a slither-simil result object may carry the matched unit's name under,
#: and the keys it may carry its score under. The tool's JSON is not pinned by a
#: schema, so both are probed in order and anything unreadable is *counted*
#: rather than guessed at. (#3249)
_SIMIL_NAME_KEYS = ("contract", "filename", "function", "name", "target")
_SIMIL_SCORE_KEYS = ("similarity", "score")


def _slither_simil_matches(
    hits: list[dict],
) -> tuple[list[SimilarityMatch], int]:
    """Turn slither-simil output into matches; return ``(matches, unread)``.

    Only a hit that names the unit it matched *and* carries a 0.0-1.0 score
    becomes a :class:`SimilarityMatch`; anything else is counted into *unread*
    so the caller can surface it in the entry's notes. A function-similarity hit
    whose score cannot be read is not evidence at a made-up strength — a
    fabricated number costs an auditor as much as a missed one. (#3249)
    """
    matches: list[SimilarityMatch] = []
    unread = 0
    for item in hits:
        if not isinstance(item, dict):
            unread += 1
            continue
        name = ""
        for key in _SIMIL_NAME_KEYS:
            value = item.get(key)
            if isinstance(value, str) and value:
                name = value
                break
        score: float | None = None
        for key in _SIMIL_SCORE_KEYS:
            value = item.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                score = float(value)
                break
        if not name or score is None or not 0.0 <= score <= 1.0:
            unread += 1
            continue
        matches.append(SimilarityMatch(
            name=name,
            matchType="function-similarity",
            similarity=round(score, 4),
            source="slither-simil",
        ))
    return matches, unread


# ── confidence scoring ────────────────────────────────────────────────────


def score_confidence(
    clone_of: str,
    similar_to: list[SimilarityMatch],
) -> float:
    """Compute a 0.0–1.0 confidence score.

    - Exact-bytecode match → 1.0
    - Normalised clone (``clone_of`` set and a ≥0.9 match) → 0.95
    - Any other match → best similarity * 0.8, capped at 0.95
    - ``clone_of`` with no match behind it → 0.1

    The *number* of matches is deliberately not read. The docstring used to
    promise "normalised clone → 0.9" and "multiple weak signals with agreement
    → boosted"; the first was simply wrong (the code has always returned 0.95)
    and the second was never implemented, so three 0.6 selector-overlap hits
    scored exactly the same 0.48 as one. Counting them would not fix that:
    repeated overlap against a family of near-identical mocks is one signal
    seen many times, not independent agreement, and inflating confidence on it
    would manufacture a false alarm. The scale is documented as it behaves so a
    severity/report reader calibrating against it reads the real number. (#3248)
    """
    if not clone_of and not similar_to:
        return 0.0

    max_sim = 0.0
    for m in similar_to:
        if m.matchType == "exact-bytecode":
            return 1.0
        max_sim = max(max_sim, m.similarity)

    if clone_of and max_sim >= 0.9:
        return 0.95

    if max_sim > 0:
        return round(min(max_sim * 0.8, 0.95), 4)

    return 0.1 if clone_of else 0.0


def _note_missing_substrate(
    sf: SimilarityFingerprint, sels: list[str], registry: list[dict],
) -> None:
    """Say on the row when there was nothing to compare it against. (#3834)

    An on-chain row carries `similarTo: []` and `confidenceScore: 0.0` whether
    the comparison ran and found nothing or never had an input, and a reader
    takes the first reading — the same mistake #3697 fixed one branch below,
    for diffyscan.

    Both inputs are supplied by something else. The local registry is built
    from Foundry/Hardhat build output, so it is empty until the target
    compiles; `sels` comes from `fingerprint.selectorFingerprints`, written by
    `selector_fingerprint` (1.3.2), so it is empty whenever that has not run
    or has not merged yet. On a BOB target both were empty for all 14
    addresses: the artefact showed 14 rows at confidence 0.0 with
    `targetSelectors: 0` and no note, which reads as "14 contracts compared,
    none resembles anything known" when in fact nothing was compared. Note
    the absent input, and mark the selector half structurally so a consumer
    does not have to parse prose.
    """
    if sels and registry:
        return
    if isinstance(sf.selectorOverlap, dict) and not sels:
        sf.selectorOverlap["selectorDataUnavailable"] = True
    if not sels and not registry:
        note = (
            "nothing was compared: the local artefact registry is empty (no "
            "Foundry/Hardhat build output was found) and no selectors are "
            "known for this address (selector_fingerprint wrote no entry for "
            "it). cloneOf, similarTo and confidenceScore are UNDECIDED here, "
            "not 'nothing similar'. Build the project and run "
            "selector_fingerprint first"
        )
    elif not sels:
        note = (
            "selector overlap was not computed: no selectors are known for "
            "this address (selector_fingerprint wrote no entry for it), so "
            "only the bytecode-hash comparison ran"
        )
    else:
        note = (
            "the local artefact registry is empty (no Foundry/Hardhat build "
            "output was found), so this address was compared against nothing. "
            "UNDECIDED, not 'nothing similar'"
        )
    sf.notes = f"{sf.notes}; {note}" if sf.notes else note


# ── diffyscan (deployed vs source comparison) ──────────────────────────────


def diffyscan_compared(raw: str, returncode: int) -> bool:
    """True only when a diffyscan run really compared something. Pure. (#3697)

    A readable verdict outranks the exit status in both directions. diffyscan
    exits non-zero on a genuine mismatch (``fail_on_bytecode_comparison_error``)
    — that is a comparison, and the loudest one — while an argparse usage error
    or a config-validation traceback exits non-zero having compared nothing. The
    verdict vocabulary is p0's :func:`parse_diffyscan` rather than a second copy
    of the markers here.
    """
    verdict, _ = parse_diffyscan(raw)
    if verdict in ("match", "mismatch"):
        return True
    return returncode == 0 and bool((raw or "").strip())


def _run_diffyscan(
    repo: Path, address: str, contract_path: str,
    rpc_url: str, output_dir: Path | None,
) -> tuple[bool, str]:
    """Run ``diffyscan`` to compare deployed bytecode against local source.

    Returns ``(compared, raw_or_reason)``: the raw output when the run really
    compared something, otherwise a one-line reason it did not.

    The pair matters more than either half. The caller used to receive one
    string and test it for truthiness, so an argparse usage error — non-empty
    stderr — was indistinguishable from a completed comparison and was written
    into the artefact as ``diffyscan compared <file>`` on an entry carrying
    ``similarTo: []`` and ``confidenceScore: 0.0``. A crash rendered as a clean
    bill of health is the one output shape this pipeline may never produce.
    (#3697)
    """
    if not which("diffyscan"):
        _log("diffyscan not found, skipping")
        return False, "diffyscan is not installed"
    _log(f"diffyscan {address} vs {contract_path}")

    # Build a temporary config. It used to be created with ``dir=str(repo)`` —
    # inside the audited repository — which broke both ways: on a read-only
    # checkout or an immutable container layer (a normal way to guarantee an
    # audit cannot mutate its target) ``NamedTemporaryFile`` raised
    # PermissionError, and nothing caught it, so it propagated out of
    # ``run_similarity_fingerprint`` and aborted phase 1.3.5 — the one wrapper
    # in this module that did not degrade the way every ``runner.run`` sibling
    # does. On a writable repo it instead left a stray ``tmpXXXX.json`` in the
    # repo root for the length of the run, visible to ``git status`` and to
    # other detectors walking the tree. The system temp dir is neither the
    # target nor an artefact directory, so it is the right home for it. (#3139)
    import tempfile
    config = {
        "contracts": {address: contract_path},
        "rpc_url": rpc_url,
    }
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as f:
            json.dump(config, f)
            config_path = f.name
    except OSError as exc:
        _log(f"diffyscan: could not write temp config ({exc}), skipping")
        return False, f"diffyscan config could not be written ({exc})"

    try:
        # The config path is POSITIONAL. ``--config`` is an option no released
        # diffyscan has ever had, so every run of this wrapper died on
        # ``unrecognized arguments: --config`` while still returning its stderr
        # to a caller that read any text as success. ``--yes`` suppresses the
        # "Press Enter to proceed" prompt, which diffyscan only auto-skips when
        # stdin is non-interactive — true under the MCP server, false when the
        # phase is driven from a terminal, where it would stall to the timeout
        # once per address. (#3697)
        result = run(
            ["diffyscan", "--yes", config_path],
            cwd=repo,
            timeout=120,
        )
        raw = (result.stdout or "") + (result.stderr or "")
        save_raw(output_dir, f"diffyscan-{address[:10]}", raw)
        if not diffyscan_compared(raw, result.returncode):
            reason = (
                f"{diffyscan_failure_reason(raw, result.returncode)}; see "
                f"raw/diffyscan-{address[:10]}.txt"
            )
            _log(f"diffyscan compared nothing for {address[:10]}: {reason}")
            return False, reason
        return True, raw
    finally:
        Path(config_path).unlink(missing_ok=True)


# ── orchestrator ────────────────────────────────────────────────────────────


def run_similarity_fingerprint(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[SimilarityFingerprint]:
    """Phase 1.3.5 — Similarity & Clone Fingerprinting.

    Compares contracts against each other and against external
    registries to detect clones, near-clones, and behavioural
    similarity.
    """
    _log("starting similarity & clone fingerprinting")

    results: list[SimilarityFingerprint] = []
    # The RPC now comes from scope.chains[].rpcUrl (see _extract_addresses);
    # environment["rpcEndpoints"] is a key no producer writes and survives only
    # as a backward-compatible fallback for a hand-written environment. (#2655)
    rpc_endpoints = environment.get("rpcEndpoints", []) or []
    default_rpc = rpc_endpoints[0] if rpc_endpoints else ""
    has_cast = not skip_tools and which("cast")
    has_slither = not skip_tools and which("slither-simil")
    has_diffyscan = not skip_tools and which("diffyscan")

    # Build local artefact registry for cross-comparison
    registry = _build_local_registry(repo)
    _log(f"local registry: {len(registry)} artefacts")

    # Collect prior-layer data
    structural_fps = fingerprint.get("structuralFingerprints", [])
    selector_fps = fingerprint.get("selectorFingerprints", [])

    # Map structural fingerprint classification by address
    classif_by_addr: dict[str, str] = {}
    for sfp in structural_fps:
        addr = sfp.get("address", "")
        if addr:
            classif_by_addr[addr] = sfp.get("classification", "unknown")

    # Map selectors by address (from 1.3.2)
    sels_by_addr: dict[str, list[str]] = {}
    for sfp in selector_fps:
        addr = sfp.get("address", "")
        if addr:
            detected = sfp.get("detectedSelectors", [])
            sels_by_addr[addr] = [
                canon_selector(d.get("selector", ""))
                for d in detected if d.get("selector")
            ]

    # ── source-code clones ──────────────────────────────────────────────
    sol_sources = _find_solidity_sources(repo, scope)
    source_hashes: dict[str, list[str]] = {}  # hash → [file_path]
    for src_path in sol_sources:
        try:
            text = src_path.read_text(errors="replace")
        except OSError:
            continue
        h = source_hash(text)
        if h:
            source_hashes.setdefault(h, []).append(str(src_path))

    source_clone_groups = [
        paths for paths in source_hashes.values() if len(paths) > 1
    ]
    if source_clone_groups:
        lines = [
            f"clone group: {', '.join(grp)}" for grp in source_clone_groups
        ]
        save_raw(output_dir, "source-clones", "\n".join(lines))
        _log(f"found {len(source_clone_groups)} source clone groups")

        # Emit each source-clone group as a structured SimilarityFingerprint so
        # consumers of similarity-fingerprint.json see cloneOf/similarTo, not
        # just the raw source-clones text file.
        for grp in source_clone_groups:
            primary = grp[0]
            matches, dropped = _cap_matches([
                SimilarityMatch(
                    name=other,
                    matchType="source-clone",
                    similarity=1.0,
                    source="local-source",
                )
                for other in grp[1:]
            ])
            note = f"source clone group: {', '.join(grp)}"
            if dropped:
                # The group membership stays in the note; only the structured
                # list is capped, so nothing is hidden. (#2886)
                note += f" (similarTo capped: {dropped} member(s) not listed)"
            sf = SimilarityFingerprint(notes=note)
            sf.contract = Path(primary).stem
            sf.cloneOf = primary
            sf.similarTo = matches
            sf.confidenceScore = 1.0
            sf.source = "local-source"
            results.append(sf)

    # ── on-chain targets ────────────────────────────────────────────────
    addr_entries = _extract_addresses(scope)
    _log(f"found {len(addr_entries)} on-chain addresses")

    for entry in addr_entries:
        address = entry["address"]
        chain_id = entry.get("chainId", 0)
        name = entry.get("name", "")
        _log(f"processing {name or address} (chain {chain_id})")

        sf = SimilarityFingerprint(address=address, chainId=chain_id)
        sf.classification = classif_by_addr.get(address, "unknown")

        # Per-chain RPC, falling back to the legacy environment one. (#2655)
        rpc_url = entry.get("rpcUrl") or default_rpc

        # Fetch bytecode
        bytecode = ""
        if has_cast and rpc_url:
            bytecode = _fetch_bytecode_cast(address, rpc_url, repo)

        if bytecode:
            raw = strip_0x(bytecode)
            sf.bytecodeHash = bytecode_hash(raw)
            sf.codeSize = len(raw) // 2
            norm_hash = normalised_bytecode_hash(raw)

            # Compare against local registry
            sels = sels_by_addr.get(address, [])
            clone_of, similar_to = _compare_to_registry(
                sf.bytecodeHash, norm_hash, sels, registry,
            )
            similar_to, dropped = _cap_matches(similar_to)
            sf.cloneOf = clone_of
            sf.similarTo = similar_to
            sf.confidenceScore = score_confidence(clone_of, similar_to)
            sf.selectorOverlap = {
                "targetSelectors": len(sels),
            }
            if dropped:
                # Truncation is recorded, never silent. (#2886)
                sf.selectorOverlap["matchesTruncated"] = dropped
            _note_missing_substrate(sf, sels, registry)

            # External lookups
            if not skip_tools:
                sourcify = _run_sourcify_lookup(
                    address, chain_id, repo, output_dir,
                )
                if sourcify.get("status") in ("perfect", "partial"):
                    sf.source = "sourcify"
                    if not sf.cloneOf:
                        sf.cloneOf = f"sourcify-verified:{address}"
                    sf.confidenceScore = max(sf.confidenceScore, 0.9)

                etherscan_data = _run_etherscan_lookup(
                    address, repo, output_dir,
                )
                if etherscan_data.get("ContractName"):
                    if sf.source != "sourcify":
                        sf.source = "etherscan"
                    sf.notes = (
                        f"Etherscan: {etherscan_data.get('ContractName', '')}"
                    )
                    # Write verified source files to disk so static tools
                    # (slither, aderyn, etc.) can find them in address-only mode
                    raw_src = etherscan_data.get("SourceCode", "")
                    if raw_src and not sol_sources:
                        written = _write_etherscan_source_to_disk(
                            repo,
                            etherscan_data.get("ContractName", address[:8]),
                            raw_src,
                        )
                        if written:
                            _log(f"wrote {len(written)} source file(s) to disk for {address[:10]}")

                # Diffyscan — compare deployed vs local source
                if has_diffyscan and rpc_url and sol_sources:
                    compared, diff_out = _run_diffyscan(
                        repo, address, str(sol_sources[0]),
                        rpc_url, output_dir,
                    )
                    if compared:
                        # This return value was discarded the same way the
                        # slither-simil results were, so a diffyscan run that
                        # produced a verdict left no trace in the artifact —
                        # only in raw/. Its output is free text and cannot be
                        # turned into a similarity soundly, so record that it
                        # ran and where to read it rather than inventing a
                        # match. (#3249)
                        note = (
                            f"diffyscan compared {sol_sources[0].name}; "
                            f"see raw/diffyscan-{address[:10]}.txt"
                        )
                    else:
                        # The failure is recorded ON the entry, because the
                        # entry is what a reader mistakes for a result: an
                        # address row with similarTo [] and confidenceScore 0.0
                        # reads as "compared, nothing similar" unless the row
                        # itself says the comparison never happened. (#3697)
                        note = (
                            f"diffyscan did NOT compare {sol_sources[0].name} "
                            f"against this address, so deployed-vs-source is "
                            f"UNVERIFIED here, not clean: {diff_out}"
                        )
                    sf.notes = f"{sf.notes}; {note}" if sf.notes else note
        else:
            # No bytecode available — use selector overlap only
            sels = sels_by_addr.get(address, [])
            if sels and registry:
                clone_of, similar_to = _compare_to_registry(
                    "", "", sels, registry,
                )
                similar_to, dropped = _cap_matches(similar_to)
                sf.cloneOf = clone_of
                sf.similarTo = similar_to
                sf.confidenceScore = score_confidence(clone_of, similar_to)
                if dropped:
                    sf.selectorOverlap = {"matchesTruncated": dropped}
            # Same shape as the bytecode branch above, and worse: without
            # bytecode there is no hash comparison either, so an unnoted row
            # here is entirely empty.
            _note_missing_substrate(sf, sels, registry)

        if not sf.source:
            sf.source = "local-comparison"
        results.append(sf)

    # ── artefact self-comparison ────────────────────────────────────────
    if len(registry) > 1:
        # Above the cap only the quadratic selector scan is dropped, not the
        # whole comparison — exact/normalised clone detection stays. (#2886)
        skip_sel = len(registry) > _MAX_SELECTOR_OVERLAP_ARTEFACTS
        skip_note = ""
        if skip_sel:
            skip_note = (
                "selector-overlap comparison skipped: registry of "
                f"{len(registry)} artefacts exceeds "
                f"{_MAX_SELECTOR_OVERLAP_ARTEFACTS}"
            )
            _log(f"{skip_note} (hash comparison still runs)")
        artefact_lines: list[str] = []
        for entry in registry:
            clone_of, similar_to = _compare_to_registry(
                entry["bytecodeHash"],
                entry["normHash"],
                entry["selectors"],
                registry,
                exclude_label=entry["label"],
                skip_selector_overlap=skip_sel,
            )
            similar_to, dropped = _cap_matches(similar_to)

            # Everything the entry could not say in structured form goes in the
            # notes: the alternate build paths it absorbed (#2883) and any
            # capped/skipped comparison (#2886).
            note_bits = [entry["label"]]
            also = entry.get("alsoBuiltAs") or []
            if also:
                note_bits.append(f"also built as: {', '.join(also)}")
            if dropped:
                note_bits.append(
                    f"similarTo capped: kept top {len(similar_to)} of "
                    f"{len(similar_to) + dropped} matches"
                )
            if skip_note:
                note_bits.append(skip_note)

            sf = SimilarityFingerprint(notes="; ".join(note_bits))
            sf.contract = entry["contract"]
            sf.bytecodeHash = entry["bytecodeHash"]
            sf.codeSize = entry["codeSize"]
            sf.source = entry["source"]
            sf.cloneOf = clone_of
            sf.similarTo = similar_to
            sf.confidenceScore = score_confidence(clone_of, similar_to)
            sf.selectorOverlap = {
                "targetSelectors": len(entry["selectors"]),
            }
            if dropped:
                sf.selectorOverlap["matchesTruncated"] = dropped
            if skip_sel:
                sf.selectorOverlap["selectorComparisonSkipped"] = True

            if similar_to:
                results.append(sf)
                artefact_lines.append(
                    f"{entry['label']}: cloneOf={clone_of} "
                    f"similar={len(similar_to)} "
                    f"confidence={sf.confidenceScore}"
                )

        # A comparison that only half ran must never read as "nothing similar":
        # when the selector scan was skipped and no hash match was emitted, the
        # artefact layer would otherwise be indistinguishable from a clean
        # result, so record the skip as its own entry. (#2886)
        if skip_note and not artefact_lines:
            results.append(SimilarityFingerprint(
                notes=skip_note, source="local-comparison",
            ))
            artefact_lines.append(skip_note)

        if artefact_lines:
            save_raw(output_dir, "artefact-similarity", "\n".join(artefact_lines))

    # ── Slither-simil (function-level ML similarity) ────────────────────
    if sol_sources and not skip_tools:
        if not has_slither:
            # Bucket 2 of this module's four is function-level similarity, and a
            # bucket that could not run must never read as one that ran and
            # found nothing. (#3249)
            results.append(SimilarityFingerprint(
                notes=(
                    "slither-simil not installed, so function-level similarity "
                    "was not evaluated"
                ),
                source="slither-simil",
            ))
        for sf_path in sol_sources[:5] if has_slither else []:  # cap to 5 files
            simil_results = _run_slither_simil(
                str(sf_path), repo, output_dir,
            )
            if not simil_results:
                continue
            _log(f"slither-simil: {len(simil_results)} matches for {sf_path.name}")
            # The parsed results used to go no further than that log line: the
            # raw JSON landed in raw/ and the count reached the audit log, but
            # no SimilarityMatch was ever built from them, so the advertised
            # "function-level similarity" bucket contributed nothing to
            # similarityFingerprints — every downstream phase, the p1 checklist
            # reconciliation and the report saw the tool as *run* while its
            # output influenced no verdict. (#3249)
            matches, unread = _slither_simil_matches(simil_results)
            matches, dropped = _cap_matches(matches)
            note_bits = [
                f"slither-simil: {len(simil_results)} function-level "
                f"match(es) for {sf_path}"
            ]
            if unread:
                # A hit whose name/score could not be read is counted, never
                # scored at a made-up strength. (#3249)
                note_bits.append(
                    f"{unread} carried no readable name/score: not scored"
                )
            if dropped:
                note_bits.append(
                    f"similarTo capped: {dropped} match(es) not listed"
                )
            sf = SimilarityFingerprint(notes="; ".join(note_bits))
            sf.similarTo = matches
            sf.confidenceScore = score_confidence("", matches)
            sf.source = "slither-simil"
            results.append(sf)

    _log(f"done: {len(results)} similarity fingerprint entries")
    return results
