"""Phase 1 - Fork-delta analysis: the offline fork-base registry.

Contest and production codebases are overwhelmingly forks of battle-tested
protocols (Uniswap, OpenZeppelin, Solmate, ...) with custom modifications, and
most real findings live in those modifications rather than in the audited-to-
death base. Fork-delta analysis identifies the canonical upstream a contract was
forked from and, in later stages, diffs against it so the review starts on the
changed code.

This module ships the registry itself: a curated set of canonical upstreams,
each contract described by its public function signatures (from which the 4-byte
selector set is derived with the same keccak primitive used elsewhere) and an
optional normalised source hash. Later stages match in-scope contracts against
this registry and extract the delta.
"""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, replace
from functools import lru_cache
from importlib import resources
from pathlib import Path

from audit_core.keccak import function_selector
from audit_core.kernel import strip_noncode
from audit_core.phases.p1_fingerprinting.similarity_fingerprint import source_hash


def registry_root() -> Path:
    """Directory holding the shipped fork-base descriptors."""
    return Path(str(resources.files("audit_core") / "json" / "forkbases"))


def _code_only(source_text: str) -> str:
    """Source with comment text blanked, for declaration/selector extraction.

    The extraction regexes used to read raw text, so a signature written in a
    NatSpec block or a commented-out function contributed a selector (#2851) and
    the word "contract" inside prose was picked up as the contract name (#2854).
    String literals are kept (``strings=False``) — a path or revert string is
    live code for these regexes, and blanking it could swallow a declaration's
    terminating ``;``.
    """
    return strip_noncode(source_text, strings=False)


@dataclass(frozen=True, slots=True)
class ForkBaseContract:
    """One canonical contract in a fork base, keyed by its selector set."""

    name: str
    signatures: tuple[str, ...]
    selectors: tuple[str, ...]
    source_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "signatures": list(self.signatures),
            "selectors": list(self.selectors),
            "sourceHash": self.source_hash,
        }


@dataclass(frozen=True, slots=True)
class ForkBase:
    """A canonical upstream at a specific version (e.g. uniswap-v2-core@1.0.0)."""

    name: str
    version: str
    source_url: str
    contracts: tuple[ForkBaseContract, ...]

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"

    @property
    def selectors(self) -> frozenset[str]:
        """Union of every contract's selector set."""
        return frozenset(s for c in self.contracts for s in c.selectors)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "sourceUrl": self.source_url,
            "contracts": [c.to_dict() for c in self.contracts],
        }


def _selectors_for(signatures: tuple[str, ...]) -> tuple[str, ...]:
    """Derive the ordered, de-duplicated 4-byte selector set for signatures."""
    out: list[str] = []
    for sig in signatures:
        sel = function_selector(sig)
        if sel not in out:
            out.append(sel)
    return tuple(out)


def _snapshot_hash(base_name: str, version: str, contract: str) -> str:
    """Normalised-source hash of a base contract's vendored snapshot, if shipped.

    No shipped descriptor carries a ``sourceHash``, so ``match_contract``'s
    documented exact-hash fast path could never fire — not even for the one base
    whose canonical source *is* vendored, which was therefore identified by
    selector coverage alone and could lose a coincidental tie instead of being
    named outright at confidence 1.0 (#3059). The hash is derived from the
    snapshot at load time (``load_fork_bases`` is cached, so once per process),
    which keeps the descriptors human-editable and the two in step. A base with
    no snapshot — or an unreadable one — keeps the empty hash and stays
    coverage-matched. (``base_source`` is defined with the delta stage below.)
    """
    text = base_source(base_name, version, contract)
    return source_hash(text) if text else ""


def _parse_base(data: dict) -> ForkBase:
    name = data.get("name", "")
    version = str(data.get("version", ""))
    contracts: list[ForkBaseContract] = []
    for c in data.get("contracts", []):
        if not isinstance(c, dict):
            continue
        sigs = tuple(s for s in c.get("signatures", []) if isinstance(s, str))
        cname = c.get("name", "")
        # ``or ""`` rather than a get-default: a descriptor may spell the field
        # as an explicit null, which the default would not replace.
        declared = c.get("sourceHash") or ""
        contracts.append(ForkBaseContract(
            name=cname,
            signatures=sigs,
            selectors=_selectors_for(sigs),
            source_hash=declared or _snapshot_hash(name, version, cname),
        ))
    return ForkBase(
        name=name,
        version=version,
        source_url=data.get("sourceUrl", ""),
        contracts=tuple(contracts),
    )


@lru_cache(maxsize=1)
def load_fork_bases() -> tuple[ForkBase, ...]:
    """Load every shipped fork base, sorted by ``name@version`` key.

    Selector sets are derived at load time from the stored signatures, so the
    descriptors stay human-readable and match the selectors produced elsewhere.
    """
    root = registry_root()
    bases: list[ForkBase] = []
    if root.is_dir():
        for path in sorted(root.glob("*.json")):
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and data.get("name"):
                bases.append(_parse_base(data))
    return tuple(sorted(bases, key=lambda b: b.key))


def fork_base_index() -> dict[str, ForkBase]:
    """Map of ``name@version`` to :class:`ForkBase`."""
    return {b.key: b for b in load_fork_bases()}


# -- base identification -----------------------------------------------------

# Minimum fraction of a base's selectors that must appear in a contract, and the
# minimum absolute overlap, before we call it a fork of that base. Tuned so a
# copied-and-modified base (the case that matters) matches while an incidental
# ERC20-shaped contract does not latch onto a large base.
_MIN_COVERAGE = 0.6
_MIN_MATCHED = 5

# ...and the base itself must expose a distinctive surface. The floors above only
# guarded the large-base direction: OZ ``Ownable`` has exactly three selectors, so
# ``_MIN_COVERAGE``/``_MIN_MATCHED`` degenerated to "declare owner(),
# renounceOwnership(), transferOwnership() and you are a fork", attributing every
# bespoke ownership contract to OpenZeppelin at confidence 1.0 (#2846). A surface
# that small cannot be told apart from an independently-written one, so such a
# base is withheld from coverage matching and only an exact source-hash match can
# attribute it.
_MIN_BASE_SELECTORS = 5

_TYPE_ALIASES = {"uint": "uint256", "int": "int256", "byte": "bytes1"}

_FUNC_RE = re.compile(r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)", re.DOTALL)
_DECL_RE = re.compile(r"\b(?:abstract\s+contract|contract|library|interface)\s+(\w+)")

# Visibility is decided by the modifier span *before* any ``returns(...)`` clause
# and matched on word boundaries, so a return parameter named ``externalId`` (or
# a modifier argument) does not make an ``internal`` function look external.
_RETURNS_RE = re.compile(r"\breturns\b")
_VISIBILITY_RE = re.compile(r"\b(?:public|external)\b")


def _is_externally_visible(mods: str) -> bool:
    """True if a function's modifier span declares public/external visibility.

    Only the text before a ``returns(...)`` clause is inspected and the keywords
    are matched on word boundaries, so a substring inside a return-parameter name
    (``externalId``) or a modifier argument is not mistaken for the visibility.
    """
    head = _RETURNS_RE.split(mods, 1)[0]
    return bool(_VISIBILITY_RE.search(head))


@dataclass(frozen=True, slots=True)
class ForkMatch:
    """A contract identified as a fork of a specific registry base contract."""

    contract: str
    fork_base: str
    version: str
    base_contract: str
    confidence: float
    matched_selectors: int
    base_selectors: int
    # Bases that tie the chosen one exactly (``name@version/Contract``). Several
    # registry entries carry byte-identical selector sets — OZ and solmate
    # ERC4626 both expose the same 16 — and the tie used to be broken silently by
    # the registry's alphabetical order, pointing the auditor at the wrong
    # upstream with no hint that the attribution was a coin flip (#2857).
    alternatives: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "forkBase": self.fork_base,
            "version": self.version,
            "baseContract": self.base_contract,
            "confidence": self.confidence,
            "matchedSelectors": self.matched_selectors,
            "baseSelectors": self.base_selectors,
            "alternativeBases": list(self.alternatives),
        }


# User-defined types that ABI-encode as an elementary type: contract/interface/
# library references encode as ``address`` and enums as ``uint8``.
_UDT_ADDRESS_RE = re.compile(
    r"\b(?:abstract\s+contract|contract|library|interface)\s+(\w+)"
)
_UDT_ENUM_RE = re.compile(r"\benum\s+(\w+)")
_UDT_TOKEN_RE = re.compile(r"(\w+)((?:\[[^\]]*\])*)$")


def _user_defined_types(source_text: str) -> dict[str, str]:
    """Map user-defined type names to their ABI-elementary encoding.

    Contracts/interfaces/libraries ABI-encode as ``address`` and enums as
    ``uint8``, so resolving them lets a signature like ``swap(IERC20,uint256)``
    derive the ``swap(address,uint256)`` selector the registry stores. Structs
    (which encode as tuples) are left unresolved -- the fork bases are built from
    elementary-typed surfaces.
    """
    text = _code_only(source_text)
    udts: dict[str, str] = {}
    for m in _UDT_ADDRESS_RE.finditer(text):
        udts[m.group(1)] = "address"
    for m in _UDT_ENUM_RE.finditer(text):
        udts[m.group(1)] = "uint8"
    return udts


def _canonical_type(token: str, udts: dict[str, str] | None = None) -> str:
    """Normalise a Solidity parameter type token to its ABI form.

    *udts* optionally maps user-defined type names to their ABI-elementary form
    (see :func:`_user_defined_types`); when supplied, a declared name -- with any
    array suffix (``IERC20[]`` -> ``address[]``) -- is resolved so the derived
    selector matches the on-chain one.
    """
    token = token.strip()
    for alias, full in _TYPE_ALIASES.items():
        if token == alias:
            return full
        if token.startswith(alias + "["):
            return full + token[len(alias):]
    if udts:
        m = _UDT_TOKEN_RE.match(token)
        if m and m.group(1) in udts:
            return udts[m.group(1)] + m.group(2)
    return token


def _canonical_params(params: str, udts: dict[str, str] | None = None) -> str:
    """Canonicalise a parameter list to its ABI signature form.

    Strips names and data locations and normalises type aliases (``uint`` to
    ``uint256``, etc.) so the derived selector matches the on-chain one. When
    *udts* is supplied, user-defined types (contract/interface -> ``address``,
    enum -> ``uint8``) are resolved too; otherwise this stays a heuristic over
    elementary types, which is what fork bases are built from.
    """
    out: list[str] = []
    for raw in params.split(","):
        p = raw.strip()
        if not p:
            continue
        token = p.split()[0]
        out.append(_canonical_type(token, udts))
    return ",".join(out)


_MAPPING_VAR_RE = re.compile(
    r"(?P<decl>mapping\s*\(.+\))\s+public\s+"
    r"(?:constant\s+|immutable\s+|override\s+)*(?P<name>\w+)\s*;",
)
# The type group takes *repeated* array suffixes: a single ``(?:\[\d*\])?`` made
# ``uint256[][] public grid;`` match nothing at all, so its getter contributed no
# selector (#3056).
_PUBLIC_VAR_RE = re.compile(
    r"(?P<type>[A-Za-z_]\w*(?:\[[^\]]*\])*)\s+"
    r"(?P<mods>(?:(?:public|constant|immutable|override|internal|private)\s+)+)"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;",
)

_ARRAY_SUFFIX_RE = re.compile(r"(?:\[[^\]]*\])+$")


def _type_token(text: str) -> str:
    """The bare type token of a (possibly named) declaration fragment."""
    parts = text.split()
    return parts[0] if parts else ""


def _array_index_params(type_token: str) -> str:
    """One ``uint256`` index parameter per array suffix on a type token.

    A public ``uint256[][]`` generates ``grid(uint256,uint256)``, so a single
    index (or none for the multi-dimensional case, which did not parse at all)
    derived a signature the compiler never emits (#3056).
    """
    m = _ARRAY_SUFFIX_RE.search(type_token)
    if not m:
        return ""
    return ",".join(["uint256"] * m.group(0).count("["))


def _mapping_getter_params(decl: str, udts: dict[str, str] | None = None) -> str:
    """Canonical parameter list of the getter a public mapping generates.

    ``mapping(address => mapping(address => uint))`` yields ``address,address``,
    and a mapping to an array adds one ``uint256`` index per array dimension.
    *udts* resolves a contract/enum key type to its ABI-elementary form.
    """
    params: list[str] = []
    s = decl.strip()
    while s.startswith("mapping"):
        m = re.match(r"mapping\s*\(\s*(?P<k>[^=]+?)\s*=>\s*(?P<v>.+)\)\s*$", s)
        if not m:
            return ",".join(params)
        # A Solidity >= 0.8.18 mapping key may be named (``mapping(address owner
        # => uint256 balance)``); the getter takes the type only, so drop the name
        # the way _canonical_params does. Leaving it in derived
        # ``balanceOf(address owner)`` and dropped the real ``balanceOf(address)``
        # out of the target's selector set, sinking a genuine fork's coverage
        # below the floor (#2849).
        params.append(_canonical_type(_type_token(m.group("k")), udts))
        s = m.group("v").strip()
    # A mapping to an array also takes one index per array suffix on the value
    # type -- ``mapping(address => uint256[]) public lists`` generates
    # ``lists(address,uint256)``, not ``lists(address)`` (#3056).
    idx = _array_index_params(_type_token(s))
    if idx:
        params.append(idx)
    return ",".join(params)


def _public_var_signatures(
    source_text: str, udts: dict[str, str] | None = None,
) -> list[str]:
    """Getter signatures generated by public state variables.

    Public state variables generate a getter that is part of the ABI selector
    surface, so they must be counted alongside explicit functions. Mappings take
    their key types as parameters and arrays take one ``uint256`` index per
    dimension.
    """
    text = _code_only(source_text)
    if udts is None:
        udts = _user_defined_types(text)
    sigs: list[str] = []
    for m in _MAPPING_VAR_RE.finditer(text):
        sigs.append(f"{m.group('name')}({_mapping_getter_params(m.group('decl'), udts)})")
    for m in _PUBLIC_VAR_RE.finditer(text):
        if "public" not in m.group("mods"):
            continue
        sigs.append(f"{m.group('name')}({_array_index_params(m.group('type'))})")
    return sigs


def extract_selectors(source_text: str) -> tuple[str, ...]:
    """Derive the selector set of a source's external/public surface.

    Covers both explicit external/public functions and the getters generated by
    public state variables, so a real contract (which exposes much of its ERC20
    surface as public variables) matches the registry. Comments are blanked
    first: a signature living only in a NatSpec block or on a commented-out line
    is *not* part of the ABI, but it used to add a selector — enough to push an
    unrelated contract over the coverage floor, and enough to keep a base
    function that a real fork commented out looking present (#2851).
    """
    text = _code_only(source_text)
    out: list[str] = []
    udts = _user_defined_types(text)

    def add(sig: str) -> None:
        sel = function_selector(sig)
        if sel not in out:
            out.append(sel)

    for m in _FUNC_RE.finditer(text):
        name, params, mods = m.group(1), m.group(2), m.group(3)
        if not _is_externally_visible(mods):
            continue
        add(f"{name}({_canonical_params(params, udts)})")
    for sig in _public_var_signatures(text, udts):
        add(sig)
    return tuple(out)


# A function declaration that carries a body: its modifier span runs to a ``{``
# rather than the ``;`` that ends an interface / abstract declaration.
_IMPL_FUNC_RE = re.compile(r"function\s+\w+\s*\([^)]*\)[^{;]*\{")


def declares_implementation(source_text: str) -> bool:
    """True when the source implements at least one function body.

    An ``interface`` (or a purely abstract declaration) restates a base's
    external surface without carrying any of its code, so ``src/interfaces/
    IERC4626.sol`` matched the ERC4626 base at coverage 1.0 and every interface
    file landed in the artefact as a bogus fork row — diluting the real
    identifications, and (once a base snapshot exists) diffing an interface
    against an implementation (#2860). Nothing was forked when no body was
    copied, so such files are withheld from fork identification.
    """
    return bool(_IMPL_FUNC_RE.search(_code_only(source_text)))


def _contract_name(source_text: str, fallback: str) -> str:
    # Comments are blanked first: _DECL_RE used to match the word "contract"
    # inside NatSpec prose ("/// @notice This contract implements a rebasing
    # ERC20."), so the artefact's `contract` field — the first column of the
    # rendered "Identified Forks" table — became a random English word (#2854).
    m = _DECL_RE.search(_code_only(source_text))
    return m.group(1) if m else fallback


def match_contract(
    name: str, selectors: tuple[str, ...], src_hash: str = "",
) -> ForkMatch | None:
    """Best fork-base match for a contract's selector set, or None.

    Matching is per base contract: coverage is the fraction of a base contract's
    selectors present in the target, so a plain ERC20 fork matches the ERC20 base
    contract without being diluted by other contracts bundled under the same
    base. An exact normalised-source-hash match wins outright (confidence 1.0);
    otherwise the base contract with the highest coverage is chosen, with the
    overlap count breaking ties, subject to the coverage and overlap floors and
    to the base being large enough to be distinctive (``_MIN_BASE_SELECTORS``).
    Base contracts that tie the winner exactly are recorded on the match as
    ``alternatives`` rather than silently discarded.
    """
    target = set(selectors)
    best: ForkMatch | None = None
    ties: list[str] = []
    for base in load_fork_bases():
        for c in base.contracts:
            if src_hash and c.source_hash and c.source_hash == src_hash:
                return ForkMatch(
                    contract=name, fork_base=base.name, version=base.version,
                    base_contract=c.name, confidence=1.0,
                    matched_selectors=len(c.selectors),
                    base_selectors=len(c.selectors),
                )
            base_sels = set(c.selectors)
            if len(base_sels) < _MIN_BASE_SELECTORS:
                continue
            matched = len(target & base_sels)
            coverage = matched / len(base_sels)
            if coverage < _MIN_COVERAGE or matched < _MIN_MATCHED:
                continue
            cand = ForkMatch(
                contract=name, fork_base=base.name, version=base.version,
                base_contract=c.name, confidence=round(coverage, 4),
                matched_selectors=matched, base_selectors=len(base_sels),
            )
            rank = (cand.confidence, cand.matched_selectors)
            if best is None or rank > (best.confidence, best.matched_selectors):
                best, ties = cand, []
            elif rank == (best.confidence, best.matched_selectors):
                # An exact tie is genuine ambiguity, not a ranking: the strict
                # ``>`` used to leave the alphabetically-first base in place, so
                # a solmate ERC4626 fork was reported as OpenZeppelin with no
                # trace of the other candidate (#2857).
                ties.append(f"{base.key}/{c.name}")
    if best is not None and ties:
        best = replace(best, alternatives=tuple(ties))
    return best


def _target_hash(text: str) -> str:
    """Normalised-source hash of a candidate file, when the registry can use it.

    The exact-hash fast path only fires against a base that carries a hash, so
    hashing every ``.sol`` file in the target was pure cost while the registry
    held none (#3059). Returns the empty string — exactly what the comparison
    needed anyway — when no base is hash-matchable, and the real hash otherwise.
    """
    hashable = any(c.source_hash for b in load_fork_bases() for c in b.contracts)
    return source_hash(text) if hashable else ""


def identify_forks(sources: list[tuple[str, str]]) -> list[ForkMatch]:
    """Identify the fork base (if any) for each source file.

    *sources* is a list of ``(path, text)``. Files are matched at file level:
    the selector set of a copied-and-modified base file is compared against the
    registry. Returns one :class:`ForkMatch` per file that matches a base.
    Body-less files (interfaces, purely abstract declarations) are skipped —
    they restate a surface rather than fork an implementation (#2860).
    """
    matches: list[ForkMatch] = []
    for path, text in sources:
        selectors = extract_selectors(text)
        if not selectors or not declares_implementation(text):
            continue
        name = _contract_name(text, Path(path).stem)
        m = match_contract(name, selectors, _target_hash(text))
        if m is not None:
            matches.append(m)
    return matches


# -- delta extraction --------------------------------------------------------

_NUM_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d[\d_]*\b")
_LINE_COMMENT_RE = re.compile(r"//.*$")


# How much of a hunk's text the artefact carries. Display only: the analysis
# (risk_tags / score_hunk) runs on the whole hunk (#2672).
_SNIPPET_CHARS = 200


@dataclass(frozen=True, slots=True)
class ForkHunk:
    """A contiguous change between a fork file and its canonical base."""

    file: str
    start_line: int   # 1-based line in the fork file
    end_line: int
    kind: str         # added | removed | modified-logic | modified-constant
    snippet: str      # whole hunk text; truncated to _SNIPPET_CHARS for display

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "startLine": self.start_line,
            "endLine": self.end_line,
            "kind": self.kind,
            "snippet": self.snippet[:_SNIPPET_CHARS],
        }


def sources_root() -> Path:
    """Directory holding vendored canonical base-source snapshots."""
    return registry_root() / "sources"


def base_source(base_name: str, version: str, contract: str) -> str | None:
    """Return the vendored canonical source for a base contract, if shipped.

    Snapshots live under ``json/forkbases/sources/<name>@<version>/<Contract>.sol``.
    The registry grows over time, so a missing snapshot returns None and the
    caller skips the diff gracefully.
    """
    path = sources_root() / f"{base_name}@{version}" / f"{contract}.sol"
    try:
        return path.read_text() if path.is_file() else None
    except OSError:
        return None


def _blank_block_comments(text: str) -> str:
    """Blank the contents of block comments while preserving line numbering."""
    def repl(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))
    return re.sub(r"/\*.*?\*/", repl, text, flags=re.DOTALL)


def _prep(text: str) -> tuple[list[str], list[str]]:
    """Return (original lines, normalised lines) for line-level diffing.

    Normalisation strips comments and collapses whitespace so formatting and
    comment changes do not register as hunks, while original lines are retained
    for snippets and line numbering.
    """
    orig = _blank_block_comments(text).splitlines()
    norm = [
        re.sub(r"\s+", " ", _LINE_COMMENT_RE.sub("", line)).strip()
        for line in orig
    ]
    return orig, norm


def _classify_replace(base_block: list[str], fork_block: list[str]) -> str:
    """modified-constant when only numeric/hex literals changed, else -logic."""
    base_masked = _NUM_RE.sub("N", " ".join(base_block))
    fork_masked = _NUM_RE.sub("N", " ".join(fork_block))
    return "modified-constant" if base_masked == fork_masked else "modified-logic"


def _hunk_text(lines: list[str]) -> str:
    """A hunk's code text: each line comment-stripped, then joined.

    Comments are stripped per line *before* collapsing to one string: risk_tags
    runs a single-line ``//.*$`` over the text, which would otherwise blank
    everything after the first inline comment and zero the hunk's risk tags (see
    #1804). The text is returned whole — truncating here (to the 200 chars the
    artefact displays) meant a value-moving or auth line further down an injected
    function was invisible to the ranking, so a 7-line injected
    ``emergencyWithdraw`` scored 1.0 with no risk tags while a symbol rename led
    the review order (#2672). ``ForkHunk.to_dict`` truncates for display.
    """
    stripped = (_code_only(line).strip() for line in lines)
    return " ".join(s for s in stripped if s)


def diff_sources(base_text: str, fork_text: str, file: str) -> list[ForkHunk]:
    """Extract classified hunks between a canonical base and a fork file.

    The comparison is over normalised lines, so a whitespace- or comment-only
    change produces no hunk. Each opcode becomes a hunk classified as added,
    removed, modified-logic, or modified-constant, reported against fork line
    numbers. A pure removal has no counterpart line in the fork, so it is
    anchored to the fork-side position where the removed content used to be
    (the fork line that now follows the deletion). A replacement carries *both*
    sides in its text, so what the fork took away is scored, not just what it
    put there.
    """
    base_orig, base_norm = _prep(base_text)
    fork_orig, fork_norm = _prep(fork_text)
    hunks: list[ForkHunk] = []

    matcher = difflib.SequenceMatcher(a=base_norm, b=fork_norm, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        base_block = base_norm[i1:i2]
        fork_block = fork_norm[j1:j2]
        # Skip blocks that are only blank/comment lines on both sides.
        if not any(base_block) and not any(fork_block):
            continue

        if tag == "insert":
            kind, snippet = "added", _hunk_text(fork_orig[j1:j2])
            start, end = j1 + 1, max(j1 + 1, j2)
        elif tag == "delete":
            kind, snippet = "removed", _hunk_text(base_orig[i1:i2])
            # "the fork line that now follows the deletion" does not exist when
            # the deletion runs to end-of-file, and j1 + 1 then addressed a line
            # past the end of the fork file — a fork that drops a base's trailing
            # functions (a real "removed surface" delta) always emitted an
            # out-of-range locator that an editor/CI annotation jumps nowhere to
            # (#3060). Clamp to the last real fork line.
            start = end = min(j1 + 1, max(1, len(fork_norm)))
        else:  # replace
            kind = _classify_replace(base_block, fork_block)
            # Both sides, fork first. Taking the fork side alone left the
            # archetypal fork backdoor — a base check commented out — with an
            # empty snippet, no risk tags and only the kind weight, so a
            # neutralised ``require(msg.sender == owner)`` ranked below an
            # import-path rewrite (#2677). The removed base code is kept
            # explicitly labelled so the artefact says what disappeared.
            fork_side = _hunk_text(fork_orig[j1:j2])
            base_side = _hunk_text(base_orig[i1:i2])
            snippet = fork_side
            if base_side:
                snippet = f"{fork_side} [replaced: {base_side}]".strip()
            start, end = j1 + 1, max(j1 + 1, j2)
        hunks.append(ForkHunk(
            file=file, start_line=start, end_line=end, kind=kind, snippet=snippet,
        ))
    return hunks


# -- risk ranking ------------------------------------------------------------

# What a changed hunk touches, most dangerous first. A fork's bug almost always
# lives where the modification moves value, changes who may act, alters math, or
# reaches an external contract.
_RISK_WEIGHTS = {"value": 4.0, "external-call": 3.0, "auth": 3.0, "math": 2.0}

_RISK_PATTERNS = {
    "value": re.compile(
        r"\.transfer\(|\.transferFrom\(|\.send\(|\.call\s*\{[^}]*value|"
        r"safeTransfer|_mint\(|_burn\(|selfdestruct", re.IGNORECASE),
    "external-call": re.compile(
        r"\.call\(|\.call\s*\{|\.delegatecall|\.staticcall", re.IGNORECASE),
    "auth": re.compile(
        r"onlyowner|msg\.sender|_checkowner|hasrole|accesscontrol|"
        r"require\s*\([^)]*sender|\bowner\(\)", re.IGNORECASE),
    # ``math`` wants an operator in an *arithmetic context* — an operand (or a
    # closing index/paren) on the left and an operand or sub-expression on the
    # right — plus the named helpers. The old bare ``[-+*/%]`` class fired on the
    # ``/`` of an import path and the ``-`` inside ``symbol = 'UNI-V2-FORK'``, so
    # those cosmetic hunks scored 3.0 and outranked a genuine changed check that
    # happens to contain no operator character (#2682). String literals are
    # blanked in risk_tags for the same reason.
    "math": re.compile(
        r"[\w\)\]]\s*(?:[-+*/%]{1,2}=?)\s*[\w(]|\+\+|--|"
        r"muldiv|unchecked|\.add\(|\.sub\(|\.mul\(|\.div\(", re.IGNORECASE),
}

_KIND_WEIGHTS = {
    "modified-logic": 1.0, "added": 1.0, "removed": 0.5, "modified-constant": 0.5,
}


@dataclass(frozen=True, slots=True)
class ScoredHunk:
    """A hunk with its risk tags and score, for review ordering."""

    hunk: ForkHunk
    score: float
    risk_tags: tuple[str, ...]

    def to_dict(self) -> dict:
        d = self.hunk.to_dict()
        d["score"] = self.score
        d["riskTags"] = list(self.risk_tags)
        return d


def risk_tags(text: str) -> tuple[str, ...]:
    """Risk categories a snippet touches, in canonical severity order.

    Comments *and* string literals are blanked first: an import path or a
    hyphenated token symbol lives inside a literal, and matching it tagged a
    cosmetic hunk as ``math`` — a generated false alarm at the top of the review
    queue costs the auditor as much as a missed change (#2682).
    """
    return tuple(
        tag for tag in _RISK_WEIGHTS if _RISK_PATTERNS[tag].search(strip_noncode(text))
    )


def score_hunk(
    hunk: ForkHunk, boost_files: frozenset[str] = frozenset(),
) -> tuple[float, tuple[str, ...]]:
    """Score a hunk by what it touches, plus a small change-kind base weight.

    *boost_files* is the set of files an upstream artefact (value-flow, actors)
    flagged as value-moving or privileged; a hunk in one is nudged up. This lets
    the CLI stage fold in run artefacts without this function knowing their shape.
    """
    tags = risk_tags(hunk.snippet)
    score = sum(_RISK_WEIGHTS[t] for t in tags)
    score += _KIND_WEIGHTS.get(hunk.kind, 1.0)
    if hunk.file in boost_files:
        score += 2.0
    return score, tags


def rank_hunks(
    hunks: list[ForkHunk], boost_files: frozenset[str] = frozenset(),
) -> list[ScoredHunk]:
    """Score and order hunks, highest risk first (file/line break ties)."""
    scored = [
        ScoredHunk(h, round(s, 2), t)
        for h in hunks
        for s, t in [score_hunk(h, boost_files)]
    ]
    scored.sort(key=lambda s: (-s.score, s.hunk.file, s.hunk.start_line))
    return scored


def review_order(scored: list[ScoredHunk]) -> list[str]:
    """The prioritised review queue as ``file:start-end`` locators."""
    return [
        f"{s.hunk.file}:{s.hunk.start_line}-{s.hunk.end_line}" for s in scored
    ]


# -- orchestrator ------------------------------------------------------------


def run_fork_delta(
    sources: list[tuple[str, str]], boost_files: frozenset[str] = frozenset(),
) -> dict:
    """Assemble the ``fork-delta.json`` artefact for a set of source files.

    Each matched file becomes a ``forks[]`` entry with its base identification
    and classified, risk-scored ``changedHunks``. Files whose base has no
    vendored snapshot are still reported (identification succeeds) but carry no
    hunks; body-less files (interfaces, purely abstract declarations) are not
    forks and are skipped (#2860). A global ``reviewOrder`` ranks every hunk
    across files, so the single highest-risk change to read first is at the top.
    """
    forks: list[dict] = []
    scored_all: list[ScoredHunk] = []

    for path, text in sources:
        selectors = extract_selectors(text)
        if not selectors or not declares_implementation(text):
            continue
        name = _contract_name(text, Path(path).stem)
        match = match_contract(name, selectors, _target_hash(text))
        if match is None:
            continue

        base_text = base_source(match.fork_base, match.version, match.base_contract)
        hunks = diff_sources(base_text, text, path) if base_text else []
        scored = rank_hunks(hunks, boost_files)
        scored_all.extend(scored)

        entry = match.to_dict()
        entry["file"] = path
        entry["snapshotAvailable"] = base_text is not None
        entry["changedHunks"] = [s.to_dict() for s in scored]
        forks.append(entry)

    scored_all.sort(key=lambda s: (-s.score, s.hunk.file, s.hunk.start_line))
    return {"forks": forks, "reviewOrder": review_order(scored_all)}


_SKIP_DIRS = {"lib", "node_modules", "out", ".git", "test", "tests", "mocks"}


def gather_sources(repo: Path) -> list[tuple[str, str]]:
    """Read the in-scope Solidity sources of a repo as ``(relpath, text)``.

    Scans ``src/`` and ``contracts/`` and skips vendored libraries and test
    directories, so the analysis matches the audited code rather than the
    upstream libraries it depends on.
    """
    out: list[tuple[str, str]] = []
    for d in ("src", "contracts"):
        base = repo / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.sol")):
            # Only consider path components INSIDE the repo — testing the full
            # absolute ``p.parts`` let a parent dir named lib/out/test/mocks (e.g.
            # a checkout under /audits/test/…) match _SKIP_DIRS and silently drop
            # every in-scope source, yielding an empty fork-delta.
            #
            # The relative path is computed once and reused: the second
            # ``p.relative_to(repo)`` used to sit under a handler that catches
            # only OSError, so the very ValueError this fallback exists for would
            # have escaped there and aborted gather_sources — the shared source
            # enumerator for the later phases — instead of degrading (#3244).
            try:
                rel = p.relative_to(repo)
            except ValueError:
                rel = p
            if _SKIP_DIRS & set(rel.parts):
                continue
            try:
                out.append((str(rel), p.read_text(errors="replace")))
            except OSError:
                continue
    return out


def _collect_sol_strings(node: object, out: set[str]) -> None:
    if isinstance(node, str):
        if node.endswith(".sol"):
            out.add(node)
    elif isinstance(node, dict):
        for v in node.values():
            _collect_sol_strings(v, out)
    elif isinstance(node, list):
        for v in node:
            _collect_sol_strings(v, out)


def boost_files_from_artefacts(output_dir: Path) -> frozenset[str]:
    """Files the value-flow / actors artefacts flag as value-moving or privileged.

    Best-effort and shape-agnostic: any ``.sol`` path anywhere in those artefacts
    nudges its hunks up the review order, so a change in a value-moving file
    outranks an equally-shaped change elsewhere.
    """
    files: set[str] = set()
    for name in ("value-flow.json", "actors.json"):
        path = output_dir / "p1_fingerprinting" / name
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        _collect_sol_strings(data, files)
    return frozenset(files)
