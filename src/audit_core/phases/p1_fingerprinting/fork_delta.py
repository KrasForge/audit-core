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
from audit_core.output_location import default_output_dir, legacy_output_dir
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
    # Path of this contract inside the upstream tree, so a fetched checkout can
    # be read without re-deriving the location from the contract name (upstream
    # layouts nest, and a name is not a path: ``Governance/Comp.sol``).
    path: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "signatures": list(self.signatures),
            "selectors": list(self.selectors),
            "sourceHash": self.source_hash,
            "path": self.path,
        }


@dataclass(frozen=True, slots=True)
class ForkBase:
    """A canonical upstream at a specific version (e.g. uniswap-v2-core@1.0.0)."""

    name: str
    version: str
    source_url: str
    contracts: tuple[ForkBaseContract, ...]
    # Where to obtain the upstream tree when no snapshot is vendored. Empty
    # ``repo_url`` means this base is snapshot-only and is never fetched.
    repo_url: str = ""
    contracts_path: str = "contracts"
    default_ref: str = ""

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
    coverage-matched.

    Reads the *vendored* snapshot only, never the fetched fallback: this runs
    while ``load_fork_bases`` is still building the registry, so consulting the
    fetch path (which looks a base up by key) would re-enter the loader, and it
    would put a network round-trip inside registry construction.
    """
    text = _vendored_source(base_name, version, contract)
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
            path=c.get("path") or "",
        ))
    repo = data.get("repo") or {}
    source_url = data.get("sourceUrl", "")
    return ForkBase(
        name=name,
        version=version,
        source_url=source_url,
        contracts=tuple(contracts),
        repo_url=(repo.get("url") or "") if isinstance(repo, dict) else "",
        contracts_path=(
            (repo.get("contractsPath") or "contracts")
            if isinstance(repo, dict) else "contracts"
        ),
        default_ref=(repo.get("defaultRef") or "") if isinstance(repo, dict) else "",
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

# ...and the match must run in BOTH directions. ``_MIN_COVERAGE`` measures only
# how much of the *base* the target contains, so a large contract that merely
# embeds a small base scores 1.0 on a base that explains a minority of it. On a
# Compound V2 fork, ``Blo.sol`` — Compound's ``Comp.sol``, a governance token
# with delegation and vote checkpoints, 11 changed lines out of 303 — matched
# solmate ``ERC20`` at 0.833 because 10 of solmate's 12 selectors are the plain
# ERC20 surface every token has. All three shipped bases matched it; solmate won
# by 0.014. Only 10 of Blo's 19 selectors were explained, and the other 9
# (``delegateBySig``, ``getPriorVotes``, ``checkpoints``, ...) are precisely the
# ones that identify the real upstream.
#
# A fork *looks like* its base; it does not merely *contain* it. Requiring the
# base to explain most of the target's surface too costs nothing on a genuine
# fork (every legitimate case in the test corpus scores 1.0 in both directions)
# and, importantly, makes "no confident base" the answer when the true upstream
# is absent from the registry — which is the honest degradation. Without it a
# missing base silently resolves to a wrong one, and a wrong lineage sends the
# reviewer to diff against upstream code the target never derived from.
_MIN_TARGET_COVERAGE = 0.6

# ...and the overlap that carries the match must contain something the base did
# not get from a public standard. Both floors above are *fractions*, so they say
# nothing about WHICH selectors matched, and the ERC-20 core surface is nine
# selectors wide — above `_MIN_BASE_SELECTORS`, and large enough to carry both
# directions on its own. A WETH9 derivative (`pragma >=0.4.22 <0.6`, no OZ
# import, no `_transfer`/`_mint` internals, `deposit()`/`withdraw(uint)`) was
# therefore reported as a fork of openzeppelin-contracts@4.9/ERC20 at confidence
# 0.8182 in both directions — on exactly the nine ERC-20 functions every token in
# existence declares. The two selectors that would have been evidence of OZ
# specifically, `increaseAllowance`/`decreaseAllowance`, are precisely the two
# that did NOT match.
#
# Implementing a standard is conformance, not lineage. A base whose entire
# matched overlap lies inside a ubiquitous standard surface cannot be told apart
# from an independently-written implementation of that standard, which is the
# same reason `_MIN_BASE_SELECTORS` withholds a three-selector base — so it is
# withheld from coverage matching too, and only an exact source-hash match can
# attribute it. This costs nothing on a real fork of any shipped base: an OZ
# ERC20 fork carries increase/decreaseAllowance, solmate's carries
# permit/nonces/DOMAIN_SEPARATOR, UniswapV2ERC20 and Comp carry more still.
#
# Scoped deliberately to ERC-20's own surface rather than to "any standard": it
# is the single most-shared selector set in Solidity, and widening this to
# ERC-4626 (whose registry bases are 16 selectors that a conforming vault also
# declares wholesale) would delete real attributions instead of false ones. The
# ERC-4626 ambiguity is already reported, as `alternatives` (#2857).
_ERC20_STANDARD_SIGNATURES = (
    "name()", "symbol()", "decimals()", "totalSupply()", "balanceOf(address)",
    "transfer(address,uint256)", "allowance(address,address)",
    "approve(address,uint256)", "transferFrom(address,address,uint256)",
)

#: Selectors that are evidence of standard conformance rather than of lineage.
_UBIQUITOUS_SELECTORS = frozenset(_selectors_for(_ERC20_STANDARD_SIGNATURES))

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
    # Fraction of the *target's* surface the base explains. ``confidence`` is the
    # other direction (fraction of the base present in the target); a genuine
    # fork scores high on both, and recording it makes a near-miss legible
    # instead of silently absent.
    target_coverage: float = 0.0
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
            "targetCoverage": self.target_coverage,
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


def extract_signatures(source_text: str) -> tuple[str, ...]:
    """Canonical signatures of a source's external/public surface.

    Covers both explicit external/public functions and the getters generated by
    public state variables, so a real contract (which exposes much of its ERC20
    surface as public variables) matches the registry. Comments are blanked
    first: a signature living only in a NatSpec block or on a commented-out line
    is *not* part of the ABI, but it used to add a selector — enough to push an
    unrelated contract over the coverage floor, and enough to keep a base
    function that a real fork commented out looking present (#2851).

    Split out of ``extract_selectors`` so a registry descriptor can be generated
    from a cloned upstream with the *same* extractor the matcher uses. Typing the
    signature list by hand is how a base's recorded surface drifts from what the
    matcher actually computes for a target.
    """
    text = _code_only(source_text)
    out: list[str] = []
    udts = _user_defined_types(text)

    def add(sig: str) -> None:
        if sig not in out:
            out.append(sig)

    for m in _FUNC_RE.finditer(text):
        name, params, mods = m.group(1), m.group(2), m.group(3)
        if not _is_externally_visible(mods):
            continue
        add(f"{name}({_canonical_params(params, udts)})")
    for sig in _public_var_signatures(text, udts):
        add(sig)
    return tuple(out)


def extract_selectors(source_text: str) -> tuple[str, ...]:
    """Derive the selector set of a source's external/public surface.

    Deduplicates on the *selector*, not the signature: two distinct signatures
    cannot collide in practice, but a duplicate declaration can repeat one.
    """
    out: list[str] = []
    for sig in extract_signatures(source_text):
        sel = function_selector(sig)
        if sel not in out:
            out.append(sel)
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
    to the base being large enough to be distinctive (``_MIN_BASE_SELECTORS``)
    and to the overlap carrying at least one selector from outside a ubiquitous
    standard surface (``_ERC20_STANDARD_SIGNATURES``).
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
            overlap = target & base_sels
            matched = len(overlap)
            coverage = matched / len(base_sels)
            if coverage < _MIN_COVERAGE or matched < _MIN_MATCHED:
                continue
            # The overlap must say something about THIS base, per
            # _ERC20_STANDARD_SIGNATURES: an overlap made up entirely of a
            # ubiquitous standard's own surface is conformance, not lineage.
            if not overlap - _UBIQUITOUS_SELECTORS:
                continue
            # Both directions, per _MIN_TARGET_COVERAGE: a base that explains a
            # minority of the target is an embedded component, not the lineage.
            target_coverage = matched / len(target) if target else 0.0
            if target_coverage < _MIN_TARGET_COVERAGE:
                continue
            cand = ForkMatch(
                contract=name, fork_base=base.name, version=base.version,
                base_contract=c.name, confidence=round(coverage, 4),
                matched_selectors=matched, base_selectors=len(base_sels),
                target_coverage=round(target_coverage, 4),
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
    """Return the canonical source for a base contract, if obtainable.

    Two sources, vendored first: a snapshot under
    ``json/forkbases/sources/<name>@<version>/<Contract>.sol`` is deterministic and
    works offline, so it wins when present. Otherwise the base's registry entry is
    consulted for a ``repo`` block and the upstream is fetched into a local cache
    (see :mod:`upstream_fetch`) — vendoring every base's source does not scale, and
    an unfetchable base is what left ``reviewOrder`` empty for a correctly
    identified fork.

    Returns None when neither is available; the caller skips the diff gracefully.
    """
    return (
        _vendored_source(base_name, version, contract)
        or _fetched_base_source(base_name, version, contract)
    )


def _vendored_source(base_name: str, version: str, contract: str) -> str | None:
    """Read a vendored snapshot. Pure filesystem — safe during registry load."""
    path = sources_root() / f"{base_name}@{version}" / f"{contract}.sol"
    try:
        return path.read_text() if path.is_file() else None
    except OSError:
        return None


def _fetched_base_source(
    base_name: str, version: str, contract: str,
) -> str | None:
    """Read a base contract from a fetched upstream checkout, if one resolves."""
    from audit_core.phases.p1_fingerprinting.upstream_fetch import (
        ensure_upstream,
        preferred_ref,
    )

    base = fork_base_index().get(f"{base_name}@{version}")
    if base is None or not base.repo_url:
        return None
    resolved = ensure_upstream(
        base.name, base.version, base.repo_url,
        preferred_ref(base.version, base.default_ref),
    )
    if resolved is None:
        return None
    entry = next((c for c in base.contracts if c.name == contract), None)
    # The recorded path is authoritative; fall back to the conventional layout
    # for descriptors written before ``path`` was carried.
    rel = (entry.path if entry and entry.path
           else f"{base.contracts_path}/{contract}.sol")
    return resolved.read(rel)


def resolved_upstreams(bases: list[tuple[str, str]]) -> dict[str, dict]:
    """Provenance for each base whose upstream was fetched: the exact commit.

    Resolution is live, so the artefact has to say which tree the delta was taken
    against or the run is not reproducible.
    """
    from audit_core.phases.p1_fingerprinting.upstream_fetch import (
        ensure_upstream,
        preferred_ref,
    )

    out: dict[str, dict] = {}
    for name, version in bases:
        base = fork_base_index().get(f"{name}@{version}")
        if base is None or not base.repo_url:
            continue
        resolved = ensure_upstream(
            base.name, base.version, base.repo_url,
            preferred_ref(base.version, base.default_ref),
        )
        if resolved is not None:
            out[base.key] = {
                "repoUrl": base.repo_url,
                "ref": resolved.ref,
                "commit": resolved.commit,
            }
    return out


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


# Tokens a compiler-version migration adds or rewrites without changing what the
# code does. A fork that also moves pragma is the common case (0.5 -> 0.6 stamps
# ``override``/``virtual`` on nearly every function), and those edits otherwise
# outnumber the semantic delta several to one.
_MIGRATION_TOKENS = re.compile(
    r"\b(?:override|virtual|abstract|calldata|memory|constructor)\b|"
    r"\breceive\s*\(|\bfallback\s*\(|\bfunction\s*\(\s*\)|"
    r"\breturndatasize\b|\bemit\b|SPDX-License-Identifier"
)
_PRAGMA_RE = re.compile(r"pragma\s+solidity[^;]*;?")
# ``xs.length--`` became ``xs.pop()`` in 0.6.
_LENGTH_POP_RE = re.compile(r"\.pop\s*\(\s*\)|\.length\s*--")
_STRING_LITERAL_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _migration_normalised(text: str) -> str:
    """Text with compiler-migration syntax removed, for equivalence testing."""
    t = _PRAGMA_RE.sub(" ", text)
    t = _MIGRATION_TOKENS.sub(" ", t)
    t = _LENGTH_POP_RE.sub(" ", t)
    return re.sub(r"\s+", " ", t).strip()


def _is_consistent_rename(base_text: str, fork_text: str) -> bool:
    """True when the two sides differ only by a consistent identifier renaming.

    A fork that renames the upstream's token (``Comp`` -> ``Blo``) rewrites every
    mention of it, producing hunks whose code is structurally identical. Those
    carry no security meaning, but they touch value/auth-shaped lines and so
    score like real changes: on a Compound fork the single highest-ranked hunk in
    the whole run was ``Blo blo = Blo(getCompAddress())`` — a pure rename sitting
    above an injected admin setter.

    Requires a *bijection*: ``a -> b`` everywhere and nothing else maps to ``b``.
    A one-way or many-to-one mapping is a real edit, not a rename.
    """
    base_tokens = _IDENT_RE.split(base_text)
    fork_tokens = _IDENT_RE.split(fork_text)
    # Everything that is not an identifier must be untouched.
    if base_tokens != fork_tokens:
        return False
    base_ids = _IDENT_RE.findall(base_text)
    fork_ids = _IDENT_RE.findall(fork_text)
    if len(base_ids) != len(fork_ids) or base_ids == fork_ids:
        return False
    forward: dict[str, str] = {}
    reverse: dict[str, str] = {}
    # Lengths are equal by the guard above; `strict` makes that an assertion
    # rather than a comment, so a future edit to either extractor fails loudly
    # instead of silently comparing a truncated pair.
    for b, f in zip(base_ids, fork_ids, strict=True):
        if forward.setdefault(b, f) != f or reverse.setdefault(f, b) != b:
            return False
    return True


def _classify_replace(base_block: list[str], fork_block: list[str]) -> str:
    """Classify a replacement, cheapest-to-dismiss kinds first.

    ``migration``/``cosmetic-string``/``rename`` are *noise* kinds: real edits
    that carry no security meaning. They are classified rather than dropped —
    ranked last, never hidden, because a suppressed hunk is how a real change
    disappears, and the heuristics here are good but not proofs.
    """
    base_text = " ".join(base_block)
    fork_text = " ".join(fork_block)

    # Only string literals differ: a revert-message reword, an import path
    # rewritten for a renamed file. The code around them is byte-identical.
    if (_STRING_LITERAL_RE.sub('""', base_text)
            == _STRING_LITERAL_RE.sub('""', fork_text)):
        return "cosmetic-string"
    if _migration_normalised(base_text) == _migration_normalised(fork_text):
        return "migration"
    if _is_consistent_rename(base_text, fork_text):
        return "rename"

    base_masked = _NUM_RE.sub("N", base_text)
    fork_masked = _NUM_RE.sub("N", fork_text)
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
    "cosmetic-string": 0.0, "migration": 0.0, "rename": 0.0,
}

# Kinds that are real edits carrying no security meaning. They stay in the
# artefact and in the review queue — hiding a hunk is how a real change goes
# missing, and these are heuristics — but they sort strictly below every
# semantic hunk so they cannot displace one. On a Compound fork this is the
# difference between opening the queue on a `Comp`->`Blo` rename and opening it
# on the injected `_setCompAddress`.
_NOISE_KINDS = frozenset({"cosmetic-string", "migration", "rename"})


@dataclass(frozen=True, slots=True)
class ScoredHunk:
    """A hunk with its risk tags and score, for review ordering."""

    hunk: ForkHunk
    score: float
    risk_tags: tuple[str, ...]

    @property
    def noise(self) -> bool:
        """A real edit with no security meaning (migration, rename, wording)."""
        return self.hunk.kind in _NOISE_KINDS

    def to_dict(self) -> dict:
        d = self.hunk.to_dict()
        d["score"] = self.score
        d["riskTags"] = list(self.risk_tags)
        d["noise"] = self.noise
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
    # Noise sorts strictly below every semantic hunk, whatever it scores: a
    # rename can touch value- and auth-shaped lines and out-score a real change.
    scored.sort(key=lambda s: (s.noise, -s.score, s.hunk.file, s.hunk.start_line))
    return scored


def review_order(scored: list[ScoredHunk]) -> list[str]:
    """The prioritised review queue as ``file:start-end`` locators."""
    return [
        f"{s.hunk.file}:{s.hunk.start_line}-{s.hunk.end_line}" for s in scored
    ]


# -- orchestrator ------------------------------------------------------------


#: A GitHub repo URL in a provenance comment or a README.
#:
#: Every URL the module could use came from a SHIPPED descriptor, and there are
#: four of those, so `upstreamsChecked: 4` is a constant across all inputs — not
#: a measurement. Meanwhile the Mochi tree named three upstreams in plain text:
#: `// fetched from https://github.com/Uniswap/uniswap-v2-periphery/…` at the
#: top of `UniswapV2Library.sol`, a `raw.githubusercontent.com` URL in
#: `UQ112x112.sol`, and Keydonix named outright in the README. The
#: highest-priority lead on that target was a sponsor-admitted divergence from a
#: forked upstream, and the detector had that upstream's URL in the tree it was
#: scanning. `_code_only` blanks comments before anything runs, so the one place
#: the answer was written down is the one place the module could not look.
#:
#: Self-declared provenance is the cheapest, highest-precision signal available:
#: developers write it voluntarily, in a stable format, at the top of the file.
#: (#3565)
_UPSTREAM_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:github\.com|raw\.githubusercontent\.com)/"
    r"([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)",
)

#: Repos that are the audit toolchain or a package registry, not an upstream the
#: target forked. A dependency import URL is provenance for the DEPENDENCY, and
#: `dependency_scan` owns that.
_UPSTREAM_URL_SKIP_OWNERS = frozenset({
    "foundry-rs", "ethereum", "npm", "nodejs", "microsoft",
})


def self_declared_upstreams(sources: list[tuple[str, str]]) -> list[dict]:
    """GitHub upstreams the target names in its own comments. Pure. (#3565)

    Reads the RAW text, before `_code_only` blanks comments — that ordering is
    the whole defect. One entry per distinct ``owner/repo``, carrying every file
    that declares it, so a reader sees the claim and where it was made.
    """
    by_repo: dict[str, dict] = {}
    for path, text in sources or ():
        if not isinstance(text, str):
            continue
        for m in _UPSTREAM_URL_RE.finditer(text):
            owner, repo = m.group(1), m.group(2)
            if owner.lower() in _UPSTREAM_URL_SKIP_OWNERS:
                continue
            repo = repo.removesuffix(".git")
            key = f"{owner}/{repo}"
            entry = by_repo.setdefault(
                key, {"repo": key, "url": f"https://github.com/{key}",
                      "declaredIn": []})
            if path not in entry["declaredIn"]:
                entry["declaredIn"].append(path)
    return [by_repo[k] for k in sorted(by_repo)]


#: Where a project writes down what it forked, outside the source.
_DOC_NAMES = ("README.md", "README", "readme.md", "ARCHITECTURE.md")
_DOC_DIRS = ("docs", "doc")
_DOC_MAX = 40


#: Ceiling on how many docs are read in total, across every project root. The
#: per-directory `_DOC_MAX` alone bounded a single-root repo; a container repo
#: with a dozen projects multiplies it.
_DOC_TOTAL_MAX = 200


def gather_provenance_docs(repo: Path) -> list[tuple[str, str]]:
    """The README and `docs/` prose, as ``(relpath, text)``. (#3565)

    Read for self-declared upstreams only — never for matching, which stays over
    the source. On the Mochi target the README named Keydonix as the CSSR
    upstream outright.

    Every PROJECT root is read, not just the repo root. This looked only at
    ``<repo>/README.md`` and ``<repo>/docs``, which is the single-project shape
    — but :func:`source_roots` has handled a container repo (sibling projects,
    a workspace) since #3341, and in that shape the repo root usually has no
    README at all: each project carries its own. A BOB target had no
    root-level README and nine nested projects, one of which
    (``repo/bitcoin-spv/README.md``) opened with "Forked from
    keep-network/bitcoin-spv which was forked from summa-tx/bitcoin-spv" — the
    tree's most explicit lineage statement, about a whole in-scope root, in the
    one file this function could not reach. `selfDeclaredUpstreams` named 28
    upstreams from source comments and neither of those two, so the artefact
    read as "no lineage declared for bitcoin-spv" when the lineage was written
    down in plain markdown. Walk each source root's parent as well. (#3832)
    """
    repo = Path(repo)
    out: list[tuple[str, str]] = []
    paths: list[Path] = []
    bases: list[Path] = [repo]
    for root in source_roots(repo):
        parent = root.parent
        if parent != repo and parent not in bases:
            bases.append(parent)
    for base in bases:
        paths += [base / n for n in _DOC_NAMES]
        for d in _DOC_DIRS:
            if (base / d).is_dir():
                paths += sorted((base / d).rglob("*.md"))[:_DOC_MAX]
    seen: set[Path] = set()
    for p in paths:
        # The cap counts docs actually READ, not candidate paths: `_DOC_NAMES`
        # contributes four mostly-absent paths per base, so capping the
        # candidate list would spend the budget on files that do not exist.
        if len(out) >= _DOC_TOTAL_MAX:
            break
        if p in seen or not p.is_file():
            continue
        seen.add(p)
        try:
            out.append((str(p.relative_to(repo)), p.read_text(errors="replace")))
        except (OSError, ValueError):
            continue
    return out


def run_fork_delta(
    sources: list[tuple[str, str]], boost_files: frozenset[str] = frozenset(),
    *, engagement_date: str = "", docs: list[tuple[str, str]] | None = None,
) -> dict:
    """Assemble the ``fork-delta.json`` artefact for a set of source files.

    Each matched file becomes a ``forks[]`` entry with its base identification
    and classified, risk-scored ``changedHunks``. Files whose base has no
    vendored snapshot are still reported (identification succeeds) but carry a
    ``skippedReason`` instead of an empty hunk list; body-less files (interfaces,
    purely abstract declarations) are not forks and are skipped (#2860). A global
    ``reviewOrder`` ranks every hunk across files, so the single highest-risk
    change to read first is at the top.

    *engagement_date* is ``scope.json``'s engagement date (``YYYY-MM-DD``). The
    registry's tag is recorded against it so a base that postdates the
    engagement is visible rather than assumed: diffing a September-2021 contest
    against OpenZeppelin 4.9 attributes two years of unrelated upstream
    evolution to the fork author. (#3503)
    """
    forks: list[dict] = []
    scored_all: list[ScoredHunk] = []
    #: Files that got as far as being compared against the registry. A file with
    #: no selectors or no implementation never reaches the matcher, so counting
    #: `sources` would overstate what "0 forks" was decided over.
    considered = 0
    #: Identified bases whose diff could not be computed. Kept apart from
    #: `forks` with hunks: the two are opposite conclusions.
    undiffed: list[str] = []

    for path, text in sources:
        selectors = extract_selectors(text)
        if not selectors or not declares_implementation(text):
            continue
        considered += 1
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
        entry["baseSourcePath"] = _base_path(match)
        if base_text is None:
            # "Base identified, diff unavailable" and "this fork has no changes"
            # are OPPOSITE conclusions, and `changedHunks: []` beside
            # `confidence: 1.0` renders the second one. The premise of this tool
            # is "the bug lives in the diff", so an empty diff at full confidence
            # reads as a verified-identical fork and takes the file off the
            # review queue. Omit the key rather than write the empty list, and
            # say why. (#3503)
            entry["skippedReason"] = (
                f"base identified as {match.fork_base}@{match.version}/"
                f"{match.base_contract}, but no upstream snapshot is available, "
                f"so no diff was computed. This is NOT 'no changes': the fork "
                f"has not been compared. {_vendor_hint(match)}"
            )
            undiffed.append(path)
        else:
            entry["changedHunks"] = [s.to_dict() for s in scored]
        entry.update(_version_caveat(match, engagement_date))
        forks.append(entry)

    scored_all.sort(key=lambda s: (s.noise, -s.score, s.hunk.file, s.hunk.start_line))
    # "0 forks" is two different statements and the artefact used to make only
    # one of them. Matching is against a CURATED registry, so a codebase forked
    # from something not in it — or written from scratch — both come back empty,
    # and a reader takes the empty result for "verified not a fork". Report the
    # corpus that was actually consulted and how many files were eligible to
    # match, so a corpus miss is legible as a corpus miss. (#3311)
    corpus_size = len(fork_base_index())
    declared = self_declared_upstreams([*sources, *(docs or ())])
    result = {
        "forks": forks,
        "reviewOrder": review_order(scored_all),
        # Which upstream tree each delta was actually taken against.
        "upstreams": resolved_upstreams(
            sorted({(f["forkBase"], f["version"]) for f in forks})
        ),
        # `upstreamsChecked` counts the registry, which is the same four
        # descriptors on every target — constant across all inputs, so not a
        # measurement of this repo. `selfDeclaredUpstreams` is. (#3565)
        "upstreamsChecked": corpus_size,
        "selfDeclaredUpstreams": declared,
        "candidatesConsidered": considered,
    }
    if not forks:
        result["coverageLimitation"] = (
            f"no match against the {corpus_size} curated upstream(s) in the "
            f"registry, over {considered} eligible file(s). This means the "
            f"upstream is not in the corpus, or the code is original. It is NOT "
            f"a verified 'not a fork'. UNKNOWN, not clean"
            if considered else
            "no file was eligible to match: every source is body-less "
            "(interface or purely abstract) or exposes no selector. Nothing was "
            "compared against the registry. UNKNOWN, not clean"
        )
    elif undiffed:
        # `reviewOrder` is the field a consumer skims, and an empty one reads as
        # "nothing to review here". Say plainly that the queue is empty because
        # the diff was never taken, not because the fork is unchanged. (#3503)
        result["coverageLimitation"] = (
            f"{len(undiffed)} of {len(forks)} identified fork(s) have no "
            f"upstream snapshot, so no diff was computed for them: "
            f"{', '.join(sorted(undiffed)[:5])}"
            f"{' …' if len(undiffed) > 5 else ''}. An empty reviewOrder here "
            f"means 'not compared', NOT 'unchanged'"
        )

    # The self-declared pointer used to live inside the `not forks` branch, so a
    # single incidental match anywhere in the tree deleted it. On a BOB target
    # the only two matches were vendored OpenZeppelin files that the artefact
    # itself flagged as out of scope, and that was enough to suppress a list of
    # 28 upstreams the tree names in its own comments — among them
    # `keep-network/tbtc-v2`, declared in six IN-SCOPE files, and
    # `summa-tx/relays` in `FullRelay.sol`. The reader was left with
    # "2 forks, no snapshot" and no hint that the real lineage was elsewhere.
    # A four-entry registry cannot cover a contest field whether or not it
    # happened to match something, so the pointer belongs on every outcome.
    # (#3833)
    uncovered = _declared_not_in_registry(declared)
    if uncovered:
        # Named strongest-first, not alphabetically. `declared` is sorted by
        # repo name, and on BOB the first five alphabetically were all
        # vendored-dependency noise (`Arachnid/…`, `Brechtpd/base64`, …) while
        # `keep-network/tbtc-v2` — declared in six IN-SCOPE files, and the
        # actual lead — sat at index 21 and never made the list. How many
        # files declare an upstream is the available proxy for how much of the
        # target derives from it.
        ranked = sorted(
            uncovered,
            key=lambda d: (-len(d.get("declaredIn") or ()), str(d.get("repo", ""))),
        )
        named = ", ".join(str(d["repo"]) for d in ranked[:5])
        more = " and others" if len(uncovered) > 5 else ""
        prefix = str(result["coverageLimitation"]) + ". " if result.get(
            "coverageLimitation") else ""
        result["coverageLimitation"] = prefix + (
            f"The tree names {len(uncovered)} upstream(s) itself that are not "
            f"in the registry: {named}{more}. Nothing was diffed against "
            f"those. Diff them by hand"
        )
    return result


def _declared_not_in_registry(declared: list[dict]) -> list[dict]:
    """The self-declared upstreams the curated registry cannot cover. (#3833)

    Matched on ``owner/repo`` taken from each base's ``sourceUrl``, so a target
    that declares the very base that matched does not get told to diff it by
    hand.
    """
    covered: set[str] = set()
    for base in load_fork_bases():
        m = _UPSTREAM_URL_RE.search(base.source_url or "")
        if m:
            covered.add(f"{m.group(1)}/{m.group(2).removesuffix('.git')}".lower())
    return [d for d in declared if str(d.get("repo", "")).lower() not in covered]


def _version_caveat(match: ForkMatch, engagement_date: str) -> dict:
    """Record which upstream tag the delta is taken against. (#3503)

    The registry ships one curated tag per base. Diffing a September-2021
    contest against OpenZeppelin 4.9 attributes two years of unrelated upstream
    evolution to the fork author — the 4.3-era deltas that actually matter there
    (`_beforeTokenTransfer`/`_afterTokenTransfer` leaving `_transfer`/`_mint`/
    `_burn`, `unchecked` blocks dropped) get lost in the noise. The engagement
    date is in scope.json, so when the registry's tag postdates it, say so.

    Preference, not a refusal: a stale-by-construction diff is still far more
    useful than none, provided the reader knows which tag produced it.
    """
    out: dict = {"diffedAgainstTag": f"{match.fork_base}@{match.version}"}
    year = _release_year(match.version)
    engagement_year = _year_of(engagement_date)
    if year and engagement_year and year > engagement_year:
        out["versionCaveat"] = (
            f"the registry's curated tag for {match.fork_base} is "
            f"{match.version}, which postdates the engagement "
            f"({engagement_date}). Upstream changes made after the engagement "
            f"will appear in this diff as if the fork author made them"
        )
    return out


#: A base "version" is a tag, a semver, or a commit sha. Only the first two
#: carry a comparable date, and only through the registry's own release map.
_RELEASE_YEARS: dict[str, int] = {
    # OpenZeppelin minor releases, the only base with a version-to-date mapping
    # worth hard-coding: every other entry in the registry is pinned to a
    # commit. Extend alongside the registry.
    "4.0": 2021, "4.1": 2021, "4.2": 2021, "4.3": 2021, "4.4": 2021,
    "4.5": 2022, "4.6": 2022, "4.7": 2022, "4.8": 2022,
    "4.9": 2023, "5.0": 2023, "5.1": 2024, "5.2": 2025,
}


def _release_year(version: str) -> int:
    return _RELEASE_YEARS.get(str(version).strip(), 0)


def _year_of(date: str) -> int:
    head = str(date or "").strip()[:4]
    return int(head) if head.isdigit() else 0


def _vendor_hint(match: ForkMatch) -> str:
    """How to obtain the missing base source, for the ``skippedReason``.

    The instruction used to be "Vendor the base source under {_base_path(match)}
    or allow the fetch to run", and both halves could be wrong at once.
    ``_base_path`` is the contract's path *inside the upstream repo*
    (``contracts/Governance/Comp.sol``) — never where :func:`_vendored_source`
    looks, and empty for every descriptor written without a ``path`` (which is
    all four OZ contracts, all of solmate and all of uniswap-v2-core). So a
    reader was told to vendor the file "under " — nothing at all — and to allow a
    fetch that cannot run either, because a base with no ``repo`` block has an
    empty ``repo_url`` and is snapshot-only by construction.

    Fabricated remediation is worse than none: it is acted on, it fails, and the
    tool looks broken in a way that has nothing to do with the real cause. Name
    the path the loader actually reads, and offer the fetch only when the base is
    fetchable.
    """
    path = sources_root() / f"{match.fork_base}@{match.version}" / \
        f"{match.base_contract}.sol"
    base = fork_base_index().get(f"{match.fork_base}@{match.version}")
    if base is not None and base.repo_url:
        return f"Vendor the base source at {path} or allow the fetch to run"
    return (
        f"Vendor the base source at {path}: this base registers no upstream "
        f"repo, so it is snapshot-only and no fetch can supply it"
    )


def _base_path(match: ForkMatch) -> str:
    """Upstream path the match was diffed against, for the artefact."""
    base = fork_base_index().get(f"{match.fork_base}@{match.version}")
    if base is None:
        return ""
    entry = next((c for c in base.contracts if c.name == match.base_contract), None)
    return entry.path if entry else ""


_SKIP_DIRS = {"lib", "node_modules", "out", ".git", "test", "tests", "mocks"}

#: Never descend into these while *searching for* a nested source root. They are
#: either build output or the pipeline's own artefacts, and several of them
#: (``node_modules``, ``lib``) contain thousands of dependency ``contracts/``
#: dirs that would swamp the corpus if one were mistaken for the target's.
_ROOT_SEARCH_SKIP = _SKIP_DIRS | {
    "audit-output", "artifacts", "cache", "coverage", "broadcast", "build",
    "typechain", "typechain-types", "forge-out", "scribble", "forge-doc",
}

#: How deep to look for a nested ``src``/``contracts`` when the repo root has
#: neither. Three levels covers the shapes seen in practice — a container of
#: sibling projects (``<repo>/<project>/contracts``), a yarn/pnpm workspace
#: (``<repo>/packages/<pkg>/contracts``), and one level of nesting beyond that.
_MAX_ROOT_SEARCH_DEPTH = 3


def _nested_source_roots(
    repo: Path, max_depth: int = _MAX_ROOT_SEARCH_DEPTH,
) -> list[Path]:
    """``src``/``contracts`` dirs below *repo*, for a root that has neither.

    Depth-limited and pruned by :data:`_ROOT_SEARCH_SKIP`; a directory that
    *is* a source root is not descended into, so a project's own
    ``contracts/lib`` cannot register as a second root.
    """
    roots: list[Path] = []

    def walk(directory: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            entries = sorted(p for p in directory.iterdir() if p.is_dir())
        except OSError:
            return
        for p in entries:
            if p.name.startswith(".") or p.name in _ROOT_SEARCH_SKIP:
                continue
            if p.name in ("src", "contracts"):
                roots.append(p)
                continue
            walk(p, depth + 1)

    walk(repo, 1)
    return roots


def source_roots(repo: Path) -> list[Path]:
    """The directories :func:`gather_sources` enumerates Solidity from.

    ``<repo>/src`` and ``<repo>/contracts`` when either exists — the shape of a
    single-project repo, and the only shape this ever handled. A **container**
    root has neither: sibling projects (``code/<project>/contracts``) or a
    workspace (``packages/<pkg>/contracts``). That returned an empty corpus, so
    all ~71 p3 detectors reported ``status: "ok"`` with zero findings — a
    vacuous pass indistinguishable from clean code. On one engagement that hid
    255 findings across two sibling Hardhat projects. The fallback fires only
    when the fast path finds nothing, so it can add coverage but never change
    an existing single-project result. (#3341)
    """
    direct = [repo / d for d in ("src", "contracts") if (repo / d).is_dir()]
    return direct or _nested_source_roots(repo)


def iter_source_paths(repo: Path, scope: dict | None = None) -> list[Path]:
    """Relative paths of the in-scope Solidity under *repo*, deterministically ordered.

    Split out of :func:`gather_sources` so a caller can size the corpus without
    reading every file — which is what lets a producer record ``analysedTargets``
    and refuse to render a zero-source run as clean. (#3341)
    """
    from audit_core.sol_scope import explicitly_in_scope, out_of_scope_finding, scope_path_needles

    repo = Path(repo)
    scope = _load_engagement_scope(repo, scope)
    in_scope = scope_path_needles(scope.get("inScope"))
    seen: set[Path] = set()
    out: list[Path] = []
    for base in source_roots(repo):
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
            rel_posix = rel.as_posix()
            explicit = explicitly_in_scope(rel_posix, scope)
            if not explicit and _SKIP_DIRS & set(rel.parts):
                continue
            if rel not in seen:
                seen.add(rel)
                out.append(rel)
    # A path the auditor named in scope is in scope wherever it lives. The
    # #3301 override could only ever rescue a file this loop already visited,
    # so an inScope entry outside src/contracts stayed invisible — scope.json
    # said one thing and every detector silently scanned another. (#3341)
    for entry in in_scope:
        candidate = repo / entry
        candidates = sorted(candidate.rglob("*.sol")) if candidate.is_dir() else [candidate]
        for path in candidates:
            if not path.is_file() or path.suffix != ".sol":
                continue
            try:
                rel = path.relative_to(repo)
                path.resolve().relative_to(repo.resolve())
            except ValueError:
                continue
            if rel not in seen:
                seen.add(rel)
                out.append(rel)

    return [p for p in out if not out_of_scope_finding(p.as_posix(), scope)]


def _scope_search_roots(repo: Path) -> list[Path]:
    """Output roots to look for this repo's ``p0_scoping/scope.json`` under.

    Ordered most- to least-authoritative, de-duplicated while keeping order:
    the current default for *repo* (sibling, or an in-repo tree that already
    holds a run), then the pre-#3509 in-repo location. Both come from
    :mod:`audit_core.output_location` so this cannot drift from the real layout.
    """
    roots: list[Path] = []
    for candidate in (default_output_dir(repo), legacy_output_dir(repo)):
        if candidate not in roots:
            roots.append(candidate)
    return roots


def _scope_in_scope_entries(repo: Path, scope: dict | None) -> list[str]:
    """``scope.inScope`` for *repo*, auto-loaded from p0 output when not passed.

    ``gather_sources`` is the shared source enumerator behind ~185 call sites
    across p1/p2/p3 — every ``*_scan`` detector reaches the corpus through it —
    and it takes no scope argument, so it could only ever apply the
    ``_SKIP_DIRS`` heuristic. Auto-discovering the engagement scope here is what
    makes the docstring's "in-scope Solidity sources" true. (#3301)

    The discovery used to join ``audit-output`` onto *repo* itself. #3509 then
    moved the default output tree to a **sibling** (``<repo>-audit-output``) so
    that no producer walking the target can reach audit-core's own artifacts —
    and that silently killed this lookup: the hardcoded path no longer existed,
    ``read_text`` raised, and ``_SKIP_DIRS`` won unconditionally again. #3301 was
    dead on every audit using the current default layout, with no artifact
    recording the contradiction (on one engagement, 42 in-scope
    ``contracts/lib/*.sol`` files were invisible to every regex detector in
    p1/p2/p3 while scope.json listed them in scope).

    So the candidates are now derived from :mod:`audit_core.output_location`,
    which is the module that *owns* the layout, rather than re-spelled here:
    ``default_output_dir`` already resolves "sibling, unless an in-repo tree
    holds a run", so a future move of the default follows automatically instead
    of rotting a copy. ``legacy_output_dir`` stays as an explicit fallback so a
    pre-#3509 run's artifacts are still found.
    """
    scope = _load_engagement_scope(repo, scope)
    return [s for s in (scope.get("inScope") or []) if isinstance(s, str)]


def _load_engagement_scope(repo: Path, scope: dict | None) -> dict:
    """Load both inclusions and exclusions from the same engagement."""
    if scope is None:
        for root in _scope_search_roots(repo):
            try:
                scope = json.loads((root / "p0_scoping" / "scope.json").read_text())
            except (OSError, ValueError):
                continue
            break
    return scope if isinstance(scope, dict) else {}


def gather_sources(
    repo: Path, scope: dict | None = None,
) -> list[tuple[str, str]]:
    """Read the in-scope Solidity sources of a repo as ``(relpath, text)``.

    Scans ``src/`` and ``contracts/`` and skips vendored libraries and test
    directories, so the analysis matches the audited code rather than the
    upstream libraries it depends on.

    A path named outright in ``scope.inScope`` overrides ``_SKIP_DIRS``: real
    protocol source does live under a directory literally called ``lib`` —
    Tracer's ``contracts/lib/Lib*.sol`` math libraries carry most of that
    codebase's value logic — and the heuristic used to win unconditionally, so
    every p3 detector silently scanned zero of those files while scope.json
    listed them as in scope and no artifact recorded the contradiction. (#3301)

    When the root is a *container* of nested projects it falls back to
    :func:`source_roots`' search, keeping every path relative to *repo* so the
    sub-project prefix survives into the artefacts. (#3341)
    """
    repo = Path(repo)
    out: list[tuple[str, str]] = []
    for rel in iter_source_paths(repo, scope):
        try:
            out.append((str(rel), (repo / rel).read_text(errors="replace")))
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
