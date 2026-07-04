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
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

from audit_core.keccak import function_selector
from audit_core.phases.p1_fingerprinting.similarity_fingerprint import source_hash


def registry_root() -> Path:
    """Directory holding the shipped fork-base descriptors."""
    return Path(str(resources.files("audit_core") / "json" / "forkbases"))


@dataclass(frozen=True)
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


@dataclass(frozen=True)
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


def _parse_base(data: dict) -> ForkBase:
    contracts: list[ForkBaseContract] = []
    for c in data.get("contracts", []):
        if not isinstance(c, dict):
            continue
        sigs = tuple(s for s in c.get("signatures", []) if isinstance(s, str))
        contracts.append(ForkBaseContract(
            name=c.get("name", ""),
            signatures=sigs,
            selectors=_selectors_for(sigs),
            source_hash=c.get("sourceHash", ""),
        ))
    return ForkBase(
        name=data.get("name", ""),
        version=str(data.get("version", "")),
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
_MIN_MATCHED = 3

_TYPE_ALIASES = {"uint": "uint256", "int": "int256", "byte": "bytes1"}

_FUNC_RE = re.compile(r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)", re.DOTALL)
_DECL_RE = re.compile(r"\b(?:abstract\s+contract|contract|library|interface)\s+(\w+)")


@dataclass(frozen=True)
class ForkMatch:
    """A contract identified as a fork of a specific registry base contract."""

    contract: str
    fork_base: str
    version: str
    base_contract: str
    confidence: float
    matched_selectors: int
    base_selectors: int

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "forkBase": self.fork_base,
            "version": self.version,
            "baseContract": self.base_contract,
            "confidence": self.confidence,
            "matchedSelectors": self.matched_selectors,
            "baseSelectors": self.base_selectors,
        }


def _canonical_type(token: str) -> str:
    """Normalise a Solidity parameter type token to its ABI form."""
    token = token.strip()
    for alias, full in _TYPE_ALIASES.items():
        if token == alias:
            return full
        if token.startswith(alias + "["):
            return full + token[len(alias):]
    return token


def _canonical_params(params: str) -> str:
    """Canonicalise a parameter list to its ABI signature form.

    Strips names and data locations and normalises type aliases (``uint`` to
    ``uint256``, etc.) so the derived selector matches the on-chain one. This is
    a heuristic over elementary types, which is what fork bases are built from.
    """
    out: list[str] = []
    for raw in params.split(","):
        p = raw.strip()
        if not p:
            continue
        token = p.split()[0]
        out.append(_canonical_type(token))
    return ",".join(out)


def extract_selectors(source_text: str) -> tuple[str, ...]:
    """Derive the selector set of the external/public functions in a source."""
    out: list[str] = []
    for m in _FUNC_RE.finditer(source_text):
        name, params, mods = m.group(1), m.group(2), m.group(3)
        if "external" not in mods and "public" not in mods:
            continue
        sel = function_selector(f"{name}({_canonical_params(params)})")
        if sel not in out:
            out.append(sel)
    return tuple(out)


def _contract_name(source_text: str, fallback: str) -> str:
    m = _DECL_RE.search(source_text)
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
    overlap count breaking ties, subject to the coverage and overlap floors.
    """
    target = set(selectors)
    best: ForkMatch | None = None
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
            if not base_sels:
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
            if best is None or (cand.confidence, cand.matched_selectors) > (
                best.confidence, best.matched_selectors
            ):
                best = cand
    return best


def identify_forks(sources: list[tuple[str, str]]) -> list[ForkMatch]:
    """Identify the fork base (if any) for each source file.

    *sources* is a list of ``(path, text)``. Files are matched at file level:
    the selector set of a copied-and-modified base file is compared against the
    registry. Returns one :class:`ForkMatch` per file that matches a base.
    """
    matches: list[ForkMatch] = []
    for path, text in sources:
        selectors = extract_selectors(text)
        if not selectors:
            continue
        name = _contract_name(text, Path(path).stem)
        m = match_contract(name, selectors, source_hash(text))
        if m is not None:
            matches.append(m)
    return matches


# -- delta extraction --------------------------------------------------------

_NUM_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d[\d_]*\b")
_LINE_COMMENT_RE = re.compile(r"//.*$")


@dataclass(frozen=True)
class ForkHunk:
    """A contiguous change between a fork file and its canonical base."""

    file: str
    start_line: int   # 1-based line in the fork file
    end_line: int
    kind: str         # added | removed | modified-logic | modified-constant
    snippet: str

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "startLine": self.start_line,
            "endLine": self.end_line,
            "kind": self.kind,
            "snippet": self.snippet,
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


def _snippet(lines: list[str]) -> str:
    text = " ".join(line.strip() for line in lines if line.strip())
    return text[:200]


def diff_sources(base_text: str, fork_text: str, file: str) -> list[ForkHunk]:
    """Extract classified hunks between a canonical base and a fork file.

    The comparison is over normalised lines, so a whitespace- or comment-only
    change produces no hunk. Each opcode becomes a hunk classified as added,
    removed, modified-logic, or modified-constant, reported against fork line
    numbers (base line numbers for pure removals).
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
            kind, snippet = "added", _snippet(fork_orig[j1:j2])
            start, end = j1 + 1, max(j1 + 1, j2)
        elif tag == "delete":
            kind, snippet = "removed", _snippet(base_orig[i1:i2])
            start, end = j1 + 1, j1 + 1
        else:  # replace
            kind = _classify_replace(base_block, fork_block)
            snippet = _snippet(fork_orig[j1:j2])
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
    "math": re.compile(
        r"[-+*/%]|muldiv|unchecked|\.add\(|\.sub\(|\.mul\(|\.div\(", re.IGNORECASE),
}

_KIND_WEIGHTS = {
    "modified-logic": 1.0, "added": 1.0, "removed": 0.5, "modified-constant": 0.5,
}


@dataclass(frozen=True)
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
    """Risk categories a snippet touches, in canonical severity order."""
    stripped = _LINE_COMMENT_RE.sub("", text)
    return tuple(
        tag for tag in _RISK_WEIGHTS if _RISK_PATTERNS[tag].search(stripped)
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
