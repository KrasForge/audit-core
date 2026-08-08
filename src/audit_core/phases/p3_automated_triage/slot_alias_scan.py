"""Phase 3 - Symbolic storage-slot aliasing (#3352).

Two storage accesses **alias iff their symbolic addresses can be equal**. That is
the whole check, and it is deliberately not separation logic: EVM storage is a
flat word map with no allocation and no pointers, so the disjointness ``⋆`` works
to prove is handed over by the compiler's layout plus keccak injectivity. See
:mod:`audit_core.logic.storage_slots` for the reduction; this module is the
detector that runs it over a target's write set.

Four shapes, each a real collision class rather than a heap-shape problem:

* **proxy / implementation clash** — a contract that ``delegatecall``s shares one
  storage space with the code it delegates to, so any *sequential* state it
  declares sits on the implementation's slots 0..n. The safe form (EIP-1967 /
  ERC-7201, a constant slot written from assembly) declares no sequential state
  and stays quiet.
* **assembly slot inside a declared region** — an ``sstore`` to a slot the
  compiler already assigned to a variable. Invisible to the declared layout,
  which is why nothing caught it before.
* **ERC-7201 namespace correctness** — a pinned constant that is not the
  canonical ``keccak256(keccak256(id) - 1) & ~0xff``, or two namespaces whose
  structs overlap.
* **state after ``__gap``** — a variable declared past the reservation is not
  protected by it, so the next inserted field shifts it.

The discipline is the Houdini one (#3093): an assembly slot that does not reduce
is ``unknown``, and an ``unknown`` is **not a finding**. It is counted in the p1
slot map and left for a human, because a guessed slot is worse than an admitted
gap. Every verdict here carries
:data:`~audit_core.logic.storage_slots.KECCAK_INJECTIVITY`, the one assumption
the disjointness rests on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic.storage_slots import (
    ALIASES,
    KECCAK_INJECTIVITY,
    NAMESPACE,
    OPAQUE,
    SlotExpr,
    may_alias,
)
from audit_core.phases.p1_fingerprinting.storage_slot_map import (
    ContractSlots,
    contract_index,
    contract_slots,
)

from ._solparse import line_of, strip_noncode

_TAG = "storage-aliasing"

#: A contract that hands execution to another address keeps one storage space
#: with it. Both the member form and the raw assembly opcode count.
_DELEGATECALL_RE = re.compile(r"(?<![.\w])delegatecall\s*\(|\.\s*delegatecall\s*\(")
#: `$.slot := 0x<64 hex>` — a namespace pinned to a literal constant. The
#: receiver is `[\w$]+`, not `\w+`: the ERC-7201 idiom names the struct pointer
#: `$`, which is a legal Solidity identifier and not a word character, so a `\w`
#: receiver matched none of the canonical OpenZeppelin shape and the
#: non-canonical-base check never fired on the one spelling it exists for.
_SLOT_PIN_RE = re.compile(
    r"[\w$]+\s*\.\s*slot\s*:=\s*(0x[0-9a-fA-F]{1,64})")
#: `bytes32 private constant X = 0x…;` — the constant a pin usually references.
_CONST_SLOT_RE = re.compile(
    r"\b(\w+)\s*=\s*\n?\s*(0x[0-9a-fA-F]{64})\s*;")
_SLOT_PIN_NAMED_RE = re.compile(r"[\w$]+\s*\.\s*slot\s*:=\s*([A-Za-z_]\w*)")
_ERC7201_ANNOTATION_RE = re.compile(
    r"@custom:storage-location\s+erc7201:([\w.\-]+)")
_GAP_RE = re.compile(r"\b__gap\b")


@dataclass(frozen=True, slots=True)
class AliasIssue:
    """One storage-aliasing exposure, with the assumption its verdict rests on."""

    shape: str
    file: str
    line: int
    snippet: str
    rationale: str
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "shape": self.shape, "file": self.file, "line": self.line,
            "snippet": self.snippet, "rationale": self.rationale,
            "assumptions": list(self.assumptions),
        }


def _sequential(access: SlotExpr) -> bool:
    """A declared value-type slot, i.e. one an implementation also counts from 0."""
    return access.kind not in (NAMESPACE, OPAQUE) and access.value is not None \
        and access.value < 1024 and not access.owner.startswith("assembly ")


def _assembly(access: SlotExpr) -> bool:
    return access.owner.startswith("assembly ")


def _proxy_clashes(rows: list[ContractSlots], text_by_file: dict[str, str],
                   ) -> list[AliasIssue]:
    """A delegatecalling contract that also declares sequential state.

    The implementation counts its own slots from zero into the *same* space, so
    every such variable is a guaranteed clash — no aliasing question, the layout
    says so outright. A proxy that keeps its admin and implementation pointers at
    EIP-1967 / ERC-7201 constant slots declares nothing sequential and is silent.
    """
    out: list[AliasIssue] = []
    for row in rows:
        code = strip_noncode(text_by_file.get(row.file, ""))
        if not _DELEGATECALL_RE.search(code):
            continue
        clashing = [a for a in row.accesses if _sequential(a)]
        if not clashing:
            continue
        first = clashing[0]
        names = ", ".join(a.owner for a in clashing[:4])
        out.append(AliasIssue(
            "proxy-implementation-slot-clash", row.file, first.line,
            f"contract {row.contract}",
            f"{row.contract} delegatecalls and also declares {len(clashing)} "
            f"sequential storage variable(s) ({names}) at slots the "
            "implementation counts from zero into the same space, so each one "
            "aliases an implementation variable. Hold proxy state at a constant "
            "slot (EIP-1967) or an ERC-7201 namespace instead",
            (KECCAK_INJECTIVITY,)))
    return out


def _assembly_in_declared(row: ContractSlots) -> list[AliasIssue]:
    """An ``sstore`` whose reduced slot lands inside a declared variable's region.

    Skipped when a base could not be read: the assembly literal is an absolute
    slot and the declared regions would then be relative to an unknown offset,
    so `may_alias` would be comparing two different units. A wrong overlap
    claim here is worse than a missing one — it names a specific variable the
    assembly supposedly clobbers. (#3629)
    """
    if row.unresolvedBases:
        return []
    declared = [a for a in row.accesses if not _assembly(a)]
    out: list[AliasIssue] = []
    for access in row.accesses:
        if not _assembly(access) or access.kind == OPAQUE:
            continue
        for target in declared:
            verdict = may_alias(access, target)
            if verdict.verdict != ALIASES:
                continue
            out.append(AliasIssue(
                "assembly-slot-aliases-declared", row.file, access.line,
                access.render(),
                f"an assembly write to {access.render()} lands inside "
                f"{target.owner} ({target.render()}), which the compiler assigned "
                "and therefore does not know is written here: the two disagree "
                f"about what the word holds. {verdict.reason}",
                verdict.assumptions or (KECCAK_INJECTIVITY,)))
            break
    return out


def _namespace_issues(row: ContractSlots, raw: str) -> list[AliasIssue]:
    """Non-canonical ERC-7201 bases, and namespaces whose structs overlap."""
    out: list[AliasIssue] = []
    spaces = [a for a in row.accesses if a.kind == NAMESPACE]

    # A pinned constant that is not the canonical derivation puts the struct
    # somewhere other than the annotation claims — the annotation then documents
    # a location nothing uses, and two "different" namespaces can land together.
    expected = {a.value for a in spaces if a.value is not None}
    constants = {m.group(1): int(m.group(2), 16)
                 for m in _CONST_SLOT_RE.finditer(raw)}
    if spaces:
        code = strip_noncode(raw)
        for m in _SLOT_PIN_RE.finditer(code):
            if int(m.group(1), 16) not in expected:
                out.append(_noncanonical(row, raw, m.start(), m.group(1), spaces))
        for m in _SLOT_PIN_NAMED_RE.finditer(code):
            value = constants.get(m.group(1))
            if value is not None and value not in expected:
                out.append(_noncanonical(
                    row, raw, m.start(), f"0x{value:064x}", spaces))

    for i, a in enumerate(spaces):
        for b in spaces[i + 1:]:
            verdict = may_alias(a, b)
            if verdict.verdict != ALIASES:
                continue
            out.append(AliasIssue(
                "erc7201-namespace-collision", row.file, a.line,
                f"{a.owner} / {b.owner}",
                f"two ERC-7201 namespaces share storage: {verdict.reason}",
                verdict.assumptions))
    return out


def _noncanonical(row: ContractSlots, raw: str, pos: int, pinned: str,
                  spaces: list[SlotExpr]) -> AliasIssue:
    want = ", ".join(f"0x{a.value:064x} ({a.base})" for a in spaces
                     if a.value is not None)
    return AliasIssue(
        "erc7201-noncanonical-base", row.file, line_of(raw, pos), pinned,
        f"the struct is pinned to {pinned}, which is not the ERC-7201 base for "
        f"any namespace this file declares ({want}). The canonical derivation is "
        "keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff)); "
        "a hand-written constant puts the struct somewhere the annotation does "
        "not claim, where nothing checks it for collisions",
        (KECCAK_INJECTIVITY,))


def _state_after_gap(row: ContractSlots, raw: str) -> list[AliasIssue]:
    """A storage variable declared past ``__gap``, which therefore does not cover it."""
    code = strip_noncode(raw)
    gap = _GAP_RE.search(code)
    if gap is None:
        return []
    gap_line = line_of(code, gap.start())
    after = [a for a in row.accesses
             if not _assembly(a) and a.kind != NAMESPACE and a.line > gap_line
             and "__gap" not in a.owner]
    if not after:
        return []
    names = ", ".join(a.owner for a in after[:4])
    return [AliasIssue(
        "state-after-storage-gap", row.file, after[0].line, names,
        f"{len(after)} storage variable(s) ({names}) are declared after __gap, so "
        "the reservation does not cover them: inserting a field into the gap "
        "shifts each one onto the next slot and clobbers whatever an older "
        "implementation left there. Keep __gap last",
        (KECCAK_INJECTIVITY,))]


def find_alias_issues(sources: list[tuple[str, str]] | None) -> list[AliasIssue]:
    """Every storage-aliasing exposure in *sources*. Pure — no I/O.

    Malformed input is skipped rather than raised on: a detector must never take
    a phase down over one unreadable row.
    """
    try:
        entries = list(sources or [])
    except TypeError:
        return []
    rows: list[ContractSlots] = []
    text_by_file: dict[str, str] = {}
    pairs: list[tuple[str, str]] = []
    for entry in entries:
        try:
            path, raw = entry
        except (TypeError, ValueError):
            continue
        if not isinstance(raw, str):
            continue
        text_by_file[str(path)] = raw
        pairs.append((str(path), raw))

    # The cross-file index, which this used to omit entirely. Without it every
    # declared region is numbered from 0 relative to the derived contract —
    # and `_assembly_in_declared` compares those against an assembly literal,
    # which is ABSOLUTE. That is the detector's whole premise (the two numbers
    # coincide) being false for any contract with an in-scope base. The index
    # cannot resolve a base outside the source set either, which is why the
    # aliasing comparison is now skipped for those contracts rather than run on
    # mismatched units. (#3629, #3559)
    index = contract_index(pairs)
    for path, raw in pairs:
        rows.extend(contract_slots(path, raw, index))

    out: list[AliasIssue] = []
    out.extend(_proxy_clashes(rows, text_by_file))
    for row in rows:
        raw = text_by_file.get(row.file, "")
        out.extend(_assembly_in_declared(row))
        out.extend(_namespace_issues(row, raw))
        out.extend(_state_after_gap(row, raw))
    return out


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_META = {
    "proxy-implementation-slot-clash": ("high", "high"),
    "assembly-slot-aliases-declared": ("high", "medium"),
    "erc7201-noncanonical-base": ("medium", "medium"),
    "erc7201-namespace-collision": ("high", "high"),
    "state-after-storage-gap": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_alias_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if isinstance(existing, dict) else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="slot-alias-scan", command="audit-core slot-alias-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
