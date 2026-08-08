"""Phase 1.7.2 extension — the symbolic storage-slot map (#3352, wiring #2097).

``storage_layout_viz`` renders the *declared sequential* layout, so a contract
that keeps all of its state in ERC-7201 namespaced storage draws nothing: the run
succeeds and the artefact is vacuous. And no pass anywhere reads an assembly
``sstore`` — a computed slot is invisible to the compiler's layout and therefore
invisible to every consumer of it.

This emits, for every storage access, **the symbolic address it writes** and the
region it owns:

===================  ==========================================
Access               Symbolic slot
===================  ==========================================
value variable       constant ``n`` (packing-aware, via #2097)
mapping element      ``keccak256(key . base)``
array data           ``keccak256(base) + i``
ERC-7201 struct      ``keccak256(keccak256(id) - 1) & ~0xff``
assembly ``sstore``  the parsed expression, else opaque
===================  ==========================================

The slot arithmetic is **not** recomputed here. ``logic/storage_slots`` (#2097)
is the packing-aware assignment engine — value types pack into a 32-byte slot, a
mapping / dynamic array / struct takes a fresh one — and it had no consumer
anywhere in the repo, so it produced nothing. This is that consumer; the module
below is the extraction half only.

Two disciplines, both load-bearing:

* **An unparsed assembly slot is ``unknown``, never absent.** A computed
  ``sstore`` that this cannot reduce is emitted as an opaque expression and
  counted, because "the map lists no assembly access" and "the map could not read
  the assembly access" must not look the same to the p3 aliasing check.
* **The keccak assumption travels with the map.** Every disjointness claim
  downstream rests on it, so it is recorded here rather than left implicit
  (:data:`~audit_core.logic.storage_slots.KECCAK_INJECTIVITY`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from audit_core.logic.storage_slots import (
    KECCAK_INJECTIVITY,
    OPAQUE,
    SlotExpr,
    Var,
    array_slot,
    compute_slots,
    constant_slot,
    mapping_slot,
    namespace_slot,
    opaque_slot,
)
from audit_core.phases.p3_automated_triage._solparse import (
    blank_member_bodies as _blank_member_bodies,
)
from audit_core.phases.p3_automated_triage._solparse import (
    brace_end as _brace_end,
)
from audit_core.phases.p3_automated_triage._solparse import line_of, strip_noncode

PHASE = "1.7.2"

#: A contract / library / abstract-contract header, with its body brace.
_CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+)?(contract|library)\s+(\w+)[^{;]*\{")

#: A contract-scope state variable declaration. Deliberately not `constant` /
#: `immutable`: neither occupies a storage slot, so neither can be aliased.
#:
#: Anchored to a *statement* boundary, and the anchor is ZERO-WIDTH. Two ways to
#: get this wrong, both of which drop a declaration: a line-anchored pattern sees
#: only the first of `address owner; bool paused; uint256 total;`, and a pattern
#: that *consumes* the separator eats the `;` ending one declaration so the next
#: on that line has nothing left to anchor against. Either way the loss is not
#: two rows — it shifts every following variable's slot, so the computed layout
#: disagrees with solc's and the aliasing check reasons about storage that is not
#: there.
_STATE_VAR_RE = re.compile(
    r"(?:^|(?<=[;{}]))\s*"
    r"(?P<type>mapping\s*\([^;]*?\)|[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)"
    r"\s+(?:public\s+|internal\s+|private\s+|override\s+)*"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;",
    re.MULTILINE)
_NON_STORAGE_RE = re.compile(r"\b(?:constant|immutable)\b")

#: `sstore(<slot>, …)` / `sload(<slot>)` inside an assembly block. The slot is
#: the first argument, extracted by :func:`_first_argument` rather than by the
#: pattern: a regex has to pick a nesting depth, and `add(shl(1, p), 7)` is two
#: deep, so a one-level pattern captured the bare word `add` and the artefact
#: reported an opaque slot whose recorded text named nothing.
_ASM_ACCESS_RE = re.compile(r"\b(sstore|sload)\s*\(")
#: `$.slot := <expr>` — how a struct is pinned to a namespace.
_SLOT_ASSIGN_RE = re.compile(r"(\w+)\s*\.\s*slot\s*:=\s*([^\n}]+)")
#: A hex or decimal literal that is a complete slot expression on its own.
_LITERAL_RE = re.compile(r"^(0x[0-9a-fA-F]+|\d+)$")

#: `@custom:storage-location erc7201:<id>` — natspec, so matched against raw text.
_ERC7201_ANNOTATION_RE = re.compile(r"@custom:storage-location\s+erc7201:([\w.\-]+)")
#: A struct declaration, so a namespace's span can be counted from its members.
_STRUCT_RE = re.compile(r"\bstruct\s+(\w+)\s*\{([^}]*)\}")

_UINT_RE = re.compile(r"^u?int(\d*)$")
_BYTES_RE = re.compile(r"^bytes([1-9]|[12]\d|3[0-2])$")
_FIXED_ARRAY_RE = re.compile(r"^(?P<elem>.+?)\s*\[(?P<len>\d+)\]$")
_DYN_ARRAY_RE = re.compile(r"\[\s*\]$")

_WORD = 32


def type_size(typ: str) -> int:
    """*typ*'s packed size in bytes, as solc assigns it.

    A type this does not recognise is a whole slot, which is the conservative
    answer: over-stating a variable's width can only make the layout claim it
    owns *more* storage, and an aliasing check that over-states a region reports
    an overlap to confirm rather than missing one.
    """
    t = " ".join(str(typ or "").split())
    if not t:
        return _WORD
    if t.startswith("mapping") or _DYN_ARRAY_RE.search(t):
        return _WORD
    fixed = _FIXED_ARRAY_RE.match(t)
    if fixed:
        try:
            count = int(fixed.group("len"))
        except ValueError:
            return _WORD
        elem = type_size(fixed.group("elem"))
        # A fixed array packs its elements, but always starts a fresh slot.
        per_slot = max(1, _WORD // max(1, min(elem, _WORD)))
        slots = -(-count // per_slot)
        return max(_WORD, slots * _WORD)
    if t in ("address", "address payable"):
        return 20
    if t == "bool":
        return 1
    if t in ("string", "bytes"):
        return _WORD
    m = _UINT_RE.match(t)
    if m:
        bits = int(m.group(1) or 256)
        return max(1, min(_WORD, bits // 8))
    m = _BYTES_RE.match(t)
    if m:
        return int(m.group(1))
    return _WORD


@dataclass(frozen=True, slots=True)
class ContractSlots:
    """One contract's storage accesses, declared and computed."""

    contract: str = ""
    file: str = ""
    accesses: tuple[SlotExpr, ...] = ()
    #: Base contracts whose own state could not be read (import unavailable), so
    #: this layout starts at the wrong slot. `unresolved: 0` has to mean "every
    #: access was resolved", never "every access I chose to look at". (#3559)
    unresolvedBases: tuple[str, ...] = ()

    @property
    def opaque(self) -> tuple[SlotExpr, ...]:
        return tuple(a for a in self.accesses if a.kind == OPAQUE)

    def to_dict(self) -> dict:
        out = {
            "contract": self.contract,
            "file": self.file,
            "accesses": [a.to_dict() for a in self.accesses],
        }
        if self.unresolvedBases:
            out["unresolvedBases"] = list(self.unresolvedBases)
        return out


@dataclass(frozen=True, slots=True)
class SlotMap:
    """The symbolic slot map, and what it could not read.

    ``status`` separates "the map ran and this contract holds no storage" from
    "no source reached the map at all" — the same ``empty != clean`` rule every
    producer here follows. ``unresolved`` counts what stayed unread, so a
    consumer can tell a clean map from a partly-unread one.
    """

    contracts: tuple[ContractSlots, ...] = ()
    status: str = "run"  # run | skipped
    skippedReason: str = ""

    @property
    def relativeContracts(self) -> tuple[ContractSlots, ...]:
        """Contracts whose slot numbers are RELATIVE, not absolute. (#3629)

        A base this could not read contributes an unknown number of slots
        before the derived contract's own state, so every number below it is
        offset by that much. On the run that exposed this the offset was 101 —
        `storageSlotMap` said `validatorCoolDown` is slot 0 while slither's
        `variable-order` (correctly) said 101, and the two answers shipped in
        the same `visualizations.json`.
        """
        return tuple(c for c in self.contracts if c.unresolvedBases)

    @property
    def unresolved(self) -> int:
        """Everything this map could not resolve — opaque slots AND missing bases.

        It used to count only the opaque assembly slots, so a map whose every
        declared number was offset by an unread inheritance chain still
        summarised as `unresolved: 0`. `ContractSlots.unresolvedBases` already
        recorded the gap per contract; the summary a reader actually looks at
        did not carry it. The field's own contract says why that is wrong:
        "`unresolved: 0` has to mean 'every access was resolved', never 'every
        access I chose to look at'". (#3629, #3559)
        """
        return sum(
            len(c.opaque) + len(c.unresolvedBases) for c in self.contracts)

    @property
    def accesses(self) -> int:
        return sum(len(c.accesses) for c in self.contracts)

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"symbolic slot map not built: {self.skippedReason}"
        note = (f"{self.accesses} storage access(es) across "
                f"{len(self.contracts)} contract(s) reduced to a symbolic slot")
        opaque = sum(len(c.opaque) for c in self.contracts)
        if opaque:
            note += (f"; {opaque} assembly slot(s) did not reduce and are "
                     "carried as unknown, which is a lead to confirm rather than a "
                     "clean result")
        relative = self.relativeContracts
        if relative:
            bases = sorted({b for c in relative for b in c.unresolvedBases})
            note += (
                f"; {len(relative)} contract(s) inherit a base this could not "
                f"read ({', '.join(bases)}), so THEIR SLOT NUMBERS ARE RELATIVE "
                f"to the end of that base, not absolute. Do not compare them "
                f"against an absolute layout (solc `storageLayout`, slither "
                f"`variable-order`) or against an assembly literal without "
                f"adding the base's own slot count"
            )
        return note

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "contracts": [c.to_dict() for c in self.contracts],
            "accessCount": self.accesses,
            "unresolved": self.unresolved,
            # The summary-level answer to "can I compare these numbers against
            # an absolute layout?". Per-contract detail is in
            # `contracts[].unresolvedBases`. (#3629)
            "slotsAreRelative": bool(self.relativeContracts),
            "assumptions": [KECCAK_INJECTIVITY],
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


def declared_layout(body: str) -> list[Var]:
    """The contract-scope state variables of *body*, in declaration order."""
    scoped = _blank_member_bodies(body)
    out: list[Var] = []
    for m in _STATE_VAR_RE.finditer(scoped):
        line = scoped[m.start():m.end()]
        if _NON_STORAGE_RE.search(line):
            continue  # constant / immutable occupy no slot
        typ = " ".join(m.group("type").split())
        if typ in ("return", "returns", "emit", "if", "else", "for", "while"):
            continue
        out.append(Var(m.group("name"), typ, type_size(typ)))
    return out


def _struct_spans(text: str) -> dict[str, int]:
    """Each struct's word count, so a namespace's region has a real length."""
    spans: dict[str, int] = {}
    for m in _STRUCT_RE.finditer(text):
        members = declared_layout(m.group(2) + "\n")
        assigned = compute_slots(members)
        spans[m.group(1)] = (
            max((a.slot + a.span for a in assigned), default=1) or 1)
    return spans


def _namespace_accesses(raw: str, path: str,
                        spans: dict[str, int]) -> list[tuple[int, SlotExpr]]:
    """Every ERC-7201 namespace the file declares, as ``(offset, symbolic base)``.

    The annotation is natspec, so it is read off the *raw* text; ``strip_noncode``
    blanks comments **without moving anything**, so the raw offset returned here
    indexes the stripped copy identically and the caller can attribute each
    namespace to the contract whose body contains it. Without this a fully
    namespaced contract maps nothing at all, which is the vacuity this module
    exists to fix.
    """
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import erc7201_slot

    out: list[tuple[int, SlotExpr]] = []
    for m in _ERC7201_ANNOTATION_RE.finditer(raw):
        ns = m.group(1)
        # The struct the annotation sits on is the next one declared after it.
        struct = _STRUCT_RE.search(raw, m.end())
        name = struct.group(1) if struct else ns
        out.append((m.start(), namespace_slot(
            name, ns, erc7201_slot(ns), span=spans.get(name, 1),
            file=path, line=line_of(raw, m.start()))))
    return out


def _assembly_accesses(text: str, path: str,
                       declared: dict[str, tuple[int, int]]) -> list[SlotExpr]:
    """Every assembly ``sstore``/``sload`` slot, reduced where it reduces.

    Three shapes reduce: a literal (``sstore(0x02, v)``), a ``<var>.slot``
    reference back to a declared variable, and ``add(<base>, <literal>)`` — the
    array-element and struct-member idiom. Anything else is opaque and stays
    :data:`~audit_core.logic.storage_slots.OPAQUE`, because a guessed slot is
    worse than an admitted unknown.
    """
    out: list[SlotExpr] = []
    for m in _ASM_ACCESS_RE.finditer(text):
        expr = _first_argument(text, m.end() - 1)
        if not expr:
            continue
        owner = f"assembly {m.group(1)}"
        out.append(_reduce_slot(expr, owner, declared, path,
                                line_of(text, m.start())))
    return out


def _first_argument(text: str, open_paren: int) -> str:
    """The first argument of the call whose ``(`` is at *open_paren*.

    Scans at any nesting depth and stops at the top-level comma or the closing
    paren, so `add(shl(1, p), 7)` comes back whole. Unbalanced input returns what
    it read rather than raising: a truncated file must not take the phase down.
    """
    depth = 0
    start = open_paren + 1
    for i in range(open_paren, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return " ".join(text[start:i].split())
        elif ch == "," and depth == 1:
            return " ".join(text[start:i].split())
    return " ".join(text[start:].split())


def _reduce_slot(expr: str, owner: str, declared: dict[str, tuple[int, int]],
                 path: str, line: int) -> SlotExpr:
    """One assembly slot expression as a symbolic address, or opaque."""
    literal = _LITERAL_RE.match(expr)
    if literal:
        return constant_slot(owner, int(expr, 0), file=path, line=line)
    dotted = re.fullmatch(r"(\w+)\s*\.\s*slot", expr)
    if dotted:
        # `balances.slot` is the mapping's BASE slot — a concrete number — not
        # one of its hashed elements. Reading it off the element expression (whose
        # address is symbolic) reported every `<mapping>.slot` as opaque, so the
        # commonest assembly idiom in the language never reduced.
        known = declared.get(dotted.group(1))
        if known is not None:
            return constant_slot(f"{owner} ({dotted.group(1)}.slot)",
                                 known[0], span=known[1], file=path, line=line)
        return opaque_slot(owner, expr, file=path, line=line)
    added = re.fullmatch(r"add\s*\(\s*(.+?)\s*,\s*(.+?)\s*\)", expr)
    if added:
        base = _reduce_slot(added.group(1), owner, declared, path, line)
        step = _LITERAL_RE.match(added.group(2))
        if base.value is not None and step:
            return constant_slot(f"{owner} ({expr})",
                                 base.value + int(added.group(2), 0),
                                 file=path, line=line)
    return opaque_slot(owner, expr, file=path, line=line)


#: `contract Derived is Base, Other {` — the inheritance list, in declaration
#: order. Solidity lays storage out base-first in exactly that order, so the
#: list needs no reversal to prepend.
_INHERITS_RE = re.compile(
    r"\b(?:abstract\s+)?contract\s+(\w+)\s+is\s+([^{;]+)")

#: A base name in an inheritance list, dropping any constructor arguments.
_BASE_NAME_RE = re.compile(r"\b([A-Z]\w*)\b")

#: Bases whose own state we never see, resolved past. `Context` and friends
#: declare nothing; a base we cannot find is recorded as a limitation instead.
_INHERIT_DEPTH_CAP = 6


def contract_index(
    sources: list[tuple[str, str]] | None,
) -> dict[str, tuple[list[str], str]]:
    """``contract name -> (base names, body)`` across every source. (#3559)"""
    out: dict[str, tuple[list[str], str]] = {}
    for entry in (sources or ()):
        try:
            _path, raw = entry
        except (TypeError, ValueError):
            continue
        if not isinstance(raw, str):
            continue
        text = strip_noncode(raw)
        for m in _CONTRACT_RE.finditer(text):
            name = m.group(2)
            brace = text.find("{", m.end() - 1)
            if brace == -1:
                continue
            end_ = _brace_end(text, brace)
            header = text[m.start():brace]
            out.setdefault(name, (_bases_in(header, name), text[brace:end_ + 1]))
    return out


def _bases_in(header: str, name: str) -> list[str]:
    """Base contracts from a `contract X is A, B(…)` header, in layout order.

    Solidity lays storage out base-first in declaration order, so the list is
    prepended as-is. Constructor arguments in the header are dropped by taking
    only the part before the first `(` of each entry.
    """
    m = _INHERITS_RE.search(header)
    if not m or m.group(1) != name:
        return []
    bases: list[str] = []
    for part in m.group(2).split(","):
        head = part.split("(", 1)[0].strip()
        if head and head != name and re.fullmatch(r"\w+", head):
            bases.append(head)
    return bases


def inherited_layout(
    name: str, index: dict[str, tuple[list[str], str]],
) -> tuple[list[Var], list[str]]:
    """*name*'s storage layout with base-contract state prepended.

    Returns ``(layout, unresolvedBases)``. `declared_layout` walked one
    contract's own body alone — no `is Base` resolution, no import graph — so on
    the Mochi target `MochiVault.asset` was reported at slot 0 offset 0 when it
    actually sits at slot 0 **offset 2**, behind `Initializable`'s `_initialized`
    and `_initializing`. Those two are exactly what makes that packed slot
    interesting: this is a beacon proxy, one `updateTemplate` re-implements every
    vault at once, and a resized variable in slot 0 clobbers `_initialized` and
    reopens `initialize()` on every live vault simultaneously.

    A base that cannot be resolved is RETURNED, never silently skipped — a
    shorter list with `unresolved: 0` is worse than a `coverageLimitation`,
    because the reader's next action is to stop looking. (#3559)
    """
    unresolved: list[str] = []
    seen: set[str] = set()

    def _collect(cname: str, depth: int) -> list[Var]:
        if depth > _INHERIT_DEPTH_CAP or cname in seen:
            return []
        seen.add(cname)
        bases, body = index.get(cname, ([], ""))
        out: list[Var] = []
        for base in bases:
            if base in index:
                out += _collect(base, depth + 1)
            elif base not in unresolved:
                unresolved.append(base)
        return out + declared_layout(body)

    return _collect(name, 0), unresolved


def contract_slots(
    path: str, raw: str,
    index: dict[str, tuple[list[str], str]] | None = None,
) -> list[ContractSlots]:
    """Every contract in one source file, as its symbolic storage accesses. Pure.

    *index* is the cross-file `contract_index`. When supplied, inherited base
    state is prepended so packing and slot numbering match solc's; without it
    the contract's own declarations are used, as before. (#3559)
    """
    if not isinstance(raw, str) or not raw.strip():
        return []
    text = strip_noncode(raw)
    namespaces = _namespace_accesses(raw, path, _struct_spans(raw))
    claimed: set[int] = set()
    out: list[ContractSlots] = []
    unresolved_bases: list[str] = []
    for m in _CONTRACT_RE.finditer(text):
        brace = text.find("{", m.end() - 1)
        if brace == -1:
            continue
        end = _brace_end(text, brace)
        body = text[brace:end + 1]
        accesses: list[SlotExpr] = []
        # name -> (base slot, span). The BASE, deliberately: `<var>.slot` in
        # assembly names it, and for a mapping or a dynamic array that number is
        # the hash preimage rather than the address of any element.
        declared: dict[str, tuple[int, int]] = {}
        # With the cross-file index, base state is prepended so `asset` lands at
        # its real (slot, offset) rather than at the first slot of the derived
        # contract's own declarations. (#3559)
        if index and m.group(2) in index:
            layout, missing = inherited_layout(m.group(2), index)
            for base in missing:
                if base not in unresolved_bases:
                    unresolved_bases.append(base)
        else:
            layout = declared_layout(body)
        for var, assigned in zip(layout, compute_slots(layout), strict=True):
            at = body.find(f" {var.name}")
            accesses.append(_declared_expr(
                assigned.name, var.type, assigned.slot, assigned.span, path,
                line_of(text, brace + at if at != -1 else brace),
                assigned.offset))
            declared[var.name] = (assigned.slot, assigned.span)
        # The annotation's offset indexes `text` and `raw` identically, so a
        # namespace belongs to whichever contract body brackets it. Attributing
        # every namespace to every contract would make two contracts in one file
        # look like they collide.
        owned = [ns for offset, ns in namespaces if brace < offset < end]
        claimed.update(id(ns) for ns in owned)
        accesses.extend(owned)
        accesses.extend(_assembly_accesses(body, path, declared))
        out.append(ContractSlots(
            contract=m.group(2), file=path, accesses=tuple(accesses),
            unresolvedBases=tuple(unresolved_bases)))
        unresolved_bases = []
    # A namespaced struct declared at file scope belongs to no contract body.
    # Dropping it would lose exactly the storage a fully namespaced target keeps
    # its state in, so it becomes a file-level row rather than nothing.
    orphans = tuple(ns for _, ns in namespaces if id(ns) not in claimed)
    if orphans:
        out.append(ContractSlots(contract=Path(path).stem, file=path,
                                 accesses=orphans))
    return out


def _declared_expr(name: str, typ: str, slot: int, span: int, path: str,
                   line: int, offset: int = 0) -> SlotExpr:
    """A declared variable's symbolic address, by what its type makes it."""
    t = " ".join(str(typ or "").split())
    if t.startswith("mapping"):
        return mapping_slot(name, str(slot), "key", file=path, line=line)
    if _DYN_ARRAY_RE.search(t):
        return array_slot(name, str(slot), file=path, line=line)
    return constant_slot(name, slot, span=span, offset=offset, file=path,
                         line=line)


def build_slot_map(sources: list[tuple[str, str]] | None) -> SlotMap:
    """The symbolic slot map over *sources*. Pure — no I/O, no clock."""
    rows: list[ContractSlots] = []
    try:
        entries = list(sources or [])
    except TypeError:
        entries = []
    index = contract_index(entries)
    for entry in entries:
        try:
            path, raw = entry
        except (TypeError, ValueError):
            continue
        rows.extend(contract_slots(str(path), raw, index))
    if not rows:
        return SlotMap(
            status="skipped",
            skippedReason=(
                "no Solidity contract reached the slot map. This is 'nothing was "
                "read', not 'this target has no storage'"))
    return SlotMap(contracts=tuple(rows))


def _assembly_slots(slot_map: dict | None) -> dict[str, dict[str, str]]:
    """``{contract: {slot: owner}}`` for the assembly-computed accesses only."""
    out: dict[str, dict[str, str]] = {}
    for row in ((slot_map or {}).get("contracts") or []):
        if not isinstance(row, dict):
            continue
        seen: dict[str, str] = {}
        for access in (row.get("accesses") or []):
            if not isinstance(access, dict):
                continue
            owner = str(access.get("owner") or "")
            slot = access.get("slot")
            if owner.startswith("assembly ") and slot is not None:
                seen[str(slot)] = owner
        if seen:
            out[str(row.get("contract") or "")] = seen
    return out


def diff_slot_maps(base_map: dict | None, head_map: dict | None) -> list[str]:
    """Assembly-computed slots that appear, vanish or change owner across an upgrade.

    The declared-layout diff cannot see any of this: solc's ``storageLayout``
    describes the variables it assigned, and an ``sstore`` to a computed slot is
    not one of them. A proxy whose assembly slot moved therefore read as a clean
    upgrade — the drift #3312 is built to catch, in the one place it could not
    look. (#3352)

    Compared per contract and per slot, so a contract that merely gained an
    unrelated assembly write is not reported as having moved an existing one.
    """
    base = _assembly_slots(base_map)
    head = _assembly_slots(head_map)
    out: list[str] = []
    for contract in sorted(base.keys() | head.keys()):
        before, after = base.get(contract, {}), head.get(contract, {})
        prefix = f"{contract}: " if contract else ""
        for slot in sorted(before.keys() - after.keys()):
            out.append(
                f"{prefix}assembly slot {slot} ({before[slot]}) is no longer "
                "written after the upgrade, so whatever it holds is now "
                "unreachable through this code")
        for slot in sorted(after.keys() - before.keys()):
            out.append(
                f"{prefix}assembly slot {slot} ({after[slot]}) is written only "
                "after the upgrade, landing on storage the previous version may "
                "already have used")
    return out


# ── Shell ────────────────────────────────────────────────────────────────────


def run_storage_slot_map(
    repo: Path,
    scope: dict | None = None,
    visualizations: dict | None = None,
    *,
    output_dir: Path | None = None,
):
    """Build the symbolic slot map for *repo* and fold it into the p1 artefact.

    The map rides in ``visualizations.json`` beside the rendered storage maps
    rather than in an artefact of its own: it is the same fact — where this
    contract's state lives — recorded symbolically instead of as an SVG, and
    ``storage_layout_viz`` goes vacuous on exactly the contracts this covers.
    """
    from audit_core.models import Visualizations
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        _preserve_existing,
    )

    sources = gather_sources(Path(repo), scope)
    slot_map = build_slot_map(sources)
    result = Visualizations(storageSlotMap=slot_map.to_dict())
    return _preserve_existing(
        result, visualizations, producer="storage_slot_map")
