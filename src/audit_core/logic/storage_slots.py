"""Storage-slot assignment and symbolic slot aliasing (#2097, #3352).

``storage_scan`` / ``storage_layout_diff`` compare proxy/implementation storage
layouts to catch collisions, but textual comparison misses that slot assignment
follows packing rules (value types pack into a 32-byte slot; a mapping / dynamic
array / struct takes a fresh slot). This computes the **actual slot assignment**
for the old and new layouts and reports where a slot holds a *different* variable
across the upgrade — a storage clobber — instead of comparing declaration text.
The slot-assignment relation is closed-form, so the computer here is exact.

Above that sits the **symbolic slot map** (#3352), and the framing is worth
stating because the obvious tool is the wrong one. "Memory-shape invariants"
suggests separation logic (``⋆``, frames, shape analysis), which exists for
*dynamic heap allocation and pointer aliasing* — malloc/free, structures whose
shape is unknown until runtime. EVM storage has none of that. It is a flat
``2²⁵⁶ → 2²⁵⁶`` word map with no allocation and no pointers, and for declared
Solidity the layout is computed at compile time: slot ``n`` for a value type,
``keccak256(key · base)`` for a mapping element, ``keccak256(base) + i`` for
array data. The disjointness that separation logic works to *prove* is handed
over by the compiler's layout plus keccak injectivity.

So the reduction: express "these two regions are disjoint" as **symbolic address
disequality under a stated keccak-injectivity assumption**, not as ``⋆``. Under
``keccak256(a) = keccak256(b) ⟺ a = b`` most cross-region aliasing collapses to
a syntactic comparison of bases and keys, which is decidable and cheap.

:data:`KECCAK_INJECTIVITY` is the discharge boundary, recorded on every result
the way the oracle-freshness and return-value assumptions are elsewhere. It is an
*assumption*, not a proof obligation: this module does not try to prove keccak
non-collision, it says out loud that it assumed it. And what the assumption
cannot reduce — a fully opaque assembly slot — is :data:`UNKNOWN`, a lead to
confirm rather than a silent finding, the same over-approximation discipline the
Houdini filter (#3093) follows.
"""

from __future__ import annotations

from dataclasses import dataclass

_SLOT_BYTES = 32
# Types that always start (and consume) a whole slot regardless of size.
_WHOLE_SLOT_PREFIXES = ("mapping", "struct", "bytes", "string")

#: The one assumption every disjointness verdict here rests on. Stated, never
#: discharged: proving keccak256 collision-free is not this module's job (or
#: anyone's), and a verdict that hides which assumption carries it is worth less
#: than one that names it. (#3352)
KECCAK_INJECTIVITY = (
    "assumes keccak256 is injective, so two hash-derived slots are equal only "
    "when their preimages are. This is a cryptographic assumption, not a proof: "
    "a collision would invalidate every disjointness verdict below")

#: The three-way answer to "can these two accesses touch the same word?".
ALIASES = "aliases"      # proven equal, or proven overlapping
DISJOINT = "disjoint"    # proven distinct under KECCAK_INJECTIVITY
UNKNOWN = "unknown"      # the expression is opaque — a lead, never a finding

#: Symbolic slot kinds.
CONSTANT = "constant"    # a declared value-type slot: literally slot n
MAPPING = "mapping"      # keccak256(key · base)
ARRAY = "array"          # keccak256(base) + index
NAMESPACE = "erc7201"    # keccak256(keccak256(id) - 1) & ~0xff
OPAQUE = "opaque"        # an assembly slot the parser could not reduce


@dataclass(frozen=True, slots=True)
class Var:
    """A state variable: name, type, and its packed size in bytes (1..32)."""

    name: str
    type: str
    size: int = 32


@dataclass(frozen=True, slots=True)
class SlotAssignment:
    name: str
    type: str
    slot: int
    offset: int
    #: How many consecutive words the variable occupies. One for anything that
    #: packs, ``ceil(size / 32)`` for a fixed array or a multi-word struct. The
    #: span is what makes "does this assembly slot land *inside* a declared
    #: variable" answerable: a `uint256[5]` at slot 3 owns 3..7, and an `sstore`
    #: to slot 5 is inside it even though no declaration names slot 5. (#3352)
    span: int = 1


@dataclass(frozen=True, slots=True)
class Collision:
    """A slot that holds a different variable across the upgrade (a clobber)."""

    slot: int
    offset: int
    old: str
    new: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "slot": self.slot, "offset": self.offset,
            "old": self.old, "new": self.new, "reason": self.reason,
        }


def _whole_slot(var: Var) -> bool:
    t = var.type.strip()
    return t.endswith("[]") or t.startswith(_WHOLE_SLOT_PREFIXES) or var.size >= _SLOT_BYTES


def _span(var: Var) -> int:
    """How many consecutive words *var* occupies once it takes a whole slot.

    A `uint256[5]` is 160 bytes and owns five slots, not one. Advancing by a
    single slot put every following variable five slots too low, so the computed
    layout disagreed with solc's for any contract holding a fixed array — and an
    aliasing check reading that layout would clear an overlap that is real.
    (#3352)
    """
    return max(1, -(-max(var.size, 1) // _SLOT_BYTES))


def compute_slots(layout: list[Var]) -> list[SlotAssignment]:
    """Assign each variable its (slot, offset, span) per Solidity packing rules."""
    out: list[SlotAssignment] = []
    slot = 0
    offset = 0
    for var in layout:
        if _whole_slot(var):
            if offset != 0:
                slot += 1
                offset = 0
            words = _span(var)
            out.append(SlotAssignment(var.name, var.type, slot, 0, words))
            slot += words
            offset = 0
            continue
        if offset + var.size > _SLOT_BYTES:
            slot += 1
            offset = 0
        out.append(SlotAssignment(var.name, var.type, slot, offset))
        offset += var.size
        if offset == _SLOT_BYTES:
            slot += 1
            offset = 0
    return out


def check_upgrade(old: list[Var], new: list[Var]) -> list[Collision]:
    """Report every (slot, offset) whose variable name/type changed old→new.

    A changed *name* at a live slot means the new implementation reads/writes a
    different variable at storage another value already occupies — the upgrade
    clobber ``storage_layout_diff`` must catch.
    """
    old_map = {(a.slot, a.offset): a for a in compute_slots(old)}
    new_map = {(a.slot, a.offset): a for a in compute_slots(new)}
    collisions: list[Collision] = []
    for key in sorted(old_map.keys() & new_map.keys()):
        o, n = old_map[key], new_map[key]
        if o.name != n.name or o.type != n.type:
            reason = (
                "renamed variable at a live slot" if o.name != n.name
                else "type changed at a live slot"
            )
            collisions.append(Collision(key[0], key[1], f"{o.type} {o.name}",
                                        f"{n.type} {n.name}", reason))
    return collisions


def is_upgrade_safe(old: list[Var], new: list[Var]) -> bool:
    """Whether the new layout preserves every existing variable's slot (append-only)."""
    return not check_upgrade(old, new)


# ── The symbolic slot map (#3352) ────────────────────────────────────────────

#: Above this, a slot cannot be a *declared sequential* one — solc counts up from
#: zero and no real contract declares 2**32 variables. A hash-derived address
#: landing below it is a keccak coincidence of probability ~2**-224, which is the
#: same argument `detect_erc7201_collisions` (#3175) uses to refuse to model that
#: branch at all. It is the range half of the keccak assumption, distinct from
#: injectivity and worth naming separately.
_SEQUENTIAL_CEILING = 1 << 32

_RANGE_REASON = (
    "a hash-derived slot cannot reach the low sequential range: landing there "
    "needs a keccak coincidence of probability about 2**-224")


@dataclass(frozen=True, slots=True)
class SlotExpr:
    """One storage access as a symbolic address, plus the region it owns.

    This is the whole representation the aliasing check needs — there is no
    heap, no points-to graph and no shape. ``kind`` says how the address is
    built, ``base``/``key`` carry the syntactic parts under the hash, ``value``
    is the concrete slot when the expression reduces to one, and ``span`` is how
    many consecutive words the access covers.

    An :data:`OPAQUE` expression is one the parser could not reduce — a computed
    assembly slot. It keeps its source text and answers :data:`UNKNOWN` to every
    aliasing question, which is a lead to confirm rather than a finding to file.
    """

    kind: str
    owner: str = ""          # the declared variable / namespace this access is for
    base: str = ""           # the base slot expression under the hash
    key: str = ""            # mapping key / array index expression
    value: int | None = None
    span: int = 1
    #: Byte offset within the slot, for a packed variable. `compute_slots`
    #: computed it and the caller consumed two of the three fields, so
    #: everything downstream — the artifact, the aliasing check, any
    #: upgrade-safety consumer — saw slot granularity only. On a beacon-proxy
    #: target "which variables share slot 0 with the initialization flag" is THE
    #: upgrade-safety question, and it could not be asked. (#3559)
    offset: int = 0
    text: str = ""           # the source expression, for an opaque slot
    file: str = ""
    line: int = 0

    @property
    def is_hashed(self) -> bool:
        return self.kind in (MAPPING, ARRAY, NAMESPACE)

    @property
    def region(self) -> tuple[int, int] | None:
        """``[start, end)`` in words, or None when the address is not concrete."""
        if self.value is None:
            return None
        return (self.value, self.value + max(1, self.span))

    def render(self) -> str:
        """The address as an auditor would write it."""
        if self.kind == CONSTANT:
            return f"slot {self.value}" if self.value is not None else "slot ?"
        if self.kind == MAPPING:
            return f"keccak256({self.key} . {self.base})"
        if self.kind == ARRAY:
            return f"keccak256({self.base}) + {self.key or 'i'}"
        if self.kind == NAMESPACE:
            base = f"0x{self.value:064x}" if self.value is not None else "?"
            return f"keccak256(keccak256({self.base}) - 1) & ~0xff = {base}"
        return self.text or "<opaque>"

    def to_dict(self) -> dict:
        out = {
            "kind": self.kind,
            "owner": self.owner,
            "address": self.render(),
            "file": self.file,
            "line": self.line,
            "span": self.span,
        }
        if self.value is not None:
            out["slot"] = f"0x{self.value:x}" if self.is_hashed else str(self.value)
        if self.kind == CONSTANT:
            # Always emitted, including 0: an absent key reads as "unpacked",
            # which is the claim this field exists to stop being implicit.
            out["offset"] = self.offset
        if self.base:
            out["base"] = self.base
        if self.key:
            out["key"] = self.key
        if self.kind == OPAQUE:
            out["text"] = self.text
            out["resolution"] = UNKNOWN
        return out


# The factories take `file` / `line` as explicit keywords rather than `**kwargs`:
# a `**where` dict of mixed str/int values types as `dict[str, object]`, which
# mypy then refuses to splat into a `str` parameter — and the looseness bought
# nothing, since every call site knows both values.
def constant_slot(owner: str, slot: int, *, span: int = 1, offset: int = 0,
                  file: str = "", line: int = 0) -> SlotExpr:
    return SlotExpr(CONSTANT, owner=owner, value=slot, span=span,
                    offset=offset, file=file, line=line)


def mapping_slot(owner: str, base: str, key: str, *, file: str = "",
                 line: int = 0) -> SlotExpr:
    return SlotExpr(MAPPING, owner=owner, base=base, key=key, file=file, line=line)


def array_slot(owner: str, base: str, index: str = "i", *, file: str = "",
               line: int = 0) -> SlotExpr:
    return SlotExpr(ARRAY, owner=owner, base=base, key=index, file=file, line=line)


def namespace_slot(owner: str, namespace_id: str, slot: int, *, span: int = 1,
                   file: str = "", line: int = 0) -> SlotExpr:
    return SlotExpr(NAMESPACE, owner=owner, base=namespace_id, value=slot,
                    span=span, file=file, line=line)


def opaque_slot(owner: str, text: str, *, file: str = "",
                line: int = 0) -> SlotExpr:
    return SlotExpr(OPAQUE, owner=owner, text=" ".join(str(text).split()),
                    file=file, line=line)


@dataclass(frozen=True, slots=True)
class AliasVerdict:
    """Whether two accesses can touch the same word, and on what grounds."""

    verdict: str            # aliases | disjoint | unknown
    reason: str
    left: SlotExpr | None = None
    right: SlotExpr | None = None
    #: Every assumption the verdict rests on. Never empty for a `disjoint`:
    #: disjointness here is always modulo keccak, and a verdict that did not say
    #: so would read as a proof it is not.
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "left": self.left.to_dict() if self.left else {},
            "right": self.right.to_dict() if self.right else {},
            "assumptions": list(self.assumptions),
        }


def _overlap(a: SlotExpr, b: SlotExpr) -> bool:
    ra, rb = a.region, b.region
    if ra is None or rb is None:
        return False
    return ra[0] < rb[1] and rb[0] < ra[1]


def may_alias(a: SlotExpr, b: SlotExpr) -> AliasVerdict:
    """Can *a* and *b* touch the same storage word?

    The three-way answer replaces separation logic's ``⋆`` with symbolic address
    (dis)equality:

    * two concrete addresses are compared as **word ranges**, so an assembly
      ``sstore`` to slot 5 lands inside a `uint256[5]` that starts at slot 3;
    * two hash-derived addresses are equal only when their preimages are, which
      is :data:`KECCAK_INJECTIVITY` and reduces the question to a syntactic
      comparison of base and key;
    * a hash-derived address against a low sequential one is disjoint by the
      *range* half of the same assumption, stated separately because it is a
      different argument;
    * anything involving an :data:`OPAQUE` address is :data:`UNKNOWN` — the
      analysis could not reduce it, which is not evidence either way.
    """
    if a.kind == OPAQUE or b.kind == OPAQUE:
        opaque = a if a.kind == OPAQUE else b
        return AliasVerdict(
            UNKNOWN,
            f"the slot expression {opaque.render()} did not reduce to a symbolic "
            "address, so neither aliasing nor disjointness is established. Confirm "
            "it by hand", a, b)
    if a.is_hashed and b.is_hashed:
        return _hashed_pair(a, b)
    if a.is_hashed != b.is_hashed:
        return _hashed_against_sequential(a, b)
    # Both concrete and sequential: exact word arithmetic, no assumption needed.
    if _overlap(a, b):
        return AliasVerdict(
            ALIASES,
            f"{a.render()} and {b.render()} cover the same word: "
            f"{a.owner or 'an access'} owns {_span_text(a)} and "
            f"{b.owner or 'the other'} owns {_span_text(b)}", a, b)
    return AliasVerdict(
        DISJOINT, "the two declared regions do not share a word", a, b)


def _span_text(e: SlotExpr) -> str:
    region = e.region
    if region is None:
        return "an unresolved region"
    lo, hi = region
    return f"slot {lo}" if hi - lo == 1 else f"slots {lo}..{hi - 1}"


def _hashed_pair(a: SlotExpr, b: SlotExpr) -> AliasVerdict:
    """Two hash-derived addresses, decided by their preimages."""
    if a.kind == NAMESPACE and b.kind == NAMESPACE:
        # Both bases are computed, so compare the concrete values *and* the
        # spans: two namespaces are disjoint only if their structs do not run
        # into each other.
        if _overlap(a, b):
            if a.base == b.base:
                how = f"namespace '{a.base}' is declared twice"
            elif a.value == b.value:
                how = (f"namespaces '{a.base}' and '{b.base}' derive the same "
                       "base slot")
            else:
                # Distinct bases, but one struct is long enough to run into the
                # next namespace. Saying "same base slot" here would send the
                # reader looking for a hash collision that is not there.
                how = (f"the struct at namespace '{a.base}' spans "
                       f"{_span_text(a)} and reaches into '{b.base}' at "
                       f"{_span_text(b)}")
            return AliasVerdict(
                ALIASES,
                f"{how}, so {a.owner or 'one struct'} and "
                f"{b.owner or 'the other'} share storage",
                a, b, (KECCAK_INJECTIVITY,))
        return AliasVerdict(
            DISJOINT, f"namespaces '{a.base}' and '{b.base}' derive distinct "
            "base slots and their structs do not overlap", a, b,
            (KECCAK_INJECTIVITY,))
    if a.base == b.base and a.kind == b.kind:
        return AliasVerdict(
            ALIASES,
            f"both accesses derive from base {a.base}, so they are the same "
            f"{'mapping' if a.kind == MAPPING else 'array'} rather than two "
            "regions that collide", a, b, (KECCAK_INJECTIVITY,))
    return AliasVerdict(
        DISJOINT,
        f"the preimages differ ({a.render()} against {b.render()}), so the "
        "derived slots differ", a, b, (KECCAK_INJECTIVITY,))


def _hashed_against_sequential(a: SlotExpr, b: SlotExpr) -> AliasVerdict:
    """A hash-derived address against a declared sequential one."""
    hashed, plain = (a, b) if a.is_hashed else (b, a)
    region = plain.region
    if region is not None and region[0] >= _SEQUENTIAL_CEILING:
        # Not a declared slot at all — an assembly constant up in hash space.
        # Compare it against the hashed address directly when both are concrete.
        if hashed.value is not None:
            if _overlap(hashed, plain):
                owner = hashed.owner or "a hash-derived region"
                return AliasVerdict(
                    ALIASES,
                    f"{plain.render()} lands inside {owner} at "
                    f"{hashed.render()}", a, b, (KECCAK_INJECTIVITY,))
            return AliasVerdict(
                DISJOINT, "the two concrete addresses do not share a word", a, b,
                (KECCAK_INJECTIVITY,))
        return AliasVerdict(
            UNKNOWN,
            f"{plain.render()} is in hash space but {hashed.render()} did not "
            "reduce to a concrete address, so the two cannot be compared", a, b)
    return AliasVerdict(
        DISJOINT, _RANGE_REASON, a, b, (KECCAK_INJECTIVITY, _RANGE_REASON))
