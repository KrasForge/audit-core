"""Phase 2 — lifecycles that are not spelled with a Solidity ``enum``. (#3309)

Two producers reported nothing on a contract with an obvious three-state
lifecycle::

    state-machine-analysis.json : "Extracted 0 machines"  (totalEnumsFound: 2)
    lifecycle-review.json       : "no lifecycle states in the attack surface"

Connext's ``TransactionManager`` has a textbook one — **prepared → fulfilled |
cancelled** — encoded in a **struct field plus a sentinel value** rather than an
``enum``:

* ``prepare()`` writes ``variantTransactionData[digest] = hash(amount, expiry,
  preparedBlockNumber)``;
* ``fulfill()``/``cancel()`` rewrite it with ``preparedBlockNumber = 0`` as the
  completion sentinel;
* both entry points guard on ``require(txData.preparedBlockNumber > 0)``.

Both producers only recognised the enum spelling, so the entire lifecycle bug
class went unexamined — on a target where the deliberate non-zeroing of that
mapping is load-bearing: it is what makes an invariant digest single-use, and
what makes a digest permanently burnable by a front-runner.

Three non-enum shapes are recognised here. The signal in each case is a state
variable that **(a) gates entry via a require and (b) is written on the
completing paths** — a variable that is only read, or only written, is not a
lifecycle.

======================  =================================================
shape                   how the state is encoded
======================  =================================================
``sentinel-field``      a numeric field guarding entry (``> 0``) and set
                        to ``0`` on completion
``mapping-commitment``  a mapping whose presence/absence *is* the state:
                        written once, rewritten or cleared on completion
``boolean-flag``        a ``claimed`` / ``settled`` / ``executed`` pair
======================  =================================================

Enum-based machines are untouched: this runs alongside that extraction, never
instead of it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_FUNC_DECL = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")
_CONTRACT_DECL = re.compile(r"\bcontract\s+(\w+)")

#: `mapping(K => V) [vis] name;` — the commitment shape.
_MAPPING_DECL = re.compile(
    r"\bmapping\s*\(\s*[\w.]+\s*=>\s*([\w.]+)\s*\)\s*"
    r"(?:public|internal|private)?\s*(\w+)\s*;",
)
#: `bool [modifiers] claimed;` / `mapping(... => bool) settled;`
#:
#: The modifier run is `(?:\w+\s+)*?` rather than one optional visibility
#: keyword, because a real declaration carries several: `bool public override
#: auctionOngoing;` matched nothing, so the textbook boolean-flag lifecycle it
#: declares — the one gating every mint and burn on the target — was invisible
#: to the very shape that was searched for it. (#3411)
#: A `struct`/`enum`/`interface` body. Its members are declared outside every
#: FUNCTION body, so they survive `_outside_bodies` and read as storage. (#3571)
_BLOCK_BODY_RE = re.compile(
    r"\b(?:struct|enum)\s+\w+\s*\{[^}]*\}", re.DOTALL)

#: Any contract-scope state variable declaration, whatever its type. The
#: sentinel shape needs the NAME set, not the types, so this is deliberately
#: broad — over-including a declaration can only make the shape stricter, and a
#: missed one drops a real lifecycle.
_STORAGE_DECL = re.compile(
    r"(?:^|[;{}])\s*(?:mapping\s*\([^;]*?\)|[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)"
    r"\s+(?:(?:public|private|internal|constant|immutable|override)\s+)*"
    r"(\w+)\s*(?:=[^;]*)?;",
    re.MULTILINE)


def _declared_storage_names(storage_text: str) -> set[str]:
    """Contract-scope variable names. Pure. (#3571)"""
    return {m.group(1) for m in _STORAGE_DECL.finditer(storage_text)}


_BOOL_DECL = re.compile(
    r"\bbool\s+((?:\w+\s+)*?)(\w+)\s*[;=]"
    r"|\bmapping\s*\([^)]*=>\s*bool\s*\)\s*((?:\w+\s+)*?)(\w+)\s*;",
)
#: A field guarded against 0 — the sentinel test. The qualifier is its own
#: group: `txData.preparedBlockNumber` reads a struct field through a variable
#: and is a real lifecycle (#3309); a bare `amount` may be a function
#: parameter, and a require on an argument is input validation (#3411).
#:
#: **Both polarities.** This used to be `> 0 | != 0` only, so a sentinel encoded
#: the other way round — `0` means ENABLED, non-zero means retired — matched
#: nothing and was never even a candidate. On a staking target whose
#: `disabledEpoch` carries a comment saying exactly that ("if set to 0,
#: validator is enabled"), `state-machine-analysis.json` reported `machines: []`
#: and said "none found", which then vacated `design_model_check`: all 19
#: actions came out `guard: TRUE` with no effect and both `AG(EF exit)`
#: reachability properties went unasked. Changing only the comparison polarity
#: in the source made the shape fire. (#3639)
#:
#: The qualifier also accepts an INDEX expression. `validators[id].disabledEpoch`
#: is how a struct-member sentinel is read in practice, and `(\w+\s*\.\s*)?`
#: cannot match across the `]` — so such a read fell through as *unqualified*
#: and was then dropped for not being contract storage, which a struct member
#: is deliberately not (#3571). Two gates, one root cause.
_SENTINEL_GUARD = re.compile(
    r"\brequire\s*\([^;]*?\b(\w+\s*(?:\[[^\]]*\]\s*)*\.\s*)?(\w+)\s*"
    r"(>\s*0|!=\s*0|==\s*0)",
)

#: The `== 0` polarity: the gate says "must still be in the INITIAL state", so
#: zero is the live state and non-zero is the terminal one. Recorded per name so
#: `states` describes the lifecycle the code has rather than the inverse of it.
_INITIAL_IS_ZERO_OP = "=="
#: `modifier onlyOpen() { require(!closed); _; }` — a guard lives here as
#: readily as in a function body, and nothing used to read modifier bodies at
#: all, so a lifecycle gated by a modifier could not be detected. (#3411)
_MODIFIER_DECL = re.compile(r"\bmodifier\s+(\w+)\s*(?:\(([^)]*)\))?[^{;]*\{")
#: The same field being cleared — the completion write.
_SENTINEL_CLEAR = re.compile(r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*=\s*0\s*;")

#: `delete name[k];` — a clear that is not an assignment. The write scan looks
#: for `=`, and `delete` carries no `=`, so the single most idiomatic way to
#: retire a mapping entry was invisible to the shape whose whole subject is
#: "written on entry, cleared on completion". (#3697)
_DELETE_STMT = re.compile(r"\bdelete\s+(\w+)\s*(?:\[[^\]]*\]\s*)*(?:\.\s*\w+\s*)?;")
#: `AuctionInformation storage auctionInformation_ = auctionInformation[account];`
#: — a STORAGE ALIAS. A mapped struct is mutated through one of these in
#: practice rather than by repeating the subscript, and `auctionInformation_.f =
#: v` records a write of the LOCAL, never of the mapping it points into. (#3697)
_STORAGE_ALIAS_DECL = re.compile(
    r"\b\w+\s+storage\s+(\w+)\s*=\s*(?:\w+\s*\.\s*)*(\w+)\s*"
    r"(?:\[[^\]]*\]\s*)*;",
)
#: A write THROUGH such an alias: a member or element assignment, a compound
#: assignment, or a delete. The aliasing declaration itself is deliberately not
#: one — binding a pointer changes no state.
_ALIAS_WRITE_TMPL = (
    r"\b{a}\s*(?:\.\s*\w+|\[[^\]]*\])\s*(?:=(?!=)|[-+*/|&^]=)"
    r"|\bdelete\s+{a}\b"
)

#: Names that read like a lifecycle flag. Used only to *rank*, never to select —
#: selection is structural (guarded on entry, written on completion).
_LIFECYCLE_WORDS = (
    "claimed", "settled", "executed", "fulfilled", "cancelled", "canceled",
    "finalized", "finalised", "redeemed", "withdrawn", "processed", "consumed",
    "prepared", "active", "closed", "completed",
)


@dataclass(frozen=True, slots=True)
class LifecycleShape:
    """A lifecycle encoded without an enum, with the evidence that found it."""

    contract: str = ""
    shape: str = ""              # sentinel-field | mapping-commitment | boolean-flag
    stateVariable: str = ""
    file: str = ""
    entryGuards: tuple[str, ...] = ()      # functions that require the state
    completingWrites: tuple[str, ...] = () # functions that write the terminal value
    states: tuple[str, ...] = ()
    note: str = ""
    #: function name -> the access modifier its header carries, and its declared
    #: state mutability. Every promoted transition carried an EMPTY
    #: `modifierGuard` and an empty `mutability`, so the A4 "no access control
    #: detected" claim was made from a field that is always empty — and four
    #: `external onlyGov` functions (`listAdapter`, `delistAdapter`,
    #: `addMinter`, `removeMinter`) were reported as unguarded at severity high.
    #: An empty field is unknown, not absent. (#3571)
    functionGuards: tuple[tuple[str, str], ...] = ()
    functionMutability: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "shape": self.shape,
            "stateVariable": self.stateVariable,
            "file": self.file,
            "entryGuards": list(self.entryGuards),
            "completingWrites": list(self.completingWrites),
            "states": list(self.states),
            "note": self.note,
            "functionGuards": dict(self.functionGuards),
            "functionMutability": dict(self.functionMutability),
        }


def _blank_comments(text: str) -> str:
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def _brace_block(text: str, start: int) -> str:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1: i]
    return text[start + 1:]


@dataclass  # mutable builder: per-file accumulation in `find_lifecycle_shapes`
class _Bodies:
    rows: list[tuple[str, str]] = field(default_factory=list)


def _callables(src: str) -> list[tuple[re.Match[str], str, str]]:
    """``(decl match, name, body)`` for every function and modifier in *src*."""
    rows = [(m, m.group(1), _brace_block(src, m.end() - 1))
            for m in _FUNC_DECL.finditer(src)]
    rows += [(m, m.group(1), _brace_block(src, m.end() - 1))
             for m in _MODIFIER_DECL.finditer(src)]
    return sorted(rows, key=lambda r: r[0].start())


#: An access modifier in a function header: `onlyX`, or a known guard name.
_HEADER_GUARD_RE = re.compile(
    r"\b(only[A-Z]\w*|onlyRole\s*\([^)]*\)|auth|requiresAuth|restricted"
    r"|initializer|reinitializer|nonReentrant|whenNotPaused)\b")
_HEADER_MUTABILITY_RE = re.compile(r"\b(view|pure|payable)\b")


def _headers(src: str) -> tuple[dict[str, str], dict[str, str]]:
    """``(name -> access modifier, name -> mutability)`` from the headers. (#3571)"""
    guards: dict[str, str] = {}
    mutability: dict[str, str] = {}
    for m, name, _body in _callables(src):
        # From the closing paren of the parameter list to the body brace.
        header = src[m.start():m.end()]
        g = _HEADER_GUARD_RE.search(header)
        if g and name not in guards:
            guards[name] = g.group(1)
        mu = _HEADER_MUTABILITY_RE.search(header)
        if mu and name not in mutability:
            mutability[name] = mu.group(1)
    return guards, mutability


def _functions(src: str) -> list[tuple[str, str]]:
    acc = _Bodies()
    for _, name, body in _callables(src):
        acc.rows.append((name, body))
    return acc.rows


def _params(src: str) -> dict[str, set[str]]:
    """callable name -> the identifiers in its parameter list.

    A ``require(amount > 0)`` on an argument is input validation; a sentinel
    lifecycle needs a field whose value *persists between calls*. Without this,
    `sentinel-field` fired on `Basket.mintTo(uint256 amount)` and reported
    "active (non-zero) to completed (zero)" for a parameter, while the contract's
    three real boolean lifecycles went undetected. (#3411)
    """
    out: dict[str, set[str]] = {}
    for m, name, _ in _callables(src):
        names: set[str] = set()
        for part in (m.group(2) or "").split(","):
            words = part.split()
            if len(words) >= 2:
                names.add(words[-1])
        out.setdefault(name, set()).update(names)
    return out


def _outside_bodies(src: str) -> str:
    """*src* with every function and modifier body blanked.

    What survives is where storage lives. Scanning the whole source for a
    declaration counts locals and interface parameters as storage, which is the
    other half of the parameter confusion above.
    """
    keep: list[str] = []
    cursor = 0
    for m, _, body in _callables(src):
        start = m.end() - 1
        if start < cursor:            # a nested match inside a body already cut
            continue
        keep.append(src[cursor:start])
        cursor = start + len(body) + 2
    keep.append(src[cursor:])
    return "\n".join(keep)


def find_lifecycle_shapes(text: str, rel_path: str) -> list[LifecycleShape]:
    """Non-enum lifecycles in one source. Pure.

    The structural signal is deliberate: a variable that is *guarded on entry*
    and *written on a completing path* is a state machine whatever its type. A
    name heuristic alone would fire on every ``bool paused``.
    """
    src = _blank_comments(text)
    cm = _CONTRACT_DECL.search(src)
    contract = cm.group(1) if cm else ""
    funcs = _functions(src)
    params = _params(src)
    storage_text = _outside_bodies(src)
    # A `struct`/`enum` body sits outside every function body, so its members
    # survived `_outside_bodies` and read as storage. `Float.multiply(uint256 a,
    # float memory f)` guards `require(f.denominator != 0)` — a divide-by-zero
    # check on a MEMORY struct field — and the sentinel shape read it as a
    # lifecycle entry gate, emitting `internal pure` library functions as
    # unguarded state transitions at severity high. Ten of Mochi's 26 risks were
    # `Float.{multiply,divide,add,…}`; five more were `Rlp`'s `len`, a local.
    # (#3571)
    storage_text = _BLOCK_BODY_RE.sub(
        lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 1), storage_text)
    storage_names = _declared_storage_names(storage_text)
    hdr_guards, hdr_mutability = _headers(src)
    _hdr = {
        "functionGuards": tuple(sorted(hdr_guards.items())),
        "functionMutability": tuple(sorted(hdr_mutability.items())),
    }

    guards: dict[str, list[str]] = {}
    clears: dict[str, list[str]] = {}
    writes: dict[str, list[str]] = {}
    #: Writes that carry no `=` on the state variable's own name: a `delete
    #: name[k]`, or an assignment through a `T storage` alias bound to it. Kept
    #: apart from `writes` so only the mapping-commitment shape reads them —
    #: `delete` zeroes a field, and feeding it to the sentinel shape's
    #: "set to a NON-zero value" test would say the opposite of what it means.
    #: (#3697)
    indirect_writes: dict[str, list[str]] = {}
    qualified: set[str] = set()
    #: Names whose gate is `== 0`, i.e. zero is the LIVE state. (#3639)
    zero_is_initial: dict[str, list[str]] = {}
    for fname, body in funcs:
        # A `view`/`pure` callable writes nothing, so it cannot hold a
        # transition — and `require(f.denominator != 0)` inside `Float.multiply`
        # (`internal pure`) is a divide-by-zero check, not a lifecycle entry
        # gate. Ten of Mochi's 26 high-severity risks were `Float.*` and five
        # more were `Rlp.*`, all `internal pure` library functions with no
        # storage access at all. #3509 asked for this check and it landed on the
        # enum path; the sentinel path never got it. (#3571, #3509)
        if hdr_mutability.get(fname) in ("view", "pure"):
            continue
        own_params = params.get(fname, set())
        for g in _SENTINEL_GUARD.finditer(body):
            qualifier, name, op = g.group(1), g.group(2), g.group(3)
            if qualifier:
                qualified.add(name)
            # An unqualified name that is this callable's own parameter is an
            # argument being validated, not a field with a lifecycle.
            if not qualifier and name in own_params:
                continue
            guards.setdefault(name, []).append(fname)
            if op.startswith(_INITIAL_IS_ZERO_OP):
                zero_is_initial.setdefault(name, []).append(fname)
        for c in _SENTINEL_CLEAR.finditer(body):
            clears.setdefault(c.group(1), []).append(fname)
        for w in re.finditer(r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*=(?!=)", body):
            writes.setdefault(w.group(1), []).append(fname)
        # The two write forms that name the variable without assigning to it.
        # Arcadia's Dutch auction is written entirely through them — every
        # `auctionInformation_.inAuction = true` is an assignment to a LOCAL and
        # the retirement is a `delete auctionInformation[account]` — so the
        # mapping had zero recorded writes and its lifecycle, the protocol's
        # most important one, was dropped for being read-only. (#3697)
        for d in _DELETE_STMT.finditer(body):
            indirect_writes.setdefault(d.group(1), []).append(fname)
        for a in _STORAGE_ALIAS_DECL.finditer(body):
            alias, backing = a.group(1), a.group(2)
            if re.search(_ALIAS_WRITE_TMPL.format(a=re.escape(alias)), body):
                indirect_writes.setdefault(backing, []).append(fname)

    mappings = {m.group(2): m.group(1) for m in _MAPPING_DECL.finditer(src)}
    # Declarations are read from outside function bodies: a local `bool ok = …`
    # and an interface's `function f(bool flag);` parameter are not storage, and
    # a lifecycle flag has to persist between calls to be one. (#3411)
    bools = {
        (m.group(2) or m.group(4))
        for m in _BOOL_DECL.finditer(storage_text)
        if (m.group(2) or m.group(4))
    }

    out: list[LifecycleShape] = []
    seen: set[str] = set()

    # 1. sentinel-field — guarded `> 0` on entry, reset to 0 on completion.
    #
    # The completion write is NOT always an assignment. Connext's `fulfill`/
    # `cancel` retire the state by recomputing the commitment with a literal 0
    # for `preparedBlockNumber` — `hashVariantTransactionData(amount, expiry, 0)`
    # — so requiring `name = 0` misses the very case this exists for. Two
    # independent signals, either of which completes the shape:
    #
    #   * an explicit clear (`name = 0`), or
    #   * the same sentinel guarded in **two or more** functions, which is what a
    #     single entry gate shared by several completing paths looks like.
    #
    # The second is structural rather than lexical, and selective enough that a
    # lone `require(amount > 0)` input check does not qualify.
    for name, guarded_in in sorted(guards.items()):
        if name in seen:
            continue
        # A sentinel read through no qualifier has to be CONTRACT STORAGE. A
        # qualified read (`txData.preparedBlockNumber`) is a real lifecycle even
        # though the struct is calldata — that is the Connext case #3309 exists
        # for — so the gate applies only to the bare form, where a local or a
        # struct member would otherwise pass. (#3571, #3309)
        if name not in storage_names and name not in qualified:
            continue
        cleared_in = clears.get(name, [])
        distinct_guards = list(dict.fromkeys(guarded_in))
        zeroed_in = [
            f for f, body in funcs
            if re.search(rf"\b{re.escape(name)}\b", body)
            and re.search(r"[(,]\s*0\s*[),]", body)
        ]
        # Which way round is this sentinel? A `== 0` gate says "must still be
        # in the initial state", so ZERO is live and the completion write sets
        # it to something. A `> 0` / `!= 0` gate says the opposite. Reporting
        # the wrong one inverts the state machine every consumer then reasons
        # about, so the polarity is read off the guards rather than assumed.
        # A field guarded both ways (`== 0` to enter, `!= 0` to act on the
        # retired state) is the zero-is-initial shape: the `== 0` gate is the
        # one that admits the transition. (#3639)
        zero_initial = bool(zero_is_initial.get(name))
        if zero_initial:
            # The completion write sets it to a NON-zero value, so a clear is
            # not the signal — any write is.
            set_in = [f for f in writes.get(name, []) if f not in cleared_in]
            completing_src = list(dict.fromkeys(set_in))
            if not completing_src and len(distinct_guards) < 2:
                continue
            states = ("initial (zero)", "retired (non-zero)")
            gate_desc = "a zero-valued require"
            completion_desc = (
                f" and is set to a non-zero value in "
                f"{', '.join(completing_src[:3])}"
                if completing_src else
                f" in {len(distinct_guards)} functions, the shape of one entry "
                f"gate shared by several completing paths"
            )
        else:
            completing_src = list(dict.fromkeys([*cleared_in, *zeroed_in]))
            if not cleared_in and len(distinct_guards) < 2:
                continue
            states = ("active (non-zero)", "completed (zero)")
            gate_desc = "a non-zero require"
            completion_desc = (
                f" and is explicitly set to 0 in {', '.join(cleared_in[:3])}"
                if cleared_in else
                f" in {len(distinct_guards)} functions, the shape of one entry "
                f"gate shared by several completing paths"
            )
        seen.add(name)
        completing = tuple(completing_src) or tuple(distinct_guards)
        out.append(LifecycleShape(
            contract=contract, shape="sentinel-field", stateVariable=name,
            file=rel_path,
            entryGuards=tuple(distinct_guards),
            completingWrites=completing,
            states=states,
            **_hdr,
            note=(
                f"`{name}` gates entry via {gate_desc}"
                + completion_desc
                + ": a state machine encoded in a field and a sentinel, not an "
                  "enum"
            ),
        ))

    # 2. mapping-commitment — presence/absence of a written commitment is the
    #    state. Requires both a guard reading it and a completing rewrite.
    for name, leaf in sorted(mappings.items()):
        if name in seen or leaf in ("uint256", "uint", "int256"):
            continue
        guarded_in = guards.get(name, [])
        written_in = [*writes.get(name, []), *indirect_writes.get(name, [])]
        readers = [f for f, body in funcs if re.search(rf"\b{re.escape(name)}\s*\[", body)]
        if len(written_in) < 2 or not readers:
            continue
        seen.add(name)
        out.append(LifecycleShape(
            contract=contract, shape="mapping-commitment", stateVariable=name,
            file=rel_path,
            entryGuards=tuple(dict.fromkeys(guarded_in or readers)),
            completingWrites=tuple(dict.fromkeys(written_in)),
            states=("committed", "settled/cleared"),
            **_hdr,
            note=(
                f"`{name}` is written on entry and rewritten on the completing "
                f"paths. Its value IS the state. Whether the entry is single-use "
                f"depends on whether completion clears it"
            ),
        ))

    # 3. boolean-flag — a `claimed`/`settled`/`executed` guard-and-set pair.
    for name in sorted(bools):
        if name in seen:
            continue
        guarded_in = [
            f for f, body in funcs
            if re.search(rf"\brequire\s*\([^;]*!\s*(?:\w+\.)?{re.escape(name)}\b", body)
            or re.search(rf"\brequire\s*\([^;]*\b(?:\w+\.)?{re.escape(name)}\b", body)
        ]
        set_in = [
            f for f, body in funcs
            if re.search(rf"\b{re.escape(name)}\s*(?:\[[^\]]*\]\s*)*=\s*true\b", body)
        ]
        if not (guarded_in and set_in):
            continue
        seen.add(name)
        ranked = any(w in name.lower() for w in _LIFECYCLE_WORDS)
        out.append(LifecycleShape(
            contract=contract, shape="boolean-flag", stateVariable=name,
            file=rel_path,
            entryGuards=tuple(dict.fromkeys(guarded_in)),
            completingWrites=tuple(dict.fromkeys(set_in)),
            states=("false (open)", "true (done)"),
            **_hdr,
            note=(
                f"`{name}` gates entry and is set true on completion: a two-state "
                f"lifecycle" + (" whose name reads as one" if ranked else "")
            ),
        ))

    # 4. boolean-set — two or more flags in one contract are one machine over
    #    their product, not N independent two-state ones. The interesting
    #    properties live in the combination: `auctionOngoing` plus `hasBonded`
    #    has four states, and the bug (a bonded auction the publisher cannot
    #    abort out of) is only visible in the product space. Emitted alongside
    #    the individual flags, never instead of them. (#3411)
    flags = [s for s in out if s.shape == "boolean-flag"]
    if len(flags) >= 2:
        names = [s.stateVariable for s in flags]
        entry = tuple(dict.fromkeys(
            g for s in flags for g in s.entryGuards))
        completing = tuple(dict.fromkeys(
            w for s in flags for w in s.completingWrites))
        out.append(LifecycleShape(
            contract=contract, shape="boolean-set",
            stateVariable=" + ".join(names),
            file=rel_path,
            entryGuards=entry,
            completingWrites=completing,
            states=tuple(
                " & ".join(
                    (n if (i >> k) & 1 else f"!{n}")
                    for k, n in enumerate(names)
                )
                for i in range(2 ** min(len(names), 3))
            ),
            **_hdr,
            note=(
                f"{len(names)} boolean flags in one contract "
                f"({', '.join(names)}) form a single machine over their "
                f"product. Check every combination is reachable and every "
                f"combination can be left: an unreachable exit from a product "
                f"state is a permanent lock that neither flag shows on its own"
            ),
        ))
    return out


def lifecycle_report(shapes: list[LifecycleShape], *, enums_found: int) -> dict:
    """The non-enum half of the lifecycle answer, with the shapes searched.

    An absent lifecycle is reported as "none detected" **with the shapes
    searched**, never as a bare ``0``: the reader has to be able to tell "this
    contract has no lifecycle" from "we only knew how to look for enums", which
    is precisely the confusion that hid Connext's. (#3309)
    """
    by_shape: dict[str, int] = {}
    for s in shapes:
        by_shape[s.shape] = by_shape.get(s.shape, 0) + 1
    searched = ["enum", "sentinel-field", "mapping-commitment", "boolean-flag",
                "boolean-set"]
    return {
        "nonEnumLifecycles": [s.to_dict() for s in shapes],
        "shapesSearched": searched,
        "byShape": by_shape,
        "summary": {
            "enumMachines": enums_found,
            "nonEnumMachines": len(shapes),
            "note": (
                f"no lifecycle detected in any of the {len(searched)} shapes "
                f"searched ({', '.join(searched)}): 'none found', not 'only "
                f"enums were considered'"
                if not shapes and not enums_found else
                f"{enums_found} enum-encoded and {len(shapes)} non-enum "
                f"lifecycle(s) detected across {len(searched)} shapes searched"
            ),
        },
    }
