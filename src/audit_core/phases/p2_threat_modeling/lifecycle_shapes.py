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
_BOOL_DECL = re.compile(
    r"\bbool\s+((?:\w+\s+)*?)(\w+)\s*[;=]"
    r"|\bmapping\s*\([^)]*=>\s*bool\s*\)\s*((?:\w+\s+)*?)(\w+)\s*;",
)
#: A field guarded as `> 0` / `!= 0` — the sentinel test. The qualifier is its
#: own group: `txData.preparedBlockNumber` reads a struct field through a
#: variable and is a real lifecycle (#3309); a bare `amount` may be a function
#: parameter, and a require on an argument is input validation (#3411).
_SENTINEL_GUARD = re.compile(
    r"\brequire\s*\([^;]*?\b(\w+\s*\.\s*)?(\w+)\s*(?:>\s*0|!=\s*0)",
)
#: `modifier onlyOpen() { require(!closed); _; }` — a guard lives here as
#: readily as in a function body, and nothing used to read modifier bodies at
#: all, so a lifecycle gated by a modifier could not be detected. (#3411)
_MODIFIER_DECL = re.compile(r"\bmodifier\s+(\w+)\s*(?:\(([^)]*)\))?[^{;]*\{")
#: The same field being cleared — the completion write.
_SENTINEL_CLEAR = re.compile(r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*=\s*0\s*;")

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

    guards: dict[str, list[str]] = {}
    clears: dict[str, list[str]] = {}
    writes: dict[str, list[str]] = {}
    for fname, body in funcs:
        own_params = params.get(fname, set())
        for g in _SENTINEL_GUARD.finditer(body):
            qualifier, name = g.group(1), g.group(2)
            # An unqualified name that is this callable's own parameter is an
            # argument being validated, not a field with a lifecycle.
            if not qualifier and name in own_params:
                continue
            guards.setdefault(name, []).append(fname)
        for c in _SENTINEL_CLEAR.finditer(body):
            clears.setdefault(c.group(1), []).append(fname)
        for w in re.finditer(r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*=(?!=)", body):
            writes.setdefault(w.group(1), []).append(fname)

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
        cleared_in = clears.get(name, [])
        distinct_guards = list(dict.fromkeys(guarded_in))
        zeroed_in = [
            f for f, body in funcs
            if re.search(rf"\b{re.escape(name)}\b", body)
            and re.search(r"[(,]\s*0\s*[),]", body)
        ]
        if not cleared_in and len(distinct_guards) < 2:
            continue
        seen.add(name)
        completing = tuple(dict.fromkeys([*cleared_in, *zeroed_in])) or tuple(
            distinct_guards,
        )
        out.append(LifecycleShape(
            contract=contract, shape="sentinel-field", stateVariable=name,
            file=rel_path,
            entryGuards=tuple(distinct_guards),
            completingWrites=completing,
            states=("active (non-zero)", "completed (zero)"),
            note=(
                f"`{name}` gates entry via a non-zero require"
                + (f" and is explicitly set to 0 in {', '.join(cleared_in[:3])}"
                   if cleared_in else
                   f" in {len(distinct_guards)} functions, the shape of one entry "
                   f"gate shared by several completing paths")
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
        written_in = writes.get(name, [])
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
