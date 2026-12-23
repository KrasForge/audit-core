"""Phase 5B.6 — metamorphic relations. (#3303, #3358, #3359)

Beyond the weird-token differential (#3301), a second oracle needs no property to
be stated in advance: transform the *input sequence* in a way that should not
change the outcome, and assert it doesn't.

Four apply to essentially any value-moving protocol:

=========================  ==========================================  ===================================
relation                   statement                                   catches
=========================  ==========================================  ===================================
**split-equivalence**      one op of size N ≡ N ops of size 1           rounding that favours one path,
                                                                       fee math applied per-call,
                                                                       precision loss
**order-independence**     independent ops commute                     ordering-dependent accounting,
                                                                       stale accumulators
**replay-idempotence**     replaying a consumed op is a no-op          missing nonce/dedup, double-claim
**accrual-order**          accruing before an op ≡ accruing after it   an op that changes a balance or a
                                                                       total before the accrual it feeds
=========================  ==========================================  ===================================

Each is a **ground assertion over two runs**, so ``specir_lower`` already handles
it — the relation is a SpecIR term comparing two handler accessors, not
hand-written Solidity.

**Split-equivalence shipped first** (#3303), per that issue's own ordering:
clearest precondition (an amount parameter that flows to a ledger write), largest
uncovered consequence bucket (~11% of the generic-oracle-reachable bugs in the
Web3Bugs ground truth — value round-trip gain, covered by no shipped invariant
family), and its legitimate exceptions are themselves detectable. The other two
were *declared and not built*, which read as a design decision from the module
and as a gap from the outside; #3358 and #3359 close them.

**Every relation has legitimate exceptions**, and a relation that fires on
correct code is worse than no relation — the lesson of the two families withheld
during the structural-family work. So each family carries a **documented,
enforced structural precondition** plus explicit refusals:

* **split-equivalence** breaks legitimately wherever a **minimum** or a **tiered
  fee** exists, so both are detected and the relation is refused on those
  functions with the reason recorded.
* **order-independence** applies to two calls of the *same* function by *two
  distinct actors* into a ``msg.sender``-keyed ledger. That keying is the whole
  structural argument for independence: two callers touch disjoint slots, so
  nothing but shared protocol state can make the order matter. Refused on the
  ops that are *supposed* to depend on order — a price-moving swap, a rate/index
  update, a first-caller bootstrap branch, a capacity cap. The distinct-function
  form ("two unrelated config writes") is deliberately NOT attempted: proving two
  different bodies disjoint is not something this level of analysis can do, and
  an unsound disjointness claim is exactly the false positive the module refuses.
* **replay-idempotence** applies only where the source *itself* declares the op
  single-use, by writing a **consume-once marker**: a ``used[id]``-style boolean,
  a nonce bump, or a transition into a terminal lifecycle state. The marker is
  the intent; the bug is that replaying the op still moves the ledger, because
  the marker is written but never checked, or is checked on only one path.
  Refused on a marker that is really a **toggle**, on an **admin-gated** op
  (replaying it is a trusted-admin action, and a random-actor harness cannot even
  reach the first call), and on a site with **no readable per-account ledger**,
  where "replaying changed nothing" cannot be decided at all.

* **accrual-order** is the distinct-function form that needs no disjointness
  claim. An accrual that anyone may call and that takes no argument
  (``accrue()``, ``updatePool()``) only catches the books up with the clock, so
  it may run at any moment. Running it just before an op or just after it, at one
  timestamp, must leave every account the same. Where it does not, the op used
  books that were not caught up, and whoever sends the op picks the outcome.
  Refused on an accrual that is admin gated: there the operator picks the moment.

**Rounding makes order-independence directional.** Two orders of a dividing
credit path can legitimately differ by an ulp, so bitwise equality would fire on
correct code. Where the body divides, the relation asserts the value-extraction
bound instead — neither order may move more than one unit to any caller — and
records ``form: directional`` so a reader is not told a weaker check is an
exact one. Replay-idempotence stays **exact**: consumed-or-not is a boolean state
property, and all of its false-positive risk sits in the precondition.

Accrual-order is exact too: correct code accrues over the same span once in either
run, so there is no second rounding.

**Shipping status: opt-in, all of them.** The acceptance bar is a false-positive
rate measured across the 102-target corpus, and that measurement requires
*executing* the generated suite against each target — which the corpus cannot
support today (the Web3Bugs targets are Hardhat projects without a Foundry
harness).

What *has* been measured, for split-equivalence, is the precondition and the
exception detectors, over all 102 targets:

* **16 / 102 targets (16%)** have at least one function satisfying the
  precondition; 57 relations in total, median 0, max 11. Selective by design —
  compare ``fam-no-residual-allowance``, which fired on 73% of the corpus before
  it was narrowed, and would have shipped as a false-positive generator.
* **15 candidates were rejected**, every one for a **minimum on the amount** —
  precisely the documented legitimate exception, caught by the detector rather
  than shipped and explained away afterwards.
* The relation was validated on a controlled pair: it fires on a vault whose
  per-call fee truncates (splitting pays less fee) and stays silent on one with
  no scaling.

**Accrual-order selects nothing in the 16 contests of the release benchmark**; one
accrual is refused there as admin gated. Their accruals take a position id, or sit in
a base contract in another file, and one source file is what this module reads.

**No corpus number exists for order-independence or replay-idempotence.** Each
ships with a controlled pair encoded in ``tests/test_metamorphic.py`` — a vault
whose rebate is measured against a total the *other* deposit moves, against one
where two deposits commute; a claim whose consume-once marker is written and
never checked, against one guarded by a ``require`` — and those tests need
Foundry, so they skip wherever ``forge`` is absent. A controlled pair is *not*
an applicability rate and *not* a false-positive rate. Saying so is the point:
``ENABLED_BY_DEFAULT`` is empty, the report names which number
each family has and has not, and :func:`applicability_report` refuses to let one
be read as the other.
"""

from __future__ import annotations

import json
import re
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import reduce
from pathlib import Path

from audit_core.artifact_io import atomic_write_text, write_text
from audit_core.phases.p5_dynamic_analysis.codegen import encode_call as _encode_call
from audit_core.phases.p5_dynamic_analysis.codegen import splice as _splice
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME,
    needs_shim,
    shim_source,
)
from audit_core.runner import (
    audit_core_test_dir,
    audit_core_test_rel,
    log,
    run,
    which,
)
from audit_core.specir import Term, add, eq, get, land, le, lit, pretty
from audit_core.specir_lower import lower

PHASE = "5B.6"

#: Retired: the harness path follows foundry.toml's `test` key now. (#3313)
_SUITE_NAME = "Metamorphic.t.sol"

#: Marker the generated assertion carries, so a violation survives any change in
#: Foundry's failure formatting.
VIOLATION_TAG = "AUDITCORE-METAMORPHIC"


def _log(msg: str) -> None:
    log(PHASE, msg)

#: Relations were shipped one at a time, each gated on its own precondition work.
#: All are now instantiated (#3303 split, #3358 order, #3359 replay); the
#: gate that remains is the same for every one of them, and it is
#: ``ENABLED_BY_DEFAULT``, not this tuple.
RELATIONS = (
    "split-equivalence", "order-independence", "replay-idempotence", "accrual-order")
IMPLEMENTED = RELATIONS

#: Off by default until the corpus false-positive rate is measured by execution.
#: "Implemented" and "trusted enough to assert unasked" are different claims, and
#: collapsing them is how a relation that fires on correct code ships.
ENABLED_BY_DEFAULT: frozenset[str] = frozenset()

_SPLIT_PARTS = 4

#: The rounding slack order-independence allows before it calls a difference a
#: finding. One unit: a truncating credit path can legitimately shift a single
#: wei between two orderings, and asserting bitwise equality there would fire on
#: correct code. Anything larger is accounting that depends on ordering.
_ORDER_ULP = 1

# ── structural precondition ─────────────────────────────────────────────

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")
_LEDGER_DECL_RE = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*"
    r"(?:mapping\s*\(\s*address\s*=>\s*)?uint\d*\s*\)[\s)]*"
    r"(?:public|private|internal)?\s*(\w+)\s*;",
)

#: A **public, single-key** per-account ledger, i.e. a getter the generated
#: suite can read back with one argument. The two relations added in #3358/#3359
#: read the ledger from *outside* the contract, so a private mapping (no getter)
#: or a nested one (a two-argument getter) would emit a suite that does not
#: compile — and a suite that does not compile reports "not run", which is the
#: most expensive way to learn a precondition was too loose.
_PUBLIC_LEDGER_DECL_RE = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*uint\d*\s*\)\s*public\s+(\w+)\s*;",
)

#: A **minimum** on the amount. `deposit(1) x N` and `deposit(N)` are not
#: equivalent when the small op reverts, and that is the protocol working as
#: designed, not a bug.
_MINIMUM_RE = re.compile(
    r"\brequire\s*\([^;]*\b(?:amount|amt|value|assets|shares)\w*\s*(?:>=|>)\s*"
    r"[^;]*\)"
    r"|\bmin(?:imum)?(?:Amount|Deposit|Stake|Size|Value)\b"
    r"|\bif\s*\([^)]*\b(?:amount|amt|assets)\w*\s*<\s*[^)]*\)\s*(?:revert|\{)",
    re.IGNORECASE,
)

#: A **tiered** fee/rate: the per-unit cost depends on the size of the op, so
#: splitting legitimately changes the total.
_TIER_RE = re.compile(
    # `if (amount > X) { fee = …; }` and its brace-less form. The span between
    # the condition and the assignment must be allowed to cross an opening brace
    # — excluding `{` matched only the one-liner, and the braced form is how this
    # is actually written. `=(?!=)` so a comparison is not read as an assignment.
    r"\bif\s*\([^)]*\b(?:amount|amt|assets|value)\w*\s*[<>]=?\s*[^)]*\)"
    r"[^;]{0,60}?\b(?:fee|rate|bps|tier|discount)\w*\s*=(?!=)"
    r"|\b(?:tier|bracket)s?\s*\[",
    re.IGNORECASE,
)

_AMOUNT_PARAM_RE = re.compile(
    r"^(?:amount|amt|value|assets|shares|qty|quantity|deposit\w*|wad)$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SplitCandidate:
    """One function the split-equivalence relation can be instantiated on."""

    function: str
    signature: str
    amount_param: str
    amount_index: int
    param_types: tuple[str, ...] = ()
    ledger: str = ""


@dataclass(frozen=True, slots=True)
class OrderCandidate:
    """One function the order-independence relation can be instantiated on.

    ``rounding`` is what makes the assertion directional rather than exact: a
    dividing credit path can legitimately shift an ulp between two orderings, so
    the exact form would fire on correct code. (#3358)
    """

    function: str
    signature: str
    amount_param: str
    amount_index: int
    param_types: tuple[str, ...] = ()
    ledger: str = ""
    rounding: bool = False


@dataclass(frozen=True, slots=True)
class ReplayCandidate:
    """One function the replay-idempotence relation can be instantiated on.

    ``marker`` / ``marker_kind`` are the **consume-once** signal that selects the
    site: the source itself declaring this op single-use. ``marker_source`` says
    whether that came from the p2 state-machine analysis (a transition into a
    terminal state) or from this module's own source scan — the composition note
    on #3359 asks for the lifecycle signal to be *reused* where it exists rather
    than re-detected by a second heuristic.
    """

    function: str
    signature: str
    param_types: tuple[str, ...] = ()
    ledger: str = ""
    marker: str = ""
    marker_kind: str = ""
    marker_source: str = "source"


@dataclass(frozen=True, slots=True)
class AccrualCandidate:
    """An accrual anyone may call, and an op whose balances it must not depend on."""

    function: str
    signature: str
    amount_index: int
    accrual: str
    param_types: tuple[str, ...] = ()
    #: Getters of one account that both runs are compared on.
    getters: tuple[str, ...] = ()


#: Any candidate shape, for the suite generator's dispatch.
Candidate = SplitCandidate | OrderCandidate | ReplayCandidate | AccrualCandidate


@dataclass(frozen=True, slots=True)
class Rejection:
    """A function that matched the shape but is legitimately non-equivalent.

    ``relation`` was added when the second and third families landed: the
    families refuse for different reasons, and a rejection list that does not
    say which relation refused reads as one undifferentiated pile. (#3358, #3359)
    """

    function: str
    reason: str
    evidence: str
    relation: str = "split-equivalence"


@dataclass(frozen=True, slots=True)
class MetamorphicRelation:
    """The instantiated relation: its SpecIR term, its lowering, its provenance.

    ``form`` distinguishes ``exact`` from ``directional``. A directional relation
    asserts the value-extraction bound instead of bitwise equality, and a reader
    who is not told that will read the weaker check as the stronger one.
    """

    id: str
    relation: str
    function: str
    signature: str
    description: str
    term: Term
    precondition: str
    handler_accessors: tuple[str, ...] = ()
    lowered: dict = field(default_factory=dict)
    form: str = "exact"

    @property
    def expression(self) -> str:
        lp = self.lowered.get("foundry")
        return lp.code if lp is not None and lp.ok else ""

    @property
    def pretty_term(self) -> str:
        return pretty(self.term)


#: The class was named for the one relation that existed when it was written.
#: Kept as an alias so an importer of the old name still resolves. (#3358)
SplitRelation = MetamorphicRelation


@dataclass(frozen=True, slots=True)
class _Func:
    """One externally callable, state-changing function: header plus body."""

    name: str
    params: tuple[tuple[str, str], ...]
    mods: str
    body: str


def _split_params(raw: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in raw.split(","):
        toks = [
            t for t in part.replace("\n", " ").split()
            if t not in {"memory", "calldata", "storage", "payable"}
        ]
        if not toks:
            continue
        out.append((toks[0], toks[-1] if len(toks) > 1 else ""))
    return out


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


def _blank_comments(text: str) -> str:
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def _entry_functions(text: str) -> list[_Func]:
    """Externally callable, state-changing functions with their bodies. Pure.

    Factored out when the second and third families landed: they all start from
    the same scan, and a copy for each would drift the moment one of them
    learned about a new modifier spelling. *text* must already be
    comment-blanked.
    """
    out: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        name, raw, mods = m.group(1), m.group(2), m.group(3)
        if not re.search(r"\b(external|public)\b", mods):
            continue
        if re.search(r"\b(view|pure)\b", mods):
            continue
        out.append(_Func(
            name=name, params=tuple(_split_params(raw)), mods=mods,
            body=_brace_block(text, m.end() - 1),
        ))
    return out


def _amount_index(params: tuple[tuple[str, str], ...]) -> int | None:
    """Index of the numeric amount parameter, or ``None``."""
    return next(
        (
            i for i, (ptype, pname) in enumerate(params)
            if ptype.startswith(("uint", "int")) and _AMOUNT_PARAM_RE.match(pname)
        ),
        None,
    )


def _signature(name: str, params: tuple[tuple[str, str], ...]) -> str:
    return f"{name}({','.join(t for t, _ in params)})"


def find_split_candidates(
    source_text: str,
) -> tuple[list[SplitCandidate], list[Rejection]]:
    """Functions the split relation applies to, and the ones it must refuse. Pure.

    The precondition, stated exactly: an externally callable, state-changing
    function with a numeric **amount** parameter that **flows to a ledger
    write** — ``ledger[...] += amount`` or ``-=``. An amount that never reaches
    a ledger has nothing whose split could differ.

    Refused (returned as rejections, with the source fragment that decided it):

    * a **minimum** on the amount — the size-1 ops revert, by design;
    * a **tiered** fee or rate — the per-unit cost depends on size, by design.
    """
    text = _blank_comments(source_text)
    ledgers = set(_LEDGER_DECL_RE.findall(text))
    candidates: list[SplitCandidate] = []
    rejections: list[Rejection] = []

    for fn in _entry_functions(text):
        idx = _amount_index(fn.params)
        if idx is None:
            continue
        amount = fn.params[idx][1]
        body = fn.body

        # The amount must actually reach a ledger write.
        ledger = ""
        for led in sorted(ledgers):
            if re.search(
                rf"\b{re.escape(led)}\b\s*(?:\[[^\]]*\]\s*)+[-+]=\s*[^;]*\b"
                rf"{re.escape(amount)}\b",
                body,
            ):
                ledger = led
                break
        if not ledger:
            continue

        mm = _MINIMUM_RE.search(body)
        if mm:
            rejections.append(Rejection(
                function=fn.name,
                reason="a minimum on the amount makes the size-1 ops revert, so "
                       "splitting is legitimately non-equivalent here",
                evidence=mm.group(0).strip()[:120],
                relation="split-equivalence",
            ))
            continue
        tm = _TIER_RE.search(body)
        if tm:
            rejections.append(Rejection(
                function=fn.name,
                reason="a tiered fee/rate makes the per-unit cost depend on the "
                       "op size, so splitting is legitimately non-equivalent here",
                evidence=tm.group(0).strip()[:120],
                relation="split-equivalence",
            ))
            continue

        candidates.append(SplitCandidate(
            function=fn.name,
            signature=_signature(fn.name, fn.params),
            amount_param=amount,
            amount_index=idx,
            param_types=tuple(t for t, _ in fn.params),
            ledger=ledger,
        ))
    return candidates, rejections


# ── relation construction ───────────────────────────────────────────────


def _bulk_accessor(cand: SplitCandidate) -> str:
    return (
        f"  /// @notice Ledger total after ONE call of size N to "
        f"`{cand.function}`.\n"
        "  function bulkTotal() public view returns (uint256) {\n"
        f"    return bulk.{cand.ledger}(actor);\n"
        "  }"
    )


def _split_accessor(cand: SplitCandidate) -> str:
    return (
        f"  /// @notice Ledger total after {_SPLIT_PARTS} calls of size N/"
        f"{_SPLIT_PARTS} to `{cand.function}`.\n"
        "  function splitTotal() public view returns (uint256) {\n"
        f"    return split.{cand.ledger}(actor);\n"
        "  }"
    )


def split_relation(cand: SplitCandidate) -> MetamorphicRelation:
    """Instantiate split-equivalence against one candidate. Pure.

    The relation is a **ground SpecIR term** — ``bulkTotal() == splitTotal()`` —
    over two handler accessors, one per run. No new backend work: the existing
    Foundry lowering turns it into the assertion, exactly as it does for the
    structural families.
    """
    term = eq(get("handler", "bulkTotal"), get("handler", "splitTotal"))
    return MetamorphicRelation(
        id=f"met-split-{cand.function}",
        relation="split-equivalence",
        function=cand.function,
        signature=cand.signature,
        description=(
            f"One `{cand.function}` of size N credits `{cand.ledger}` the same "
            f"as {_SPLIT_PARTS} calls of size N/{_SPLIT_PARTS}. A divergence is "
            f"rounding, per-call fee math, or precision loss that favours one "
            f"path."
        ),
        term=term,
        precondition=(
            f"`{cand.amount_param}` is a numeric amount parameter that flows to "
            f"the `{cand.ledger}` ledger write; no minimum and no tiered "
            f"fee/rate was found in the body"
        ),
        handler_accessors=(_bulk_accessor(cand), _split_accessor(cand)),
        lowered={"foundry": lower(term, "foundry")},
        form="exact",
    )


def derive_split_relations(
    source_text: str,
) -> tuple[list[MetamorphicRelation], list[Rejection]]:
    """Every split-equivalence relation this source supports, plus refusals."""
    candidates, rejections = find_split_candidates(source_text)
    return [split_relation(c) for c in candidates], rejections


# ── order-independence: independent ops commute (#3358) ──────────────────
#
# The selection problem is the whole of this relation. Two ops that are supposed
# to commute produce the same aggregate in either order; two ops that are NOT
# supposed to commute do not, and firing on those is worse than not shipping the
# relation at all. So the precondition is deliberately narrow and the refusals
# are named, detected and recorded rather than explained away afterwards.

def _name_pattern(*words: str) -> str:
    """An identifier that STARTS with one of *words*, or contains its CamelCase.

    A bare case-insensitive substring match is wrong in both directions and the
    wrong-way one is expensive: ``\\w*used\\w*`` reads **paused** as the
    consume-once marker ``used``, which would select a pause flag as a
    single-use marker and fire the replay relation on a correct pausable
    contract. ``\\w*rate\\w*`` reads **generatedFee** as an accrual rate, which
    only over-refuses but tells the reader something untrue about why.
    Anchoring to the identifier start or a camel-case hump gets both.
    (#3358, #3359)
    """
    lower = "|".join(words)
    camel = "|".join(w[:1].upper() + w[1:] for w in words)
    return rf"(?:(?:{lower})\w*|\w*(?:{camel})\w*)"


#: The op moves the price the next op reads. An AMM swap is the textbook case,
#: and reordering two swaps legitimately changes both outcomes.
_PRICE_MOVING_FN_RE = re.compile(
    rf"^{_name_pattern('swap', 'exchange', 'trade', 'buy', 'sell')}$",
)
_PRICE_STATE_WRITE_RE = re.compile(
    rf"\b({_name_pattern('reserve', 'sqrtPrice', 'slot0', 'spotPrice', 'priceCumulative')})"
    r"\s*(?:\[[^\]]*\]\s*)*[-+*/]?=(?!=)",
)
#: A rate/index update before an accrual: the same accrual before and after it
#: legitimately differs, which is the second exception #3358 names by hand.
_RATE_UPDATE_RE = re.compile(
    rf"\b({_name_pattern('rate', 'index', 'multiplier', 'rewardPerToken', 'APR', 'APY')})"
    r"\s*(?:\[[^\]]*\]\s*)*[-+*/]?=(?!=)",
)
#: A first-caller bootstrap branch (``if (totalShares == 0)``). The first op is
#: designed to behave differently from the second, so order matters by design.
_BOOTSTRAP_RE = re.compile(
    r"\bif\s*\(\s*(\w+)(?:\s*\([^)]*\))?\s*==\s*0\s*\)"
    r"|\b(\w+)(?:\s*\([^)]*\))?\s*==\s*0\s*\?",
)
#: A capacity cap. Under one order the second op fits and under the other it
#: reverts, which is the cap working, not an accounting bug.
_CAP_RE = re.compile(
    rf"\b(?:require|if)\s*\([^;{{]*\b"
    rf"{_name_pattern('cap', 'maxTotal', 'maxSupply', 'maxDeposit', 'limit')}\b",
)


def find_order_candidates(
    source_text: str,
) -> tuple[list[OrderCandidate], list[Rejection]]:
    """Functions two distinct actors' calls should commute on. Pure.

    The precondition, stated exactly: an externally callable, state-changing
    function with a numeric **amount** parameter whose value is credited to
    ``ledger[msg.sender]``, where ``ledger`` is a **public single-key**
    ``mapping(address => uint)`` the generated suite can read back. The
    ``msg.sender`` keying is the structural argument for independence and is not
    decoration — two callers then write disjoint slots, so the *only* thing that
    can make the order matter is shared protocol state, which is exactly the bug
    this relation hunts.

    A recipient-keyed write (``ledger[to] += amount``) is **not** accepted: two
    callers can pass the same ``to``, the slots are no longer disjoint, and the
    ops were never independent to begin with.

    Refused (returned as rejections, with the source fragment that decided it):

    * a **price-moving** op — the next op reads the price this one moved;
    * a **rate/index update** — an accrual before it differs from one after it;
    * a **first-caller bootstrap branch** — op one is designed to differ from op
      two;
    * a **capacity cap** — the later op reverts depending on order, by design.
    """
    text = _blank_comments(source_text)
    ledgers = set(_PUBLIC_LEDGER_DECL_RE.findall(text))
    candidates: list[OrderCandidate] = []
    rejections: list[Rejection] = []

    for fn in _entry_functions(text):
        idx = _amount_index(fn.params)
        if idx is None:
            continue
        amount = fn.params[idx][1]
        body = fn.body

        ledger, credit = "", ""
        for led in sorted(ledgers):
            m = re.search(
                rf"\b{re.escape(led)}\b\s*\[\s*msg\.sender\s*\]"
                rf"(?:\s*\[[^\]]*\]\s*)*\s*[-+]=\s*"
                rf"([^;]*\b{re.escape(amount)}\b[^;]*);",
                body,
            )
            if m:
                ledger, credit = led, m.group(1)
                break
        if not ledger:
            continue

        param_names = {n for _, n in fn.params if n}
        refusal = _order_refusal(fn, body, ledger, param_names)
        if refusal is not None:
            rejections.append(refusal)
            continue

        candidates.append(OrderCandidate(
            function=fn.name,
            signature=_signature(fn.name, fn.params),
            amount_param=amount,
            amount_index=idx,
            param_types=tuple(t for t, _ in fn.params),
            ledger=ledger,
            # Conservative on purpose: ANY division in the body can truncate the
            # credited value, and the directional form is the safe answer when we
            # cannot prove the credit path is exact.
            rounding="/" in credit or "/" in body,
        ))
    return candidates, rejections


#: A type keyword immediately before an identifier makes the assignment a LOCAL
#: declaration, not a state write. Without this a `uint256 index = 0;` loop
#: counter was refused as "the op updates an accrual index", which is a safe
#: direction to be wrong in but tells the reader something untrue. (#3358)
_LOCAL_DECL_RE = re.compile(
    r"(?:u?int\d*|bool|address|bytes\d*|string)\s+$",
)


def _is_local_decl(body: str, start: int) -> bool:
    return bool(_LOCAL_DECL_RE.search(body[max(0, start - 40): start]))


def _order_refusal(
    fn: _Func, body: str, ledger: str, param_names: set[str],
) -> Rejection | None:
    """The documented legitimate ordering dependency this body has, if any. Pure."""
    def _reject(reason: str, evidence: str) -> Rejection:
        return Rejection(
            function=fn.name, reason=reason, evidence=evidence.strip()[:120],
            relation="order-independence",
        )

    if _PRICE_MOVING_FN_RE.match(fn.name):
        return _reject(
            "the op moves the price the next op reads, so running the two in a "
            "different order legitimately gives a different outcome",
            f"function {fn.name}",
        )
    for m in _PRICE_STATE_WRITE_RE.finditer(body):
        if m.group(1) != ledger and not _is_local_decl(body, m.start()):
            return _reject(
                "the op writes pool state that prices the next op, so running "
                "the two in a different order legitimately gives a different "
                "outcome",
                m.group(0),
            )
    for m in _RATE_UPDATE_RE.finditer(body):
        if m.group(1) != ledger and not _is_local_decl(body, m.start()):
            return _reject(
                "the op updates an accrual rate or index, so an accrual before "
                "it legitimately differs from one after it",
                m.group(0),
            )
    for m in _BOOTSTRAP_RE.finditer(body):
        name = m.group(1) or m.group(2) or ""
        if name and name not in param_names:
            return _reject(
                "a first-caller bootstrap branch makes the first op behave "
                "differently from the second, so the order matters by design",
                m.group(0),
            )
    cm = _CAP_RE.search(body)
    if cm:
        return _reject(
            "a capacity cap makes the later op revert depending on the order, "
            "which is the cap working rather than an accounting bug",
            cm.group(0),
        )
    return None


def _order_accessor(cand: OrderCandidate, run: str) -> str:
    label = "A then B" if run == "AB" else "B then A"
    return (
        f"  /// @notice `{cand.ledger}` credited across both actors when the two "
        f"`{cand.function}` calls run {label}.\n"
        f"  function order{run}Total() public view returns (uint256) {{\n"
        f"    return {run.lower()}.{cand.ledger}(actor) + "
        f"{run.lower()}.{cand.ledger}(actorB);\n"
        "  }"
    )


def order_relation(cand: OrderCandidate) -> MetamorphicRelation:
    """Instantiate order-independence against one candidate. Pure.

    A **ground SpecIR term** over two handler accessors, one per ordering. When
    the credit path can truncate the term is the *directional* one —
    ``|AB - BA| <= 1`` written as two ``<=`` clauses, because SpecIR has no
    absolute value — which is the no-value-extraction bound #3358 asks for:
    reordering may not move more than a rounding unit to any caller. Bitwise
    equality there would fire on correct truncating code.
    """
    ab = get("handler", "orderABTotal")
    ba = get("handler", "orderBATotal")
    if cand.rounding:
        term: Term = land(
            le(ab, add(ba, lit(_ORDER_ULP))), le(ba, add(ab, lit(_ORDER_ULP))),
        )
        form = "directional"
        tail = (
            f"The body divides, so the two orders may legitimately differ by "
            f"one unit; the assertion is the value extraction bound of "
            f"{_ORDER_ULP} unit, not bitwise equality."
        )
    else:
        term = eq(ab, ba)
        form = "exact"
        tail = (
            "No division on the credit path, so the two orders must agree "
            "exactly."
        )
    return MetamorphicRelation(
        id=f"met-order-{cand.function}",
        relation="order-independence",
        function=cand.function,
        signature=cand.signature,
        description=(
            f"Two `{cand.function}` calls by two distinct actors credit "
            f"`{cand.ledger}` the same total whichever order they run in. A "
            f"divergence is ordering dependent accounting: the second op saw "
            f"what the first one did. {tail}"
        ),
        term=term,
        precondition=(
            f"`{cand.amount_param}` is a numeric amount parameter credited to "
            f"`{cand.ledger}[msg.sender]`, so two distinct callers write "
            f"disjoint slots; no price moving write, no rate or index update, "
            f"no first caller bootstrap branch and no capacity cap was found in "
            f"the body"
        ),
        handler_accessors=(_order_accessor(cand, "AB"), _order_accessor(cand, "BA")),
        lowered={"foundry": lower(term, "foundry")},
        form=form,
    )


def derive_order_relations(
    source_text: str,
) -> tuple[list[MetamorphicRelation], list[Rejection]]:
    """Every order-independence relation this source supports, plus refusals."""
    candidates, rejections = find_order_candidates(source_text)
    return [order_relation(c) for c in candidates], rejections


# ── replay-idempotence: replaying a consumed op is a no-op (#3359) ────────
#
# The precondition carries the whole false-positive risk here, because the
# assertion itself is exact: consumed or not is a boolean state property. What
# selects a site is the source DECLARING the op single-use — a consume-once
# marker. Without that gate the relation would fire on every repeatable function,
# and a second `deposit` is not a double-spend.

#: The consume-once vocabulary a boolean mapping is written in. Name-matched on
#: purpose: `approvals[spender] = true` is a bool-mapping write too, and it is
#: not a consume marker. Anchored by :func:`_name_pattern`, which is what keeps
#: `paused` from being read as `used`.
_CONSUME_WORDS = (
    "used", "claimed", "redeemed", "processed", "executed", "consumed",
    "spent", "nullifier", "seen", "finalized", "finalised", "completed",
    "filled", "settled",
)
_CONSUME_FLAG_RE = re.compile(rf"^{_name_pattern(*_CONSUME_WORDS)}$")
_BOOL_MAPPING_DECL_RE = re.compile(
    r"\bmapping\s*\(\s*\w+\s*=>\s*"
    r"(?:mapping\s*\(\s*\w+\s*=>\s*)?bool\s*\)[\s)]*"
    r"(?:public|private|internal)?\s*(\w+)\s*;",
)
_NONCE_BUMP_RE = re.compile(
    r"\b(\w*nonce\w*)\s*(?:\[[^\]]*\]\s*)*(?:\+\+|\+=\s*1)"
    r"|\+\+\s*(\w*nonce\w*)",
    re.IGNORECASE,
)
_ADMIN_MOD_RE = re.compile(
    r"\b(only\w*(?:Owner|Admin|Governance|Guardian|Role|Manager|Operator)\w*"
    r"|requiresAuth|onlyRole\s*\()",
)


def _terminal_transitions(state_machine: dict | None) -> dict[str, str]:
    """``function -> terminal state`` from ``state-machine-analysis.json``. Pure.

    #3359's composition note: a consume-once marker that is a *lifecycle state*
    is already decided by the p2 state-machine analysis, and re-deriving it with
    a second heuristic is how two artifacts come to disagree about the same
    contract. So the terminal-state signal is reused where it exists, and the
    source scan below is the fallback for targets p2 found no enum machine in.
    """
    out: dict[str, str] = {}
    machines = (state_machine or {}).get("machines")
    if not isinstance(machines, list):
        return out
    for machine in machines:
        if not isinstance(machine, dict):
            continue
        terminal = {
            str(s) for s in (machine.get("terminalStates") or [])
            if isinstance(s, str)
        }
        for t in machine.get("transitions") or []:
            if not isinstance(t, dict):
                continue
            fn, to = str(t.get("function") or ""), str(t.get("toState") or "")
            if fn and to in terminal:
                out.setdefault(fn, to)
    return out


def find_replay_candidates(
    source_text: str, state_machine: dict | None = None,
) -> tuple[list[ReplayCandidate], list[Rejection]]:
    """Functions the source declares single-use, and the ones to refuse. Pure.

    The precondition, stated exactly: an externally callable, state-changing
    function that (a) writes a **consume-once marker** and (b) credits a public
    ``mapping(address => uint)`` ledger the suite can read back. (a) is the
    source's own statement that this op runs once; (b) is what makes "replaying
    it changed nothing" decidable.

    The marker is a transition into a terminal lifecycle state when *state_machine*
    supplies one, otherwise a consume-once-named boolean mapping set to ``true``,
    otherwise a nonce bump.

    Refused (returned as rejections, with the fragment that decided it):

    * a **toggle** — the marker is cleared in the same body, or assigned from a
      caller-supplied boolean, so it is a switch and not a consume-once marker;
    * an **admin-gated** op — replaying it is a trusted-admin action, and a
      random-actor harness cannot reach even the first call, so the generated
      test would be vacuous rather than clean;
    * a marker with **no readable ledger** — nothing observable to compare, so
      "replaying changed nothing" cannot be decided here at all. The
      state-machine and message-lifecycle analyses own that shape.
    """
    text = _blank_comments(source_text)
    flags = {f for f in _BOOL_MAPPING_DECL_RE.findall(text) if _CONSUME_FLAG_RE.match(f)}
    ledgers = set(_PUBLIC_LEDGER_DECL_RE.findall(text))
    lifecycle = _terminal_transitions(state_machine)
    candidates: list[ReplayCandidate] = []
    rejections: list[Rejection] = []

    for fn in _entry_functions(text):
        marker, kind, source, evidence = _consume_marker(fn, flags, lifecycle)
        if not marker:
            continue

        toggle = _toggle_evidence(fn, marker)
        if toggle:
            rejections.append(_replay_rejection(
                fn.name,
                "the marker is cleared or set from a caller supplied boolean in "
                "the same body, so it is a toggle rather than a consume once "
                "marker",
                toggle,
            ))
            continue
        am = _ADMIN_MOD_RE.search(fn.mods)
        if am:
            rejections.append(_replay_rejection(
                fn.name,
                "the op is admin gated, so replaying it is a trusted admin "
                "action rather than a double claim, and a random actor harness "
                "cannot reach even the first call",
                am.group(0),
            ))
            continue

        ledger = ""
        for led in sorted(ledgers):
            # `=(?!=)` so a comparison (`credited[x] == y`) is not read as the
            # ledger write that makes the replay observable.
            if re.search(
                rf"\b{re.escape(led)}\b\s*\[[^\]]*\]\s*[-+]?=(?!=)", fn.body,
            ):
                ledger = led
                break
        if not ledger:
            rejections.append(_replay_rejection(
                fn.name,
                "the op is marked consume once but writes no public per account "
                "ledger, so there is nothing to read back and 'replaying it "
                "changed nothing' cannot be decided here; state-machine-analysis "
                "and message-lifecycle cover that shape",
                evidence,
            ))
            continue

        candidates.append(ReplayCandidate(
            function=fn.name,
            signature=_signature(fn.name, fn.params),
            param_types=tuple(t for t, _ in fn.params),
            ledger=ledger,
            marker=marker,
            marker_kind=kind,
            marker_source=source,
        ))
    return candidates, rejections


def _replay_rejection(function: str, reason: str, evidence: str) -> Rejection:
    return Rejection(
        function=function, reason=reason, evidence=evidence.strip()[:120],
        relation="replay-idempotence",
    )


def _consume_marker(
    fn: _Func, flags: set[str], lifecycle: dict[str, str],
) -> tuple[str, str, str, str]:
    """``(marker, kind, source, evidence)`` for one function, or four blanks."""
    terminal = lifecycle.get(fn.name)
    if terminal:
        return (
            terminal, "status", "state-machine-analysis",
            f"{fn.name} transitions to the terminal state {terminal}",
        )
    for flag in sorted(flags):
        m = re.search(
            rf"\b{re.escape(flag)}\b\s*(?:\[[^\]]*\]\s*)+=\s*true\b", fn.body,
        )
        if m:
            return flag, "flag", "source", m.group(0)
    nm = _NONCE_BUMP_RE.search(fn.body)
    if nm:
        return (nm.group(1) or nm.group(2) or ""), "nonce", "source", nm.group(0)
    return "", "", "", ""


def _toggle_evidence(fn: _Func, marker: str) -> str:
    """The fragment proving *marker* is a switch rather than a consume marker."""
    if not marker:
        return ""
    cleared = re.search(
        rf"\b{re.escape(marker)}\b\s*(?:\[[^\]]*\]\s*)*=\s*false\b", fn.body,
    )
    if cleared:
        return cleared.group(0)
    bool_params = {n for t, n in fn.params if t == "bool" and n}
    for m in re.finditer(
        rf"\b{re.escape(marker)}\b\s*(?:\[[^\]]*\]\s*)*=\s*(\w+)\s*;", fn.body,
    ):
        if m.group(1) in bool_params:
            return m.group(0)
    return ""


def _replay_accessor(cand: ReplayCandidate, run: str) -> str:
    label = "ONE call" if run == "once" else "the SAME call replayed"
    return (
        f"  /// @notice `{cand.ledger}` after {label} to `{cand.function}`.\n"
        f"  function {run}Total() public view returns (uint256) {{\n"
        f"    return {run}.{cand.ledger}(actor);\n"
        "  }"
    )


def replay_relation(cand: ReplayCandidate) -> MetamorphicRelation:
    """Instantiate replay-idempotence against one candidate. Pure.

    A **ground SpecIR term** — ``onceTotal() == twiceTotal()`` — over the two
    runs' ledger accessors. Exact, not directional: consumed or not is a boolean
    state property, so there is no rounding slack to allow. All of the
    false-positive risk sits upstream in the consume-once precondition.
    """
    term = eq(get("handler", "onceTotal"), get("handler", "twiceTotal"))
    return MetamorphicRelation(
        id=f"met-replay-{cand.function}",
        relation="replay-idempotence",
        function=cand.function,
        signature=cand.signature,
        description=(
            f"`{cand.function}` is marked consume once by `{cand.marker}`, so "
            f"replaying it with the same arguments must leave `{cand.ledger}` "
            f"exactly where one call left it. A divergence is a missing or "
            f"incomplete dedup guard: double claim, double redeem, or a message "
            f"id processed twice."
        ),
        term=term,
        precondition=(
            f"`{cand.function}` writes the consume once marker `{cand.marker}` "
            f"({cand.marker_kind}, from {cand.marker_source}) and credits the "
            f"public `{cand.ledger}` ledger; the marker is not a toggle and the "
            f"op is not admin gated"
        ),
        handler_accessors=(
            _replay_accessor(cand, "once"), _replay_accessor(cand, "twice"),
        ),
        lowered={"foundry": lower(term, "foundry")},
        form="exact",
    )


def derive_replay_relations(
    source_text: str, state_machine: dict | None = None,
) -> tuple[list[MetamorphicRelation], list[Rejection]]:
    """Every replay-idempotence relation this source supports, plus refusals."""
    candidates, rejections = find_replay_candidates(source_text, state_machine)
    return [replay_relation(c) for c in candidates], rejections


# ── accrual-order: catching the books up commutes with an op ─────────────

_ACCRUAL_FN_RE = re.compile(
    r"^(?:accrue|update|checkpoint|poke|sync|drip|distribute|compound|rebase|refresh|settle)"
    r"(?:[A-Z]\w*)?$",
)
_CLOCK_RE = re.compile(r"\bblock\s*\.\s*(?:timestamp|number)\b")
_ACCOUNT_VIEW_RE = re.compile(
    r"\bfunction\s+(\w+)\s*\(\s*address(?:\s+\w+)?\s*\)([^{;]*)"
    r"\breturns\s*\(\s*uint(?:256)?(?:\s+\w+)?\s*\)",
)


def _reads_clock(fn: _Func, bodies: Mapping[str, str]) -> bool:
    """Whether *fn* or a function it calls in this source reads the block clock."""
    seen: set[str] = set()
    todo = [fn.body]
    while todo:
        body = todo.pop()
        if _CLOCK_RE.search(body):
            return True
        for name in set(re.findall(r"\b(\w+)\s*\(", body)) - seen:
            seen.add(name)
            if name in bodies:
                todo.append(bodies[name])
    return False


def _moves_senders_balance(fn: _Func, amount: str, ledgers: Sequence[str]) -> bool:
    """Whether *fn* writes the caller's balance from *amount* or a value made of it.

    A vault credits ``shares``, not ``amount``, so locals computed from the amount
    count as the amount.
    """
    made_of = {amount}
    for _ in range(4):
        names = "|".join(map(re.escape, sorted(made_of)))
        found = set(re.findall(rf"\b(\w+)\s*=(?!=)[^;]*\b(?:{names})\b", fn.body))
        if found <= made_of:
            break
        made_of |= found
    names = "|".join(map(re.escape, sorted(made_of)))
    targets = [rf"\b{re.escape(led)}\b\s*\[\s*msg\.sender\s*\]\s*[-+]?=(?!=)"
               for led in ledgers]
    targets.append(r"\b_(?:mint|burn)\s*\(\s*msg\.sender\s*,")
    return any(re.search(rf"{t}[^;]*\b(?:{names})\b", fn.body) for t in targets)


def find_accrual_candidates(
    source_text: str,
) -> tuple[list[AccrualCandidate], list[Rejection]]:
    """Every (accrual, op) pair whose order must not matter. Pure.

    The accrual is externally callable, takes no argument, is named like one and
    reads the block clock. The op changes the caller's balance from an amount
    parameter: a public ledger the suite can read back, or a token's own.
    """
    text = _blank_comments(source_text)
    functions = _entry_functions(text)
    bodies = {
        m.group(1): _brace_block(text, m.end() - 1) for m in _FUNC_RE.finditer(text)
    }
    accruals: list[_Func] = []
    rejections: list[Rejection] = []
    for fn in functions:
        if fn.params or not _ACCRUAL_FN_RE.match(fn.name) or not _reads_clock(fn, bodies):
            continue
        gate = _ADMIN_MOD_RE.search(fn.mods)
        if gate:
            rejections.append(Rejection(
                function=fn.name,
                reason="the accrual is admin gated, so its moment is the operator's "
                       "choice and not something a caller can pick",
                evidence=gate.group(0),
                relation="accrual-order",
            ))
            continue
        accruals.append(fn)
    if not accruals:
        return [], rejections

    ledgers = sorted(set(_PUBLIC_LEDGER_DECL_RE.findall(text)))
    views = [
        m.group(1) for m in _ACCOUNT_VIEW_RE.finditer(text)
        if re.search(r"\b(?:public|external)\b", m.group(2)) and "view" in m.group(2)
    ]
    inherited = ["balanceOf"] if re.search(r"\b_(?:mint|burn)\s*\(", text) else []
    getters = tuple(dict.fromkeys([*ledgers, *views, *inherited]))
    candidates: list[AccrualCandidate] = []
    for fn in functions:
        idx = _amount_index(fn.params)
        if idx is None or _ADMIN_MOD_RE.search(fn.mods):
            continue
        if not _moves_senders_balance(fn, fn.params[idx][1], ledgers):
            continue
        candidates.extend(
            AccrualCandidate(
                function=fn.name,
                signature=_signature(fn.name, fn.params),
                amount_index=idx,
                accrual=accrual.name,
                param_types=tuple(t for t, _ in fn.params),
                getters=getters,
            )
            for accrual in accruals
        )
    return candidates, rejections


_ACCRUAL_RUNS = ("early", "late")


def accrual_relation(cand: AccrualCandidate) -> MetamorphicRelation:
    """Instantiate accrual-order against one pair. Pure.

    Each account is compared on its own. A sum over both would miss the usual
    outcome, where one account gains what the other loses.
    """
    clauses: list[Term] = []
    accessors: list[str] = []
    for getter in cand.getters:
        for who in ("actor", "actorB"):
            names = {run: f"{run}_{getter}_{who}" for run in _ACCRUAL_RUNS}
            clauses.append(eq(*(get("handler", names[run]) for run in _ACCRUAL_RUNS)))
            accessors.extend(
                f"  function {name}() public view returns (uint256) {{\n"
                f"    return {run}.{getter}({who});\n"
                "  }"
                for run, name in names.items()
            )
    term = reduce(land, clauses)
    return MetamorphicRelation(
        id=f"met-accrual-{cand.accrual}-{cand.function}",
        relation="accrual-order",
        function=cand.function,
        signature=cand.signature,
        description=(
            f"`{cand.accrual}` just before `{cand.function}` leaves every account "
            f"the same as `{cand.accrual}` just after it, at one timestamp. A "
            f"divergence means `{cand.function}` changed a balance or a total "
            f"before the accrual that is computed from it."
        ),
        term=term,
        precondition=(
            f"`{cand.accrual}` takes no argument, reads the block clock and is not "
            f"admin gated; `{cand.function}` changes the balance of `msg.sender` "
            f"from an amount parameter"
        ),
        handler_accessors=tuple(accessors),
        lowered={"foundry": lower(term, "foundry")},
        form="exact",
    )


def derive_accrual_relations(
    source_text: str,
) -> tuple[list[MetamorphicRelation], list[Rejection]]:
    """Every accrual-order relation this source supports, plus refusals."""
    candidates, rejections = find_accrual_candidates(source_text)
    return [accrual_relation(c) for c in candidates], rejections


# ── the families together ──────────────────────────────────────────


def _selected(families: Sequence[str] | None) -> tuple[str, ...]:
    """The relation families to derive, defaulting to everything implemented."""
    if families is None:
        return IMPLEMENTED
    return tuple(f for f in IMPLEMENTED if f in set(families))


def find_candidates(
    source_text: str,
    *,
    state_machine: dict | None = None,
    families: Sequence[str] | None = None,
) -> list[Candidate]:
    """Every candidate the selected families select, in one list. Pure."""
    chosen = _selected(families)
    out: list[Candidate] = []
    if "split-equivalence" in chosen:
        out.extend(find_split_candidates(source_text)[0])
    if "order-independence" in chosen:
        out.extend(find_order_candidates(source_text)[0])
    if "replay-idempotence" in chosen:
        out.extend(find_replay_candidates(source_text, state_machine)[0])
    if "accrual-order" in chosen:
        out.extend(find_accrual_candidates(source_text)[0])
    return out


def derive_relations(
    source_text: str,
    *,
    state_machine: dict | None = None,
    families: Sequence[str] | None = None,
) -> tuple[list[MetamorphicRelation], list[Rejection]]:
    """Every relation the selected families support, plus every refusal. Pure."""
    chosen = _selected(families)
    relations: list[MetamorphicRelation] = []
    rejections: list[Rejection] = []
    if "split-equivalence" in chosen:
        r, x = derive_split_relations(source_text)
        relations += r
        rejections += x
    if "order-independence" in chosen:
        r, x = derive_order_relations(source_text)
        relations += r
        rejections += x
    if "replay-idempotence" in chosen:
        r, x = derive_replay_relations(source_text, state_machine)
        relations += r
        rejections += x
    if "accrual-order" in chosen:
        r, x = derive_accrual_relations(source_text)
        relations += r
        rejections += x
    return relations, rejections


# ── applicability reporting ─────────────────────────────────────────────


#: Per-family corpus evidence, kept next to the relation it describes so a
#: reader cannot pick up a number that belongs to a different family. #3358 and
#: #3359 ship with NO corpus measurement, and the honest way to say that is to
#: say it in the artifact rather than to leave the field out.
_CORPUS_EVIDENCE: dict[str, str] = {
    "split-equivalence": (
        "measured applicability over the 102 Web3Bugs targets: 16% of targets "
        "select at least one relation (57 total, median 0, max 11); 15 "
        "candidates rejected, all for a minimum on the amount. That is "
        "applicability, not a false-positive rate"
    ),
    "order-independence": (
        "NO corpus measurement: neither applicability nor false-positive rate "
        "has been measured for this relation. It was validated on a controlled "
        "pair only, which is a much weaker claim, so it stays opt-in"
    ),
    "replay-idempotence": (
        "NO corpus measurement: neither applicability nor false-positive rate "
        "has been measured for this relation. It was validated on a controlled "
        "pair only, which is a much weaker claim, so it stays opt-in"
    ),
    "accrual-order": (
        "measured applicability over the 16 contests of the release benchmark: none "
        "selects a relation, and one accrual is refused as admin gated. Its firing "
        "and its silence are validated on a controlled pair only"
    ),
}


#: The structural precondition each family selects on, in the words a reader
#: needs when it matched nothing. #3303 made the precondition the whole point
#: ("a relation that fires on correct code is worse than no relation"), so when
#: it matches nothing the reason is the one thing worth recording — and it was
#: the one thing not recorded. (#3598)
_PRECONDITION: dict[str, str] = {
    "split-equivalence": (
        "an externally callable function taking an amount parameter that flows "
        "to a ledger write"
    ),
    "order-independence": (
        "an externally callable function crediting a msg.sender-keyed ledger "
        "from an amount parameter"
    ),
    "replay-idempotence": (
        "an externally callable function carrying a consume-once marker (a "
        "nonce, a used/processed flag, or a transition into a terminal state) "
        "plus a readable ledger"
    ),
    "accrual-order": (
        "an accrual anyone may call without an argument, that reads the block "
        "clock, next to a function changing the caller's balance from an amount "
        "parameter"
    ),
}


def family_candidate_counts(
    source_text: str,
    *,
    state_machine: dict | None = None,
    families: Sequence[str] | None = None,
) -> dict[str, int]:
    """How many candidates each selected family's precondition matched. Pure.

    Separate from :func:`derive_relations` because "the precondition matched
    nothing" and "it matched and everything was filtered" are different facts
    that both render as ``relationCount: 0``. (#3598)
    """
    chosen = _selected(families)
    out: dict[str, int] = {}
    if "split-equivalence" in chosen:
        out["split-equivalence"] = len(find_split_candidates(source_text)[0])
    if "order-independence" in chosen:
        out["order-independence"] = len(find_order_candidates(source_text)[0])
    if "replay-idempotence" in chosen:
        out["replay-idempotence"] = len(
            find_replay_candidates(source_text, state_machine)[0])
    if "accrual-order" in chosen:
        out["accrual-order"] = len(find_accrual_candidates(source_text)[0])
    return out


def _not_selected_reason(
    name: str, *, derived: bool, relations: int, rejected: int,
    candidates: int | None,
) -> str:
    """Why *name* contributed no relation, or ``""`` when it contributed one."""
    if relations:
        return ""
    if not derived:
        return "not derived: this family was not among the selected families"
    precondition = _PRECONDITION.get(name, "its structural precondition")
    if rejected:
        return (
            f"the precondition matched {rejected} candidate(s) and all were "
            f"rejected; see rejected[] for the per-candidate reason"
        )
    if candidates:
        return (
            f"the precondition matched {candidates} candidate(s), none of which "
            f"reached a relation or a recorded rejection"
        )
    return f"no function in the source matched {precondition}"


def applicability_report(
    relations: list[MetamorphicRelation],
    rejections: list[Rejection],
    *,
    enabled: bool = False,
    families: Sequence[str] | None = None,
    candidate_counts: Mapping[str, int] | None = None,
) -> dict:
    """What was derived, what was refused, and what is still unmeasured.

    The ``unmeasured`` note is load-bearing: precondition applicability is *not*
    a false-positive rate, and a reader must not take one for the other. A
    relation that selects cleanly can still fire on correct code.

    Reporting became **per family** when the second and third relations landed:
    some have a corpus number and some do not, and a single top-level
    ``relation`` key would have let split-equivalence's measurement be read as
    theirs. (#3358, #3359)
    """
    chosen = _selected(families)
    counts = dict(candidate_counts or {})
    by_family: dict[str, dict] = {}
    for name in RELATIONS:
        n_rel = sum(1 for r in relations if r.relation == name)
        n_rej = sum(1 for x in rejections if x.relation == name)
        by_family[name] = {
            "relationCount": n_rel,
            "rejectedCount": n_rej,
            "derived": name in chosen,
            "enabledByDefault": name in ENABLED_BY_DEFAULT,
            "corpusEvidence": _CORPUS_EVIDENCE.get(name, ""),
            "precondition": _PRECONDITION.get(name, ""),
            # `derived: true, relationCount: 0, rejectedCount: 0` said the pass
            # ran and nothing reached either outcome, with no field saying why.
            # (#3598)
            "notSelectedReason": _not_selected_reason(
                name, derived=name in chosen, relations=n_rel, rejected=n_rej,
                candidates=counts.get(name),
            ),
        }
    return {
        "relationFamilies": list(chosen),
        "enabled": enabled,
        "enabledByDefault": bool(ENABLED_BY_DEFAULT),
        "relations": [
            {
                "id": r.id,
                "relation": r.relation,
                "form": r.form,
                "function": r.function,
                "signature": r.signature,
                "description": r.description,
                "precondition": r.precondition,
                "term": r.pretty_term,
                "expression": r.expression,
                "handlerAccessors": list(r.handler_accessors),
            }
            for r in relations
        ],
        "rejected": [
            {
                "relation": x.relation, "function": x.function,
                "reason": x.reason, "evidence": x.evidence,
            }
            for x in rejections
        ],
        "implemented": list(IMPLEMENTED),
        "notImplemented": [r for r in RELATIONS if r not in IMPLEMENTED],
        "families": by_family,
        "summary": {
            "relationCount": len(relations),
            "rejectedCount": len(rejections),
            "notes": [
                "off by default: the acceptance bar is a false-positive rate "
                "measured by EXECUTING each relation across the 102-target "
                "corpus, and precondition applicability is not that number",
                *(f"{name}: {_CORPUS_EVIDENCE[name]}" for name in chosen),
                "every relation is implemented and none is on by default; see "
                "families[].corpusEvidence for which have a measured number",
            ],
        },
    }


# ── suite generation + execution ────────────────────────────────────────


def _arg_for(ptype: str, *, amount_expr: str, actor_expr: str) -> str:
    t = ptype.strip()
    if t == "address":
        return actor_expr
    if t.startswith(("uint", "int")):
        return amount_expr
    if t == "bool":
        return "true"
    if t == "bytes32":
        return "bytes32(0)"
    if t in {"bytes", "string"}:
        return '""'
    if t.endswith("[]"):
        return f"new {t[:-2]}[](0)"
    return f"{t}(0)"


def _pragma_for(source_text: str) -> str:
    m = re.search(r"pragma\s+solidity\s+([^;]+);", source_text)
    return m.group(1).strip() if m else "^0.8.0"


def _split_test(
    rel: MetamorphicRelation, cand: SplitCandidate, target_contract: str,
) -> str:
    ident = re.sub(r"[^A-Za-z0-9]", "_", rel.function)
    bulk_args = ", ".join(
        "amount" if i == cand.amount_index
        else _arg_for(t, amount_expr="amount", actor_expr="actor")
        for i, t in enumerate(cand.param_types)
    )
    part_args = ", ".join(
        "part" if i == cand.amount_index
        else _arg_for(t, amount_expr="part", actor_expr="actor")
        for i, t in enumerate(cand.param_types)
    )
    return textwrap.dedent(f"""\
        /// @notice {rel.description}
        /// @dev precondition: {rel.precondition}
        /// @dev SpecIR: {rel.pretty_term}
        function testMetamorphic_split_{ident}(uint256 seed) public {{
            // Divisible by the part count so the harness contributes no
            // rounding of its own. Any divergence is the protocol's.
            uint256 part = (seed % 1e18) + 1;
            uint256 amount = part * {_SPLIT_PARTS};

            {target_contract} bulk = new {target_contract}();
            {target_contract} split = new {target_contract}();

            vm.startPrank(actor);
            (bool okBulk, ) = address(bulk).call(
                abi.encodeWithSignature("{cand.signature}", {bulk_args})
            );
            bool okSplit = true;
            for (uint256 i = 0; i < {_SPLIT_PARTS}; i++) {{
                (bool ok, ) = address(split).call(
                    abi.encodeWithSignature("{cand.signature}", {part_args})
                );
                okSplit = okSplit && ok;
            }}
            vm.stopPrank();

            // Both paths must be viable before the ledgers are comparable;
            // a revert on either side is a different question.
            if (!okBulk || !okSplit) return;
            assertEq(
                bulk.{cand.ledger}(actor), split.{cand.ledger}(actor),
                "{VIOLATION_TAG} split-equivalence in {rel.function}"
            );
        }}
        """)


def _order_test(
    rel: MetamorphicRelation, cand: OrderCandidate, target_contract: str,
) -> str:
    """One order-independence test: the same two ops, both orders. Pure.

    The two ops are given *different* sizes on purpose. Equal-sized ops commute
    trivially in almost any accounting, so a relation fuzzed with one amount
    would pass on the order-sensitive code it exists to catch.
    """
    ident = re.sub(r"[^A-Za-z0-9]", "_", rel.function)

    def _args(amount_expr: str, actor_expr: str) -> str:
        return ", ".join(
            amount_expr if i == cand.amount_index
            else _arg_for(t, amount_expr=amount_expr, actor_expr=actor_expr)
            for i, t in enumerate(cand.param_types)
        )

    orderings = (("ab", ("A", "B")), ("ba", ("B", "A")))
    calls: list[str] = []
    for instance, order in orderings:
        for who in order:
            actor_expr = "actor" if who == "A" else "actorB"
            calls.append(
                f'vm.prank({actor_expr});\n'
                f'(bool ok{instance.upper()}{who}, ) = address({instance}).call(\n'
                f'    abi.encodeWithSignature("{cand.signature}", '
                f'{_args(f"amount{who}", actor_expr)})\n'
                f');'
            )
    ok_expr = " && ".join(
        f"ok{instance.upper()}{who}"
        for instance, order in orderings for who in order
    )
    if cand.rounding:
        check = (
            "// Directional, not exact: a dividing credit path can legitimately\n"
            "// shift one unit between the two orders, and asserting equality\n"
            "// there would fire on correct code. What must NOT happen is a\n"
            "// reorder moving real value to a caller.\n"
            "uint256 diff = abTotal > baTotal ? abTotal - baTotal : baTotal - abTotal;\n"
            "assertLe(\n"
            f"    diff, {_ORDER_ULP},\n"
            f'    "{VIOLATION_TAG} order-independence in {rel.function}"\n'
            ");"
        )
    else:
        check = (
            "assertEq(\n"
            "    abTotal, baTotal,\n"
            f'    "{VIOLATION_TAG} order-independence in {rel.function}"\n'
            ");"
        )
    template = textwrap.dedent(f"""\
        /// @notice {rel.description}
        /// @dev precondition: {rel.precondition}
        /// @dev SpecIR: {rel.pretty_term}
        function testMetamorphic_order_{ident}(uint256 seedA, uint256 seedB) public {{
            // Different sizes: equal ops commute trivially, so a same-amount
            // pair would pass on exactly the code this relation hunts.
            uint256 amountA = (seedA % 1e18) + 1;
            uint256 amountB = (seedB % 1e18) + 1 + amountA;

            {target_contract} ab = new {target_contract}();
            {target_contract} ba = new {target_contract}();

            __CALLS__

            // Every leg must be viable before the ledgers are comparable; a
            // revert under one order is a different question.
            if (!({ok_expr})) return;
            uint256 abTotal = ab.{cand.ledger}(actor) + ab.{cand.ledger}(actorB);
            uint256 baTotal = ba.{cand.ledger}(actor) + ba.{cand.ledger}(actorB);
            __CHECK__
        }}
        """)
    return _splice(_splice(template, "__CALLS__", "\n".join(calls)),
                   "__CHECK__", check)


def _replay_test(
    rel: MetamorphicRelation, cand: ReplayCandidate, target_contract: str,
) -> str:
    """One replay-idempotence test: the same op, run once and run twice. Pure."""
    ident = re.sub(r"[^A-Za-z0-9]", "_", rel.function)
    args = ", ".join(
        _arg_for(t, amount_expr="amount", actor_expr="actor")
        for t in cand.param_types
    )
    # A consume-once op very often takes NO arguments (`claim()`, `redeem()`),
    # and the hand-rolled `"{sig}", {args}` form then emitted a dangling
    # `abi.encodeWithSignature("claim()", )`, which solc rejects for the whole
    # project. Same emitter bug as the differential harness's injected call;
    # both go through one helper now. (#3689)
    encoded = _encode_call(cand.signature, args)
    return textwrap.dedent(f"""\
        /// @notice {rel.description}
        /// @dev precondition: {rel.precondition}
        /// @dev SpecIR: {rel.pretty_term}
        function testMetamorphic_replay_{ident}(uint256 seed) public {{
            uint256 amount = (seed % 1e18) + 1;

            {target_contract} once = new {target_contract}();
            {target_contract} twice = new {target_contract}();

            vm.startPrank(actor);
            (bool okOnce, ) = address(once).call(
                {encoded}
            );
            (bool okFirst, ) = address(twice).call(
                {encoded}
            );
            // The replay: same op, same arguments, same caller.
            (bool okReplay, ) = address(twice).call(
                {encoded}
            );
            vm.stopPrank();
            // The replay's OWN outcome is deliberately not the oracle: a correct
            // guard may revert or may no-op, and both are fine. The ledger is
            // what has to be unchanged.
            okReplay;

            // The first op has to have been viable on both instances before
            // "replaying it changed nothing" means anything.
            if (!okOnce || !okFirst) return;
            assertEq(
                once.{cand.ledger}(actor), twice.{cand.ledger}(actor),
                "{VIOLATION_TAG} replay-idempotence in {rel.function}"
            );
        }}
        """)


def _accrual_test(
    rel: MetamorphicRelation, cand: AccrualCandidate, target_contract: str,
) -> str:
    """One accrual-order test: the accrual just before the op, and just after. Pure."""
    def _op(run: str, who: str, amount: str) -> str:
        args = ", ".join(
            amount if i == cand.amount_index
            else _arg_for(t, amount_expr=amount, actor_expr=who)
            for i, t in enumerate(cand.param_types)
        )
        return (f"vm.prank({who});\n"
                f"ok = ok && _did(address({run}), {_encode_call(cand.signature, args)});")

    def _accrue(run: str) -> str:
        return f"ok = ok && _did(address({run}), {_encode_call(f'{cand.accrual}()', '')});"

    before = "\n".join(_op(run, "actor", "amountA") for run in _ACCRUAL_RUNS)
    after = "\n".join([
        _accrue("early"), _op("early", "actorB", "amountB"), _accrue("early"),
        _op("late", "actorB", "amountB"), _accrue("late"),
    ])
    checks = "\n".join(
        f'_same(address(early), address(late), "{getter}(address)", {who},\n'
        f'    "{VIOLATION_TAG} accrual-order in {rel.function}");'
        for getter in cand.getters for who in ("actor", "actorB")
    )
    ident = re.sub(r"[^A-Za-z0-9]", "_", f"{cand.accrual}_{rel.function}")
    template = textwrap.dedent(f"""\
        /// @notice {rel.description}
        /// @dev precondition: {rel.precondition}
        /// @dev SpecIR: {rel.pretty_term}
        function testMetamorphic_accrual_{ident}(
            uint256 seedA, uint256 seedB, uint256 span
        ) public {{
            uint256 amountA = (seedA % 1e24) + 1;
            uint256 amountB = (seedB % 1e24) + 1;
            {target_contract} early = new {target_contract}();
            {target_contract} late = new {target_contract}();
            bool ok = true;

            __BEFORE__
            // Something has to be due when the second op arrives.
            span = (span % 365 days) + 1;
            vm.warp(block.timestamp + span);
            vm.roll(block.number + span);
            __AFTER__

            // A revert in either run is a different question.
            if (!ok) return;
            __CHECKS__
        }}
        """)
    return _splice(_splice(_splice(
        template, "__BEFORE__", before), "__AFTER__", after), "__CHECKS__", checks)


#: Low level, so a getter another contract of the same source declares is left out
#: of the comparison instead of breaking the build of the whole project.
_ACCRUAL_HELPERS = """\
function _did(address target, bytes memory data) internal returns (bool ok) {
    (ok, ) = target.call(data);
}

function _same(
    address early, address late, string memory getter, address who, string memory tag
) internal {
    (bool okEarly, bytes memory a) = early.staticcall(abi.encodeWithSignature(getter, who));
    (bool okLate, bytes memory b) = late.staticcall(abi.encodeWithSignature(getter, who));
    if (!okEarly || !okLate || a.length != 32 || b.length != 32) return;
    assertEq(abi.decode(a, (uint256)), abi.decode(b, (uint256)), tag);
}
"""


def generate_metamorphic_suite(
    *,
    target_contract: str,
    import_path: str,
    relations: list[MetamorphicRelation],
    candidates: list[Candidate],
    source_text: str = "",
) -> str:
    """Render ``Metamorphic.t.sol``. Pure.

    Two fresh instances per relation, and what the two runs *do* is the relation:

    * split-equivalence — one op of size N against ``_SPLIT_PARTS`` of size
      N/parts. The amount is chosen divisible by the part count so the *test
      harness* introduces no rounding of its own; any difference is the
      protocol's, which is the whole point.
    * order-independence — the same two ops by two distinct actors, in both
      orders, with deliberately different sizes.
    * replay-idempotence — the op once against the op replayed.
    * accrual-order — the accrual just before the op against just after it.

    The assertion text is the SpecIR lowering, not hand-written Solidity: the
    relation is a ground term over the two runs' ledger accessors, so the
    existing Foundry backend expresses it unchanged.
    """
    pragma = _pragma_for(source_text) if source_text else "^0.8.0"
    test_import = (
        f'import {{Test}} from "./{SHIM_FILENAME}";'
        if needs_shim(pragma)
        else 'import {Test} from "forge-std/Test.sol";'
    )
    # Keyed by (relation family, function): one function can carry a relation
    # from more than one family, and a name-only index would hand the order test
    # a split candidate.
    by_key: dict[tuple[str, str], Candidate] = {}
    accruals: dict[str, AccrualCandidate] = {}
    for c in candidates:
        if isinstance(c, AccrualCandidate):
            # One op can face several accruals, so the function is not enough.
            accruals[f"met-accrual-{c.accrual}-{c.function}"] = c
            continue
        family = (
            "split-equivalence" if isinstance(c, SplitCandidate)
            else "order-independence" if isinstance(c, OrderCandidate)
            else "replay-idempotence"
        )
        by_key[(family, c.function)] = c

    tests: list[str] = []
    if any(rel.id in accruals for rel in relations):
        tests.append(_ACCRUAL_HELPERS)
    for rel in relations:
        if rel.id in accruals:
            tests.append(_accrual_test(rel, accruals[rel.id], target_contract))
            continue
        cand = by_key.get((rel.relation, rel.function))
        if cand is None:
            continue
        if isinstance(cand, SplitCandidate):
            tests.append(_split_test(rel, cand, target_contract))
        elif isinstance(cand, OrderCandidate):
            tests.append(_order_test(rel, cand, target_contract))
        elif isinstance(cand, ReplayCandidate):
            tests.append(_replay_test(rel, cand, target_contract))

    template = textwrap.dedent(f"""\
        // SPDX-License-Identifier: MIT
        // Auto-generated by audit-core (#3303, #3358, #3359): metamorphic
        // relations.
        //
        // The oracle is a TRANSFORMATION of the input sequence, not a property:
        // one op of size N must equal N ops of size 1; two independent ops must
        // commute; a consumed op replayed must be a no-op; accruing before an op
        // must equal accruing after it. Nothing had to be stated in advance for any of these to catch a bug.
        pragma solidity {pragma};

        {test_import}
        import {{{target_contract}}} from "{import_path}";
        import "{import_path}";

        contract MetamorphicTest is Test {{
            address internal actor = address(0xA11CE);
            // The second actor exists so order-independence can run two ops that
            // touch DISJOINT per-caller ledger slots. One actor twice is a
            // different relation.
            address internal actorB = address(0xB0B);

            __TESTS__
        }}
        """)
    return _splice(template, "__TESTS__", "\n".join(tests))


def _violation_note(relation: str, function: str) -> str:
    """What a violation of *relation* on *function* actually means. Pure.

    One note per family: "the relation did not hold" tells a reader nothing they
    can act on, and the families fail for entirely different reasons.
    """
    if relation == "order-independence":
        return (
            f"two independent {function}() calls by distinct actors credited a "
            f"different total depending on the order they ran in, so the "
            f"accounting depends on ordering and whoever orders the block picks "
            f"the outcome"
        )
    if relation == "replay-idempotence":
        return (
            f"replaying a consumed {function}() moved the ledger again, so the "
            f"op is not single use: the dedup guard is missing, or it does not "
            f"cover this path"
        )
    if relation == "accrual-order":
        return (
            f"calling the accrual just before {function}() left the accounts "
            f"different from calling it just after, at one timestamp: {function}() "
            f"changes a balance or a total before the accrual computed from it, so "
            f"its caller gains or loses what was due to someone else"
        )
    return (
        f"one {function}() of size N did not credit the same as "
        f"{_SPLIT_PARTS} of size N/{_SPLIT_PARTS}: rounding, per-call "
        f"fee math, or precision loss favours one path"
    )


def parse_violations(text: str) -> list[dict]:
    """Recover metamorphic violations from ``forge test`` output. Pure."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for m in re.finditer(rf"{VIOLATION_TAG}\s+(\S+)\s+in\s+(\w+)", text):
        key = (m.group(1), m.group(2))
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "relation": m.group(1),
            "function": m.group(2),
            "note": _violation_note(m.group(1), m.group(2)),
        })
    return out


def run_metamorphic(
    repo: Path, *, skip_tools: bool = False, timeout: int = 900,
) -> dict:
    """Execute the generated suite. A run that did not happen is not a pass."""
    repo = Path(repo)
    result: dict = {
        "tool": "forge test (metamorphic)", "ran": False, "ok": False,
        "skippedReason": "", "violations": [],
    }
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("forge"):
        result["skippedReason"] = "forge not found on PATH"
        return result
    if not (audit_core_test_dir(repo) / _SUITE_NAME).is_file():
        result["skippedReason"] = "no metamorphic suite generated"
        return result

    proc = run(
        ["forge", "test", "--match-contract", "MetamorphicTest",
         "--match-path", audit_core_test_rel(repo, "*")],
        cwd=repo, timeout=timeout,
    )
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    violations = parse_violations(text)
    executed = bool(re.search(r"\b\d+\s+tests?\s+(passed|failed)", text)) or bool(
        re.search(r"\[(PASS|FAIL)", text)
    )
    if not executed:
        result["skippedReason"] = (
            "forge executed no metamorphic test (build failure, or nothing "
            "matched the suite path). That is 'not run', not 'relation holds'"
        )
        return result
    result["ran"] = True
    result["violations"] = violations
    result["ok"] = not violations
    return result


def run_metamorphic_harness(
    repo: Path,
    *,
    target_contract: str = "",
    import_path: str = "",
    source_text: str = "",
    state_machine: dict | None = None,
    families: Sequence[str] | None = None,
    enabled: bool = False,
    execute: bool = True,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Derive the relations and, when explicitly enabled, generate + run them.

    ``enabled`` defaults to False on purpose — see the module docstring. With it
    off the relations are still *derived and reported*, so an auditor can read
    what would be asserted and on which functions; nothing is written into the
    target's test tree and nothing is claimed about the code.

    ``families`` narrows which relations are derived (default: all).
    ``state_machine`` is ``state-machine-analysis.json``: replay-idempotence
    reuses its terminal-state transitions as consume-once markers rather than
    re-deriving lifecycle state with a second heuristic. Absent, the source scan
    is the fallback and nothing fails.
    """
    repo = Path(repo)
    chosen = _selected(families)
    relations, rejections = derive_relations(
        source_text or "", state_machine=state_machine, families=chosen,
    )
    report = applicability_report(
        relations, rejections, enabled=enabled, families=chosen,
        candidate_counts=family_candidate_counts(
            source_text or "", state_machine=state_machine, families=chosen),
    )
    report["generated"] = False
    report["suite"] = ""

    if not enabled:
        report["skippedReason"] = (
            "every metamorphic relation is opt-in until its false-positive rate "
            "is measured by execution across the corpus; relations derived and "
            "reported, nothing asserted"
        )
    elif not chosen:
        report["skippedReason"] = (
            "no known relation family was selected. Pick from: "
            + ", ".join(IMPLEMENTED)
        )
    elif not relations:
        report["skippedReason"] = (
            "no function satisfies a precondition of the selected relation(s): "
            "an amount parameter reaching a ledger write for split-equivalence, "
            "a msg.sender keyed credit for order-independence, a consume once "
            "marker plus a readable ledger for replay-idempotence, an accrual "
            "anyone may call next to such a credit for accrual-order"
        )
    elif not target_contract or not import_path:
        report["skippedReason"] = "no target contract supplied"
    else:
        pragma = _pragma_for(source_text)
        harness_dir = audit_core_test_dir(repo)
        harness_dir.mkdir(parents=True, exist_ok=True)
        if needs_shim(pragma):
            write_text(harness_dir / SHIM_FILENAME, shim_source(pragma))
        candidates = find_candidates(
            source_text, state_machine=state_machine, families=chosen,
        )
        write_text(harness_dir / _SUITE_NAME, generate_metamorphic_suite(
            target_contract=target_contract, import_path=import_path,
            relations=relations, candidates=candidates, source_text=source_text,
        ))
        report["generated"] = True
        report["suite"] = audit_core_test_rel(repo, _SUITE_NAME)
        report["skippedReason"] = ""
        _log(
            f"generated {len(relations)} relation(s) across "
            f"{len({r.relation for r in relations})} family/families"
        )

    campaign = (
        run_metamorphic(repo, skip_tools=skip_tools)
        if execute and report["generated"]
        else {
            "tool": "forge test (metamorphic)", "ran": False, "ok": False,
            "skippedReason": report.get("skippedReason") or "suite not executed",
            "violations": [],
        }
    )
    report["campaign"] = campaign
    report["violations"] = campaign.get("violations", [])
    report["summary"]["violationCount"] = len(report["violations"])
    report["summary"]["verdict"] = (
        "relation holds" if campaign.get("ran") and campaign.get("ok")
        else "violations found" if campaign.get("ran")
        else "not run: result unknown, NOT clean"
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "metamorphic.json", json.dumps(report, indent=2) + "\n",
        )
    return report
