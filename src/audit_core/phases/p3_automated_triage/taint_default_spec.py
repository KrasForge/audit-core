"""Phase 3 — a derivable default sources/sinks spec for the taint join. (#3324)

Two things made `taint_scan` undecidable on almost every real run.

**The calling convention is undiscoverable.** Slither's ``--print
data-dependency`` emits **two naming forms in one output**: function parameters
and locals as **bare** names (``txData``, ``amount``), state variables as
**qualified** ones (``TransactionManager.routerBalances``). Sources must
therefore be bare and sinks qualified. Three attempts were needed to find that on
a real run — all-bare matched nothing, all-qualified matched nothing, only the
mixed form worked — and the error text actively misdirected, naming a third form
(``Contract.function:var``) that does not work at all.

**There was no default.** #3280 declined to infer sources/sinks from the p1
artefacts, and was right to: ``value-flow.json`` and ``actors.json`` are
*site*-level (``{file, line, externalCall}``, trust boundaries as prose) while
the join needs *variable* names, so mapping one to the other is a real inference
pass rather than a parameter hand-off.

That objection does not apply here. The **AST gives parameter names directly** —
reading `function prepare(InvariantTransactionData calldata invariantData,
uint256 amount)` yields `invariantData` and `amount` as a fact, not an inference
— and the value-holding state is already selected by type for the structural
families. So the common case is derivable:

* **sources** — the parameters of externally callable, state-changing functions,
  emitted **bare**;
* **sinks** — the contract's value-holding state, emitted **qualified**.

A derived spec is a *default*, not a claim to completeness: it is what makes a
run decidable instead of UNDECIDED, and an explicit spec always wins.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_CONTRACT_DECL = re.compile(r"\bcontract\s+(\w+)")
_FUNC_DECL = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)[{;]")

#: Parameter names that are never attacker-influenced in a useful sense, or are
#: so common they would swamp the join.
_UNINTERESTING_PARAMS = frozenset({"", "_", "self"})


@dataclass(frozen=True, slots=True)
class DefaultSpec:
    """A derived spec, plus what it was derived from.

    ``sources`` are bare names and ``sinks`` are ``Contract.state`` — the two
    forms Slither actually emits. Keeping them in one object stops a caller from
    getting the pairing wrong, which is the whole failure this addresses.
    """

    sources: tuple[str, ...] = ()
    sinks: tuple[str, ...] = ()
    derivedFrom: str = ""

    @property
    def decidable(self) -> bool:
        """Whether the join has something to join. Both halves are required."""
        return bool(self.sources and self.sinks)


def _blank_comments(text: str) -> str:
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def _param_names(raw: str) -> list[str]:
    """Parameter *names* from a signature — the fact the AST gives directly."""
    out: list[str] = []
    for part in raw.split(","):
        toks = [
            t for t in part.replace("\n", " ").split()
            if t not in {"memory", "calldata", "storage", "payable", "indexed"}
        ]
        if len(toks) < 2:
            continue  # nameless parameter: a type with no binding
        name = toks[-1]
        if name not in _UNINTERESTING_PARAMS and name.isidentifier():
            out.append(name)
    return out


def entrypoint_params(text: str) -> list[str]:
    """Bare parameter names of externally callable, state-changing functions.

    Bare because that is the form Slither emits for parameters and locals. View
    and pure functions are excluded: their parameters cannot reach a state write,
    so including them only adds names that match nothing.
    """
    src = _blank_comments(text)
    names: list[str] = []
    seen: set[str] = set()
    for m in _FUNC_DECL.finditer(src):
        mods = m.group(3)
        if not re.search(r"\b(external|public)\b", mods):
            continue
        if re.search(r"\b(view|pure)\b", mods):
            continue
        for name in _param_names(m.group(2)):
            if name not in seen:
                seen.add(name)
                names.append(name)
    return names


#: A state mapping whose leaf is not numeric — a *commitment* rather than a
#: balance (`mapping(bytes32 => bytes32) variantTransactionData`). Attacker input
#: reaching one of these is a state-key write, which is exactly the flow shape
#: the issue observed on Connext, so it belongs in the sink set alongside the
#: value ledgers.
_COMMITMENT_DECL = re.compile(
    r"\bmapping\s*\(\s*[\w.]+\s*=>\s*"
    r"(?:mapping\s*\(\s*[\w.]+\s*=>\s*)?"
    r"(?!uint\d*\s*\)|int\d*\s*\))([\w.]+(?:\[\])?)\s*\)\s*\)?\s*"
    r"(?:public|internal|private)?\s*(\w+)\s*;",
)


def value_state_sinks(text: str) -> list[str]:
    """``Contract.state`` for each security-sensitive state variable.

    Qualified because that is the form Slither emits for state variables. Two
    kinds are included:

    * **value ledgers** — selected by type, reusing the extraction the structural
      families use, so this is the contract's actual value surface rather than a
      name guess;
    * **commitment mappings** — a non-numeric leaf, where attacker input reaching
      the key or the value is a state-key write. On Connext all three observed
      flows landed on ``variantTransactionData``, which a value-only sink set
      would have missed entirely.
    """
    from audit_core.frontend import parse_sources
    from audit_core.phases.p1_fingerprinting.custody_structure import find_ledgers

    src = _blank_comments(text)
    cm = _CONTRACT_DECL.search(src)
    if not cm:
        return []
    contract = cm.group(1)
    names = [led.name for led in find_ledgers(text, "")]
    for m in _COMMITMENT_DECL.finditer(src):
        name = m.group(2)
        if name not in names:
            names.append(name)
    # A file often starts with an interface, so the first contract is not always the owner.
    owned = [f"{c.name}.{v.name}" for unit in parse_sources([("", text)])
             for c in unit.contracts for v in c.state_vars if v.name in names]
    return owned or [f"{contract}.{n}" for n in names]


def derive_default_spec(sources: list[tuple[str, str]]) -> DefaultSpec:
    """The default spec for a repo's ``(rel, text)`` sources. Pure.

    Returns an *undecidable* spec (one half empty) rather than a half-spec: the
    join needs both, and handing back sources with no sinks would reproduce the
    all-unmatched case this exists to avoid.
    """
    params: list[str] = []
    sinks: list[str] = []
    seen_p: set[str] = set()
    seen_s: set[str] = set()
    for _rel, text in sources:
        for name in entrypoint_params(text):
            if name not in seen_p:
                seen_p.add(name)
                params.append(name)
        for qualified in value_state_sinks(text):
            if qualified not in seen_s:
                seen_s.add(qualified)
                sinks.append(qualified)

    return DefaultSpec(
        sources=tuple(params),
        sinks=tuple(sinks),
        derivedFrom=(
            f"{len(params)} entrypoint parameter(s) as bare-name sources and "
            f"{len(sinks)} value-holding state variable(s) as Contract.qualified "
            f"sinks, read from the AST, not inferred from the site-level p1 "
            f"artefacts (#3280's objection does not apply to parameter names)"
        ),
    )


#: The correct statement of the calling convention, used in every place that
#: previously named the third form that does not work.
#:
#: The last sentence used to read "There is no `Contract.function:var` form",
#: which is false: that is precisely the form `assign_facts_from_dfg` builds,
#: every name in the message's own graph sample has it, and `_expand_against_
#: graph` matches it exactly when a caller supplies one. The convention is
#: about the SUFFIX a name is matched on, so say that instead of denying a form
#: the reader can see in the sample two lines below. (#3701)
SPEC_CONVENTION = (
    "Slither's data-dependency output uses TWO naming forms: function "
    "parameters and locals appear BARE (`amount`), state variables appear "
    "QUALIFIED (`TransactionManager.routerBalances`). So sources must be bare "
    "and sinks must be `Contract.stateVar`, e.g. "
    '{"sources": ["amount"], "sinks": ["TransactionManager.routerBalances"]}. '
    "Mixing the forms up matches nothing. Graph nodes themselves are scoped as "
    "`Contract.function:name` (`ArbiFluxToken.lock:amount`, "
    "`ArbiFluxToken.lock:ArbiFluxToken.addressLocks`) and a supplied name is "
    "matched against the part after the colon, so a fully scoped name also "
    "works, and matches that one node only."
)
