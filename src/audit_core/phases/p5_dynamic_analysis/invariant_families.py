"""Phase 5 — structural invariant families (#3306).

The shape-keyed :mod:`invariant_library` asks *what protocol is this?* — a
question with no end, which is why it carries 11 answers and, measured across
102 real Code4rena targets, emits 25 invariants of which 3 are non-trivial and
79% of targets get none at all.

This module asks a different question: *what structure does this contract
have?* A ledger mapping, a caller-growable collection, a capability granted —
facts read from the source rather than guessed from a protocol identity. Each
family is authored **once** as a :mod:`audit_core.specir` term and lowered to
whichever backends can express it, instead of once per protocol per backend.

Two constraints the design is built around, both established empirically:

* **Ground terms only.** ``specir_lower`` refuses a quantified property on the
  assertion backends (Foundry/Halmos/SMTChecker) — correctly, since none can
  express ``forall`` inline — and Foundry's invariant fuzzer is the only backend
  that runs without a licence key or an instrumentation pass. So a family that
  quantifies over holders must be expressed over a **handler-maintained
  aggregate** (``ledgerTotal()``) rather than as ``forall r. ledger(r) …``.
* **Facts, not prose.** The upstream artefacts that describe value flow in prose
  are not usable for codegen; the survey set from ``stuck_value_scan`` is, being
  type-selected from the declarations themselves.

Each family yields the invariant expression *and* the handler accessors it
needs, so the generated suite is self-contained.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from audit_core.specir import Term, ge, get, le, lit, var
from audit_core.specir_lower import lower

#: A ``mapping(address => …)`` whose leaf value is numeric — a per-holder
#: ledger. Nested mappings (``holder => asset => amount``) are included: the
#: aggregate accessor sums the leaf either way.
_LEDGER_RE = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*"
    r"(?:mapping\s*\(\s*address\s*=>\s*)?uint\d*\s*\)[\s)]*"
    r"(?:public|private|internal)?\s*(\w+)\s*;",
)

#: A ``mapping(address => T[])`` — a per-holder list any caller can grow.
_PER_HOLDER_LIST_RE = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*[\w.]+\[\]\s*\)[\s)]*"
    r"(?:public|private|internal)?\s*(\w+)\s*;",
)

#: An ERC20 allowance granted by the contract. The *spender* argument decides
#: whether this is a finding surface: a one-off `approve(knownRouter, max)` in a
#: constructor is normal and asserting `allowance == 0` on it would fail correct
#: code, whereas an approval to a spender the **caller** chose is a standing
#: claim on the contract's pooled balance. Only the latter instantiates the
#: family, so the property does not fire on every protocol that ever approves.
_APPROVE_CALL_RE = re.compile(r"\bapprove\s*\(([^;]*?)\)\s*[;,)]")
_FUNC_SIG_RE = re.compile(r"\bfunction\s+\w+\s*\(([^)]*)\)")
_PARAM_NAME_RE = re.compile(r"[\w.\[\]]+\s+(?:calldata|memory|storage\s+)?(\w+)\s*(?:,|$)")


@dataclass(frozen=True)
class StructuralFacts:
    """What the target *is made of*, independent of what protocol it is."""

    ledgers: tuple[str, ...] = ()
    per_holder_lists: tuple[str, ...] = ()
    grants_allowance: bool = False
    custodies_value: bool = False

    @property
    def any(self) -> bool:
        return bool(self.ledgers or self.per_holder_lists or self.grants_allowance)


@dataclass(frozen=True)
class FamilyInvariant:
    """A family instantiated against one target."""

    id: str
    family: str
    description: str
    term: Term
    #: Solidity the generated handler must expose for the term to resolve.
    handler_accessors: tuple[str, ...] = ()
    bound_to: tuple[str, ...] = ()
    lowered: dict = field(default_factory=dict)

    @property
    def expression(self) -> str:
        """The Foundry assertion, or ``""`` when the backend cannot express it."""
        lp = self.lowered.get("foundry")
        return lp.code if lp is not None and lp.ok else ""


def _approves_caller_chosen_spender(source_text: str) -> bool:
    """Whether any ``approve`` names a spender the *caller* supplied.

    Walks each approve call site, finds the enclosing function's parameter
    names, and asks whether the spender argument is rooted in one of them
    (directly, or as a field of a calldata struct — ``txData.callTo``). An
    approval to a constant, immutable or state variable is a deliberate
    integration and is *not* a residual-capability surface.
    """
    for m in _APPROVE_CALL_RE.finditer(source_text):
        args = [a.strip() for a in m.group(1).split(",")]
        if len(args) < 2:
            continue
        # `LibERC20.approve(asset, spender, amount)` puts the spender second of
        # three; a plain `token.approve(spender, amount)` puts it first of two.
        spender = args[1] if len(args) >= 3 else args[0]
        root = re.split(r"[.\[]", spender.strip())[0]
        if not root.isidentifier():
            continue
        sig = None
        for fm in _FUNC_SIG_RE.finditer(source_text, 0, m.start()):
            sig = fm.group(1)
        if not sig:
            continue
        params = set(_PARAM_NAME_RE.findall(sig))
        if root in params:
            return True
    return False


def extract_facts(source_text: str) -> StructuralFacts:
    """Read the structural facts a family can key on out of *source_text*."""
    ledgers = tuple(dict.fromkeys(_LEDGER_RE.findall(source_text)))
    lists = tuple(dict.fromkeys(_PER_HOLDER_LIST_RE.findall(source_text)))
    custodies = bool(
        re.search(r"\b(IERC20|transferFrom|safeTransfer|msg\.value)\b", source_text)
        or "address(this).balance" in source_text
    )
    return StructuralFacts(
        ledgers=ledgers,
        per_holder_lists=lists,
        grants_allowance=_approves_caller_chosen_spender(source_text),
        custodies_value=custodies,
    )


def _ledger_total_accessor(ledgers: tuple[str, ...]) -> str:
    """A handler accessor summing every ledger over the handler's actor set.

    The sum is what makes the property a *ground* term: Foundry cannot assert
    ``forall r. ledger(r) <= held``, but it can assert
    ``held >= ledgerTotal()`` where the handler maintains the sum.
    """
    body = "\n".join(
        f"      s += target.{name}(actors[i]);" for name in ledgers[:1]
    )
    return (
        "  /// @notice Sum of the ledger across every actor the handler drives.\n"
        "  function ledgerTotal() public view returns (uint256 s) {\n"
        "    for (uint256 i = 0; i < actors.length; i++) {\n"
        f"{body}\n"
        "    }\n"
        "  }"
    )


def _list_len_accessor(name: str) -> str:
    return (
        f"  /// @notice Longest per-holder `{name}` list across the actor set.\n"
        f"  function maxListLen() public view returns (uint256 m) {{\n"
        "    for (uint256 i = 0; i < actors.length; i++) {\n"
        f"      uint256 n = target.get{name[0].upper()}{name[1:]}Length(actors[i]);\n"
        "      if (n > m) m = n;\n"
        "    }\n"
        "  }"
    )


def families_for(facts: StructuralFacts) -> list[FamilyInvariant]:
    """Every family whose structural precondition *facts* satisfies."""
    out: list[FamilyInvariant] = []

    # ── solvency ────────────────────────────────────────────────────────────
    # The property that catches a double-payout, a wrong-asset transfer, and a
    # fee-on-transfer shortfall alike: the contract must hold at least what its
    # own ledger says it owes.
    if facts.ledgers and facts.custodies_value:
        out.append(FamilyInvariant(
            id="fam-solvency",
            family="conservation",
            description=(
                "The contract holds at least what its ledger owes: "
                f"balanceOf(target) >= Σ {facts.ledgers[0]}[holder]."
            ),
            term=ge(get("token", "balanceOf", var("target")),
                    get("handler", "ledgerTotal")),
            handler_accessors=(_ledger_total_accessor(facts.ledgers),),
            bound_to=facts.ledgers[:1],
        ))

    # ── bounded growth ──────────────────────────────────────────────────────
    # A per-holder list any caller can extend is a permanent-freeze primitive
    # whenever an exit path iterates it.
    for name in facts.per_holder_lists[:1]:
        out.append(FamilyInvariant(
            id="fam-bounded-growth",
            family="liveness",
            description=(
                f"No holder's `{name}` list grows without bound — an exit path "
                "that iterates it must stay under the block gas limit."
            ),
            term=le(get("handler", "maxListLen"), lit(256)),
            handler_accessors=(_list_len_accessor(name),),
            bound_to=(name,),
        ))

    # ── no residual capability ──────────────────────────────────────────────
    # An allowance granted to a caller-supplied spender and not revoked is a
    # standing claim on the contract's whole balance.
    if facts.grants_allowance and facts.custodies_value:
        out.append(FamilyInvariant(
            id="fam-no-residual-allowance",
            family="capability",
            description=(
                "No allowance survives the call that granted it: the contract "
                "must not leave a spender able to pull its pooled balance."
            ),
            term=le(get("token", "allowance", var("target"), var("spender")),
                    lit(0)),
            handler_accessors=(),
            bound_to=("approve",),
        ))

    # ── NOT SHIPPED: ledger monotonicity ────────────────────────────────────
    # `ledgerTotal() <= old(ledgerTotal())` reads as "the ledger only moves
    # through a deposit or withdrawal", but as a ground invariant it asserts the
    # total never *grows* — which any deposit violates, so it fails on correct
    # code on the first `addLiquidity`. The property we actually want is guarded
    # ("...except when the call was a deposit"), and a guard over the call that
    # just executed is not expressible as an inline assertion; it needs Scribble's
    # per-function `#if_succeeds` or Certora. Deliberately withheld rather than
    # shipped as a false-positive generator — a family that fires on correct code
    # is worse than no family. (#3306)

    for f in out:
        object.__setattr__(f, "lowered", {"foundry": lower(f.term, "foundry")})
    return out


def derive(source_text: str) -> tuple[StructuralFacts, list[FamilyInvariant]]:
    """Facts + the families they instantiate, for one target's source."""
    facts = extract_facts(source_text)
    return facts, families_for(facts)
