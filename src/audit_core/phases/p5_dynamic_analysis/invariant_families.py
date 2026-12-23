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

**The family set is closed.** Three families ship, and a fourth is not planned.
Bucketing the 79 generic-oracle-reachable bugs in the Web3Bugs ground truth by
observable consequence, ~59 are reachable by a consequence-observing family —
12% of all 480 bugs. That is the hard ceiling, however many families are written,
and the residue reads mostly like mislabelled S-class ("sortVaultsByDelta doesn't
work as expected" is a spec bug, not a generic property). The shipped three cover
the largest consequence bucket (43% of L) honestly and cheaply.

Two conditions gate any addition, both learned the hard way here:

* **A measured false-positive rate first.** ``fam-no-residual-allowance``
  initially matched any ``approve`` and fired on 73% of the corpus; narrowed to
  caller-chosen spenders it fires on 21%. Only the measurement caught that.
* **Refuse what cannot be expressed.** ``fam-ledger-conserved``
  (``ledgerTotal() <= old(ledgerTotal())``) asserts the ledger never grows, which
  any deposit violates. The property actually wanted is guarded, and a guard over
  the call that just executed is not an inline assertion — so it was withheld
  entirely rather than shipped as a false-positive generator.

Effort that would go into a fourth family belongs in the **regression net**
(:mod:`~audit_core.phases.p5_dynamic_analysis.regression_properties`), where the
property comes from a confirmed finding and needs no taxonomy at all. (#3304)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from audit_core.specir import Term, ge, get, le, lit, var
from audit_core.specir_lower import lower
from audit_core.specir_resolve import getters

#: A ``mapping(address => …)`` whose leaf value is numeric — a per-holder
#: ledger. Nested mappings (``holder => asset => amount``) are included: the
#: aggregate accessor reads the row of the custodied asset.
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

#: The `assert(<expr>);` shell `specir_lower` wraps a ground term in.
_ASSERT_WRAPPER = re.compile(r"^assert\(\s*(.*?)\s*\)\s*;$", re.S)

#: A public accessor naming the token this contract custodies, so the solvency
#: family can read the held balance from the handler instead of referring to a
#: `token` identifier that exists nowhere in the generated suite.
_TOKEN_ACCESSOR_RE = re.compile(
    r"\b(?:IERC20|IERC20Metadata|ERC20|address)\s+public\s+(?:immutable\s+)?"
    r"(\w*(?:[Tt]oken|[Aa]sset|[Uu]nderlying)\w*)\s*[;=]"
    r"|\bfunction\s+(asset|token|underlying)\s*\(\s*\)\s*[^{;]*returns",
)
_PARAM_NAME_RE = re.compile(r"[\w.\[\]]+\s+(?:calldata|memory|storage\s+)?(\w+)\s*(?:,|$)")


@dataclass(frozen=True)
class StructuralFacts:
    """What the target *is made of*, independent of what protocol it is."""

    ledgers: tuple[str, ...] = ()
    per_holder_lists: tuple[str, ...] = ()
    grants_allowance: bool = False
    custodies_value: bool = False
    #: The public accessor naming the custodied token (``token``/``asset``/…), or
    #: ``""`` when the contract custodies native ETH or exposes none. The
    #: solvency family needs a *resolvable* held-balance side: an expression
    #: referring to a bare ``token`` identifier compiles nowhere in the generated
    #: suite. (#3304)
    token_accessor: str = ""
    holds_native: bool = False
    #: How many keys the first ledger's getter takes: 1 for ``holder => amount``, 2 for
    #: ``holder => asset => amount``.
    ledger_keys: int = 1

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
    def assertion(self) -> str:
        """The raw Foundry lowering, ``assert(<expr>);``."""
        lp = self.lowered.get("foundry")
        return lp.code if lp is not None and lp.ok else ""

    @property
    def expression(self) -> str:
        """The **boolean expression**, unwrapped from the ``assert(…);`` lowering.

        ``Invariant.expression`` is embedded as ``assertTrue(<expr>, "id")``, so
        handing it the wrapped statement produced
        ``assertTrue(assert((a >= b));, "id")`` — a syntax error that broke
        ``forge build`` for the *whole repository*, since the generated suite
        lands inside the target's own ``test`` tree. Unwrap here rather than at
        each call site, so no consumer can get it wrong. (#3304)
        """
        code = self.assertion.strip()
        m = _ASSERT_WRAPPER.match(code)
        return m.group(1) if m else code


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


def facts_from_custody(custody: dict, source_text: str = "") -> StructuralFacts:
    """Build the facts from ``value-flow.json``'s **structured** custody. (#3323)

    The families re-derived value-holding state from source because custody was a
    display string with no ledger name in it. Now that ``valueCustody.ledgers``
    carries the name, type and credit/debit sites, consume it — one producer owns
    the extraction and the family binds to the same ledger the rest of the
    pipeline is talking about.

    ``source_text`` still supplies the facts custody does not model (the
    caller-chosen approval, the per-holder list). An empty or structure-less
    custody block falls back to :func:`extract_facts` entirely, so a run against
    an older artifact is unchanged rather than silently factless.
    """
    ledgers = (custody or {}).get("ledgers")
    if not isinstance(ledgers, list) or not ledgers:
        return extract_facts(source_text)

    names = tuple(
        str(x.get("name"))
        for x in ledgers
        if isinstance(x, dict) and x.get("name")
        # Only a *keyed* ledger aggregates over holders; a scalar total is not a
        # per-holder claim and summing it over the actor set would be nonsense.
        and x.get("keyPath")
    )
    assets = (custody or {}).get("custodiedAssets") or []
    kinds = {a.get("kind") for a in assets if isinstance(a, dict)}
    base = extract_facts(source_text)
    return StructuralFacts(
        ledgers=names or base.ledgers,
        per_holder_lists=base.per_holder_lists,
        grants_allowance=base.grants_allowance,
        custodies_value=bool(kinds) or base.custodies_value,
        token_accessor=base.token_accessor,
        holds_native=("native" in kinds) or base.holds_native,
    )


def extract_facts(source_text: str) -> StructuralFacts:
    """Read the structural facts a family can key on out of *source_text*."""
    ledgers = tuple(dict.fromkeys(_LEDGER_RE.findall(source_text)))
    lists = tuple(dict.fromkeys(_PER_HOLDER_LIST_RE.findall(source_text)))
    custodies = bool(
        re.search(r"\b(IERC20|transferFrom|safeTransfer|msg\.value)\b", source_text)
        or "address(this).balance" in source_text
    )
    tm = _TOKEN_ACCESSOR_RE.search(source_text)
    return StructuralFacts(
        ledgers=ledgers,
        per_holder_lists=lists,
        grants_allowance=_approves_caller_chosen_spender(source_text),
        custodies_value=custodies,
        token_accessor=(tm.group(1) or tm.group(2)) if tm else "",
        holds_native=bool(
            re.search(r"\bmsg\.value\b|\breceive\s*\(\s*\)\s*external", source_text)
            or "address(this).balance" in source_text
        ),
    )


def _ledger_total_accessor(facts: StructuralFacts) -> str:
    """A handler accessor summing every ledger over the handler's actor set.

    The sum is what makes the property a *ground* term: Foundry cannot assert
    ``forall r. ledger(r) <= held``, but it can assert
    ``held >= ledgerTotal()`` where the handler maintains the sum.
    """
    # The zero address is the usual key for the native asset.
    asset = f"address(target.{facts.token_accessor}())" if facts.token_accessor else "address(0)"
    keys = "actors[i]" if facts.ledger_keys == 1 else f"actors[i], {asset}"
    body = "\n".join(
        f"      s += target.{name}({keys});" for name in facts.ledgers[:1]
    )
    return (
        "  /// @notice Sum of the ledger across every actor the handler drives.\n"
        "  function ledgerTotal() public view returns (uint256 s) {\n"
        "    for (uint256 i = 0; i < actors.length; i++) {\n"
        f"{body}\n"
        "    }\n"
        "  }"
    )


def _held_total_accessor(facts: StructuralFacts) -> str:
    """A handler accessor for what the contract actually holds.

    Resolved through the target's own public accessor when it names a token, and
    through its ETH balance otherwise — so the expression names only identifiers
    that exist in the generated suite.
    """
    if facts.token_accessor:
        return (
            "  /// @notice What the target actually custodies, read through its\n"
            f"  /// own `{facts.token_accessor}()` accessor.\n"
            "  function heldTotal() public view returns (uint256) {\n"
            "    return IERC20Like(address(target."
            f"{facts.token_accessor}())).balanceOf(address(target));\n"
            "  }"
        )
    return (
        "  /// @notice What the target actually custodies (native ETH).\n"
        "  function heldTotal() public view returns (uint256) {\n"
        "    return address(target).balance;\n"
        "  }"
    )


#: The minimal interface `_held_total_accessor` needs when it reads an ERC20
#: balance. Emitted alongside the handler so it does not depend on the target
#: importing any particular IERC20.
IERC20_LIKE = (
    "interface IERC20Like {\n"
    "    function balanceOf(address) external view returns (uint256);\n"
    "    function approve(address, uint256) external returns (bool);\n"
    "}"
)


def fund_actors_accessor(token_accessor: str) -> str:
    """A handler entry point that gives every actor a token balance + allowance.

    Without it the whole campaign is **vacuous** on any token-custody protocol:
    the handler pranks an actor with a zero token balance, the target's
    ``transferFrom`` reverts, the handler swallows it, and the ledger never moves
    — so every conservation invariant holds trivially and a 0-violation run means
    nothing at all. That is the same empty-≠-clean failure the rest of the
    pipeline is held to, hiding inside a green fuzz campaign.

    ``deal`` writes the balance slot directly (forge-std StdCheats), so it works
    against a token the harness did not deploy. External, not constructor-run, so
    the suite can wrap it in try/catch: a token whose balance slot ``deal`` cannot
    find must degrade to the old vacuous-but-building behaviour, not break the
    build. (#3304)
    """
    return (
        "  /// @notice Give every actor a token balance and an allowance, so the\n"
        "  /// campaign exercises the value paths instead of bouncing off\n"
        "  /// zero-balance reverts. Called from the suite's setUp under\n"
        "  /// try/catch.\n"
        "  function fundActors() external {\n"
        f"    address _tok = address(target.{token_accessor}());\n"
        "    for (uint256 i = 0; i < actors.length; i++) {\n"
        "      deal(_tok, actors[i], 1e24);\n"
        "      vm.prank(actors[i]);\n"
        # Low-level, result ignored: a token that does not implement `approve`
        # (or returns nothing, USDT-style) must not abort funding for every other
        # actor. The whole call runs under one try/catch in setUp, so a single
        # revert here would silently return the campaign to vacuous.
        "      (bool _ok, ) = _tok.call(abi.encodeWithSignature(\n"
        "        \"approve(address,uint256)\", address(target), type(uint256).max));\n"
        "      _ok;\n"
        "    }\n"
        "  }"
    )


def _length_getter(name: str) -> str:
    return f"get{name[0].upper()}{name[1:]}Length"


def _list_len_accessor(name: str) -> str:
    return (
        f"  /// @notice Longest per-holder `{name}` list across the actor set.\n"
        f"  function maxListLen() public view returns (uint256 m) {{\n"
        "    for (uint256 i = 0; i < actors.length; i++) {\n"
        f"      uint256 n = target.{_length_getter(name)}(actors[i]);\n"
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
    # Both sides live on the **handler**. The held side used to be
    # `token.balanceOf(target)`, but `token` is declared nowhere in the generated
    # suite, so the assertion referred to a free identifier and the file did not
    # compile — and `_demote_uncompilable` only inspects `target.<member>`, so
    # nothing caught it. Reading the held balance through a handler accessor keeps
    # the term ground *and* resolvable. (#3304)
    if facts.ledgers and facts.custodies_value and (
        facts.token_accessor or facts.holds_native
    ):
        held = (
            f"the balance of `{facts.token_accessor}`"
            if facts.token_accessor else "its ETH balance"
        )
        out.append(FamilyInvariant(
            id="fam-solvency",
            family="conservation",
            description=(
                f"The contract holds at least what its ledger owes: {held} "
                f">= Σ {facts.ledgers[0]}[holder]."
            ),
            term=ge(get("handler", "heldTotal"), get("handler", "ledgerTotal")),
            handler_accessors=(
                _held_total_accessor(facts),
                _ledger_total_accessor(facts),
            ),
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
                f"No holder's `{name}` list grows without bound: an exit path "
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


def callable_facts(
    facts: StructuralFacts, source_text: str, target: str = "",
) -> StructuralFacts:
    """*facts* with only the members that a handler can call on *target*.

    The handler reads the ledger, the list length and the token through ``target.x()``. The
    facts name what the source declares, which includes private mappings and members of a
    struct, and there is a list-length getter only if the author wrote one. One call to a member that is not there fails the build of the target's whole
    test folder.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import _primary_contract

    known = getters(source_text, target or _primary_contract(source_text, ""))
    if known is None:
        return facts
    flat = tuple(n for n in facts.ledgers if (n, 1) in known)
    nested = tuple(n for n in facts.ledgers if (n, 2) in known)
    return replace(
        facts,
        ledgers=flat + nested,
        ledger_keys=1 if flat else 2,
        per_holder_lists=tuple(
            n for n in facts.per_holder_lists if (_length_getter(n), 1) in known),
        token_accessor=facts.token_accessor if (facts.token_accessor, 0) in known else "",
    )


def derive(
    source_text: str, target: str = "",
) -> tuple[StructuralFacts, list[FamilyInvariant]]:
    """Facts + the families they instantiate, for one target's source."""
    facts = callable_facts(extract_facts(source_text), source_text, target)
    return facts, families_for(facts)
