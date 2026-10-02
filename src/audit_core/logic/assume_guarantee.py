"""Assume-guarantee interface contracts over the existing assumption inventory (#3364).

audit-core catalogued assumptions richly and did nothing with them. Four
producers built the inventory — ``return_value_assumptions``
(``composability-assumptions.json``), ``assumption_liveness_analysis``'s ledger,
``boundary_analysis``' per-boundary assumptions, and the
``token_compatibility_matrix`` — and every one of them stopped at a *list*. No
row was ever paired with the guarantee that would make it true, checked against
the callee that owes it, or discharged. A grep for any ``(assume, guarantee)``
representation found prose only. An assumption list is not assume-guarantee
reasoning; it is a to-do note that nobody owns.

This is the missing representation plus the discharge step, and nothing more:

* **Representation.** :class:`InterfaceContract` is the ``(component, assume,
  guarantee)`` triple. ``assume`` is the caller-side assumption exactly as an
  existing producer already recorded it — nothing is re-detected here — and
  ``guarantee`` is what the callee has to provide for that assumption to hold.
* **Discharge, two cases.** An **internal** callee (a contract in the audited
  tree) owes a guarantee that can be checked, so :func:`discharge_contracts`
  runs the machine-checkable fragment against the callee's own body: a callee
  that establishes it discharges the contract, one that demonstrably does not
  is a finding. An **external** callee's guarantee is undischargeable by
  definition, so it becomes a :class:`ResidualTrustAssumption` that must reach
  the report ("this holds *if* the integrated protocol behaves") rather than
  being dropped.
* **Undecided is residual, never discharged.** Every path that cannot decide —
  no callee body, a guarantee outside the checkable fragment, an unresolvable
  receiver — resolves to a residual trust assumption. ``verified`` is set only
  where a checker actually established the guarantee, so a surfaced caveat can
  never be mistaken for a proof.

**Deliberately not built: circular rely-guarantee.** The EVM external-call
boundary is directional (the caller relies on the callee, not mutually), so the
non-circular "caller under callee-guarantee" contract is the whole valuable
form. Mutual assumption discharge is the heavyweight half of the paradigm and
buys nothing the directional form does not.

The guarantees this module extracts are also the transition model #3365 feeds to
Houdini and ``invariant_discharge`` in place of the opaque-call abstraction, so
the machine-readable half (:class:`CalleeGuarantee`) is a first-class output and
not a rendering detail.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

__all__ = [
    "CalleeGuarantee",
    "Discharge",
    "Guarantee",
    "InterfaceContract",
    "ResidualTrustAssumption",
    "BridgeAGPair",
    "DISCHARGED",
    "VIOLATED",
    "RESIDUAL",
    "INTERNAL",
    "EXTERNAL",
    "UNKNOWN_CALLEE",
    "bridge_pairs",
    "callee_guarantees",
    "contract_body",
    "contracts_from_boundary_assumptions",
    "contracts_from_assumption_ledger",
    "contracts_from_return_value_assumptions",
    "contracts_from_token_compatibility",
    "discharge_contracts",
    "establishes_return_true",
    "function_body",
    "residuals_from",
    "resolve_callee_kind",
]

# ── Discharge outcomes ──────────────────────────────────────────────────────
#: The callee establishes the guarantee, and a checker said so.
DISCHARGED = "discharged"
#: The callee demonstrably does not establish it. This is the finding case.
VIOLATED = "violated"
#: Nothing decided it, so the assumption travels to the report as a caveat.
RESIDUAL = "residual"

# ── Callee kinds ────────────────────────────────────────────────────────────
INTERNAL = "internal"
EXTERNAL = "external"
UNKNOWN_CALLEE = "unknown"

# ── Guarantee kinds ─────────────────────────────────────────────────────────
#: "the callee returns true, or reverts" — the ERC-20 return-value family.
GK_RETURN_VALUE = "return-value"
#: "the callee leaves these caller cells alone" — a view callee, or a declared
#: non-reentrant one. This is the kind that carries a usable transition model.
GK_PRESERVES = "preserves"
#: "the callee's answer stays inside [lo, hi]" — an oracle or rate bound.
GK_BOUND = "bound"
#: "the callee moves exactly the requested amount" — no fee, no rebase.
GK_EXACT_AMOUNT = "exact-amount"
#: Prose only. Nothing machine-checkable, so it can only ever be residual.
GK_OPAQUE = "opaque"

#: The guarantee kinds a checker in this module can decide. Everything else
#: resolves to residual, which is the "surfaced, never silently discharged"
#: half of the contract.
CHECKABLE_KINDS: frozenset[str] = frozenset({GK_RETURN_VALUE})

_RECEIVER_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(")
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)

#: Receivers that never name an external component: casts, globals, self-calls.
#: Mirrors the exclusion list ``_scan_return_value_assumptions`` applies, so the
#: two passes agree on what "an external call" is.
_NON_RECEIVERS: frozenset[str] = frozenset({
    "this", "super", "abi", "type", "address", "payable", "msg", "block", "tx",
    "keccak256", "uint256", "uint128", "uint64", "bytes32", "require", "assert",
    "revert", "if", "for", "while", "return", "emit", "new",
})


# ── Value objects ───────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Guarantee:
    """What a callee must provide for one caller-side assumption to hold.

    ``predicate`` is the human-readable obligation. The structured fields are
    what a transition model can consume: ``preserves`` names caller cells the
    callee guarantees not to move, and ``lo`` / ``hi`` bound ``cell``. A
    guarantee with neither is prose, and :attr:`machine_readable` says so
    rather than letting a consumer guess.
    """

    predicate: str = ""
    kind: str = GK_OPAQUE
    cell: str = ""
    lo: int | None = None
    hi: int | None = None
    preserves: tuple[str, ...] = ()

    @property
    def machine_readable(self) -> bool:
        """True when this guarantee carries a usable transition abstraction."""
        return bool(self.preserves) or (self.lo is not None or self.hi is not None)

    def to_dict(self) -> dict:
        return {
            "predicate": self.predicate,
            "kind": self.kind,
            "cell": self.cell,
            "lo": self.lo,
            "hi": self.hi,
            "preserves": list(self.preserves),
        }


@dataclass(frozen=True, slots=True)
class InterfaceContract:
    """One ``(component, assume, guarantee)`` triple.

    ``component`` is the **callee** the guarantee is owed by, ``caller`` is the
    site that relies on it, and ``assume`` is the caller-side assumption an
    existing producer already recorded. ``source`` names that producer, so a
    reader can always trace a contract back to the artifact it came from
    instead of wondering what re-detected it.
    """

    id: str = ""
    component: str = ""
    caller: str = ""
    assume: str = ""
    guarantee: Guarantee = field(default_factory=Guarantee)
    calleeKind: str = UNKNOWN_CALLEE
    source: str = ""
    site: str = ""
    risk: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "component": self.component,
            "caller": self.caller,
            "assume": self.assume,
            "guarantee": self.guarantee.to_dict(),
            "calleeKind": self.calleeKind,
            "source": self.source,
            "site": self.site,
            "risk": self.risk,
        }


@dataclass(frozen=True, slots=True)
class Discharge:
    """Where one contract's guarantee landed, and what decided it."""

    contractId: str = ""
    status: str = RESIDUAL
    method: str = ""
    reason: str = ""
    #: Set only where a checker established the guarantee. A mined, derived or
    #: merely-plausible guarantee is never verified.
    verified: bool = False

    def to_dict(self) -> dict:
        return {
            "contractId": self.contractId,
            "status": self.status,
            "method": self.method,
            "reason": self.reason,
            "verified": self.verified,
        }


@dataclass(frozen=True, slots=True)
class ResidualTrustAssumption:
    """An undischargeable guarantee that has to reach the client report.

    This is the "the result holds *if* the integrated protocol behaves" caveat.
    Dropping it silently is what turns a conditional result into an unqualified
    one, so every undecided and every external contract produces one.
    """

    id: str = ""
    component: str = ""
    assume: str = ""
    guarantee: str = ""
    reason: str = ""
    source: str = ""
    site: str = ""
    calleeKind: str = EXTERNAL

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "component": self.component,
            "assume": self.assume,
            "guarantee": self.guarantee,
            "reason": self.reason,
            "source": self.source,
            "site": self.site,
            "calleeKind": self.calleeKind,
        }


@dataclass(frozen=True, slots=True)
class CalleeGuarantee:
    """The machine-readable half of a contract, as a cross-call transition model.

    ``term`` is the call as it appears in a candidate invariant's expression
    (``oracle.latestAnswer()``), which is what ``invariant_discharge`` keys its
    opaque-call atoms on. ``preserves`` is what Houdini reads to keep a cell out
    of the havoc set across the call. ``assumption`` names the contract the
    model rests on, so a result derived through it can say which trust
    assumption it depended on.
    """

    component: str = ""
    term: str = ""
    kind: str = GK_OPAQUE
    cell: str = ""
    lo: int | None = None
    hi: int | None = None
    preserves: tuple[str, ...] = ()
    assumption: str = ""
    calleeKind: str = EXTERNAL
    origin: str = ""

    def to_dict(self) -> dict:
        return {
            "component": self.component,
            "term": self.term,
            "kind": self.kind,
            "cell": self.cell,
            "lo": self.lo,
            "hi": self.hi,
            "preserves": list(self.preserves),
            "assumption": self.assumption,
            "calleeKind": self.calleeKind,
            "origin": self.origin,
        }


@dataclass(frozen=True, slots=True)
class BridgeAGPair:
    """The cross-chain interface as an assume-guarantee pair (#3366).

    The source handler **guarantees** the state it emits; the destination
    **assumes** that state when it executes. ``covered`` is false exactly when
    the destination relies on a property the emitter never established, which
    is the exploitable mismatch no replay or ordering harness names.
    """

    id: str = ""
    field: str = ""
    destinationAssume: str = ""
    sourceGuarantee: str = ""
    covered: bool = False
    evidence: str = ""
    #: ``finding`` when the emitting side is in the audited tree and the gap is
    #: real; ``residual`` when the counterparty chain is out of scope, so the
    #: guarantee is claimed rather than confirmed.
    disposition: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "field": self.field,
            "destinationAssume": self.destinationAssume,
            "sourceGuarantee": self.sourceGuarantee,
            "covered": self.covered,
            "evidence": self.evidence,
            "disposition": self.disposition,
        }


# ── Callee resolution ───────────────────────────────────────────────────────


def _strip_comments(text: str) -> str:
    return _COMMENT_RE.sub(" ", text or "")


def _receiver_type(caller_text: str, receiver: str) -> str:
    """The declared Solidity type of *receiver* in *caller_text*, or ``""``.

    Reads a state-variable, parameter or local declaration (``IERC20 public
    token;``, ``IOracle oracle``). Returns the type name only, so the caller can
    ask whether that type is a contract in the audited tree or an interface
    whose implementation lives somewhere the audit never sees.
    """
    if not receiver:
        return ""
    pattern = re.compile(
        r"\b([A-Z]\w*)\s+"
        r"(?:(?:public|private|internal|external|immutable|constant|"
        r"memory|storage|calldata|payable)\s+)*"
        rf"{re.escape(receiver)}\b"
    )
    match = pattern.search(_strip_comments(caller_text))
    return match.group(1) if match else ""


def resolve_callee_kind(
    receiver: str,
    caller_text: str,
    *,
    contract_types: Iterable[str] = (),
    interface_types: Iterable[str] = (),
) -> tuple[str, str]:
    """``(kind, resolved_type)`` for one call receiver.

    A receiver whose declared type is a ``contract`` in the audited tree is
    :data:`INTERNAL` — its body is available, so the guarantee is checkable. A
    receiver typed by an ``interface`` is :data:`EXTERNAL`: the audited tree has
    the ABI and never the implementation, which is precisely the case where a
    guarantee is undischargeable rather than merely unchecked. Anything the
    declaration search cannot resolve is :data:`UNKNOWN_CALLEE`, which routes to
    a residual trust assumption. Guessing "internal" there would manufacture a
    discharge out of a failed lookup.
    """
    contracts = {str(c) for c in contract_types}
    interfaces = {str(i) for i in interface_types}
    typed = _receiver_type(caller_text, receiver)
    if typed and typed in contracts:
        return INTERNAL, typed
    if typed and typed in interfaces:
        return EXTERNAL, typed
    if typed:
        return UNKNOWN_CALLEE, typed
    return UNKNOWN_CALLEE, ""


def declared_types(text: str) -> tuple[frozenset[str], frozenset[str]]:
    """``(contract names, interface names)`` declared in *text*.

    ``abstract contract`` counts as an interface for this purpose: the audited
    tree carries a partial body, so a guarantee cannot be established from it
    and the honest answer is external.
    """
    clean = _strip_comments(text)
    contracts = {
        m.group(1)
        for m in re.finditer(r"(?<!abstract\s)\bcontract\s+([A-Za-z_]\w*)", clean)
    }
    interfaces = {
        m.group(1) for m in re.finditer(r"\binterface\s+([A-Za-z_]\w*)", clean)
    }
    interfaces |= {
        m.group(1)
        for m in re.finditer(r"\babstract\s+contract\s+([A-Za-z_]\w*)", clean)
    }
    return frozenset(contracts - interfaces), frozenset(interfaces)


def _balanced_block(clean: str, start: int) -> str:
    """The brace-balanced block opening at or after *start*, without its braces."""
    open_brace = clean.find("{", start)
    if open_brace < 0:
        return ""
    depth = 0
    for i in range(open_brace, len(clean)):
        char = clean[i]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return clean[open_brace + 1:i]
    return ""


def contract_body(text: str, name: str) -> str:
    """The brace-balanced body of ``contract <name>``, or ``""``.

    Callee resolution goes through this, not straight to
    :func:`function_body` over the whole file. Two contracts in one audited tree
    routinely define the same method name (``credit``, ``pay``, ``transfer``),
    and a whole-file search returns whichever one comes first — which could
    discharge a contract against a body its caller never reaches, or report a
    finding against the wrong contract entirely.
    """
    clean = _strip_comments(text)
    match = re.search(
        rf"\b(?:abstract\s+)?contract\s+{re.escape(name)}\b", clean)
    if match is None:
        return ""
    return _balanced_block(clean, match.end())


def function_body(text: str, name: str) -> str:
    """The brace-balanced body of ``function <name>(...)``, or ``""``.

    Returns the body of the FIRST declaration found. An overload set therefore
    resolves to one member, which is why a checker built on this reports
    "undecided" rather than a verdict when the answer would depend on which
    overload the caller reached.
    """
    clean = _strip_comments(text)
    match = re.search(rf"\bfunction\s+{re.escape(name)}\s*\(", clean)
    if match is None:
        return ""
    return _balanced_block(clean, match.end())


def establishes_return_true(body: str) -> bool | None:
    """Does this callee body establish "returns true, or reverts"?

    ``True`` only when every ``return`` in the body returns ``true`` **and** the
    body's last statement is one of them. ``False`` when the body can return
    ``false`` — that is the silent-failure shape the caller's unchecked-return
    assumption is exactly wrong about, so it is a finding rather than an
    unknown. ``None`` when the body says nothing decisive, which routes to a
    residual trust assumption: no evidence is not evidence of correctness.

    The last-statement check is not cosmetic. Solidity lets a ``returns (bool)``
    function fall off the end, and the value it hands back is the type's default
    ``false``. So::

        function f(uint256 x) public returns (bool) {
            if (x > 0) { return true; }
        }

    contains nothing but ``return true`` and still returns ``false`` on the
    path the caller cares about. Reading that as "the callee establishes the
    guarantee" would manufacture a discharge for the exact silent failure the
    contract exists to catch.
    """
    if not body.strip():
        return None
    returns = [
        m.group(1).strip()
        for m in re.finditer(r"\breturn\b([^;]*);", body)
    ]
    values = {r for r in returns if r}
    if not values:
        return None
    if any(v == "false" for v in values):
        return False
    if values != {"true"}:
        return None
    # A trailing `}` means the last statement is a block, so control can reach
    # the end of the function and take the implicit default.
    return body.rstrip().endswith("return true;") or None


# ── Builders: the existing inventory, re-expressed as contracts ─────────────


def _call_target(text: str) -> tuple[str, str]:
    """``(receiver, method)`` for the first external-looking call in *text*."""
    for match in _RECEIVER_CALL_RE.finditer(text or ""):
        receiver, method = match.group(1), match.group(2)
        if receiver in _NON_RECEIVERS:
            continue
        return receiver, method
    return "", ""


#: Caller-side return handling, as ``value_flow_scan`` classifies it, mapped to
#: the guarantee the callee owes for that handling to be safe. ``checked`` is
#: absent on purpose: a caller that checks the return assumes nothing, so there
#: is no contract to state.
_RETURN_HANDLING_GUARANTEES: dict[str, tuple[str, str]] = {
    "discarded": (
        GK_RETURN_VALUE,
        "returns true on success and reverts on failure, so a discarded return "
        "value cannot hide a silent failure",
    ),
    "arithmetic": (
        GK_BOUND,
        "returns a value inside its declared bounds that cannot be moved within "
        "one transaction, so arithmetic over it is not attacker-steered",
    ),
    "control-flow": (
        GK_BOUND,
        "returns a value the caller may branch on, so an attacker cannot pick "
        "the branch by steering the callee",
    ),
}


def contracts_from_return_value_assumptions(
    entries: Sequence[Mapping],
    *,
    source_by_file: Mapping[str, str] | None = None,
    contract_types: Iterable[str] = (),
    interface_types: Iterable[str] = (),
    prefix: str = "AG",
    start: int = 1,
) -> tuple[InterfaceContract, ...]:
    """``composability-assumptions.json`` rows, re-expressed as A-G triples.

    Nothing is re-detected: the ``assume`` side is the caller-side assumption
    ``_scan_return_value_assumptions`` already recorded, and only the callee it
    is owed by and the guarantee that would discharge it are added.
    """
    sources = dict(source_by_file or {})
    out: list[InterfaceContract] = []
    counter = start
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        handling = str(entry.get("returnHandling") or "")
        spec = _RETURN_HANDLING_GUARANTEES.get(handling)
        if spec is None:
            continue
        call = str(entry.get("externalCall") or "")
        receiver, method = _call_target(call)
        if not method:
            continue
        file = str(entry.get("file") or "")
        line = entry.get("line") or 0
        caller_text = sources.get(file, "")
        kind, typed = resolve_callee_kind(
            receiver, caller_text,
            contract_types=contract_types, interface_types=interface_types,
        )
        component = f"{typed or receiver}.{method}"
        gkind, predicate = spec
        out.append(InterfaceContract(
            id=f"{prefix}-{counter:03d}",
            component=component,
            caller=f"{file}:{line}",
            assume=str(entry.get("note") or f"caller relies on {component}"),
            guarantee=Guarantee(
                predicate=f"{component} {predicate}", kind=gkind,
                cell=f"{receiver}.{method}()" if gkind == GK_BOUND else "",
            ),
            calleeKind=kind,
            source="return_value_assumptions",
            site=f"{file}:{line}",
            risk=str(entry.get("risk") or ""),
        ))
        counter += 1
    return tuple(out)


#: The token weird-behaviour dimensions whose ``unsafe`` verdict *is* a
#: caller-side assumption about the token, mapped to the guarantee the token
#: would have to provide. ``unknown`` is deliberately not folded in: the matrix
#: says the pass could not follow the value movement, so there is no assumption
#: to state and inventing one would be a fabricated contract.
_TOKEN_GUARANTEES: dict[str, tuple[str, str]] = {
    "feeOnTransfer": (
        GK_EXACT_AMOUNT,
        "moves exactly the requested amount, taking no transfer fee",
    ),
    "rebasing": (
        GK_EXACT_AMOUNT,
        "does not rebase balances between the caller's read and its write",
    ),
    "noReturnTransfer": (
        GK_RETURN_VALUE,
        "returns a boolean from transfer and transferFrom",
    ),
    "erc777Callback": (
        GK_PRESERVES,
        "does not hand control to a receiver hook before the caller's state "
        "has settled",
    ),
    "zeroDecimals": (
        GK_BOUND,
        "reports the decimals the caller scaled its arithmetic for",
    ),
    "pausable": (
        GK_OPAQUE,
        "stays transferable, so a pause cannot strand the caller's accounting",
    ),
}


def contracts_from_token_compatibility(
    entries: Sequence[Mapping],
    *,
    prefix: str = "AG-TOK",
    start: int = 1,
) -> tuple[InterfaceContract, ...]:
    """``tokenCompatibilityMatrix`` rows, re-expressed as A-G triples.

    The matrix already names which tokens *violate* the caller's assumptions.
    That is the assume side; the guarantee is what a token would have to provide
    for the caller to be right. The callee is always external: an integrated
    token is not in the audited tree, which is the whole reason the matrix
    exists.
    """
    out: list[InterfaceContract] = []
    counter = start
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        function = str(entry.get("function") or "")
        file = str(entry.get("file") or "")
        for dimension, (gkind, predicate) in _TOKEN_GUARANTEES.items():
            check = entry.get(dimension)
            if not isinstance(check, Mapping):
                continue
            if str(check.get("status") or "") != "unsafe":
                continue
            out.append(InterfaceContract(
                id=f"{prefix}-{counter:03d}",
                component=f"token::{dimension}",
                caller=f"{file}::{function}",
                assume=str(check.get("note") or check.get("evidence") or
                           f"{function} assumes the token is not {dimension}"),
                guarantee=Guarantee(
                    predicate=f"the integrated token {predicate}", kind=gkind),
                calleeKind=EXTERNAL,
                source="token_compatibility_matrix",
                site=f"{file}::{function}",
                risk="medium",
            ))
            counter += 1
    return tuple(out)


#: Ledger owners that name a party outside the audited tree. Every one of them
#: yields an external callee, so its guarantee is undischargeable by definition
#: and the row travels to the report as a residual trust assumption. That is the
#: whole point: the ledger was already a list of things nobody owned.
_EXTERNAL_OWNERS: frozenset[str] = frozenset({
    "oracle-provider", "infrastructure-provider", "network",
    "network-participant", "end-user", "protocol-operator",
})


def contracts_from_assumption_ledger(
    rows: Sequence[Mapping],
    *,
    prefix: str = "AG-LED",
    start: int = 1,
) -> tuple[InterfaceContract, ...]:
    """``assumption-liveness.json`` ledger rows, re-expressed as A-G triples.

    The ledger's ``owner`` column already names who owes the assumption, which
    is exactly the ``component`` of the triple. ``whatBreaksIfFalse`` is what
    the guarantee has to prevent, so the guarantee is stated as the obligation
    that keeps it from happening.
    """
    out: list[InterfaceContract] = []
    counter = start
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        statement = str(row.get("statement") or "").strip()
        if not statement:
            continue
        owner = str(row.get("owner") or "").strip() or "unspecified"
        breaks = str(row.get("whatBreaksIfFalse") or "").strip()
        predicate = f"the {owner} behaves as the assumption states"
        if breaks:
            predicate += f", so that this does not happen: {breaks}"
        out.append(InterfaceContract(
            id=f"{prefix}-{counter:03d}",
            component=owner,
            caller="protocol",
            assume=statement,
            guarantee=Guarantee(predicate=predicate, kind=GK_OPAQUE),
            calleeKind=(EXTERNAL if owner in _EXTERNAL_OWNERS
                        else UNKNOWN_CALLEE),
            source="assumption_liveness",
            site=str(row.get("id") or ""),
            risk=str(row.get("impactClass") or ""),
        ))
        counter += 1
    return tuple(out)


def contracts_from_boundary_assumptions(
    boundaries: Sequence[Mapping],
    *,
    prefix: str = "AG-BND",
    start: int = 1,
) -> tuple[InterfaceContract, ...]:
    """``threat-model.json`` ``trustBoundaries[].assumptions``, as A-G triples.

    A trust boundary is already a directional reliance: the crossing data is
    what this side assumes and the counterparty owes. ``validation`` records
    what the caller checks locally, which is carried into the guarantee text
    but never treated as a discharge. Local validation constrains the caller,
    not the callee, so reading it as "guaranteed" would be exactly the
    confusion this representation exists to remove.
    """
    out: list[InterfaceContract] = []
    counter = start
    for boundary in boundaries:
        if not isinstance(boundary, Mapping):
            continue
        name = str(boundary.get("name") or "").strip() or "boundary"
        validation = str(boundary.get("validation") or "").strip()
        for assumption in boundary.get("assumptions") or []:
            text = str(assumption or "").strip()
            if not text:
                continue
            predicate = f"the counterparty at the {name} boundary establishes: {text}"
            if validation:
                predicate += (
                    f". The caller validates {validation} locally, which "
                    f"constrains the caller and does not discharge the callee")
            out.append(InterfaceContract(
                id=f"{prefix}-{counter:03d}",
                component=name,
                caller="protocol",
                assume=text,
                guarantee=Guarantee(predicate=predicate, kind=GK_OPAQUE),
                calleeKind=EXTERNAL,
                source="boundary_analysis",
                site=name,
                risk=str(boundary.get("riskLevel") or ""),
            ))
            counter += 1
    return tuple(out)


# ── Discharge ───────────────────────────────────────────────────────────────


_EXTERNAL_REASON = (
    "the callee is outside the audited tree, so no checker can establish the "
    "guarantee. The assumption is reported as a residual trust assumption")
_UNKNOWN_REASON = (
    "the callee could not be resolved to a contract in the audited tree, so "
    "the guarantee was not decided. Undecided is surfaced, never discharged")
_UNCHECKABLE_REASON = (
    "the guarantee is outside the checkable fragment, so nothing decided it. "
    "It is reported as a residual trust assumption")
_NO_BODY_REASON = (
    "the callee is internal but its body was not found, so the guarantee was "
    "not decided")


def discharge_contracts(
    contracts: Sequence[InterfaceContract],
    *,
    callee_bodies: Mapping[str, str] | None = None,
) -> tuple[Discharge, ...]:
    """Decide each contract, or surface it.

    *callee_bodies* maps a component (``Vault.transfer``, or the bare method
    name) to the callee's function body. An internal callee whose guarantee is
    in :data:`CHECKABLE_KINDS` is decided against that body; every other path
    resolves to :data:`RESIDUAL`. There is no path from "could not decide" to
    :data:`DISCHARGED`, which is what keeps a surfaced caveat from reading as a
    proof.
    """
    bodies = dict(callee_bodies or {})
    out: list[Discharge] = []
    for contract in contracts:
        if contract.calleeKind == EXTERNAL:
            out.append(Discharge(contract.id, RESIDUAL, "none", _EXTERNAL_REASON))
            continue
        if contract.calleeKind != INTERNAL:
            out.append(Discharge(contract.id, RESIDUAL, "none", _UNKNOWN_REASON))
            continue
        if contract.guarantee.kind not in CHECKABLE_KINDS:
            out.append(Discharge(contract.id, RESIDUAL, "none", _UNCHECKABLE_REASON))
            continue
        body = bodies.get(contract.component) or bodies.get(
            contract.component.rsplit(".", 1)[-1], "")
        if not body:
            out.append(Discharge(contract.id, RESIDUAL, "none", _NO_BODY_REASON))
            continue
        established = establishes_return_true(body)
        if established is True:
            out.append(Discharge(
                contract.id, DISCHARGED, "callee-body-return-check",
                "every return in the callee returns true, so the caller's "
                "unchecked return value cannot hide a silent failure",
                verified=True))
        elif established is False:
            out.append(Discharge(
                contract.id, VIOLATED, "callee-body-return-check",
                "the callee can return false while the caller discards the "
                "return value, so a failed call is indistinguishable from a "
                "successful one"))
        else:
            out.append(Discharge(
                contract.id, RESIDUAL, "callee-body-return-check",
                "the callee's body decides nothing about a boolean return, so "
                "the guarantee was not established"))
    return tuple(out)


def residuals_from(
    contracts: Sequence[InterfaceContract],
    discharges: Sequence[Discharge],
    *,
    prefix: str = "RTA",
) -> tuple[ResidualTrustAssumption, ...]:
    """Every :data:`RESIDUAL` discharge, as a report-bound trust assumption."""
    by_id = {c.id: c for c in contracts}
    out: list[ResidualTrustAssumption] = []
    counter = 1
    for discharge in discharges:
        if discharge.status != RESIDUAL:
            continue
        contract = by_id.get(discharge.contractId)
        if contract is None:
            continue
        out.append(ResidualTrustAssumption(
            id=f"{prefix}-{counter:03d}",
            component=contract.component,
            assume=contract.assume,
            guarantee=contract.guarantee.predicate,
            reason=discharge.reason,
            source=contract.source,
            site=contract.site,
            calleeKind=contract.calleeKind,
        ))
        counter += 1
    return tuple(out)


# ── The transition model half (#3365 consumes this) ─────────────────────────


def callee_guarantees(
    contracts: Sequence[InterfaceContract],
    *,
    declared: Sequence[Mapping] = (),
) -> tuple[CalleeGuarantee, ...]:
    """The machine-readable guarantees, as a cross-call transition model.

    Two origins, and the difference matters to a reader of the result:

    * ``derived`` — read off a contract whose guarantee already carries
      structure (a ``preserves`` set, or a bound).
    * ``declared`` — stated by the auditor in
      ``interface-contract-overrides.json``. audit-core makes no generative-model
      calls, so the agent driving the audit is where a numeric oracle bound or
      a known-good token guarantee comes from. A declared guarantee is a trust
      assumption like any other and is labelled as one; it never sets
      ``verified``.

    A contract with a prose-only guarantee produces nothing here. That is the
    honest answer: without structure there is no transition abstraction, and
    the call stays opaque.
    """
    out: list[CalleeGuarantee] = []
    for contract in contracts:
        guarantee = contract.guarantee
        if not guarantee.machine_readable:
            continue
        term = guarantee.cell or f"{contract.component}()"
        out.append(CalleeGuarantee(
            component=contract.component,
            term=term,
            kind=guarantee.kind,
            cell=guarantee.cell,
            lo=guarantee.lo,
            hi=guarantee.hi,
            preserves=guarantee.preserves,
            assumption=contract.id,
            calleeKind=contract.calleeKind,
            origin="derived",
        ))
    for entry in declared:
        if not isinstance(entry, Mapping):
            continue
        component = str(entry.get("component") or "").strip()
        term = str(entry.get("term") or "").strip()
        if not component and not term:
            continue
        preserves = tuple(
            str(p) for p in entry.get("preserves") or [] if str(p).strip())
        lo = entry.get("lo")
        hi = entry.get("hi")
        lo = int(lo) if isinstance(lo, int) and not isinstance(lo, bool) else None
        hi = int(hi) if isinstance(hi, int) and not isinstance(hi, bool) else None
        if not preserves and lo is None and hi is None:
            # A declared guarantee with no structure is prose the auditor could
            # have written in the report. Admitting it here would put an empty
            # transition abstraction in front of Houdini, which decides nothing
            # and reads as if a call had been modelled.
            continue
        out.append(CalleeGuarantee(
            component=component or term,
            term=term or f"{component}()",
            kind=str(entry.get("kind") or
                     (GK_PRESERVES if preserves else GK_BOUND)),
            cell=str(entry.get("cell") or ""),
            lo=lo,
            hi=hi,
            preserves=preserves,
            assumption=str(entry.get("assumption") or "declared-guarantee"),
            calleeKind=str(entry.get("calleeKind") or EXTERNAL),
            origin="declared",
        ))
    return tuple(out)


# ── Cross-chain: the bridge interface as an A-G pair (#3366) ────────────────


#: Lifecycle actions that run on the DESTINATION side. A guard on one of these
#: is the destination re-checking a field, which means it does not assume it.
_DESTINATION_ACTIONS: frozenset[str] = frozenset({
    "verify", "commit", "deliver", "clear", "retry", "finalise", "finalize",
})

#: ``cross-chain-code-scan.json`` message patterns that evidence a
#: destination-side re-check, and the packet-field name fragments each covers.
#: Matched against the field name with separators stripped, so ``message_id``
#: and ``messageId`` both reach ``messageid``.
#:
#: The fragments are deliberately narrow. A bare ``"id"`` under ``guid-check``
#: reads ``srcEid``, ``chainId`` and ``dstEid`` as re-checked, and a bare
#: ``"root"`` reads ``rootChain``; every one of those is a *false* coverage
#: claim, and a false coverage claim silently deletes the finding this pass
#: exists to raise. An over-narrow fragment costs a spurious gap the reviewer
#: dismisses in seconds; an over-broad one costs the bug.
_RECHECK_PATTERNS: dict[str, tuple[str, ...]] = {
    "nonce-check": ("nonce", "sequence"),
    "guid-check": ("guid", "messageid", "msgid", "messagehash", "payloadhash"),
    "verify": ("proof", "signature", "attestation", "merkleroot", "stateroot"),
}


def _normalize_field(name: str) -> str:
    """Lower-case *name* with separators stripped, for fragment matching."""
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())

#: Message patterns that only exist where the EMITTING side is in the audited
#: tree. Without one of these the source handler is on a counterparty chain the
#: audit never sees, so its validation is claimed and not confirmed.
_SOURCE_PATTERNS: frozenset[str] = frozenset({"send", "encode"})


def _recheck_evidence(
    field_name: str,
    *,
    patterns: Iterable[str],
    guards: Iterable[str],
    mitigations: Iterable[str],
) -> str:
    """Why the destination is taken to re-check *field_name*, or ``""``."""
    low = _normalize_field(field_name)
    if not low:
        return ""
    for pattern in patterns:
        for fragment in _RECHECK_PATTERNS.get(pattern, ()):
            if fragment in low:
                return f"destination re-checks it: {pattern} found in the receive path"
    # A guard or a mitigation counts only when it names the field as a whole
    # word. Substring matching made a guard mentioning "id" cover every field
    # with "id" anywhere in its name.
    word = re.compile(rf"\b{re.escape(field_name.lower())}\b")
    for guard in guards:
        if word.search(str(guard).lower()):
            return f"destination re-checks it in a transition guard: {guard}"
    for mitigation in mitigations:
        if word.search(str(mitigation).lower()):
            return f"destination re-checks it: replay mitigation names it: {mitigation}"
    return ""


def bridge_pairs(
    packet_fields: Sequence[Mapping],
    *,
    transitions: Sequence[Mapping] = (),
    replay_classes: Sequence[Mapping] = (),
    message_patterns: Sequence[Mapping] = (),
    nonce_semantics: str = "",
    guid_semantics: str = "",
    prefix: str = "AG-XC",
) -> tuple[BridgeAGPair, ...]:
    """Pair each packet field's destination assume with its source guarantee.

    The rule is the one the boundary already implies, made explicit: **the
    destination assumes a property exactly when it does not re-check it**, and
    **the source guarantees a property exactly when it validates it**. A field
    that is neither re-checked nor validated is the mismatch: the relayer
    executes on a property the emitter never established.

    ``disposition`` is set by :func:`bridge_disposition` rather than here,
    because whether a gap is a finding or a residual trust assumption depends
    on something the fields do not carry: whether the emitting handler is in
    the audited tree at all.
    """
    patterns = [
        str(p.get("pattern") or "") for p in message_patterns
        if isinstance(p, Mapping)
    ]
    guards = [
        str(t.get("guard") or "") for t in transitions
        if isinstance(t, Mapping)
        and str(t.get("action") or "").lower() in _DESTINATION_ACTIONS
    ]
    mitigations = [
        str(m) for rc in replay_classes if isinstance(rc, Mapping)
        for m in rc.get("mitigations") or []
    ]
    semantics = {"nonce": nonce_semantics, "guid": guid_semantics}
    out: list[BridgeAGPair] = []
    counter = 1
    for entry in packet_fields:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        recheck = _recheck_evidence(
            name, patterns=patterns, guards=guards, mitigations=mitigations)
        if recheck:
            # The destination validates it itself, so it assumes nothing about
            # the emitter and there is no pair to state.
            out.append(BridgeAGPair(
                id=f"{prefix}-{counter:03d}", field=name,
                destinationAssume="",
                sourceGuarantee=str(entry.get("validationRule") or ""),
                covered=True, evidence=recheck))
            counter += 1
            continue
        rule = str(entry.get("validationRule") or "").strip()
        if not rule:
            rule = str(
                semantics.get(name.lower(), "")
                or next((v for k, v in semantics.items() if k in name.lower()), "")
            ).strip()
        assume = (
            f"the destination executes on `{name}` without re-checking it, so "
            f"it relies on the emitter having established it.")
        if rule:
            out.append(BridgeAGPair(
                id=f"{prefix}-{counter:03d}", field=name,
                destinationAssume=assume,
                sourceGuarantee=rule, covered=True,
                evidence="the emitting handler validates the field"))
        else:
            out.append(BridgeAGPair(
                id=f"{prefix}-{counter:03d}", field=name,
                destinationAssume=assume,
                sourceGuarantee="", covered=False,
                evidence=(
                    "no validation rule on the emitting side and no re-check on "
                    "the destination side")))
        counter += 1
    return tuple(out)


def source_side_audited(message_patterns: Sequence[Mapping]) -> bool:
    """Is the emitting handler in the audited tree?

    Read off ``cross-chain-code-scan.json``: a ``send`` or ``encode`` pattern
    only exists where the source handler's code was scanned. Without one, every
    source guarantee is a claim about a counterparty chain the audit never saw,
    and a gap there is a residual trust assumption rather than a finding.
    """
    return any(
        str(p.get("pattern") or "") in _SOURCE_PATTERNS
        for p in message_patterns if isinstance(p, Mapping)
    )


def bridge_disposition(
    pairs: Sequence[BridgeAGPair], *, source_audited: bool,
) -> tuple[BridgeAGPair, ...]:
    """Stamp each uncovered pair as a finding or a residual trust assumption."""
    from dataclasses import replace as _replace

    out: list[BridgeAGPair] = []
    for pair in pairs:
        if pair.covered:
            out.append(_replace(pair, disposition="covered"))
            continue
        out.append(_replace(
            pair, disposition="finding" if source_audited else "residual"))
    return tuple(out)
