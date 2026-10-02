"""Phase 4.17 — the derived briefing every review lane receives. (#3298)

On the Connext NXTP run the Phase-4 lanes found every Critical and every High;
the automated surface — 96 analyzer/detector runs, 393 findings — found none of
them. So the lanes are the engine. What actually made them work was **structural
leads pasted into each prompt by hand**, seven times:

* accounting lane — *"this contract juggles two asset ids and two sides; for
  EVERY transfer check the asset id matches the side being settled"* → found the
  wrong-asset drain (``cancel()`` pays the relayer fee in ``receivingAssetId`` on
  the sending chain).
* reentrancy lane — *"trace the ``addFunds``/``execute`` try/catch blocks
  statement by statement; what is the state of the allowance along each path?"* →
  found the 2–3× double payout.

Lanes given only the generic "hunt for X" prompt found materially less. The
leverage is not in the lane prompt — it is in **what the pipeline hands the
lane**, and it handed it nothing usable: ``value-flow.json``'s custody field is a
display string, ``expected-policies.json`` is NatSpec prose, so the protocol
model was retyped by hand into all seven prompts.

This producer derives that briefing. Two halves:

1. **Protocol model** — assembled from artifacts that already exist (fingerprint,
   actors, value-flow custody, expected-policies, recon).
2. **Structural facts** — read out of the source: value ledgers, caller-growable
   collections, asset-id pairs reaching one transfer helper, attacker-controlled
   external-call targets, allowance grants around external calls, try/catch
   blocks that move value on more than one path.

Leads are **routed from the facts**, never templated. A lead exists only because
a fact fired, and carries that fact's ``file:line`` and source fragment — so the
briefing can never name state the target does not have, which is the failure mode
that made ``cross-instance-invariants`` prose worthless. A target with no
caller-growable collection gets no unbounded-growth lead; it does not get a
hedged one.

*Absent* is not the same as *empty*, though, and conflating them cost a whole
lane. The Phase-4 lead operates under "a lane with no lead genuinely has no
matching structure", which is only sound when every dispatched lane has a routing
key here. ``spec-conformance`` never had one — the string did not occur in this
module at all — so its specialist read "no entry" as "this target has no
wrong-policy surface" when the truth was "the briefing cannot address me". Every
routable lane now gets a *present but empty* entry carrying the reason it is
empty, so the two cases stay distinguishable and the next lane added cannot
repeat the misread. (#3396)
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import cast

from audit_core.artifact_io import atomic_write_text
from audit_core.runner import log
from audit_core.source_bodies import match_brace

PHASE = "4.17"

_MAX_FACTS_PER_KIND = 40
_FRAGMENT_CHARS = 160


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── structural facts ────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class StructuralFact:
    """One thing that is *true of this target's source*, with its evidence.

    Value objects: constructed by the extractors and only read afterwards. The
    ``fragment`` is the actual source line, so a lead can never be prose about
    state the target lacks — the evidence is the code.
    """

    id: str = ""
    kind: str = ""
    file: str = ""
    line: int = 0
    subject: str = ""
    detail: str = ""
    fragment: str = ""
    #: The function the fact was read from (``""`` for a declaration fact). Kept
    #: out of the artifact row by :func:`fact_row`; it is the locus key the
    #: typed lane routing joins on. (#3910, #3912)
    function: str = ""
    #: The typed answer that kept or emitted this fact, beside the hint-word
    #: verdict as ``heuristicValue``. Empty, and dropped from the row, when the
    #: model is off. (#3910)
    jev: dict = field(default_factory=dict)


def fact_row(f: StructuralFact) -> dict:
    """The ``structuralFacts[]`` row for *f*: today's shape, plus ``jev`` when set."""
    row = asdict(f)
    row.pop("function", None)
    if not row.get("jev"):
        row.pop("jev", None)
    return row


_FUNC_DECL = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")
# `mapping(address => uint256) ... balances;` — a per-account value ledger.
_LEDGER_MAPPING = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*(?:mapping\s*\(\s*address\s*=>\s*)?"
    r"uint\d*\s*\)\s*\)?\s*(?:public|internal|private)?\s*(\w+)\s*;",
)
# `mapping(K => T[]) ... name;` / `T[] public name;` — a collection a caller can
# grow. Growth is only interesting when an external path pushes onto it.
_COLLECTION_DECL = re.compile(
    r"\bmapping\s*\([^)]*=>\s*[\w.]+\[\]\s*\)\s*(?:public|internal|private)?\s*(\w+)\s*;"
    r"|\b([\w.]+)\[\]\s+(?:public|internal|private)\s+(\w+)\s*;",
)
_PUSH = re.compile(r"\b(\w+)\s*(?:\[[^\]]*\]\s*)*\.push\s*\(")
# The *collection* name in a `for (…; i < name[k].length; …)` bound. Capturing
# the last identifier before `.length` picks up the mapping KEY (`user`), not the
# collection, so the fact never joined back to a declared collection and the
# unbounded-iteration lead never fired.
_LENGTH_LOOP = re.compile(
    r"\bfor\s*\([^;]*;[^;]*?\b(\w+)\s*(?:\[[^\]]*\]\s*)*\.length[^;]*;"
)
# Any identifier that names an asset/token *choice* carried in state or calldata.
_ASSET_ID = re.compile(r"\b(\w*(?:[Aa]ssetId|[Tt]okenAddress|[Tt]okenId|Asset|Token))\b")
_TRANSFER_CALL = re.compile(
    r"\b((?:\w+\s*\.\s*)?_?\w*(?:[Tt]ransfer|[Pp]ayout|[Dd]isburse|[Rr]efund)\w*)\s*\("
)
# A call that hands control to another contract. Three forms, all of which give
# attacker code the CPU when the callee address is caller-chosen:
#   `target.call{...}(…)` / `.delegatecall(…)` / `.staticcall(…)`  — low-level
#   `IFulfillHelper(callTo).addFunds(…)`                            — interface cast
# The cast form is the one that matters most in practice (it is the Connext
# `fulfill()` shape) and a low-level-only pattern misses it entirely.
_EXTERNAL_CALL = re.compile(
    r"\b(\w+)\s*\.\s*call\s*[{(]"
    r"|\b(\w+)\s*\.\s*(?:delegatecall|staticcall)\s*\("
    r"|\b[A-Z]\w*\s*\(\s*(\w+)\s*\)\s*\.\s*\w+\s*\("
)
# Any call whose name says "approve" — the grant is just as real when it is
# wrapped (`LibAsset.approveERC20`, `_grantApproval`) as when it is a bare
# `token.approve`, and the wrapped form is the common one in the codebases where
# this bug lives.
_APPROVE = re.compile(r"\b\w*[Aa]pprove\w*\s*\(|\bincreaseAllowance\s*\(")
_TRY = re.compile(r"\btry\b")
_EMIT = re.compile(r"\bemit\s+$")

# ── account abstraction (#3397) ─────────────────────────────────────────
#
# The AA lane exists for the *semantic residue* the six AA detectors structurally
# cannot reach: not "is the EntryPoint check missing" but "is THIS paymaster
# drainable given THIS validation logic". So the facts here are scope + shape
# only; the judgment is the lane's. The scope marker mirrors the detectors' own
# (`aa_scan._AA_RE`, `modular_account_scan._MODULE_RE`,
# `eip7702_scan._DELEGATION_RE`) so a file the detectors would not call an AA file
# contributes no AA fact either, and a non-AA target gets an explicitly empty
# lane rather than a hedged one.
_AA_SCOPE = re.compile(
    r"ERC-?4337|\bEntryPoint\b|UserOperation|PackedUserOperation|validateUserOp"
    r"|validatePaymasterUserOp|IPaymaster|\bIAccount\b|BaseAccount"
    r"|_requireFromEntryPoint|\bIAggregator\b"
    r"|ERC-?6900|ERC-?7579|installModule|uninstallModule|installValidation"
    r"|installExecution|moduleTypeId|execTransactionFromModule|enableModule"
    r"|EIP-?7702|delegateDesignation"
)
#: The ERC-4337 validation/execution split, either side of the EntryPoint call.
_AA_VALIDATION_FNS = frozenset({
    "validateUserOp", "_validateUserOp",
    "validatePaymasterUserOp", "_validatePaymasterUserOp",
    "postOp", "_postOp", "executeUserOp", "validateSignatures",
})
#: An ERC-6900 / ERC-7579 / Safe module wiring change: the authority the account
#: delegates is decided here, and it is decided by *composition*.
_AA_MODULE_FN = re.compile(
    r"^_?(?:install|uninstall|enable|disable|add|remove)"
    r"(?:Module|Validator|Validation|Executor|Execution|Hook|Fallback)",
)
#: EIP-7702 delegation markers. Deliberately narrow, for the reason
#: `eip7702_scan` documents: bare `delegate` / `authorize` are ordinary voting
#: and access-control words and drag unrelated contracts into 7702 scope.
_AA_DELEGATION = re.compile(r"7702|0xef0100|SET_CODE_TX|delegateDesignation")

#: Parameter/state names that mean "the caller chose this address", i.e. an
#: external-call target the attacker controls. Matched against the identifier's
#: *name tokens*, never as a bare substring — see :func:`_receiver_is_caller_chosen`.
_ATTACKER_TARGET_HINTS = frozenset({
    "callto", "target", "to", "receiver", "recipient", "spender", "router",
    "callee", "executor", "adapter", "handler", "destination", "dest",
})

#: The words an identifier is made of: `callTo` → `call`, `to`; `_tokenA` →
#: `token`, `a`; `ROUTER` → `router`.
_IDENT_TOKENS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")

#: A state variable whose address is fixed at deploy time. One declaration
#: statement, so a `constant` inside a string or a later statement on another
#: line cannot be read as a declaration.
_FIXED_ADDRESS_DECL = re.compile(
    r"^[^\n;]*?\b(?:constant|immutable)\b[^;=\n]*?(\w+)\s*(?:=|;)", re.M)


def _name_tokens(name: str) -> set[str]:
    return {t.lower() for t in _IDENT_TOKENS.findall(name)}


def _fixed_address_names(text: str) -> frozenset[str]:
    """State variables declared ``constant`` / ``immutable`` in *text*. (#3755)"""
    return frozenset(m.group(1) for m in _FIXED_ADDRESS_DECL.finditer(text))


def _receiver_is_caller_chosen(
    receiver: str, param_names: set[str], fixed: frozenset[str],
) -> bool:
    """Whether the callee address of an external call is the CALLER's choice.

    Two things this used to get wrong, both of which put a lead in front of a
    review lane that has no control point to chase (#3755):

    * the hints were tested as bare **substrings** of the receiver name, and
      ``to`` is a substring of ``_token``, ``FACTORY``, ``custodian`` and
      ``storage``. On a target whose whole token surface is
      ``IERC777(_token).send(…)`` that was 13 of 20 facts in the class, every
      one of them describing an address the caller cannot pick. Matching the
      identifier's name TOKENS keeps the shape that motivated the hint list
      (Connext's ``IFulfillHelper(callTo).addFunds``, where ``callTo`` yields
      ``call``/``to``) and drops the accidental hits;
    * a receiver that IS a hint word can still be fixed at deploy time —
      ``address private constant ROUTER = 0x4752…`` is a hint match and a
      compile-time literal. Bytecode analysis already carries this distinction
      (`bytecode_evm_analysis`'s ``_CALLEE_CONST`` / ``_CALLEE_IMMUTABLE``); the
      source-level walk did not.

    A parameter wins over both: an argument named after a constant is still
    whatever the caller passed.
    """
    if receiver in param_names:
        return True
    if receiver in {n.lower() for n in fixed}:
        return False
    return bool(_name_tokens(receiver) & _ATTACKER_TARGET_HINTS)


def _fragment(line: str) -> str:
    return line.strip()[:_FRAGMENT_CHARS]


def _blank_comments(text: str) -> str:
    """Blank comments while preserving offsets, so line numbers stay true."""
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def _brace_block(text: str, start: int) -> tuple[str, int]:
    """Body between braces starting at ``start`` (the ``{``), plus its end index."""
    i = match_brace(text, start)
    return text[start + 1: i], i


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def function_key(rel: str, line: int, name: str) -> str:
    """The key a function's typed fact answers are filed under. (#3910)"""
    return f"{rel}:{line}:{name}"


def extract_structural_facts(
    sources: list[tuple[str, str]],
    *,
    jev_answers: Mapping[str, object] | None = None,
    suppressed: list[dict] | None = None,
    candidates: list[tuple[str, int, str]] | None = None,
) -> list[StructuralFact]:
    """Read the facts the lane leads are routed from. Pure.

    ``sources`` is ``(repo-relative path, text)``. Every fact carries the file,
    line and source fragment that produced it — the briefing is evidence, not
    description.

    *jev_answers* (``{function_key: answers}``, see :func:`ask_fact_questions`)
    adjudicates each function's facts: a confident "no" suppresses a
    hint-word fact (appended to *suppressed* with its record), a confident
    "yes" emits a fact the hint words missed, and an unsure answer keeps the
    hint-word verdict. *candidates*, when given, collects the functions worth
    asking about. Without answers the facts are exactly today's. (#3910)
    """
    facts: list[StructuralFact] = []
    counter = 0

    def add(**kw: object) -> None:
        nonlocal counter
        counter += 1
        facts.append(StructuralFact(id=f"SF-{counter:03d}", **kw))  # type: ignore[arg-type]

    for rel, raw in sources:
        text = _blank_comments(raw)
        aa_file = bool(_AA_SCOPE.search(text))
        fixed_addresses = _fixed_address_names(text)

        # ── declarations ------------------------------------------------
        ledgers: set[str] = set()
        for m in _LEDGER_MAPPING.finditer(text):
            ledgers.add(m.group(1))
            add(
                kind="value-ledger", file=rel, line=_line_of(text, m.start()),
                subject=m.group(1),
                detail="per-account value ledger: every credit and debit must "
                       "balance against what actually moved",
                fragment=_fragment(m.group(0)),
            )

        collections: dict[str, int] = {}
        for m in _COLLECTION_DECL.finditer(text):
            name = m.group(1) or m.group(3) or ""
            if name:
                collections[name] = _line_of(text, m.start())

        # ── per-function analysis ---------------------------------------
        for fm in _FUNC_DECL.finditer(text):
            fname, params, quals = fm.group(1), fm.group(2), fm.group(3)
            body, _end = _brace_block(text, fm.end() - 1)
            fline = _line_of(text, fm.start())
            external = bool(re.search(r"\b(external|public)\b", quals))
            first_fact = len(facts)

            # 1. Caller-growable collection: an external path pushes onto a
            #    declared collection, and something iterates its length.
            for pm in _PUSH.finditer(body):
                name = pm.group(1)
                if name in collections and external:
                    add(
                        kind="caller-growable-collection", file=rel,
                        line=collections[name], subject=f"{name} written by {fname}()",
                        detail=f"{fname}() is externally callable and pushes onto "
                               f"{name}; anything that iterates it inherits that "
                               f"growth",
                        fragment=_fragment(pm.group(0)),
                    )

            for lm in _LENGTH_LOOP.finditer(body):
                name = lm.group(1)
                if name in collections:
                    add(
                        kind="unbounded-iteration", file=rel,
                        line=fline, subject=f"{fname}() over {name}",
                        detail=f"{fname}() iterates {name}.length, whose size a "
                               f"caller controls",
                        fragment=_fragment(lm.group(0)),
                    )

            # 2. Two distinct asset ids reaching one transfer helper — the
            #    Connext C-01 shape (`cancel()` settles the relayer fee in
            #    `receivingAssetId` while standing on the sending chain).
            transfers = list(_TRANSFER_CALL.finditer(body))
            transfers = [
                t for t in transfers
                if not _EMIT.search(body[max(0, t.start() - 12):t.start()])
            ]
            assets = {
                a.group(1) for a in _ASSET_ID.finditer(params + " " + body)
            }
            # Only *distinct* ids count: one asset id used twice is not a choice.
            distinct = sorted({a for a in assets if len(a) > 5})
            if transfers and len(distinct) >= 2:
                add(
                    kind="asset-id-pair", file=rel, line=fline, subject=fname,
                    detail=f"{fname}() reaches "
                           f"{transfers[0].group(1)}() while {len(distinct)} "
                           f"distinct asset identifiers are in scope: "
                           f"{', '.join(distinct[:4])}",
                    fragment=_fragment(transfers[0].group(0)),
                )

            # 3. Attacker-controlled external-call target.
            param_names = {
                p.strip().split()[-1].lower()
                for p in params.split(",") if p.strip() and " " in p.strip()
            }
            for em in _EXTERNAL_CALL.finditer(body):
                receiver = (em.group(1) or em.group(2) or em.group(3) or "").lower()
                controlled = _receiver_is_caller_chosen(
                    receiver, param_names, fixed_addresses)
                if not controlled:
                    continue
                in_try = bool(_TRY.search(body))
                add(
                    kind="attacker-controlled-call", file=rel, line=fline,
                    subject=f"{fname}() calls {em.group(1) or em.group(2) or em.group(3)}",
                    detail=(
                        f"{fname}() calls out to a caller-chosen address"
                        + (" inside a try/catch, so there is more than one "
                           "path through the payout" if in_try else "")
                    ),
                    fragment=_fragment(em.group(0)),
                )

            # 4. Allowance granted around an external call.
            if _APPROVE.search(body) and (
                _EXTERNAL_CALL.search(body) or len(transfers) > 1
            ):
                am = _APPROVE.search(body)
                add(
                    kind="allowance-around-call", file=rel, line=fline,
                    subject=fname,
                    detail=f"{fname}() grants an allowance and then calls out; "
                           f"the allowance's state on each return path is the "
                           f"question",
                    fragment=_fragment(am.group(0) if am else ""),
                )

            # 5. try/catch with value movement on more than one branch — the
            #    Connext C-02 shape (`fulfill()` pays `toSend` 2–3×).
            if _TRY.search(body) and len(transfers) >= 2:
                add(
                    kind="multi-path-payout", file=rel, line=fline,
                    subject=fname,
                    detail=f"{fname}() has a try/catch and {len(transfers)} "
                           f"value-moving call(s); the payout count differs "
                           f"between the success and failure paths",
                    fragment=_fragment(
                        ", ".join(t.group(1) for t in transfers[:4])
                    ),
                )

            # 6. Account-abstraction shapes, in an AA-scoped file only. (#3397)
            if aa_file:
                if fname in _AA_VALIDATION_FNS:
                    add(
                        kind="aa-validation", file=rel, line=fline, subject=fname,
                        detail=f"{fname}() sits on the ERC-4337 "
                               f"validation/execution split, so who pays and what "
                               f"validation priced are decided here",
                        fragment=_fragment(fm.group(0)),
                    )
                if _AA_MODULE_FN.match(fname):
                    add(
                        kind="aa-module-install", file=rel, line=fline,
                        subject=fname,
                        detail=f"{fname}() changes the account's module wiring, so "
                               f"the authority it delegates depends on install "
                               f"order and on what the siblings already hold",
                        fragment=_fragment(fm.group(0)),
                    )
                dm = _AA_DELEGATION.search(body) or _AA_DELEGATION.search(params)
                if dm:
                    add(
                        kind="aa-delegated-eoa", file=rel, line=fline,
                        subject=fname,
                        detail=f"{fname}() touches an EIP-7702 delegation, which "
                               f"shares one storage layout across every delegate "
                               f"the account has ever had",
                        fragment=_fragment(dm.group(0)),
                    )

            # 7. A ledger written in an externally reachable function.
            for led in sorted(ledgers):
                if external and re.search(
                    rf"\b{re.escape(led)}\b\s*(?:\[[^\]]*\]\s*)+[-+]?=", body,
                ):
                    add(
                        kind="ledger-write", file=rel, line=fline,
                        subject=f"{led} written by {fname}()",
                        detail=f"{fname}() is externally callable and mutates the "
                               f"{led} ledger",
                        fragment=_fragment(f"{led}[...] updated in {fname}()"),
                    )

            # The facts this function produced carry its name, so the typed
            # routing can join them to the locus's lane answer. (#3912)
            facts[first_fact:] = [replace(f, function=fname) for f in facts[first_fact:]]
            key = function_key(rel, fline, fname)
            if candidates is not None and (
                len(facts) > first_fact or (external and _EXTERNAL_CALL.search(body))
            ):
                candidates.append((rel, fline, fname))
            answer = (jev_answers or {}).get(key)
            if answer is not None:
                def emit(kind: str, rel: str = rel, fline: int = fline,
                         fname: str = fname, decl: str = fm.group(0)) -> None:
                    add(kind=kind, file=rel, line=fline, subject=fname,
                        detail=f"{fname}(): {FACT_QUESTIONS[kind][1]}",
                        fragment=_fragment(decl), function=fname)

                _adjudicate_facts(facts, first_fact, answer, suppressed, emit)

    return _cap_by_kind(facts)


# ── typed fact adjudication (#3910) ─────────────────────────────────────
#
# Each per-function fact above is a hint-word or regex verdict, and one of them,
# `_receiver_is_caller_chosen`, accounted for 13 of 20 false positives on one
# run (#3755). With the model on, every candidate function is asked one Noul per
# fact kind, all in one request with its body and contract context: a confident
# "no" suppresses the hint-word fact (it is kept on the record, not lost), a
# confident "yes" emits a fact the hint words missed, and an unsure answer keeps
# the hint-word verdict. Either way the hint-word verdict rides beside the
# answer as `heuristicValue`.

#: Function-scoped fact kind → (the Noul, the detail a model-emitted fact reads).
FACT_QUESTIONS: dict[str, tuple[str, str]] = {
    "caller-growable-collection": (
        "Does this externally callable function let a caller grow a stored "
        "collection (push onto an array or list) that other code iterates?",
        "a caller can grow a stored collection here; anything that iterates "
        "it inherits that growth"),
    "unbounded-iteration": (
        "Does this function loop over a stored collection whose length a "
        "caller can grow without bound?",
        "iterates a collection whose size a caller controls"),
    "asset-id-pair": (
        "Does this function move value while more than one distinct asset or "
        "token identifier is in play, so it could pay in the wrong one?",
        "moves value with more than one asset identifier in scope"),
    "attacker-controlled-call": (
        "Does this function let the CALLER choose the address of a contract it "
        "then calls? A constant, an immutable, or an address only governance "
        "sets is not caller-chosen; a parameter, or a record the caller wrote, "
        "is.",
        "calls out to an address the caller chooses"),
    "allowance-around-call": (
        "Does this function grant a token allowance around an external call, "
        "so the allowance can be left standing on some return path?",
        "grants an allowance around an external call"),
    "multi-path-payout": (
        "Does this function move value on more than one branch of a try/catch, "
        "so the payout count can differ between success and failure?",
        "moves value on more than one try/catch path"),
    "aa-validation": (
        "Is this function on the ERC-4337 validation or execution path "
        "(validateUserOp, a paymaster's validation or postOp)?",
        "sits on the ERC-4337 validation/execution split"),
    "aa-module-install": (
        "Does this function install, uninstall, enable or disable a module, "
        "validator, executor or hook on a smart account?",
        "changes the account's module wiring"),
    "aa-delegated-eoa": (
        "Does this function touch an EIP-7702 delegation designation?",
        "touches an EIP-7702 delegation"),
    "ledger-write": (
        "Is this function externally callable, and does it write a per-account "
        "value ledger (a mapping of balances, shares or debt)?",
        "is externally callable and mutates a per-account value ledger"),
}


def fact_questions() -> dict:
    """One Noul per function-scoped fact kind, all asked in one request."""
    from audit_core.jev import Noul

    return {kind.replace("-", "_"): Noul(text) for kind, (text, _) in FACT_QUESTIONS.items()}


def _adjudicate_facts(
    facts: list[StructuralFact],
    start: int,
    answer: object,
    suppressed: list[dict] | None,
    emit: Callable[[str], None],
) -> None:
    """Apply one function's fact answers to ``facts[start:]`` in place."""
    from audit_core import jev

    get = getattr(answer, "get", None)
    if get is None:
        return
    kept: list[StructuralFact] = []
    heuristic_kinds: set[str] = set()
    for f in facts[start:]:
        heuristic_kinds.add(f.kind)
        a = get(f.kind.replace("-", "_")) if f.kind in FACT_QUESTIONS else None
        if a is None:
            kept.append(f)
            continue
        state = jev.noul_state(a)
        rec = a.record(state=state, heuristicValue=True)
        if state == "no":
            if suppressed is not None:
                suppressed.append({**fact_row(f), "jev": {"fact": rec}})
            continue
        kept.append(replace(f, jev={"fact": rec}))
    facts[start:] = kept
    for kind in FACT_QUESTIONS:
        if kind in heuristic_kinds:
            continue
        a = get(kind.replace("-", "_"))
        if a is None or jev.noul_state(a) != "yes":
            continue
        emit(kind)
        facts[-1] = replace(facts[-1], jev={"fact": a.record(state="yes", heuristicValue=False)})


def ask_fact_questions(
    repo: Path,
    candidates: list[tuple[str, int, str]],
    *,
    output_dir: Path | None = None,
) -> dict[str, object]:
    """``{function_key: answers}`` for every candidate function. (#3910)

    The shell half: one request per function, all of them concurrent, with the
    function body and its contract's skeleton as state. ``{}`` with the model
    off, so the keyless walk never builds a state.
    """
    from audit_core import jev
    from audit_core.jev_state import function_state

    if not jev.enabled() or not candidates:
        return {}
    qs = fact_questions()
    keys: list[str] = []
    reqs: list[tuple] = []
    for rel, line, name in dict.fromkeys(candidates):
        state = function_state(repo, rel, line)
        if "skippedReason" in state:
            continue
        keys.append(function_key(rel, line, name))
        reqs.append((state, qs,
                     f"p4_manual_review/lane-briefing.json#structuralFacts[{rel}:{name}]"))
    results = jev.ask_many(reqs, output_dir=output_dir, phase="p4")
    return {k: r for k, r in zip(keys, results, strict=True) if r}


def _cap_by_kind(facts: list[StructuralFact]) -> list[StructuralFact]:
    """Cap each fact kind so one repetitive pattern cannot flood the briefing.

    Capping *per kind* rather than overall keeps a rare, high-value fact (one
    asset-id pair) from being pushed out by a common one (forty ledger writes).
    """
    kept: list[StructuralFact] = []
    seen: dict[str, int] = {}
    for f in facts:
        n = seen.get(f.kind, 0)
        if n >= _MAX_FACTS_PER_KIND:
            continue
        seen[f.kind] = n + 1
        kept.append(f)
    return kept


# ── fact → lane lead routing ────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class _Route:
    kind: str
    lane: str
    question: str
    why: str


#: Every lane the briefing can, in principle, emit an entry for. It MUST cover
#: the lane set `.claude/agents/manual-reviewer.md` dispatches, because that lead
#: is instructed to read "no lead" as "no matching structure" — a lane missing
#: from here gets its structural exclusion reported to it as a clean bill of
#: health. `tests/test_lane_routing.py` pins this against the agent surface so
#: adding a specialist without a routing key fails rather than silently
#: repeating #3396.
#:
#: Names are the agent name minus the `-reviewer` suffix, which is the key the
#: specialists already match on in `laneBriefings[]`.
ROUTABLE_LANES: tuple[str, ...] = (
    "access-control",
    "account-abstraction",
    "accounting",
    "business-logic",
    "cross-chain",
    "mev-ordering",
    "oracle-pricing",
    "reentrancy-composition",
    "spec-conformance",
    "upgradeability",
)


#: One row per (fact kind → lane). A fact can brief more than one lane; each
#: lane gets the question *its* lens should ask about that fact. The wording is
#: fixed, the fact is not — which is what makes this derivation rather than a
#: template: no fact, no lead.
ROUTES: tuple[_Route, ...] = (
    _Route(
        "asset-id-pair", "accounting",
        "For EVERY transfer in this function, check the asset id matches the "
        "side being settled, not merely that some asset id is passed.",
        "More than one asset identifier is in scope at a single payout, so "
        "picking the wrong one is a silent drain rather than a revert.",
    ),
    _Route(
        "asset-id-pair", "cross-chain",
        "Which chain is this code standing on, and which side escrowed the "
        "asset it is paying out? Settle-side and escrow-side must agree.",
        "Two asset ids in one settlement path is the sending/receiving pair; "
        "a cross-domain contract can pay from the wrong side's balance.",
    ),
    _Route(
        "multi-path-payout", "reentrancy-composition",
        "Trace this try/catch statement by statement and enumerate the payout "
        "count along EACH success and failure path.",
        "A try/catch with more than one value-moving call can pay out on both "
        "the try and the catch branch.",
    ),
    _Route(
        "multi-path-payout", "accounting",
        "Does the ledger debit once per payout, or once per call? Count both "
        "along the failure path.",
        "Multiple payout sites under one accounting update is how a double "
        "payout stays balanced on paper.",
    ),
    _Route(
        "attacker-controlled-call", "reentrancy-composition",
        "Assume this callee is attacker-written. What state is mid-update when "
        "control leaves, and what can it call back into?",
        "The call target is chosen by the caller, so the callee's behaviour is "
        "an attacker input, not an integration assumption.",
    ),
    _Route(
        "attacker-controlled-call", "business-logic",
        "What does the code assume the callee did on return, and what happens "
        "if it did nothing, reverted, or consumed all the gas?",
        "A caller-chosen callee can return successfully having done nothing.",
    ),
    _Route(
        "allowance-around-call", "reentrancy-composition",
        "What is the state of the allowance along each return path: success, "
        "revert, and caught-revert?",
        "An allowance granted before an external call and reset only on the "
        "happy path leaves a standing approval on every other path.",
    ),
    _Route(
        "allowance-around-call", "access-control",
        "Who ends up able to spend this allowance, and for how long?",
        "A residual approval is an authorisation the access model never "
        "granted explicitly.",
    ),
    _Route(
        "caller-growable-collection", "business-logic",
        "Cost the growth of this collection and check recoverability: can a "
        "caller grow it until the exit path no longer fits in a block?",
        "The collection is grown from an externally callable function, so its "
        "size is an attacker input.",
    ),
    _Route(
        "unbounded-iteration", "business-logic",
        "What is the largest this loop can get, who pays for it, and is there "
        "any path that still works once it is too large?",
        "The loop bound is a collection length a caller controls.",
    ),
    _Route(
        "unbounded-iteration", "mev-ordering",
        "Can an attacker inflate this loop cheaply to block someone else's "
        "exit at a moment of their choosing?",
        "Growth an attacker controls plus an iteration on an exit path is a "
        "timed griefing primitive.",
    ),
    _Route(
        "value-ledger", "accounting",
        "For this ledger: does every credit correspond to value that actually "
        "arrived, and every debit to value that actually left?",
        "A per-account ledger is the protocol's claim about who owns what; a "
        "credit without an arrival is unbacked.",
    ),
    _Route(
        "ledger-write", "access-control",
        "Who may reach this ledger write, and does the check bind the caller "
        "to the account being credited?",
        "An externally reachable ledger mutation is where authorisation and "
        "accounting meet.",
    ),
    # ── account abstraction (#3397) ─────────────────────────────────────
    # Each question is deliberately about the whole flow rather than the site:
    # the six AA detectors already answer the site-level questions, and a lane
    # that re-reports a pattern hit has added nothing.
    _Route(
        "aa-validation", "account-abstraction",
        "Given THIS validation logic, who ends up funding this user-op, and can "
        "one be crafted that validates and then costs the paymaster or the "
        "account more than validation priced? Track the deposit and stake "
        "accounting across the EntryPoint boundary.",
        "A detector can see that the EntryPoint check is present and that no "
        "banned opcode is read. Whether this paymaster is drainable given this "
        "validation logic is a question about the economics of the whole flow, "
        "which is what this lane is for.",
    ),
    _Route(
        "aa-module-install", "account-abstraction",
        "Work install and uninstall as an ordering problem: can a module be "
        "installed that widens authority, collide with a sibling's storage "
        "namespace, or leave state behind after uninstall? Judge the "
        "composition, not the individual guard.",
        "Install order, validator and hook composition, and storage namespacing "
        "are properties of the account as a whole. A per-site detector sees one "
        "install at a time and cannot decide any of them.",
    ),
    _Route(
        "aa-delegated-eoa", "account-abstraction",
        "Follow the delegation lifecycle: what does re-delegating this account "
        "do to storage the previous delegate wrote, and who can claim a freshly "
        "delegated account before its owner does?",
        "An EIP-7702 delegate shares one storage layout with every delegate the "
        "account has ever had, so the hazard lives in the lifecycle rather than "
        "in any single function.",
    ),
)


# ── the shared lane-routing answer (#3912) ──────────────────────────────
#
# `ROUTES` and `_CONSEQUENCE_LANE` route by fact KIND, so a fact lands in the
# same lanes whatever function it sits in, and a lane no table row names can
# never receive one (#3413). Phase 2 already asks, per review locus, one Noul
# per lane and a Choice of the primary lane (row 2.16) and records the answers
# on `review-allocation.json`. This reads them, it does not re-ask: a fact or
# sweep lead whose function has an answer goes to the lanes the model chose,
# minus the table lanes it confidently ruled out, with the table lanes beside
# them as `heuristicValue`. A locus with no answer keeps the table.

#: The question a lead routed by the model, not by a table row, carries.
_MODEL_ROUTE_QUESTION = (
    "The typed lane routing sends this function to your lane. Read it with "
    "your lane's lens: what does this {kind} fact let an attacker do here?"
)
_MODEL_ROUTE_WHY = (
    "routed by the Phase 2 per-locus lane answer (row 2.16), not by the "
    "fixed fact-kind table, which does not route {kind} facts to this lane"
)


def locus_routing(allocation: dict | None) -> dict[str, dict]:
    """``{name: route}`` from the Phase 2 lane answers. Pure.

    ``route`` holds ``lanes`` (the primary lane, then every confident-yes
    lane), ``no`` (the confident-no lanes) and ``record`` (the p2 decision
    records, so this artifact cites the same ids). Keyed by ``Contract.fn``
    and by the bare function name; a bare name two contracts share is
    ambiguous and dropped, so it routes by the table.
    """
    from audit_core.jev_questions import recorded_label, split_name

    out: dict[str, dict] = {}
    ambiguous: set[str] = set()
    for row in _as_rows(allocation, "allocations"):
        routing = ((row.get("jev") or {}).get("routing")
                   if isinstance(row.get("jev"), dict) else None)
        if not isinstance(routing, dict):
            continue
        ep = str(row.get("entryPoint") or "")
        raw_lanes = routing.get("lanes")
        lanes_rec: dict = raw_lanes if isinstance(raw_lanes, dict) else {}
        yes = [lane for lane, rec in lanes_rec.items()
               if isinstance(rec, dict) and rec.get("state") == "yes" and lane in ROUTABLE_LANES]
        no = {lane for lane, rec in lanes_rec.items()
              if isinstance(rec, dict) and rec.get("state") == "no"}
        primary = recorded_label(routing.get("primaryLane"))
        lanes = [primary] if primary in ROUTABLE_LANES and primary not in no else []
        lanes += [lane for lane in yes if lane not in lanes]
        if not lanes and not no:
            continue
        route = {"lanes": lanes, "no": no, "record": {
            k: routing[k] for k in ("primaryLane", "lanes") if k in routing}}
        contract, fn = split_name(ep)
        if contract:
            out[f"{contract}.{fn}"] = route
        if fn in out and out[fn] is not route:
            ambiguous.add(fn)
        out.setdefault(fn, route)
    for fn in ambiguous:
        out.pop(fn, None)
    return out


def _routed_lanes(table: list[str], route: dict | None) -> list[str]:
    """The table lanes minus the confident-no ones, plus the model's lanes."""
    if not route:
        return table
    lanes = [lane for lane in table if lane not in route["no"]]
    lanes += [lane for lane in route["lanes"] if lane not in lanes]
    return lanes or table


def _routing_record(table: list[str], route: dict) -> dict:
    return {"routing": {**route["record"], "heuristicValue": list(table)}}


def route_leads(
    facts: list[StructuralFact], routing: dict[str, dict] | None = None,
) -> list[dict]:
    """Group the routed leads by lane. Pure.

    *routing* is :func:`locus_routing`'s map. Without it, or when no fact's
    function has an answer, this is the fixed-table routing exactly. (#3912)

    Returns one entry per lane that has at least one lead. A lane with no facts
    gets no *lead* here, and never a hedged one: a briefing that names state the
    target lacks is worse than no briefing, because the lane spends its budget
    looking for it.

    It does get an *entry*, though. :func:`build_briefing` adds a present-but-
    empty one for every routable lane, carrying the reason it is empty, because
    an absent entry is what the Phase-4 lead reads as "no matching
    structure". (#3396)
    """
    if routing and any(f.function in routing for f in facts):
        return _route_leads_typed(facts, routing)
    by_lane: dict[str, list[dict]] = {}
    for route in ROUTES:
        matched = [f for f in facts if f.kind == route.kind]
        if not matched:
            continue
        leads = by_lane.setdefault(route.lane, [])
        leads.append({
            "leadId": f"L-{route.lane}-{len(leads) + 1:02d}",
            "question": route.question,
            "why": route.why,
            "factKind": route.kind,
            "factIds": [f.id for f in matched[:12]],
            "evidence": [
                {
                    "file": f.file,
                    "line": f.line,
                    "subject": f.subject,
                    "detail": f.detail,
                    "fragment": f.fragment,
                }
                for f in matched[:12]
            ],
        })
    return [
        {"lane": lane, "leadCount": len(leads), "leads": leads}
        for lane, leads in sorted(by_lane.items())
    ]


def _evidence(f: StructuralFact) -> dict:
    return {"file": f.file, "line": f.line, "subject": f.subject,
            "detail": f.detail, "fragment": f.fragment}


def _route_leads_typed(
    facts: list[StructuralFact], routing: dict[str, dict],
) -> list[dict]:
    """:func:`route_leads` with each fact sent to its locus's answered lanes."""
    table: dict[str, list[str]] = {}
    for route in ROUTES:
        table.setdefault(route.kind, []).append(route.lane)
    rows: dict[tuple[str, str], _Route] = {(r.lane, r.kind): r for r in ROUTES}
    groups: dict[tuple[str, str], list[StructuralFact]] = {}
    for f in facts:
        if f.kind not in table:
            continue
        for lane in _routed_lanes(table[f.kind], routing.get(f.function)):
            groups.setdefault((lane, f.kind), []).append(f)
    order = [(r.lane, r.kind) for r in ROUTES]
    order += sorted(k for k in groups if k not in rows)
    by_lane: dict[str, list[dict]] = {}
    for lane, kind in order:
        matched = groups.get((lane, kind))
        if not matched:
            continue
        row = rows.get((lane, kind))
        leads = by_lane.setdefault(lane, [])
        lead: dict = {
            "leadId": f"L-{lane}-{len(leads) + 1:02d}",
            "question": row.question if row else _MODEL_ROUTE_QUESTION.format(kind=kind),
            "why": row.why if row else _MODEL_ROUTE_WHY.format(kind=kind),
            "factKind": kind,
            "factIds": [f.id for f in matched[:12]],
            "evidence": [_evidence(f) for f in matched[:12]],
        }
        routed = {f.function: _routing_record(table[kind], routing[f.function])["routing"]
                  for f in matched[:12] if f.function in routing}
        if routed:
            lead["jev"] = {"routing": routed}
        leads.append(lead)
    return [
        {"lane": lane, "leadCount": len(leads), "leads": leads}
        for lane, leads in sorted(by_lane.items())
    ]


# ── protocol model ──────────────────────────────────────────────────────


def build_protocol_model(
    *,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    policies: dict | None = None,
    recon: dict | None = None,
) -> dict:
    """Assemble the protocol model from artifacts that already exist.

    Every field records where it came from and is omitted when its source is
    absent — the model must never assert what no upstream artifact said. The
    ``missing`` list names the artifacts that were not available, so a lane can
    tell a thin briefing from a simple protocol.
    """
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    ac = actors if isinstance(actors, dict) else {}
    vf = value_flow if isinstance(value_flow, dict) else {}
    ep = policies if isinstance(policies, dict) else {}
    rc = recon if isinstance(recon, dict) else {}

    missing = [
        name for name, present in (
            ("fingerprint.json", bool(fp)), ("actors.json", bool(ac)),
            ("value-flow.json", bool(vf)), ("expected-policies.json", bool(ep)),
            ("recon.json", bool(rc)),
        ) if not present
    ]

    custody = vf.get("valueCustody") if isinstance(vf.get("valueCustody"), dict) else {}
    # `valueCustody.direct` entries are display strings ("path (bridge custody:
    # relayer)"); strip the annotation so the model names files, not captions.
    def _paths(key: str) -> list[str]:
        raw = (custody or {}).get(key) or []
        out: list[str] = []
        for e in raw if isinstance(raw, list) else []:
            if isinstance(e, str) and e.strip():
                out.append(e.split(" (")[0].split(" → ")[0].split(": ")[0].strip())
        return out

    actor_rows = [
        {
            "name": a.get("name", ""),
            "trustLevel": a.get("trustLevel", ""),
            "powers": [p for p in (a.get("powers") or []) if isinstance(p, str)][:6],
        }
        for a in (ac.get("actors") or [])
        if isinstance(a, dict) and a.get("name")
    ]

    value_policies = [
        {
            "id": p.get("id", ""),
            "function": p.get("function", ""),
            "locus": p.get("locus", ""),
            "statement": p.get("statement", ""),
            "checkHint": p.get("checkHint", ""),
        }
        for p in (ep.get("policies") or [])
        if isinstance(p, dict) and p.get("valueAffecting")
    ][:25]

    model: dict = {
        "protocol": fp.get("protocol", ""),
        "category": fp.get("category", ""),
        "framework": fp.get("framework", ""),
        "upgradeModel": fp.get("upgradeModel", ""),
        "ercs": [e for e in (fp.get("ercsDetected") or []) if isinstance(e, str)],
        "custodyFiles": _paths("direct"),
        "externalCustody": _paths("external"),
        "accountingModel": vf.get("accountingModel", ""),
        "actors": actor_rows,
        "trustBoundaries": [
            b for b in (ac.get("trustBoundaries") or []) if isinstance(b, str)
        ][:12],
        "authModel": ac.get("authModel", ""),
        # The authors' own words about what the code is *meant* to do. This is
        # the only statement of intent in the pipeline, and it is what a
        # spec-conformance bug is measured against.
        "statedIntent": value_policies,
        "specDrift": [
            d for d in (rc.get("specDrift") or []) if isinstance(d, dict)
        ][:10],
        "sources": [
            name for name, present in (
                ("fingerprint.json", bool(fp)), ("actors.json", bool(ac)),
                ("value-flow.json", bool(vf)),
                ("expected-policies.json", bool(ep)), ("recon.json", bool(rc)),
            ) if present
        ],
        "missing": missing,
    }
    # Drop empty fields rather than shipping a model full of blanks that reads
    # as "this protocol has no actors" instead of "actors.json was absent".
    return {k: v for k, v in model.items() if v or k in {"sources", "missing"}}


#: Why a routable lane's entry is present and empty. Generic form; two lanes get
#: a specific one below, because their feed is single and naming it is what makes
#: the emptiness checkable rather than a shrug.
_EMPTY_LANE_REASON = (
    "no lead routed to this lane. The briefing HAS a routing key for it, so the "
    "entry is present and empty on purpose: nothing in the source walk or in the "
    "upstream feeds matched this lane's lens on this target. Read that as 'no "
    "matching structure was found', not as 'the briefing cannot brief this lane'. "
    "summary.leadsBySource names the feeds that contributed nothing at all."
)

#: The empty-entry reason for lanes whose leads come from one identifiable place,
#: so "empty" states which input was empty. (#3396, #3397)
_EMPTY_LANE_REASON_BY_LANE: dict[str, str] = {
    "spec-conformance": (
        "no lead routed to this lane because expected-policies.json reconstructed "
        "no policy and recon.json recorded no spec drift. The entry is present "
        "and empty on purpose: it means the intent could not be reconstructed, "
        "not that the implementation matches its intent. Check whether "
        "expected-policies ran at all before treating this lane as N/A."
    ),
    "account-abstraction": (
        "no lead routed to this lane because no account-abstraction structure was "
        "found in the in-scope source: no ERC-4337 validation entry point, no "
        "ERC-6900 / ERC-7579 / Safe module wiring, and no EIP-7702 delegation "
        "marker. This lane is conditional, so an empty entry here is the recorded "
        "N/A for it rather than an unreviewed bug class."
    ),
}


def _empty_lane_entry(lane: str) -> dict:
    """A present-but-empty entry for a routable lane. (#3396)"""
    return {
        "lane": lane,
        "leadCount": 0,
        "leads": [],
        "reason": _EMPTY_LANE_REASON_BY_LANE.get(lane, _EMPTY_LANE_REASON),
    }


def build_briefing(
    facts: list[StructuralFact],
    protocol_model: dict,
    *,
    surface_sweep: dict | None = None,
    async_composition: dict | None = None,
    known_exploits: dict | None = None,
    adversary: dict | None = None,
    taint: dict | None = None,
    privilege: dict | None = None,
    allocation: dict | None = None,
    read_only_reentrancy: dict | None = None,
    policies: dict | None = None,
    recon: dict | None = None,
    message_lifecycle: dict | None = None,
    oapp_misuse: dict | None = None,
    config_interactions: dict | None = None,
    lifecycle_review: dict | None = None,
    value_flow_completeness: dict | None = None,
    vm_semantic_diff: dict | None = None,
    zk_provenance: dict | None = None,
    monotonicity: dict | None = None,
    scope: dict | None = None,
    #: How many in-scope sources the structural walk actually read. `None` when
    #: the caller did not measure it. (#3525)
    sourcesRead: int | None = None,
) -> dict:
    """The whole ``lane-briefing.json`` payload. Pure.

    The briefing is the hub for the upstream producers that were each computing
    the right thing and being read by nothing (#3316–#3319, #3324, the two p2
    optimizers #3377/#3378, the read-only-reentrancy map #3391, then the
    lifecycle/composition set #3368, the negative-space one #3370, the
    reconstructed intent #3396, and the cross-chain VM diff / ZK provenance /
    monotonicity trio #3307). Their leads are merged into the same per-lane
    structure as the structural ones and carry the same evidence contract, so a
    lane cannot tell — and should not need to — whether a lead came from the
    source walk or from an upstream artifact.

    Every lane in :data:`ROUTABLE_LANES` gets an entry even when nothing routed to
    it, carrying the reason it is empty. Before that, a lane the briefing had no
    key for was simply absent, and the Phase-4 lead's "no lead means no matching
    structure" rule turned that absence into a clean bill of health. (#3396)
    """
    # The p2 per-locus lane answers, when the allocation carries them. (#3912)
    routing = locus_routing(allocation)
    lanes = route_leads(facts, routing)
    kinds: dict[str, int] = {}
    for f in facts:
        kinds[f.kind] = kinds.get(f.kind, 0) + 1

    policy_leads = expected_policy_leads(policies, recon)
    lifecycle_leads = message_lifecycle_leads(message_lifecycle)
    oapp_leads = oapp_misuse_leads(oapp_misuse)
    config_leads = config_interaction_leads(config_interactions)
    state_leads = lifecycle_review_leads(lifecycle_review)
    negative_space = value_flow_completeness_leads(value_flow_completeness)
    # Three more producers that computed the right thing and were read by nothing
    # (#3307): the cross-chain VM diff, the ZK verifier provenance, and the
    # monotonicity expectation-mismatches (whose reviewLeads were built FOR p4).
    vmdiff_leads = vm_semantic_diff_leads(vm_semantic_diff)
    zk_leads = zk_provenance_leads(zk_provenance)
    mono_leads = monotonicity_leads(monotonicity)
    prior_leads, prior_appendix = known_exploit_leads(known_exploits)
    # The prior audit's own FIXED findings, re-opened as "did the fix reach
    # every site". Routed like any other lead, so a lane cannot tell where it
    # came from. (#3493)
    priorfix_leads = incomplete_fix_leads(scope)

    wired = [
        *surface_sweep_leads(surface_sweep, routing),
        *async_boundary_leads(async_composition),
        *adversary_hypothesis_leads(adversary),
        *taint_flow_leads(taint),
        *privilege_leads(privilege),
        *allocation_leads(allocation),
        *ro_reentrancy_leads(read_only_reentrancy),
        *policy_leads,
        *lifecycle_leads,
        *oapp_leads,
        *config_leads,
        *state_leads,
        *negative_space,
        *vmdiff_leads,
        *zk_leads,
        *mono_leads,
        *prior_leads,
        *priorfix_leads,
    ]

    by_lane = {entry["lane"]: entry for entry in lanes}
    for lead in wired:
        lane = lead.pop("lane")
        entry = by_lane.setdefault(lane, {"lane": lane, "leadCount": 0, "leads": []})
        entry["leads"].append(lead)
    for entry in by_lane.values():
        entry["leadCount"] = len(entry["leads"])
        entry["reason"] = ""
    # A routable lane with nothing routed to it is present and EMPTY, never
    # absent: absent is what the lead reads as "no matching structure". (#3396)
    for lane in ROUTABLE_LANES:
        by_lane.setdefault(lane, _empty_lane_entry(lane))
    lanes = [by_lane[k] for k in sorted(by_lane)]

    sources_used = {
        "surface-sweep": len(surface_sweep_leads(surface_sweep, routing)),
        "async-composition": len(async_boundary_leads(async_composition)),
        "adversary-hypotheses": len(adversary_hypothesis_leads(adversary)),
        "taint-flows": len(taint_flow_leads(taint)),
        "known-exploits": len(prior_leads),
        "excessive-privilege": len(privilege_leads(privilege)),
        "review-allocation": len(allocation_leads(allocation)),
        "read-only-reentrancy": len(ro_reentrancy_leads(read_only_reentrancy)),
        "expected-policies": len(policy_leads),
        "message-lifecycle": len(lifecycle_leads),
        "oapp-integration-misuse": len(oapp_leads),
        "config-interactions": len(config_leads),
        "lifecycle-review": len(state_leads),
        "value-flow-completeness": len(negative_space),
        "vm-semantic-diff": len(vmdiff_leads),
        "zk-provenance": len(zk_leads),
        "monotonicity": len(mono_leads),
    }

    notes: list[str] = []
    if sourcesRead == 0:
        notes.append(
            "the structural walk read 0 in-scope source files, so "
            "structuralFacts is 0 by construction rather than by analysis. This "
            "is the tool's only independent contribution -- everything else is "
            "pass-through aggregation -- so with it empty the briefing is a "
            "router, not an analyser. Check scope.json inScope against the "
            "paths the sources actually live under (#3499, #3514)."
        )
    if not facts and not wired:
        notes.append(
            "no structural fact fired and no upstream artifact contributed, so the "
            "lanes get the protocol model only. This is 'nothing was derived', "
            "not 'the target is simple'; check that the in-scope sources were "
            "found and that the p1-p3 producers ran."
        )
    if protocol_model.get("missing"):
        notes.append(
            "protocol model is partial. Absent upstream artifact(s): "
            + ", ".join(protocol_model["missing"])
        )
    # "The artifact does not exist" and "it ran and found nothing" are different
    # facts and the lead needs them apart. The three same-phase feeds are the
    # ones that matter: `lane_briefing` consumes surface-sweep.json,
    # lifecycle-review.json and async-composition.json, all produced LATER in
    # p4, so the documented run order guaranteed they were absent. Measured on
    # one target, only the order changed: 13 leads across 2 of 10 lanes, against
    # 67 across all of them after the re-run -- 54 of the 67 from artifacts that
    # did not exist yet. An empty lane is then indistinguishable from "this
    # target has no surface for that lane", and the natural response is to skip
    # it. (#3520)
    same_phase = {
        "surface-sweep": surface_sweep,
        "lifecycle-review": lifecycle_review,
        "async-composition": async_composition,
    }
    missing_same_phase = sorted(k for k, v in same_phase.items() if not v)
    absent = [
        k for k, v in sources_used.items()
        if v == 0 and k not in missing_same_phase
    ]
    if absent:
        notes.append(
            "contributed no lead: " + ", ".join(sorted(absent))
            + ". Either the producer did not run, or it genuinely found nothing. "
            "Read its own artifact to tell those apart; the briefing does not "
            "invent a lead to fill the gap."
        )
    if missing_same_phase:
        notes.append(
            "BUILT WITHOUT " + ", ".join(missing_same_phase)
            + " - these are p4 artifacts produced LATER in this phase, so the "
            "briefing was built before they existed. Any lane that is empty may "
            "be empty for that reason, NOT because the target has no surface for "
            "it. Run review_prep, surface_sweep, lifecycle_review and "
            "async_composition, then re-run lane_briefing before fanning out."
        )
    # The per-feed cap is deliberate, but silently dropping the tail would make
    # "12 leads" read as "12 items existed". Say what was capped and where the
    # rest still lives.
    #
    # The counts are the *eligible* rows, not the raw ones, and each list the
    # feeds slice separately is counted separately. Counting raw rows would have
    # claimed a cap that never fired: a message-lifecycle with 15 edge cases of
    # which 4 are `derivedFrom=template` briefs 11 and caps nothing, and a
    # value-flow-completeness that did not reach `status: run` briefs none at
    # all. A note that over-claims is the same defect as one that under-reports.
    capped = [
        f"{label} ({n} item(s))"
        for label, n in (
            ("expected-policies policies", len(_as_rows(policies, "policies"))),
            ("expected-policies specDrift", len(_as_rows(recon, "specDrift"))),
            ("message-lifecycle edge cases", len([
                e for e in _as_rows(message_lifecycle, "edgeCases")
                if str(e.get("derivedFrom") or "").strip().lower() != "template"
            ])),
            ("oapp-integration-misuse scenarios",
             len(_as_rows(oapp_misuse, "scenarios"))),
            ("config-interactions scenarios",
             len(_as_rows(config_interactions, "scenarios"))),
            ("config-interactions transitions",
             len(_as_rows(config_interactions, "suspiciousTransitions"))),
            ("lifecycle-review items", len(_as_rows(lifecycle_review, "items"))),
            ("value-flow-completeness findings", len([
                f for f in _as_rows(value_flow_completeness, "findings")
                if not f.get("intentSuppressed")
            ]) if str(
                (value_flow_completeness or {}).get("status") or "",
            ).strip().lower() == "run" else 0),
        )
        if n > _MAX_LEADS_PER_FEED
    ]
    if capped:
        notes.append(
            f"capped at {_MAX_LEADS_PER_FEED} lead(s) per feed, so one verbose "
            f"producer cannot crowd out a rare high-value one: "
            + "; ".join(capped)
            + ". The remainder is in each producer's own artifact, not lost."
        )
    templated = _template_edge_cases(message_lifecycle)
    if templated:
        notes.append(
            f"message-lifecycle held {templated} edge case(s) marked "
            f"derivedFrom=template, which describe the generic lifecycle rather "
            f"than this target's states, so they were not briefed to a lane. Read "
            f"message-lifecycle.json directly if you want them."
        )
    empty_lanes = [e["lane"] for e in lanes if not e["leadCount"]]
    if empty_lanes:
        notes.append(
            "routable but empty: " + ", ".join(empty_lanes)
            + ". Each carries its own reason. An empty entry is a derived "
            "absence, which is not the same as a lane the briefing cannot "
            "address."
        )
    return {
        "protocolModel": protocol_model,
        "structuralFacts": [fact_row(f) for f in facts],
        "laneBriefings": lanes,
        # Low-confidence prior art, kept out of the lanes so it cannot crowd the
        # briefing, but not discarded. (#3318)
        "priorArtAppendix": prior_appendix,
        # Quantifiable deviation hypotheses for the p6 ledger. (#3319)
        "profitabilitySeeds": profitability_seeds(adversary),
        "summary": {
            "factCount": len(facts),
            # `structuralFacts: 0` from 15 files and from 0 files are very
            # different results, and were indistinguishable. (#3525)
            "sourcesRead": sourcesRead,
            "factKinds": dict(sorted(kinds.items())),
            "lanesBriefed": [e["lane"] for e in lanes if e["leadCount"]],
            # Every lane the briefing could have addressed, so "this lane got
            # nothing" and "this lane has no key" stay tellable apart. (#3396)
            "lanesRoutable": sorted(ROUTABLE_LANES),
            "lanesEmpty": empty_lanes,
            "leadCount": sum(entry["leadCount"] for entry in lanes),
            "wiredLeadCount": len(wired),
            "leadsBySource": sources_used,
            "notes": notes,
        },
        # A field the coverage reconciliation reads, not just a note the terse
        # digest truncates: a briefing built without its same-phase feeds is
        # DEGRADED, and an empty lane in it is not a recorded N/A. (#3520)
        "coverageLimitation": (
            "the structural walk read 0 in-scope source files: structuralFacts "
            "is 0 by construction, not by analysis. Check scope.json inScope "
            "against where the sources live (#3499, #3514)."
            if sourcesRead == 0 else
            "built without " + ", ".join(missing_same_phase)
            + " (p4 artifacts produced later in this phase). An empty lane here "
            "is UNDECIDED, not 'no surface': re-run lane_briefing after "
            "surface_sweep, lifecycle_review and async_composition."
            if missing_same_phase else ""
        ),
    }


# ── shell ───────────────────────────────────────────────────────────────


@dataclass  # mutable builder: accumulates the scoped source list
class _Sources:
    rows: list[tuple[str, str]] = field(default_factory=list)


def collect_sources(repo: Path, scope: dict | None) -> list[tuple[str, str]]:
    """Read the in-scope Solidity sources as ``(rel, text)``.

    Routed through :func:`sol_scope.select_sol_sources`, the one selector that
    applies the whole scope rule including the ``inScope`` override. The private
    p1 walk this used before dropped every `test/` path BEFORE the scope was
    consulted, so on a project whose contracts live under `test/` the structural
    walk read 0 files and reported `structuralFacts: 0` — indistinguishable from
    having read 15 and found nothing. The walk is this tool's only independent
    contribution; everything else is pass-through aggregation, so with it at
    zero `lane_briefing` is a router, not an analyser. (#3499, #3514, #3525)
    """
    from audit_core.sol_scope import select_sol_sources

    acc = _Sources()
    for rel in select_sol_sources(Path(repo), scope).files:
        try:
            acc.rows.append(
                (rel, (Path(repo) / rel).read_text(errors="replace")))
        except OSError:
            continue
    return acc.rows


def run_lane_briefing(
    repo: Path,
    *,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    policies: dict | None = None,
    recon: dict | None = None,
    surface_sweep: dict | None = None,
    async_composition: dict | None = None,
    known_exploits: dict | None = None,
    adversary: dict | None = None,
    taint: dict | None = None,
    privilege: dict | None = None,
    allocation: dict | None = None,
    read_only_reentrancy: dict | None = None,
    message_lifecycle: dict | None = None,
    oapp_misuse: dict | None = None,
    config_interactions: dict | None = None,
    lifecycle_review: dict | None = None,
    value_flow_completeness: dict | None = None,
    vm_semantic_diff: dict | None = None,
    zk_provenance: dict | None = None,
    monotonicity: dict | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Derive the Phase-4 lane briefing and write ``lane-briefing.json``."""
    _log("deriving lane briefing from source + upstream artifacts")
    sources = collect_sources(repo, scope)
    facts = extract_structural_facts(sources)
    suppressed: list[dict] = []
    from audit_core import jev

    if jev.enabled():
        # Ask the candidate functions their fact Nouls and re-read the facts
        # with the answers; keyless, the walk above is the whole story. (#3910)
        candidates: list[tuple[str, int, str]] = []
        extract_structural_facts(sources, candidates=candidates)
        answers = ask_fact_questions(repo, candidates, output_dir=output_dir)
        if answers:
            facts = extract_structural_facts(
                sources, jev_answers=answers, suppressed=suppressed)
    # `structuralFacts: 0` from 15 files and from 0 files are very different
    # results and were indistinguishable. Report what the walk actually read.
    # (#3525)
    _log(f"structural walk read {len(sources)} in-scope source file(s)")
    model = build_protocol_model(
        fingerprint=fingerprint, actors=actors, value_flow=value_flow,
        policies=policies, recon=recon,
    )
    result = build_briefing(
        facts, model,
        surface_sweep=surface_sweep, async_composition=async_composition,
        known_exploits=known_exploits, adversary=adversary, taint=taint,
        privilege=privilege, allocation=allocation,
        read_only_reentrancy=read_only_reentrancy,
        policies=policies, recon=recon,
        message_lifecycle=message_lifecycle, oapp_misuse=oapp_misuse,
        config_interactions=config_interactions,
        lifecycle_review=lifecycle_review,
        value_flow_completeness=value_flow_completeness,
        vm_semantic_diff=vm_semantic_diff,
        scope=scope,
        zk_provenance=zk_provenance,
        monotonicity=monotonicity,
        sourcesRead=len(sources),
    )
    if suppressed:
        # A fact the typed model judged false is kept on the record beside its
        # hint-word verdict, never silently dropped. (#3910)
        result.setdefault("jev", {})["suppressedFacts"] = suppressed
    if jev.enabled():
        # The read order inside each lane, and the appendix gate. (#3914)
        result = apply_lead_answers(
            result,
            ask_lead_questions(result, repo=repo, known_exploits=known_exploits,
                               output_dir=output_dir),
            known_exploits=known_exploits)
    _log(
        f"{result['summary']['factCount']} structural fact(s) produced "
        f"{result['summary']['leadCount']} lead(s) across "
        f"{len(result['summary']['lanesBriefed'])} lane(s)"
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "lane-briefing.json", json.dumps(result, indent=2) + "\n",
        )
    return result


#: What a lane is told when the briefing holds no key for its name at all. This
#: is the case #3396 was about: it is NOT a derived absence, and a specialist that
#: reads it as one concludes the target has no surface for its bug class. (#3396)
_UNROUTABLE_LANE_NOTE = (
    "this lane has no routing key in the briefing, so the absence of leads is "
    "NOT derived: nothing could ever route here. Do not read it as 'no matching "
    "structure'. Work the generic lens and report the gap, because a lane the "
    "briefing cannot address is a wiring defect rather than a clean target."
)


def briefing_for_lane(briefing: dict, lane: str) -> dict:
    """The slice one lane receives: the protocol model plus that lane's leads.

    The lead subagent hands this to each specialist, so a lane needs no
    hand-written target context — which is the acceptance test for #3298.

    A lane with no leads gets one of two notes, and they mean opposite things: a
    *routable* lane's emptiness is derived from this target, while an *unroutable*
    lane's is a hole in the briefing. Collapsing the two is what let
    ``spec-conformance`` be told its bug class was absent for as long as it
    was. (#3396)
    """
    entry = next(
        (
            e for e in (briefing.get("laneBriefings") or [])
            if isinstance(e, dict) and e.get("lane") == lane
        ),
        None,
    )
    routable = lane in ROUTABLE_LANES
    lead_count = int((entry or {}).get("leadCount") or 0)
    if lead_count:
        note = ""
    elif not routable:
        note = _UNROUTABLE_LANE_NOTE
    elif entry is None:
        # Routable, yet the briefing holds no entry: it was written before the
        # routable-lane set existed, or hand-edited. Either way the absence was
        # not derived from this target, so it must not be read as one.
        note = (
            "this briefing has no entry for a lane it CAN route to, so it "
            "predates the routable-lane set or was edited by hand. Re-run "
            "lane_briefing; do not read this absence as 'no matching structure'."
        )
    else:
        note = (
            "no structural lead routed to this lane. Work the generic lens; "
            "the absence is derived, not an omission. "
            + str(entry.get("reason") or _EMPTY_LANE_REASON)
        )
    return {
        "lane": lane,
        "protocolModel": briefing.get("protocolModel", {}),
        "leads": (entry or {}).get("leads", []),
        "leadCount": lead_count,
        # Explicit, so a lane never has to infer from an empty list whether the
        # briefing had anything to say about it. (#3396)
        "routable": routable,
        "note": note,
    }


# ── upstream artifacts routed into the briefing ─────────────────────────
#
# Seventeen producers computed exactly the right thing and nothing read it. Each
# is routed to the lane that owns its hazard, carrying its own evidence — the
# same fact-not-prose rule the structural leads follow, so a feed that produced
# nothing contributes nothing rather than a hedged lead. The seventeen are
# `surface_sweep_leads`, `async_boundary_leads`, `known_exploit_leads`,
# `adversary_hypothesis_leads` and `taint_flow_leads` (#3316–#3319, #3324);
# `privilege_leads`, `allocation_leads` and `ro_reentrancy_leads` (#3377, #3378,
# #3391); `message_lifecycle_leads`, `oapp_misuse_leads`,
# `config_interaction_leads` and `lifecycle_review_leads` (#3368);
# `value_flow_completeness_leads` (#3370); `expected_policy_leads` (#3396); and
# `vm_semantic_diff_leads`, `zk_provenance_leads` and `monotonicity_leads`
# (#3307). They are the same seventeen rows `build_briefing` reports in
# `summary.leadsBySource`, so a feed added here without a row there (or the
# reverse) is the drift this comment exists to catch.
#
# "Available in the resource map" is the weak guarantee: whether the reviewing
# lane saw the artifact depended on the agent choosing to pull it. Routing it
# here makes the hand-off a declared contract instead. (#3368)

#: How many leads one feed may contribute. A single verbose producer (a
#: forty-state lifecycle) must not crowd out a rare, high-value one, the same
#: reason `_cap_by_kind` caps the structural facts per kind rather than overall.
_MAX_LEADS_PER_FEED = 12


#: consequence kind → the lane that owns that sink. A multi-consequence
#: entrypoint is briefed to *every* owning lane, which is the point: the
#: under-enumeration gap is one input with a second consequence nobody looked at.
_CONSEQUENCE_LANE: dict[str, str] = {
    "external-call": "reentrancy-composition",
    "delegatecall": "upgradeability",
    "value-transfer": "accounting",
    "mint-burn": "accounting",
    "state-write": "business-logic",
    "access-check": "access-control",
    "selfdestruct": "business-logic",
}

#: async-composition hazard → the lane that owns it.
_HAZARD_LANE: dict[str, tuple[str, ...]] = {
    "reentrancy": ("reentrancy-composition",),
    "stale-read": ("reentrancy-composition",),
    "ordering": ("cross-chain", "mev-ordering"),
    "double-claim": ("cross-chain", "mev-ordering"),
    # Only a typed-model answer names this hazard (#3904): message replay is
    # the cross-chain lane's own subject.
    "replay": ("cross-chain",),
}

#: taint sink label → the lane that owns the sink it reaches.
_TAINT_SINK_LANE: tuple[tuple[str, str], ...] = (
    ("value-payout", "accounting"),
    ("payout", "accounting"),
    ("ledger", "accounting"),
    ("balance", "accounting"),
    ("transfer", "accounting"),
    ("state-key", "business-logic"),
    ("approve", "access-control"),
    ("allowance", "access-control"),
)

#: A known-exploit bug class → the lane that owns the mechanism.
_EXPLOIT_LANE: tuple[tuple[str, str], ...] = (
    ("bridge", "cross-chain"), ("cross-chain", "cross-chain"),
    ("message", "cross-chain"), ("root", "cross-chain"),
    ("reentran", "reentrancy-composition"), ("callback", "reentrancy-composition"),
    ("oracle", "oracle-pricing"), ("price", "oracle-pricing"),
    ("access", "access-control"), ("privilege", "access-control"),
    ("rounding", "accounting"), ("accounting", "accounting"),
    ("upgrade", "upgradeability"), ("proxy", "upgradeability"),
)


def _lane_for(text: str, table: tuple[tuple[str, str], ...], default: str) -> str:
    low = (text or "").lower()
    for needle, lane in table:
        if needle in low:
            return lane
    return default


def _as_rows(artifact: dict | None, key: str) -> list[dict]:
    rows = (artifact or {}).get(key)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def vm_semantic_diff_leads(vm: dict | None) -> list[dict]:
    """Cross-chain VM semantic mismatches as cross-chain leads. (#3307)

    ``vm-semantic-diff.json`` re-implements taxonomy row-by-row: it names every
    place the source and destination VMs behave differently (integer model,
    address format, replay protection, ...). It was surfaced as a resource and
    read by nothing, so whether the cross-chain lane saw a known VM difference
    depended on the agent pulling it. Each mismatch becomes a cross-chain lead
    carrying the difference, its impact, and the invariants it threatens; a
    report with no mismatch contributes nothing.
    """
    out: list[dict] = []
    for m in _as_rows(vm, "mismatches"):
        difference = str(m.get("difference") or "").strip()
        impact = str(m.get("impact") or "").strip()
        if not difference and not impact:
            continue
        mid = str(m.get("id") or "").strip()
        category = str(m.get("category") or "").strip()
        src = str(m.get("sourceEnv") or "").strip()
        dst = str(m.get("destEnv") or "").strip()
        invariants = [str(i) for i in (m.get("invariants") or []) if isinstance(i, str)]
        out.append({
            "lane": "cross-chain",
            "leadId": f"L-vmdiff-{mid or category or len(out) + 1}",
            "question": (
                f"{src or 'the source chain'} and {dst or 'the destination chain'} "
                f"differ: {difference or impact}. Find every place this code "
                f"assumes the two environments behave identically"
                + (f", especially where it relies on {', '.join(invariants[:3])}"
                   if invariants else "")
                + "."
            ),
            "why": impact or (
                f"a {category or 'semantic'} mismatch between the source and "
                f"destination VMs breaks any logic that assumed one behaviour on "
                f"both"
            ),
            "factKind": "vm-semantic-diff",
            "factIds": [mid] if mid else [],
            "evidence": [{
                "file": "",
                "line": 0,
                "subject": f"{category or 'mismatch'}: {src} vs {dst}".strip(),
                "detail": (difference + (f" -> {impact}" if impact else "")).strip(),
                "fragment": difference[:_FRAGMENT_CHARS] or impact[:_FRAGMENT_CHARS],
            }],
        })
    return out


def zk_provenance_leads(zk: dict | None) -> list[dict]:
    """ZK verifier-key / ceremony provenance as business-logic leads. (#3307)

    ``zk-provenance.json`` recompiles the circuit, regenerates the verifying key
    and diffs it against the constants in the deployed verifier. A mismatch means
    the deployed verifier proves a *different* circuit than the one audited, so
    every proof it accepts is outside the reviewed system -- and the artifact was
    read by nothing. There is no dedicated crypto lane, so this routes to
    business-logic, the lane for protocol-specific correctness no detector reaches.

    A definite mismatch fires a lead; an *unknown* fires one only when a deployed
    VK actually exists (the toolchain could not verify a real verifier, which is a
    manual-review item), never on a bare degraded artifact -- an unknown is not a
    fabricated finding, but a deployed-yet-unverified verifier is a real gap.
    """
    z = zk if isinstance(zk, dict) else {}
    if not z:
        return []
    out: list[dict] = []
    vk_match = z.get("vkMatch")
    ceremony = z.get("ceremonyVerified")
    deployed = str(z.get("deployedVkHash") or "").strip()
    regenerated = str(z.get("regeneratedVkHash") or "").strip()
    has_deployed = bool(deployed) and deployed != "unknown"

    def _evidence(subject: str, detail: str) -> list[dict]:
        return [{"file": "", "line": 0, "subject": subject, "detail": detail,
                 "fragment": (deployed or regenerated)[:_FRAGMENT_CHARS]}]

    if vk_match is False:
        out.append({
            "lane": "business-logic",
            "leadId": "L-zk-vk-mismatch",
            "question": (
                "The verifying key in the deployed verifier does NOT match the key "
                "regenerated from the circuit source. Establish which circuit the "
                "deployed verifier actually proves, and whether a proof for a "
                "different statement would be accepted."
            ),
            "why": (
                "a verifier whose VK is not the audited circuit's key checks a "
                "different statement than the one reviewed, so every proof it "
                "accepts is outside the audited system"
            ),
            "factKind": "zk-provenance",
            "factIds": ["vkMatch"],
            "evidence": _evidence(
                "deployed VK != regenerated VK",
                f"deployed={deployed[:16]} regenerated={regenerated[:16]}"),
        })
    if z.get("publicInputMatch") is False:
        circuit_n = z.get("circuitPublicInputs")
        verifier_n = z.get("verifierPublicInputs")
        out.append({
            "lane": "business-logic",
            "leadId": "L-zk-public-input-arity",
            "question": (
                f"The circuit has {circuit_n} public signal(s) but the deployed "
                f"verifier declares {verifier_n}. Establish what the extra or "
                f"missing slot is read as, and whether a caller choosing it "
                f"changes what the accepted proof attests."
            ),
            "why": (
                "a verifier reading a different number of public signals than "
                "the circuit proves accepts a proof over inputs the circuit "
                "never constrained, and the verifying-key diff passes clean "
                "while it does"
            ),
            "factKind": "zk-provenance",
            "factIds": ["publicInputMatch"],
            "evidence": _evidence(
                "circuit public signals != verifier public signals",
                f"circuit={circuit_n} verifier={verifier_n}"),
        })

    elif str(vk_match).strip().lower() == "unknown" and has_deployed:
        out.append({
            "lane": "business-logic",
            "leadId": "L-zk-vk-unverified",
            "question": (
                "The deployed verifier carries a VK the automated check could not "
                "regenerate (circom/snarkjs toolchain or circuit sources absent). "
                "Regenerate the key by hand and diff it against the deployed "
                "constants before trusting the verifier."
            ),
            "why": (
                "an unverified VK is UNKNOWN, not clean: the deployed verifier may "
                "prove a different circuit than the one audited and nothing in the "
                "pipeline has ruled that out"
            ),
            "factKind": "zk-provenance",
            "factIds": ["vkMatch"],
            "evidence": _evidence(
                "deployed VK not auto-verified",
                f"deployed={deployed[:16]} vkMatch=unknown"),
        })

    if ceremony is False:
        out.append({
            "lane": "business-logic",
            "leadId": "L-zk-ceremony",
            "question": (
                "The trusted-setup ceremony behind this verifier could not be "
                "verified. Check who contributed, whether toxic waste could remain, "
                "and what a forged proof would let an attacker do."
            ),
            "why": (
                "an unverified ceremony leaves open that a participant retained the "
                "toxic waste, which lets them forge proofs the verifier accepts"
            ),
            "factKind": "zk-provenance",
            "factIds": ["ceremonyVerified"],
            "evidence": _evidence("ceremony not verified", "ceremonyVerified=false"),
        })
    return out


def monotonicity_leads(monotonicity: dict | None) -> list[dict]:
    """Monotonicity expectation-mismatches as accounting leads. (#3307)

    ``monotonicity.json``'s ``reviewLeads`` were *designed* as p4 questions -- a
    variable whose name promises a non-decreasing quantity with a path that
    lowers it -- but nothing routed them to a lane. A monotone quantity that can
    decrease is an accounting invariant, so each lead routes to the accounting
    lane, carrying the variable, the contract, and the entry points the domain
    saw move it the wrong way. Read per contract so the file survives (the
    flattened top-level ``reviewLeads`` drops it). A run that decided nothing
    contributes nothing.
    """
    if str((monotonicity or {}).get("status") or "").strip().lower() != "run":
        return []
    out: list[dict] = []
    for contract in _as_rows(monotonicity, "contracts"):
        cfile = str(contract.get("file") or "")
        cname = str(contract.get("contract") or "")
        for lead in _as_rows(contract, "reviewLeads"):
            var = str(lead.get("variable") or "").strip()
            if not var:
                continue
            reason = str(lead.get("reason") or "").strip()
            evidence_rows = [e for e in (lead.get("evidence") or [])
                             if isinstance(e, dict)]
            fns = [str(e.get("function") or "") for e in evidence_rows
                   if e.get("function")]
            evidence = [
                {
                    "file": cfile,
                    "line": 0,
                    "subject": f"{var} in {cname}",
                    "detail": f"{e.get('function', '')}: {e.get('effect', '')}".strip(
                        ": "),
                    "fragment": str(e.get("function") or var),
                }
                for e in evidence_rows[:8]
            ] or [{"file": cfile, "line": 0, "subject": f"{var} in {cname}",
                   "detail": reason, "fragment": var}]
            out.append({
                "lane": "accounting",
                "leadId": f"L-monotonicity-{cname}-{var}",
                "question": (
                    f"`{var}` is named as a non-decreasing quantity, but the "
                    f"monotonicity domain found a path that lowers it"
                    + (f" ({', '.join(fns[:4])})" if fns else "")
                    + ". Decide whether that decrease is intended accounting or a "
                    "value leak, and which caller can reach it."
                ),
                "why": reason or (
                    f"a name that promises growth with a verdict of "
                    f"{lead.get('verdict', '')} is where an accounting invariant "
                    f"silently fails"
                ),
                "factKind": "monotonicity",
                "factIds": [var],
                "evidence": evidence,
            })
    return out


def surface_sweep_leads(
    sweep: dict | None, routing: dict[str, dict] | None = None,
) -> list[dict]:
    """Per-entrypoint consequence lists as lane leads. (#3316)

    ``surface_sweep`` exists because the pipeline finds *one* consequence of an
    attacker-controlled input and stops. On the Connext run both Criticals were
    second consequences of an already-flagged input — ``fulfill``'s ``callTo``
    gave the double payout *and* the never-revoked allowance — and this artifact
    named them while nothing read it.

    A multi-consequence entrypoint is routed to every lane owning one of its
    sinks, so the "enumerate all of them" instruction reaches each of them.
    With *routing* (:func:`locus_routing`) the entrypoint's answered lanes
    adjust that set, the table lanes kept beside them. (#3912)
    """
    out: list[dict] = []
    for ep in _as_rows(sweep, "entrypoints"):
        consequences = [c for c in (ep.get("consequences") or []) if isinstance(c, dict)]
        if len(consequences) < 2:
            continue  # a single consequence is not the under-enumeration gap
        fn = str(ep.get("function") or "")
        kinds = [str(c.get("kind") or "") for c in consequences]
        table = sorted({_CONSEQUENCE_LANE.get(k, "business-logic") for k in kinds})
        route = (routing or {}).get(f"{ep.get('contract') or ''}.{fn}") or (
            routing or {}).get(fn)
        lanes = _routed_lanes(table, route)
        for lane in (sorted(lanes) if route else table):
            lead_jev = _routing_record(table, route) if route else {}
            out.append({
                **({"jev": lead_jev} if lead_jev else {}),
                "lane": lane,
                "leadId": f"L-sweep-{fn}",
                "question": (
                    f"`{fn}` has {len(consequences)} distinct consequences, so "
                    f"enumerate ALL of them, not just the first: "
                    f"{', '.join(sorted(set(kinds)))}."
                ),
                "why": (
                    "one attacker-controlled input with more than one sink is the "
                    "under-enumeration gap: a flagship finding on the first sink "
                    "leaves the rest unreviewed"
                ),
                "factKind": "surface-sweep",
                "factIds": [],
                "evidence": [
                    {
                        "file": str(ep.get("file") or ""),
                        "line": int(c.get("line") or ep.get("line") or 0),
                        "subject": f"{fn} reaches {c.get('kind', '')}",
                        "detail": str(c.get("note") or c.get("snippet") or ""),
                        "fragment": str(c.get("snippet") or ""),
                    }
                    for c in consequences[:8]
                ],
            })
    return out


def async_boundary_leads(async_composition: dict | None) -> list[dict]:
    """Async boundaries routed to the lane that owns their hazard. (#3317)

    Each item already carries the invariant that must hold across the gap and a
    reviewer prompt; the artifact was simply never read. On Connext the single
    ordering boundary is the mechanism behind H-02, which a lane re-derived from
    scratch.

    A boundary whose hazard matches no lane is emitted to business-logic with the
    hazard named, rather than dropped.
    """
    out: list[dict] = []
    for item in _as_rows(async_composition, "items"):
        hazard = str(item.get("hazard") or "").strip().lower()
        lanes = _HAZARD_LANE.get(hazard, ("business-logic",))
        invariant = str(item.get("invariant") or "")
        prompt = str(item.get("reviewerPrompt") or "")
        for lane in lanes:
            out.append({
                "lane": lane,
                "leadId": f"L-async-{item.get('id', '')}-{lane}",
                "question": prompt or (
                    f"Check the {hazard or 'composition'} hazard across this "
                    f"async boundary."
                ),
                "why": (
                    f"async boundary at the {item.get('lifecyclePhase', '')} phase "
                    f"invites a {hazard or 'composition'} hazard"
                    + (f"; the invariant that must hold across the gap: {invariant}"
                       if invariant else "")
                    + ("" if hazard in _HAZARD_LANE else
                       ", and no lane owns this hazard by name, so it is briefed "
                       "here rather than dropped")
                ),
                "factKind": "async-boundary",
                "factIds": [str(item.get("id") or "")],
                "evidence": [{
                    "file": (list(item.get("files") or []) or [""])[0],
                    "line": 0,
                    "subject": str(item.get("site") or ""),
                    "detail": invariant or prompt,
                    "fragment": str(item.get("site") or ""),
                }],
            })
    return out


def known_exploit_leads(matches: dict | None) -> tuple[list[dict], list[dict]]:
    """High-confidence prior art as leads; the rest as an appendix. (#3318)

    A match is a *prior* — "this target resembles a protocol that was drained
    this way; check the specific precondition" — and is only useful if it reaches
    the person reading the code.

    Confidence gates it, or every bridge is told it looks like Nomad and the
    briefing fills with noise. Returns ``(leads, appendix)``.
    """
    leads: list[dict] = []
    appendix: list[dict] = []
    for m in _as_rows(matches, "matches"):
        confidence = str(m.get("confidence") or "").strip().lower()
        name = str(m.get("exploitName") or "")
        bug_class = str(m.get("bugClass") or "")
        row = {
            "exploit": name,
            "protocol": str(m.get("protocol") or ""),
            "bugClass": bug_class,
            "confidence": confidence,
            "reference": str(m.get("reference") or ""),
        }
        if confidence != "high":
            appendix.append(row)
            continue
        leads.append(_prior_lead(m))
    return leads, appendix


def _prior_lead(m: dict) -> dict:
    """The lane lead one known-exploit match becomes. (#3318)"""
    name = str(m.get("exploitName") or "")
    bug_class = str(m.get("bugClass") or "")
    lane = _lane_for(f"{bug_class} {m.get('pattern', '')}", _EXPLOIT_LANE,
                     "business-logic")
    return {
        "lane": lane,
        "leadId": f"L-prior-{m.get('matchId', '')}",
        "question": (
            f"{name} was drained via {bug_class or 'this mechanism'}. The "
            f"precondition that made it work: {m.get('pattern', '')}. Verify "
            f"whether that precondition holds here."
        ),
        "why": (
            f"prior art, not a similarity score: {m.get('protocol') or ''} lost "
            f"{m.get('lossUsd', 'funds')} to this mechanism, and this target "
            f"matched on {m.get('matchedArtifact', 'an artifact')}"
        ),
        "factKind": "known-exploit",
        "factIds": [str(m.get("matchId") or "")],
        "evidence": [{
            "file": str(m.get("matchedArtifact") or ""),
            "line": 0,
            "subject": name,
            "detail": str(m.get("matchedDetail") or ""),
            "fragment": str(m.get("reference") or ""),
        }],
    }


#: Bug-class words in a prior finding's title, mapped to the lane that can
#: re-check whether its fix actually landed everywhere the issue applied.
#: Ordered, so a title matching two keywords resolves by the FIRST listed —
#: the same shape `_lane_for` takes everywhere else in this module.
_PRIOR_FIX_LANE: tuple[tuple[str, str], ...] = (
    ("reentran", "reentrancy-composition"),
    ("bridge", "cross-chain"), ("relay", "cross-chain"),
    ("cross-chain", "cross-chain"),
    ("front-run", "mev-ordering"), ("frontrun", "mev-ordering"),
    ("sandwich", "mev-ordering"), ("slippage", "mev-ordering"),
    ("deadline", "mev-ordering"),
    ("oracle", "oracle-pricing"), ("price", "oracle-pricing"),
    ("upgrade", "upgradeability"), ("proxy", "upgradeability"),
    ("initializ", "upgradeability"), ("storage", "upgradeability"),
    ("owner", "access-control"), ("access", "access-control"),
    ("auth", "access-control"), ("privileg", "access-control"),
    ("role", "access-control"),
    ("round", "accounting"), ("precision", "accounting"),
    ("mint", "accounting"), ("fee", "accounting"),
    ("share", "accounting"), ("balance", "accounting"),
)

#: Statuses that mean the prior auditor's finding was addressed. Those are the
#: ones worth re-checking; an acknowledged-and-unfixed issue is a known
#: limitation the client already accepted, not a candidate regression.
_FIXED_STATUSES = frozenset({"fixed", "mitigated"})


def incomplete_fix_leads(scope: dict | None) -> list[dict]:
    """Re-check each prior finding the last audit says it FIXED. (#3493)

    The highest-value thing prior-audit data provides, and the part that is not
    inferable from the code alone. A fix is applied by a human under time
    pressure to the sites they happened to think of, so the interesting question
    is not "does this bug still exist" but "did the fix reach everywhere the bug
    did". On the target that prompted this, one prior Medium's balance-delta
    remediation shipped to two of three adapters and the third still trusts the
    requested amount; another added the recommended fee ceiling and never
    bounded the ceiling itself; a third's second recommendation was never
    implemented at all.

    Each of those reads as an ordinary finding without the report, and as a
    regression against a paid, published, fixed issue with it -- which is a
    materially harder thing for a judge to wave away. Same for the
    unimplemented-recommendation case, which converts a trusted-admin finding
    into one that stands on the client's own prior commitment.

    A lead, not a finding: it says where to look and why, and the reviewer
    decides.
    """
    out: list[dict] = []
    for issue in _as_rows(scope, "knownIssues"):
        status = str(issue.get("status") or "").strip().lower()
        if status not in _FIXED_STATUSES:
            continue
        issue_id = str(issue.get("id") or "").strip()
        title = str(issue.get("title") or "").strip()
        if not (issue_id or title):
            continue
        severity = str(issue.get("severity") or "").strip()
        source = str(issue.get("source") or "")
        note = str(issue.get("note") or "")
        lane = _lane_for(title, _PRIOR_FIX_LANE, "business-logic")
        label = issue_id or title[:40]
        out.append({
            "lane": lane,
            "leadId": f"L-priorfix-{label}",
            "question": (
                f"A prior audit reported {label}"
                + (f" ({severity})" if severity else "")
                + f" -- \"{title}\" -- and it is recorded as {status}. Check "
                f"that the fix reached EVERY site the issue applied to, not "
                f"only the one the reporter named, and that any bound the fix "
                f"introduced is itself bounded."
            ),
            "why": (
                "an incomplete fix to a paid, published, acknowledged issue is "
                "a regression rather than an ordinary finding, and a "
                "recommendation the client accepted and did not implement "
                "stands on their own prior commitment"
                + (f". {note}" if note else "")
            ),
            "factKind": "prior-audit-fix",
            "factIds": [issue_id] if issue_id else [],
            "evidence": [{
                "file": source,
                "line": 0,
                "subject": label,
                "detail": f"prior finding recorded as {status}",
                "fragment": title[:200],
            }],
        })
    return out


def adversary_hypothesis_leads(hypotheses: dict | None) -> list[dict]:
    """Deviation hypotheses routed to the lane that can check them. (#3319)

    The producer's own docstring says these should "route into manual review
    (and, where quantifiable, hand off to the profitability ledger)". Neither
    hand-off existed. Each hypothesis becomes a lead carrying the actor, the
    deviation and the payoff claim to check.
    """
    out: list[dict] = []
    for h in _as_rows(hypotheses, "hypotheses"):
        lens = str(h.get("lens") or "")
        bug_class = str(h.get("bugClass") or "")
        actors = ", ".join(str(a) for a in (h.get("actors") or [])[:4])
        lane = "mev-ordering" if "order" in f"{lens}{bug_class}".lower() else (
            "business-logic"
        )
        out.append({
            "lane": lane,
            "leadId": f"L-adv-{h.get('id', '')}",
            "question": (
                f"Can {actors or 'this actor'} profit by deviating: "
                f"{h.get('strategy', '')}? Check the payoff claim "
                f"({h.get('estProfit', 'unquantified')}) and the preconditions."
            ),
            "why": (
                f"{lens or 'adversary'} lens, plausibility "
                f"{h.get('plausibility', '?')}. Decision support, not a verdict: "
                f"the lane decides whether the deviation is reachable"
            ),
            "factKind": "adversary-hypothesis",
            "factIds": [str(h.get("id") or "")],
            "evidence": [{
                "file": str(h.get("reviewRef") or ""),
                "line": 0,
                "subject": f"{actors}: {bug_class}",
                "detail": str(h.get("rationale") or h.get("strategy") or ""),
                "fragment": ", ".join(
                    str(p) for p in (h.get("preconditions") or [])[:3]
                ),
            }],
        })
    return out


def taint_flow_leads(taint: dict | None) -> list[dict]:
    """Attacker-controlled input reaching a sensitive sink. (#3324)

    Each flow carries why-provenance (the ``assign``/``source``/``sink`` facts
    along the path). A value-payout or ledger sink reached from attacker input
    goes to the accounting lane; a state-key sink to business-logic. Flows are
    only emitted when the run was actually decidable — an UNDECIDED taint pass
    contributes nothing, rather than an empty lead that reads as "checked".
    """
    if not (taint or {}).get("ran") or (taint or {}).get("status") != "run":
        return []
    out: list[dict] = []
    for flow in _as_rows(taint, "flows"):
        sink = str(flow.get("sink") or "")
        variable = str(flow.get("variable") or "")
        lane = _lane_for(sink, _TAINT_SINK_LANE, "business-logic")
        out.append({
            "lane": lane,
            "leadId": f"L-taint-{variable}-{sink}".replace(" ", ""),
            "question": (
                f"`{variable}` is attacker-influenced and reaches `{sink}`. "
                f"Follow that path and decide what a chosen value does to it."
            ),
            "why": (
                "an inter-procedural data-dependency path, not regex proximity: "
                "the source actually reaches the sink"
            ),
            "factKind": "taint-flow",
            "factIds": [],
            "evidence": [{
                "file": "", "line": 0,
                "subject": f"{variable} to {sink}",
                "detail": " to ".join(str(p) for p in (flow.get("path") or [])[:6]),
                "fragment": " to ".join(str(p) for p in (flow.get("path") or [])[:3]),
            }],
        })
    return out


def privilege_leads(privilege: dict | None) -> list[dict]:
    """Excessive role grants as access-control lane leads. (#3377)

    ``privilege_minimization`` computes exactly what the access-control lane is
    asked to find by hand: a role that holds a capability no code-enforced path
    requires. The excess is a *lead* and not a finding, because "no guard ties
    this power to this role" can also mean the power is granted somewhere the
    scan does not read. Only the code-enforced roles reach here; a declared-only
    role contributes nothing, because its whole grant set would otherwise arrive
    as excess and bury the real ones.

    An excess that reaches an *upgrade* is briefed to the upgradeability lane as
    well, because that is where a rewrite of the implementation every other
    guard lives in gets judged. A value-reaching one stays with access-control:
    "who is allowed to move this" is that lane's question.
    """
    if not isinstance(privilege, dict) or privilege.get("status") != "run":
        return []
    out: list[dict] = []
    for grant in _as_rows(privilege, "excessiveGrants"):
        reach = [str(r) for r in (grant.get("blastRadius") or [])]
        role = str(grant.get("role") or "")
        capability = str(grant.get("capability") or "")
        lanes = ["access-control"]
        if "upgrade" in reach:
            lanes.append("upgradeability")
        for lane in lanes:
            out.append({
                "lane": lane,
                "leadId": f"L-priv-{grant.get('id', '')}-{lane}",
                "question": (
                    f"`{role}` holds `{capability}` and no code path was found "
                    f"that requires `{role}` for it. Decide whether the grant is "
                    f"needed, or whether it is a privilege the role should not "
                    f"have."
                ),
                "why": (
                    "least-privilege minimization over the control-plane scan: "
                    "the grant is in the role's power set and carries no guard "
                    "attributing it to that role"
                    + (f". It reaches {', '.join(reach)}" if reach else
                       ". No reach was recorded for it, so the impact is unknown")
                    + (", and the role acts instantly with no timelock"
                       if grant.get("instant") and not grant.get("timelocked")
                       else "")
                ),
                "factKind": "excessive-privilege",
                "factIds": [str(grant.get("id") or "")],
                "evidence": [{
                    "file": "",
                    "line": 0,
                    "subject": f"{role}: {capability}",
                    "detail": str(grant.get("rationale") or ""),
                    "fragment": capability,
                }],
            })
    return out


def allocation_leads(allocation: dict | None) -> list[dict]:
    """The per-lane review budget as a lane lead. (#3378)

    One lead per funded lane, naming the hours that lane holds and the loci to
    work first, so the manual pass is budget-aware without the reviewer opening
    a second artefact. A lane with no funded locus contributes nothing rather
    than a hedged lead, which is the briefing's own contract.
    """
    if not isinstance(allocation, dict) or allocation.get("status") != "run":
        return []
    by_lane: dict[str, list[dict]] = {}
    for row in _as_rows(allocation, "allocations"):
        if not row.get("funded"):
            continue
        by_lane.setdefault(str(row.get("lane") or "business-logic"), []).append(row)

    hours_by_lane = {
        str(b.get("lane") or ""): int(b.get("hours") or 0)
        for b in _as_rows(allocation, "laneBudget")
    }
    deferred = [str(d) for d in (allocation.get("deferred") or [])]

    out: list[dict] = []
    for lane in sorted(by_lane):
        loci = sorted(
            by_lane[lane],
            key=lambda r: (-float(r.get("riskDensity") or 0),
                           str(r.get("entryPoint") or "")),
        )
        out.append({
            "lane": lane,
            "leadId": f"L-budget-{lane}",
            "question": (
                f"This lane holds {hours_by_lane.get(lane, 0)} of the "
                f"engagement's {allocation.get('budgetHours', 0)} budgeted "
                f"hour(s) across {len(loci)} locus/loci. Work them highest "
                f"risk-density first: "
                + ", ".join(str(r.get("entryPoint") or "") for r in loci[:6])
                + "."
            ),
            "why": (
                "the allocation maximises risk-weighted coverage under a finite "
                "budget, so this order is where the hours buy the most"
                + (f". {len(deferred)} locus/loci are deferred and stay "
                   f"unreviewed unless the budget rises" if deferred else "")
            ),
            "factKind": "review-allocation",
            "factIds": [str(r.get("entryPoint") or "") for r in loci],
            "evidence": [
                {
                    "file": "",
                    "line": 0,
                    "subject": str(r.get("entryPoint") or ""),
                    "detail": (
                        f"risk {r.get('risk', 0)} over {r.get('hours', 0)} "
                        f"hour(s): "
                        + "; ".join(str(d) for d in (r.get("drivers") or []))
                    ),
                    "fragment": str(r.get("entryPoint") or ""),
                }
                for r in loci[:8]
            ],
        })
    return out


def ro_reentrancy_leads(read_only_reentrancy: dict | None) -> list[dict]:
    """The read-only-reentrancy surface map as reentrancy-lane leads. (#3391)

    p1 builds a map of view functions whose backing storage is dirty while an
    external call is in flight, naming the mutating function, the call in the
    window and the slots written on each side of it. That map is *for* the
    reentrancy-composition lane, and the lane never received it: the artifact was
    surfaced as an ``audit://`` resource and nothing routed it, so whether the
    lane saw it rested on the agent choosing to pull the resource.

    Every entry goes to ``reentrancy-composition`` — the lane that owns this
    hazard by name — so there is no lane table to route through and no default
    to fall back to. Risk rides along in ``why`` rather than gating the lead: a
    ``medium`` read-only-reentrancy surface is still the lane's own subject, and
    dropping it would hide exactly the map the lane came for.
    """
    out: list[dict] = []
    for entry in _as_rows(read_only_reentrancy, "readOnlyReentrancy"):
        view_fn = str(entry.get("viewFunction") or "")
        window = entry.get("dirtyDuring")
        window = window if isinstance(window, dict) else {}
        mutating = str(window.get("mutatingFunction") or "")
        external_call = str(window.get("externalCallInWindow") or "")
        slots = [str(s) for s in (entry.get("readsSlots") or []) if s]
        before = [
            str(s) for s in (window.get("slotsModifiedBeforeCall") or []) if s
        ]
        after = [
            str(s) for s in (window.get("slotsModifiedAfterCall") or []) if s
        ]
        risk = str(entry.get("risk") or "")
        out.append({
            "lane": "reentrancy-composition",
            "leadId": f"L-roreentrancy-{view_fn or mutating}".replace(" ", ""),
            "question": (
                f"`{view_fn or 'this view'}` reads "
                f"{', '.join(slots) or 'protocol state'} that "
                f"`{mutating or 'a mutating function'}` leaves dirty across "
                f"`{external_call or 'an external call'}`. Reenter through that "
                f"call and decide what an integrator reading "
                f"`{view_fn or 'the view'}` mid-window is told."
            ),
            "why": (
                f"read-only reentrancy, risk {risk or 'unrated'}: the view is not "
                f"the bug, the half-applied write is. Slots written before the "
                f"call: {', '.join(before) or 'none recorded'}; after: "
                f"{', '.join(after) or 'none recorded'}"
            ),
            "factKind": "read-only-reentrancy",
            "factIds": [],
            "evidence": [{
                "file": str(entry.get("sourceFile") or ""),
                "line": 0,
                "subject": f"{view_fn} dirty during {mutating}",
                "detail": str(entry.get("note") or ""),
                "fragment": external_call,
            }],
        })
    return out


def profitability_seeds(hypotheses: dict | None) -> list[dict]:
    """Quantifiable hypotheses as ``profitability_ledger`` rows. (#3319)

    The second hand-off the producer documents and never made: "is this deviation
    actually profitable" answered with the ledger's cost/profit machinery rather
    than left as prose. Only hypotheses carrying a profit estimate seed a row —
    an unquantified one has nothing for the ledger to work with, and inventing a
    number would be the defect this pipeline keeps fixing.
    """
    seeds: list[dict] = []
    for h in _as_rows(hypotheses, "hypotheses"):
        profit = h.get("estProfit")
        if profit in (None, "", 0, "0"):
            continue
        seeds.append({
            "id": f"adv-{h.get('id', '')}",
            "source": "adversary-hypotheses",
            "actor": ", ".join(str(a) for a in (h.get("actors") or [])[:2]),
            "strategy": str(h.get("strategy") or ""),
            "estProfit": profit,
            "plausibility": h.get("plausibility", ""),
            "preconditions": [str(p) for p in (h.get("preconditions") or [])],
        })
    return seeds


# ── the spec-conformance feed (#3396) ───────────────────────────────────


_LOCUS_RE = re.compile(r"^(?P<file>.*?):(?P<line>\d+)\s*$")


def _locus(text: str) -> tuple[str, int]:
    """Split an ``expected-policies`` locus into ``(file, line)``.

    The field is documented as "file:line, or a bare function name when the
    source is project-level prose", so a bare name yields line 0 rather than a
    fabricated one.
    """
    m = _LOCUS_RE.match(str(text or ""))
    if not m:
        return str(text or ""), 0
    try:
        return m.group("file"), int(m.group("line"))
    except ValueError:  # pragma: no cover - the regex already bounded this
        return str(text or ""), 0


def expected_policy_leads(
    policies: dict | None, recon: dict | None = None,
) -> list[dict]:
    """Reconstructed intent as per-lane leads for ``spec-conformance``. (#3396)

    ``expected-policies.json`` was already consumed here, but only as the shared
    ``protocolModel.statedIntent`` blob every lane sees. The lane whose whole job
    is diffing intent against implementation got no lead of its own, and because
    the briefing had no ``spec-conformance`` key at all its specialist was told
    (by the Phase-4 lead's "no lead means no matching structure" rule) that the
    target had no wrong-policy surface.

    Value-affecting policies lead, because a divergence there is a fund-loss bug
    rather than a documentation nit. ``recon.specDrift`` follows: those are
    literal stated-versus-implemented divergences somebody already wrote down.

    The shared ``statedIntent`` model is untouched; this adds leads beside it.
    """
    rows = _as_rows(policies, "policies")
    ordered = sorted(rows, key=lambda p: 0 if p.get("valueAffecting") else 1)
    out: list[dict] = []
    for p in ordered[:_MAX_LEADS_PER_FEED]:
        pid = str(p.get("id") or "")
        statement = str(p.get("statement") or "").strip()
        if not statement:
            continue  # a policy with no statement states no intent to diff
        fn = str(p.get("function") or "")
        file, line = _locus(p.get("locus", ""))
        value_affecting = bool(p.get("valueAffecting"))
        out.append({
            "lane": "spec-conformance",
            "leadId": f"L-policy-{pid}" if pid else f"L-policy-{len(out) + 1:03d}",
            "question": (
                f"The authors state: \"{statement}\". Read "
                f"{fn + '()' if fn else 'the implementation at this locus'} and "
                f"decide whether it upholds THAT policy, not whether it is "
                f"internally consistent."
            ),
            "why": (
                f"reconstructed intent from {p.get('source') or 'the docs'} "
                f"({p.get('category') or 'behavioral'})"
                + (
                    ". Value-affecting: a faithful implementation of the wrong "
                    "policy moves funds and passes every detector."
                    if value_affecting else
                    ". Not value-affecting, so weigh it after the ones that are."
                )
                + (f" Check hint: {p.get('checkHint')}"
                   if p.get("checkHint") else "")
            ),
            "factKind": "expected-policy",
            "factIds": [pid] if pid else [],
            "evidence": [{
                "file": file,
                "line": line,
                "subject": fn or pid,
                "detail": statement,
                "fragment": str(p.get("checkHint") or statement),
            }],
        })

    drifts = [d for d in ((recon or {}).get("specDrift") or []) if isinstance(d, dict)]
    for n, d in enumerate(drifts[:_MAX_LEADS_PER_FEED], start=1):
        claim = str(d.get("claim") or "").strip()
        if not claim:
            continue
        actual = str(d.get("actual") or "").strip()
        file, line = _locus(d.get("location", ""))
        out.append({
            "lane": "spec-conformance",
            "leadId": f"L-drift-{n:02d}",
            "question": (
                f"The docs claim: \"{claim}\". The code was read as: "
                f"\"{actual or 'not established'}\". Decide which is wrong and "
                f"what the divergence costs."
            ),
            "why": (
                f"a literal stated-versus-implemented divergence recorded by "
                f"doc-recon from {d.get('docSource') or 'the project docs'}, not "
                f"a similarity score"
            ),
            "factKind": "spec-drift",
            "factIds": [],
            "evidence": [{
                "file": file,
                "line": line,
                "subject": str(d.get("docSource") or "spec drift"),
                "detail": actual or claim,
                "fragment": claim,
            }],
        })
    return out


# ── the lifecycle / composition feeds (#3368) ───────────────────────────


def _template_edge_cases(message_lifecycle: dict | None) -> int:
    """Edge cases the producer marked ``derivedFrom=template``. (#3313)"""
    return sum(
        1 for e in _as_rows(message_lifecycle, "edgeCases")
        if str(e.get("derivedFrom") or "").strip().lower() == "template"
    )


def message_lifecycle_leads(message_lifecycle: dict | None) -> list[dict]:
    """Message-lifecycle edge cases as cross-chain / reentrancy leads. (#3368)

    Each edge case already carries its transition sequence, the safety invariant
    it breaks and a replay class, which is a finished lead. It reached a lane only
    if the agent chose to pull ``audit://message-lifecycle.json``.

    Edge cases marked ``derivedFrom=template`` are NOT briefed: the producer sets
    that when no lifecycle state could be extracted from the target, so those
    describe the generic verify/commit/clear machine rather than this contract
    (#3313). Briefing them would be the exact failure this module exists to
    avoid, a lead about state the target does not have. The count is reported in
    the summary notes instead of being silently dropped.

    ``unreachableStates`` ride along: a lifecycle state no message can enter is a
    modelling or wiring bug in the channel, and it belongs to the same lane.
    """
    out: list[dict] = []
    channel = (message_lifecycle or {}).get("channel")
    channel_id = (
        str(channel.get("channelId") or "") if isinstance(channel, dict) else ""
    )
    cases = [
        e for e in _as_rows(message_lifecycle, "edgeCases")
        if str(e.get("derivedFrom") or "").strip().lower() != "template"
    ]
    for case in cases[:_MAX_LEADS_PER_FEED]:
        cid = str(case.get("id") or "")
        title = str(case.get("title") or "").strip()
        if not title:
            continue
        invariant = str(case.get("safetyInvariant") or "")
        sequence = " then ".join(
            str(s) for s in (case.get("transitionSequence") or [])[:6]
        )
        for lane in ("cross-chain", "reentrancy-composition"):
            out.append({
                "lane": lane,
                "leadId": f"L-msg-{cid or title[:16]}-{lane}",
                "question": (
                    f"Walk this message-lifecycle edge case on the real code: "
                    f"{title}. Sequence: {sequence or 'not recorded'}. Does "
                    f"{invariant or 'the exactly-once guarantee'} still hold?"
                ),
                "why": (
                    f"replay class {case.get('replayClass') or 'unclassified'}; "
                    f"failure mode: {case.get('failureMode') or 'not recorded'}. "
                    f"Derived from this target's own lifecycle states, so the "
                    f"sequence is reachable rather than illustrative."
                ),
                "factKind": "message-lifecycle-edge-case",
                "factIds": [cid] if cid else [],
                "evidence": [{
                    "file": channel_id,
                    "line": 0,
                    "subject": title,
                    "detail": invariant or str(case.get("failureMode") or ""),
                    "fragment": sequence or title,
                }],
            })

    unreachable = [
        str(s) for s in ((message_lifecycle or {}).get("unreachableStates") or [])
        if isinstance(s, str) and s
    ]
    if unreachable:
        out.append({
            "lane": "cross-chain",
            "leadId": "L-msg-unreachable",
            "question": (
                "These lifecycle states cannot be entered from the entry state: "
                + ", ".join(unreachable[:8])
                + ". Find out whether the transition is missing, mis-guarded, or "
                "the state is dead code."
            ),
            "why": (
                "reachability over the declared transition graph, so a state no "
                "message can reach is a wiring or modelling defect rather than an "
                "unused feature"
            ),
            "factKind": "message-lifecycle-unreachable",
            "factIds": unreachable[:8],
            "evidence": [{
                "file": "", "line": 0,
                "subject": "unreachable lifecycle state(s)",
                "detail": ", ".join(unreachable[:8]),
                "fragment": ", ".join(unreachable[:3]),
            }],
        })
    return out


def oapp_misuse_leads(oapp_misuse: dict | None) -> list[dict]:
    """OApp integration-misuse scenarios as cross-chain leads. (#3368)

    Each scenario names the hook, the protocol assumption it violates and what
    breaks on each side of the integration. That is the cross-chain lane's
    question about a hostile integrator, already written down.
    """
    out: list[dict] = []
    for s in _as_rows(oapp_misuse, "scenarios")[:_MAX_LEADS_PER_FEED]:
        sid = str(s.get("id") or "")
        title = str(s.get("title") or "").strip()
        if not title:
            continue
        hook = str(s.get("targetHook") or "")
        assumption = str(s.get("violatedAssumption") or "").strip() or "not recorded"
        out.append({
            "lane": "cross-chain",
            "leadId": f"L-oapp-{sid or title[:16]}",
            "question": (
                f"Assume the integrating OApp is hostile: {title}. Reaching "
                f"{hook or 'the integration surface'}, does the protocol still "
                f"hold when the assumption \"{assumption}\" is false?"
            ),
            "why": (
                f"{s.get('category') or 'integration'} misuse, severity "
                f"{s.get('severity') or 'unrated'}. Protocol side: "
                f"{s.get('protocolConsequence') or 'not recorded'}. OApp side: "
                f"{s.get('oappConsequence') or 'not recorded'}."
            ),
            "factKind": "oapp-integration-misuse",
            "factIds": [sid] if sid else [],
            "evidence": [{
                "file": str(s.get("targetHook") or ""),
                "line": 0,
                "subject": title,
                "detail": str(s.get("violatedAssumption") or ""),
                "fragment": ", ".join(
                    str(p) for p in (s.get("preconditions") or [])[:3]
                ) or title,
            }],
        })
    return out


def config_interaction_leads(config_interactions: dict | None) -> list[dict]:
    """Config-interaction scenarios and era transitions as business-logic leads.

    A configuration precedence graph decides which module actually handles a
    message; a transition between config eras decides what happens to the
    messages already in flight. Both are protocol-logic questions, and both were
    computed and left unread. (#3368)
    """
    out: list[dict] = []
    for s in _as_rows(config_interactions, "scenarios")[:_MAX_LEADS_PER_FEED]:
        sid = str(s.get("id") or "")
        title = str(s.get("title") or "").strip()
        if not title:
            continue
        check = str(s.get("invariantTest") or "").strip() or "the intended precedence"
        out.append({
            "lane": "business-logic",
            "leadId": f"L-config-{sid or title[:16]}",
            "question": (
                f"Resolve the configuration for this scenario by hand: {title}. "
                f"{s.get('description') or ''} Which module actually handles the "
                f"message, and does {check} hold?"
            ),
            "why": (
                f"{s.get('category') or 'config'} interaction, severity "
                f"{s.get('severity') or 'unrated'}; failure mode: "
                f"{s.get('failureMode') or 'not recorded'}. Config precedence is "
                f"protocol logic, not deployment trivia."
            ),
            "factKind": "config-interaction",
            "factIds": [sid] if sid else [],
            "evidence": [{
                "file": ", ".join(
                    str(m) for m in (s.get("affectedModules") or [])[:3]
                ),
                "line": 0,
                "subject": title,
                "detail": str(s.get("failureMode") or s.get("description") or ""),
                "fragment": ", ".join(
                    str(p) for p in (s.get("preconditions") or [])[:3]
                ) or title,
            }],
        })

    for t in _as_rows(
        config_interactions, "suspiciousTransitions",
    )[:_MAX_LEADS_PER_FEED]:
        tid = str(t.get("id") or "")
        surface = str(t.get("changedSurface") or "")
        risk = str(t.get("risk") or "").strip()
        if not (surface or risk):
            continue
        out.append({
            "lane": "business-logic",
            "leadId": f"L-config-era-{tid or surface[:16]}",
            "question": (
                f"A config change to {surface or 'this surface'} moves the "
                f"protocol from era {t.get('fromEra') or '?'} to "
                f"{t.get('toEra') or '?'}. What happens to the messages already "
                f"in flight when it lands?"
            ),
            "why": (
                f"{risk or 'unsafe config transition'}; in-flight impact: "
                f"{t.get('inFlightImpact') or 'not recorded'}"
                + ("" if t.get("mitigatedByGrace") else
                   ". No grace period was recorded, so the change is immediate.")
            ),
            "factKind": "config-era-transition",
            "factIds": [tid] if tid else [],
            "evidence": [{
                "file": surface,
                "line": 0,
                "subject": f"{t.get('fromEra') or '?'} to {t.get('toEra') or '?'}",
                "detail": str(t.get("inFlightImpact") or risk),
                "fragment": surface or risk,
            }],
        })
    return out


def lifecycle_review_leads(lifecycle_review: dict | None) -> list[dict]:
    """Lifecycle-state review items as business-logic leads. (#3368)

    The producer already ranks each state by hazard and writes the invariant and
    a reviewer prompt; nothing read them.

    #3368 asks for these to reach "business-logic + state-machine lanes". This
    repo has no separate state-machine specialist, and routing to a lane no
    subagent answers to would recreate the computed-and-discarded defect one level
    down. So they go to ``business-logic``, whose brief already names
    state-machine errors, and the lead says so rather than dropping the
    distinction (the #3317 unowned-hazard rule).
    """
    out: list[dict] = []
    for item in _as_rows(lifecycle_review, "items")[:_MAX_LEADS_PER_FEED]:
        state = str(item.get("state") or "").strip()
        if not state:
            continue
        hazard = str(item.get("hazard") or "")
        invariant = str(item.get("invariant") or "")
        prompt = str(item.get("reviewerPrompt") or "")
        claim = invariant or (
            "a caller or asset that enters this state can always leave it"
        )
        out.append({
            "lane": "business-logic",
            "leadId": f"L-lifecycle-{item.get('id') or state[:16]}",
            "question": prompt or f"In state '{state}', confirm: {claim}",
            "why": (
                f"{hazard or 'lifecycle'} hazard, severity "
                f"{item.get('severity') or 'unrated'}. This is the state-machine "
                f"lens; there is no separate state-machine lane, so business-logic "
                f"owns it."
            ),
            "factKind": "lifecycle-state",
            "factIds": [str(item.get("id") or "")] if item.get("id") else [],
            "evidence": [{
                "file": (list(item.get("files") or []) or [""])[0],
                "line": 0,
                "subject": state,
                "detail": invariant or prompt,
                "fragment": (
                    f"enter: {', '.join(item.get('entryFunctions') or []) or 'none'}"
                    f"; exit: "
                    f"{', '.join(item.get('exitFunctions') or []) or 'none'}"
                ),
            }],
        })
    return out


# ── the negative-space feed (#3370) ─────────────────────────────────────


#: missing-mechanism template → the lane that owns the absent mechanism.
_NEGATIVE_SPACE_LANE: dict[str, str] = {
    "sink-no-drain": "accounting",
    "lock-never-cleared": "business-logic",
    "write-only-mapping": "business-logic",
}


def value_flow_completeness_leads(completeness: dict | None) -> list[dict]:
    """Missing-mechanism entries as review leads. (#3370)

    Every entry in ``value-flow-completeness.json`` IS a candidate finding: a
    value sink with no drain, a lock set but never cleared, a mapping written but
    never read. The defect is the *absence* of a mechanism, so there is no code
    for a lane to stumble over, which is exactly why it has to be handed to one.
    It was resource-only, reaching a reviewer only if the agent chose to pull it.

    ``intentSuppressed`` entries are skipped: ``expected-policies`` marked those a
    deliberate sink (a burn, a permanent donation), and the producer already
    separates them. A run whose ``status`` is not ``run`` contributes nothing,
    because an analysis that did not decide is not an analysis that found
    nothing.
    """
    if str((completeness or {}).get("status") or "").strip().lower() != "run":
        return []
    out: list[dict] = []
    rows = [
        f for f in _as_rows(completeness, "findings")
        if not f.get("intentSuppressed")
    ]
    for f in rows[:_MAX_LEADS_PER_FEED]:
        node = str(f.get("node") or "").strip()
        if not node:
            continue
        template = str(f.get("template") or "")
        lane = _NEGATIVE_SPACE_LANE.get(template, "business-logic")
        inflows = [str(x) for x in (f.get("inflows") or [])][:4]
        outflows = [str(x) for x in (f.get("outflows") or [])][:4]
        out.append({
            "lane": lane,
            "leadId": f"L-negspace-{f.get('id') or node[:16]}",
            "question": (
                f"`{node}` is credited by {', '.join(inflows) or 'nothing found'} "
                f"and drained by {', '.join(outflows) or 'nothing found'}. Decide "
                f"whether the missing mechanism ({template or 'gap'}) is "
                f"deliberate, and if it is not, what is stranded."
            ),
            "why": (
                "a missing-mechanism candidate, so there is no wrong line to read: "
                "the defect is that no function does the thing. Confidence "
                f"{f.get('confidence') or 'low'}, and the producer's own "
                f"rationale is: {f.get('rationale') or 'not recorded'}"
            ),
            "factKind": "missing-mechanism",
            "factIds": [str(f.get("id") or "")] if f.get("id") else [],
            "evidence": [{
                "file": str(f.get("file") or ""),
                "line": int(f.get("line") or 0),
                "subject": f"{f.get('contract') or ''}.{node}".strip("."),
                "detail": str(f.get("rationale") or template),
                "fragment": f"{template}: {node}",
            }],
        })
    return out


# ── typed read order inside a lane (#3914) ──────────────────────────────
#
# Inside a lane, leads came in feed order (the order `build_briefing` lists
# the producers in), and the known-exploit feed was gated on its upstream
# `confidence == "high"`, so a low-confidence match never reached a lane at
# all. With the model on, every lead of a lane is asked in one request how
# early the lane should read it (a Score) and whether it is worth the lane's
# pass (a Noul), with the lead, its evidence and the code at its locus as
# state; the lane's appendix rows are asked the same. The Score orders the
# lane, a confident "not worth it" sorts a lead last (it is never dropped),
# and a confident "worth it" promotes an appendix row into its lane. The feed
# position and the gate verdict ride beside each answer as `heuristicValue`.
# Ordering only: nothing here is a verdict.

LEAD_ORDER_LEVELS: tuple[str, ...] = (
    "last: generic, or about code with nothing of value at stake",
    "late: plausible but weakly tied to this code",
    "middle: a concrete question about code that moves value or authority",
    "early: a concrete, checkable question at a value-moving or privileged locus",
    "first: points at the statement a fund-loss or takeover bug would sit on",
)

#: A lane's request is split past this many characters of lead state.
_LEAD_CHUNK_CHARS = 80_000


def _lead_state(repo: Path | None, key: str, lead: dict) -> dict:
    from audit_core.jev_state import window_state

    row: dict = {"key": key,
                 **{k: lead.get(k) for k in ("leadId", "question", "why", "factKind")},
                 "evidence": list(lead.get("evidence") or [])[:3]}
    for ev in row["evidence"]:
        file = str(ev.get("file") or "")
        try:
            line = int(ev.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if repo is not None and file.endswith(".sol") and line > 0:
            w = window_state(repo, file, line, radius=8)
            if "snippet" in w:
                row["code"] = w["snippet"]
                break
    return row


def _lead_questions(key: str) -> dict:
    from audit_core.jev import Noul, Score

    return {
        f"{key}_worth": Noul(
            f"Is lead {key} worth the review lane's pass: a concrete question "
            f"about this target's code that could reveal a real bug?"),
        f"{key}_order": Score(
            f"How early should the lane read lead {key}?", LEAD_ORDER_LEVELS),
    }


def _appendix_by_lane(known_exploits: dict | None) -> dict[str, list[dict]]:
    """The below-gate known-exploit matches, as the leads they would become."""
    out: dict[str, list[dict]] = {}
    for m in _as_rows(known_exploits, "matches"):
        if str(m.get("confidence") or "").strip().lower() == "high":
            continue
        lead = _prior_lead(m)
        out.setdefault(lead.pop("lane"), []).append(lead)
    return out


def ask_lead_questions(
    briefing: dict,
    *,
    repo: Path | None,
    known_exploits: dict | None = None,
    output_dir: Path | None = None,
) -> dict[str, object]:
    """``{lane: answers}`` for every lane, one request per lane (chunked past
    :data:`_LEAD_CHUNK_CHARS`). The shell half of #3914; ``{}`` with the model off.
    """
    from audit_core import jev

    if not jev.enabled():
        return {}
    appendix = _appendix_by_lane(known_exploits)
    reqs: list[tuple] = []
    lanes: list[str] = []

    def flush(lane: str, chunk: list[dict], qs: dict, consumers: dict) -> None:
        if chunk:
            reqs.append(({"lane": lane, "leads": chunk}, qs, consumers))
            lanes.append(lane)

    for entry in briefing.get("laneBriefings") or []:
        lane = str(entry.get("lane") or "")
        rows = [(f"l{i}", lead) for i, lead in enumerate(entry.get("leads") or [])]
        rows += [(f"a{j}", lead) for j, lead in enumerate(appendix.get(lane, []))]
        chunk: list[dict] = []
        qs: dict = {}
        consumers: dict[str, str] = {}
        size = 0
        for key, lead in rows:
            st = _lead_state(repo, key, lead)
            n = len(json.dumps(st, default=str))
            if chunk and size + n > _LEAD_CHUNK_CHARS:
                flush(lane, chunk, qs, consumers)
                chunk, qs, consumers, size = [], {}, {}, 0
            chunk.append(st)
            size += n
            for name, q in _lead_questions(key).items():
                qs[name] = q
                consumers[name] = (
                    f"p4_manual_review/lane-briefing.json#laneBriefings[{lane}]"
                    f".leads[{lead.get('leadId', key)}].{name.split('_', 1)[1]}")
        flush(lane, chunk, qs, consumers)
    results = jev.ask_many(reqs, output_dir=output_dir, phase="p4")
    merged: dict[str, dict] = {}
    for lane, r in zip(lanes, results, strict=True):
        if r:
            merged.setdefault(lane, {}).update(r.answers or {})
    return {lane: jev.JevResult(a) for lane, a in merged.items()}


def apply_lead_answers(
    briefing: dict, answers: Mapping[str, object], *,
    known_exploits: dict | None = None,
) -> dict:
    """Order each lane by its answers and promote worth-it appendix rows.

    Pure over its arguments (it edits *briefing* in place and returns it).
    With no answers, *briefing* comes back untouched.
    """
    from audit_core import jev

    if not answers:
        return briefing
    appendix = _appendix_by_lane(known_exploits)
    for entry in briefing.get("laneBriefings") or []:
        lane = str(entry.get("lane") or "")
        get = getattr(answers.get(lane), "get", None)
        if get is None:
            continue
        ranked: list[tuple[tuple, dict]] = [
            (_lead_key(get, f"l{i}", i, lead, in_lane=True), lead)
            for i, lead in enumerate(entry.get("leads") or [])
        ]
        for j, lead in enumerate(appendix.get(lane, [])):
            if jev.noul_state(get(f"a{j}_worth")) != "yes":
                continue
            ranked.append((_lead_key(get, f"a{j}", len(ranked), lead, in_lane=False), lead))
        ranked.sort(key=lambda kv: kv[0])
        entry["leads"] = [lead for _, lead in ranked]
        entry["leadCount"] = len(entry["leads"])
        if entry["leadCount"]:
            entry["reason"] = ""
    lanes = briefing.get("laneBriefings") or []
    summary = briefing.setdefault("summary", {})
    summary["lanesBriefed"] = [e["lane"] for e in lanes if e.get("leadCount")]
    summary["lanesEmpty"] = [e["lane"] for e in lanes if not e.get("leadCount")]
    summary["leadCount"] = sum(int(e.get("leadCount") or 0) for e in lanes)
    return briefing


def _lead_key(get: Callable[[str], object], key: str, position: int, lead: dict,
              *, in_lane: bool) -> tuple:
    """Sort key for one lead; records its answers on the lead."""
    from audit_core import jev

    worth = cast("jev.Answer | None", get(f"{key}_worth"))
    order = cast("jev.Answer | None", get(f"{key}_order"))
    rec: dict = {}
    worth_state = "unknown"
    if worth is not None:
        worth_state = jev.noul_state(worth)
        rec["worth"] = worth.record(state=worth_state, heuristicValue=in_lane)
    level: float | None = None
    if order is not None:
        level = float(order.value)
        rec["order"] = order.record(heuristicValue=position if in_lane else "appendix")
    if rec:
        lead["jev"] = {**(lead.get("jev") or {}), **rec}
    return (worth_state == "no", 0 if level is not None else 1, -(level or 0.0), position)
