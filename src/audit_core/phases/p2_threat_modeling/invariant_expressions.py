"""Phase 2E — invariant expressions via an MCP prepare/apply handshake.

Phase 2 states an invariant as prose, and Phase 5 can only compile one that
carries a machine-checkable ``expression``. That field is documented in a
dataclass comment ("populated at p2 and auditor-editable") and **nowhere else**:
no skill, no command, no phase doc ever asks for it. Measured across ten
engagements, 983 invariants carried 2 expressions, so ``invariant_suite``
encoded 0 of 2705 properties and every fuzz campaign that ran decided nothing.

The invariants were never the problem — the p2 descriptions are accurate
("Only default-admin can setTokenURI", "sum(user_claims) <= balanceOf(protocol)").
They just never got a Solidity form. This pass is the missing request:

1. :func:`prepare_invariant_expression_tasks` — one task per invariant that has
   no expression yet, carrying its description, category, locus and the target's
   public members so the agent writes against names that exist. No LLM call.
2. The agent proposes an ``expression`` (and optionally ``expressionLang``).
3. :func:`apply_invariant_expressions` — writes it onto the matching
   ``invariants.json`` record, never overwriting one already present.

The framework makes no LLM API call (posture B): a connected client's model
authors the expression, the auditor owns it, and Phase 5 compiles what survives
its own build check.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.handshake import (
    reconciliation_note,
    task_count,
    unanswered,
)
from audit_core.models import (
    InvariantExpressionApplyResult,
    InvariantExpressionTask,
    InvariantExpressionTasks,
)
from audit_core.phases.p2_threat_modeling.invariant_shapes import (
    INVARIANT_CATEGORIES,
    invariant_records,
)
from audit_core.runner import log

PHASE = "2E-invariant-expressions"

_SCHEMA_HINT: dict[str, str] = {
    "expression": (
        "string: a Solidity boolean over the contract under test, e.g. "
        "`target.totalSupply() >= target.balanceOf(address(0))`; or a statement "
        "sequence ending in an assert, e.g. "
        "`vm.prank(notOwner); vm.expectRevert(); target.setFee(1);`"
    ),
    "expressionLang": "string: (optional) defaults to solidity",
    "notes": "string: (optional) what you assumed, or why it is not encodable",
}

_INSTRUCTIONS = (
    "Write a machine-checkable Solidity form of this invariant. Two shapes "
    "work. A PREDICATE is a boolean expression the fuzzer can assert after any "
    "call sequence: prefer this. A SCENARIO is a `;`-separated statement "
    "sequence that drives its own calls (vm.prank / vm.expectRevert) and ends "
    "in an assert: use it for 'only R may call F', which is otherwise hard to "
    "state as a predicate. Call through `target` for the contract under test, "
    "or cast an instance the fixture supplies, e.g. `MasterDeployer(md).barFee()` "
    "- a free lowercase name like `md` is declared for you as an address the "
    "fixture assigns. "
    # The single highest-value sentence in this string, measured. On a
    # ten-contract protocol 69 of 166 invariants were well-formed Solidity that
    # named another contract BARE (`tcgvToken.balanceOf(x)`), and every one was
    # dropped as unbindable: the harness binds `target`, and a bare lowercase
    # receiver with no type can be neither declared nor cast. Re-run with the
    # casts added, the same 69 yield 26 more encoded properties (4 -> 30). The
    # generator resolves a receiver by itself only when the protocol declares
    # it with a CONTRACT type; a protocol that stores its edges as `address`
    # -- which is common -- gives it nothing to go on, so the cast is the
    # author's half of the contract. (#3705)
    "ALWAYS CAST A CROSS-CONTRACT RECEIVER: write "
    "`ITCGVaultToken(tcgvToken).balanceOf(x)`, never a bare "
    "`tcgvToken.balanceOf(x)`. A bare lowercase receiver names no type, so it "
    "can be neither declared nor cast and the whole property is dropped. "
    "Name only members that exist (see context.publicMembers). "
    "Return a JSON object keyed by invariant id. Leave `expression` empty and "
    "say why in `notes` if the property genuinely cannot be stated in code: an "
    "expression that does not compile is dropped, so a wrong guess costs a real "
    "property."
)


#: An unresolved authoring placeholder that survived into a machine field —
#: `<the caller's stake>`, `<amount | shares>`. Angle brackets ALONE are not the
#: signal: `for (uint128 i = 0; i < n; ++i)` and `a > b` are ordinary Solidity
#: and appear in perfectly valid expressions. What distinguishes a placeholder
#: is prose inside the brackets: a space or a `|`. (#3643)
_PLACEHOLDER_RE = re.compile(r"<[^<>\n]*[ |][^<>\n]*>")

#: An expression asserts something, or it cannot fail. `assertGe(...)`,
#: `assertTrue(...)`, a bare `assert(...)`, `require(...)` — or the Foundry
#: cheatcode `vm.expectRevert(...)`, which is an assertion too: it fails the
#: test when the next call does NOT revert. Leaving it out rejected the exact
#: shape this module's own `_SCHEMA_HINT` prints as the canonical authorization
#: form (`vm.prank(notOwner); vm.expectRevert(); target.setFee(1);`), and
#: authorization is the largest invariant category `spec_reconstruction` emits —
#: 87 of 95 on the target that reported it, so an author following the
#: documentation got a 0% apply rate and a skip reason that reads like their own
#: mistake. p5 has always handled the shape: `invariant_suite` files it as a
#: `scenario` and splices it verbatim into `function test_X() public { … }`
#: (Foundry only, since echidna and halmos have no cheatcodes), and
#: `invariant_harness._ASSERTION_CALL_RE` already lists `expectRevert` for the
#: same question. This gate was the one copy with the narrower vocabulary.
#: (#3712)
_ASSERTION_RE = re.compile(r"\b(?:assert\w*|require|expectRevert)\s*\(")

_DELIMITERS = (("(", ")"), ("{", "}"), ("[", "]"))


def expression_defect(expression: str) -> str:
    """Why *expression* is not machine-checkable, or ``""``. Pure. (#3643)

    ``apply_invariant_expressions`` used to validate nothing: non-empty was the
    entire predicate. So an expression carrying `<the validator's own shares>`
    was accepted, counted towards `alreadyEncoded`, and thereby removed from the
    worklist `prepare_invariant_expression_tasks` builds — which re-asks only
    about invariants whose expression is EMPTY. An unanswered invariant stays on
    the list until someone answers it; a placeholder was silently retired as
    done, so the handshake could not self-heal.

    That is strictly worse than the empty case it sits beside, because it also
    *reports as covered*: `alreadyEncoded`, the CLI's "N/M invariants carry a
    machine-checkable expression", and `certora_spec`'s prover count are all
    built on the same non-empty test.

    p5 compiles each expression and drops what does not build, which is a real
    backstop but the wrong seam for this: it is one phase and one order-gate
    later, it never runs at all if the harness fails to build for an unrelated
    reason, and it reports a `ParserError` on an expression whose actual defect
    is that nobody finished writing it. Rejecting here keeps the author in the
    loop in the same turn.
    """
    expr = str(expression or "")
    m = _PLACEHOLDER_RE.search(expr)
    if m:
        return (
            f"unresolved authoring placeholder {m.group(0)!r}: this is a note "
            f"to a human that reached a machine field. Replace it with the "
            f"concrete member (the prepare step lists them in "
            f"`context.publicMembers`), or leave the expression empty and say "
            f"why in `notes`"
        )
    for open_c, close_c in _DELIMITERS:
        if expr.count(open_c) != expr.count(close_c):
            return (
                f"unbalanced {open_c}{close_c}: {expr.count(open_c)} "
                f"{open_c!r} against {expr.count(close_c)} {close_c!r}. It "
                f"cannot compile as written"
            )
    # Two legitimate shapes, and the rule differs between them. A bare
    # PREDICATE (`target.totalAssets() == target.totalSupply()`) is the
    # canonical form — `halmos_harness` wraps it in `assertTrue(expr, id)`, so
    # it needs no assertion of its own. A STATEMENT SEQUENCE (anything with a
    # `;`) is spliced in as written, so `uint256 x = t.f();` would be wrapped
    # into `assertTrue(uint256 x = t.f();, …)` and cannot compile. Only the
    # second shape has to carry its own assertion.
    if ";" in expr and not _ASSERTION_RE.search(expr):
        return (
            "a multi-statement expression must carry its own assertion (no "
            "`assert*(`, no `require(` and no `vm.expectRevert(` found), "
            "because the harness splices it in as written rather than "
            "wrapping it. Either end it with an `assert*` over what it "
            "computed, use `vm.expectRevert()` before the call that must "
            "fail, or state the property as a single boolean predicate the "
            "harness can wrap"
        )
    return ""


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(source: object) -> list[dict]:
    """The invariant records in an ``invariants.json``-shaped artefact.

    Delegates to the one shared flattener. This function used to accept a flat
    list or ``{"invariants": [...]}`` and nothing else — neither of which
    `spec_reconstruction` emits — so it returned ``[]`` for every real artefact
    and both halves of this module have never worked on a live engagement.
    (#3405)
    """
    return invariant_records(source)


def locus_from_related(related: list[str]) -> str:
    """The contract an invariant concerns, from its `related` entries. Pure.

    `related` carries protocol notation — ``MochiVault.borrow``, ``USDM.mint`` —
    so the contract is the part before the first dot. The first entry that has
    one wins; a bare function name yields ``""`` rather than a guess. (#3574)
    """
    for entry in related or ():
        head = str(entry).split(".", 1)[0].strip()
        if head and head != str(entry).strip():
            return head
    return ""


#: A trailing Solidity identifier, which is what a locus ends in once the path,
#: the calling function and any line number are stripped off it.
_IDENT_RE = re.compile(r"[A-Za-z_]\w*\Z")


def contract_from_locus(locus: str) -> str:
    """The contract a *locus* names, or ``""`` when it names none. Pure. (#3745)

    A locus reaches this module in three shapes and the contract sits in a
    different place in each. ``MochiVault`` is what `locus_from_related` gives
    for ``MochiVault.borrow``. ``grantRole (contracts/pkg/contracts/Reg.sol)``
    is what `spec_reconstruction` writes for an authorization invariant, and
    `locus_from_related` truncates it at the first dot, so it commonly arrives
    as ``grantRole (contracts/pkg/contracts/Reg``. ``Vault.sol:42`` is what a
    p4 review lane records in `source`. All three END in the contract, so the
    parse is a series of right-hand strips. Anything that does not reduce to a
    bare identifier -- a prose note, an enum member, an empty locus -- yields
    ``""`` rather than a guess, and the caller says so in the task.
    """
    text = str(locus or "").strip()
    if not text:
        return ""
    text = text.rsplit("/", 1)[-1]
    text = text.rsplit("(", 1)[-1]
    text = text.split(":", 1)[0]
    text = text.strip().rstrip(")").strip()
    if text.endswith(".sol"):
        text = text[:-4]
    text = text.split(".", 1)[0].strip()
    return text if _IDENT_RE.match(text) else ""


def members_for_locus(
    repo: Path | None,
    locus: str,
    *,
    cache: dict[str, list[str]] | None = None,
) -> tuple[str, list[str]]:
    """``(contract, its public members)`` for *locus*. (#3745)

    ``contract`` is what the locus names even when the lookup finds nothing, so
    the caller can tell "this locus names no contract" from "it names one whose
    source declares no public member" and write the right sentence into the
    task. *cache* is per-call, because a run asks about the same handful of
    contracts once per invariant and each miss walks the whole tree.
    """
    contract = contract_from_locus(locus)
    if not contract or repo is None:
        return contract, []
    if cache is not None and contract in cache:
        return contract, list(cache[contract])
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import public_members
    found = list(public_members(Path(repo), contract))
    if cache is not None:
        cache[contract] = found
    return contract, found


#: Told to the agent when no member list could be resolved. The old text was
#: one string for one cause ("EMPTY for this run"), because the list was one
#: global list; per-locus resolution has three distinct causes and the next
#: action differs between them.
def member_note(
    repo: Path | None,
    locus: str,
    contract: str,
    members: list[str],
    *,
    where: str,
) -> str:
    """What to append to a task's instructions about its member list. Pure.

    Empty when *members* is non-empty. Otherwise it names the cause and states
    that nothing was substituted, which is the half that was missing: the tool
    used to hand every task the SAME contract's members with no marking at all,
    so an agent obeying "name only members that exist" wrote a PolicyRegistry
    invariant against TrackAndTrace members and p5 dropped every one. (#3745)
    """
    if members:
        return ""
    if repo is None:
        return (
            "\n\nNOTE: context.publicMembers is EMPTY for this run, so the "
            "member list you would normally check an expression against is "
            f"not available. {where} before naming any member, and leave "
            "`expression` empty rather than guessing."
        )
    if not contract:
        return (
            "\n\nNOTE: context.publicMembers is EMPTY for this task, because "
            f"its locus ({locus!r}) does not name a contract. No other "
            f"contract's members have been substituted. {where} before naming "
            "any member, and leave `expression` empty rather than guessing."
        )
    return (
        "\n\nNOTE: context.publicMembers is EMPTY for this task. Its locus "
        f"names `{contract}`, and no public or external member could be read "
        f"from that name in this repo. No other contract's members have been "
        f"substituted. {where} before naming any member, and leave "
        "`expression` empty rather than guessing."
    )


def prepare_invariant_expression_tasks(
    invariants: dict,
    *,
    repo: Path | None = None,
    public_members: list[str] | None = None,
    fallback_contract: str = "",
    output_dir: Path | None = None,
) -> dict:
    """Prepare invariant-expression tasks (posture-B *prepare* step).

    Deterministic, no LLM call. One task per invariant that has no expression;
    an invariant that already carries one is counted, not re-asked. Writes
    ``invariant-expression-tasks.json`` when *output_dir* is given.

    With the typed model on (and *repo* to read contracts from), each task is
    pre-scored and the predicates are ordered first; see
    :func:`jev_triage_tasks`. (#3876)

    *repo* is what makes ``context.publicMembers`` PER TASK: each task's member
    list is read from the contract its own locus names. *public_members* is the
    fallback for a caller that has no repo to resolve against, and it is a
    fallback only -- with a repo, a task whose contract cannot be resolved gets
    an empty list and a note saying so, never another contract's members.

    *fallback_contract* is the operator's own `--target-type`: it supplies a
    contract for an invariant that records NO locus at all, and it is used
    nowhere else. It deliberately does not cover a locus that exists and
    does not resolve, because that is the case where a substitution is both
    wrong and invisible.
    """
    rows = _rows(invariants)
    fallback = list(public_members or [])
    cache: dict[str, list[str]] = {}

    tasks: list[InvariantExpressionTask] = []
    already = 0
    for r in rows:
        inv_id = str(r.get("id") or "")
        if not inv_id:
            continue
        if str(r.get("expression") or "").strip():
            already += 1
            continue
        related = [str(x) for x in (r.get("related") or []) if str(x)]
        locus = str(r.get("locus") or "") or locus_from_related(related)
        # The list is what the instructions point the author at, so it has to
        # be THIS invariant's contract. It used to be one repo-wide list built
        # from `fingerprint.primaryContract`, handed unchanged to every task:
        # on an eleven-root monorepo all 36 tasks carried `TrackAndTrace`'s 29
        # members while the invariants were about ProxyTemplateRegistry,
        # PolicyRegistry, ProxyFactory and VersionedUpgradeableBeacon, and
        # `addTemplate` / `insertPolicy` / `proxyOwner` appeared nowhere. An
        # agent obeying "name only members that exist" therefore writes an
        # expression that cannot compile, which is exactly the failure this
        # whole pass exists to prevent. (#3745)
        contract, members = members_for_locus(
            repo, locus or fallback_contract, cache=cache)
        if not members and repo is None:
            # A caller with no repo cannot resolve anything, so its list is all
            # there is -- but it is not attributed to this locus, and
            # `publicMembersOf` stays empty to say exactly that.
            members, contract = list(fallback), ""
        tasks.append(InvariantExpressionTask(
            invariantId=inv_id,
            description=str(r.get("description") or ""),
            category=str(r.get("category") or ""),
            # `InvariantEntry` has no `locus` attribute, so this was
            # structurally always "" for anything `spec_reconstruction` wrote —
            # on every target — and the task could not say which contract the
            # invariant concerns. The information was already there in
            # `related`, as `MochiVault.borrow`. (#3574)
            locus=locus,
            targetFields=["expression"],
            context={
                "evidence": r.get("evidence"),
                "witness": r.get("witness"),
                # The instruction text points at this list as the guard against
                # the exact failure it warns about ("a wrong guess costs a real
                # property"), and it was empty on every task of every target
                # because `fingerprint.primaryContract` has five readers and no
                # writer. Prefer the members of the contracts this invariant
                # actually names. (#3574)
                "publicMembers": members,
                # Which contract the list above was read from, so a
                # substitution can never again be invisible. Empty means the
                # list is not attributed to this invariant's own contract:
                # either none was resolved (and `instructions` says why), or it
                # is a caller-supplied fallback. (#3745)
                "publicMembersOf": contract if members else "",
                "related": related,
            },
            instructions=_INSTRUCTIONS + member_note(
                repo, locus, contract, members,
                where="Read the contracts named in context.related",
            ),
        ))

    tasks = jev_triage_tasks(tasks, repo, output_dir)
    note = (
        f"{len(tasks)} invariant(s) need a machine-checkable expression; "
        f"{already} already carry one"
        if tasks else
        (f"all {already} invariant(s) already carry an expression"
         if already else _no_invariants_note(invariants))
    )
    _log(note)
    result = InvariantExpressionTasks(
        tasks=tasks, taskCount=len(tasks), alreadyEncoded=already,
        schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "invariant-expression-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


_MEMBER_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


def jev_triage_tasks(tasks: list[InvariantExpressionTask], repo: Path | None,
                     output_dir: Path | None, *,
                     consumer: str = "p2_threat_modeling/invariant-expression-tasks.json",
                     phase: str = "p2") -> list[InvariantExpressionTask]:
    """Pre-score each blank-expression task; order the predicates first. (#3876)

    Triage only: one request per task with a Choice over the encodability
    labels and a Choice of the contract it concerns. The model never writes an
    expression, a ``not-encodable`` label never removes a task, and the
    apply step's never-clobber rule is untouched. Returns *tasks* unchanged
    with the model off. Row 4.21 runs the same triage over the p4 invariants,
    naming its own task file as *consumer* (#3919).
    """
    from audit_core import jev
    from audit_core.jev import Choice
    from audit_core.jev_questions import contract_names, contract_skeleton, encodability_question

    if not jev.enabled() or not tasks:
        return tasks
    contracts = contract_names(repo, limit=254)
    qs: dict = {"encodability": encodability_question()}
    if contracts:
        qs["contract"] = Choice.of(
            "Which contract's state does this invariant concern?", [*contracts, "none"])
    reqs = []
    for t in tasks:
        state: dict = {"invariant": {"description": t.description, "category": t.category,
                               "locus": t.locus,
                               "related": t.context.get("related") or []}}
        skel = contract_skeleton(repo, t.locus)
        if skel:
            state["skeleton"] = skel
        reqs.append((state, qs, f"{consumer}#tasks[{t.invariantId}]"))
    first: list[InvariantExpressionTask] = []
    rest: list[InvariantExpressionTask] = []
    for t, r in zip(tasks, jev.ask_many(reqs, output_dir=output_dir, phase=phase), strict=True):
        enc = r.get("encodability") if r else None
        con = r.get("contract") if r else None
        if enc is not None:
            t.jev["encodability"] = enc.record()
        if con is not None:
            t.jev["contract"] = con.record(heuristicValue=t.locus)
            label = jev.choice_label(con)
            if label in contracts:
                t.jev["members"] = _MEMBER_RE.findall(contract_skeleton(repo, label))[:60]
        (first if enc is not None and jev.choice_label(enc) == "predicate" else rest).append(t)
    return first + rest


def _no_invariants_note(invariants: object) -> str:
    """Why there is nothing to encode — the two cases, told apart. (#3507)

    "spec_reconstruction has not run" and "spec_reconstruction ran and produced
    nothing" need different next actions, and this asserted the first when the
    second was true: on one target the advice sent the auditor back to a step
    that had already run, successfully, moments earlier. `coverageLimitation` is
    what distinguishes them — `spec_reconstruction` now always records why an
    empty extraction is empty (#3507), so its presence means the producer ran.
    """
    limitation = ""
    if isinstance(invariants, dict):
        limitation = str(invariants.get("coverageLimitation") or "").strip()
    if limitation:
        return (
            "spec_reconstruction RAN and extracted no invariant. Re-running it "
            "will not change that. Author them by hand with "
            "apply_invariant_expressions, which records a new invariant when "
            "the proposal carries a statement and an expression. Its reason "
            f"was: {limitation}"
        )
    return (
        "no invariants found, and no coverageLimitation recorded, so "
        "spec_reconstruction (p2) has most likely not run yet. Run it first"
    )


def _normalise(proposals: object) -> dict[str, dict]:
    """Accept ``{id: {...}}``, ``{"proposals": …}`` or a list of records."""
    out: dict[str, dict] = {}
    if isinstance(proposals, dict) and "proposals" in proposals:
        proposals = proposals["proposals"]
    if isinstance(proposals, list):
        for r in proposals:
            if isinstance(r, dict):
                inv_id = str(r.get("invariantId") or r.get("id") or "")
                if inv_id:
                    out[inv_id] = {k: v for k, v in r.items()
                                   if k not in ("invariantId", "id")}
    elif isinstance(proposals, dict):
        for inv_id, v in proposals.items():
            if isinstance(v, dict):
                out[str(inv_id)] = v
            elif isinstance(v, str):
                # The terse form an agent reaches for first: {id: "<expression>"}.
                out[str(inv_id)] = {"expression": v}
    return out


def _insert_record(invariants: object, fields: dict, inv_id: str) -> dict | None:
    """Append a new invariant record into *invariants*, in its own shape.

    Returns the record, or ``None`` when the payload is too thin to be one.
    Appends into the category list `spec_reconstruction` writes, so the
    category-keyed structure `threat_outputs` reads survives the write-back —
    the same reason `_rows` hands back the caller's own dicts. (#3472)
    """
    statement = str(
        fields.get("statement") or fields.get("description") or ""
    ).strip()
    expression = str(fields.get("expression") or "").strip()
    # A statement is required; an expression is NOT. The empty-expression skip
    # exists so "having nothing to say cannot erase a real one" — that is about
    # not OVERWRITING an existing record, and it fired first here and took the
    # whole new record with it. So the one path that produces an honest,
    # deliberately-unencoded invariant was unreachable, and `invariants.json`
    # systematically over-reported its own coverage: everything in it carried an
    # expression because everything without one was refused entry. This pass
    # exists to raise the encoded fraction, and it was raising it by deleting the
    # properties that would lower it — including the case the tool's own
    # instruction text asks for ("Leave `expression` empty and say why in `notes`
    # if the property genuinely cannot be stated in code"). (#3567)
    if not statement:
        return None
    category = str(fields.get("category") or "").strip().lower()
    if category not in INVARIANT_CATEGORIES:
        category = "accounting"

    record = {
        "id": inv_id,
        "description": statement,
        "category": category,
        "related": [str(x) for x in (fields.get("related") or [])],
        "expression": expression,
        "expressionLang": str(fields.get("expressionLang") or "solidity"),
        # Kept distinguishable from the extractor's own output on purpose: an
        # auditor-derived property and a spec-reconstructed one carry different
        # weight when a later phase decides what to trust.
        "source": "auditor-derived",
    }
    if isinstance(invariants, dict):
        group = invariants.get(category)
        if not isinstance(group, list):
            group = []
            invariants[category] = group
        group.append(record)
    elif isinstance(invariants, list):
        invariants.append(record)
    else:
        return None
    return record


def apply_invariant_expressions(
    invariants: dict,
    proposals: object,
    *,
    replace: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Apply proposed expressions onto ``invariants.json`` (posture-B *apply*).

    Three behaviours, in the order they are checked:

    **Insert.** An id `spec_reconstruction` never emitted is recorded as a new
    invariant when the payload carries what a record needs (a statement and an
    expression; ``category`` and ``related`` optional), marked
    ``source: auditor-derived``. This used to be a flat ``"unknown invariant
    id"`` skip, which capped the recordable invariant set at whatever the
    *automated* extractor happened to find. On the reported engagement the
    reasoning layer derived 29 encodable invariants -- three of them mapping
    onto confirmed high-severity bugs, one needing no fixture at all -- and not
    one could be written down, while 12 of the extractor's 31 were dispatch-tag
    noise. The extractor is the weaker of the two; capping the strong one to it
    inverts the pipeline. (#3472)

    **Overwrite.** Off by default: an expression the auditor wrote is the
    accountable version. *replace* (or ``replace: true`` on the proposal) turns
    it on for a correction, and the prior expression is recorded in the receipt
    rather than dropped -- an expression known to be wrong could otherwise only
    be fixed by hand-editing ``invariants.json``.

    **Fill.** The original behaviour, unchanged. An empty proposed expression is
    skipped rather than written, so "the agent had nothing to say" cannot erase
    a real one.
    """
    rows = _rows(invariants)
    by_id = {str(r.get("id") or ""): r for r in rows if r.get("id")}
    props = _normalise(proposals)

    # Matching against records that do not exist yet would report every proposal
    # as "unknown invariant id" and hide the real cause, exactly as the severity
    # pair used to. Say which step is missing instead.
    empty_reason = (
        "invariants.json holds no invariant records: run spec_reconstruction "
        "(p2) before apply_invariant_expressions"
    )

    applied: list[dict] = []
    skipped: list[dict] = []
    inserted: list[dict] = []
    for inv_id, fields in props.items():
        row = by_id.get(inv_id)
        if row is None:
            # A malformed expression on a NEW record is dropped rather than
            # rejecting the record: an invariant with a statement and no
            # expression is an honest, deliberately-unencoded property (#3567)
            # and stays on the prepare worklist. Storing the placeholder would
            # retire it as done. (#3643)
            new_defect = expression_defect(
                str(fields.get("expression") or "").strip())
            if new_defect:
                fields = {**fields, "expression": ""}
                skipped.append({
                    "invariantId": inv_id,
                    "reason": (
                        "expression rejected as not machine-checkable, and the "
                        f"invariant recorded without one: {new_defect}"
                    ),
                })
            record = _insert_record(invariants, fields, inv_id)
            if record is not None:
                inserted.append({
                    "invariantId": inv_id,
                    "category": record["category"],
                    "expression": record["expression"],
                })
                applied.append({
                    "invariantId": inv_id, "expression": record["expression"],
                })
                continue
            skipped.append({
                "invariantId": inv_id,
                "reason": empty_reason if not by_id else (
                    "unknown invariant id, and the payload cannot be recorded "
                    "as a new one: a new invariant needs a statement "
                    "(statement/description). An empty expression is fine and "
                    "is recorded as such"
                ),
            })
            continue
        expr = str(fields.get("expression") or "").strip()
        if not expr:
            skipped.append({
                "invariantId": inv_id,
                "reason": "no expression proposed"
                          + (f": {fields['notes']}" if fields.get("notes") else ""),
            })
            continue
        # Rejected, not stored. Storing it would count it as encoded and take
        # the invariant off the prepare worklist forever. (#3643)
        defect = expression_defect(expr)
        if defect:
            skipped.append({
                "invariantId": inv_id,
                "reason": f"expression rejected as not machine-checkable: {defect}",
            })
            continue
        existing = str(row.get("expression") or "").strip()
        if existing:
            if not (replace or bool(fields.get("replace"))):
                skipped.append({
                    "invariantId": inv_id,
                    "reason": (
                        "expression already set by auditor; pass replace=true "
                        "to correct it"
                    ),
                })
                continue
            row["expression"] = expr
            row["expressionLang"] = str(fields.get("expressionLang") or "solidity")
            applied.append({
                "invariantId": inv_id,
                "expression": expr,
                # Recorded, not dropped: a replace is a decision someone has to
                # be able to review.
                "previousExpression": existing,
            })
            continue
        row["expression"] = expr
        row["expressionLang"] = str(fields.get("expressionLang") or "solidity")
        applied.append({"invariantId": inv_id, "expression": expr})

    _jev_validate_applied(applied, invariants, output_dir)
    notes = (
        f"applied {len(applied)} invariant expression(s)"
        + (f" ({len(inserted)} newly recorded)" if inserted else "")
        + f"; {len(skipped)} skipped. "
        f"Phase 5 compiles each and drops the ones that do not build, so this "
        f"count is what was proposed, not what will be asserted."
    )
    tasks = task_count(output_dir, "invariant-expression-tasks.json")
    left = unanswered(tasks, len(props))
    reconciled = reconciliation_note(
        tasks, len(props), noun="invariant-expression task", subject="invariant")
    if reconciled:
        notes += f" {reconciled}"
    _log(notes)
    result = InvariantExpressionApplyResult(
        taskCount=tasks, unansweredCount=left,
        applied=applied, skipped=skipped, appliedCount=len(applied), notes=notes,
        proposals=dict(props), inserted=inserted,
    )
    if output_dir is not None:
        out = output_dir / "invariant-expression-apply.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        # MERGE the receipt by invariantId rather than replacing it. Authoring 70
        # invariants in one call is not realistic, so splitting the work across
        # calls is the normal workflow — and each call used to truncate the
        # previous one's record. Combined with the write-back bug below that was
        # unrecoverable: the invariants never reached invariants.json, and the
        # only other copy was overwritten by the next call. (#3506)
        merged = _merge_receipt(_read_json(out), result.to_dict())
        atomic_write_text(out, json.dumps(merged, indent=2) + "\n")
        # The point of `apply` is that the *invariants* now carry expressions,
        # so write the updated artefact back, not only the receipt.
        #
        # `invariants` is written back verbatim, in the shape it arrived in:
        # `_rows` hands out the caller's own record dicts, so the writes above
        # already landed inside the category-keyed structure. Serialising a
        # flattened model here instead would have destroyed the categories
        # `threat_outputs` reads — which is why fixing the unregistered gate key
        # alone would have been worse than the failure it fixed. (#3405)
        #
        # Nothing to apply means nothing to write: an `invariants` that came
        # back empty (an absent or unreadable upstream) would otherwise overwrite
        # a real invariants.json with `{}`.
        #
        # The guard used to key on `rows`, the PRE-INSERT row count. But the
        # #3472 insert path exists to record invariants `spec_reconstruction`
        # never emitted, and the case where every proposal is an insert is
        # exactly the case where `spec_reconstruction` produced nothing — so
        # `rows` was empty, the write was skipped, and 67 expressions were
        # appended to the in-memory dict and then discarded on return. The tool
        # reported `applied: 67` and `invariants.json` stayed
        # `{"accounting": [], …}`. That is the #3405 failure relocated one layer
        # up, and strictly worse, because the success message removes the signal
        # that anything is wrong. Key on work actually DONE: the anti-clobber
        # intent is preserved exactly (a call that applied nothing still writes
        # nothing) while an all-insert call gets through. (#3506)
        inv_out = output_dir / "invariants.json"
        if (applied or inserted) and isinstance(invariants, dict) \
                and inv_out.parent.is_dir():
            atomic_write_text(inv_out, json.dumps(invariants, indent=2) + "\n")
    return result.to_dict()


def _jev_validate_applied(applied: list[dict], invariants: object,
                          output_dir: Path | None) -> None:
    """Ask whether each applied expression states its description. (#3828)

    Validator only, and never a rejection: a confident no adds a
    ``validationWarning`` to the receipt entry, and the expression stays
    applied, because the never-clobber rule and the author's accountability
    are the apply step's contract and a model answer does not outrank either.
    Nothing runs with the model off.
    """
    from audit_core import jev
    from audit_core.jev_questions import expression_question, run_skeleton

    if not applied or not jev.enabled():
        return
    rows = {str(r.get("id") or ""): r for r in _rows(invariants)}
    pairs = [(e, rows[e["invariantId"]]) for e in applied
             if str(e.get("expression") or "").strip() and e.get("invariantId") in rows]
    if not pairs:
        return
    skeleton = run_skeleton(output_dir)
    reqs = []
    chunks = [pairs[i:i + 40] for i in range(0, len(pairs), 40)]
    for chunk in chunks:
        state: dict = {"pairs": [{"id": e["invariantId"],
                            "description": str(row.get("description") or ""),
                            "expression": e["expression"]} for e, row in chunk]}
        if skeleton:
            state["declarations"] = skeleton
        qs = {f"expr_{i}": expression_question(str(row.get("description") or ""),
                                               e["expression"])
              for i, (e, row) in enumerate(chunk)}
        reqs.append((state, qs, {
            f"expr_{i}": f"p2_threat_modeling/invariant-expression-apply.json#applied[{e['invariantId']}]"
            for i, (e, _row) in enumerate(chunk)}))
    for chunk, r in zip(chunks, jev.ask_many(reqs, output_dir=output_dir, phase="p2"), strict=True):
        for i, (e, _row) in enumerate(chunk):
            a = r.get(f"expr_{i}")
            if a is None:
                continue
            verdict = jev.noul_state(a)
            e["jev"] = {"expressionMatches": a.record(state=verdict)}
            if verdict == "no":
                e["validationWarning"] = (
                    "the typed model reads this expression as not stating the "
                    "invariant's description. It was applied; review it before "
                    "a passing check is read as evidence for the description")


def _read_json(path: Path) -> dict:
    """A previously written receipt, or ``{}``. Never raises. (#3506)"""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


#: Receipt lists keyed by ``invariantId``, merged across calls newest-wins.
_RECEIPT_LISTS = ("applied", "inserted", "skipped")


def _merge_receipt(prior: dict, fresh: dict) -> dict:
    """*fresh* folded into *prior*, keyed by ``invariantId``. (#3506)

    An id this call touched supersedes the earlier entry for that id; an id it
    did not touch survives. `skipped` is additionally cleared of any id this
    call applied, so a proposal that failed on the first pass and succeeded on
    the second is not still listed as skipped.
    """
    if not prior:
        return fresh
    out = dict(fresh)
    applied_ids = {
        str(e.get("invariantId") or "")
        for key in ("applied", "inserted")
        for e in fresh.get(key) or []
        if isinstance(e, dict)
    }
    for key in _RECEIPT_LISTS:
        by_id: dict[str, dict] = {}
        for entry in (prior.get(key) or []) + (fresh.get(key) or []):
            if not isinstance(entry, dict):
                continue
            by_id[str(entry.get("invariantId") or "")] = entry
        if key == "skipped":
            by_id = {k: v for k, v in by_id.items() if k not in applied_ids}
        out[key] = list(by_id.values())
    out["appliedCount"] = len(out.get("applied") or [])
    proposals = dict(prior.get("proposals") or {})
    proposals.update(fresh.get("proposals") or {})
    out["proposals"] = proposals
    out["notes"] = (
        f"{fresh.get('notes', '')} Receipt merged with a previous call: "
        f"{len(out['applied'])} expression(s) recorded across all calls."
    )
    return out
