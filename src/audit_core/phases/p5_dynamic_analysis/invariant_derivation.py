"""Phase 5 — Taxonomy → invariant/harness derivation engine (#1986).

The bug taxonomy (docs/bug-taxonomy.md) is implicitly relational: *bug family →
preconditions (contract features) → applicable invariants → harness skeleton*.
This module makes that mapping declarative. It extracts **facts** about a target
(protocol type, exposed getters, risk features) from the source and the p1
artefacts, runs the editable **rules** in ``logic/rules/invariant_derivation.dl``
over them, and emits a **ranked** list of candidate invariants (each with its
taxonomy family, a severity weight, and the preconditions that fired — #1989) plus
the harness skeletons to scaffold.

The concrete Solidity expression for a machine-checkable template is bound from
the vetted p5 :mod:`invariant_library`, so a candidate is only ``machineCheckable``
when a real, compiling assertion exists; everything else is a ranked descriptive
fuzzing target. That closes the loop with ``invariant_suite`` (which reads the
machine-checkable expressions straight into a runnable suite) instead of leaving
a review-me stub.

A sound analysis can also *hand over* invariants it established: reachable-state
samples go through the F3 relational synthesizer
(``logic/absint/invariant_synth``) and any already-proven seed from another sound
pass folds in beside the Datalog candidates, each citing the analysis that
produced it. Before #3079 the synthesizer had no production caller at all, so the
documented "synthesized invariants seed derive_invariants" path did not exist and
a run silently used the syntactic path alone.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from audit_core.logic import Datalog
from audit_core.logic.absint.invariant_synth import synthesized_seeds
from audit_core.logic.datalog import Const
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import (
    DerivedHarness,
    DerivedInvariant,
    InvariantDerivation,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    _concrete_contracts,
    _primary_contract,
)
from audit_core.phases.p5_dynamic_analysis.invariant_library import (
    _has,
    _has_getter,
    _is_amm,
    _is_erc20,
    _is_erc4626,
    _is_lending,
    _is_psm,
    _is_restaking,
    _is_router,
    _is_vault_strategy,
    _is_vetoken,
    _is_yield_tokenization,
    library_invariants,
)

RULESET = "invariant_derivation"
RULESET_VERSION = "invariant_derivation/v1"

# Getters the templates' expressions reference; a ``has_getter`` fact is emitted
# for each that the target actually exposes (checked with the library's
# signature-aware ``_has_getter``, not a loose textual match).
_GETTERS = (
    "convertToAssets", "convertToShares", "totalAssets", "totalSupply", "balanceOf",
    "reserve0", "reserve1", "kLast", "totalBorrows", "totalBorrow", "getCash",
)

# Protocol-type classifiers reused from the invariant library, so the derivation's
# preconditions and the library's expression gating stay consistent.
_TYPE_CLASSIFIERS: tuple[tuple[str, Callable[[str], bool]], ...] = (
    ("is_erc20", _is_erc20),
    ("is_erc4626", _is_erc4626),
    ("is_amm", _is_amm),
    ("is_lending", _is_lending),
    ("is_vault_strategy", _is_vault_strategy),
    ("is_restaking", _is_restaking),
    ("is_router", _is_router),
    ("is_psm", _is_psm),
    ("is_vetoken", _is_vetoken),
    ("is_yield_tokenization", _is_yield_tokenization),
)

# Fallback descriptions for descriptive (rule-only) templates and for a
# machine-checkable template whose library expression was not bound on this target.
_DESCRIPTIONS: dict[str, str] = {
    "vault_inflation_first_depositor": (
        "no virtual-shares / decimals-offset defence: a first depositor can "
        "donate to inflate the share price and steal later deposits; fuzz a "
        "deposit-after-donation sequence and assert no depositor loses value"),
    "share_price_monotone": (
        "the vault takes a fee-on-transfer asset: assert the share price does not "
        "decrease across a deposit/withdraw that receives fewer tokens than sent"),
    "oracle_price_bounds": (
        "a consumed price must be bounded and fresh: assert staleness, min/max, "
        "and non-zero on every oracle read"),
    "upgrade_storage_layout_stable": (
        "an upgradeable contract: assert the storage layout is append-only across "
        "the upgrade (no slot collision / gap exhaustion)"),
    "cross_chain_value_conservation": (
        "value crosses a domain boundary: assert Σ(value) is conserved across "
        "instances and no message replays (drive with the two-instance relay "
        "harness, #1977)"),
    "restaking_exchange_rate_positive":
        "the restaking exchange rate never collapses to zero",
    "yield_sy_exchange_rate_positive":
        "the standardized-yield exchange rate never collapses to zero",
    "psm_swap_fee_within_bounds": "the PSM swap fee never exceeds 100% (WAD)",
    "vaultstrategy_price_per_share_positive":
        "price per share never collapses to zero under a loss-free report",
    "vetoken_lock_conservation":
        "a re-lock / extend mints no voting power beyond the deposit",
    "router_no_leftover_native": "the router holds no native ETH at rest",
}

# ``mock``/``mocks`` did not match ``mockups/``, the directory this repo's
# reference target actually uses, so five mock contracts (DaiMockup,
# RealitioMockup, BridgeMockup, SelfDestructMockup, tokenMockup) entered the
# derivation as protocol contracts. ``mock\w*`` covers mock/mocks/mockup/mockups.
# ``Migrations.sol`` is Truffle scaffolding and is never a protocol target. (#3313)
_SKIP_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|mock\w*|scripts?)/|(?:^|/)Migrations\.sol$"
    r"|\.t\.sol$|\.s\.sol$",
    re.IGNORECASE)

_ORACLE_CHAINLINK_RE = re.compile(
    r"AggregatorV3Interface|latestRoundData|chainlink", re.IGNORECASE)
_ORACLE_GENERIC_RE = re.compile(
    r"\bIPriceOracle\b|\bIPriceFeed\b|\bgetPrice\b|\boracle\b", re.IGNORECASE)
_CROSS_CHAIN_RE = re.compile(
    r"_lzReceive|\blzReceive\b|\bOApp\b|ILayerZeroEndpoint|ccipReceive|IRouterClient|"
    r"xDomainMessageSender|IMessageRecipient|nonblockingLzReceive|\b_ccipReceive\b")
_UPGRADEABLE_RE = re.compile(
    r"UUPSUpgradeable|Initializable|_disableInitializers|ERC1967|TransparentUpgradeable|"
    r"\b__gap\b")
_VIRTUAL_SHARES_RE = re.compile(
    r"_decimalsOffset|virtualShares|DECIMALS_OFFSET|_initialConvertToShares")


def _upgradeable_from_fingerprint(fingerprint: dict) -> bool:
    model = str(fingerprint.get("upgradeModel", "")).strip().lower()
    return bool(model) and model not in ("none", "immutable", "non-upgradeable", "n/a")


def _cross_chain_from_fingerprint(fingerprint: dict) -> bool:
    category = str(fingerprint.get("category", "")).lower()
    if "cross-chain" in category or "bridge" in category or "l2" in category:
        return True
    chains = fingerprint.get("chains")
    return isinstance(chains, list) and len(chains) > 1


def extract_facts(
    sources: list[tuple[str, str]],
    fingerprint: dict | None = None,
    value_flow: dict | None = None,
) -> tuple[list[tuple[str, tuple[Const, ...]]], list[str], list[str]]:
    """Extract Datalog facts about the target from source + the p1 artefacts.

    Returns ``(facts, factSources, contracts)``. Facts are mostly source-driven
    (per-contract precise) so the tool works on a bare repo; the artefacts, when
    present, corroborate the risk features (fee-on-transfer, upgradeable,
    cross-chain). ``factSources`` records which inputs contributed — "empty ≠
    clean" provenance.
    """
    fingerprint = fingerprint or {}
    value_flow = value_flow or {}
    fee_on_transfer_repo = bool(
        (value_flow.get("tokenSurface") or {}).get("feeOnTransfer"))
    upgradeable_repo = _upgradeable_from_fingerprint(fingerprint)
    cross_chain_repo = _cross_chain_from_fingerprint(fingerprint)

    facts: list[tuple[str, tuple[Const, ...]]] = []
    contracts: list[str] = []
    sources_used = ["source"]
    if fingerprint:
        sources_used.append("fingerprint")
    if value_flow:
        sources_used.append("value-flow")

    for path, text in sources:
        if _SKIP_PATH_RE.search(path):
            continue
        # An interface or library holds no state, so it cannot carry an
        # invariant — and `_primary_contract` falls back to the first
        # declaration of *any* kind when a file has no concrete contract. On a
        # six-contract protocol that made `contracts/interfaces/IERC20Dai.sol`
        # the single derivation target: it trips `is_erc20` on its
        # balanceOf/totalSupply declarations, so it was the only file kept. The
        # one candidate derived from it then typed the whole downstream harness
        # as `IERC20Dai`, and the suite failed to compile against the protocol's
        # own accessors. Derive only from something instantiable. (#3313)
        if not _concrete_contracts(text):
            continue
        contract = _primary_contract(text, Path(path).stem)
        if not contract:
            continue
        types = {name for name, fn in _TYPE_CLASSIFIERS if fn(text)}
        # A shape classifier LABELS a contract; it must not decide whether the
        # contract is worth looking at. Using it as an admission filter meant a
        # protocol outside the ten known shapes (a rental/prediction market, say)
        # derived nothing at all, because every one of its contracts was dropped
        # here before a single structural fact was extracted. Keep the contract
        # and emit the facts that do hold; an absent shape is a missing *label*,
        # not a missing contract. (#3313)
        contracts.append(contract)
        for name in sorted(types):
            facts.append((name, (contract,)))
        for g in _GETTERS:
            if _has_getter(text, g):
                facts.append(("has_getter", (contract, g)))

        is_vaultish = bool(types & {"is_erc4626", "is_vault_strategy", "is_lending"})
        if (fee_on_transfer_repo or _has(text, "feeOnTransfer")) and is_vaultish:
            facts.append(("has_fee_on_transfer_asset", (contract,)))
        if _VIRTUAL_SHARES_RE.search(text):
            facts.append(("has_virtual_shares", (contract,)))
        if _UPGRADEABLE_RE.search(text) or (upgradeable_repo and is_vaultish):
            facts.append(("is_upgradeable", (contract,)))
        if _ORACLE_CHAINLINK_RE.search(text):
            facts.append(("uses_oracle", (contract, "chainlink")))
        elif _ORACLE_GENERIC_RE.search(text):
            facts.append(("uses_oracle", (contract, "generic")))
        if _CROSS_CHAIN_RE.search(text) or cross_chain_repo:
            facts.append(("is_cross_chain", (contract,)))

    return facts, sources_used, sorted(set(contracts))


def _expression_for(
    template_id: str, contract: str, source_by_contract: dict[str, str],
) -> tuple[str, str, bool]:
    """Bind ``(expression, description, machineCheckable)`` for a derived template.

    A machine-checkable expression comes from the vetted invariant_library (so it
    compiles); otherwise the template is a ranked descriptive fuzzing target.
    """
    text = source_by_contract.get(contract, "")
    if text:
        for inv in library_invariants(text):
            if inv.id == template_id and inv.expression.strip():
                return inv.expression, inv.description, True
    return "", _DESCRIPTIONS.get(template_id, template_id), False


# A sound-analysis seed carries no taxonomy weight — the severities in the ruleset
# are the taxonomy's, and a synthesized relation has none — so seeds rank after the
# derived templates instead of being handed an invented weight. (#3079)
_SEED_SEVERITY = 0


def _seeded_invariants(
    seeds: list[dict],
    *,
    promoted_by_predicate: dict[str, str] | None = None,
    promoted_contract: str = "",
) -> list[DerivedInvariant]:
    """Sound-analysis seeds as candidates, each citing the pass that produced it.

    A seed is the ``{"invariant", "kind", "source"}`` dict the F3 synthesizer (and
    the model-check miner) emit. Its predicate is over analysis variables, not
    Solidity, so a seed is never ``machineCheckable``: it is a ranked
    fuzzing/review target and ``invariant_suite`` keeps compiling only vetted
    expressions. Provenance travels in ``preconditions`` — rendered like a ground
    fact, ``invariant-synthesis("fees + totalAssets == 100")`` — so a seeded
    invariant can never be read as a taxonomy-derived one. (#3079)
    """
    out: list[DerivedInvariant] = []
    counts: dict[str, int] = {}
    for seed in sorted(seeds, key=lambda s: (str(s.get("kind") or ""),
                                             str(s.get("invariant") or ""))):
        predicate = str(seed.get("invariant") or "").strip()
        if not predicate:
            continue  # a seed with no predicate asserts nothing — drop it
        kind = str(seed.get("kind") or "").strip() or "invariant"
        source = str(seed.get("source") or "").strip() or "sound-analysis"
        counts[kind] = counts.get(kind, 0) + 1
        # A seed is promoted to a harness assertion ONLY when it cleared the
        # whole gate in invariant_render: representable in the interval domain,
        # every variable bound to a real zero-arg getter on the deploy target,
        # and PROVEN inductive by Houdini against the transition model. Anything
        # short of that keeps the original `machineCheckable=False` contract —
        # a mined guess must never be asserted. (#3268)
        expression = (promoted_by_predicate or {}).get(predicate, "")
        # A promoted seed MUST carry the contract it was rendered against:
        # `_augment_with_derivation` drops any candidate whose contract does not
        # match the deploy target, and a mined seed has no contract of its own,
        # so without this the assertion would be built and then silently
        # discarded before it reached the suite.
        contract = str(seed.get("contract") or "") or (
            promoted_contract if expression else "")
        out.append(DerivedInvariant(
            id=f"synthesized_{kind}_{counts[kind]}",
            contract=contract,
            family=f"synthesized-{kind}",
            severity=_SEED_SEVERITY,
            expression=expression,
            machineCheckable=bool(expression),
            description=predicate,
            preconditions=(
                [f'{source}("{predicate}")']
                + ([f'houdini-proven("{predicate}")'] if expression else [])),
        ))
    return out


def _octagon_sum_bounds(
    state_samples: list[dict] | None,
    value_flow: dict | None,
    writes_by_function: dict[str, list[str]] | None,
):
    """The octagon's sum-bound derivation over the p1 custody pack, or None (#3351).

    The sum fragment (``userShares + fees <= totalShares``) is the accounting
    shape neither the zone domain (differences) nor Karr (equalities) can hold,
    so without this the relation reached no candidate pool at all. The pack comes
    from ``value-flow.json``'s structured custody (#3323) intersected with the
    cells the samples actually carry: the octagon is O((2n)^3) and is only ever
    instantiated over the value-bearing slots, never over a whole contract.

    None means the derivation could not run — no samples, or no packed slot to
    relate — which is not the same as a run that derived nothing.
    """
    from audit_core.logic.absint.octagon import mine_sum_bounds, pack_from_custody

    if not state_samples:
        return None
    custody = value_flow.get("valueCustody") if isinstance(value_flow, dict) else None
    pack = pack_from_custody(
        custody,
        observed={name for sample in state_samples for name in sample},
    )
    if len(pack.variables) < 2:
        return None
    return mine_sum_bounds(state_samples, pack, writes_by_function or None)


def _priority_fuzz_targets(
    seeds: list[dict], changed_surface: frozenset[str] | None,
) -> list[str]:
    """Mined predicates whose variables touch the fork's changed surface (#3353).

    A relation that held across the whole upstream history, over code the fork
    then modified, is the prime suspect: "the bug lives in the diff" with a
    property attached. This is a RANKING and nothing else — the seed keeps
    ``verified: False`` and still goes through Houdini / discharge like any
    other, because mainnet history says what a bug would break, not what is
    proven.
    """
    if not changed_surface:
        return []
    out: list[str] = []
    for seed in seeds:
        predicate = str(seed.get("invariant") or "").strip()
        if not predicate or predicate in out:
            continue
        if set(re.findall(r"[A-Za-z_]\w*", predicate)) & changed_surface:
            out.append(predicate)
    return out


def _suffix(note: str) -> str:
    """*note* appended to an existing sentence, or nothing at all."""
    return f"; {note}" if note else ""


def _octagon_coverage_note(run) -> str:
    """What the octagon's pack left out, for the artifact's ``notes`` (#3351).

    The pack is a hard cap on coverage, and a cap nobody reports reads as "every
    value-bearing slot was related" when it was not. Only the *cap* is surfaced:
    a slot dropped because nothing writes it, or because no sample carries it,
    is a selection rather than a truncation, and both are already in
    ``VariablePack.notes`` for a caller that wants the whole picture.
    """
    if run is None:
        return ""
    truncated = [d for d in run.pack.dropped if "pack cap" in d]
    if not truncated:
        return ""
    return (f"octagon sum bounds cover {len(run.pack.variables)} of "
            f"{len(run.pack.variables) + len(truncated)} value-bearing slot(s); "
            f"{len(truncated)} did not fit the pack and no sum relation over "
            "them was derived")


def run_invariant_derivation(
    repo: Path,
    sources: list[tuple[str, str]],
    fingerprint: dict | None = None,
    value_flow: dict | None = None,
    ruleset_text: str | None = None,
    *,
    state_samples: list[dict] | None = None,
    ordered_samples: bool = False,
    seeds: list[dict] | None = None,
    writes_by_function: dict[str, list[str]] | None = None,
    sample_provenance: dict | None = None,
    changed_surface: frozenset[str] | None = None,
) -> InvariantDerivation:
    """Derive ranked candidate invariants + harness skeletons for a target.

    *state_samples* are reachable-state samples (one ``variable -> value`` dict per
    state) handed to the F3 relational synthesizer, whose conservation / ordering /
    bound relations fold in beside the Datalog candidates; *ordered_samples* treats
    them as a step sequence so monotonicity is mined too. *seeds* takes invariants
    another sound pass already established, in the same seed shape. Supplying
    samples is recorded in ``factSources`` even when nothing is synthesized —
    "the synthesizer ran and found nothing" must not read like it never ran. (#3079)

    *sample_provenance* is the per-supplier verdict from
    ``invariant_samples.gather_state_samples``; it lands on the artefact so a run
    with no samples says WHICH supplier had nothing and why. *changed_surface* is
    the identifier set ``fork_delta`` reports as modified: a mined predicate over
    it is listed in ``priorityFuzzTargets``, which is a ranking and never a
    promotion — the seed stays ``verified: False``. (#3353, #3354)
    """
    facts, sources_used, contracts = extract_facts(sources, fingerprint, value_flow)
    synthesized = synthesized_seeds(state_samples, ordered=ordered_samples) \
        if state_samples else []
    if state_samples:
        sources_used.append("invariant-synthesis")
    octagon_run = _octagon_sum_bounds(state_samples, value_flow, writes_by_function)
    if octagon_run is not None and "octagon" not in sources_used:
        # Recorded whenever the derivation RAN, not only when it found something:
        # "the octagon ran and derived nothing" must not read like it never ran.
        sources_used.append("octagon")
    for seed in seeds or []:
        tag = str(seed.get("source") or "").strip() or "sound-analysis"
        if tag not in sources_used:
            sources_used.append(tag)
    # `extract_facts` skips test/mock/script paths, but this map was built over
    # ALL sources — so `test/mocks/Vault.sol` shadowed `src/Vault.sol` (the later
    # entry wins) and a derived invariant's expression was bound against the
    # MOCK's getters rather than the real target's. A file whose primary contract
    # resolves to "" also created an empty-string key. First real source wins.
    # (#2312)
    source_by_contract: dict[str, str] = {}
    for path, text in sources:
        if _SKIP_PATH_RE.search(path):
            continue
        name = _primary_contract(text, Path(path).stem)
        if not name:
            continue
        source_by_contract.setdefault(name, text)

    # Promote the seeds that clear the full soundness gate (render + Houdini).
    # `writes_by_function` is REQUIRED for any promotion: Houdini refuses to run
    # without transitions, because a candidate is vacuously inductive under an
    # empty transition model. So a caller that supplies no write model gets
    # exactly the previous behaviour — every seed descriptive-only. (#3268)
    all_seeds = synthesized + (
        octagon_run.discharged_seeds() if octagon_run else []) + list(seeds or [])
    promoted_by_predicate: dict[str, str] = {}
    discharge: dict = {}
    if all_seeds and writes_by_function:
        from audit_core.phases.p5_dynamic_analysis.invariant_render import (
            discharge_and_render,
        )
        render_contract = next(
            (str(s.get("contract")) for s in all_seeds if s.get("contract")
             and str(s.get("contract")) in source_by_contract),
            next(iter(source_by_contract), ""))
        if render_contract:
            discharge = discharge_and_render(
                all_seeds,
                source_text=source_by_contract.get(render_contract, ""),
                target_contract=render_contract,
                writes_by_function=writes_by_function,
                state_samples=state_samples or [],
            )
            promoted_by_predicate = {
                p["predicate"]: p["expression"] for p in discharge["promoted"]}
            if promoted_by_predicate and "houdini" not in sources_used:
                sources_used.append("houdini")
    seeded = _seeded_invariants(
        all_seeds, promoted_by_predicate=promoted_by_predicate,
        promoted_contract=render_contract if promoted_by_predicate else "")
    priority = _priority_fuzz_targets(all_seeds, changed_surface)
    provenance = dict(sample_provenance or {})

    if not facts:
        if not seeded:
            return InvariantDerivation(
                status="no-target", rulesetVersion=RULESET_VERSION,
                factSources=sources_used, contractsAnalyzed=contracts,
                sampleProvenance=provenance,
                notes="no protocol-typed contracts found to derive invariants for")
        # The rules found no protocol-typed contract, but a sound pass handed over
        # invariants — dropping them would discard an established result because the
        # *syntactic* classifier came up empty. Emit them, and say in the notes that
        # nothing here is taxonomy-derived. (#3079)
        # `descriptiveCount=len(seeded)` was hardcoded, which pre-dated seeds
        # ever being promotable. A Houdini-proven seed IS machine-checkable, and
        # counting it as descriptive here would under-report the only assertions
        # a non-protocol-typed target has. (#3268)
        seeded_checkable = sum(1 for i in seeded if i.machineCheckable)
        return InvariantDerivation(
            status="run", rulesetVersion=RULESET_VERSION,
            factSources=sources_used, contractsAnalyzed=contracts,
            candidateInvariants=seeded,
            machineCheckableCount=seeded_checkable,
            descriptiveCount=len(seeded) - seeded_checkable,
            sampleProvenance=provenance,
            priorityFuzzTargets=priority,
            notes=("no protocol-typed contracts found; the candidates are "
                   "sound-analysis seeds, not taxonomy-derived"
                   + (f" ({seeded_checkable} discharged by Houdini and promoted "
                      "to harness assertions)" if seeded_checkable else "")
                   # The pack cap belongs on BOTH return paths. A target with no
                   # protocol-typed contract is exactly the one whose only
                   # coverage statement is this note. (#3351)
                   + _suffix(_octagon_coverage_note(octagon_run))))

    engine = Datalog().add_rules(ruleset_text or load_ruleset(RULESET))
    for pred, args in facts:
        engine.add_fact(pred, args)
    model = engine.run(provenance=True)

    invariants: list[DerivedInvariant] = []
    for c, tid, family, sev in model.query("candidate_invariant"):
        contract = str(c)
        template_id = str(tid)
        expr, desc, checkable = _expression_for(template_id, contract, source_by_contract)
        proof = model.why("candidate_invariant", (c, tid, family, sev))
        invariants.append(DerivedInvariant(
            id=template_id, contract=contract, family=str(family),
            severity=int(sev) if isinstance(sev, int) else 0,
            expression=expr, machineCheckable=checkable, description=desc,
            preconditions=leaf_facts(proof),
        ))
    # Rank: highest severity first, then family, contract, id — deterministic.
    # The sound-analysis seeds rank in the same order (severity 0 → after the
    # taxonomy templates), so one ranked queue covers both origins. (#3079)
    invariants.extend(seeded)
    invariants.sort(key=lambda i: (-i.severity, i.family, i.contract, i.id))

    harnesses = [
        DerivedHarness(
            contract=str(c), skeleton=str(sk), engine=str(eng),
            rationale=_harness_rationale(str(sk)))
        for c, sk, eng in model.query("candidate_harness")
    ]
    harnesses.sort(key=lambda h: (h.contract, h.skeleton))

    checkable_n = sum(1 for i in invariants if i.machineCheckable)
    return InvariantDerivation(
        status="run",
        rulesetVersion=RULESET_VERSION,
        factSources=sources_used,
        factsExtracted=len(facts),
        contractsAnalyzed=contracts,
        candidateInvariants=invariants,
        candidateHarnesses=harnesses,
        machineCheckableCount=checkable_n,
        descriptiveCount=len(invariants) - checkable_n,
        sampleProvenance=provenance,
        priorityFuzzTargets=priority,
        notes=_octagon_coverage_note(octagon_run),
    )


def _harness_rationale(skeleton: str) -> str:
    return {
        "invariant-fuzz": "Foundry stateful invariant baseline over the derived invariants",
        "echidna": "Echidna/Medusa property fuzzing for the accounting invariants",
        "two-instance-relay": (
            "two-instance adversarial relay harness for the cross-chain conservation "
            "invariants (#1977)"),
    }.get(skeleton, "")


def derived_invariants_for_target(
    derivation: dict, target_contract: str,
) -> list[tuple[str, str, str]]:
    """Machine-checkable ``(id, expression, description)`` for one target contract.

    Consumed by ``consolidate_invariants`` to fold the derived assertions into the runnable
    suite. Only machine-checkable candidates for *target_contract* are returned, so
    a per-contract ``target.`` expression is never emitted against the wrong deploy.
    """
    out: list[tuple[str, str, str]] = []
    for inv in derivation.get("candidateInvariants") or []:
        if (inv.get("machineCheckable") and inv.get("contract") == target_contract
                and (inv.get("expression") or "").strip()):
            out.append((inv["id"], inv["expression"], inv.get("description", "")))
    return out
