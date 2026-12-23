"""Phase 5 — Taxonomy → invariant/harness derivation engine (#1986).

The bug taxonomy (openwiki/pipeline/detectors.md) is implicitly relational: *bug family →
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
    _custodies_tokens,
    _has,
    _has_getter,
    _is_amm,
    _is_erc20,
    _is_erc4626,
    _is_lending,
    _is_psm,
    _is_restaking,
    _is_router,
    _is_tokenised_basket,
    _is_vault_strategy,
    _is_vetoken,
    _is_yield_tokenization,
    inherited_members,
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
    ("is_tokenised_basket", _is_tokenised_basket),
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
    "basket_index_ratio_positive": (
        "the backing ratio that denominates every mint and burn never collapses "
        "to zero"),
    "basket_backing_solvency": (
        "a tokenised basket: each custodied leg must cover the claim its weight "
        "implies against totalSupply, so no holder can redeem more than the "
        "basket holds; fuzz mint / burn / rebalance sequences and assert every "
        "leg's balance still backs the outstanding supply"),
}

# p1 protocol categories that mean "this target holds value on behalf of its
# depositors". `incentive_sim` types a target straight off this field, which is
# how it read the same source as `vault` while the derivation, asking only the
# source classifiers, found no shape at all. (#3431)
_VAULT_CATEGORY_RE = re.compile(
    r"vault|index[\s-]?fund|basket|\betf\b|fund|yield|staking|share", re.IGNORECASE)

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


def _vault_category_from_fingerprint(fingerprint: dict) -> bool:
    """True when p1 typed the repo as something that custodies for depositors."""
    category = str(fingerprint.get("category", ""))
    return bool(category.strip()) and bool(_VAULT_CATEGORY_RE.search(category))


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
    vault_category_repo = _vault_category_from_fingerprint(fingerprint)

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
        # Reconcile with the p1 category the way `incentive_sim` reads it: when
        # p1 typed the repo as custodial and this contract has the two hard
        # structural halves (it is a share token and it holds a set of other
        # tokens), the only thing `_is_tokenised_basket` was missing is a ratio
        # getter whose NAME we happen to recognise. A protocol-specific name is a
        # gap in the vocabulary, not evidence the contract is not vault-shaped.
        # (#3431)
        if (vault_category_repo and "is_tokenised_basket" not in types
                and _is_erc20(text) and _custodies_tokens(text)):
            types.add("is_tokenised_basket")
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
        # A getter the contract INHERITS is callable on the target and so is a
        # real precondition, but `_has_getter` is scoped to the contract's own
        # body. `contract Basket is ERC20Upgradeable` therefore emitted no
        # has_getter fact at all, and every getter-gated rule in the ruleset
        # (`erc20_balance_within_supply` among them) stayed unfired. The
        # per-member base table answers this without vouching for a getter the
        # bases do not declare. (#3431)
        inherited = inherited_members(text)
        for g in _GETTERS:
            if _has_getter(text, g) or g in inherited:
                facts.append(("has_getter", (contract, g)))

        is_vaultish = bool(types & {
            "is_erc4626", "is_vault_strategy", "is_lending", "is_tokenised_basket"})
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
    sources: list[tuple[str, str]] | None = None,
):
    """The octagon's sum-bound derivation over the p1 custody pack, or None (#3351).

    The sum fragment (``userShares + fees <= totalShares``) is the accounting
    shape neither the zone domain (differences) nor Karr (equalities) can hold,
    so without this the relation reached no candidate pool at all. The pack comes
    from ``value-flow.json``'s structured custody (#3323) intersected with the
    cells the samples actually carry: the octagon is O((2n)^3) and is only ever
    instantiated over the value-bearing slots, never over a whole contract.

    When custody cannot fill a pack — no ``value-flow.json``, or only one ledger
    the samples actually carry — the derivation used to stop there, because
    custody was the only pack supplier there was. A **backward slice** (#3360) is
    the better one: it walks the def-use relation backwards from a ledger and
    returns the storage cells that *influence* it, ordered by distance, which is
    what a pack was always supposed to be. It is a scoping heuristic, so a short
    cone costs derived candidates and nothing else.

    None means the derivation could not run — no samples, or no packed slot to
    relate — which is not the same as a run that derived nothing.
    """
    from audit_core.logic.absint.octagon import mine_sum_bounds, pack_from_custody

    if not state_samples:
        return None
    observed = {name for sample in state_samples for name in sample}
    custody = value_flow.get("valueCustody") if isinstance(value_flow, dict) else None
    pack = pack_from_custody(custody, observed=observed)
    if len(pack.variables) < 2 and sources:
        pack = _sliced_pack(pack, sources, observed) or pack
    if len(pack.variables) < 2:
        return None
    return mine_sum_bounds(state_samples, pack, writes_by_function or None)


#: Slice seeds one derivation will try before giving up. A slice is cheap next to
#: an octagon closure but it is not free, and a target with fifty logged cells
#: must not turn into fifty def-use walks.
_MAX_SLICE_SEEDS = 5


def _sliced_pack(pack, sources: list[tuple[str, str]], observed: set[str]):
    """A pack from the dependency cone of a seed cell, or None (#3360).

    Seeds are tried in confidence order: the ledgers custody did name (packed
    first, then the ones the observed samples dropped), then the observed cells
    themselves so a target with no ``value-flow.json`` at all still gets a pack.
    The first cone that yields two storage cells wins, because two is the minimum
    a sum bound can relate; a shorter one is no better than what custody gave and
    is discarded rather than substituted.
    """
    from audit_core.logic.absint.octagon import MAX_PACK_VARIABLES, pack_from_slice
    from audit_core.phases.p3_automated_triage.backward_slice import slice_sources

    seeds = [name for name in (*pack.variables,
                               *(d.split(" (")[0] for d in pack.dropped),
                               *sorted(observed)) if name]
    for seed in list(dict.fromkeys(seeds))[:_MAX_SLICE_SEEDS]:
        cone = slice_sources(sources, seed)
        if cone.status != "run":
            continue
        sliced = pack_from_slice(cone.to_dict(), observed=observed,
                                 limit=MAX_PACK_VARIABLES)
        if len(sliced.variables) >= 2:
            return sliced
    return None


def _closed_fragment(transitions, sources: list[tuple[str, str]] | None):
    """Each transition tagged with what opens its transition relation (#3357).

    ICE is only honest over the **closed fragment**: reentrancy means a function
    that calls out has no transition relation an effect list can describe, so an
    invariant learned over its abstraction is an invariant of the abstraction.
    ``transitions_from_writes`` builds a havoc per function and says nothing about
    external calls, so handing that straight to ICE would let a call-abstracted
    function pass as closed and a strengthening come back "verified" on a model
    that never modelled the call.

    A function with no parsed body is out-of-fragment too. Its relation is not
    modelled at all, and "we could not read it" must not read as "it does
    nothing" — which is what an untagged havoc would have meant.
    """
    from dataclasses import replace as _replace

    from audit_core.phases.p3_automated_triage.taint import TaintEngine, external_calls

    engine = TaintEngine(list(sources or []))
    out = []
    for transition in transitions:
        fn = engine.function(transition.name)
        if fn is None:
            opens: tuple[str, ...] = ("no parsed body, so nothing models it",)
        else:
            # `taint.external_calls` and not the raw regex: a `using for` library
            # helper (`amount.toUint128()`) matches the call shape and hands
            # control to nobody, so re-running the regex here would shrink the
            # closed fragment on a contract that never calls out.
            opens = external_calls(fn.body)[:3]
        out.append(_replace(transition, external_calls=opens))
    return out


def _ice_strengthening(
    seeds: list[dict],
    state_samples: list[dict] | None,
    writes_by_function: dict[str, list[str]] | None,
    sources: list[tuple[str, str]] | None,
    *,
    ordered: bool = False,
):
    """The inductive strengthening ICE learned for the pool, or None (#3357).

    Houdini can only return the strongest inductive *subset* of what it is given;
    the property an auditor cares about usually needs a conjunct nothing in the
    pool proposed, and it therefore sat in ``unknown`` however good the filter
    got. This is the generator half. It needs three things the pipeline already
    has — observed states (positives and, through the transition model,
    implication pairs), a write model, and the sources that say which functions
    are in the closed fragment — and it returns nothing when any is missing,
    because a loop with no grounded positive state learns the sample set rather
    than the protocol.
    """
    from audit_core.logic.absint.ice import examples_from_pipeline, strengthen_unknown
    from audit_core.phases.p5_dynamic_analysis.invariant_render import (
        transitions_from_writes,
    )

    if not seeds or not state_samples or not writes_by_function:
        return None
    transitions = _closed_fragment(
        transitions_from_writes(writes_by_function), sources)
    examples = examples_from_pipeline(
        state_samples=state_samples, ordered=ordered, transitions=transitions)
    return strengthen_unknown(seeds, transitions, examples)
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


def _no_target_note(contracts: list[str]) -> str:
    """Say WHY nothing was derived, distinguishing the two causes. (#3431)"""
    if not contracts:
        return ("no instantiable contract to derive invariants for: every source "
                "was filtered as a test/mock/script path, or held only "
                "interfaces, libraries and abstract contracts")
    named = ", ".join(contracts[:8]) + ("..." if len(contracts) > 8 else "")
    return (f"{len(contracts)} contracts were read ({named}) and none matched a "
            "known protocol shape or exposed a getter any rule keys on, so no "
            "candidate invariant was derived. This is a gap in the shape "
            "vocabulary, not a clean target: hand-author the accounting and "
            "lifecycle properties for this protocol in Phase 2")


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
    output_dir: Path | None = None,
) -> InvariantDerivation:
    """Derive ranked candidate invariants, then order them for fuzzing.

    :func:`_derive` is the derivation. With the typed-decision model on, the
    ranked list is re-ordered by a per-target fuzz-priority Score
    (:func:`order_by_fuzz_priority`); *output_dir* is only read for that.
    """
    result = _derive(
        repo, sources, fingerprint, value_flow, ruleset_text,
        state_samples=state_samples, ordered_samples=ordered_samples,
        seeds=seeds, writes_by_function=writes_by_function,
        sample_provenance=sample_provenance, changed_surface=changed_surface)
    return order_by_fuzz_priority(result, sources, output_dir=output_dir)


_FUZZ_PRIORITY_LEVELS = (
    "skip: the target cannot plausibly violate this",
    "low: a violation is possible but unlikely here",
    "medium: worth fuzzing after the high-priority set",
    "high: this target's code makes a violation plausible",
    "first: the target's code looks likely to violate it",
)

_FUZZ_PRIORITY = (
    "Given this target contract's code, how high should this derived "
    "invariant be in the fuzzing queue: how plausible is it that THIS "
    "implementation violates it?")


def order_by_fuzz_priority(
    result: InvariantDerivation,
    sources: list[tuple[str, str]],
    *,
    output_dir: Path | None,
) -> InvariantDerivation:
    """Re-order ``candidateInvariants`` by a per-target Score. In place. (#3734)

    The Datalog template's severity orders the list today, and the code says
    what that number is: "a RANKING and nothing else" (#3353), a property of
    the template rather than of this target. One Score per derived invariant,
    with the property, its family and the target contract's skeleton in state,
    replaces it as the primary sort key; family, contract and id stay as the
    deterministic tie-breaks, and the template severity sits beside the answer
    as ``heuristicValue``. The SET of invariants is never changed. Off: no-op.
    """
    from audit_core import jev
    from audit_core.jev import Score
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    invs = result.candidateInvariants
    if not jev.enabled() or not invs:
        return result
    real = [(p, t) for p, t in sources if not _SKIP_PATH_RE.search(p)]
    skeletons = {c: jev_p5.contract_skeleton(real, c) for c in {i.contract for i in invs}}
    q = {"fuzzPriority": Score(_FUZZ_PRIORITY, _FUZZ_PRIORITY_LEVELS)}
    results = jev_p5.ask_rows(
        [({"invariant": i.description, "expression": i.expression, "family": i.family,
           "contract": i.contract, "preconditions": list(i.preconditions),
           "contract_context": skeletons.get(i.contract, "")},
          q, f"p5_dynamic_analysis/invariant-derivation.json#candidateInvariants[{i.id}]")
         for i in invs],
        output_dir=output_dir)
    scores: dict[int, float] = {}
    for k, (inv, res) in enumerate(zip(invs, results, strict=True)):
        a = res.get("fuzzPriority") if res else None
        if a is None:
            continue
        scores[k] = float(a.value)
        inv.jev = {**inv.jev, "fuzzPriority": a.record(heuristicValue=inv.severity)}
    if scores:
        order = sorted(range(len(invs)), key=lambda k: (
            -scores.get(k, -1.0), invs[k].family, invs[k].contract, invs[k].id, k))
        result.candidateInvariants = [invs[k] for k in order]
    return result


def _derive(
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
    # The miner's derived terms (`sum(<ledger>)`, `count(<ledger>)`) are steered
    # by the same p1 custody block the octagon's pack is (#3323), so the two
    # agree on what "the ledger total" is instead of each picking its own slots.
    # Without it the miner falls back to aggregating every collection cell,
    # which is bounded but untargeted. (#3384)
    custody = value_flow.get("valueCustody") if isinstance(value_flow, dict) else None
    synthesized = synthesized_seeds(
        state_samples, ordered=ordered_samples, custody=custody) \
        if state_samples else []
    if state_samples:
        sources_used.append("invariant-synthesis")
    octagon_run = _octagon_sum_bounds(
        state_samples, value_flow, writes_by_function, sources)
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
    # ICE (#3357) runs BEFORE the gate, not after it: its whole output is a
    # strengthening for a property the gate would otherwise leave unknown, so it
    # has to be in the pool the gate reads rather than a report about it.
    ice_run = _ice_strengthening(
        all_seeds, state_samples, writes_by_function, sources,
        ordered=ordered_samples)
    if ice_run is not None:
        all_seeds = all_seeds + ice_run.seeds()
        if "ice" not in sources_used:
            # Recorded whenever the pass RAN. "ICE ran and converged on nothing"
            # must not read like it never ran, which is the same rule the octagon
            # and the synthesizer follow.
            sources_used.append("ice")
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
            # "no protocol-typed contracts found" read the same whether the pass
            # saw no contract at all or read several and recognised nothing in
            # them. Those need different follow-ups: the first is a scoping or
            # path-filter problem, the second is a gap in the shape vocabulary,
            # and only the second is worth hand-authoring properties over. Name
            # which one happened, and name the contracts. (#3431)
            return InvariantDerivation(
                status="no-target", rulesetVersion=RULESET_VERSION,
                factSources=sources_used, contractsAnalyzed=contracts,
                sampleProvenance=provenance,
                notes=_no_target_note(contracts))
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
