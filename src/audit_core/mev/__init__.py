"""Domain I v3.0 Long-Tail MEV Search, Target Selection & Alpha Compiler package.

Implements ``MEV-104`` (:mod:`fork_corpus`), ``MEV-105`` (:mod:`archetypes` +
``pack-longtail-mev-v1.dl``), ``MEV-109`` (:mod:`alpha_compiler`), and the
5-stage ``/target-select`` + ``/mev-sim`` Rust runner bridge (:mod:`funnel`).
"""

from audit_core.mev.alpha_compiler import (
    ALPHA_SPEC_SCHEMA,
    AlphaSafetyViolation,
    UntrustedSourceScreening,
    compile_alpha_spec,
    screen_untrusted_target_source,
    verify_alpha_spec_safety,
)
from audit_core.mev.archetypes import (
    ARCHETYPE_TITLES,
    RULES_PATH,
    ArchetypeEvaluationResult,
    ArchetypeMatch,
    GuardChainRejection,
    evaluate_longtail_archetypes,
    load_souffle_rules_raw,
)
from audit_core.mev.fork_corpus import (
    CANONICAL_DEFI_CORPUS,
    ForkDeltaScore,
    ReferenceProtocolEntry,
    compute_asymmetry_score,
    list_canonical_corpus_families,
    load_forkbase_manifests,
    score_fork_delta,
)
from audit_core.mev.funnel import (
    CUSTODY_BLOCKED_AUDIT_SCOPE,
    DEFAULT_WEIGHTS,
    TARGETS_RANKED_SCHEMA,
    AirgapBloomFilter,
    FunnelRunResult,
    TargetCandidateSpec,
    ZeroContentMevSpan,
    compute_competition_density,
    compute_target_priority_score,
    find_mev_runner_binary,
    run_mev_sim,
    run_target_select_funnel,
)

__all__ = [
    "ALPHA_SPEC_SCHEMA",
    "ARCHETYPE_TITLES",
    "AirgapBloomFilter",
    "AlphaSafetyViolation",
    "ArchetypeEvaluationResult",
    "ArchetypeMatch",
    "CANONICAL_DEFI_CORPUS",
    "CUSTODY_BLOCKED_AUDIT_SCOPE",
    "DEFAULT_WEIGHTS",
    "ForkDeltaScore",
    "FunnelRunResult",
    "GuardChainRejection",
    "RULES_PATH",
    "ReferenceProtocolEntry",
    "TARGETS_RANKED_SCHEMA",
    "TargetCandidateSpec",
    "UntrustedSourceScreening",
    "ZeroContentMevSpan",
    "compile_alpha_spec",
    "compute_asymmetry_score",
    "compute_competition_density",
    "compute_target_priority_score",
    "evaluate_longtail_archetypes",
    "find_mev_runner_binary",
    "list_canonical_corpus_families",
    "load_forkbase_manifests",
    "load_souffle_rules_raw",
    "run_mev_sim",
    "run_target_select_funnel",
    "score_fork_delta",
    "screen_untrusted_target_source",
    "verify_alpha_spec_safety",
]
