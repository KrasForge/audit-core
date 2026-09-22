"""Single source of truth for the upstream inputs each phase consumes.

The same audit historically produced *different* results depending on the
entrypoint, because ``cli.py`` and ``mcp_server.py`` assembled every phase's
inputs independently and drifted apart (#1259 p4 Soroban path lost via CLI,
#1260 p9A PoC re-exec skipped via MCP, #1261 p2 state-machine hypotheses
MCP-only, #1280 corpus / custom-rules). That is a whole class of
correctness-by-entrypoint bugs.

This module declares, in one place, exactly which upstream artifacts each
phase needs. Both entrypoints resolve their inputs through :func:`load_phase_artifacts`
so neither can silently omit an input, and ``tests/test_phase_inputs.py``
asserts the CLI handler and the MCP tool for every declared phase reference the
same artifact set — the parity test that keeps the two from diverging again.

Adding a new upstream input to a phase is therefore a single edit here; the
parity test then forces the same wiring into both entrypoints.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

# The eleven audit-pipeline phase directories, in order. An artifact may only
# be sourced from one of these (validated by the parity test).
PHASE_DIRS: tuple[str, ...] = (
    "p0_scoping",
    "p1_fingerprinting",
    "p2_threat_modeling",
    "p3_automated_triage",
    "p4_manual_review",
    "p5_dynamic_analysis",
    "p6_exploit_development",
    "p7_severity_triage",
    "p8_reporting",
    "p9_remediation",
    "p10_monitoring",
)


def audit_root(output_dir: Path) -> Path:
    """The audit-output **root**, given either the root or a phase directory.

    Phase 5 split the convention: ``gas_dos``, ``fork_testing``,
    ``mutation_testing``, ``incentive_simulation`` and ``formal_verify`` receive
    the root and append ``p5_dynamic_analysis/`` themselves, while ``test_prep``,
    ``test_workspace`` and ``test_results`` are handed the p5 directory and treat
    it as their base. A caller following the wrong one wrote to
    ``…/p5_dynamic_analysis/p5_dynamic_analysis/…`` or resolved a sibling phase
    from the wrong parent — and the write was then silently skipped by an
    ``if …parent.is_dir()`` guard, so the feedback never landed and no error
    surfaced. Normalising here makes either convention resolve to the same
    place. (#2290)
    """
    return output_dir.parent if output_dir.name in PHASE_DIRS else output_dir


def phase_output_dir(output_dir: Path, phase: str) -> Path:
    """``<audit-output root>/<phase>``, accepting either convention. (#2290)"""
    return audit_root(output_dir) / phase


# ── Gate modes ──────────────────────────────────────────────────────────────
#
# Declaring a phase's inputs stopped short of declaring what to do when one is
# *absent*. ``load_phase_artifacts`` handed the reader a non-existent path, got
# ``{}`` back, and the phase ran on nothing — so a phase-N+1 producer would
# happily consume a phase N that had never finished. Observed on a real run:
# ``review_workspace`` recorded ``upstream artifact absent: phase3_synthesis``
# in its own notes and carried on, and ``review_planning`` ingested a
# wrong-repo ``environment.json`` so 21 of 76 review-queue entries pointed at
# dependency code that was not in scope. Both were silent. (#3301)
#
# Two modes, because the phases genuinely differ:
#
# GATE_REFUSE  — the consumer turns findings into numbers or prose a human will
#                act on (severity, report, bug reports, the *-apply steps).
#                A wrong number is worse than no number, so an unmet required
#                input is a hard error naming the command that produces it.
# GATE_DEGRADE — the consumer builds a *map* (review prep, surface sweep,
#                threat lanes). A partial map is still useful, so it runs, but
#                stamps ``incomplete`` into its own artifact and any consumer
#                that reads it inherits the stamp. ``validate`` fails on a
#                surviving stamp, so a degraded run can never be reported as
#                clean.
# GATE_NONE  — the spec exists to declare the data flow (#3307) and nothing
#              else: the producer has NO upstream input at all, so there is
#              nothing that could be missing and nothing for a stamp to name.
#              `rule_equivalence` is the case — it checks audit-core's own
#              Datalog engine against its packaged rulesets, a question about the
#              toolchain, not the target. It exists so a genuinely input-less
#              producer is not forced onto GATE_DEGRADE, where its stamp could
#              never fire and the spec would look gated without being so.
#
#              This is NOT the mode for "the input lives in one of two places" —
#              that was `differential_harness`, and it is now a proper
#              GATE_DEGRADE gated on an `Artifact.group` one-of set (#3400). A
#              spec with a one-of group DOES have a load-bearing requirement and
#              stamps correctly when every alternative is absent.
GATE_REFUSE = "refuse"
GATE_DEGRADE = "degrade"
GATE_NONE = "none"
GATE_MODES: frozenset[str] = frozenset({GATE_REFUSE, GATE_DEGRADE, GATE_NONE})

# Key under which a producer records that it ran on an incomplete upstream.
INCOMPLETE_KEY = "incomplete"


@dataclass(frozen=True)
class Artifact:
    """One upstream artifact a phase consumes.

    ``param`` is the keyword argument the phase's ``run_*`` function receives,
    ``phase_dir`` is the upstream phase directory it is written to, and
    ``filename`` is the JSON artifact's file name within that directory.

    ``required`` marks the input as load-bearing: absent, it trips the owning
    spec's gate. Inputs default to optional so declaring one costs nothing and
    existing specs keep their current behaviour until reviewed.

    ``produced_by`` is the ``audit-core`` subcommand that writes the artifact.
    It exists so an unmet precondition can tell the operator what to run rather
    than only what is missing — the difference between the ``bug_reports``
    diagnostic that named ``prepare_report_writeups`` (actionable) and
    ``review_workspace``'s bare ``upstream artifact absent`` (not).

    ``group`` marks an input as one **alternative** in a required one-of set:
    every input sharing a non-empty ``group`` string satisfies the same
    requirement, and the group trips the gate only when *all* of its members are
    absent. This is the case ``required`` alone could not express — a value that
    lives in two places, either of which will do. ``differential_harness`` reads
    the token-compatibility matrix from a dedicated ``token-compatibility.json``
    OR the copy embedded in ``composability.json``; marking one ``required``
    would stamp a correctly-routed run that used the other as incomplete, and
    marking neither leaves a ``GATE_DEGRADE`` spec whose stamp can never fire.
    A member's own ``required`` flag is ignored — the group is the requirement.
    (#3400)
    """

    param: str
    phase_dir: str
    filename: str
    required: bool = False
    produced_by: str = ""
    group: str = ""


@dataclass(frozen=True)
class PhaseInputSpec:
    """The declarative input contract for a single phase entrypoint."""

    key: str
    output_phase: str
    output_file: str
    cli_handler: str
    mcp_tool: str
    artifacts: tuple[Artifact, ...]
    scalar_args: tuple[str, ...] = field(default_factory=tuple)
    gate: str = GATE_DEGRADE

    def params(self) -> tuple[str, ...]:
        """The ordered set of artifact keyword arguments this phase receives."""
        return tuple(a.param for a in self.artifacts)

    def filenames(self) -> tuple[str, ...]:
        """The upstream artifact file names this phase consumes."""
        return tuple(a.filename for a in self.artifacts)

    def required_artifacts(self) -> tuple[Artifact, ...]:
        """Every input that participates in a gate constraint.

        A single ``required`` input, or a member of a required one-of ``group``.
        Non-empty means the gate can actually fire, which is what
        ``test_degrade_stamp`` asserts for every ``GATE_DEGRADE`` spec, and every
        member here names its producer for the actionable-error tests. The
        checker treats singles and groups differently — see
        :meth:`required_singles` and :meth:`required_groups`.
        """
        return tuple(a for a in self.artifacts if a.required or a.group)

    def required_singles(self) -> tuple[Artifact, ...]:
        """Inputs each individually required — absent, each one trips the gate."""
        return tuple(a for a in self.artifacts if a.required and not a.group)

    def required_groups(self) -> dict[str, tuple[Artifact, ...]]:
        """One-of groups: ``{group name: members}``, each satisfied by any member.

        A group trips the gate only when every member is absent or itself
        incomplete. (#3400)
        """
        groups: dict[str, list[Artifact]] = {}
        for a in self.artifacts:
            if a.group:
                groups.setdefault(a.group, []).append(a)
        return {name: tuple(members) for name, members in groups.items()}


# ── The spec ────────────────────────────────────────────────────────────────
#
# Each entry names the CLI handler and MCP tool that implement the phase so the
# parity test can hold them to the same artifact set. Keep the artifact list in
# sync with the phase's ``run_*`` signature; the parity test enforces that both
# entrypoints reference every filename declared here. A new phase is a plain
# ``PhaseInputSpec(...)`` entry in this dict — there is no registration step to
# route it through; an unused identity helper ``_spec(spec) -> spec``, left over
# from a decorator design that was never adopted, used to imply otherwise. (#3218)

PHASE_INPUTS: dict[str, PhaseInputSpec] = {
    # ── #3307: consumers declared as each wiring issue lands ──────────────
    #
    # Of 25 terminal artifacts exactly ONE was read by another producer. The
    # rest were written, exposed as `audit://`, and depended on by nothing —
    # which is why a producer could go vacuous for months with nothing noticing.
    # The declaration is the fix: once an artifact has a declared consumer the
    # existing gate guarantees the consumer cannot silently run without it.

    # Phase 4.17 — the lane briefing is the hub for five previously-unconsumed
    # producers (#3316-#3319, #3324). GATE_DEGRADE: a briefing built from fewer
    # inputs is thinner but still usable, and the artifact names every source
    # that contributed nothing.
    "lane_briefing": PhaseInputSpec(
        key="lane_briefing",
        output_phase="p4_manual_review",
        output_file="lane-briefing.json",
        cli_handler="_cmd_lane_briefing",
        mcp_tool="lane_briefing",
        # Every input is required. Each is written unconditionally by its
        # producer — a tool with nothing to say still writes an artifact saying
        # so — therefore an *absent* input means the producer never ran, which
        # is a real gap in the upstream phase and not a target that happens to
        # have no such surface. That distinction is the whole point of the
        # stamp: absences must read as UNKNOWN, not as clean.
        artifacts=(
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     required=True, produced_by="surface-scan"),
            Artifact("actors", "p1_fingerprinting", "actors.json",
                     required=True, produced_by="control-plane-scan"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     required=True, produced_by="value-flow-scan"),
            Artifact("recon", "p1_fingerprinting", "recon.json",
                     required=True, produced_by="doc-recon"),
            # p3, not p1. `known_exploit_matcher` lives under
            # `p3_automated_triage/`, its docstring says it produces this, both
            # entrypoints write it there and `phase_surface` tags the tool p3 --
            # every signal agreed except the three places that READ it, which
            # agreed with each other and were all wrong. So `lane_briefing`
            # recorded it `missingUpstream` on every run and shipped
            # `priorArtAppendix: []`, which reads as "no historical exploit
            # resembles this protocol" rather than "the file was looked for in
            # the wrong directory". Nothing has ever written the p1 path, so
            # there is no back-compat read to keep. (#3483)
            Artifact("known_exploits", "p3_automated_triage",
                     "known-exploit-matches.json",
                     required=True, produced_by="known-exploits"),
            Artifact("policies", "p2_threat_modeling", "expected-policies.json",
                     required=True, produced_by="expected-policies"),
            Artifact("adversary", "p2_threat_modeling", "adversary-hypotheses.json",
                     required=True, produced_by="adversary-hypotheses"),
            Artifact("taint", "p3_automated_triage", "taint.json",
                     required=True, produced_by="taint-scan"),
            Artifact("surface_sweep", "p4_manual_review", "surface-sweep.json",
                     required=True, produced_by="surface-sweep"),
            Artifact("async_composition", "p4_manual_review",
                     "async-composition.json", required=True,
                     produced_by="async-composition"),
            # The two p2 optimizers are the exception to the paragraph above:
            # they are NEW producers (#3377/#3378), so requiring them would stamp
            # every run that predates them incomplete, and `validate` errors on a
            # surviving stamp. Their absence really is "this tool did not exist
            # when the run was made", which is not the gap the stamp exists to
            # report. Optional until an audit is expected to run them.
            Artifact("privilege", "p2_threat_modeling",
                     "privilege-minimization.json",
                     produced_by="privilege-minimization"),
            Artifact("allocation", "p2_threat_modeling", "review-allocation.json",
                     produced_by="review-allocation"),
            # The surface map p1 builds *for* the reentrancy-composition lane.
            # It was surfaced as an `audit://` resource and routed to nothing,
            # so whether the lane that owns the hazard ever saw it rested on the
            # agent choosing to pull the resource. (#3391)
            Artifact("read_only_reentrancy", "p1_fingerprinting",
                     "read-only-reentrancy.json", required=True,
                     produced_by="read-only-reentrancy"),
            # #3368: four lifecycle / composition artifacts that were surfaced
            # in the `audit://` resource map and routed nowhere, so whether the
            # reviewing lane saw them depended on the agent pulling the
            # resource. Declaring them makes the hand-off a contract.
            #
            # The first three are NOT required, and that is the same rule the
            # block above states rather than an exception to it: they are the
            # *conditional* cross-chain / state-machine lanes (docs/artifacts.md
            # groups them under that heading), so an absent one legitimately
            # means "this target has no messaging surface" and not "the producer
            # never ran". Marking them required would stamp every non-bridge
            # audit's briefing `incomplete` and fail `validate` on a run that was
            # in fact complete, which is the inverse of the error the stamp
            # exists to catch.
            Artifact("message_lifecycle", "p2_threat_modeling",
                     "message-lifecycle.json",
                     produced_by="message-lifecycle"),
            Artifact("oapp_misuse", "p2_threat_modeling",
                     "oapp-integration-misuse.json",
                     produced_by="oapp-integration-misuse"),
            Artifact("config_interactions", "p2_threat_modeling",
                     "config-interactions.json",
                     produced_by="config-interactions"),
            # Unconditional, so absence really does mean the producer did not
            # run: this lane writes "no lifecycle states found" rather than
            # nothing.
            Artifact("lifecycle_review", "p4_manual_review",
                     "lifecycle-review.json", required=True,
                     produced_by="lifecycle-review"),
            # #3370: every entry in it IS a candidate finding (a missing
            # mechanism), and it reached a reviewer only by resource pull. Also
            # unconditional: it writes a status of run / degraded / undecided.
            Artifact("value_flow_completeness", "p1_fingerprinting",
                     "value-flow-completeness.json", required=True,
                     produced_by="value-flow-completeness"),
            # #3307: three more producers that were surfaced as `audit://`
            # resources and routed to no lane. Optional, and for the same reason
            # the cross-chain lifecycle set above is: each is conditional on a
            # surface the target may not have (a cross-chain VM pair, a ZK
            # verifier) or is a newer producer (monotonicity), so an absent one
            # legitimately means "no such surface / this tool post-dates the run",
            # not "the producer never ran". They route to cross-chain,
            # business-logic and accounting respectively.
            Artifact("vm_semantic_diff", "p2_threat_modeling",
                     "vm-semantic-diff.json", produced_by="vm-semantic-diff"),
            Artifact("zk_provenance", "p1_fingerprinting",
                     "zk-provenance.json", produced_by="zk-provenance"),
            Artifact("monotonicity", "p3_automated_triage",
                     "monotonicity.json", produced_by="monotonicity"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 5B.5 — the weird-token differential harness. #3301's own body states
    # the dependency ("depends on token_compatibility_matrix to decide WHICH
    # dimensions apply, rather than running every mock blindly") and nothing
    # declared it, so the harness read only the aggregate copy and a run of the
    # dedicated producer routed nothing. Both homes of the matrix are declared
    # as a one-of `group` (#3400): the harness routes from either, so the gate
    # trips only when NEITHER is present. `matrixSource` / `summary.routedByMatrix`
    # in the artifact still say which home answered, or that the blind fallback
    # ran. (#3391)
    "differential_harness": PhaseInputSpec(
        key="differential_harness",
        output_phase="p5_dynamic_analysis",
        output_file="differential-harness.json",
        cli_handler="_cmd_differential_harness",
        mcp_tool="differential_harness",
        artifacts=(
            # The token-compatibility matrix has two homes and EITHER satisfies
            # the routing: the dedicated producer writes token-compatibility.json,
            # and composability_scan embeds the same payload. A one-of `group`
            # (#3400) is the fix the GATE_NONE workaround stood in for: the gate
            # trips only when NEITHER home is present, so a run that routed from
            # one is not stamped for lacking the other, and a run with no matrix
            # at all now IS stamped rather than silently blind. `matrixSource` /
            # `summary.routedByMatrix` in the artifact still say which one
            # answered.
            Artifact("token_compat", "p1_fingerprinting",
                     "token-compatibility.json", group="matrix",
                     produced_by="token-compatibility-matrix"),
            Artifact("composability", "p1_fingerprinting", "composability.json",
                     group="matrix", produced_by="composability-scan"),
            # The lowered p2 scenarios the harness replays against each token
            # pair (#3320). Also undeclared, and for the same reason the matrix
            # was: an input read by both entrypoints but named in neither spec
            # is one a later edit can drop from one side alone. Optional: an
            # unseeded run is thinner, not wrong, and the artifact says so.
            Artifact("seeds", "p5_dynamic_analysis", "scenario-seeds.json",
                     produced_by="scenario-seeds"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 6A — exploit prep. The p5→p6 two-instance-harness edge (#3370) was
    # left as a bespoke entrypoint-parity test rather than a declaration,
    # because #3402 worried a spec would force a `required` input that stamps
    # every single-chain audit incomplete: the harness only runs for cross-chain
    # targets. But the load-bearing input is not the harness — it is p4's
    # `findings.json`, the candidates exploit prep promotes. Requiring THAT
    # stamps only a run where p4 never happened (genuinely degraded for a p6
    # prep) and leaves the harness and the other conditional feeds optional, so
    # a single-chain audit is never falsely stamped. That declares the whole
    # input set — including the two-instance edge — for `doctor` and the parity
    # test, which is what #3402 asked for. (#3402, #3370)
    "exploit_prep": PhaseInputSpec(
        key="exploit_prep",
        output_phase="p6_exploit_development",
        output_file="exploit-prep.json",
        cli_handler="_cmd_exploit_prep",
        mcp_tool="exploit_prep",
        artifacts=(
            Artifact("findings", "p4_manual_review", "findings.json",
                     required=True, produced_by="add-finding"),
            Artifact("test_results", "p5_dynamic_analysis", "test-results.json",
                     produced_by="test-results"),
            Artifact("actors", "p1_fingerprinting", "actors.json",
                     produced_by="fingerprint"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     produced_by="trust-boundaries"),
            Artifact("scope", "p0_scoping", "scope.json",
                     produced_by="scope-recon"),
            Artifact("attack_surface", "p1_fingerprinting", "attack-surface.json",
                     produced_by="attack-surface"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     produced_by="surface-scan"),
            # The p4→p6 promotion edges (#1257, #1965) and the design-level and
            # cross-chain PoC outlines (#2088/#3362, #3370). All conditional: an
            # absent one means "this target had no promotions / no model checker
            # / no cross-instance surface", not "a producer never ran".
            Artifact("review_candidates", "p4_manual_review",
                     "exploit-candidates.json", produced_by="promote-to-exploit-candidate"),
            Artifact("suspicious_sites", "p4_manual_review", "suspicious-sites.json",
                     produced_by="add-suspicious-site"),
            Artifact("design_model_check", "p2_threat_modeling",
                     "design-model-check.json", produced_by="design-model-check"),
            Artifact("two_instance_harness", "p5_dynamic_analysis",
                     "two-instance-harness.json", produced_by="two-instance-harness"),
            # #3307: a reference-differential divergence is a proven arithmetic
            # bug that carries its own PoC seed, and it reached p6 only by
            # resource pull. Optional: a run with no divergence, or one where the
            # reference was never authored, legitimately contributes nothing.
            Artifact("reference_differential", "p5_dynamic_analysis",
                     "reference-differential.json",
                     produced_by="reference-differential"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 8C — report writing. Declared for the reason #3307 exists: an
    # artifact with no declared consumer can go vacuous for months with nothing
    # noticing. The load-bearing one here is the assume-guarantee residue
    # (#3364/#3366) — an external callee's guarantee and a counterparty chain's
    # emitting handler are undischargeable by definition, so the report is the
    # ONLY place a residual trust assumption does any good, and a report that
    # silently drops it states an unqualified result where a conditional one is
    # true.
    #
    # Both A-G inputs are optional on purpose: a target with no external call
    # and no bridge legitimately produces neither, and requiring them would
    # stamp every such run incomplete. The p6/p7/p8 inputs the report is
    # assembled FROM stay required.
    # Phase 8B — report validation. Declared so the DIRECTION of the 8B/8C edge
    # is on the record: 8B is a check ON the report, and `report.json` is an
    # optional input to it (on a first run there is only the pre-authoring
    # skeleton, which is exactly the case #3274 handled). Undeclared, the
    # relationship existed only as `report_write` requiring 8B's output — the
    # cycle #3673 found. GATE_DEGRADE, not GATE_REFUSE: a validation report
    # built on partial inputs is still worth reading, and it is not itself
    # client-facing prose.
    "report_validation": PhaseInputSpec(
        key="report_validation",
        output_phase="p8_reporting",
        output_file="report-validation.json",
        cli_handler="_cmd_report_validation",
        mcp_tool="report_validation",
        artifacts=(
            Artifact("report_prep", "p8_reporting", "report-prep.json",
                     required=True, produced_by="report-prep"),
            Artifact("triaged_findings", "p7_severity_triage",
                     "triaged-findings.json",
                     required=True, produced_by="severity-triage"),
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            # The authored report, when 8C has already run. Optional by
            # construction: requiring it is the other half of #3673's cycle.
            Artifact("authored_report", "p8_reporting", "report.json",
                     produced_by="report-write"),
        ),
        gate=GATE_DEGRADE,
    ),
    "report_write": PhaseInputSpec(
        key="report_write",
        output_phase="p8_reporting",
        output_file="report.json",
        cli_handler="_cmd_report_write",
        mcp_tool="report_write",
        artifacts=(
            Artifact("report_prep", "p8_reporting", "report-prep.json",
                     required=True, produced_by="report-prep"),
            # NOT required. 8B is a check ON the report and reads `report.json`
            # (its own comment says "8B runs after 8C"), so declaring 8B's
            # output as 8C's precondition made the pair a cycle: no ordering
            # satisfies both, every first `report_write` landed
            # `degraded / unmet upstream: report_validation`, and clearing it
            # took a second run. That trains an operator to read `degraded` on
            # `report_write` as normal — the one tool whose degradation matters
            # most. The real direction is 8C -> 8B -> optional 8C re-run, and
            # the declaration now says so; `polish_findings` still folds in
            # 8B's hardening flags whenever the file exists. (#3673, #3617)
            Artifact("report_validation", "p8_reporting", "report-validation.json",
                     produced_by="report-validation"),
            Artifact("triaged_findings", "p7_severity_triage",
                     "triaged-findings.json",
                     required=True, produced_by="severity-triage"),
            Artifact("validated_findings", "p6_exploit_development",
                     "validated-findings.json",
                     required=True, produced_by="validated-findings"),
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     required=True, produced_by="surface-scan"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            Artifact("exploit_chains", "p6_exploit_development",
                     "exploit-chains.json"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json"),
            Artifact("disclosure", "p8_reporting", "disclosure.json"),
            Artifact("interface_contracts", "p5_dynamic_analysis",
                     "interface-contracts.json",
                     produced_by="interface-contracts"),
            Artifact("bridge_contracts", "p5_dynamic_analysis",
                     "bridge-interface-contracts.json",
                     produced_by="bridge-contracts"),
            # Its own prior output, merged into on a re-run so auditor prose
            # survives — absence is the normal first-run state.
            Artifact("existing_report", "p8_reporting", "report.json"),
        ),
        gate=GATE_REFUSE,
    ),
    # Phase 5 — interface contracts (#3364). GATE_DEGRADE: the contract set is a
    # map of what the protocol relies on, and a partial map is still worth
    # having. Every input is required because each producer writes its artifact
    # unconditionally, so an absent one means that producer never ran, which is
    # a real gap and not a target with nothing to say.
    "interface_contracts": PhaseInputSpec(
        key="interface_contracts",
        output_phase="p5_dynamic_analysis",
        output_file="interface-contracts.json",
        cli_handler="_cmd_interface_contracts",
        mcp_tool="interface_contracts",
        artifacts=(
            Artifact("composability", "p1_fingerprinting",
                     "composability-assumptions.json",
                     required=True, produced_by="return-value-assumptions"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     required=True, produced_by="value-flow-scan"),
            # `token-compatibility-matrix`, not `token-compatibility`: the
            # latter is not a subcommand, and this string is printed to an
            # operator as `audit-core <cmd> <repo>` when the gate trips. The
            # other declaration of this same artifact (the `matrix` one-of
            # group, #3400) already had it right. Naming a command that does
            # not exist is worse than naming none -- it sends the reader to a
            # dead end instead of to the docs. Found by the registry
            # consistency test, not reported. (#3482)
            Artifact("token_compatibility", "p1_fingerprinting",
                     "token-compatibility.json",
                     required=True, produced_by="token-compatibility-matrix"),
            Artifact("assumption_liveness", "p2_threat_modeling",
                     "assumption-liveness.json",
                     required=True, produced_by="assumption-liveness"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            # Auditor-authored, not phase output: a run where nobody declared a
            # callee guarantee is the normal case, so never required.
            Artifact("overrides", "p5_dynamic_analysis",
                     "interface-contract-overrides.json"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 5 — the cross-chain A-G pair (#3366). GATE_DEGRADE for the same
    # reason, plus one specific to this tool: `message-lifecycle.json` is the
    # only source of packet fields, so without it the tool reports
    # not-applicable rather than silently finding nothing.
    "bridge_contracts": PhaseInputSpec(
        key="bridge_contracts",
        output_phase="p5_dynamic_analysis",
        output_file="bridge-interface-contracts.json",
        cli_handler="_cmd_bridge_contracts",
        mcp_tool="bridge_contracts",
        artifacts=(
            Artifact("message_lifecycle", "p2_threat_modeling",
                     "message-lifecycle.json",
                     required=True, produced_by="message-lifecycle"),
            Artifact("cross_chain_code_scan", "p2_threat_modeling",
                     "cross-chain-code-scan.json",
                     required=True, produced_by="cross-chain-code-scan"),
            Artifact("oapp_integration", "p2_threat_modeling",
                     "oapp-integration-misuse.json",
                     produced_by="oapp-integration-misuse"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 7E — the exploit frontier. GATE_DEGRADE with the chain set
    # required: a frontier over no chains is not a thin answer, it is a
    # different claim ("nothing dominates anything" reads as "no exploit
    # trades off against another"), so a run without it must be stamped. The
    # ledger is optional because an unpriced chain is already reported as
    # unranked with its reason inside the artefact. (#3367, #2095)
    #
    # `validated_findings` was added with the p6→p7 retag. A frontier is a
    # ranking over the exploit set, and a chain is only one shape that set
    # takes: a single-step finding with a PoC is on the frontier too. Reading
    # only `exploit-chains.json` was why the tool contributed nothing to the p7
    # ranking on one run — p7 had to rank 37 findings from the PoC magnitudes
    # directly. Optional, so a target with chains and no promoted findings still
    # ranks. (#3546)
    # Phase 7E — the exploit frontier. #3546 moved the TOOL to p7 and left its
    # output directory in p6, so a p7 ranking was filed under the phase that
    # produced the evidence. Its inputs stay p6 on purpose: p7 ranks what p6
    # measured, which is the split #3548 describes. (#3548)
    "exploit_frontier": PhaseInputSpec(
        key="exploit_frontier",
        output_phase="p7_severity_triage",
        output_file="exploit-frontier.json",
        cli_handler="_cmd_exploit_frontier",
        mcp_tool="exploit_frontier",
        artifacts=(
            Artifact("chains", "p6_exploit_development", "exploit-chains.json",
                     required=True, produced_by="exploit-chains"),
            Artifact("ledger", "p6_exploit_development",
                     "profitability-ledger.json",
                     produced_by="profitability-ledger"),
            Artifact("validated_findings", "p6_exploit_development",
                     "validated-findings.json",
                     produced_by="validated-findings"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 10.9 — budgeted monitor placement. GATE_DEGRADE with the value
    # flows required: a placement over no flows would report full coverage of
    # nothing, which is the loudest possible false green for a monitoring
    # plan. The monitor sources are optional and their absence is already
    # reported as a skip with its reason. (#3367, #2092)
    "monitor_placement": PhaseInputSpec(
        key="monitor_placement",
        output_phase="p10_monitoring",
        output_file="monitor-placement.json",
        cli_handler="_cmd_monitor_placement",
        mcp_tool="monitor_placement",
        artifacts=(
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     required=True, produced_by="value-flow-scan"),
            Artifact("monitoring", "p10_monitoring", "monitoring.json",
                     produced_by="monitor-scaffold"),
            Artifact("patterns", "p10_monitoring", "monitor-patterns.json",
                     produced_by="invariant-monitor"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 5B.9 — concolic seeds. GATE_DEGRADE with the p3 coverage analysis
    # required: without a list of unreached functions there are no walls to
    # solve past, and a run that solved nothing would be indistinguishable from
    # a campaign with no walls left.
    #
    # That required input used to be `p8_reporting/coverage.json`. The coverage
    # dashboard is a PHASE 8 tool and this is a phase 5 one, so in a correctly
    # ordered run the artefact does not exist and this tool skipped every single
    # time. The dashboard measures nothing itself: it reduces the p3 coverage
    # analysis and the p4 review workspace's coverage gaps, both of which are on
    # disk before p5 opens. Those are the required/optional inputs now, and the
    # p8 artefact stays as an optional preference for a re-run that has one.
    # (#3432)
    "concolic_seeds": PhaseInputSpec(
        key="concolic_seeds",
        output_phase="p5_dynamic_analysis",
        output_file="concolic-seeds.json",
        cli_handler="_cmd_concolic_seeds",
        mcp_tool="concolic_seeds",
        artifacts=(
            Artifact("coverage_analysis", "p3_automated_triage",
                     "coverage-analysis.json",
                     required=True, produced_by="coverage-analysis"),
            Artifact("review_workspace", "p4_manual_review",
                     "review-workspace.json"),
            Artifact("coverage", "p8_reporting", "coverage.json"),
        ),
        scalar_args=("coverage_history", "skip_tools"),
        gate=GATE_DEGRADE,
    ),
    # Phase 9.6 — mechanical remediation patches. GATE_DEGRADE with the
    # report required: the report is what gates which rules may fire, and a
    # run without it would either patch nothing (indistinguishable from a
    # target with no mechanical fixes) or, worse, rewrite every file that
    # happens to match a pattern. (#3367, #2098)
    "autofix_patch": PhaseInputSpec(
        key="autofix_patch",
        output_phase="p9_remediation",
        output_file="autofix-patch.json",
        cli_handler="_cmd_autofix_patch",
        mcp_tool="autofix_patch",
        artifacts=(
            Artifact("report", "p8_reporting", "report.json",
                     required=True, produced_by="report-write"),
        ),
        scalar_args=("skip_tools",),
        gate=GATE_DEGRADE,
    ),
    # Phase 3.2.4 — triage output. The correlation ruleset's verdicts drive the
    # queue (#3315); without them the imperative path runs alone, which is the
    # prior behaviour, so DEGRADE rather than REFUSE.
    "triage_output": PhaseInputSpec(
        key="triage_output",
        output_phase="p3_automated_triage",
        output_file="triage.json",
        cli_handler="_cmd_triage_output",
        mcp_tool="triage_output",
        artifacts=(
            Artifact("correlation", "p3_automated_triage", "correlation.json",
                     required=True, produced_by="correlate"),
            # The seven inputs of `run_phase3_synthesis`, which this producer
            # now also runs. It was written, tested and fixed once (#2596 made
            # it write the real artifact rather than only a `raw/` digest) and
            # called from nowhere -- `grep run_phase3_synthesis src/` returned
            # its own `def` and nothing else. So `phase3-synthesis.json` could
            # never exist, `review_workspace` degraded on every run, and p4C's
            # `prepare_finding_proposals` fell back to the generic 12-objective
            # checklist: 40 tasks pointing at no located loci. (#3482)
            #
            # Wired into `triage-output` rather than given its own subcommand
            # because that makes it a DATA dependency instead of a process
            # step: p4 already requires `triage.json`, so whatever produces
            # that now produces the synthesis too. A separate tool would be
            # enforced only by phase reconciliation, and the run that reported
            # this closed p3 at 88/92 with four tools waived -- a 93rd could be
            # waived the same way. It also makes the `produced_by` below true
            # rather than requiring it to change.
            Artifact("static_analysis", "p3_automated_triage",
                     "static-analysis.json",
                     required=True, produced_by="scan-all"),
            Artifact("known_exploits", "p3_automated_triage",
                     "known-exploit-matches.json",
                     required=True, produced_by="known-exploits"),
            Artifact("coverage_analysis", "p3_automated_triage",
                     "coverage-analysis.json",
                     required=True, produced_by="coverage-analysis"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            Artifact("invariants", "p2_threat_modeling", "invariants.json",
                     required=True, produced_by="spec-reconstruction"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     required=True, produced_by="value-flow-scan"),
            # Optional, matching `run_phase3_synthesis`'s own signature: the
            # graph-derived sections degrade to empty and the rest of the
            # synthesis is unaffected.
            Artifact("graph_analysis", "p1_fingerprinting",
                     "graph-analysis.json", produced_by="graph-analysis"),
        ),
        gate=GATE_DEGRADE,
    ),
    # ── #3367: the declarative detector layer, wired ──────────────────────
    #
    # `logic/solql`, `logic/negative_space` and `logic/equivalence` were each
    # written, unit-tested and then imported by nothing: audit-core carried a
    # declarative detector layer with why-provenance, a missing-check family, and
    # the harness that proves the two Datalog backends agree, and none of the
    # three was reachable from a tool, a subcommand or a `phase_inputs` edge.
    # Declaring the edges here is what puts the existing gate around them, so a
    # query run over a corpus that was never enumerated is stamped rather than
    # reported as a target with nothing wrong.

    # Phase 3.2.5 — SolQL-lite declarative detectors. `scope.json` bounds the
    # corpus (an unbounded p3 pass scans the dependency tree, #3301);
    # `static-analysis.json` is read to merge this run's rows into, so the fold
    # cannot erase another producer's coverage (#3290).
    "solql_query": PhaseInputSpec(
        key="solql_query",
        output_phase="p3_automated_triage",
        output_file="solql.json",
        cli_handler="_cmd_solql_query",
        mcp_tool="solql_query",
        artifacts=(
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            Artifact("static_analysis", "p3_automated_triage",
                     "static-analysis.json", produced_by="scan-all"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 3.2.6 — the missing-mechanism family. `value-flow-completeness.json`
    # is OPTIONAL and carries p1's policy-intent decision: without it a
    # deliberate burn is re-reported here as a stuck value, which is narrower
    # rather than wrong, and the artefact records the limitation. Requiring it
    # would stamp every run that does p3 before p1 finishes.
    "negative_space": PhaseInputSpec(
        key="negative_space",
        output_phase="p3_automated_triage",
        output_file="negative-space.json",
        cli_handler="_cmd_negative_space",
        mcp_tool="negative_space",
        artifacts=(
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            Artifact("value_flow_completeness", "p1_fingerprinting",
                     "value-flow-completeness.json",
                     produced_by="value-flow-completeness"),
            Artifact("static_analysis", "p3_automated_triage",
                     "static-analysis.json", produced_by="scan-all"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 0.10 — the rule-equivalence pre-flight (#2078). Declared so its
    # output is registered surface (#3307) rather than a file some tool happens
    # to write, with NO artifacts at all: it asks whether audit-core's own
    # Datalog engine still computes what the packaged rulesets are pinned to,
    # which is a question about the toolchain and not about the target. Nothing
    # upstream can be missing, so there is nothing to gate on and nothing for a
    # `skippedReason` to name.
    #
    # GATE_NONE for exactly the reason it was added: a GATE_DEGRADE spec with
    # nothing required has an unreachable stamp, so the spec would look gated
    # and not be. That is what `tests/test_degrade_stamp.py
    # ::test_every_degrade_spec_can_actually_trip` forbids, and both entrypoints
    # therefore write this artifact without a `_stamped` wrapper.
    "rule_equivalence": PhaseInputSpec(
        key="rule_equivalence",
        output_phase="p0_scoping",
        output_file="rule-equivalence.json",
        cli_handler="_cmd_rule_equivalence",
        mcp_tool="rule_equivalence",
        artifacts=(),
        gate=GATE_NONE,
    ),
    # ── #3376/#3377/#3378: the three ASP optimizers, wired ────────────────
    #
    # `logic/mitigation`, `logic/privilege` and `logic/review_allocation` were
    # each written, unit-tested and then imported by nothing: p2 built the attack
    # tree, the role model and the review queue, and the three "what is the
    # optimum over this" questions had no reachable surface. Declaring the
    # upstream edge here is what makes the existing gate apply to them, so a cut
    # set computed over an enumeration that never ran is stamped rather than
    # reported as an answer.

    # Phase 2.12 — the minimal mitigation cut-set. GATE_DEGRADE: an absent
    # enumeration is already reported as status=skipped by the producer itself,
    # so the stamp adds provenance rather than a second refusal.
    "mitigation_cutset": PhaseInputSpec(
        key="mitigation_cutset",
        output_phase="p2_threat_modeling",
        output_file="mitigation-cutset.json",
        cli_handler="_cmd_mitigation_cutset",
        mcp_tool="mitigation_cutset",
        artifacts=(
            Artifact("attack_scenarios", "p2_threat_modeling",
                     "attack-scenarios.json",
                     required=True, produced_by="attack-scenarios"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 2.13 — least privilege. actors.json is the role to capability map and
    # is load-bearing; threat-model.json only supplies what each capability
    # reaches, so a run without it is narrower rather than wrong.
    "privilege_minimization": PhaseInputSpec(
        key="privilege_minimization",
        output_phase="p2_threat_modeling",
        output_file="privilege-minimization.json",
        cli_handler="_cmd_privilege_minimization",
        mcp_tool="privilege_minimization",
        artifacts=(
            Artifact("actors", "p1_fingerprinting", "actors.json",
                     required=True, produced_by="control-plane-scan"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 2.14 — review-effort allocation. triage.json is deliberately optional:
    # the allocator sits at the p2 to p4 seam and must work when run before p3,
    # which is the common case. It only lifts a locus a lead already points at.
    "review_allocation": PhaseInputSpec(
        key="review_allocation",
        output_phase="p2_threat_modeling",
        output_file="review-allocation.json",
        cli_handler="_cmd_review_allocation",
        mcp_tool="review_allocation",
        artifacts=(
            Artifact("scope", "p0_scoping", "scope.json", produced_by="scope-recon"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="review-planning"),
            Artifact("triage", "p3_automated_triage", "triage.json",
                     produced_by="triage-output"),
            # The two inputs that make the spec-conformance and
            # account-abstraction review lanes reachable at all: neither is
            # routable from an entry point's name, and without them allocation
            # could emit only seven of the ten lanes. Optional, because both
            # legitimately narrow rather than fail the routing. (#3413)
            Artifact("expected_policies", "p2_threat_modeling",
                     "expected-policies.json", produced_by="expected-policies"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     produced_by="surface-scan"),
        ),
        scalar_args=("budget_hours",),
        gate=GATE_DEGRADE,
    ),
    # Phase 5 — invariant derivation. Declared because the DYNAMIC half of it had
    # no supplier: neither entrypoint passed `state_samples=` or
    # `writes_by_function=`, so the miner, the octagon pack and the Houdini gate
    # ran on nothing in every real pipeline run. scope.json binds the deployed
    # address the on-chain samplers read, visualizations.json names the storage
    # slots so a sampled cell is `fees` rather than `slot_3`, and fork-delta.json
    # supplies the changed surface the mined predicates are ranked against.
    # GATE_DEGRADE: each of the three only makes the derivation richer, and a
    # source-only target legitimately has none of them. (#3353, #3354)
    "derive_invariants": PhaseInputSpec(
        key="derive_invariants",
        output_phase="p5_dynamic_analysis",
        output_file="invariant-derivation.json",
        cli_handler="_cmd_derive_invariants",
        mcp_tool="derive_invariants",
        artifacts=(
            # The one load-bearing input, so the degrade gate can actually fire.
            # Derivation reads contract-feature facts to RANK candidates against
            # what the target is; with no fingerprint it still emits a list, but
            # a generic one, and that is exactly the "partial map, still useful,
            # must say so" case GATE_DEGRADE exists for. Left optional, the spec
            # declared a gate whose stamp no run could ever reach.
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     required=True, produced_by="surface-scan"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     produced_by="value-flow-scan"),
            Artifact("scope", "p0_scoping", "scope.json",
                     produced_by="scope-recon"),
            Artifact("visualizations", "p1_fingerprinting", "visualizations.json",
                     produced_by="storage-layout-viz"),
            Artifact("fork_delta", "p1_fingerprinting", "fork-delta.json",
                     produced_by="fork-delta"),
        ),
        scalar_args=("rpc_url", "blocks", "tx_hashes", "skip_tools"),
        gate=GATE_DEGRADE,
    ),
    # Phase 5B — the invariant suite. The discharge→harness edge (#3369): before
    # it was declared here, `invariant_discharge` classified every candidate
    # (tautology / contradiction / contingent) and NOTHING consumed the verdict.
    # The artefact was on the `audit://` resource map, so the filter existed only
    # as something the agent might remember to apply — and a fuzzed tautology is
    # both wasted campaign budget and a false green. GATE_DEGRADE, because z3 is
    # optional: with no discharge the suite runs unfiltered, which is the prior
    # behaviour and not a regression.
    "invariant_suite": PhaseInputSpec(
        key="invariant_suite",
        output_phase="p5_dynamic_analysis",
        output_file="invariant-suite.json",
        cli_handler="_cmd_invariant_suite",
        mcp_tool="invariant_suite",
        artifacts=(
            Artifact("consolidated", "p5_dynamic_analysis",
                     "invariants-consolidated.json",
                     required=True, produced_by="consolidate-invariants"),
            # Optional on purpose: `invariant_discharge` no-ops without z3, so
            # requiring it would gate the whole 5B lane on an optional solver.
            Artifact("discharge", "p5_dynamic_analysis", "invariant-discharge.json",
                     produced_by="invariant-discharge"),
        ),
        scalar_args=("target_type", "pragma"),
        gate=GATE_DEGRADE,
    ),
    # Phase 2.13 — Design-level model checking (#3362). The whole modelcheck
    # track was built, tested, and read by nothing; declaring its inputs here is
    # what makes the flow visible to the linter instead of dead output.
    # GATE_DEGRADE: a model built from fewer artefacts is thinner but still
    # produced, and `modelSources.missingUpstream` names every producer that
    # contributed nothing, so a thin model reads as "the upstream did not run"
    # rather than "the target has no surface".
    "design_model_check": PhaseInputSpec(
        key="design_model_check",
        output_phase="p2_threat_modeling",
        output_file="design-model-check.json",
        cli_handler="_cmd_design_model_check",
        mcp_tool="design_model_check",
        artifacts=(
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            Artifact("invariants", "p2_threat_modeling", "invariants.json",
                     required=True, produced_by="spec-reconstruction"),
            Artifact("expected_policies", "p2_threat_modeling",
                     "expected-policies.json",
                     required=True, produced_by="expected-policies"),
            # The load-bearing one: the reachability pass (#3363) has nothing to
            # quantify over without the extracted machine, so an absent
            # state-machine artefact means the AG(EF exit) half silently answers
            # nothing at all.
            Artifact("state_machine", "p2_threat_modeling",
                     "state-machine-analysis.json",
                     required=True, produced_by="state-machine-analysis"),
            Artifact("attack_surface", "p1_fingerprinting", "attack-surface.json",
                     required=True, produced_by="fingerprinting-questions"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json"),
        ),
        scalar_args=("skip_tools",),
        gate=GATE_DEGRADE,
    ),
    # Phase 5 — the design-to-code temporal lowering (#3355). The consumer edge
    # that keeps design_model_check from being a producer with no reader:
    # temporal-invariants.json is itself read by consolidate_invariants, so a
    # design-level property reaches the harness rather than stopping at p2.
    "temporal_invariants": PhaseInputSpec(
        key="temporal_invariants",
        output_phase="p5_dynamic_analysis",
        output_file="temporal-invariants.json",
        cli_handler="_cmd_temporal_invariants",
        mcp_tool="temporal_invariants",
        artifacts=(
            Artifact("design_model_check", "p2_threat_modeling",
                     "design-model-check.json",
                     required=True, produced_by="design-model-check"),
            Artifact("expected_policies", "p2_threat_modeling",
                     "expected-policies.json"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 5B.8 — Scenario seed sequences. `scenario-harnesses.json` had a
    # producer (an MCP tool at p2) and, for a while, a lowering module with no
    # tool, no subcommand and no importer: 44 scenarios distilled from 15
    # artifacts, and nothing in the pipeline could reach the code that compiles
    # them. Declaring the consumer is what makes the gate apply, so a run whose
    # p2 never produced scenarios is stamped rather than reported as "0 seeds".
    # GATE_DEGRADE: seeds are an accelerant for the fuzz campaign, not a number a
    # client acts on, so a run without them is thinner and not wrong. (#3320)
    "scenario_seeds": PhaseInputSpec(
        key="scenario_seeds",
        output_phase="p5_dynamic_analysis",
        output_file="scenario-seeds.json",
        cli_handler="_cmd_scenario_seeds",
        mcp_tool="scenario_seeds",
        artifacts=(
            Artifact("harnesses", "p2_threat_modeling", "scenario-harnesses.json",
                     required=True, produced_by="scenario-harness"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 2.11 — State machine analysis (#1261: MCP-only hypotheses were the
    # symptom of the two entrypoints assembling this input independently).
    "state_machine_analysis": PhaseInputSpec(
        key="state_machine_analysis",
        output_phase="p2_threat_modeling",
        output_file="state-machine-analysis.json",
        cli_handler="_cmd_state_machine_analysis",
        mcp_tool="state_machine_analysis",
        artifacts=(
            Artifact("graph_analysis", "p1_fingerprinting", "graph-analysis.json",
                     required=True, produced_by="graph-analysis"),
        ),
    ),
    # Phase 2.2 — Review planning. GATE_DEGRADE: a partial review queue is still
    # a useful map. Declared here so the parity test holds both entrypoints to
    # passing `scope.json`, which neither did — so nothing bounded the queue to
    # the audited tree and dependency files became review targets. (#3301)
    "review_planning": PhaseInputSpec(
        key="review_planning",
        output_phase="p2_threat_modeling",
        output_file="threat-model.json",
        cli_handler="_cmd_review_planning",
        mcp_tool="review_planning",
        artifacts=(
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     required=True, produced_by="surface-scan"),
            Artifact("actors", "p1_fingerprinting", "actors.json",
                     required=True, produced_by="control-plane-scan"),
            Artifact("attack_surface", "p1_fingerprinting", "attack-surface.json",
                     required=True, produced_by="fingerprinting-questions"),
            Artifact("existing_tm", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-tooling"),
            # The load-bearing one for this finding: without it the queue is
            # unbounded by the engagement's file lists.
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
        ),
        scalar_args=("skip_tools",),
        gate=GATE_DEGRADE,
    ),
    # Phase 4B — Semi-automated review (#1259: the Soroban review path is driven
    # by fingerprint.json, which the CLI used to drop).
    "review_workspace": PhaseInputSpec(
        key="review_workspace",
        output_phase="p4_manual_review",
        output_file="review-workspace.json",
        cli_handler="_cmd_review_workspace",
        mcp_tool="review_workspace",
        artifacts=(
            Artifact("review_prep", "p4_manual_review", "review-prep.json",
                     required=True, produced_by="review-prep"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     required=True, produced_by="value-flow-scan"),
            Artifact("invariants", "p2_threat_modeling", "invariants.json",
                     required=True, produced_by="spec-reconstruction"),
            Artifact("provenance", "p0_scoping", "provenance.json"),
            Artifact("target_profile", "p0_scoping", "target-profile.json"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            Artifact("attack_surface", "p1_fingerprinting", "attack-surface.json"),
            # The two p3 inputs are what a phase-4 producer has no business
            # guessing at: `triage.json` is the true-positive-filtered set and
            # `phase3-synthesis.json` the risk-ordered queue. On the run that
            # motivated this, both were absent — the detectors had run but the
            # triage step never had — and review_workspace recorded
            # "upstream artifact absent: phase3_synthesis" and carried on. (#3301)
            Artifact("triage", "p3_automated_triage", "triage.json",
                     required=True, produced_by="triage-output"),
            Artifact("actors", "p1_fingerprinting", "actors.json"),
            Artifact("coverage_analysis", "p3_automated_triage", "coverage-analysis.json",
                     required=True, produced_by="coverage-analysis"),
            Artifact("graph_analysis", "p1_fingerprinting", "graph-analysis.json"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     required=True, produced_by="surface-scan"),
            Artifact("code_scan", "p2_threat_modeling", "cross-chain-code-scan.json"),
            Artifact("phase3_synthesis", "p3_automated_triage", "phase3-synthesis.json",
                     required=True, produced_by="triage-output"),
            Artifact("environment", "p1_fingerprinting", "environment.json"),
            # scope.json is required because it is the only thing that bounds a
            # producer to the audited tree. review_planning omitted this filter
            # and ingested a reconstructed workspace's node_modules paths into
            # the review queue (21 of 76 entries). surface_sweep, which does
            # apply it, was unaffected. (#3301)
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
        ),
        scalar_args=("skip_tools",),
        gate=GATE_DEGRADE,
    ),
    # Phase 5.10b — the mutation kill-rate of the *generated* invariants (#3372).
    # GATE_DEGRADE: a run missing an input still emits the plan and the score
    # stays UNMEASURED, which is a useful artifact. The stamp matters here more
    # than usual, though: this artifact is a *quality claim about audit-core's
    # own derivation layer*, so one computed over a partial input set must never
    # read as the measured number. It is the difference between "our invariants
    # kill 78%" and "78% of the mutants we happened to have".
    "invariant_kill_rate": PhaseInputSpec(
        key="invariant_kill_rate",
        output_phase="p5_dynamic_analysis",
        output_file="invariant-kill-rate.json",
        cli_handler="_cmd_invariant_kill_rate",
        mcp_tool="invariant_kill_rate",
        artifacts=(
            # The two the score cannot exist without: no mutants, no seeded
            # fault to catch; no compiled suite, nothing to catch it with.
            Artifact("mutation", "p5_dynamic_analysis", "mutation-results.json",
                     required=True, produced_by="mutation-test"),
            Artifact("suite", "p5_dynamic_analysis", "invariant-suite.json",
                     required=True, produced_by="invariant-suite"),
            # Required for a different reason: without it every invariant is
            # attributed to "unattributed", so the per-method gate the #3304
            # discipline needs degrades to a single undifferentiated number.
            Artifact("consolidated", "p5_dynamic_analysis",
                     "invariants-consolidated.json",
                     required=True, produced_by="consolidate-invariants"),
            # Enrichment, deliberately optional. The derivation artefact only
            # sharpens a method label from the file to its family, and discharge
            # only adds the tautology cross-check; a run without either reports a
            # narrower but still correct kill-rate.
            Artifact("derivation", "p5_dynamic_analysis",
                     "invariant-derivation.json"),
            Artifact("discharge", "p5_dynamic_analysis",
                     "invariant-discharge.json"),
        ),
        scalar_args=("max_mutants", "skip_tools"),
        gate=GATE_DEGRADE,
    ),
    # Phase 7C — Severity triage. GATE_REFUSE: this is where findings become the
    # numbers a client acts on, so running it on a partial phase 6 produces a
    # severity table that looks authoritative and is not. validated-findings.json
    # is the specific p6→p7 promotion gate — without it the phase sees zero
    # findings and reports a clean severity table rather than an error.
    "severity_triage": PhaseInputSpec(
        key="severity_triage",
        output_phase="p7_severity_triage",
        output_file="triaged-findings.json",
        cli_handler="_cmd_severity_triage",
        mcp_tool="severity_triage",
        artifacts=(
            Artifact("severity_prep", "p7_severity_triage", "severity-prep.json",
                     required=True, produced_by="severity-prep"),
            Artifact("severity_calibration", "p7_severity_triage",
                     "severity-calibration.json",
                     required=True, produced_by="severity-calibration"),
            Artifact("validated_findings", "p6_exploit_development",
                     "validated-findings.json",
                     required=True, produced_by="validated-findings"),
            Artifact("threat_model", "p2_threat_modeling", "threat-model.json",
                     required=True, produced_by="threat-outputs"),
            # Optional, deliberately: the manual set is already represented in
            # validated-findings.json (p6 derives CAND-* from F-*), so a run whose
            # findings all arrived through the p6 validation path is narrower but
            # not wrong. Requiring it would reject that legitimate flow.
            Artifact("manual_findings", "p4_manual_review", "findings.json"),
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            # Its own prior output, merged into on a re-run — absence is the
            # normal first-run state, so never required.
            Artifact("existing_triaged", "p7_severity_triage",
                     "triaged-findings.json"),
        ),
        gate=GATE_REFUSE,
    ),
    # Phase 2E — Apply the agent's proposed invariant expressions. GATE_REFUSE,
    # for the identical reason as its Phase 7D sibling below: apply matches
    # proposals against the records spec_reconstruction writes, and writes the
    # artefact back.
    #
    # Both entrypoints have gated on this key since they were written —
    # `cli._cmd_invariant_expressions_apply` and `mcp_server.apply_invariant_
    # expressions` — but the key was never added here, so `_gate_phase` raised
    # `KeyError: unknown phase-input key` from `get_spec` before any
    # gate-enable check ran. `AUDIT_CORE_PHASE_GATE=off` did not rescue it
    # either. The tool has therefore never completed on either surface. (#3405)
    "invariant_expressions_apply": PhaseInputSpec(
        key="invariant_expressions_apply",
        output_phase="p2_threat_modeling",
        output_file="invariant-expression-apply.json",
        cli_handler="_cmd_invariant_expressions_apply",
        mcp_tool="apply_invariant_expressions",
        artifacts=(
            Artifact("invariants", "p2_threat_modeling", "invariants.json",
                     required=True, produced_by="spec-reconstruction"),
        ),
        gate=GATE_REFUSE,
    ),
    # Phase 7D — Apply the auditor's severity decisions. GATE_REFUSE: apply
    # matches proposals against the records severity_triage writes, so running it
    # first returned "applied 0, skipped 0" — a success-shaped no-op that
    # discarded 38 hand-written decisions with no error. The targeted diagnostic
    # inside the phase only fires when the record set is empty, which a malformed
    # proposals payload also produces, so it could not distinguish the two. (#3301)
    "severity_decisions_apply": PhaseInputSpec(
        key="severity_decisions_apply",
        output_phase="p7_severity_triage",
        output_file="severity-decisions-applied.json",
        cli_handler="_cmd_severity_decisions_apply",
        mcp_tool="apply_severity_decisions",
        artifacts=(
            Artifact("triaged_findings", "p7_severity_triage",
                     "triaged-findings.json",
                     required=True, produced_by="severity-triage"),
        ),
        gate=GATE_REFUSE,
    ),
    # Phase 9A — Remediation verification (#1260: validated-findings.json carries
    # the PoCs re-executed by verify_fixes; the MCP path used to skip it).
    "remediation_check": PhaseInputSpec(
        key="remediation_check",
        output_phase="p9_remediation",
        output_file="remediation.json",
        cli_handler="_cmd_remediation_check",
        mcp_tool="remediation_check",
        artifacts=(
            Artifact("report", "p8_reporting", "report.json",
                     required=True, produced_by="report-write"),
            Artifact("findings", "p4_manual_review", "findings.json",
                     required=True, produced_by="add-finding"),
            Artifact("test_results", "p5_dynamic_analysis", "test-results.json",
                     required=True, produced_by="test-results"),
            Artifact("triage_results", "p7_severity_triage", "triaged-findings.json",
                     required=True, produced_by="severity-triage"),
            Artifact("validated_findings", "p6_exploit_development",
                     "validated-findings.json",
                     required=True, produced_by="validated-findings"),
            # Its own prior output, merged into on a re-run — absence is the
            # normal first-run state, so never required.
            Artifact("existing_remediation", "p9_remediation", "remediation.json"),
            # The p2 cut-set, carried in as 9A.6's coverage-ranked fix order.
            # Optional for the same reason the two lane_briefing entries above
            # are: it is a new producer, and requiring it would stamp every run
            # that predates it. (#3376)
            Artifact("mitigation_cutset", "p2_threat_modeling",
                     "mitigation-cutset.json",
                     produced_by="mitigation-cutset"),
            # The target profile 9A.6 gates those guards against. Optional in
            # the strongest sense: an absent one gates nothing, because a guard
            # is dropped only when the profile positively establishes the target
            # lacks the surface it hardens. (#3464)
            Artifact("scope", "p0_scoping", "scope.json",
                     produced_by="scope-recon"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     produced_by="fingerprint"),
            Artifact("target_profile", "p0_scoping", "target-profile.json",
                     produced_by="target-profile"),
        ),
        scalar_args=("fix_branch", "base_branch", "skip_tools"),
    ),
    # Phase 9B — Fix-diff review. Declared so the parity test covers it: the two
    # entrypoints had drifted — only the CLI fell back to p3 triage.json (which
    # `detect_incomplete_fix` has dedicated handling and tests for) and to a
    # repo-root scope.json, so incomplete-fix detection went dark and
    # `upgradeable` was misdetected on the MCP path. (#2230)
    "remediation_review": PhaseInputSpec(
        key="remediation_review",
        output_phase="p9_remediation",
        output_file="remediation-review.json",
        cli_handler="_cmd_remediation_review",
        mcp_tool="remediation_review",
        artifacts=(
            Artifact("remediation", "p9_remediation", "remediation.json",
                     required=True, produced_by="remediation-check"),
            Artifact("findings", "p4_manual_review", "findings.json",
                     required=True, produced_by="add-finding"),
            Artifact("triage", "p7_severity_triage", "triaged-findings.json",
                     required=True, produced_by="severity-triage"),
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
        ),
        scalar_args=("skip_tools",),
    ),
    # Phase 9C — Finalisation. `status-overrides.json` is auditor-authored
    # *input* that lives in an output directory, and is the sole manual lever of
    # the manual tier; the MCP tool never read it. (#2230, #1228)
    "remediation_finalize": PhaseInputSpec(
        key="remediation_finalize",
        output_phase="p9_remediation",
        output_file="remediation.json",
        cli_handler="_cmd_remediation_finalize",
        mcp_tool="remediation_finalize",
        artifacts=(
            Artifact("remediation", "p9_remediation", "remediation.json",
                     required=True, produced_by="remediation-check"),
            Artifact("review", "p9_remediation", "remediation-review.json",
                     required=True, produced_by="remediation-review"),
            Artifact("findings", "p4_manual_review", "findings.json",
                     required=True, produced_by="add-finding"),
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            # Auditor-authored levers, not phase output: absent is the normal
            # state on a run where the auditor overrode nothing, so requiring
            # them would stamp every honest run incomplete.
            Artifact("status_overrides", "p9_remediation", "status-overrides.json"),
            Artifact("rootcause_verdicts", "p9_remediation", "rootcause-verdicts.json"),
        ),
    ),
    # Phase 10 — Monitoring setup: derives the monitoring plan from the terminal
    # remediation artifact plus upstream context.
    "monitoring_setup": PhaseInputSpec(
        key="monitoring_setup",
        output_phase="p10_monitoring",
        output_file="monitoring.json",
        cli_handler="_cmd_monitoring_setup",
        mcp_tool="monitoring_setup",
        artifacts=(
            Artifact("remediation", "p9_remediation", "remediation.json",
                     required=True, produced_by="remediation-finalize"),
            Artifact("report", "p8_reporting", "report.json",
                     required=True, produced_by="report-write"),
            Artifact("actors", "p1_fingerprinting", "actors.json",
                     required=True, produced_by="control-plane-scan"),
            Artifact("value_flow", "p1_fingerprinting", "value-flow.json",
                     required=True, produced_by="value-flow-scan"),
            Artifact("invariants", "p2_threat_modeling", "invariants.json",
                     required=True, produced_by="spec-reconstruction"),
            Artifact("recon", "p1_fingerprinting", "recon.json",
                     required=True, produced_by="doc-recon"),
            Artifact("scope", "p0_scoping", "scope.json",
                     required=True, produced_by="scope-recon"),
            Artifact("fingerprint", "p1_fingerprinting", "fingerprint.json",
                     required=True, produced_by="surface-scan"),
        ),
    ),
    # ── #3367: the monitor-lowering track, wired ──────────────────────────
    #
    # `monitor_dsl`, `invariant_monitor`, `exploit_monitor` and
    # `monitor_compile` were each written, unit-tested and then imported by
    # nothing, so an audit's own invariants and its own proven exploits could
    # not reach production monitoring. Declaring these edges is what makes the
    # existing gate apply: a monitor set lowered from an invariants file that
    # never ran is stamped, rather than reported as the protocol's monitoring
    # coverage.

    # Phase 10.6 — invariant to runtime monitor. GATE_DEGRADE: an absent or
    # prose-only invariant set is already reported per origin by the producer
    # itself, so the stamp adds provenance rather than a second refusal.
    # `monitor-patterns.json` is its OWN input as well as its output: the two
    # lowerings share the artifact and each must preserve the other's patterns,
    # so a re-run of one is not a silent delete of the other.
    "invariant_monitor": PhaseInputSpec(
        key="invariant_monitor",
        output_phase="p10_monitoring",
        output_file="monitor-patterns.json",
        cli_handler="_cmd_invariant_monitor",
        mcp_tool="invariant_monitor",
        artifacts=(
            Artifact("invariants", "p2_threat_modeling", "invariants.json",
                     required=True, produced_by="spec-reconstruction"),
            Artifact("existing", "p10_monitoring", "monitor-patterns.json",
                     produced_by="exploit-monitor"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 10.7 — exploit scenario to detection pattern. Both p6 inputs are
    # required: each is written unconditionally by its producer, so an absent
    # one means p6 never ran, and a detection set built from half of p6 would
    # read as the full attack surface.
    "exploit_monitor": PhaseInputSpec(
        key="exploit_monitor",
        output_phase="p10_monitoring",
        output_file="monitor-patterns.json",
        cli_handler="_cmd_exploit_monitor",
        mcp_tool="exploit_monitor",
        artifacts=(
            Artifact("exploit_chains", "p6_exploit_development",
                     "exploit-chains.json",
                     required=True, produced_by="exploit-chains"),
            Artifact("validated_findings", "p6_exploit_development",
                     "validated-findings.json",
                     required=True, produced_by="exploit-validation"),
            Artifact("existing", "p10_monitoring", "monitor-patterns.json",
                     produced_by="invariant-monitor"),
        ),
        gate=GATE_DEGRADE,
    ),
    # Phase 10.8 — pattern to deployable backend configuration. scope.json and
    # report.json are optional because they only *sharpen* the emitted config
    # (the chain ids a Forta manifest claims, the addresses a Defender Sentinel
    # watches); the compile itself runs without them.
    "monitor_compile": PhaseInputSpec(
        key="monitor_compile",
        output_phase="p10_monitoring",
        output_file="compiled-monitors.json",
        cli_handler="_cmd_monitor_compile",
        mcp_tool="monitor_compile",
        artifacts=(
            Artifact("patterns", "p10_monitoring", "monitor-patterns.json",
                     required=True, produced_by="invariant-monitor"),
            Artifact("scope", "p0_scoping", "scope.json",
                     produced_by="scope-recon"),
            Artifact("report", "p8_reporting", "report.json",
                     produced_by="report-write"),
        ),
        scalar_args=("backends",),
        gate=GATE_DEGRADE,
    ),
}


# ── Preconditions ───────────────────────────────────────────────────────────


class UnmetPreconditions(RuntimeError):
    """A ``GATE_REFUSE`` phase was invoked before its upstream phase finished.

    Carries the :class:`PreconditionReport` so an entrypoint can render it its
    own way (the CLI exits with the message, the MCP tool returns it as a dict)
    without re-deriving what was missing.
    """

    def __init__(self, report: PreconditionReport) -> None:
        super().__init__(report.message())
        self.report = report


@dataclass(frozen=True)
class Precondition:
    """One unmet input: what is missing, and what produces it."""

    param: str
    phase_dir: str
    filename: str
    produced_by: str
    #: ``missing`` — the file is absent or unreadable.
    #: ``incomplete`` — it exists but was itself produced on a degraded run.
    reason: str
    #: For a required one-of GROUP that no member satisfied: the ``(path,
    #: produced_by)`` of each alternative that would have. Empty for an ordinary
    #: single-input miss. When present, ``param`` is the group name and every
    #: rendering lists the alternatives with an "or". (#3400)
    alternatives: tuple[tuple[str, str], ...] = ()

    def path(self) -> str:
        if self.alternatives:
            return " or ".join(p for p, _ in self.alternatives)
        return f"{self.phase_dir}/{self.filename}"


@dataclass(frozen=True)
class PreconditionReport:
    """The result of checking one phase's declared inputs against disk."""

    key: str
    gate: str
    unmet: tuple[Precondition, ...] = ()

    def ok(self) -> bool:
        """True when every required input is present and itself complete."""
        return not self.unmet

    def missing(self) -> tuple[Precondition, ...]:
        return tuple(p for p in self.unmet if p.reason == "missing")

    def inherited(self) -> tuple[Precondition, ...]:
        return tuple(p for p in self.unmet if p.reason == "incomplete")

    def stamp(self) -> dict:
        """The ``incomplete`` block a ``GATE_DEGRADE`` producer embeds.

        Empty dict when the preconditions are met, so a caller can write
        ``artifact.update(report.stamp())`` unconditionally and a clean run
        carries no stamp at all.
        """
        if self.ok():
            return {}
        produced: dict[str, str] = {}
        for p in self.unmet:
            if p.alternatives:
                # A one-of group: each alternative names its own producer, so an
                # operator sees both ways to satisfy it. (#3400)
                for alt_path, alt_prod in p.alternatives:
                    if alt_prod:
                        produced[alt_path] = alt_prod
            elif p.produced_by:
                produced[p.path()] = p.produced_by
        return {
            INCOMPLETE_KEY: {
                "phase": self.key,
                "missingUpstream": [p.path() for p in self.missing()],
                "inheritedFrom": [p.path() for p in self.inherited()],
                "producedBy": produced,
                "notes": (
                    "this artifact was produced on an incomplete upstream phase; "
                    "its absences are UNKNOWN, not clean"
                ),
            }
        }

    def message(self) -> str:
        """Actionable multi-line text naming each gap and its producing command."""
        if self.ok():
            return f"preconditions for {self.key} are met"
        lines = [f"error: unmet preconditions for {self.key}", ""]
        for p in self.unmet:
            label = "MISSING " if p.reason == "missing" else "INCOMPLETE"
            lines.append(f"  {label}  {p.path()}")
            if p.alternatives:
                # A one-of group: any one of these commands satisfies it. (#3400)
                for _alt_path, alt_prod in p.alternatives:
                    if alt_prod:
                        lines.append(
                            f"            or: audit-core {alt_prod} <repo>")
            elif p.produced_by:
                lines.append(f"            produced by: audit-core {p.produced_by} <repo>")
        phases = sorted({p.phase_dir for p in self.unmet})
        # The wording has to follow the gate: a degrading producer is not
        # refusing anything, and saying so would send the operator hunting for a
        # failure that did not happen.
        outcome = (
            f"refusing to run {self.key} against a partial result"
            if self.gate == GATE_REFUSE else
            f"{self.key} ran anyway and stamped its artifact incomplete"
        )
        lines += ["", f"upstream phase(s) not complete: {', '.join(phases)}; {outcome}."]
        return "\n".join(lines)


def artifact_incompleteness(data: object) -> bool:
    """True when *data* carries an :data:`INCOMPLETE_KEY` stamp.

    Propagation is what makes the degrade mode honest: a map built on a partial
    phase 3 is itself partial, and so is anything built on that map.
    """
    return bool(isinstance(data, Mapping) and data.get(INCOMPLETE_KEY))


def check_preconditions(
    key: str,
    output_dir: Path,
    *,
    reader: Callable[[Path], object] | None = None,
    overrides: Mapping[str, Path | None] | None = None,
) -> PreconditionReport:
    """Check *key*'s **required** inputs against disk under *output_dir*.

    *reader* is optional: without it only file existence is checked, which is
    all a cheap pre-flight needs. Supplied, it is also used to detect an
    upstream artifact that exists but carries its own ``incomplete`` stamp, so
    incompleteness propagates down the pipeline instead of stopping at the first
    degraded producer.
    """
    spec = get_spec(key)
    ov = overrides or {}

    def unmet_reason(art: Artifact) -> str:
        """``""`` if *art* is present and complete, else ``missing``/``incomplete``."""
        explicit = ov.get(art.param)
        path = (
            explicit if explicit is not None
            else output_dir / art.phase_dir / art.filename
        )
        if not path.is_file():
            return "missing"
        if reader is not None:
            try:
                # Optional-input readers may swallow JSON errors. Validate the
                # required artifact independently before trusting their result.
                raw = json.loads(path.read_text())
                if not isinstance(raw, dict):
                    return "missing"
                if artifact_incompleteness(raw) or artifact_incompleteness(reader(path)):
                    return "incomplete"
            except Exception:  # noqa: BLE001 — an unreadable input is a missing one
                return "missing"
        return ""

    unmet: list[Precondition] = []
    # Singles: each individually required.
    for art in spec.required_singles():
        reason = unmet_reason(art)
        if reason:
            unmet.append(Precondition(
                param=art.param, phase_dir=art.phase_dir, filename=art.filename,
                produced_by=art.produced_by, reason=reason,
            ))
    # One-of groups: unmet only when NO member is present-and-complete. The
    # group's reason is `missing` when every member is absent, `incomplete` when
    # one exists but was itself degraded — the same two states a single input
    # has, lifted to the group. (#3400)
    for name, members in spec.required_groups().items():
        reasons = {a.param: unmet_reason(a) for a in members}
        if any(r == "" for r in reasons.values()):
            continue  # some alternative resolved — the requirement is met
        group_reason = "incomplete" if "incomplete" in reasons.values() else "missing"
        first = members[0]
        unmet.append(Precondition(
            param=name, phase_dir=first.phase_dir, filename=first.filename,
            produced_by=first.produced_by, reason=group_reason,
            alternatives=tuple(
                (f"{a.phase_dir}/{a.filename}", a.produced_by) for a in members
            ),
        ))
    return PreconditionReport(key=key, gate=spec.gate, unmet=tuple(unmet))


def enforce_preconditions(report: PreconditionReport) -> PreconditionReport:
    """Raise :class:`UnmetPreconditions` for a ``GATE_REFUSE`` phase, else pass through.

    Central so both entrypoints get identical behaviour — the same reason
    ``load_phase_artifacts`` exists.
    """
    if report.gate == GATE_REFUSE and not report.ok():
        raise UnmetPreconditions(report)
    return report


def degrade_stamp(
    key: str,
    output_dir: Path,
    *,
    reader: Callable[[Path], object] | None = None,
    overrides: Mapping[str, Path | None] | None = None,
) -> dict:
    """The ``incomplete`` block *key*'s producer must embed, or ``{}`` when clean.

    The degrade half of the gate was declared but never wired: no producer
    embedded a stamp, so ``validate``'s :func:`_check_incompleteness_stamps`
    backstop searched for a key nothing wrote and a producer that ran on a
    wholly absent upstream still validated clean. Every ``GATE_DEGRADE``
    producer now merges this into its artifact, which is what makes the
    arrangement honest — a degraded run can be *finished*, never *clean*.

    Callers merge it unconditionally (``artifact.update(degrade_stamp(...))``);
    a met precondition contributes nothing.
    """
    return check_preconditions(
        key, output_dir, reader=reader, overrides=overrides,
    ).stamp()


def get_spec(key: str) -> PhaseInputSpec:
    """Return the spec for *key* or raise ``KeyError`` with the known keys."""
    try:
        return PHASE_INPUTS[key]
    except KeyError as exc:
        known = ", ".join(sorted(PHASE_INPUTS))
        raise KeyError(f"unknown phase-input key {key!r}; known: {known}") from exc


def input_params(key: str) -> frozenset[str]:
    """The artifact keyword-argument set a phase receives (for parity checks)."""
    return frozenset(get_spec(key).params())


def resolve_paths(key: str, output_dir: Path) -> dict[str, Path]:
    """Map each artifact ``param`` to its default on-disk path under *output_dir*."""
    spec = get_spec(key)
    return {
        a.param: output_dir / a.phase_dir / a.filename for a in spec.artifacts
    }


def load_phase_artifacts(
    key: str,
    output_dir: Path,
    *,
    reader: Callable[[Path], dict],
    overrides: Mapping[str, Path | None] | None = None,
    enforce: bool = True,
) -> dict[str, dict]:
    """Load every declared artifact for *key* into a ``param -> dict`` mapping.

    Both entrypoints call this so neither can silently omit an input. *reader*
    is the entrypoint's own JSON loader (the CLI warns on a parse error, the MCP
    is silent), and *overrides* supplies explicit per-param paths — e.g. the
    CLI's ``--review-prep`` flag — that take precedence over the default path.

    With *enforce* (the default), a :data:`GATE_REFUSE` phase whose required
    inputs are unmet raises :class:`UnmetPreconditions` **before** any artifact
    is read, so it cannot produce a number from a phase that never finished. A
    :data:`GATE_DEGRADE` phase always loads; call :func:`check_preconditions`
    and embed :meth:`PreconditionReport.stamp` in the output artifact.

    *enforce* is a deliberate escape hatch for callers that want the inputs
    without the gate (``--allow-incomplete-upstream``, and the precondition
    tests themselves). It is not a way to silence a gap: the degrade stamp and
    ``validate``'s check on it are independent of this flag.
    """
    spec = get_spec(key)
    ov = overrides or {}
    if enforce:
        enforce_preconditions(
            check_preconditions(key, output_dir, reader=reader, overrides=ov)
        )
    out: dict[str, dict] = {}
    for art in spec.artifacts:
        explicit = ov.get(art.param)
        path = explicit if explicit is not None else output_dir / art.phase_dir / art.filename
        out[art.param] = reader(path)
    return out


def load_phase_artifacts_gated(
    key: str,
    output_dir: Path,
    *,
    reader: Callable[[Path], dict],
    overrides: Mapping[str, Path | None] | None = None,
) -> tuple[dict[str, dict], PreconditionReport]:
    """:func:`load_phase_artifacts` plus the report, for ``GATE_DEGRADE`` producers.

    Returns ``(artifacts, report)`` for a producer that loads its inputs through
    the declared spec and wants the stamp in the same call. Most degrading
    producers assemble their upstream ad hoc and instead call
    :func:`degrade_stamp` at the write site — that is the wiring
    ``tests/test_degrade_stamp.py`` holds every ``GATE_DEGRADE`` spec to. The
    docstring here used to claim the parity test asserted this function was the
    one in use; nothing called it, and no such test existed — which is precisely
    how the degrade half stayed unwired.
    """
    report = check_preconditions(key, output_dir, reader=reader, overrides=overrides)
    enforce_preconditions(report)
    artifacts = load_phase_artifacts(
        key, output_dir, reader=reader, overrides=overrides, enforce=False,
    )
    return artifacts, report
