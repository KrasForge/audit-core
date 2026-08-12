"""Phase 2.13 — the design-level model-checking track, wired (#3362).

The track was built and tested and read by nothing, so these tests pin the
*wiring*: the model is extracted from real p2/p1 artifacts, the specs are written,
the run degrades with a reason when no checker is on PATH, and each output reaches
the phase that was always supposed to consume it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from audit_core.modelcheck import driver as _driver
from audit_core.modelcheck.driver import ModelCheckResult
from audit_core.phases.p2_threat_modeling import design_model_check as dmc

STATE_MACHINE = {
    "machines": [{
        "enumName": "Status",
        "enumMembers": ["Open", "Locked", "Closed"],
        "stateVariable": "status",
        "contract": "Vault",
        "entryState": "Open",
        "terminalStates": [],
        "transitions": [
            {"fromState": "Open", "toState": "Locked", "function": "lock"},
            {"fromState": "Locked", "toState": "Locked", "function": "retryUnlock"},
            {"fromState": "Open", "toState": "Closed", "function": "close"},
        ],
    }],
}

ATTACK_SURFACE = {
    "attackSurface": [
        {"target": "src/Vault.sol", "entryFunctions": ["deposit", "withdraw"]},
    ],
}

INVARIANTS = {
    "accounting": [{
        "id": "INV-001",
        "description": "assets cover debt",
        "expression": "target.totalAssets() >= target.totalDebt()",
    }],
}

THREAT_MODEL = {"trustBoundaries": [{"name": "chainlink oracle price feed"}]}

POLICIES = {"policies": [
    {"id": "P1", "statement": "the fee must not exceed the cap",
     "valueAffecting": True, "checkHint": "open setFee() and confirm"},
    {"id": "P2", "statement": "events are emitted", "valueAffecting": False},
]}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    return tmp_path


def _run(repo: Path, out: Path, **kw):
    defaults = {
        "threat_model": THREAT_MODEL, "invariants": INVARIANTS,
        "expected_policies": POLICIES, "state_machine": STATE_MACHINE,
        "attack_surface": ATTACK_SURFACE, "fingerprint": {},
    }
    defaults.update(kw)
    return dmc.run_design_model_check(repo, output_dir=out, **defaults)


class TestModelExtraction:
    def test_actions_come_from_attack_surface_and_the_state_machine(self):
        model, sources = dmc.build_model(
            "Vault", threat_model=THREAT_MODEL, invariants=INVARIANTS,
            state_machine=STATE_MACHINE, attack_surface=ATTACK_SURFACE)
        names = [a.name for a in model.actions]
        assert "deposit" in names and "withdraw" in names   # attack surface
        assert "lock" in names and "close" in names         # state machine
        assert sources.missing == ()

    def test_state_vars_come_from_the_machine_and_the_invariant_accessors(self):
        model, _ = dmc.build_model(
            "Vault", threat_model=THREAT_MODEL, invariants=INVARIANTS,
            state_machine=STATE_MACHINE, attack_surface=ATTACK_SURFACE)
        names = {v.name for v in model.state_vars}
        assert "status" in names
        assert {"totalAssets", "totalDebt"} <= names

    def test_absent_upstream_narrows_the_model_and_is_recorded(self):
        # A thin model because an upstream producer never ran must not read as
        # "the target has no surface".
        model, sources = dmc.build_model("Vault")
        assert model.actions == () and model.state_vars == ()
        assert "p1_fingerprinting/attack-surface.json" in sources.missing
        assert "p2_threat_modeling/state-machine-analysis.json" in sources.missing

    def test_malformed_upstream_never_raises(self):
        model, sources = dmc.build_model(
            "Vault", threat_model="nope", invariants=["nope"],
            state_machine={"machines": "nope"}, attack_surface=42)
        assert model.actions == ()
        assert sources.missing


class TestProperties:
    def test_value_affecting_policies_become_conformance_properties(self):
        props = dmc.policy_properties(POLICIES)
        assert [p.name for p in props] == ["policy_P1"]
        assert props[0].kind == "conformance"
        assert props[0].description == "the fee must not exceed the cap"

    def test_non_value_affecting_policies_are_not_emitted(self):
        assert all(p.description != "events are emitted"
                   for p in dmc.policy_properties(POLICIES))

    def test_liveness_pair_keys_off_the_model_state(self):
        model, _ = dmc.build_model(
            "Vault", invariants={"accounting": [
                {"expression": "target.balance() > 0 and target.paused()"}]})
        names = {p.name for p in dmc.liveness_properties(model)}
        assert names == {"funds_recoverable", "no_permanent_lock"}


class TestSpecGeneration:
    def test_property_defs_are_folded_into_the_quint_module(self):
        # The runner invokes `verify --invariant <name>`, so a spec that does not
        # define <name> cannot answer. The defs must land INSIDE the module.
        props = dmc.policy_properties(POLICIES)
        text = dmc.quint_spec(STATE_MACHINE, props, (), name="Vault")
        assert "temporal policy_P1 =" in text
        assert text.rstrip().endswith("}")
        assert text.index("temporal policy_P1") < text.rstrip().rindex("}")

    def test_reachability_defs_are_folded_in_too(self):
        from audit_core.modelcheck import ctl

        reports = ctl.check_state_machines(STATE_MACHINE)
        text = dmc.quint_spec(STATE_MACHINE, [], reports, name="Vault")
        for name in ctl.reachability_invariant_names(reports):
            assert f"val {name} =" in text


class TestRun:
    def test_specs_are_written_even_with_no_checker(self, repo: Path, tmp_path: Path):
        out = tmp_path / "out"
        result = _run(repo, out)
        assert (out / dmc.TLA_SPEC).is_file()
        assert (out / dmc.QUINT_SPEC).is_file()
        assert set(result.specs) >= {dmc.TLA_SPEC, dmc.QUINT_SPEC}

    def test_spec_paths_are_recorded_relative_to_the_output_root(
        self, repo: Path, tmp_path: Path,
    ):
        # The artifact is client-facing: an absolute path would carry the
        # auditor's home directory and container layout into the report.
        out = tmp_path / "out" / "p2_threat_modeling"
        result = _run(repo, out)
        assert result.specs[dmc.TLA_SPEC] == f"p2_threat_modeling/{dmc.TLA_SPEC}"
        assert not any(p.startswith("/") for p in result.specs.values())

    def test_no_checker_degrades_with_a_reason_and_still_ships(
        self, repo: Path, tmp_path: Path, monkeypatch,
    ):
        # Both bindings, not just this module's. `dmc` imported
        # `available_checker` by value, but the per-property results come from
        # `driver.run_check`, which probes PATH again through the driver's own
        # binding. Patching only `dmc`'s made the top-level status `skipped`
        # while each individual result still shelled out to a real quint, so on
        # a host that has quint installed the per-result `skippedReason` this
        # test is about was absent and the test failed. (#2082 seam)
        monkeypatch.setattr(dmc, "available_checker", lambda: None)
        monkeypatch.setattr(_driver, "available_checker", lambda: None)
        result = _run(repo, tmp_path / "out")
        assert result.status == "skipped"
        assert "no model checker" in result.skippedReason
        # Empty is not clean: the properties and the reachability verdicts are
        # still produced, and every checker result carries its own reason.
        assert result.properties
        assert result.reachability
        assert all(r.get("skippedReason") for r in result.results)

    def test_skip_tools_is_recorded_as_a_skip_not_a_pass(
        self, repo: Path, tmp_path: Path,
    ):
        result = _run(repo, tmp_path / "out", skip_tools=True)
        assert result.status == "skipped"
        assert "skip-tools" in result.skippedReason

    def test_reachability_flags_the_permanent_lock_with_no_binary(
        self, repo: Path, tmp_path: Path,
    ):
        result = _run(repo, tmp_path / "out")
        states = [x["state"] for x in result.permanentLockLeads]
        assert states and set(states) == {"Locked"}
        assert result.summary["permanentLockLeads"] == len(result.permanentLockLeads)

    def test_interleaving_spec_written_when_the_adversary_can_move_an_oracle(
        self, repo: Path, tmp_path: Path,
    ):
        out = tmp_path / "out"
        _run(repo, out)
        assert (out / dmc.INTERLEAVING_SPEC).is_file()

    def test_missing_everything_still_produces_an_artifact(
        self, repo: Path, tmp_path: Path,
    ):
        result = dmc.run_design_model_check(repo, output_dir=tmp_path / "out")
        assert result.status == "skipped"
        assert result.modelSources["missingUpstream"]

    def test_an_empty_model_is_a_refusal_even_with_a_checker_installed(
        self, repo: Path, tmp_path: Path, monkeypatch,
    ):
        """0 state vars + 0 actions is never `run`, whatever is on PATH.

        The regression this pins: `status` was `run` here, meaning the summary
        line read "the design model check ran" and `violated: 0` next to it,
        for a pass that asked no question at all. It only looked correct
        because the no-checker-on-PATH branch masked it, so the same repo
        reported `skipped` in a bare CI container and `run` on any machine with
        quint installed. Pinning it with a checker forced present is the point
        — the previous version of this assertion passed for the wrong reason.
        (#3408)
        """
        monkeypatch.setattr(dmc, "available_checker", lambda: "quint")
        monkeypatch.setattr(_driver, "available_checker", lambda: "quint")
        result = dmc.run_design_model_check(repo, output_dir=tmp_path / "out")
        assert result.status == "skipped"
        assert "the extraction produced no model" in result.skippedReason
        # The reason names the upstream that was missing, so the reader knows
        # which producer to run rather than that "something" was absent.
        assert result.modelSources["missingUpstream"]
        assert "missing upstream artifact(s)" in result.skippedReason

    def test_artifact_is_json_serialisable(self, repo: Path, tmp_path: Path):
        json.dumps(_run(repo, tmp_path / "out").to_dict())


class TestHandOffs:
    """The two edges the track existed for and nothing consumed."""

    _VIOLATED = ModelCheckResult(
        tool="quint", status="violated", invariant="solvency",
        counterexample=({"action": "deposit"}, {"action": "withdraw"}),
    )
    _HELD = ModelCheckResult(tool="quint", status="holds", invariant="conservation")

    def test_counterexample_becomes_a_poc_seed_with_a_scaffold(self):
        seeds = dmc.poc_seeds([self._VIOLATED], contract="Vault")
        assert len(seeds) == 1
        assert seeds[0]["invariant"] == "solvency"
        assert seeds[0]["steps"] == ["deposit", "withdraw"]
        assert "contract Exploit_solvency is Test" in seeds[0]["scaffold"]
        assert seeds[0]["source"] == "design-model-check"

    def test_a_held_result_yields_no_poc_seed(self):
        assert dmc.poc_seeds([self._HELD]) == []

    def test_reachability_corroboration_skips_with_a_reason_when_unwritten(self):
        from audit_core.modelcheck import ctl

        reports = ctl.check_state_machines(STATE_MACHINE)
        results = dmc.corroborate_reachability(reports, None)
        assert results
        assert all(r.status == "skipped" and r.skipped_reason for r in results)

    def test_no_flagged_state_means_no_corroboration_calls(self):
        from audit_core.modelcheck import ctl

        healthy = {"machines": [{
            "enumMembers": ["Open", "Locked", "Closed"],
            "entryState": "Open",
            "transitions": [
                {"fromState": "Open", "toState": "Locked", "function": "lock"},
                {"fromState": "Locked", "toState": "Open", "function": "unlock"},
                {"fromState": "Open", "toState": "Closed", "function": "close"},
            ],
        }]}
        reports = ctl.check_state_machines(healthy)
        assert dmc.corroborate_reachability(reports, "spec.qnt") == []


class TestPhase6Edge:
    """The counterexample-to-PoC edge (#2088), now that p6 reads it."""

    def test_poc_seeds_become_exploit_candidates(self):
        from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
            ingest_candidates,
        )

        design = {"pocSeeds": [
            {"invariant": "solvency", "steps": ["deposit", "withdraw"]},
        ]}
        candidates = ingest_candidates({}, {}, None, None, design)
        assert len(candidates) == 1
        assert candidates[0].title == "Design-level violation of solvency"
        assert candidates[0].sourcePhase == "2M"
        assert candidates[0].attackPath == "deposit then withdraw"

    def test_absent_design_artifact_is_a_no_op(self):
        from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
            ingest_candidates,
        )

        assert ingest_candidates({}, {}, None, None, None) == []
        assert ingest_candidates({}, {}, None, None, {}) == []

    def test_doctor_excludes_the_design_id_space_from_the_p4_join(self):
        # `sourceId` here is the violated property, not a p4 finding id: the bug
        # was found in the protocol model before anybody read the code. Joining
        # it against findings.json compares namespaces that never intersect,
        # which reported a 0%-hit-rate RED and gated CI on a healthy run (#2377).
        from audit_core.doctor import _FOREIGN_TO_P4_FINDINGS, _collect_ids

        assert "2m" in _FOREIGN_TO_P4_FINDINGS
        payload = {"findings": [
            {"sourcePhase": "2M", "sourceId": "solvency"},
            {"sourcePhase": "4.x", "sourceId": "F-001"},
        ]}
        assert _collect_ids(
            payload, "findings", "sourceId",
            foreign_source_phases=_FOREIGN_TO_P4_FINDINGS) == ["F-001"]


class TestCliSurface:
    """CLI ⇄ MCP parity, and that the subcommand actually writes its artifact."""

    def test_subcommand_is_registered_with_its_alias(self):
        from audit_core.cli import _subparser_action, build_parser

        choices = _subparser_action(build_parser(include_packs=False)).choices
        assert "design-model-check" in choices
        assert choices["dmc"] is choices["design-model-check"]

    def test_end_to_end_writes_the_json_and_the_md_sibling(
        self, repo: Path, tmp_path: Path, capsys,
    ):
        from audit_core.cli import build_parser

        out = tmp_path / "out"
        p2 = out / "p2_threat_modeling"
        p2.mkdir(parents=True)
        (p2 / "state-machine-analysis.json").write_text(json.dumps(STATE_MACHINE))
        (p2 / "invariants.json").write_text(json.dumps(INVARIANTS))
        (p2 / "expected-policies.json").write_text(json.dumps(POLICIES))
        (p2 / "threat-model.json").write_text(json.dumps(THREAT_MODEL))
        p1 = out / "p1_fingerprinting"
        p1.mkdir(parents=True)
        (p1 / "attack-surface.json").write_text(json.dumps(ATTACK_SURFACE))

        args = build_parser(include_packs=False).parse_args(
            ["design-model-check", str(repo), "--output-dir", str(out)])
        args.func(args)
        capsys.readouterr()

        written = json.loads((p2 / "design-model-check.json").read_text())
        assert written["reachability"]
        # One lead per (property, state): `no_permanent_lock` and
        # `funds_recoverable` both quantify over the same state set. The p5
        # lowering is where they collapse into one code-level check.
        assert {x["state"] for x in written["permanentLockLeads"]} == {"Locked"}
        # A GATE_DEGRADE producer running on a complete upstream carries no stamp.
        assert "incomplete" not in written
        assert (p2 / "design-model-check.md").is_file()

    def test_degraded_upstream_stamps_the_artifact(
        self, repo: Path, tmp_path: Path, capsys,
    ):
        # Every declared input absent: the producer still runs (a thin model is
        # still useful) but the artifact must say so, or an empty reachability
        # section reads as a design with no permanent locks.
        from audit_core.cli import build_parser

        out = tmp_path / "out"
        args = build_parser(include_packs=False).parse_args(
            ["design-model-check", str(repo), "--output-dir", str(out)])
        args.func(args)
        capsys.readouterr()

        written = json.loads(
            (out / "p2_threat_modeling" / "design-model-check.json").read_text())
        assert written["incomplete"]["phase"] == "design_model_check"
        assert "p2_threat_modeling/state-machine-analysis.json" in (
            written["incomplete"]["missingUpstream"])


class TestPropertyDedup:
    def test_no_permanent_lock_is_emitted_once(self):
        # `property_library`'s `unpause_reachable` IS `no_permanent_lock` under
        # another spelling, and `liveness_properties` emits it directly when the
        # model has a pause-shaped variable. Two `temporal no_permanent_lock = …`
        # defs in one Quint module is not a valid spec.
        model, _ = dmc.build_model(
            "Vault", invariants={"accounting": [
                {"expression": "target.paused() and target.balance() > 0"}]})
        props = dmc.dedup_properties(
            dmc.property_library(model) + dmc.liveness_properties(model))
        names = [p.name for p in props]
        assert len(names) == len(set(names))
        assert names.count("no_permanent_lock") == 1

    def test_multi_machine_spec_coverage_gap_is_recorded(self, repo: Path, tmp_path: Path):
        # A spec that models one of two machines must not read as full coverage.
        second = {**STATE_MACHINE["machines"][0], "enumName": "Phase",
                  "stateVariable": "phase"}
        result = _run(
            repo, tmp_path / "out",
            state_machine={"machines": [STATE_MACHINE["machines"][0], second]})
        assert result.summary["stateMachines"] == 2
        assert "1 of 2 state machine(s)" in result.notes
        # The reachability pass covers both, because it needs no spec.
        assert result.summary["reachabilityQueries"] == 4

    def test_single_machine_carries_no_coverage_note(self, repo: Path, tmp_path: Path):
        assert _run(repo, tmp_path / "out").notes == ""

    def test_dedup_keeps_the_first_occurrence(self):
        from audit_core.modelcheck.properties import TemporalProperty

        first = TemporalProperty("p", "safety", "A")
        second = TemporalProperty("p", "safety", "B")
        assert dmc.dedup_properties([first, second]) == [first]


# ── #3408: a model that decides nothing must say so ─────────────────────────


# The reported artifact: 32 actions, every guard TRUE, every effect empty, and
# zero transitions — because the only action source was attack-surface function
# names, which carry neither.
_NAMES_ONLY_SURFACE = {
    "attackSurface": [
        {"target": "contracts/Auction.sol",
         "entryFunctions": ["startAuction", "bondForRebalance", "settleAuction"]},
    ],
}


class TestAVacuousModelIsNotAPass:
    def test_a_names_only_model_is_reported_degraded(self, repo, tmp_path):
        # `no_deadlock` holds trivially when every action is always enabled, and
        # every safety property holds trivially when no action writes a state
        # var, so "violated: 0" is guaranteed a priori and is evidence of
        # nothing. An honest refusal beats a vacuous pass.
        result = _run(repo, tmp_path, state_machine={},
                      attack_surface=_NAMES_ONLY_SURFACE, invariants={})
        assert result.model["actions"]
        assert result.status == "degraded"
        assert "not decisive" in result.skippedReason
        assert result.summary["decisiveActions"] == 0

    def test_a_state_machine_supplies_guards_and_effects(self, repo, tmp_path):
        # The state machine is the one upstream artifact that knows what a
        # function does, and it was read for names only.
        result = _run(repo, tmp_path, attack_surface=_NAMES_ONLY_SURFACE)
        by_name = {a["name"]: a for a in result.model["actions"]}
        assert by_name["lock"]["effect"], "the transition's effect must survive"
        assert by_name["lock"]["guard"] != "TRUE"
        assert result.summary["decisiveActions"] > 0
        assert result.status != "degraded"

    def test_the_state_machine_wins_the_merge(self):
        # A function named in both sources must keep its semantics: the attack
        # surface knows names only, and it used to win.
        overlapping = {"attackSurface": [
            {"target": "src/Vault.sol", "entryFunctions": ["lock", "deposit"]}]}
        model, sources = dmc.build_model(
            "Vault", state_machine=STATE_MACHINE, attack_surface=overlapping)
        lock = next(a for a in model.actions if a.name == "lock")
        assert lock.effect
        assert sources.decisive_actions >= 1


class TestTheSkippedReasonDescribesWhatRan:
    def test_it_does_not_claim_reachability_verdicts_it_never_produced(
        self, repo, tmp_path,
    ):
        # The old string promised "the keyless reachability verdicts were
        # produced" whenever the binary was absent, while the same artifact
        # carried `reachability: []` and `reachabilityQueries: 0`. A reader who
        # trusts it concludes the AG(EF exit) question was asked and came back
        # clean; it was never asked.
        result = _run(repo, tmp_path, state_machine={},
                      attack_surface=_NAMES_ONLY_SURFACE)
        assert result.summary["reachabilityQueries"] == 0
        assert "no keyless reachability query ran" in result.skippedReason
        assert "unasked, not answered" in result.skippedReason

    def test_it_counts_the_queries_that_did_run(self, repo, tmp_path):
        result = _run(repo, tmp_path)
        assert result.summary["reachabilityQueries"] > 0
        assert "reachability quer" in result.skippedReason or result.status == "run"

    def test_a_fully_healthy_run_carries_no_over_claim(self, repo, tmp_path):
        result = _run(repo, tmp_path)
        # Whatever it says, it never says a query ran that did not.
        ran = result.summary["reachabilityRun"]
        total = result.summary["reachabilityQueries"]
        assert ran <= total


class TestStateVarsAreCheckedAgainstRealMembers:
    def test_a_member_the_target_lacks_is_dropped(self):
        # `convertToAssets` / `totalAssets` came from 4626 boilerplate on a
        # target that has neither, and the emitted safety property was a formula
        # over symbols with no referent.
        fingerprint = {"abiFingerprints": [{"recoveredABI": [
            {"name": "mintTo"}, {"name": "burn"}, {"name": "totalSupply"}]}]}
        invariants = {"accounting": [{
            "id": "acc-3",
            "expression": ("target.convertToAssets(target.totalSupply()) "
                           "<= target.totalAssets()"),
        }]}
        model, sources = dmc.build_model(
            "Basket", invariants=invariants, fingerprint=fingerprint)
        names = {v.name for v in model.state_vars}
        assert "convertToAssets" not in names
        assert "totalAssets" not in names
        assert "totalSupply" in names
        assert set(sources.rejected_state_vars) == {"convertToAssets", "totalAssets"}

    def test_an_unknown_member_set_drops_nothing(self):
        # An attack surface lists *entry* functions, so a view accessor is
        # legitimately absent from it — using it to establish the member set
        # would reject every real accessor. No fingerprint means unknown, and
        # unknown means withhold.
        model, sources = dmc.build_model(
            "Vault", invariants=INVARIANTS, attack_surface=ATTACK_SURFACE)
        names = {v.name for v in model.state_vars}
        assert {"totalAssets", "totalDebt"} <= names
        assert sources.rejected_state_vars == ()

    def test_the_attack_surface_widens_a_known_set(self):
        from audit_core.phases.p2_threat_modeling.target_surface import (
            target_members,
        )

        fingerprint = {"abiFingerprints": [{"recoveredABI": [{"name": "totalAssets"}]}]}
        assert target_members(fingerprint, ATTACK_SURFACE) == {
            "totalAssets", "deposit", "withdraw"}
        # …but never establishes one on its own.
        assert target_members({}, ATTACK_SURFACE) == set()

    def test_the_drop_is_recorded_where_an_operator_reads_it(self, repo, tmp_path):
        fingerprint = {"abiFingerprints": [{"recoveredABI": [{"name": "lock"}]}]}
        result = _run(repo, tmp_path, fingerprint=fingerprint)
        assert result.modelSources["rejectedStateVars"]
        assert "does not have" in result.skippedReason


# ── #3641: the emitted .qnt must be something quint can parse ─────────────


class TestTheGeneratedSpecIsValidQuint:
    """quint 0.32.0 was installed, selected, and returned `status: "error"`
    for all 19 properties: a TLA `[]` operator took the whole module down on a
    parse error, and the survivors named `enabled(...)` arguments and
    `Policy_*` predicates the spec never declares. The summary counted the 19
    errors as `checked` with `violated: 0, holds: 0, skipped: 0`, so an
    all-error run was arithmetically indistinguishable from a clean one.
    """

    POLICIES = {"policies": [
        {"id": "EP-001", "statement": "fees accrue to the treasury",
         "valueAffecting": True},
        {"id": "EP-002", "statement": "shares never inflate",
         "valueAffecting": True},
    ]}
    MACHINE = {"machines": [{
        "enumName": "S", "states": ["idle", "live"],
        "transitions": [{"action": "go", "from": "idle", "to": "live"}],
    }]}

    def _spec(self):
        from audit_core.modelcheck.model_check import ordering_independent
        from audit_core.modelcheck.properties import no_deadlock
        from audit_core.phases.p2_threat_modeling.design_model_check import (
            policy_properties,
            quint_spec,
        )

        props = [
            ordering_independent("price"),
            no_deadlock(["go", "getMetadata"], declared={"go", "init", "step"}),
            *policy_properties(self.POLICIES),
        ]
        return quint_spec(self.MACHINE, props, ())

    def _temporal_defs(self, text):
        return re.findall(r"^\s*temporal\s+(\w+)\s*=\s*(.+)$", text, re.M)

    def test_no_tla_box_operator_reaches_the_module(self):
        """`[]` is TLA; Quint spells it `always(...)`, which every other
        property in the same file already did. Quint aborts on the first parse
        error, so this one line returned `error` for all 19."""
        assert "[](" not in self._spec()

    def test_every_enabled_argument_is_a_declared_action(self):
        text = self._spec()
        declared = set(re.findall(r"^\s*action\s+(\w+)\s*=", text, re.M))
        used = set()
        for _name, formula in self._temporal_defs(text):
            used |= set(re.findall(r"enabled\((\w+)\)", formula))
        assert used <= declared, f"undeclared: {sorted(used - declared)}"

    def test_no_temporal_def_references_an_undefined_predicate(self):
        """`always(Policy_EP_001)` with `Policy_EP_001` undefined is a QNT404;
        17 of one run's 19 results were exactly this."""
        text = self._spec()
        defined = set(re.findall(r"^\s*(?:val|def|pure def)\s+(\w+)", text, re.M))
        referenced = set()
        for _name, formula in self._temporal_defs(text):
            referenced |= set(
                re.findall(r"\b(Policy_\w+|OrderingIndependent)\b", formula))
        assert referenced <= defined, f"undefined: {sorted(referenced - defined)}"

    def test_an_uncheckable_property_survives_as_a_comment(self):
        """Omitted from the module so it cannot break the parse, kept visible
        so a human reading the spec still sees the question was asked."""
        text = self._spec()
        assert "NOT CHECKED:" in text
        assert "Policy_EP_001" in text  # present, but commented

    def test_uncheckable_properties_are_skipped_not_sent_to_the_checker(self):
        from audit_core.modelcheck.model_check import (
            check_properties,
            ordering_independent,
        )

        [res] = check_properties("/nonexistent.qnt", [ordering_independent("p")])
        assert res.status == "skipped"
        assert "OrderingIndependent" in res.skipped_reason


class TestTheSummaryHasADenominatorForError:
    def test_errors_are_counted(self):
        from audit_core.modelcheck.driver import ModelCheckResult
        from audit_core.modelcheck.model_check import _summarise

        results = [ModelCheckResult(tool="quint", status="error", invariant=f"p{i}")
                   for i in range(19)]
        summary = _summarise(results)
        assert summary["checked"] == 19
        assert summary["errors"] == 19

    def test_the_parts_add_up_to_checked(self):
        """`{checked: 19, violated: 0, holds: 0, skipped: 0}` — 19 checked and
        0 accounted for — read exactly like a clean sheet."""
        from audit_core.modelcheck.driver import ModelCheckResult
        from audit_core.modelcheck.model_check import _summarise

        results = [
            ModelCheckResult(tool="quint", status="holds", invariant="a"),
            ModelCheckResult(tool="quint", status="violated", invariant="b"),
            ModelCheckResult(tool="quint", status="skipped", invariant="c"),
            ModelCheckResult(tool="quint", status="error", invariant="d"),
        ]
        s = _summarise(results)
        assert s["violated"] + s["holds"] + s["skipped"] + s["errors"] == s["checked"]
        assert s["unaccounted"] == 0

    def test_an_unnamed_status_shows_up_as_unaccounted(self):
        """The backstop: a new status cannot silently reopen the same hole."""
        from audit_core.modelcheck.driver import ModelCheckResult
        from audit_core.modelcheck.model_check import _summarise

        s = _summarise([ModelCheckResult(tool="x", status="weird", invariant="a")])
        assert s["unaccounted"] == 1
