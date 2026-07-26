"""Golden fixtures and wiring for the Phase-5D incentive-simulation engine."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p5_dynamic_analysis.incentive_simulation import (
    fold_into_test_results,
    run_incentive_simulation,
)

LENDING_FP = {"category": "lending"}
BRIDGE_TM = {"topBugClasses": [{"bugClass": "22.7", "rationale": "trusted set"}]}


def _ids(result: dict) -> set[str]:
    return {s["id"] for s in result["strategies"]}


def test_lending_surfaces_first_mover_exit(tmp_path):
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP)
    assert r["status"] == "run"
    assert r["protocolType"] == "lending"
    assert "first-mover-exit" in _ids(r)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["bugClass"] == "22.4"
    assert s["honestIsDominant"] is False
    assert s["profitDelta"] > 0
    assert s["adversarialPayoff"] > s["honestPayoff"]


def test_threat_model_activates_corruption_budget(tmp_path):
    # No fingerprint category, but the threat model flags a class-22 row.
    r = run_incentive_simulation(tmp_path, threat_model=BRIDGE_TM)
    assert "corruption-budget" in _ids(r)


def test_value_flow_marker_activates(tmp_path):
    r = run_incentive_simulation(
        tmp_path, value_flow={"rewardRoutes": ["gauge emission sink"]})
    assert "reward-gaming" in _ids(r)


def test_fee_only_in_value_flow_keys_does_not_activate_reward_gaming(tmp_path):
    # feeExtractionPoints / feeRates are field NAMES present in every
    # value-flow.json; matching the "fee" marker against the dumped keys fired
    # a spurious reward-gaming candidate on every run. (#1141)
    r = run_incentive_simulation(
        tmp_path,
        fingerprint={"category": "nft-marketplace"},  # neutral, no reward-gaming
        value_flow={"feeExtractionPoints": ["contract-a"], "feeRates": {"tier1": 30}},
    )
    assert "reward-gaming" not in _ids(r)


def test_value_flow_marker_matches_scalar_number_values(tmp_path):
    # Numeric leaves still contribute, but keys never do.
    r = run_incentive_simulation(
        tmp_path, value_flow={"routes": ["gauge"]})
    assert "reward-gaming" in _ids(r)


def test_no_inputs_is_planned_and_empty(tmp_path):
    r = run_incentive_simulation(tmp_path)
    assert r["status"] == "planned"
    assert r["strategies"] == []
    assert r["templatesEvaluated"] == 0


def test_unrelated_category_surfaces_nothing(tmp_path):
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "nft-marketplace"})
    assert r["status"] == "run"
    assert r["strategies"] == []


def test_every_strategy_names_a_class22_row_and_trace(tmp_path):
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "restaking"})
    assert r["strategies"]
    for s in r["strategies"]:
        assert s["bugClass"].startswith("22.")
        assert s["trace"] and s["trace"][0]["actor"]
        # No economic signal was supplied (bare fingerprint), so every surfaced
        # row rests on the adversarial _DEFAULTS and is marked as such (#1679).
        assert s["confidence"] == "default-assumption"


def test_fold_into_test_results_appends_adversarial_runs(tmp_path):
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP)
    folded = fold_into_test_results(None, r)
    runs = [x for x in folded["testRuns"] if x["tool"] == "incentive-simulation"]
    assert runs
    assert runs[0]["method"] == "adversarial"
    assert runs[0]["property"] == "22.4"
    assert "lane: incentive-simulation" in runs[0]["notes"]


def _seed_fingerprint(outdir: Path, category: str) -> None:
    fp_dir = outdir / "p1_fingerprinting"
    fp_dir.mkdir(parents=True)
    (fp_dir / "fingerprint.json").write_text(json.dumps({"category": category}))


def test_cli_writes_artifact(tmp_path, monkeypatch):
    outdir = tmp_path / "out"
    _seed_fingerprint(outdir, "lending")
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "incentive-sim", str(tmp_path), "--output-dir", str(outdir)])
    main()
    data = json.loads(
        (outdir / "p5_dynamic_analysis" / "incentive-simulation.json").read_text())
    assert data["protocolType"] == "lending"
    assert any(s["id"] == "first-mover-exit" for s in data["strategies"])
    # candidates are also folded into test-results.json
    tr = json.loads(
        (outdir / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert any(run["tool"] == "incentive-simulation" for run in tr["testRuns"])


def test_mcp_tool_writes(tmp_path):
    from audit_core.mcp_server import incentive_sim

    outdir = tmp_path / "out"
    _seed_fingerprint(outdir, "restaking")
    asyncio.run(incentive_sim(str(tmp_path), str(outdir)))
    data = json.loads(
        (outdir / "p5_dynamic_analysis" / "incentive-simulation.json").read_text())
    assert data["strategies"]


def test_render_markdown():
    from audit_core.render import render

    r = run_incentive_simulation(Path("."), fingerprint=LENDING_FP)
    md = render("incentive-simulation.json", r)
    assert "Incentive / Agent-Strategy Simulation" in md
    assert "22.4" in md


def test_artefact_passes_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    res = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP)
    (p5 / "incentive-simulation.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("incentive-simulation.json")
        and i["severity"] == "error"
    ]
    assert bad == []


# -- #1679 honest gating: default-assumption vs evidence-backed candidate ----


def test_bare_fingerprint_marks_default_assumption_not_candidate(tmp_path):
    # No economic signal is supplied and no upstream phase emits one, so the
    # first-mover-exit row fires only on the adversarial _DEFAULTS. It must NOT be
    # presented as an evidence-driven finding — it is marked "default-assumption".
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["confidence"] == "default-assumption"
    assert s["profitDelta"] > 0            # it still surfaces (delta > 0)...
    assert s["honestIsDominant"] is False  # ...as a hypothesis to verify
    # the engine notes flag that some rows rest on default assumptions
    assert "default-assumption" in r["notes"]
    assert "rest on default assumptions" in r["notes"]


def test_supplied_param_promotes_to_candidate(tmp_path):
    # The SAME row, once an explicit --params supplies its payoff signal, becomes
    # a firm evidence-backed candidate rather than a default assumption.
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, params={"backingRatio": 0.5})
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["confidence"] == "candidate"
    assert s["parameters"]["backingRatio"] == 0.5
    assert s["profitDelta"] > 0


def test_signal_from_artefact_also_promotes_to_candidate(tmp_path):
    # Evidence need not come from --params: a numeric signal carried by any
    # upstream artefact (here invariants.json) is equally evidence-backing.
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, invariants={"backingRatio": 0.6})
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["confidence"] == "candidate"


def test_default_assumption_row_still_folds_and_carries_fidelity(tmp_path):
    # A default-assumption row is still surfaced (not dropped): it keeps its trace,
    # fidelity model, and folds into test-results — it is only *marked*, so the
    # 4.5 lane sees the hypothesis but knows it rests on defaults.
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["confidence"] == "default-assumption"
    assert s["fidelityModel"]              # fidelity model still attached
    folded = fold_into_test_results(None, r)
    assert any(
        run["property"] == "22.4" for run in folded["testRuns"]
        if run["tool"] == "incentive-simulation")


def test_actors_json_alone_does_not_promote_first_mover(tmp_path):
    # #1822: nActors (from actors.json) is a *reported* parameter of
    # first-mover-exit but does not move its profit at the default backing —
    # min(1, backing·n) − min(1, backing) is n-independent for n≥2. So an
    # actors.json that only supplies nActors must NOT masquerade as evidence;
    # the row stays a default-assumption because backingRatio (the real driver)
    # was never supplied. actors.json still sets the reported actor count.
    actors = {"actors": [{"name": n} for n in ("a", "b", "c", "d")]}
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP, actors=actors)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["confidence"] == "default-assumption"
    assert s["actors"] == 4  # count still derived from actors.json


def test_backing_ratio_signal_promotes_first_mover(tmp_path):
    # #1822: the real profit driver of first-mover-exit is backingRatio; a
    # supplied backingRatio (here via actors.json's sibling param path) promotes
    # it to a firm evidence-backed candidate.
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP,
        actors={"actors": [{"name": n} for n in ("a", "b", "c", "d")]},
        params={"backingRatio": 0.5})
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["confidence"] == "candidate"


def test_partial_signal_only_promotes_its_own_row(tmp_path):
    # Supplying one signal promotes only the row(s) it drives; other activated
    # rows resting on defaults stay marked default-assumption.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "restaking"},
        params={"yieldCoverage": 0.30})
    by_id = {s["id"]: s for s in r["strategies"]}
    assert by_id["tokenomics-solvency"]["confidence"] == "candidate"
    assert by_id["first-mover-exit"]["confidence"] == "default-assumption"
    assert by_id["corruption-budget"]["confidence"] == "default-assumption"


def test_rational_deviation_is_always_evidence_backed_when_it_fires(tmp_path):
    # deviationGain defaults to 0 (genuinely gated), so rational-deviation can only
    # surface once a real signal makes it fire — it is therefore never a
    # default-assumption row.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "amm"}, params={"deviationGain": 0.3})
    s = next(x for x in r["strategies"] if x["id"] == "rational-deviation")
    assert s["confidence"] == "candidate"


# -- deepened engine: input-sensitivity, multi-agent, multi-step -------------


def test_overcollateralized_backing_suppresses_first_mover(tmp_path):
    # A fully / over-collateralized pool: exiting first no longer beats waiting.
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, params={"backingRatio": 1.2})
    assert r["templatesEvaluated"] >= 1  # the template was evaluated...
    assert "first-mover-exit" not in _ids(r)  # ...but honest was dominant


def test_single_actor_has_no_bank_run(tmp_path):
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, params={"nActors": 1})
    assert "first-mover-exit" not in _ids(r)


def test_high_security_budget_suppresses_corruption(tmp_path):
    r = run_incentive_simulation(
        tmp_path, threat_model=BRIDGE_TM, params={"securityBudgetRatio": 1.0})
    assert "corruption-budget" not in _ids(r)


def test_reflexive_is_a_two_step_strategy(tmp_path):
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "algorithmic"})
    s = next(x for x in r["strategies"] if x["id"] == "reflexive-collateral")
    actions = [step["action"] for step in s["trace"]]
    assert actions == ["short", "trigger-liquidation"]


def test_low_reflexivity_suppresses_reflexive_only(tmp_path):
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "algorithmic"},
        params={"reflexivity": 0.0})
    ids = _ids(r)
    assert "reflexive-collateral" not in ids
    assert "first-mover-exit" in ids  # unrelated template still surfaces


def test_strategy_reports_params_actors_and_assumption(tmp_path):
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["actors"] == 3
    assert "backingRatio" in s["parameters"]
    assert s["assumption"]


def test_actor_count_derived_from_actors_json(tmp_path):
    # actors.json (a documented 5D input) drives the N-actor bank-run count,
    # not the hardcoded default of 3. (#1140)
    actors = {"actors": [{"name": n} for n in ("a", "b", "c", "d", "e")]}
    r = run_incentive_simulation(tmp_path, fingerprint=LENDING_FP, actors=actors)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["actors"] == 5


def test_params_nactors_still_overrides_actors_json(tmp_path):
    # explicit --params keeps precedence over the actors.json-derived count.
    actors = {"actors": [{"name": n} for n in ("a", "b", "c", "d", "e")]}
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, actors=actors, params={"nActors": 1})
    assert "first-mover-exit" not in _ids(r)  # single actor → no bank run


def test_real_yield_suppresses_tokenomics_solvency(tmp_path):
    # A staking protocol whose rewards are fully funded by real yield: the
    # early-cohort exit no longer extracts from the last cohort, so the
    # tokenomics-solvency (22.11) candidate must NOT fire. Previously the payoff
    # was hardcoded 0.40/-0.40 (profitDelta always 0.80), firing unconditionally
    # on every staking protocol. (#1145)
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "staking"},
        params={"yieldCoverage": 1.0})
    assert r["templatesEvaluated"] >= 1  # the template was evaluated...
    assert "tokenomics-solvency" not in _ids(r)  # ...but honest was dominant


def test_tokenomics_solvency_fires_when_inflow_funded(tmp_path):
    # With a real inflow/yield signal indicating a solvency gap (rewards only
    # partly funded by real yield), the candidate surfaces.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "staking"},
        params={"yieldCoverage": 0.30})
    assert "tokenomics-solvency" in _ids(r)


def test_tokenomics_solvency_profit_is_driven_by_signal_not_constant(tmp_path):
    # profitDelta must track the yieldCoverage signal, not be a constant 0.80.
    high = run_incentive_simulation(
        tmp_path, fingerprint={"category": "staking"},
        params={"yieldCoverage": 0.30})
    low = run_incentive_simulation(
        tmp_path, fingerprint={"category": "staking"},
        params={"yieldCoverage": 0.80})
    s_high = next(x for x in high["strategies"] if x["id"] == "tokenomics-solvency")
    s_low = next(x for x in low["strategies"] if x["id"] == "tokenomics-solvency")
    # a larger inflow-funded gap (lower coverage) => a larger profit delta
    assert s_high["profitDelta"] > s_low["profitDelta"]
    # the signal is reported and drives the payoff (not the old constant 0.80)
    assert s_high["parameters"]["yieldCoverage"] == 0.30
    assert s_high["profitDelta"] == round(2 * (1.0 - 0.30), 4)


def test_params_override_flows_through_cli(tmp_path, monkeypatch):
    outdir = tmp_path / "out"
    _seed_fingerprint(outdir, "lending")
    params_file = tmp_path / "params.json"
    params_file.write_text(json.dumps({"backingRatio": 1.5}))
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "incentive-sim", str(tmp_path),
         "--output-dir", str(outdir), "--params", str(params_file)])
    main()
    data = json.loads(
        (outdir / "p5_dynamic_analysis" / "incentive-simulation.json").read_text())
    # over-collateralized: the run is not profitable, so nothing surfaces
    assert data["strategies"] == []


# -- posture B + C: scaffold harnesses + gated fork validation ---------------


def test_degraded_path_writes_scaffold_and_marks_unknown(tmp_path, monkeypatch):
    # No forge/anvil/echidna on PATH → a harness scaffold IS still written
    # (posture C), and posture B must degrade to "unknown", never "reproduced".
    from audit_core.phases.p5_dynamic_analysis import sim_harness

    monkeypatch.setattr(sim_harness, "which", lambda _name: False)
    outdir = tmp_path / "out"
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, output_dir=outdir)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    # posture C: a scaffold was written and recorded on the strategy
    assert s["harnessPath"]
    harness = tmp_path / s["harnessPath"]
    assert harness.exists()
    # posture B: no toolchain → unknown + degraded, and NEVER a false repro/clean
    assert s["forkValidation"] == "unknown"
    assert s["degraded"] is True
    assert s["forkValidation"] not in ("reproduced", "not-reproduced")


def test_scaffold_content_references_target_and_is_todo_marked(tmp_path, monkeypatch):
    from audit_core.phases.p5_dynamic_analysis import sim_harness

    monkeypatch.setattr(sim_harness, "which", lambda _name: False)
    outdir = tmp_path / "out"
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "algorithmic", "protocol": "AcmeStable"},
        output_dir=outdir)
    for s in r["strategies"]:
        content = (tmp_path / s["harnessPath"]).read_text()
        assert content.strip()                       # non-empty
        assert "AcmeStable" in content               # references the target
        assert "TODO" in content                     # clearly TODO-marked
        assert s["bugClass"] in content              # encodes the class-22 row
        assert "forge test" in content               # runnable-shaped


def test_reflexive_harness_encodes_two_step_race(tmp_path, monkeypatch):
    from audit_core.phases.p5_dynamic_analysis import sim_harness

    monkeypatch.setattr(sim_harness, "which", lambda _name: False)
    outdir = tmp_path / "out"
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "algorithmic"}, output_dir=outdir)
    s = next(x for x in r["strategies"] if x["id"] == "reflexive-collateral")
    content = (tmp_path / s["harnessPath"]).read_text()
    assert "short -> trigger-liquidation" in content


def test_parse_validation_output_maps_captured_forge_and_echidna():
    # Fixture-driven ingestion: feed CAPTURED tool output to the parser and
    # assert the verdict mapping — the real tool is never invoked.
    from audit_core.phases.p5_dynamic_analysis.sim_harness import (
        parse_validation_output,
    )

    forge_fail = (
        "Running 1 test for test/audit-core/sim-harnesses/first-mover-exit.t.sol\n"
        "[FAIL. Reason: 22.4 first-mover-exit reproduces: under-backed redemption "
        "race] test_firstMoverExit_bankRun() (gas: 12345)\n"
        "Test result: FAILED. 0 passed; 1 failed; finished in 3.20ms"
    )
    assert parse_validation_output(forge_fail) == "reproduced"

    forge_pass = (
        "Running 1 test for test/audit-core/sim-harnesses/first-mover-exit.t.sol\n"
        "[PASS] test_firstMoverExit_bankRun() (gas: 12000)\n"
        "Test result: ok. 1 passed; 0 failed; finished in 2.10ms"
    )
    assert parse_validation_output(forge_pass) == "not-reproduced"

    echidna_falsified = (
        "test_rewardGaming_washFarm: falsified!\n"
        "Call sequence: wash-farm(); \n"
    )
    assert parse_validation_output(echidna_falsified) == "reproduced"

    echidna_passed = "test_rewardGaming_washFarm: passed! 🎉\n"
    assert parse_validation_output(echidna_passed) == "not-reproduced"

    # Empty output and a bare compile error are inconclusive → unknown.
    assert parse_validation_output("") == "unknown"
    assert parse_validation_output(
        "Compiler run failed:\nError (2314): Expected ';'") == "unknown"


def test_render_surfaces_fork_validation(tmp_path, monkeypatch):
    from audit_core.phases.p5_dynamic_analysis import sim_harness
    from audit_core.render import render

    monkeypatch.setattr(sim_harness, "which", lambda _name: False)
    outdir = tmp_path / "out"
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, output_dir=outdir)
    md = render("incentive-simulation.json", r)
    assert "Posture-C sim-harnesses" in md
    assert "unknown" in md


# -- equilibrium solver unit tests -------------------------------------------


def test_equilibrium_prisoners_dilemma_honest_not_dominant():
    # Classic prisoner's dilemma: "deviate" strictly dominates "cooperate/honest".
    from audit_core.phases.p5_dynamic_analysis.equilibrium import solve_game

    # rows/cols = (honest, deviate); honest is index 0.
    payoffs = [
        [3.0, 0.0],   # honest vs {honest, deviate}
        [5.0, 1.0],   # deviate vs {honest, deviate}
    ]
    res = solve_game(payoffs, honest_index=0, labels=("honest", "deviate"))
    assert res.honest_dominant is False
    assert res.honest_nash_stable is False
    assert res.honest_strictly_dominated is True     # iterated strict dominance
    assert res.best_deviation == 1                   # deviate beats honest
    # the only pure Nash is mutual deviation (1, 1)
    assert (1, 1) in res.pure_nash
    assert (0, 0) not in res.pure_nash
    # pure-Python path is exercised whenever nashpy is absent
    # The verdict is always the pure-Python computation: `solve_game` decides
    # dominance/Nash/IESDS before calling `mixed_equilibria` and never uses its
    # result, so labelling the run "nashpy" attributed the verdict to a library
    # that only annotated `mixed_equilibria_count`. (#2334)
    assert res.method == "pure-python"
    assert res.nashpy_used is (res.mixed_equilibria_count is not None)


def test_equilibrium_stable_game_returns_honest_dominant():
    # A game where honest weakly dominates: honest is a best response in every
    # column and (honest, honest) is a pure Nash.
    from audit_core.phases.p5_dynamic_analysis.equilibrium import solve_game

    payoffs = [
        [2.0, 2.0],   # honest is the best response everywhere
        [1.0, 0.0],   # deviate is strictly worse
    ]
    res = solve_game(payoffs, honest_index=0)
    assert res.honest_dominant is True
    assert res.honest_nash_stable is True
    assert res.honest_strictly_dominated is False
    assert res.best_deviation is None
    assert (0, 0) in res.pure_nash


def test_equilibrium_iterated_strict_dominance_elimination():
    # Honest survives iterated elimination of strictly dominated strategies while
    # a dominated deviation is removed; honest is the unique surviving best move.
    from audit_core.phases.p5_dynamic_analysis import equilibrium

    payoffs = [
        [4.0, 4.0],   # honest
        [3.0, 1.0],   # a strictly dominated deviation (removed by IESDS)
    ]
    rows, _cols = equilibrium._iesds(payoffs, equilibrium._transpose(payoffs))
    assert rows == [0]                               # only honest survives
    res = equilibrium.solve_game(payoffs, honest_index=0)
    assert res.honest_dominant is True


def test_equilibrium_is_deterministic():
    from audit_core.phases.p5_dynamic_analysis.equilibrium import solve_game

    payoffs = [[1.0, 0.0], [1.25, 0.5]]
    a = solve_game(payoffs, honest_index=0)
    b = solve_game(payoffs, honest_index=0)
    assert a.best_deviation == b.best_deviation
    assert a.detail == b.detail
    assert a.pure_nash == b.pure_nash


# -- 22.1 rational-deviation template ----------------------------------------


def test_rational_deviation_surfaces_when_deviation_dominates(tmp_path):
    # A broad economic protocol whose payoffs make a unilateral deviation
    # strictly beat honest participation: honest is not the dominant strategy.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "amm"},
        params={"deviationGain": 0.3})
    s = next(x for x in r["strategies"] if x["id"] == "rational-deviation")
    assert s["bugClass"] == "22.1"
    assert s["actor"] == "participant"
    assert s["honestIsDominant"] is False
    assert s["profitDelta"] > 0
    assert s["adversarialPayoff"] > s["honestPayoff"]
    assert "deviationGain" in s["parameters"]
    assert s["assumption"]
    assert s["trace"] and s["trace"][0]["action"] == "deviate-from-protocol"


def test_rational_deviation_quiet_on_incentive_compatible_mechanism(tmp_path):
    # An incentive-compatible mechanism (no unilateral deviation pays) evaluates
    # the template but surfaces nothing — honest is (weakly) dominant.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "amm"},
        params={"deviationGain": 0.0})
    assert r["templatesEvaluated"] >= 1              # the template was evaluated...
    assert "rational-deviation" not in _ids(r)       # ...but honest was dominant


def test_rational_deviation_quiet_by_default(tmp_path):
    # Default deviationGain is 0 — the general check does not flag every economic
    # protocol; it fires only when a deviation-gain signal says honest is not IC.
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "governance"})
    assert "rational-deviation" not in _ids(r)


def test_rational_deviation_profit_tracks_signal(tmp_path):
    big = run_incentive_simulation(
        tmp_path, fingerprint={"category": "amm"}, params={"deviationGain": 0.4})
    small = run_incentive_simulation(
        tmp_path, fingerprint={"category": "amm"}, params={"deviationGain": 0.1})
    s_big = next(x for x in big["strategies"] if x["id"] == "rational-deviation")
    s_small = next(x for x in small["strategies"] if x["id"] == "rational-deviation")
    assert s_big["profitDelta"] > s_small["profitDelta"]


# -- 22.9 auction-gaming template --------------------------------------------


def test_auction_gaming_surfaces_on_snipeable_auction(tmp_path):
    # A snipeable auction (last-look timing edge) — sniping strictly beats an
    # honest sealed bid.
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "auction"})
    s = next(x for x in r["strategies"] if x["id"] == "auction-gaming")
    assert s["bugClass"] == "22.9"
    assert s["actor"] == "bidder"
    assert s["honestIsDominant"] is False
    assert s["profitDelta"] > 0
    assert s["adversarialPayoff"] > s["honestPayoff"]
    assert s["trace"][0]["action"] in ("bid-snipe", "collude-ring")


def test_auction_gaming_activates_on_marker(tmp_path):
    r = run_incentive_simulation(
        tmp_path, value_flow={"flows": ["batch settle window"]})
    assert "auction-gaming" in _ids(r)


def test_auction_gaming_quiet_on_sealed_bid_commit_reveal(tmp_path):
    # A sealed-bid / commit-reveal / sealed-batch mechanism removes the last-look
    # edge and any collusion surplus: honest bidding is dominant, nothing surfaces.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "auction"},
        params={"snipeAdvantage": 0.0, "collusionGain": 0.0})
    assert r["templatesEvaluated"] >= 1
    assert "auction-gaming" not in _ids(r)


def test_auction_gaming_collusion_dominates_when_no_snipe_edge(tmp_path):
    # With no timing edge but a collusion surplus, the ring strategy is the best
    # deviation.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "auction"},
        params={"snipeAdvantage": 0.0, "collusionGain": 0.2})
    s = next(x for x in r["strategies"] if x["id"] == "auction-gaming")
    assert s["trace"][0]["action"] == "collude-ring"


def test_auction_gaming_folds_and_scaffolds(tmp_path, monkeypatch):
    from audit_core.phases.p5_dynamic_analysis import sim_harness

    monkeypatch.setattr(sim_harness, "which", lambda _name: False)
    outdir = tmp_path / "out"
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "auction", "protocol": "AcmeAuction"},
        output_dir=outdir)
    s = next(x for x in r["strategies"] if x["id"] == "auction-gaming")
    content = (tmp_path / s["harnessPath"]).read_text()
    assert "AcmeAuction" in content
    assert "22.9" in content
    assert "forge test" in content
    # folded as an adversarial suite run tagged with the class-22 row
    folded = fold_into_test_results(None, r)
    assert any(
        run["property"] == "22.9" for run in folded["testRuns"]
        if run["tool"] == "incentive-simulation")


# -- #1649 deeper-fidelity models for the dynamic rows -----------------------


def _model(result: dict, sid: str) -> dict:
    return next(s["fidelityModel"] for s in result["strategies"] if s["id"] == sid)


def test_dynamic_rows_carry_a_fidelity_model_static_rows_do_not(tmp_path):
    # A restaking protocol surfaces several rows; the four dynamic rows carry a
    # concrete fidelityModel, the corruption-budget (22.7) static row does not.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "restaking"},
        params={"yieldCoverage": 0.30})
    by_id = {s["id"]: s for s in r["strategies"]}
    for sid in ("first-mover-exit", "reflexive-collateral", "reward-gaming",
                "tokenomics-solvency"):
        assert by_id[sid]["fidelityModel"], f"{sid} should carry a fidelity model"
    assert by_id["corruption-budget"]["fidelityModel"] == {}


def test_withdrawal_queue_model_tracks_exit_order(tmp_path):
    # 4 unit claims, backing 0.85 => reserves 3.4: the first three redeem in full,
    # the last out eats the shortfall and the queue turns insolvent at position 4.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "lending"},
        actors={"actors": [{}, {}, {}, {}]})
    m = _model(r, "first-mover-exit")
    assert m["nClaims"] == 4
    assert m["reserves"] == 3.4
    assert m["firstOutRedemption"] == 1.0
    assert m["firstMoverOverpayment"] == round(1.0 - 0.85, 4)
    assert m["lastOutRedemption"] == 0.4
    assert m["lastOutShortfall"] == 0.6
    assert m["insolventFromPosition"] == 4
    assert m["exitOrderRedemptions"] == [1.0, 1.0, 1.0, 0.4]


def test_death_spiral_model_spirals_when_reflexive_and_converges_when_damped(tmp_path):
    spiral = _model(
        run_incentive_simulation(tmp_path, fingerprint={"category": "algorithmic"}),
        "reflexive-collateral")
    assert spiral["outcome"] == "spirals"
    assert spiral["terminalPrice"] == 0.0
    assert spiral["pricePath"][0] == 0.9  # first round drops by the 0.10 shock

    damped = _model(
        run_incentive_simulation(
            tmp_path, fingerprint={"category": "algorithmic"},
            params={"reflexivity": 0.5}),
        "reflexive-collateral")
    assert damped["outcome"] == "converges"
    # closed form: 1 - shock/(1-r) = 1 - 0.1/0.5 = 0.8
    assert damped["terminalPrice"] == 0.8


def test_death_spiral_terminal_price_tracks_shock(tmp_path):
    # A larger initial shock drives a lower terminal price under the same damping.
    small = _model(
        run_incentive_simulation(
            tmp_path, fingerprint={"category": "algorithmic"},
            params={"reflexivity": 0.5, "priceShock": 0.05}),
        "reflexive-collateral")
    big = _model(
        run_incentive_simulation(
            tmp_path, fingerprint={"category": "algorithmic"},
            params={"reflexivity": 0.5, "priceShock": 0.20}),
        "reflexive-collateral")
    assert small["terminalPrice"] > big["terminalPrice"]


def test_reward_gaming_model_flags_extraction_over_real_value(tmp_path):
    m = _model(
        run_incentive_simulation(tmp_path, fingerprint={"category": "staking"}),
        "reward-gaming")
    assert m["extractedValue"] == 0.4
    assert m["realValueAdded"] == 0.0
    assert m["extractionDominatesValue"] is True
    # divide-by-zero on realValueAdded is reported as null, not an exception
    assert m["extractionRatio"] is None


def test_reward_gaming_ratio_is_finite_when_some_real_value(tmp_path):
    # A low reward intensity leaves some real value added, so the ratio is finite.
    m = _model(
        run_incentive_simulation(
            tmp_path, fingerprint={"category": "staking"},
            params={"rewardIntensity": 0.06}),
        "reward-gaming")
    assert m["realValueAdded"] > 0
    assert isinstance(m["extractionRatio"], float)


def test_tokenomics_runway_shrinks_as_coverage_falls(tmp_path):
    lean = _model(
        run_incentive_simulation(
            tmp_path, fingerprint={"category": "staking"},
            params={"yieldCoverage": 0.30}),
        "tokenomics-solvency")
    assert lean["sustainable"] is False
    assert lean["steadyStateYield"] == 0.6 or lean["realRevenue"] == 0.3
    assert lean["inflowFundedShortfall"] == round(1.0 - 0.30, 4)
    assert lean["lastCohortLoss"] == round(1.0 - 0.30, 4)
    assert lean["runwayPeriods"] >= 1

    # a deeper shortfall (lower coverage) => a shorter runway before inflow dries up
    deeper = _model(
        run_incentive_simulation(
            tmp_path, fingerprint={"category": "staking"},
            params={"yieldCoverage": 0.10}),
        "tokenomics-solvency")
    assert deeper["runwayPeriods"] <= lean["runwayPeriods"]


def test_fidelity_model_is_rendered(tmp_path):
    from audit_core.render import render
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "lending"})
    md = render("incentive-simulation.json", r)
    assert "Deeper-fidelity models" in md
    assert "lastOutShortfall" in md


def test_fidelity_model_survives_validate(tmp_path):
    # the additive field must not break artefact validation
    from audit_core.validate import validate_audit_output
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    r = run_incentive_simulation(tmp_path, fingerprint={"category": "lending"})
    (p5 / "incentive-simulation.json").write_text(json.dumps(r, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("incentive-simulation.json")
        and i["severity"] == "error"
    ]
    assert bad == []


# -- #1811 equilibrium: best_deviation is the argmax, not the first beater ----


def test_best_deviation_is_argmax_not_first_beater():
    # #1811: when several deviations strictly beat honest, best_deviation must be
    # the argmax (largest payoff), consistent with best_payoff — not merely the
    # first row found. Column-0 payoffs [0.10, 0.20, 0.60]: rows 1 and 2 both beat
    # honest, row 2 is the argmax.
    from audit_core.phases.p5_dynamic_analysis.equilibrium import solve_game

    payoffs = [
        [0.10, 0.05, 0.05],
        [0.20, 0.10, 0.10],
        [0.60, 0.30, 0.30],
    ]
    res = solve_game(payoffs, honest_index=0, use_nashpy=False)
    assert res.best_deviation == 2          # the ring, not the first (snipe)
    assert res.best_payoff == 0.60


def test_best_deviation_ties_resolve_to_earliest():
    # Deterministic tie-break: two equal maxima both beating honest → earliest.
    from audit_core.phases.p5_dynamic_analysis.equilibrium import solve_game

    payoffs = [
        [0.10, 0.10, 0.10],
        [0.60, 0.10, 0.10],
        [0.60, 0.10, 0.10],
    ]
    res = solve_game(payoffs, honest_index=0, use_nashpy=False)
    assert res.best_deviation == 1


def test_auction_gaming_reports_ring_when_collusion_exceeds_snipe(tmp_path):
    # #1811 consumer: with snipeAdvantage=0.10 and collusionGain=0.50 the column-0
    # payoffs are [0.10, 0.20, 0.60]; the dominant deviation is the ring at 0.60,
    # so the label must be collude-ring at adversarialPayoff 0.60 — previously the
    # first-beater logic mislabelled it bid-snipe at 0.20.
    r = run_incentive_simulation(
        tmp_path, fingerprint={"category": "auction"},
        params={"snipeAdvantage": 0.10, "collusionGain": 0.50})
    s = next(x for x in r["strategies"] if x["id"] == "auction-gaming")
    assert s["trace"][0]["action"] == "collude-ring"
    assert s["adversarialPayoff"] == 0.6
    assert s["honestPayoff"] == 0.1
    assert s["profitDelta"] == 0.5


# -- #1822 incentive_simulation: NaN degradation + skip_tools threading -------


def test_nan_param_degrades_gracefully_instead_of_crashing(tmp_path):
    # #1822: json.loads accepts NaN, isinstance(nan, float) is true, and int(nan)
    # raises deep in a template. _signals must reject non-finite floats so the
    # tool degrades (falls back to defaults) rather than crashing.
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP,
        params={"backingRatio": float("nan"), "nActors": float("inf")})
    assert r["status"] == "run"                       # did not crash
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    # NaN/inf rejected → both fell back to defaults → not evidence-backed
    assert s["confidence"] == "default-assumption"
    assert s["parameters"]["backingRatio"] == 0.85    # default, not NaN
    assert s["actors"] == 3                            # default N, not inf


def test_finite_float_helper_rejects_non_finite_and_bools():
    from audit_core.phases.p5_dynamic_analysis.incentive_simulation import (
        _finite_float,
    )

    assert _finite_float(0.85) == 0.85
    assert _finite_float(3) == 3.0
    assert _finite_float(float("nan")) is None
    assert _finite_float(float("inf")) is None
    assert _finite_float(True) is None                # bools are not signals
    assert _finite_float("0.5") is None               # non-numeric type
    assert _finite_float(None) is None


def test_skip_tools_threads_through_and_prevents_toolchain_run(tmp_path, monkeypatch):
    # #1822: run_incentive_simulation must forward skip_tools so a caller can avoid
    # the slow forge/echidna run against not-yet-wired scaffolds even when the
    # toolchain IS present. Pretend forge+anvil exist and blow up if run() fires.
    from audit_core.phases.p5_dynamic_analysis import sim_harness

    monkeypatch.setattr(sim_harness, "which", lambda _name: True)

    def _boom(*_a, **_k):
        raise AssertionError("run() must not be invoked when skip_tools=True")

    monkeypatch.setattr(sim_harness, "run", _boom)
    outdir = tmp_path / "out"
    r = run_incentive_simulation(
        tmp_path, fingerprint=LENDING_FP, output_dir=outdir, skip_tools=True)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    assert s["harnessPath"]                            # posture C still ran
    assert (tmp_path / s["harnessPath"]).exists()
    assert s["forkValidation"] == "unknown"            # posture B skipped
    assert s["degraded"] is True


# -- #1824 sim_harness: target sanitisation + _scaled non-finite guard --------


def test_target_newline_cannot_break_out_of_solidity_comment(tmp_path, monkeypatch):
    # #1824: a target carrying a newline (from fingerprint["protocol"]) must not
    # break out of its // comment into a line that becomes real Solidity in a file
    # posture B may forge test. The payload must stay inside a comment.
    from audit_core.phases.p5_dynamic_analysis import sim_harness

    monkeypatch.setattr(sim_harness, "which", lambda _name: False)
    outdir = tmp_path / "out"
    malicious = "Evil\nselfdestruct(payable(msg.sender));\n"
    r = run_incentive_simulation(
        tmp_path,
        fingerprint={"category": "lending", "protocol": malicious},
        output_dir=outdir)
    s = next(x for x in r["strategies"] if x["id"] == "first-mover-exit")
    content = (tmp_path / s["harnessPath"]).read_text()
    # The newline was collapsed to a space, so the payload never gets its own
    # line — on every line it appears, a // comment marker precedes it, i.e. it
    # stays commented out rather than becoming real Solidity.
    for line in content.splitlines():
        if "selfdestruct" in line:
            marker = line.find("//")
            assert marker != -1 and marker < line.index("selfdestruct"), (
                f"target payload escaped its comment: {line!r}")


def test_sanitize_target_strips_newlines_and_quotes():
    from audit_core.phases.p5_dynamic_analysis.sim_harness import _sanitize_target

    assert _sanitize_target("AcmeStable") == "AcmeStable"
    assert "\n" not in _sanitize_target("a\nb")
    assert '"' not in _sanitize_target('a"b"c')
    assert "'" not in _sanitize_target("a'b'c")
    assert _sanitize_target("") == "Target"           # empty → default label
    assert _sanitize_target("   \n\t ") == "Target"    # whitespace-only → default


def test_scaled_handles_non_finite_and_overflow():
    from audit_core.phases.p5_dynamic_analysis.sim_harness import _scaled

    assert _scaled(0.85) == 8500
    assert _scaled(-1.0) == 0                          # floored at 0
    assert _scaled(float("inf")) == 0                 # no OverflowError escapes
    assert _scaled(float("nan")) == 0
    assert _scaled("inf") == 0                         # string forms too
    assert _scaled("nan") == 0
    assert _scaled(None) == 0                          # non-numeric type
