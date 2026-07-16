"""Tests for the Phase 4.6 lifecycle-state and 4.15 business-logic review lanes."""

from __future__ import annotations

import json
import sys

from audit_core.phases.p4_manual_review.business_logic_review import (
    run_business_logic_review,
)
from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review
from audit_core.render import render

# ── 4.6 lifecycle-review ─────────────────────────────────────────────────

_ATTACK_SURFACE = {
    "lifecycle": [
        {"state": "Active", "entryFunctions": ["open"], "exitFunctions": ["close"]},
        {"state": "Locked", "entryFunctions": ["lock"], "exitFunctions": []},
        {"state": "Settled", "entryFunctions": [], "exitFunctions": ["reopen"]},
    ],
    "invariants": ["a locked position can always be unlocked by its owner"],
}


def test_lifecycle_classifies_hazards():
    res = run_lifecycle_review(_ATTACK_SURFACE)
    by_state = {i["state"]: i for i in res["items"]}
    assert by_state["Locked"]["hazard"] == "no-exit"
    assert by_state["Locked"]["severity"] == "high"
    assert by_state["Settled"]["hazard"] == "unreachable-state"
    assert by_state["Active"]["hazard"] == "transition-guard"
    assert res["stateCount"] == 3


def test_lifecycle_ranks_high_first_and_ids():
    res = run_lifecycle_review(_ATTACK_SURFACE)
    assert res["items"][0]["severity"] == "high"
    assert res["items"][0]["id"] == "LC001"
    assert all(i["reviewerPrompt"] for i in res["items"])


def test_lifecycle_empty_is_quiet():
    res = run_lifecycle_review({"lifecycle": []})
    assert res["items"] == []
    assert "nothing to review" in res["notes"]


def test_lifecycle_none_safe():
    assert run_lifecycle_review(None)["items"] == []


def test_lifecycle_render():
    md = render("lifecycle-review.json", run_lifecycle_review(_ATTACK_SURFACE))
    assert "# Lifecycle-State Review" in md


def test_lifecycle_terminal_state_not_high():
    # #1106: a legitimate terminal state (no exit by design) must not be forced
    # to no-exit/high and inflate the stuck-state count.
    surface = {"lifecycle": [
        {"state": "Closed", "entryFunctions": ["close"], "exitFunctions": []},
        {"state": "Locked", "entryFunctions": ["lock"], "exitFunctions": []},
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    assert by_state["Closed"]["hazard"] == "terminal-state"
    assert by_state["Closed"]["severity"] == "informational"
    # ...but a genuine non-terminal entry-only state is still high.
    assert by_state["Locked"]["hazard"] == "no-exit"
    assert by_state["Locked"]["severity"] == "high"
    assert "1 high" in res["notes"]


def test_lifecycle_explicit_terminal_flag():
    # An upstream `terminal: true` marks an otherwise non-terminal-named state.
    surface = {"lifecycle": [
        {"state": "Frozen", "entryFunctions": ["freeze"], "exitFunctions": [],
         "terminal": True},
    ]}
    res = run_lifecycle_review(surface)
    assert res["items"][0]["hazard"] == "terminal-state"
    assert res["items"][0]["severity"] == "informational"


# ── 4.15 business-logic-review ───────────────────────────────────────────

_INVARIANTS = {
    "accounting": [{"id": "A1", "description": "sum of balances equals totalSupply",
                    "category": "accounting", "related": ["Token.sol"]}],
    "authorization": [{"id": "AU1", "description": "only owner can pause",
                       "category": "authorization", "related": []}],
    "lifecycle": [],
    "economic": [],
}
_RECON = {
    "specDrift": [
        {"docSource": "README", "claim": "vesting is linear",
         "actual": "implements a cliff", "severity": "high", "location": "Vesting.sol:44"},
    ]
}


def test_business_logic_maps_invariants_and_drift():
    res = run_business_logic_review(_INVARIANTS, recon=_RECON)
    assert res["invariantCount"] == 2
    assert res["driftCount"] == 1
    # Drift (a real gap) ranks first.
    assert res["items"][0]["status"] == "drift"
    assert res["items"][0]["severity"] == "high"
    assert "cliff" in res["items"][0]["reviewerPrompt"]


def test_business_logic_preserves_critical_severity():
    # #1283: a critical spec-drift finding must not be downgraded to high, and
    # sorts ahead of a high one.
    recon = {"specDrift": [
        {"claim": "fees capped at 1%", "actual": "no cap enforced",
         "severity": "critical", "location": "Fee.sol:12"},
        {"claim": "pausable", "actual": "no pause path", "severity": "high"},
    ]}
    res = run_business_logic_review({}, recon=recon)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert drift[0]["severity"] == "critical"


def test_business_logic_invariant_item_shape():
    res = run_business_logic_review(_INVARIANTS)
    inv = next(i for i in res["items"] if i["category"] == "accounting")
    assert inv["status"] == "unknown"
    assert inv["enforcedAt"] == ["Token.sol"]
    assert "sum of balances" in inv["spec"]


def test_business_logic_consumes_threat_model_drift():
    # #1085: threat-model.specDriftFindings[] (layer/expected/actual/severity) is
    # a documented drift source that used to be ignored.
    tm = {"specDriftFindings": [
        {"layer": "accounting", "expected": "rewards accrue per second",
         "actual": "accrues per block", "severity": "medium"},
    ]}
    res = run_business_logic_review({}, threat_model=tm)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert len(drift) == 1
    assert "rewards accrue per second" in drift[0]["spec"]
    assert "accounting layer" in drift[0]["reviewerPrompt"]
    assert drift[0]["severity"] == "medium"


def test_business_logic_dedupes_drift_across_sources():
    # The same drift reported by both recon.specDrift and threat-model is kept once.
    recon = {"specDrift": [{"claim": "linear vesting", "actual": "has a cliff",
                            "severity": "high"}]}
    tm = {"specDriftFindings": [{"expected": "Linear Vesting",
                                 "actual": "cliff", "severity": "high"}]}
    res = run_business_logic_review({}, recon=recon, threat_model=tm)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert len(drift) == 1


def test_business_logic_empty_is_quiet():
    res = run_business_logic_review({}, recon={})
    assert res["items"] == []
    assert "no invariants" in res["notes"]


# ── 4.15 flowSpecs[] per-flow conformance (#1083) ─────────────────────────

def _write_repo(tmp_path, sol: str):
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(sol)
    return tmp_path


def test_business_logic_flowspec_enforced(tmp_path):
    # A flow whose preconditions/transitions/postconditions/events are all
    # present in the code emits an `enforced` conformance item.
    repo = _write_repo(tmp_path, """
        contract Vault {
            uint256 totalShares;
            function deposit(uint256 amount) external {
                require(msg.sender == owner, "not owner");
                totalShares += amount;
                emit Deposited(msg.sender, amount);
            }
        }
    """)
    tm = {"flowSpecs": [{
        "flow": "deposit",
        "preconditions": ["caller is owner"],
        "stateTransitions": ["totalShares increases"],
        "postconditions": ["totalShares reflects the deposit"],
        "events": ["Deposited"],
    }]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flows = [i for i in res["items"] if i["category"] == "flow-conformance"]
    assert len(flows) == 1
    assert flows[0]["status"] == "enforced"
    assert res["flowCount"] == 1


def test_business_logic_flowspec_unenforced(tmp_path):
    # A flow whose spec-required event/guard is absent from the code emits an
    # `unenforced` item naming the missing layer.
    repo = _write_repo(tmp_path, """
        contract Vault {
            uint256 totalShares;
            function deposit(uint256 amount) external {
                totalShares += amount;
            }
        }
    """)
    tm = {"flowSpecs": [{
        "flow": "deposit",
        "preconditions": ["caller is owner"],
        "stateTransitions": ["totalShares increases"],
        "events": ["Deposited"],
    }]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"
    assert flow["severity"] == "high"
    assert "events" in flow["reviewerPrompt"]
    assert "preconditions" in flow["reviewerPrompt"]


def test_business_logic_flowspecs_absent_no_crash(tmp_path):
    # Absent flowSpecs / no repo → prior invariants-as-prompts behaviour, no crash.
    res = run_business_logic_review(_INVARIANTS, recon=_RECON)
    assert res["flowCount"] == 0
    assert not any(i["category"] == "flow-conformance" for i in res["items"])
    # flowSpecs present but no repo to diff against also degrades cleanly.
    tm = {"flowSpecs": [{"flow": "deposit", "events": ["Deposited"]}]}
    res2 = run_business_logic_review({}, threat_model=tm)
    assert res2["flowCount"] == 0


def test_business_logic_render():
    md = render("business-logic-review.json", run_business_logic_review(_INVARIANTS, recon=_RECON))
    assert "# Business-Logic / Spec-Conformance Review" in md


# ── CLI + validate ───────────────────────────────────────────────────────


def test_cli_both_lanes(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    (out / "p1_fingerprinting").mkdir(parents=True)
    (out / "p2_threat_modeling").mkdir(parents=True)
    (out / "p1_fingerprinting" / "attack-surface.json").write_text(json.dumps(_ATTACK_SURFACE))
    (out / "p1_fingerprinting" / "recon.json").write_text(json.dumps(_RECON))
    (out / "p2_threat_modeling" / "invariants.json").write_text(json.dumps(_INVARIANTS))
    repo = tmp_path / "repo"
    repo.mkdir()

    for cmd, artefact in (
        ("lifecycle-review", "lifecycle-review.json"),
        ("business-logic-review", "business-logic-review.json"),
    ):
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", cmd, str(repo), "--output-dir", str(out), "--markdown"],
        )
        main()
        assert (out / "p4_manual_review" / artefact).is_file()


def test_artefacts_pass_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p4 = out / "p4_manual_review"
    p4.mkdir(parents=True)
    (p4 / "lifecycle-review.json").write_text(
        json.dumps(run_lifecycle_review(_ATTACK_SURFACE), indent=2))
    (p4 / "business-logic-review.json").write_text(
        json.dumps(run_business_logic_review(_INVARIANTS, recon=_RECON), indent=2))
    report = validate_audit_output(out)
    bad = [i for i in report["issues"]
           if i["artefact"].endswith(("lifecycle-review.json", "business-logic-review.json"))
           and i["severity"] == "error"]
    assert bad == []


# ── #1921 lifecycle-review regressions ───────────────────────────────────


def test_lifecycle_in_progress_states_not_terminal():
    # High: an in-progress state (RedeemPending / CancelRequested / Finalizing /
    # Maturing) shares a terminal stem but is NOT an end state — it must keep the
    # entry-only no-exit/high stuck-fund hazard, not be silenced as terminal.
    surface = {"lifecycle": [
        {"state": "RedeemPending", "entryFunctions": ["requestRedeem"],
         "exitFunctions": []},
        {"state": "CancelRequested", "entryFunctions": ["requestCancel"],
         "exitFunctions": []},
        {"state": "Finalizing", "entryFunctions": ["beginFinalize"],
         "exitFunctions": []},
        {"state": "Maturing", "entryFunctions": ["startMaturing"],
         "exitFunctions": []},
        {"state": "Settled", "entryFunctions": ["settle"], "exitFunctions": []},
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    for s in ("RedeemPending", "CancelRequested", "Finalizing", "Maturing"):
        assert by_state[s]["hazard"] == "no-exit", s
        assert by_state[s]["severity"] == "high", s
    # ...but a genuine past-participle end state still classifies terminal.
    assert by_state["Settled"]["hazard"] == "terminal-state"
    assert by_state["Settled"]["severity"] == "informational"


def test_lifecycle_non_iterable_collections_safe():
    # Medium: a truthy non-iterable lifecycle / entry / exit must not crash.
    assert run_lifecycle_review({"lifecycle": 5})["items"] == []
    assert run_lifecycle_review(5)["items"] == []
    surface = {"lifecycle": [
        {"state": "Active", "entryFunctions": 7, "exitFunctions": None},
    ]}
    # entryFunctions=7 coerces to [] (not a crash); with no entry/exit → skipped.
    assert run_lifecycle_review(surface)["items"] == []


def test_lifecycle_entry_functions_as_string():
    # Low: a bare-string entry/exit is one element, not char-iterated.
    surface = {"lifecycle": [
        {"state": "Active", "entryFunctions": "open", "exitFunctions": "close"},
    ]}
    item = run_lifecycle_review(surface)["items"][0]
    assert item["entryFunctions"] == ["open"]
    assert item["exitFunctions"] == ["close"]


def test_lifecycle_words_matches_all_caps():
    # Low: _words must also match all-caps tokens (PENDING), not return [].
    from audit_core.phases.p4_manual_review.lifecycle_review import _words

    assert "pending" in _words("PENDING")


def test_lifecycle_state_count_counts_reviewed_only():
    # Low: stateCount must count reviewed states, not raw entries (skipped
    # non-dict / no-entry-no-exit entries must not inflate it).
    surface = {"lifecycle": [
        {"state": "Active", "entryFunctions": ["open"], "exitFunctions": ["close"]},
        "not-a-dict",
        {"state": "Empty"},  # no entry/exit → skipped
    ]}
    res = run_lifecycle_review(surface)
    assert len(res["items"]) == 1
    assert res["stateCount"] == 1


# ── #1920 business-logic-review regressions ──────────────────────────────


def test_business_logic_uncheckable_item_not_missing(tmp_path):
    # High: a precondition made only of stopwords/operators ("amount > 0") is
    # un-checkable, not missing — it must not mark the flow unenforced/high.
    repo = _write_repo(tmp_path, """
        contract Vault {
            function deposit(uint256 amount) external {
                totalShares += amount;
                emit Deposited(msg.sender, amount);
            }
        }
    """)
    tm = {"flowSpecs": [{
        "flow": "deposit",
        "preconditions": ["amount > 0", "caller is the user"],
        "events": ["Deposited"],
    }]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "enforced"


def test_business_logic_declared_but_unemitted_event_unenforced(tmp_path):
    # Medium: a declared-but-never-emitted `event Settled(...)` must NOT satisfy
    # the events layer (the bare `event` keyword used to match the declaration).
    repo = _write_repo(tmp_path, """
        contract Vault {
            event Settled(address indexed who);
            function doStuff() external { totalShares = 0; }
        }
    """)
    # flow name maps to no function → global haystack, isolating the _EMIT_RE fix.
    tm = {"flowSpecs": [{"flow": "settlementProcess", "events": ["Settled"]}]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"


def test_business_logic_scalar_layer_coerced(tmp_path):
    # Medium: a layer supplied as a string must be one item, not char-iterated
    # and then falsely counted enforced with zero checking.
    repo = _write_repo(tmp_path, """
        contract Vault {
            function deposit(uint256 amount) external { totalShares += amount; }
        }
    """)
    tm = {"flowSpecs": [{"flow": "deposit",
                         "preconditions": "caller must be owner"}]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"


def test_business_logic_excludes_mock_sol(tmp_path):
    # Medium: a mock's emit must not satisfy a production flow's events layer.
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "contract Vault { function process(uint256 a) external "
        "{ totalShares += a; } }")
    mocks = src / "mocks"
    mocks.mkdir()
    (mocks / "MockVault.sol").write_text(
        "contract MockVault { function stub() external "
        "{ emit Deposited(msg.sender, 1); } }")
    # flow name maps to no production function → global haystack; the mock's
    # emit must be excluded so it can't satisfy the production events layer.
    tm = {"flowSpecs": [{"flow": "deposit", "events": ["Deposited"]}]}
    res = run_business_logic_review({}, threat_model=tm, repo=tmp_path)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"


def test_business_logic_malformed_inputs_safe():
    # Medium: truthy non-dict invariants / non-iterable categories / non-list
    # drift must degrade cleanly rather than crash.
    res = run_business_logic_review(
        5, recon={"specDrift": 7}, threat_model={"specDriftFindings": 9})
    assert res["items"] == []
    res2 = run_business_logic_review({"accounting": 3, "authorization": "x"})
    assert res2["items"] == []


def test_business_logic_guard_locality(tmp_path):
    # Low: a guard in an UNRELATED function must not satisfy a flow's
    # precondition — per-function locality scopes the guard haystack.
    repo = _write_repo(tmp_path, """
        contract Vault {
            address owner;
            function deposit(uint256 amount) external {
                totalShares += amount;
            }
            function setOwner(address who) external {
                require(msg.sender == owner, "not owner");
                owner = who;
            }
        }
    """)
    tm = {"flowSpecs": [{"flow": "deposit", "preconditions": ["caller is owner"]}]}
    res = run_business_logic_review({}, threat_model=tm, repo=repo)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"


def test_business_logic_gathers_nonstandard_dirs(tmp_path):
    # Low: contracts outside the six hardcoded top-level dirs (a monorepo's
    # packages/*/src) must still be scanned via the recursive glob.
    pkg = tmp_path / "packages" / "vault" / "src"
    pkg.mkdir(parents=True)
    (pkg / "Vault.sol").write_text("""
        contract Vault {
            function deposit(uint256 amount) external {
                require(msg.sender == owner, "no");
                emit Deposited(msg.sender, amount);
            }
        }
    """)
    tm = {"flowSpecs": [{
        "flow": "deposit",
        "preconditions": ["caller is owner"],
        "events": ["Deposited"],
    }]}
    res = run_business_logic_review({}, threat_model=tm, repo=tmp_path)
    flows = [i for i in res["items"] if i["category"] == "flow-conformance"]
    assert len(flows) == 1  # source found & the flow checked (not silently skipped)
    assert flows[0]["status"] == "enforced"


def test_business_logic_strip_comments_strips_string_literals():
    # Low: identifier-looking tokens inside a string literal are prose, not code
    # presence, so they must be stripped (code identifiers survive).
    from audit_core.phases.p4_manual_review.business_logic_review import (
        _strip_comments,
    )

    stripped = _strip_comments('require(amount > 0, "totalShares must grow");')
    assert "totalShares" not in stripped
    assert "require" in stripped


def test_business_logic_drift_dedup_keeps_higher_severity():
    # Low: when both sources report the same drift, keep the higher severity —
    # a recon `low` must not shadow a threat-model `critical`.
    recon = {"specDrift": [{"claim": "linear vesting", "actual": "cliff",
                            "severity": "low"}]}
    tm = {"specDriftFindings": [{"expected": "Linear Vesting", "actual": "cliff",
                                 "severity": "critical"}]}
    res = run_business_logic_review({}, recon=recon, threat_model=tm)
    drift = [i for i in res["items"] if i["status"] == "drift"]
    assert len(drift) == 1
    assert drift[0]["severity"] == "critical"


# ── #1920/#1921 adversarial re-review regressions ────────────────────────


def test_business_logic_excludes_audit_output_scaffold(tmp_path):
    # High (#1920): a phase-6 exploit scaffold `.sol` written under audit-output/
    # must NOT be scanned as production source — its `emit Settled(...)` must not
    # satisfy a production flow's events layer and mask a real spec gap.
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "contract Vault { function settle(uint256 a) external "
        "{ totalShares += a; } }")
    scaffold = (
        tmp_path / "audit-output" / "p6_exploit_development" / "chain-poc-scaffolds"
    )
    scaffold.mkdir(parents=True)
    (scaffold / "ExploitChain_C1.sol").write_text(
        "contract ExploitChain_C1 { function run() external "
        "{ emit Settled(msg.sender); } }")
    # flow name maps to no production function → global haystack; the scaffold's
    # emit is the only `Settled` and must be excluded → the flow stays unenforced.
    tm = {"flowSpecs": [{"flow": "settlementProcess", "events": ["Settled"]}]}
    res = run_business_logic_review({}, threat_model=tm, repo=tmp_path)
    flow = next(i for i in res["items"] if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"


def test_gather_source_keeps_internal_libraries_excludes_root_lib(tmp_path):
    # Medium (#1920): a production internal-library dir (src/libraries/FullMath.sol,
    # Uniswap-style) must be gathered, while only a *top-level* Foundry lib/ deps
    # dir is excluded.
    from audit_core.phases.p4_manual_review.business_logic_review import (
        _gather_source,
    )

    internal = tmp_path / "src" / "libraries"
    internal.mkdir(parents=True)
    (internal / "FullMath.sol").write_text(
        "library FullMath { function mulDiv() internal { emit FullMathUsed(); } }")
    dep = tmp_path / "lib" / "openzeppelin"
    dep.mkdir(parents=True)
    (dep / "Foo.sol").write_text(
        "contract Foo { function bar() external { emit RootLibFoo(); } }")
    gathered = _gather_source(tmp_path)
    assert "FullMath" in gathered      # (a) src/libraries/ internal code kept
    assert "RootLibFoo" not in gathered  # (b) top-level lib/ deps dir excluded


def test_business_logic_invariant_related_non_list_safe():
    # Low (#1920): a malformed non-list `related` (related: 5) must not crash —
    # it coerces to [] via _as_list.
    res = run_business_logic_review(
        {"accounting": [{"description": "x", "related": 5}]})
    inv = next(i for i in res["items"] if i["category"] == "accounting")
    assert inv["enforcedAt"] == []


def test_lifecycle_words_splits_camel_after_allcaps_run():
    # Low (#1921): the greedy [A-Z]{3,} must not steal the leading capital of a
    # following CamelCase word — OFTReceive → {oft, receive}, not {oftr, eceive}.
    from audit_core.phases.p4_manual_review.lifecycle_review import _words

    assert _words("OFTReceive") == {"oft", "receive"}
    # ...and a genuine all-caps token still resolves whole.
    assert _words("PENDING") == {"pending"}


def test_lifecycle_redeem_queue_not_terminal():
    # Low (#1921): a RedeemQueue state (terminal `redeem` stem + `queue` marker)
    # is still in-progress — entry-only must stay no-exit/high, not be silenced
    # as terminal/informational.
    surface = {"lifecycle": [
        {"state": "RedeemQueue", "entryFunctions": ["requestRedeem"],
         "exitFunctions": []},
        {"state": "Redeemed", "entryFunctions": ["finalizeRedeem"],
         "exitFunctions": []},
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    assert by_state["RedeemQueue"]["hazard"] == "no-exit"
    assert by_state["RedeemQueue"]["severity"] == "high"
    # ...but a genuine past-participle end state is not newly declassified.
    assert by_state["Redeemed"]["hazard"] == "terminal-state"
    assert by_state["Redeemed"]["severity"] == "informational"
