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
    # #3309: "nothing to review here" read as a verdict on the contract when it
    # was a verdict on the extractor — only the enum encoding was ever
    # considered. The note now says which shapes were searched.
    assert "none detected" in res["notes"]
    assert "only one encoding was considered" in res["notes"]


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
    # entryFunctions=7 coerces to [] (not a crash); the state is now reviewed as
    # an unmapped one rather than silently dropped (#2370).
    item = run_lifecycle_review(surface)["items"][0]
    assert item["entryFunctions"] == []
    assert item["exitFunctions"] == []
    assert item["hazard"] == "no-transitions"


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
    # Low: stateCount must count reviewed states, not raw entries (a skipped
    # non-dict / nameless entry must not inflate it). An entry/exit-less state
    # is no longer skipped — it is reviewed as no-transitions (#2370) — so it
    # legitimately counts.
    surface = {"lifecycle": [
        {"state": "Active", "entryFunctions": ["open"], "exitFunctions": ["close"]},
        "not-a-dict",
        {"state": ""},  # nameless → skipped
        {"state": "Empty"},  # no entry/exit → reviewed as no-transitions
    ]}
    res = run_lifecycle_review(surface)
    assert len(res["items"]) == 2
    assert res["stateCount"] == 2
    assert {i["state"] for i in res["items"]} == {"Active", "Empty"}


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


# ── #2368 / #2370 / #2424 lifecycle-review regressions ───────────────────


def test_lifecycle_one_way_init_pseudo_state_not_high():
    # #2368: p1 emits the one-way pseudo-state "Uninitialized → Initialized"
    # with an entry and no exit *by construction*, so classifying it no-exit/high
    # handed every target with an initialize() a deterministic false-positive
    # high and told the auditor to hunt an exit transition that cannot exist.
    surface = {"lifecycle": [
        {"state": "Uninitialized → Initialized",
         "entryFunctions": ["initialize()"], "exitFunctions": []},
        {"state": "Paused", "entryFunctions": ["pause()"],
         "exitFunctions": ["unpause()"]},
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    init = by_state["Uninitialized → Initialized"]
    assert init["hazard"] == "terminal-state"
    assert init["severity"] == "informational"
    assert "(0 high)" in res["notes"]
    # ...and an ASCII-arrow one-way state is treated the same way.
    ascii_res = run_lifecycle_review({"lifecycle": [
        {"state": "Unregistered -> Registered", "entryFunctions": ["register"],
         "exitFunctions": []},
    ]})
    assert ascii_res["items"][0]["severity"] == "informational"


def test_lifecycle_enum_states_from_build_lifecycle_survive(tmp_path):
    # #2370: build_lifecycle leaves entry/exit empty for enum-derived states, and
    # the lane's no-entry/no-exit skip dropped 100% of the target's real state
    # machine — an enum-only target got the factually wrong note "no lifecycle
    # states in the attack surface" while lifecycle[] was non-empty. Pipe the
    # real p1 producer into the real p4 consumer.
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        _scan_file,
        build_lifecycle,
    )

    # `Status public status;` because #3470 gates the p1 producer on the enum
    # being STORED -- a bare enum declaration is a dispatch tag as far as that
    # pass can tell. #2370's point is untouched: an enum-derived state carries
    # no entry/exit and must still survive into the p4 lane, which is what the
    # assertions below check.
    sol = tmp_path / "Escrow.sol"
    sol.write_text(
        "contract Escrow { enum Status { Created, Funded, Settled }"
        " Status public status; }")
    lifecycle = [asdict(s) for s in build_lifecycle([_scan_file(sol, tmp_path)])]
    assert lifecycle, "producer must emit the enum states"
    res = run_lifecycle_review({"lifecycle": lifecycle})
    by_state = {i["state"]: i for i in res["items"]}
    assert set(by_state) == {"Status.Created", "Status.Funded", "Status.Settled"}
    created = by_state["Status.Created"]
    assert created["hazard"] == "no-transitions"
    # Transitions *unknown* is not a hazard to report — it stays informational
    # and asks the reviewer to map them by hand.
    assert created["severity"] == "informational"
    assert "transitions" in created["reviewerPrompt"]
    assert res["stateCount"] == 3
    assert "nothing to review" not in res["notes"]


def test_lifecycle_compound_terminal_names_not_high():
    # #2424: _is_terminal regex-searched the lowercased name with \b-anchored
    # stems, so every compound end-state name (PositionClosed, VaultSettled,
    # POSITION_CLOSED) failed the terminal check and was forced to no-exit/high.
    names = [
        "PositionClosed", "VaultSettled", "LoanLiquidated", "OrderCancelled",
        "AuctionEnded", "POSITION_CLOSED", "position_closed", "Position_Closed",
    ]
    surface = {"lifecycle": [
        {"state": n, "entryFunctions": ["closePosition"], "exitFunctions": []}
        for n in names
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    for n in names:
        assert by_state[n]["hazard"] == "terminal-state", n
        assert by_state[n]["severity"] == "informational", n
    assert "(0 high)" in res["notes"]


def test_lifecycle_compound_names_keep_non_terminal_and_in_progress_hazards():
    # #2424: tokenising must not over-fire — a compound name with no terminal
    # token (VaultLocked), a token that merely contains a stem (Incomplete), and
    # a compound in-progress state (PositionClosing / SETTLE_PENDING) all keep
    # the entry-only no-exit/high stuck-fund hazard.
    surface = {"lifecycle": [
        {"state": "VaultLocked", "entryFunctions": ["lock"], "exitFunctions": []},
        {"state": "Incomplete", "entryFunctions": ["begin"], "exitFunctions": []},
        {"state": "PositionClosing", "entryFunctions": ["beginClose"],
         "exitFunctions": []},
        {"state": "SETTLE_PENDING", "entryFunctions": ["requestSettle"],
         "exitFunctions": []},
    ]}
    res = run_lifecycle_review(surface)
    by_state = {i["state"]: i for i in res["items"]}
    for n in ("VaultLocked", "Incomplete", "PositionClosing", "SETTLE_PENDING"):
        assert by_state[n]["hazard"] == "no-exit", n
        assert by_state[n]["severity"] == "high", n


# ── #2420 / #2422 business-logic lane regressions ────────────────────────


def test_business_logic_non_string_severity_degrades():
    # #2420: `(sev or "").strip()` short-circuits to the *original* truthy value,
    # so a hand-edited / LLM-authored non-string `severity` (an int in recon
    # specDrift[], a list in threat-model specDriftFindings[]) raised
    # AttributeError and aborted the whole lane — one malformed field cost the
    # auditor every invariant prompt and drift gap the lane would have emitted.
    res = run_business_logic_review(
        {}, recon={"specDrift": [{"claim": "x", "actual": "y", "severity": 3}]})
    assert [i["severity"] for i in res["items"]] == ["high"]
    res2 = run_business_logic_review(
        {}, threat_model={"specDriftFindings": [
            {"expected": "x", "severity": ["high"]}]})
    assert [i["severity"] for i in res2["items"]] == ["high"]
    # ...and a genuine string severity still normalises rather than defaulting.
    res3 = run_business_logic_review(
        {}, recon={"specDrift": [{"claim": "x", "severity": " Info "}]})
    assert res3["items"][0]["severity"] == "informational"


def test_business_logic_flow_diff_withheld_over_source_cap(tmp_path, monkeypatch):
    # #2422: _gather_source had no size cap and pulled the whole tree into one
    # string. A cap must *withhold* the flow diff, not truncate it — a partial
    # haystack manufactures `unenforced`/high items against code that does
    # enforce the spec — and the unrun diff has to be recorded, never read as
    # "the flows are fine".
    import audit_core.phases.p4_manual_review.business_logic_review as blr

    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "contract Vault { function deposit(uint256 a) external {"
        " require(a > 0); total += a; emit Deposited(a); } }")
    tm = {"flowSpecs": [{"flow": "deposit", "preconditions": ["require a"],
                         "events": ["Deposited"]}]}
    ok = run_business_logic_review({}, threat_model=tm, repo=tmp_path)
    assert ok["flowCount"] == 1
    assert "withheld" not in ok["notes"]
    monkeypatch.setattr(blr, "_MAX_SOURCE_TOTAL_BYTES", 1)
    capped = run_business_logic_review({}, threat_model=tm, repo=tmp_path)
    assert capped["flowCount"] == 0
    assert "withheld" in capped["notes"]
    # ...and an oversized single file withholds too, rather than being skipped
    # and leaving the rest of the tree to answer for it.
    monkeypatch.setattr(blr, "_MAX_SOURCE_TOTAL_BYTES", 48 * 1024 * 1024)
    monkeypatch.setattr(blr, "_MAX_SOURCE_FILE_BYTES", 1)
    assert blr._gather_source(tmp_path) == ""


def test_business_logic_flow_diff_does_not_rescan_source_per_token():
    # #2422: _item_found ran a fresh whole-source `re.search` per signal token of
    # every spec item, so each flow whose name resolves to no function body (the
    # catalog's "reward claim", "bridge receive", "emergency pause", …) re-scanned
    # the entire tree once per token — 13.2 s for the real 12-flow catalog on a
    # 17.8 MB repo. The slice is tokenised once now; this input took >7 s under
    # the per-token scan.
    import time

    from audit_core.phases.p4_manual_review.business_logic_review import _flow_items

    source = "\n".join(
        f"contract C{i} {{ function helper{i}(uint256 a) internal {{"
        f" require(a > 0); emit Helper{i}(a); }} }}"
        for i in range(12000))
    absent = " ".join(f"absentToken{i}" for i in range(400))
    flows = [{"flow": "reward claim", "stateTransitions": [absent],
              "postconditions": [absent]}]
    started = time.perf_counter()
    items = _flow_items(flows, source)
    elapsed = time.perf_counter() - started
    assert [i.status for i in items] == ["unenforced"]
    assert elapsed < 2.0, f"flow diff took {elapsed:.2f}s"
    # ...and tokenising must not loosen matching: a spec token occurring only as
    # a *prefix* of a longer identifier stays absent, exactly as the \b-anchored
    # search had it, while an exact identifier still resolves.
    partial = _flow_items(
        [{"flow": "reward claim", "postconditions": ["helper"]}], source)
    assert [i.status for i in partial] == ["unenforced"]
    matched = _flow_items(
        [{"flow": "reward claim", "postconditions": ["helper42"]}], source)
    assert [i.status for i in matched] == ["enforced"]
