"""Tests for the Phase 4.8 async-composition review lane."""

from __future__ import annotations

import json
import sys

from audit_core.phases.p4_manual_review.async_composition_review import (
    _classify,
    _words,
    run_async_composition_review,
)
from audit_core.render import render


def test_classify_no_mid_word_substring_false_match():
    # #1105: "already" contains the substring "read" but is not the word
    # "read" — it must not be classified as stale-read.
    assert _classify("already")[0] != "stale-read"
    assert _classify("already") == ("ordering", "unknown", "medium")
    # Concatenated keywords still match from the pattern head.
    assert _classify("onFlashLoan")[0] == "reentrancy"
    assert _classify("lzReceive")[0] == "reentrancy"
    assert _classify("_afterTokenTransfer")[0] == "reentrancy"
    # A word-prefix keyword still matches an inflected word (claim → Claimed),
    # and the buried "read" in "already" no longer wins.
    assert _classify("alreadyClaimed")[0] == "double-claim"
    # A genuine stale-read word is still classified.
    assert _classify("priceRead")[0] == "stale-read"

_ATTACK_SURFACE = {
    "asyncBoundaries": [
        {"pattern": "lzReceive callback", "files": ["src/OApp.sol"]},
        {"pattern": "requestWithdraw / claimWithdraw", "files": ["src/Vault.sol"]},
        {"pattern": "spot price read", "files": ["src/Oracle.sol"]},
        {"pattern": "nonce ordering", "files": ["src/Bridge.sol"]},
    ],
    "lifecycle": [{"state": "PENDING", "entryFunctions": [], "exitFunctions": []}],
    "invariants": ["a request can be claimed at most once per user"],
}


def test_classifies_each_hazard():
    res = run_async_composition_review(_ATTACK_SURFACE)
    by_site = {i["site"]: i for i in res["items"]}
    assert by_site["lzReceive callback"]["hazard"] == "reentrancy"
    assert by_site["lzReceive callback"]["severity"] == "high"
    assert by_site["lzReceive callback"]["lifecyclePhase"] == "callback"
    assert by_site["requestWithdraw / claimWithdraw"]["hazard"] == "double-claim"
    assert by_site["spot price read"]["hazard"] == "stale-read"
    assert by_site["nonce ordering"]["hazard"] == "ordering"
    assert res["boundaryCount"] == 4


def test_prefers_upstream_invariant_on_overlap():
    res = run_async_composition_review(_ATTACK_SURFACE)
    claim = next(i for i in res["items"] if i["hazard"] == "double-claim")
    # The upstream invariant mentions "request"/"claimed" — it should win.
    assert "claimed at most once per user" in claim["invariant"]


def test_ranked_high_first_and_ids_assigned():
    res = run_async_composition_review(_ATTACK_SURFACE)
    sevs = [i["severity"] for i in res["items"]]
    assert sevs[0] == "high"
    assert res["items"][0]["id"] == "AC001"
    assert all(i["reviewerPrompt"] for i in res["items"])


def test_empty_surface_is_quiet():
    res = run_async_composition_review({"asyncBoundaries": []})
    assert res["items"] == []
    assert "nothing to review" in res["notes"]


def test_none_input_is_safe():
    res = run_async_composition_review(None)
    assert res["items"] == []
    assert res["boundaryCount"] == 0


def test_render_markdown():
    res = run_async_composition_review(_ATTACK_SURFACE)
    md = render("async-composition.json", res)
    assert "# Async-Composition Review" in md
    assert "Reviewer prompts" in md


def test_cli_async_composition(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    p1 = out / "p1_fingerprinting"
    p1.mkdir(parents=True)
    (p1 / "attack-surface.json").write_text(json.dumps(_ATTACK_SURFACE))

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "async-composition", str(repo), "--output-dir", str(out),
         "--markdown"],
    )
    main()
    artefact = out / "p4_manual_review" / "async-composition.json"
    assert artefact.is_file()
    data = json.loads(artefact.read_text())
    assert len(data["items"]) == 4
    assert (out / "p4_manual_review" / "async-composition.md").is_file()


def test_artefact_passes_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p4 = out / "p4_manual_review"
    p4.mkdir(parents=True)
    res = run_async_composition_review(_ATTACK_SURFACE)
    (p4 / "async-composition.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("async-composition.json") and i["severity"] == "error"
    ]
    assert bad == []


def test_malformed_non_iterable_collections_do_not_crash():
    # #1922: a truthy non-iterable where a list is expected must not abort the
    # lane. Pre-fix, `get(...) or []` returned the int and iterating it raised.
    top = run_async_composition_review(
        {"asyncBoundaries": 5, "invariants": 7, "lifecycle": 9}
    )
    assert top["items"] == []
    assert top["boundaryCount"] == 0
    assert "nothing to review" in top["notes"]

    # A per-boundary `files` non-iterable is likewise coerced, not iterated.
    per = run_async_composition_review(
        {"asyncBoundaries": [{"pattern": "lzReceive callback", "files": 3}]}
    )
    assert len(per["items"]) == 1
    assert per["items"][0]["files"] == []


def test_non_dict_surface_is_safe():
    # #1922: a non-dict attack surface must degrade gracefully, not crash at
    # `.get` (the graceful-degradation contract).
    res = run_async_composition_review([1, 2, 3])
    assert res["items"] == []
    assert res["boundaryCount"] == 0


def test_words_matches_all_caps_token():
    # #1922 follow-up: an all-caps token must tokenize, not vanish to set()
    # (pre-fix `[A-Z]?[a-z]{3,}` matched nothing in "LZRECEIVE").
    assert _words("LZRECEIVE") == {"lzreceive"}
    assert "pending" in _words("PENDING state")
    # camelCase splitting and short-word dropping are preserved.
    assert _words("requestWithdraw") == {"request", "withdraw"}


def test_words_acronym_glued_to_camelcase_splits():
    # #1922 re-review: the greedy `[A-Z]{3,}` alternative used to steal the
    # first capital of a following CamelCase word — "OFTReceive" tokenized to
    # {oftr, eceive}. With the `(?![a-z])` guard the capital run gives up its
    # last letter, so the acronym and the CamelCase word split cleanly.
    tokens = _words("OFTReceive")
    assert "oft" in tokens
    assert "receive" in tokens
    assert "oftr" not in tokens
    assert "eceive" not in tokens
    # An all-caps run NOT followed by a lowercase letter still matches whole.
    assert _words("LZRECEIVE") == {"lzreceive"}


def test_acronym_camelcase_boundary_picks_related_invariant():
    # #1922 re-review: correct tokenization lets `_pick_invariant` see the
    # shared "receive" word and select the genuinely-related upstream
    # invariant instead of the generic reentrancy default.
    res = run_async_composition_review(
        {
            "asyncBoundaries": [{"pattern": "OFTReceive"}],
            "invariants": ["the receive path must not double-credit funds"],
        }
    )
    assert len(res["items"]) == 1
    assert res["items"][0]["invariant"] == (
        "the receive path must not double-credit funds"
    )


def test_phase_fallback_is_relation_gated():
    # #1922 follow-up: a boundary the classifier leaves 'unknown' must NOT
    # arbitrarily borrow an unrelated lifecycle state (pre-fix it grabbed
    # lifecycle_states[0]); it only borrows a state it plausibly relates to.
    unrelated = run_async_composition_review(
        {
            "asyncBoundaries": [{"pattern": "gizmo widget", "files": []}],
            "lifecycle": [{"state": "ACTIVE"}],
        }
    )
    assert unrelated["items"][0]["lifecyclePhase"] == "unknown"

    related = run_async_composition_review(
        {
            "asyncBoundaries": [{"pattern": "gizmo active phase", "files": []}],
            "lifecycle": [{"state": "ACTIVE"}],
        }
    )
    assert related["items"][0]["lifecyclePhase"] == "ACTIVE"


def _boundaries_from_sources(tmp_path, sources: dict[str, str]) -> list[dict]:
    """Real p1 output: scan .sol sources and build the async boundaries."""
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        _scan_file,
        build_async_boundaries,
    )

    src = tmp_path / "src"
    src.mkdir(parents=True, exist_ok=True)
    scans = []
    for name, text in sources.items():
        (src / name).write_text(text)
        scans.append(_scan_file(src / name, f"src/{name}"))
    return [
        {"pattern": b.pattern, "files": b.files}
        for b in build_async_boundaries(scans)
    ]


def test_pipeline_labels_classified_on_real_p1_output(tmp_path):
    # #2441: p1 emits six fixed group labels, not the identifiers it matched, so
    # the keyword rules never saw an `lzReceive` token — a LayerZero-style OApp
    # came out of the lane as {hazard: 'ordering', lifecyclePhase: 'unknown',
    # severity: 'medium'} with the canned default invariant, i.e. the
    # reentrancy/high rule was unreachable in the real pipeline and the callback
    # an auditor most needs to inspect was ranked below everything.
    boundaries = _boundaries_from_sources(tmp_path, {
        "OApp.sol": "function lzReceive(bytes calldata payload) external {}",
        "Vault.sol": (
            "function requestWithdraw(uint256 a) external {}\n"
            "function claimWithdraw(uint256 id) external {}\n"
        ),
    })
    res = run_async_composition_review({"asyncBoundaries": boundaries})
    by_site = {i["site"]: i for i in res["items"]}
    assert by_site["bridge-message"]["hazard"] == "reentrancy"
    assert by_site["bridge-message"]["lifecyclePhase"] == "callback"
    assert by_site["bridge-message"]["severity"] == "high"
    assert by_site["withdrawal-queue"]["hazard"] == "double-claim"
    assert by_site["withdrawal-queue"]["lifecyclePhase"] == "claim"


def test_pipeline_labels_do_not_collapse_to_boilerplate():
    # #2441: bridge-message / governance-proposal / vesting-cliff /
    # two-step-ownership all fell through to the same ordering/unknown/medium
    # default with the same canned invariant, so every bridge and governance
    # protocol got identical review prompts. Each label must now carry its own
    # hazard classification and its own invariant.
    labels = [
        "withdrawal-queue", "bridge-message", "epoch-settlement",
        "governance-proposal", "vesting-cliff", "two-step-ownership",
    ]
    res = run_async_composition_review(
        {"asyncBoundaries": [{"pattern": p} for p in labels]}
    )
    assert len(res["items"]) == len(labels)
    invariants = {i["invariant"] for i in res["items"]}
    assert len(invariants) == len(labels)
    generic = (
        "the outcome does not depend on message/action delivery order (no "
        "reordering, replay, or skipped-step advantage)"
    )
    assert generic not in invariants
    assert all(i["lifecyclePhase"] != "unknown" for i in res["items"])
    # The classification stays keyword-driven for anything that is not one of
    # p1's group labels.
    assert _classify("gizmo widget") == ("ordering", "unknown", "medium")


def test_threat_model_flow_postconditions_are_consumed():
    # #2480: the accepted `threat_model` argument was never read, so p2's flow
    # postconditions — statements that must hold when a flow completes, exactly
    # what an async boundary has to preserve — were discarded and the boundary
    # shipped the generic default invariant instead.
    res = run_async_composition_review(
        {"asyncBoundaries": [{"pattern": "bridge-message"}]},
        threat_model={"flowSpecs": [
            {"flow": "bridge", "postconditions": ["message cannot be replayed"]},
        ]},
    )
    assert res["items"][0]["invariant"] == "message cannot be replayed"
    assert "message cannot be replayed" in res["items"][0]["reviewerPrompt"]


def test_threat_model_non_invariant_sections_are_ignored():
    # #2480: only postconditions are folded in — the threat model's risks and
    # hypotheses are suspicions, and promoting one to "the invariant that must
    # hold" would hand the auditor a guess dressed as a fact.
    res = run_async_composition_review(
        {"asyncBoundaries": [{"pattern": "bridge-message"}]},
        threat_model={
            "hypotheses": [{"hypothesis": "the message handler is reentrant"}],
            "riskClusters": [{"name": "message replay", "risks": ["message replay"]}],
        },
    )
    inv = res["items"][0]["invariant"]
    assert "replay" not in inv
    assert inv.startswith("an inbound message is executed once")


def test_malformed_threat_model_degrades():
    # #2480: a malformed / non-dict threat model must degrade to "no extra
    # candidates", never raise — the graceful-degradation contract.
    for tm in (None, [1, 2, 3], {"flowSpecs": 5}, {"flowSpecs": [7, None]},
               {"flowSpecs": [{"postconditions": 3}]},
               {"flowSpecs": [{"postconditions": [None, "  "]}]}):
        res = run_async_composition_review(
            {"asyncBoundaries": [{"pattern": "vesting-cliff"}]}, threat_model=tm,
        )
        assert res["items"][0]["invariant"].startswith("released never exceeds")


def test_module_header_does_not_claim_unread_phase2_inputs():
    # #2480: the header advertised that the lane folds in p2's message-lifecycle
    # and OApp-misuse analyses; no p4 code reads either artefact, so the docs
    # overstated the lane's coverage to whoever relied on it.
    import audit_core.phases.p4_manual_review.async_composition_review as mod

    doc = mod.__doc__ or ""
    assert "threat-model.json" in doc
    assert "does not read" in doc


# ── Jev 4.12: hazard / phase / severity from the handler code (#3904) ───────

import pytest  # noqa: E402

from audit_core import jev  # noqa: E402

_GUARDED = """pragma solidity ^0.8.0;
contract Bridge {
    mapping(bytes32 => bool) public usedNonces;
    function lzReceive(bytes32 guid, bytes calldata m) external {
        require(!usedNonces[guid], "replayed");
        usedNonces[guid] = true;
        _credit(m);
    }
    function _credit(bytes calldata m) internal {}
}
"""
_UNGUARDED = """pragma solidity ^0.8.0;
contract Bridge {
    function lzReceive(bytes32 guid, bytes calldata m) external {
        _credit(m);
    }
    function _credit(bytes calldata m) internal {}
}
"""


def _bridge(tmp_path, name, src):
    repo = tmp_path / name
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Bridge.sol").write_text(src)
    return repo


def _reads_code(name, q, state):
    """A stub that answers from the handler code the state carries."""
    guarded = "usedNonces" in json.dumps(state)
    if name.endswith(".hazard"):
        return {"type": "choice", "choice": "ordering" if guarded else "replay",
                "confidence": 0.9}
    if name.endswith(".phase"):
        return {"type": "choice", "choice": "receive", "confidence": 0.9}
    return 1 if guarded else 3  # severity rung


_BRIDGE_SURFACE = {"asyncBoundaries": [{"pattern": "bridge-message",
                                        "files": ["src/Bridge.sol"]}]}


def test_jev_no_key_is_byte_identical(tmp_path):
    repo = _bridge(tmp_path, "a", _UNGUARDED)
    base = run_async_composition_review(_BRIDGE_SURFACE)
    wired = run_async_composition_review(_BRIDGE_SURFACE, repo=repo,
                                         output_dir=tmp_path / "out")
    assert json.dumps(wired) == json.dumps(base)
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def test_jev_two_bridges_with_different_replay_code_differ(tmp_path):
    # The #2441 regression: every bridge target got byte-identical rows because
    # the classification read the label, not the code.
    a = _bridge(tmp_path, "a", _GUARDED)
    b = _bridge(tmp_path, "b", _UNGUARDED)
    stub = jev.StubTransport(_reads_code)
    with jev.override_transport(stub):
        ra = run_async_composition_review(_BRIDGE_SURFACE, repo=a, output_dir=tmp_path / "oa")
        rb = run_async_composition_review(_BRIDGE_SURFACE, repo=b, output_dir=tmp_path / "ob")
    ia, ib = ra["items"][0], rb["items"][0]
    assert ia["hazard"] == "ordering" and ib["hazard"] == "replay"
    assert ia["severity"] == "medium" and ib["severity"] == "critical"
    assert ib["lifecyclePhase"] == "receive"
    # The label's values are kept beside every field.
    assert ib["jev"]["hazard"]["heuristicValue"] == "reentrancy"
    assert ib["jev"]["lifecyclePhase"]["heuristicValue"] == "callback"
    assert ib["jev"]["severity"]["heuristicValue"] == "high"
    assert "replay" in ib["reviewerPrompt"]
    # One request per target, carrying every question, over the handler code.
    assert len(stub.calls) == 2
    assert "usedNonces" in json.dumps(stub.calls[0]["state"])
    ids = {d["id"] for d in jev.load_decisions(tmp_path / "ob")}
    assert ib["jev"]["hazard"]["jevDecisionId"] in ids


def test_jev_low_confidence_hazard_keeps_the_heuristic(tmp_path):
    repo = _bridge(tmp_path, "a", _UNGUARDED)
    stub = jev.StubTransport(lambda n, q, s: (
        {"type": "choice", "choice": "replay", "confidence": 0.3}
        if n.endswith((".hazard", ".phase")) else 2))
    with jev.override_transport(stub):
        res = run_async_composition_review(_BRIDGE_SURFACE, repo=repo,
                                           output_dir=tmp_path / "o")
    item = res["items"][0]
    assert item["hazard"] == "reentrancy"
    assert item["jev"]["hazard"]["applied"] is False
    assert item["jev"]["hazard"]["value"] == "unknown"


def test_jev_transport_failure_records_the_skip(tmp_path):
    repo = _bridge(tmp_path, "a", _UNGUARDED)

    def boom(*_a, **_k):
        raise RuntimeError("down")

    base = run_async_composition_review(_BRIDGE_SURFACE)
    with jev.override_transport(boom):
        res = run_async_composition_review(_BRIDGE_SURFACE, repo=repo,
                                           output_dir=tmp_path / "o")
    assert res["items"] == base["items"]
    assert "RuntimeError" in res["jevSkippedReasons"][0]


@pytest.mark.parametrize("sev,expected", [(0, "low"), (3, "critical")])
def test_jev_severity_score_feeds_severity(tmp_path, sev, expected):
    repo = _bridge(tmp_path, "a", _UNGUARDED)
    with jev.override_transport(jev.StubTransport(
            lambda n, q, s: sev if n.endswith(".severity") else None)):
        res = run_async_composition_review(_BRIDGE_SURFACE, repo=repo,
                                           output_dir=tmp_path / "o")
    assert res["items"][0]["severity"] == expected
    assert res["items"][0]["hazard"] == "reentrancy"  # unanswered: untouched
