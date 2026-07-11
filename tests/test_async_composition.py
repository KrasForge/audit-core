"""Tests for the Phase 4.8 async-composition review lane."""

from __future__ import annotations

import json
import sys

from audit_core.phases.p4_manual_review.async_composition_review import (
    _classify,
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
