"""Tests for the Phase 8.6 disclosure & embargo workflow."""

from __future__ import annotations

import json
import sys

from audit_core.phases.p8_reporting.disclosure_embargo import (
    merge_embargo_into_report,
    run_disclosure_embargo,
)
from audit_core.phases.p8_reporting.disclosure_policy import (
    default_policy,
    load_disclosure_policy,
    load_disclosure_policy_data,
    normalize_severity,
)
from audit_core.render import render

_TRIAGED = {
    "findings": [
        {"id": "H-01", "severity": "High"},
        {"id": "M-01", "severity": "Medium"},
        {"id": "L-01", "severity": "Low"},
    ]
}


def test_default_embargo_per_severity():
    res = run_disclosure_embargo(_TRIAGED)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    # Doc §6.3: embargo shortens with severity (Critical fastest, not longest).
    assert by_id["H-01"]["embargoDays"] == 30
    assert by_id["M-01"]["embargoDays"] == 75
    assert by_id["L-01"]["embargoDays"] == 90
    assert res["maxEmbargoDays"] == 90
    # Sorted most-severe first.
    assert res["embargoes"][0]["findingId"] == "H-01"


def test_critical_disclosed_fastest():
    # Regression for the inverted schedule: Critical must be the SHORTEST
    # embargo, never the longest.
    triaged = {"findings": [
        {"id": "C-01", "severity": "Critical"},
        {"id": "L-01", "severity": "Low"},
    ]}
    res = run_disclosure_embargo(triaged)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["C-01"]["embargoDays"] == 3
    assert by_id["C-01"]["embargoDays"] < by_id["L-01"]["embargoDays"]


def test_informational_maps_to_zero_not_medium():
    # #1205: "informational" must reach the 0-day tier and keep its label,
    # not fall through to the "medium" default (60d, mislabelled medium).
    triaged = {"findings": [
        {"id": "I-01", "severity": "informational"},
        {"id": "I-02", "severity": "Informational"},
        {"id": "I-03", "severity": "info"},
    ]}
    res = run_disclosure_embargo(triaged)
    for e in res["embargoes"]:
        assert e["embargoDays"] == 0, e
        assert e["severity"] == "informational", e
    assert res["maxEmbargoDays"] == 0


def test_engagement_terms_embargo_scales():
    terms = {"disclosure": {"policy": "embargoed", "embargoDays": 30,
                            "securityContact": "sec@vendor.io",
                            "publicationRights": "auditor"}}
    res = run_disclosure_embargo(_TRIAGED, terms)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    # Terms window is the ceiling (Low tier); higher severities scale faster.
    assert by_id["H-01"]["embargoDays"] == 10      # 30 * 30/90
    assert by_id["M-01"]["embargoDays"] == 25      # 75 * 30/90
    assert by_id["L-01"]["embargoDays"] == 30      # ceiling
    assert "sec@vendor.io" in res["parties"]


def test_absolute_dates_and_gate_closed():
    res = run_disclosure_embargo(
        _TRIAGED, report_date="2026-01-01", today="2026-02-01",
    )
    # Max embargo is the Low tier (90d) → public release 2026-04-01; today is
    # well before it. High's own embargo is now 30d (2026-01-31).
    assert res["readyForPublic"] is False
    h = next(e for e in res["embargoes"] if e["findingId"] == "H-01")
    assert h["publicOn"] == "2026-01-31"
    pr = next(t for t in res["timeline"] if t["milestone"] == "public-release")
    assert pr["date"] == "2026-04-01"


def test_gate_opens_after_embargo():
    res = run_disclosure_embargo(
        _TRIAGED, report_date="2026-01-01", today="2026-06-01",
    )
    assert res["readyForPublic"] is True
    assert ">=" in res["gateRationale"]


def test_immediate_policy_no_embargo():
    terms = {"disclosure": {"policy": "immediate"}}
    res = run_disclosure_embargo(_TRIAGED, terms)
    assert res["maxEmbargoDays"] == 0
    assert res["readyForPublic"] is True
    assert all(e["embargoDays"] == 0 for e in res["embargoes"])


def test_missing_dates_gate_closed_with_hint():
    res = run_disclosure_embargo(_TRIAGED)
    assert res["readyForPublic"] is False
    assert "report-date" in res["gateRationale"]


def test_empty_findings_safe():
    res = run_disclosure_embargo({"findings": []})
    assert res["embargoes"] == []
    assert res["maxEmbargoDays"] == 0


def test_invalid_date_is_ignored():
    res = run_disclosure_embargo(_TRIAGED, report_date="not-a-date", today="also-bad")
    assert res["readyForPublic"] is False
    assert all(e["publicOn"] == "" for e in res["embargoes"])


def test_render_markdown():
    res = run_disclosure_embargo(_TRIAGED, report_date="2026-01-01", today="2026-02-01")
    md = render("disclosure.json", res)
    assert "# Disclosure & Embargo Plan" in md
    assert "CLOSED" in md


def test_cli_disclosure(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    p7 = out / "p7_severity_triage"
    p7.mkdir(parents=True)
    (p7 / "triaged-findings.json").write_text(json.dumps(_TRIAGED))

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "disclosure", str(repo), "--output-dir", str(out),
         "--report-date", "2026-01-01", "--today", "2026-06-01", "--markdown"],
    )
    main()
    artefact = out / "p8_reporting" / "disclosure.json"
    assert artefact.is_file()
    data = json.loads(artefact.read_text())
    assert data["readyForPublic"] is True
    assert (out / "p8_reporting" / "disclosure.md").is_file()


def test_artefact_passes_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p8 = out / "p8_reporting"
    p8.mkdir(parents=True)
    res = run_disclosure_embargo(_TRIAGED, report_date="2026-01-01", today="2026-02-01")
    (p8 / "disclosure.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("disclosure.json") and i["severity"] == "error"
    ]
    assert bad == []


def test_public_release_not_before_fix_deployed():
    # #1212: a short embargo must not put public-release before fix-deployed.
    terms = {"disclosure": {"policy": "coordinated", "embargoDays": 6}}
    res = run_disclosure_embargo(_TRIAGED, terms, fix_days=30)
    tl = {e["milestone"]: e["day"] for e in res["timeline"]}
    assert tl["public-release"] >= tl["fix-deployed"]
    assert tl["public-release"] == 30


def test_safe_harbor_terms_surfaced():
    # #1207: the engagement's safeHarbor clause must be surfaced (not just the
    # disclosure clause), so private-first live-funds handling can cite it.
    terms = {
        "disclosure": {"policy": "coordinated"},
        "safeHarbor": {"exists": True, "reference": "SEAL Whitehat Safe Harbor",
                       "scopeMatchesEngagement": True},
    }
    res = run_disclosure_embargo(_TRIAGED, terms)
    assert res["safeHarbor"]["exists"] is True
    assert res["safeHarbor"]["reference"] == "SEAL Whitehat Safe Harbor"
    assert res["safeHarbor"]["scopeMatchesEngagement"] is True


def test_per_finding_track_assigned():
    # #1207: every finding gets a disclosure track; a deployed / live target
    # defaults to private-live (private-first, doc 8.6 §6.4) and cites the
    # safe-harbor reference, while non-deployed findings stay coordinated.
    triaged = {"findings": [
        {"id": "C-01", "severity": "Critical", "deployed": True},
        {"id": "L-01", "severity": "Low"},
    ]}
    terms = {"safeHarbor": {"exists": True, "reference": "SEAL Whitehat Safe Harbor"}}
    res = run_disclosure_embargo(triaged, terms)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    # A track is set on every finding.
    assert all(e["track"] for e in res["embargoes"])
    # Deployed/live → private-live, citing safe harbor; non-deployed → coordinated.
    assert by_id["C-01"]["track"] == "private-live"
    assert by_id["C-01"]["safeHarbor"] == "SEAL Whitehat Safe Harbor"
    assert by_id["L-01"]["track"] == "coordinated"
    assert by_id["L-01"]["safeHarbor"] == ""


def test_engagement_level_deployed_signal_reaches_private_live():
    # #3700: `_is_deployed` reads a per-finding `deployed` / `live` / `status`
    # flag that NO producer in the pipeline writes, so on a real run the
    # private-live track was unreachable: a HackenProof bounty anchored to live
    # Cronos mainnet addresses reported all 97 findings as plain `embargoed`
    # with no safe-harbor reference. The engagement-level signal that does
    # exist is scope.chains[].addresses.
    triaged = {"findings": [
        {"id": "C-01", "severity": "Critical"},
        {"id": "L-01", "severity": "Low"},
    ]}
    terms = {"disclosure": {"policy": "coordinated", "embargoDays": 90},
             "safeHarbor": {"exists": True, "reference": "HackenProof terms"}}
    scope = {"chains": [{
        "name": "cronos-mainnet", "chainId": 25,
        "addresses": {"Vault": "0xa66a0fea27fb0a6f115be2b6feca472635594672"},
    }]}
    res = run_disclosure_embargo(triaged, terms, scope=scope)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["C-01"]["track"] == "private-live"
    assert by_id["C-01"]["safeHarbor"] == "HackenProof terms"
    assert by_id["L-01"]["track"] == "private-live"


def test_engagement_deployed_signal_is_not_manufactured():
    # The other half of #3700: the fallback must stay OFF for a pre-deployment
    # source review, so a placeholder address, an empty chain list and an
    # absent scope all leave the pre-#3700 tracks untouched.
    triaged = {"findings": [{"id": "C-01", "severity": "Critical"}]}
    terms = {"disclosure": {"policy": "coordinated", "embargoDays": 90}}
    for scope in (
        None,
        {},
        {"chains": []},
        {"chains": [{"name": "sepolia", "addresses": {}}]},
        {"chains": [{"name": "mainnet", "addresses": {"Vault": ""}}]},
        {"chains": [{"name": "mainnet", "addresses": {"Vault": "n/a"}}]},
        {"chains": [{"name": "mainnet",
                     "addresses": {"Vault": "0x" + "0" * 40}}]},
    ):
        res = run_disclosure_embargo(triaged, terms, scope=scope)
        assert res["embargoes"][0]["track"] == "embargoed", scope


def test_discovered_deployment_set_reaches_private_live():
    # #3703, the other artifact that answers the same question. `scope.chains[]`
    # is a hand-declared intake field: no p0 producer fills it in, so on a
    # bounty where p0 read the addresses out of the repo's own deployments/*.json
    # it stays `[]` while `deployment-set.json` holds hundreds of live mainnet
    # instances. Consulting only scope put every finding of a live, fund-holding
    # lending protocol (DeltaPrime, Avalanche + Arbitrum) on the `coordinated`
    # track with no safe-harbor citation.
    triaged = {"findings": [
        {"id": "CAND-077", "severity": "High"},
        {"id": "CAND-112", "severity": "Medium"},
    ]}
    terms = {"disclosure": {"policy": "coordinated"},
             "safeHarbor": {"exists": True, "reference": "HackenProof terms"}}
    scope = {"chains": []}  # nothing ever populated it
    deployment_set = {"chains": [
        {"name": "avalanche", "chainId": 43114, "instances": [
            {"address": "0x9f0798af8edb4b91301e6716948ae813db31fb95",
             "chain": "avalanche", "source": "deployments-json",
             "label": "AssetsExposureController"},
        ]},
    ]}
    res = run_disclosure_embargo(
        triaged, terms, scope=scope, deployment_set=deployment_set)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["CAND-077"]["track"] == "private-live"
    assert by_id["CAND-077"]["safeHarbor"] == "HackenProof terms"
    assert by_id["CAND-112"]["track"] == "private-live"
    assert "private-live" in res["notes"]


def test_deployment_set_signal_is_not_manufactured():
    # …and the same guard the scope path carries: an absent, empty or
    # LOCAL-ONLY deployment set decides nothing, so a pre-deployment source
    # review is not forced onto the live track by a hardhat localhost run.
    # `deployment_enumeration` leaves chainId at 0 for any name the chain
    # registry cannot resolve (localhost, *_devnet, *_alpha, by-factory).
    triaged = {"findings": [{"id": "C-01", "severity": "Critical"}]}
    terms = {"disclosure": {"policy": "coordinated", "embargoDays": 90}}
    live = "0x9f0798af8edb4b91301e6716948ae813db31fb95"
    for dset in (
        None,
        {},
        {"chains": []},
        {"chains": [{"name": "avalanche", "chainId": 43114, "instances": []}]},
        # A real chain, but only placeholder addresses on it.
        {"chains": [{"name": "avalanche", "chainId": 43114, "instances": [
            {"address": ""}, {"address": "0x" + "0" * 40}, {"address": "n/a"}]}]},
        # Real addresses, but no chain the registry could resolve.
        {"chains": [{"name": "localhost", "chainId": 0,
                     "instances": [{"address": live}]}]},
        {"chains": [{"name": "avalanche_alpha", "chainId": 0,
                     "instances": [{"address": live}]}]},
        {"chains": [{"name": "by-factory", "chainId": 0,
                     "instances": [{"address": live}]}]},
    ):
        res = run_disclosure_embargo(
            triaged, terms, scope={"chains": []}, deployment_set=dset)
        assert res["embargoes"][0]["track"] == "embargoed", dset


def test_explicit_scope_deployed_flag_reaches_private_live():
    # A scope may also say it outright, incl. a non-EVM pack target whose
    # instances are not 0x-addresses.
    triaged = {"findings": [{"id": "C-01", "severity": "Critical"}]}
    for scope in (
        {"deployed": True},
        {"target": {"live": True}},
        {"engagement": {"onDeployedTarget": True}},
        {"chains": [{"name": "solana-mainnet",
                     "addresses": {"pool": "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"}}]},
    ):
        res = run_disclosure_embargo(triaged, scope=scope)
        assert res["embargoes"][0]["track"] == "private-live", scope


def test_publication_rights_enum_mapped_to_party():
    # #1212: publicationRights (auditor|client|mutual) is an enum, not a party.
    terms = {"disclosure": {"publicationRights": "mutual",
                            "securityContact": "sec@vendor.io"}}
    res = run_disclosure_embargo(_TRIAGED, terms)
    assert "mutual" not in res["parties"]
    pr = next(t for t in res["timeline"] if t["milestone"] == "public-release")
    assert pr["party"] == "auditor & vendor"


# ── #1294: configurable disclosure policy ────────────────────────────────


def test_default_policy_reproduces_hardcoded_schedule():
    # With no policy file the built-in default must match the old constants.
    p = default_policy()
    assert p["embargoDays"] == {
        "critical": 3, "high": 30, "medium": 75, "low": 90, "informational": 0,
    }
    assert p["mode"] == "private-first"
    assert p["platform"] == ""


def test_policy_overrides_embargo_windows():
    # A per-engagement policy replaces the hardcoded per-severity windows.
    policy = load_disclosure_policy_data({"embargoDays": {"critical": 1, "low": 45}})
    res = run_disclosure_embargo(
        {"findings": [{"id": "C-01", "severity": "Critical"},
                      {"id": "L-01", "severity": "Low"}]},
        policy=policy,
    )
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["C-01"]["embargoDays"] == 1
    assert by_id["L-01"]["embargoDays"] == 45


def test_policy_custom_severity_alias():
    policy = load_disclosure_policy_data(
        {"severityAliases": {"note": "informational"}}
    )
    res = run_disclosure_embargo(
        {"findings": [{"id": "N-01", "severity": "note"}]}, policy=policy,
    )
    e = res["embargoes"][0]
    assert e["severity"] == "informational"
    assert e["embargoDays"] == 0


def test_platform_preset_sets_contest_mode():
    # A contest platform (Sherlock/C4/Cantina) resolves to contest posture.
    policy = load_disclosure_policy_data({"platform": "sherlock"})
    res = run_disclosure_embargo(_TRIAGED, policy=policy)
    assert res["platform"] == "sherlock"
    assert res["disclosureMode"] == "contest"


def test_platform_alias_and_immunefi_private_first():
    assert load_disclosure_policy_data({"platform": "c4"})["platform"] == "code4rena"
    imm = load_disclosure_policy_data({"platform": "immunefi"})
    assert imm["platform"] == "immunefi"
    assert imm["mode"] == "private-first"


def test_top_level_policy_overrides_platform_preset():
    # Explicit top-level keys win over the selected platform preset.
    policy = load_disclosure_policy_data(
        {"platform": "sherlock", "mode": "private-first"}
    )
    assert policy["mode"] == "private-first"


def test_safe_harbor_template_and_escalation_surfaced():
    policy = load_disclosure_policy_data({
        "safeHarbor": {
            "template": "Standard SEAL safe-harbor boilerplate.",
            "contact": "security@vendor.io",
            "escalation": ["ciso@vendor.io", "SEAL 911"],
        },
    })
    res = run_disclosure_embargo(_TRIAGED, policy=policy)
    assert res["safeHarborTemplate"] == "Standard SEAL safe-harbor boilerplate."
    assert res["escalation"] == ["security@vendor.io", "ciso@vendor.io", "SEAL 911"]
    # Escalation contacts are folded into notified parties.
    assert "security@vendor.io" in res["parties"]


def test_policy_file_discovered_from_repo_root(tmp_path):
    (tmp_path / "disclosure-policy.json").write_text(
        json.dumps({"platform": "cantina", "embargoDays": {"high": 7}})
    )
    policy = load_disclosure_policy(tmp_path)
    assert policy["platform"] == "cantina"
    assert policy["mode"] == "contest"
    res = run_disclosure_embargo(_TRIAGED, policy=policy)
    h = next(e for e in res["embargoes"] if e["findingId"] == "H-01")
    assert h["embargoDays"] == 7


def test_missing_policy_file_uses_defaults(tmp_path):
    policy = load_disclosure_policy(tmp_path)
    assert policy["embargoDays"]["critical"] == 3
    assert policy["platform"] == ""


def test_malformed_policy_file_falls_back(tmp_path):
    (tmp_path / "disclosure-policy.json").write_text("{ not valid json ]")
    policy = load_disclosure_policy(tmp_path)
    assert policy["embargoDays"]["critical"] == 3


def test_run_without_policy_uses_default():
    # Backward compatibility: omitting `policy` still works (default policy).
    res = run_disclosure_embargo(_TRIAGED)
    assert res["disclosureMode"] == "private-first"
    assert res["platform"] == ""


# ── #1786: per-finding embargo block merged into report.json ─────────────


def test_embargo_merged_into_report_findings():
    # #1207: the per-finding embargo primitives (track / embargoDays / publicOn /
    # safeHarbor) must actually land in report.json.findings[].disclosure.
    triaged = {"findings": [
        {"id": "C-01", "severity": "Critical", "deployed": True},
        {"id": "L-01", "severity": "Low"},
    ]}
    terms = {"safeHarbor": {"exists": True, "reference": "SEAL Whitehat Safe Harbor"}}
    plan = run_disclosure_embargo(triaged, terms, report_date="2026-01-01")
    report = {"findings": [
        {"id": "C-01", "title": "deployed critical"},
        {"id": "L-01", "title": "low"},
        {"id": "X-99", "title": "no matching embargo"},
    ]}
    merged = merge_embargo_into_report(report, plan)
    by_id = {f["id"]: f for f in merged["findings"]}
    # Deployed/live critical → private-live block citing the safe harbor.
    assert by_id["C-01"]["disclosure"] == {
        "track": "private-live", "embargoDays": 3, "publicOn": "2026-01-04",
        "safeHarbor": "SEAL Whitehat Safe Harbor",
    }
    assert by_id["L-01"]["disclosure"]["track"] == "coordinated"
    assert by_id["L-01"]["disclosure"]["embargoDays"] == 90
    assert by_id["L-01"]["disclosure"]["safeHarbor"] == ""
    # A finding with no matching embargo is left untouched.
    assert "disclosure" not in by_id["X-99"]
    # Idempotent: re-merging yields the same block.
    assert merge_embargo_into_report(merged, plan) == merged


def test_embargo_merge_matches_upstream_ids_and_is_graceful():
    # The embargo is keyed by the triaged/source id; a report finding that carries
    # it as findingId / sourceId (not `id`) must still match. (#1207/#1281)
    triaged = {"findings": [{"id": "F-001", "severity": "High"}]}
    plan = run_disclosure_embargo(triaged, report_date="2026-01-01")
    report = {"findings": [{"id": "H-01", "findingId": "F-001", "title": "x"}]}
    merged = merge_embargo_into_report(report, plan)
    assert merged["findings"][0]["disclosure"]["embargoDays"] == 30
    # Graceful degradation: null / non-dict / malformed inputs never raise.
    assert merge_embargo_into_report(None, plan) is None
    assert merge_embargo_into_report({"findings": "oops"}, plan) == {"findings": "oops"}
    assert merge_embargo_into_report({"findings": [1, 2]}, None) == {"findings": [1, 2]}
    assert merge_embargo_into_report({"findings": [{"id": "H-01"}]}, {}) == {
        "findings": [{"id": "H-01"}]
    }


def test_non_numeric_terms_embargo_degrades():
    # #1786 nit: a non-numeric engagement embargoDays (e.g. "30d") must degrade
    # to "no agreed window", not raise — falls back to per-severity windows.
    terms = {"disclosure": {"policy": "embargoed", "embargoDays": "30d"}}
    res = run_disclosure_embargo(_TRIAGED, terms)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["H-01"]["embargoDays"] == 30
    assert by_id["L-01"]["embargoDays"] == 90


def test_invalid_report_date_surfaced_in_rationale():
    # #1786 nit: an unparseable report_date must be distinguishable from "no date
    # supplied" in the gate rationale, not silently swallowed into a generic hint.
    res = run_disclosure_embargo(_TRIAGED, report_date="2026-13-99", today="2026-06-01")
    assert res["readyForPublic"] is False
    assert "not a valid ISO date" in res["gateRationale"]
    assert "2026-13-99" in res["gateRationale"]
    # A genuinely missing date still reads as missing, not invalid.
    res2 = run_disclosure_embargo(_TRIAGED)
    assert "missing --report-date" in res2["gateRationale"]
    assert "not a valid ISO date" not in res2["gateRationale"]


# ── #1790: unknown severity surfaced, not silently medium ────────────────


def test_unknown_severity_warns_not_silent(caplog):
    # #1790 nit: an unknown / mis-spelled severity must not *silently* get the
    # medium window — it is surfaced via a WARNING while still defaulting.
    import logging

    policy = default_policy()
    with caplog.at_level(logging.WARNING):
        assert normalize_severity(policy, "hihg") == "medium"  # typo of "high"
    assert "unknown severity" in caplog.text
    assert "hihg" in caplog.text
    # A blank / missing severity is the expected case and stays silent.
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        assert normalize_severity(policy, "") == "medium"
    assert "unknown severity" not in caplog.text


class TestAWaivedEmbargoIsHonoured:
    """#3458 — a policy setting every tier to 0 days still gated the release
    shut for 30, because `--fix-days` defaults to 30 and the gate never
    consulted `embargoDays`."""

    ZERO = {"mode": "contest", "platform": "code4rena",
            "embargoDays": {"critical": 0, "high": 0, "medium": 0,
                            "low": 0, "informational": 0}}
    TRIAGED = {"findings": [{"id": "C-01", "severity": "critical"}]}

    def test_a_zero_policy_opens_the_gate_without_extra_flags(self):
        plan = run_disclosure_embargo(
            self.TRIAGED, {}, report_date="2026-08-07", today="2026-08-07",
            policy=self.ZERO)
        assert plan["maxEmbargoDays"] == 0
        assert plan["readyForPublic"] is True
        assert "release day 0d" in plan["gateRationale"]

    def test_an_ordinary_policy_still_waits_for_the_fix(self):
        plan = run_disclosure_embargo(
            self.TRIAGED, {}, report_date="2026-08-07", today="2026-08-07")
        assert plan["readyForPublic"] is False

    def test_a_partial_zero_table_is_not_a_waiver(self):
        # Only a table that zeroes EVERY tier is the statement "there is
        # nothing to embargo".
        partial = {"embargoDays": {"critical": 0}}
        plan = run_disclosure_embargo(
            self.TRIAGED, {}, report_date="2026-08-07", today="2026-08-07",
            policy=partial)
        assert plan["readyForPublic"] is False

    def test_fix_days_can_still_extend_a_nonzero_embargo(self):
        plan = run_disclosure_embargo(
            self.TRIAGED, {}, report_date="2026-08-07", today="2026-08-07",
            fix_days=90)
        assert "release day 90d" in plan["gateRationale"]


# ── #3672 — the recordKind family reaches p8 unfiltered ────────────────────


def test_a_property_violation_gets_no_embargo():
    """Reading `triaged["findings"]` unfiltered gave each of the 11 p5
    property-violation rows its own embargo date, safe-harbor track and
    public-release entry, and the plan's own headline note then claimed 40
    findings against a true 29."""
    res = run_disclosure_embargo({"findings": [
        {"id": "F-1", "recordKind": "finding", "severity": "high"},
        {"id": "DYN-1", "recordKind": "property-violation",
         "severity": "medium"},
    ]}, None)
    assert [e["findingId"] for e in res["embargoes"]] == ["F-1"]
    assert "40" not in res["notes"]


def test_the_suppression_is_recorded_not_silent():
    res = run_disclosure_embargo({"findings": [
        {"id": "F-1", "recordKind": "finding", "severity": "high"},
        {"id": "DYN-1", "recordKind": "property-violation",
         "severity": "medium"},
    ]}, None)
    assert res["suppressedRecords"] == [{
        "findingId": "DYN-1", "title": "", "reason": "recordKind",
        "label": "property-violation"}]
    assert "1 non-disclosable p7 record(s) suppressed" in res["notes"]
    assert "Not disclosable (1)" in render("disclosure.json", res)
