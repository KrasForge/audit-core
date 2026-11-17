"""Regressions found reviewing p6-p10: USD suffixes, bug-report redaction,
8A rejoin precedence, and PoC test narrowing."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.models import ExploitCandidate
from audit_core.phases.p6_exploit_development.semi_automated_validation import (
    _match_test_for,
)
from audit_core.phases.p7_severity_triage import (
    manual_severity_judgment as msj,
)
from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
    _finding_funds_at_risk_usd,
    compute_immunefi_payout_band,
)
from audit_core.phases.p7_severity_triage.usd_figures import (
    dollar_figures,
    parse_usd,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    _attack_scenarios,
    _poc_texts,
    _root_causes,
    assign_finding_ids,
    prefill_finding_templates,
)
from audit_core.phases.p8_reporting.immunefi_reports import (
    write_immunefi_reports,
)

# ── USD suffix: the next word's first letter is not a multiplier ──────────


@pytest.mark.parametrize(("text", "expected"), [
    ("An attacker can steal $250,000 by front-running", 250_000.0),
    ("Each call leaks $5 because of rounding.", 5.0),
    ("drains $5 more per block", 5.0),
    ("loss of $5M.", 5_000_000.0),
    ("up to $1.2 million", 1_200_000.0),
    ("$50K/day", 50_000.0),
    ("$3bn locked", 3_000_000_000.0),
    ("$2.5B", 2_500_000_000.0),
])
def test_dollar_figures_suffix_is_a_whole_word(text: str, expected: float) -> None:
    assert dollar_figures(text) == [expected]


def test_parse_usd_value_fields_unchanged() -> None:
    assert parse_usd("5 M") == 5_000_000.0
    assert parse_usd("$1.2B") == 1_200_000_000.0
    assert parse_usd("500000") == 500_000.0
    assert parse_usd(42) == 42.0
    assert parse_usd("") == 0.0


def test_immunefi_funds_at_risk_not_inflated_by_next_word() -> None:
    far = _finding_funds_at_risk_usd(
        {"impact": "An attacker can steal $250,000 by front-running the deposit."})
    assert far == 250_000.0
    band = compute_immunefi_payout_band("high", far, 0)
    assert band.fundsAtRiskUsd == "$250K"


def test_sherlock_floor_sees_the_real_loss() -> None:
    impact = "Each call leaks $5 because of rounding."
    best = max(msj._parse_usd(m) for m in msj._LOSS_USD_RE.findall(impact))
    assert best == 5.0
    sev, _note = msj.apply_sherlock_loss_floor("high", best, 10_000_000)
    assert sev == "invalid"


# ── Immunefi bug reports go through the redaction guard ─────────────────

_KEY = "AbCdEfGhIjKlMnOpQrStUvWxYz123456"


def test_bug_report_poc_embed_is_redacted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "PoC.t.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract PoCTest {\n"
        "    function setUp() public {\n"
        f'        vm.createSelectFork("https://eth-mainnet.g.alchemy.com/v2/{_KEY}");\n'
        "    }\n    function test_exploit() public {}\n}\n")
    report = {"meta": {"protocol": "X"}, "findings": [{
        "id": "H-01", "title": "Drain", "severity": "High",
        "description": "Line one.\nLine two.\nLine three.\nLine four.",
        "attackScenario": "1. deposit 2. withdraw twice",
        "impact": "Loss of all funds", "recommendation": "fix",
        "poc": "RUNNABLE PoC: test/PoC.t.sol - `forge test --match-path test/PoC.t.sol`",
    }]}
    result = write_immunefi_reports(report, tmp_path / "out", repo=repo)
    assert result["written"] == 1
    body = (tmp_path / "out" / "immunefi" / result["files"][0].split("/")[-1]).read_text()
    assert _KEY not in body
    assert "test_exploit" in body          # the exploit code itself still ships
    assert result["redacted"] and result["redacted"][0]["id"] == "H-01"


# ── 8A rejoin: own id first, an ambiguous sourceId never wins ─────────────


def test_shared_source_id_does_not_cross_attach_poc() -> None:
    vf = {"findings": [
        {"id": "CAND-001", "sourceId": "INV-003", "title": "drift via mint",
         "poc": "RUNNABLE PoC: test/A.t.sol", "rootCause": "mint rounds up",
         "callSequence": ["mint"]},
        {"id": "CAND-002", "sourceId": "INV-003", "title": "drift via burn",
         "poc": "RUNNABLE PoC: test/B.t.sol", "rootCause": "burn skips update",
         "callSequence": ["burn"]},
    ]}
    tri = [{"id": v["id"], "sourceId": v["sourceId"], "title": v["title"],
            "severity": "High"} for v in vf["findings"]]
    out = prefill_finding_templates(
        tri, assign_finding_ids(tri),
        attack_scenarios=_attack_scenarios(vf), poc_texts=_poc_texts(vf),
        root_causes=_root_causes(vf))
    by_title = {p.title: p for p in out}
    burn = by_title["drift via burn"]
    assert "B.t.sol" in burn.poc
    assert burn.rootCause == "burn skips update"
    assert burn.attackScenario.endswith("burn")
    # The shared back-ref is ambiguous, so it is not a key at all.
    assert "INV-003" not in _poc_texts(vf)


def test_unique_source_id_still_rejoins() -> None:
    vf = {"findings": [{"id": "CAND-001", "sourceId": "F-004",
                        "poc": "RUNNABLE PoC: test/A.t.sol"}]}
    assert _poc_texts(vf) == {"CAND-001": "RUNNABLE PoC: test/A.t.sol",
                              "F-004": "RUNNABLE PoC: test/A.t.sol"}


# ── PoC narrowing: F-1 is not F-10 ───────────────────────────────────────


def test_match_test_respects_numeric_boundary() -> None:
    src = ("function test_F10_drain() public {}\n"
           "function test_reentrancy_drain() public {}\n")
    assert _match_test_for(ExploitCandidate(id="F-1", sourceId=""), src) == ""
    assert _match_test_for(
        ExploitCandidate(id="CAND-001", sourceId="F-1"), src) == ""
    assert _match_test_for(
        ExploitCandidate(id="F-10", sourceId=""), src) == "test_F10_drain"


def test_match_test_still_finds_its_own_test() -> None:
    src = ("function test_F1_drain() public {}\n"
           "function test_F10_drain() public {}\n")
    assert _match_test_for(ExploitCandidate(id="F-1", sourceId=""), src) == "test_F1_drain"
