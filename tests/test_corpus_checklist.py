"""Tests for the checklist artefact and its renderer (#243)."""

from __future__ import annotations

from audit_core.phases.p2_threat_modeling.findings_corpus import build_checklist
from audit_core.render import render

VAULT_FP = {"category": "defi-vault", "ercsDetected": ["ERC20", "ERC4626"]}
SOURCES = [(
    "src/Vault.sol",
    "function deposit(uint a) public { if (totalSupply == 0) { s = a; } }\n"
    "int p = feed.latestRoundData();",
)]


def test_checklist_orders_high_first():
    data = build_checklist(VAULT_FP, SOURCES)
    severities = [it["severity"] for it in data["items"]]
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    assert severities == sorted(severities, key=lambda s: order[s])
    assert severities[0] == "high"


def test_checklist_items_are_localised():
    data = build_checklist(VAULT_FP, SOURCES)
    fdi = next(it for it in data["items"] if it["id"] == "first-depositor-inflation")
    assert fdi["sites"]
    assert fdi["sites"][0]["file"] == "src/Vault.sol"


def test_counts_match_items():
    data = build_checklist(VAULT_FP, SOURCES)
    total = sum(data["counts"].values())
    assert total == len(data["items"])


def test_empty_when_no_match():
    data = build_checklist({"category": "unrelated"}, [])
    assert data == {"items": [], "counts": {"high": 0, "medium": 0, "low": 0, "info": 0}}


def test_render_lists_items_with_severity_and_sites():
    data = build_checklist(VAULT_FP, SOURCES)
    md = render("checklist.json", data)
    assert "Protocol-Specific Review Checklist" in md
    assert "HIGH" in md
    assert "src/Vault.sol:" in md
    assert "[ ]" in md


def test_render_empty():
    md = render("checklist.json", {"items": [], "counts": {}})
    assert "No historical-findings patterns matched" in md
