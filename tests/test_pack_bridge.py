"""Tests for the findings bridge (#641): pack findings.json → validated-findings.json.

Proves (1) the normaliser maps pack Finding fields onto the engine validated-finding
model correctly, and (2) a pack findings.json driven through the ``pack-bridge`` CLI
lands in a p7-consumable artefact that ``severity-prep`` folds into severity-prep.json.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.pack_bridge import (
    bridge_finding,
    bridge_findings,
    classify,
    normalize_severity,
)

# A pack findings.json payload (the flat shape every pack's detectors emit).
FINDINGS_JSON = {
    "findings": [
        {
            "detector": "missing-signer",
            "category": "missing-signer-check",
            "severity": "high",
            "confidence": 0.92,
            "message": "withdraw moves lamports from vault without a signer check",
            "file": "programs/vault/src/lib.rs",
            "line": 88,
            "instruction": "withdraw",
        },
        {
            "detector": "oracle-staleness",
            "category": "oracle-validation",
            "severity": "medium",
            "confidence": 0.55,
            "message": "pyth price read without a publish_time staleness guard",
            "file": "programs/vault/src/oracle.rs",
            "line": 22,
            "instruction": "refresh_price",
        },
    ],
    "detectorsRun": ["missing-signer", "oracle-staleness"],
    "toolsRun": [],
    "counts": {"high": 1, "medium": 1, "low": 0, "info": 0},
}


# ── unit: severity + classification helpers ────────────────────────────────


def test_normalize_severity() -> None:
    assert normalize_severity("high") == "High"
    assert normalize_severity("MEDIUM") == "Medium"
    assert normalize_severity("info") == "Info"
    assert normalize_severity("informational") == "Info"
    assert normalize_severity("bogus") == ""


def test_classify_preserves_severity_tier() -> None:
    # A high finding stays in the High tier (typical severity High).
    assert classify("missing-signer-check", "high") == "insolvency"
    # Keyword refinement within the tier gives a better label.
    assert classify("governance-flashloan", "high") == "governance-capture"
    assert classify("oracle-validation", "medium") == "oracle-abuse"
    assert classify("dos-griefing", "medium") == "dos"
    assert classify("misc", "low") == "misconfiguration"
    # Unknown severity → no classification.
    assert classify("whatever", "bogus") == ""


# ── unit: field mapping ─────────────────────────────────────────────────────


def test_bridge_finding_field_mapping() -> None:
    raw = FINDINGS_JSON["findings"][0]
    out = bridge_finding(raw, pack="solana", index=0)

    # Provenance preserved verbatim.
    assert out["pack"] == "solana"
    assert out["detector"] == "missing-signer"
    assert out["category"] == "missing-signer-check"
    assert out["confidence"] == 0.92
    assert out["file"] == "programs/vault/src/lib.rs"
    assert out["line"] == 88
    assert out["instruction"] == "withdraw"

    # Mapped fields.
    assert out["id"] == "solana-001-missing-signer"
    assert out["severity"] == "High"  # normalised
    assert out["classification"] == "insolvency"  # High-tier classification
    # Title resolved from the Solana taxonomy (not just humanised).
    assert out["title"] == "Missing signer check"
    assert out["impact"] == raw["message"]
    assert out["source"] == "solana:missing-signer"
    assert out["sourcePhase"] == "pack-bridge"

    # No fabricated PoC — a truthy empty dict would mislead p7's heuristics.
    assert "poc" not in out


def test_bridge_findings_payload_shape() -> None:
    payload = bridge_findings(FINDINGS_JSON, pack="solana")

    assert payload["pack"] == "solana"
    assert payload["source"] == "pack-bridge"
    assert payload["findingCount"] == 2
    assert payload["discarded"] == []
    assert payload["counts"] == {
        "critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0,
    }
    ids = [f["id"] for f in payload["findings"]]
    assert ids == ["solana-001-missing-signer", "solana-002-oracle-staleness"]


def test_bridge_findings_accepts_bare_list_and_empty() -> None:
    payload = bridge_findings(FINDINGS_JSON["findings"], pack="solana")  # type: ignore[arg-type]
    assert payload["findingCount"] == 2
    assert bridge_findings({}, pack="solana")["findingCount"] == 0


def test_title_humanized_when_taxonomy_absent() -> None:
    raw = {"detector": "x", "category": "some-made-up-category", "severity": "low"}
    out = bridge_finding(raw, pack="nonexistent-pack", index=0)
    assert out["title"] == "Some made up category"


# ── integration: CLI drives the bridge into a p7-consumable artefact ────────


def _write_findings(out: Path) -> None:
    solana_out = out / "solana"
    solana_out.mkdir(parents=True)
    (solana_out / "findings.json").write_text(json.dumps(FINDINGS_JSON))


def test_cli_pack_bridge_writes_validated_findings(tmp_path, monkeypatch) -> None:
    prog = tmp_path / "prog"
    out = tmp_path / "out"
    prog.mkdir()
    _write_findings(out)

    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "pack-bridge", "solana",
         "--program", str(prog), "--output-dir", str(out)],
    )
    main()

    vf = json.loads(
        (out / "p6_exploit_development" / "validated-findings.json").read_text()
    )
    assert vf["pack"] == "solana"
    assert {f["id"] for f in vf["findings"]} == {
        "solana-001-missing-signer", "solana-002-oracle-staleness",
    }


def test_cli_bridge_then_severity_prep_includes_findings(tmp_path, monkeypatch) -> None:
    prog = tmp_path / "prog"
    out = tmp_path / "out"
    prog.mkdir()
    _write_findings(out)

    # 1) bridge the pack findings into validated-findings.json
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "pack-bridge", "solana",
         "--program", str(prog), "--output-dir", str(out)],
    )
    main()

    # 2) run the existing p7 severity-prep over the bridged artefact
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "severity-prep", str(prog), "--output-dir", str(out)],
    )
    main()

    prep = json.loads(
        (out / "p7_severity_triage" / "severity-prep.json").read_text()
    )
    by_id = {f["findingId"]: f for f in prep["findings"]}

    # The bridged findings flowed through severity prep with mapped severity.
    signer = by_id["solana-001-missing-signer"]
    assert signer["title"] == "Missing signer check"
    assert signer["impactCategory"]  # non-empty → classification mapped
    assert signer["typicalSeverity"] == "High"

    oracle = by_id["solana-002-oracle-staleness"]
    assert oracle["typicalSeverity"] == "Medium"
    assert oracle["impactCategory"] == "Oracle abuse"


# ── MCP tool mirrors the CLI ────────────────────────────────────────────────


def test_mcp_pack_bridge_tool(tmp_path) -> None:
    from audit_core.mcp_server import pack_bridge

    out = tmp_path / "out"
    _write_findings(out)
    # The repo path must exist: `_resolve` now rejects a non-directory rather
    # than fabricating an empty artefact under it. (#2729)
    (tmp_path / "prog").mkdir()
    payload = asyncio.run(pack_bridge("solana", str(tmp_path / "prog"), str(out)))
    assert payload["findingCount"] == 2
    assert (out / "p6_exploit_development" / "validated-findings.json").is_file()
