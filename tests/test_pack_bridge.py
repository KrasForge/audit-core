"""The pack bridge under ``pack_bridge_api = "v1"`` (AUDIT-201).

A static hit is a candidate. Only a verified execution receipt or a
schema-checked carve-out makes it a validated finding, whichever door it came in
by: the CLI, the MCP tool, or p7 reading p4's ``findings.json`` directly.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from audit_core import pack_api
from audit_core.cli import main
from audit_core.pack_api import PackDescriptor, PocRunner
from audit_core.pack_bridge import (
    bridge_finding,
    bridge_findings,
    classify,
    normalize_severity,
    route_findings,
)
from audit_core.pack_receipt import run_poc
from audit_core.validation_gate import admission_error

IDS = ["solana-001-missing-signer", "solana-002-oracle-staleness"]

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
    # No pack here, so the title is humanised; audit-packs covers the taxonomy.
    assert out["title"] == "Missing signer check"
    assert out["impact"] == raw["message"]
    assert out["source"] == "solana:missing-signer"
    assert out["sourcePhase"] == "pack-bridge"

    # No fabricated PoC — a truthy empty dict would mislead p7's heuristics.
    assert "poc" not in out


def test_static_hits_are_candidates_never_findings() -> None:
    payload = bridge_findings(FINDINGS_JSON, pack="solana")

    assert payload["findings"] == []
    assert payload["bridgeApi"] == "v1"
    assert (payload["findingCount"], payload["candidateCount"]) == (0, 2)
    assert payload["counts"] == {
        "critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0,
    }
    assert [c["id"] for c in payload["candidates"]] == IDS
    assert all("receipt" in c["notValidatedReason"] for c in payload["candidates"])


def test_bridge_findings_accepts_bare_list_and_empty() -> None:
    assert bridge_findings(FINDINGS_JSON["findings"], pack="solana")["candidateCount"] == 2
    assert bridge_findings({}, pack="solana")["candidateCount"] == 0
    assert bridge_findings({"findings": None}, pack="solana")["candidateCount"] == 0


GOOD_CARVE_OUT = {
    "category": "informational",
    "reason": "The value is emitted in an event only and gates nothing.",
    "demonstration": "No reader of last_seen exists outside the event at lib.rs:88.",
}


@pytest.mark.parametrize("change,why", [
    ({"category": "too-hard-to-prove"}, "is not one of"),
    ({"reason": "n/a"}, "reason must be"),
    ({"demonstration": ""}, "demonstration must be"),
    ({"validated": True}, "unknown field"),
])
def test_a_malformed_carve_out_does_not_validate(change: dict, why: str) -> None:
    raw = {**FINDINGS_JSON["findings"][0], "severity": "low",
           "nonExploit": {**GOOD_CARVE_OUT, **change}}
    payload = bridge_findings([raw], pack="solana")
    assert payload["findings"] == []
    assert why in payload["candidates"][0]["notValidatedReason"]


def test_a_carve_out_validates_only_where_it_does_not_contradict_the_severity() -> None:
    raw = {**FINDINGS_JSON["findings"][0], "nonExploit": GOOD_CARVE_OUT}
    assert bridge_findings([{**raw, "severity": "high"}], pack="solana")["findings"] == []
    (row,) = bridge_findings([{**raw, "severity": "info"}], pack="solana")["findings"]
    assert row["status"] == "not-applicable"
    assert admission_error(row) == ""


def test_title_humanized_when_taxonomy_absent() -> None:
    raw = {"detector": "x", "category": "some-made-up-category", "severity": "low"}
    out = bridge_finding(raw, pack="nonexistent-pack", index=0)
    assert out["title"] == "Some made up category"


# ── integration: CLI drives the bridge into a p7-consumable artefact ────────


def _write_findings(out: Path) -> None:
    solana_out = out / "solana"
    solana_out.mkdir(parents=True)
    (solana_out / "findings.json").write_text(json.dumps(FINDINGS_JSON))


def _p6(out: Path, name: str, key: str) -> list[dict]:
    return json.loads((out / "p6_exploit_development" / name).read_text())[key]


def _cli(monkeypatch, *argv: object) -> None:
    monkeypatch.setattr(sys, "argv", ["audit-core", *map(str, argv)])
    main()


def test_unproven_hits_reach_p4_and_p6_but_not_validated_or_p7(tmp_path, monkeypatch) -> None:
    prog, out = tmp_path / "prog", tmp_path / "out"
    prog.mkdir()
    _write_findings(out)
    _cli(monkeypatch, "pack-bridge", "solana", "--program", prog, "--output-dir", out)

    p4 = json.loads((out / "p4_manual_review" / "findings.json").read_text())["findings"]
    assert [f["id"] for f in p4] == IDS
    assert [c["id"] for c in _p6(out, "exploit-candidates.json", "candidates")] == IDS
    assert _p6(out, "validated-findings.json", "findings") == []

    # p7 also reads p4 directly, which must not be a way round the gate.
    _cli(monkeypatch, "severity-prep", prog, "--output-dir", out)
    prep = json.loads((out / "p7_severity_triage" / "severity-prep.json").read_text())
    assert prep["findings"] == []


def test_rebridging_is_idempotent_and_spares_other_producers(tmp_path) -> None:
    out = tmp_path / "out"
    p4, p6 = out / "p4_manual_review", out / "p6_exploit_development"
    p4.mkdir(parents=True)
    p6.mkdir(parents=True)
    (p4 / "findings.json").write_text(json.dumps({"findings": [{"id": "F-001", "title": "a"}]}))
    (p6 / "validated-findings.json").write_text(json.dumps(
        {"findings": [{"id": "CAND-001"}], "discarded": [{"id": "x"}]}))
    for _ in range(2):
        route_findings(FINDINGS_JSON, pack="solana", output_dir=out, program=tmp_path)
    rows = json.loads((p4 / "findings.json").read_text())["findings"]
    assert [r["id"] for r in rows] == ["F-001", *IDS]
    vf = json.loads((p6 / "validated-findings.json").read_text())
    assert vf == {"findings": [{"id": "CAND-001"}], "discarded": [{"id": "x"}]}


def test_a_reviewers_decision_survives_a_rebridge(tmp_path) -> None:
    route_findings(FINDINGS_JSON, pack="solana", output_dir=tmp_path, program=tmp_path)
    path = tmp_path / "p4_manual_review" / "findings.json"
    data = json.loads(path.read_text())
    data["findings"][0].update(status="rejected", severity="Low")
    path.write_text(json.dumps(data))
    route_findings(FINDINGS_JSON, pack="solana", output_dir=tmp_path, program=tmp_path)
    row = json.loads(path.read_text())["findings"][0]
    assert (row["status"], row["severity"]) == ("rejected", "Low")


def test_mcp_pack_bridge_tool(tmp_path) -> None:
    from audit_core.mcp_server import pack_bridge

    out = tmp_path / "out"
    _write_findings(out)
    # The repo path must exist: `_resolve` now rejects a non-directory rather
    # than fabricating an empty artefact under it. (#2729)
    (tmp_path / "prog").mkdir()
    payload = asyncio.run(pack_bridge("solana", str(tmp_path / "prog"), str(out)))
    assert (payload["findingCount"], payload["candidateCount"]) == (0, 2)
    assert _p6(out, "validated-findings.json", "findings") == []


# ── receipts, against a fake pack whose "toolchain" is this interpreter ─────


@pytest.fixture
def fakepack(monkeypatch):
    runner = PocRunner(
        kind="dynamic", argv=(sys.executable, "poc.py", "{test}"),
        executed=r"^RUN {test}$", passed=r"^PASS {test}$")
    desc = PackDescriptor(name="solana", module="none", out_dir="solana",
                          tier="active", runners=(runner,))
    monkeypatch.setattr(pack_api, "installed_packs", lambda: {"solana": desc})


POC = """import sys
name = sys.argv[1]
if name == "poc": print("RUN poc"); print("PASS poc")
if name == "red": print("RUN red"); sys.exit(1)
"""


def _prove(tmp_path: Path, test: str = "poc") -> dict:
    prog = tmp_path / "prog"
    prog.mkdir(exist_ok=True)
    (prog / "poc.py").write_text(POC)
    return run_poc("solana", prog, FINDINGS_JSON["findings"][0], finding_id=IDS[0],
                   test=test, poc=prog / "poc.py", output_dir=tmp_path / "out")


def _validated(tmp_path: Path, findings: object = FINDINGS_JSON) -> tuple[list[str], str]:
    payload = route_findings(findings, pack="solana", output_dir=tmp_path / "out",
                             program=tmp_path / "prog")
    reason = payload["candidates"][0]["notValidatedReason"] if payload["candidates"] else ""
    return [f["id"] for f in payload["findings"]], reason


def test_a_passing_receipt_validates_exactly_its_finding(tmp_path, fakepack) -> None:
    assert _prove(tmp_path)["ok"]
    assert _validated(tmp_path)[0] == [IDS[0]]
    (row,) = _p6(tmp_path / "out", "validated-findings.json", "findings")
    assert admission_error(row) == ""


@pytest.mark.parametrize("test", ["red", "matches_nothing"])
def test_no_receipt_for_a_failing_or_unmatched_poc(tmp_path, fakepack, test: str) -> None:
    assert not _prove(tmp_path, test)["ok"]
    assert not list((tmp_path / "out").rglob("receipts/*.json"))
    assert _validated(tmp_path)[0] == []


def _edit(path: Path, **changes: object) -> None:
    path.write_text(json.dumps({**json.loads(path.read_text()), **changes}))


@pytest.mark.parametrize("tamper,why", [
    (lambda p, r: (p / "poc.py").write_text("pass"), "changed since it was run"),
    (lambda p, r: r.with_suffix(".log").write_text("RUN poc\nPASS poc"), "modified"),
    (lambda p, r: _edit(r, returncode=1), "exited 1"),
    (lambda p, r: _edit(r, findingId=IDS[1]), "no solana-dynamic"),
    (lambda p, r: _edit(r, test="other"), "does not show"),
    (lambda p, r: _edit(r, runner="solana-detect"), "not a PoC runner"),
    (lambda p, r: _edit(r, pocFile="../elsewhere.py"), "not in the program tree"),
    (lambda p, r: r.write_text("{}"), "no solana-dynamic"),
])
def test_a_tampered_receipt_proves_nothing(tmp_path, fakepack, tamper, why: str) -> None:
    receipt = Path(_prove(tmp_path)["receipt"])
    tamper(tmp_path / "prog", receipt)
    ids, reason = _validated(tmp_path)
    assert ids == []
    assert why in reason


def test_a_receipt_does_not_follow_its_id_onto_another_bug(tmp_path, fakepack) -> None:
    _prove(tmp_path)
    moved = {"findings": [{**FINDINGS_JSON["findings"][0], "line": 200}]}
    ids, reason = _validated(tmp_path, moved)
    assert ids == []
    assert "the finding changed" in reason
