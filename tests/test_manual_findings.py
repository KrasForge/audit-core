"""Tests for Phase 4C — Manual Findings Collection."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from audit_core.models import (
    Finding,
    ManualFindings,
    ReviewExploitCandidate,
    ReviewExploitCandidates,
    SuspiciousSite,
    SuspiciousSites,
    UntestedInvariant,
    UntestedInvariants,
)
from audit_core.phases.p4_manual_review.manual_findings import (
    add_finding,
    add_suspicious_site,
    add_untested_invariant,
    promote_to_exploit_candidate,
)

# ── model defaults ──────────────────────────────────────────────────────


def test_finding_defaults() -> None:
    f = Finding()
    assert f.id == ""
    assert f.lane == ""
    assert f.status == ""
    assert f.severity == ""
    assert f.title == ""
    assert f.file == ""
    assert f.line == 0
    assert f.description == ""
    assert f.riskCluster == ""
    assert f.attackObjective == 0
    assert f.hypothesis == ""
    assert f.needsPoc is False
    assert f.needsFuzz is False
    assert f.needsFormal is False


def test_manual_findings_defaults() -> None:
    mf = ManualFindings()
    assert mf.findings == []
    assert mf.notes == ""


def test_manual_findings_to_dict() -> None:
    mf = ManualFindings(
        findings=[Finding(id="F-001", title="test")],
        notes="note",
    )
    d = mf.to_dict()
    assert d["notes"] == "note"
    assert len(d["findings"]) == 1
    assert d["findings"][0]["id"] == "F-001"


def test_suspicious_site_defaults() -> None:
    s = SuspiciousSite()
    assert s.file == ""
    assert s.function == ""
    assert s.reason == ""
    assert s.lane == ""
    assert s.severity == ""
    assert s.hypothesis == ""
    assert s.riskCluster == ""


def test_suspicious_sites_to_dict() -> None:
    ss = SuspiciousSites(
        sites=[SuspiciousSite(file="a.sol", function="f")],
    )
    d = ss.to_dict()
    assert len(d["sites"]) == 1
    assert d["sites"][0]["file"] == "a.sol"


def test_review_exploit_candidate_defaults() -> None:
    c = ReviewExploitCandidate()
    assert c.findingId == ""
    assert c.lane == ""
    assert c.title == ""
    assert c.severity == ""
    assert c.attackPath == ""
    assert c.readyForPoc is False


def test_review_exploit_candidates_to_dict() -> None:
    rc = ReviewExploitCandidates(
        candidates=[ReviewExploitCandidate(findingId="F-001", title="test")],
    )
    d = rc.to_dict()
    assert len(d["candidates"]) == 1
    assert d["candidates"][0]["findingId"] == "F-001"


def test_untested_invariant_defaults() -> None:
    i = UntestedInvariant()
    assert i.id == ""
    assert i.description == ""
    assert i.category == ""
    assert i.source == ""


def test_untested_invariants_to_dict() -> None:
    ui = UntestedInvariants(
        invariants=[UntestedInvariant(id="UI-001", description="x")],
    )
    d = ui.to_dict()
    assert len(d["invariants"]) == 1
    assert d["invariants"][0]["id"] == "UI-001"


# ── add_finding ─────────────────────────────────────────────────────────


def test_add_finding_creates_file(tmp_path: Path) -> None:
    result = add_finding(
        tmp_path,
        title="Reentrancy in withdraw",
        severity="High",
        description="No CEI pattern in withdraw()",
        file="src/Vault.sol",
        line=42,
        lane="4.1",
    )
    assert len(result.findings) == 1
    assert result.findings[0].id == "F-001"
    assert result.findings[0].title == "Reentrancy in withdraw"
    assert (tmp_path / "findings.json").exists()

    # Verify file roundtrips.
    raw = json.loads((tmp_path / "findings.json").read_text())
    assert raw["findings"][0]["severity"] == "High"


def test_add_finding_auto_increments_id(tmp_path: Path) -> None:
    add_finding(tmp_path, title="First", severity="Low", description="A")
    result = add_finding(tmp_path, title="Second", severity="Medium", description="B")
    assert len(result.findings) == 2
    assert result.findings[0].id == "F-001"
    assert result.findings[1].id == "F-002"


def test_add_finding_custom_id(tmp_path: Path) -> None:
    result = add_finding(
        tmp_path,
        title="Custom",
        severity="High",
        description="desc",
        finding_id="CUSTOM-01",
    )
    assert result.findings[0].id == "CUSTOM-01"


def test_add_finding_preserves_existing(tmp_path: Path) -> None:
    # Pre-populate.
    (tmp_path / "findings.json").write_text(json.dumps({
        "findings": [
            {"id": "F-001", "title": "Existing", "severity": "High",
             "description": "old", "lane": "", "status": "open", "file": "",
             "line": 0, "riskCluster": "", "attackObjective": 0,
             "hypothesis": "", "needsPoc": False, "needsFuzz": False,
             "needsFormal": False}
        ],
        "notes": "keep me",
    }))
    result = add_finding(tmp_path, title="New", severity="Low", description="new")
    assert len(result.findings) == 2
    assert result.findings[0].title == "Existing"
    assert result.findings[1].id == "F-002"
    assert result.notes == "keep me"


# ── add_suspicious_site ─────────────────────────────────────────────────


def test_add_suspicious_site_creates_file(tmp_path: Path) -> None:
    result = add_suspicious_site(
        tmp_path,
        file="src/Token.sol",
        function="transfer",
        reason="Unchecked return value",
    )
    assert len(result.sites) == 1
    assert result.sites[0].file == "src/Token.sol"
    assert (tmp_path / "suspicious-sites.json").exists()


def test_add_suspicious_site_appends(tmp_path: Path) -> None:
    add_suspicious_site(tmp_path, file="a.sol", function="f1", reason="r1")
    result = add_suspicious_site(tmp_path, file="b.sol", function="f2", reason="r2")
    assert len(result.sites) == 2


# ── promote_to_exploit_candidate ────────────────────────────────────────


def test_promote_creates_file(tmp_path: Path) -> None:
    result = promote_to_exploit_candidate(
        tmp_path,
        findingId="F-001",
        title="Reentrancy",
        severity="High",
        attackPath="call withdraw → reenter → drain",
    )
    assert len(result.candidates) == 1
    assert result.candidates[0].findingId == "F-001"
    assert (tmp_path / "exploit-candidates.json").exists()


def test_promote_appends(tmp_path: Path) -> None:
    promote_to_exploit_candidate(
        tmp_path, findingId="F-001", title="A", severity="High", attackPath="p1",
    )
    result = promote_to_exploit_candidate(
        tmp_path, findingId="F-002", title="B", severity="Medium", attackPath="p2",
    )
    assert len(result.candidates) == 2


# ── add_untested_invariant ──────────────────────────────────────────────


def test_add_untested_invariant_creates_file(tmp_path: Path) -> None:
    result = add_untested_invariant(
        tmp_path,
        description="totalAssets >= totalSupply * pricePerShare",
        category="accounting",
    )
    assert len(result.invariants) == 1
    assert result.invariants[0].id == "UI-001"
    assert (tmp_path / "untested-invariants.json").exists()


def test_add_untested_invariant_auto_increments(tmp_path: Path) -> None:
    add_untested_invariant(tmp_path, description="inv1")
    result = add_untested_invariant(tmp_path, description="inv2")
    assert result.invariants[0].id == "UI-001"
    assert result.invariants[1].id == "UI-002"


def test_add_untested_invariant_custom_id(tmp_path: Path) -> None:
    result = add_untested_invariant(
        tmp_path, description="x", invariant_id="MY-001",
    )
    assert result.invariants[0].id == "MY-001"


# ── MCP tool integration ───────────────────────────────────────────────


def test_add_finding_mcp_tool(tmp_path: Path) -> None:
    from audit_core.mcp_server import mcp

    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("add_finding", {
            "repo": str(tmp_path),
            "title": "MCP finding",
            "severity": "High",
            "description": "From MCP",
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert len(data["findings"]) == 1
    assert data["findings"][0]["id"] == "F-001"
    assert (tmp_path / "audit-output" / "p4_manual_review" / "findings.json").exists()


def test_add_suspicious_site_mcp_tool(tmp_path: Path) -> None:
    from audit_core.mcp_server import mcp

    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("add_suspicious_site", {
            "repo": str(tmp_path),
            "file": "Vault.sol",
            "function": "withdraw",
            "reason": "No reentrancy guard",
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert len(data["sites"]) == 1
    assert (tmp_path / "audit-output" / "p4_manual_review" / "suspicious-sites.json").exists()


def test_promote_to_exploit_candidate_mcp_tool(tmp_path: Path) -> None:
    from audit_core.mcp_server import mcp

    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("promote_to_exploit_candidate", {
            "repo": str(tmp_path),
            "findingId": "F-001",
            "title": "Reentrancy",
            "severity": "High",
            "attackPath": "call → reenter → drain",
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert len(data["candidates"]) == 1
    assert (tmp_path / "audit-output" / "p4_manual_review" / "exploit-candidates.json").exists()


def test_add_untested_invariant_mcp_tool(tmp_path: Path) -> None:
    from audit_core.mcp_server import mcp

    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("add_untested_invariant", {
            "repo": str(tmp_path),
            "description": "totalAssets >= totalDebt",
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert len(data["invariants"]) == 1
    assert data["invariants"][0]["id"] == "UI-001"
    assert (tmp_path / "audit-output" / "p4_manual_review" / "untested-invariants.json").exists()


# ── #1082: corrupt findings.json must not silently overwrite ──────────────


def test_load_corrupt_findings_raises_not_overwrites(tmp_path: Path) -> None:
    import pytest

    # A truncated / partially-written findings.json holds the auditor's work.
    corrupt = tmp_path / "findings.json"
    corrupt.write_text('{"findings": [{"id": "F-001", "title": "real work"')  # truncated
    with pytest.raises(ValueError):
        add_finding(tmp_path, title="New", severity="Low", description="x")
    # The original bytes are preserved (not overwritten) and backed up.
    assert corrupt.read_text().startswith('{"findings": [{"id": "F-001"')
    assert (tmp_path / "findings.json.corrupt").exists()


# ── #1084: idempotent add_* / promote_* ───────────────────────────────────


def test_add_finding_idempotent_same_site(tmp_path: Path) -> None:
    add_finding(tmp_path, title="Reentrancy", file="V.sol", line=10, severity="Low")
    result = add_finding(tmp_path, title="Reentrancy", file="V.sol", line=10,
                         severity="High", description="updated")
    assert len(result.findings) == 1                # not appended twice
    assert result.findings[0].id == "F-001"         # id reused
    assert result.findings[0].severity == "High"    # fields updated in place


def test_add_finding_explicit_id_upserts(tmp_path: Path) -> None:
    add_finding(tmp_path, finding_id="F-042", title="A", severity="Low")
    result = add_finding(tmp_path, finding_id="F-042", title="A", severity="Critical")
    assert len(result.findings) == 1
    assert result.findings[0].severity == "Critical"


def test_promote_idempotent_same_finding(tmp_path: Path) -> None:
    promote_to_exploit_candidate(tmp_path, findingId="F-001", title="X")
    result = promote_to_exploit_candidate(tmp_path, findingId="F-001", title="X",
                                          readyForPoc=True)
    assert len(result.candidates) == 1              # not promoted twice
    assert result.candidates[0].readyForPoc is True


def test_add_suspicious_site_idempotent(tmp_path: Path) -> None:
    add_suspicious_site(tmp_path, file="V.sol", function="f", reason="r")
    result = add_suspicious_site(tmp_path, file="V.sol", function="f", reason="r",
                                 severity="High")
    assert len(result.sites) == 1
    assert result.sites[0].severity == "High"


def test_add_untested_invariant_idempotent(tmp_path: Path) -> None:
    add_untested_invariant(tmp_path, description="a==b", category="accounting")
    result = add_untested_invariant(tmp_path, description="a==b", category="accounting",
                                    source="lane-4C.2")
    assert len(result.invariants) == 1
    assert result.invariants[0].source == "lane-4C.2"


# ── #1923: atomic _save, malformed-input guards, key-preserving upsert ─────


def test_save_atomic_leaves_prior_intact_on_interrupted_write(
    tmp_path: Path, monkeypatch,
) -> None:
    """A crash at the atomic-rename step must not truncate the prior work product
    (the pre-fix `path.write_text` truncated in place, losing prior findings)."""
    import pytest

    import audit_core.phases.p4_manual_review.manual_findings as mf

    add_finding(tmp_path, title="Prior", file="V.sol", line=1, description="keep me")
    original = (tmp_path / "findings.json").read_text()

    def boom(src, dst):  # simulate a crash during the atomic rename
        raise OSError("simulated crash during rename")

    monkeypatch.setattr(mf.os, "replace", boom)
    with pytest.raises(OSError):
        add_finding(tmp_path, title="New", file="X.sol", line=2, description="lost")

    # Prior findings.json is byte-for-byte intact (never truncated in place)...
    assert (tmp_path / "findings.json").read_text() == original
    # ...and no partial sibling temp file was stranded.
    assert list(tmp_path.glob(".findings.json.tmp*")) == []


def test_load_top_level_list_refused_not_attributeerror(tmp_path: Path) -> None:
    """A valid-but-non-object findings.json (top-level `[]`) is corruption: backed
    up and refused, not silently crashed with a raw AttributeError on raw.get()."""
    import pytest

    bad = tmp_path / "findings.json"
    bad.write_text("[]")  # valid JSON, wrong shape
    with pytest.raises(ValueError):
        add_finding(tmp_path, title="New", severity="Low", description="x")
    assert bad.read_text() == "[]"                       # bytes preserved
    assert (tmp_path / "findings.json.corrupt").exists()  # backed up


def test_next_id_tolerates_null_id_and_non_dict_entries(tmp_path: Path) -> None:
    """A present-but-null id and a non-dict entry must not crash _next_id /
    _match_index (pre-fix: None.startswith / non-dict.get)."""
    (tmp_path / "findings.json").write_text(json.dumps({
        "findings": [
            {"id": None, "title": "null-id", "file": "a.sol", "line": 1},
            "not-a-dict",
            {"id": "F-007", "title": "real", "file": "b.sol", "line": 2},
        ],
        "notes": "",
    }))
    result = add_finding(tmp_path, title="Fresh", file="c.sol", line=3, description="x")
    # Next id continues past the highest real F- id without crashing.
    new = next(f for f in result.findings if f.title == "Fresh")
    assert new.id == "F-008"


def test_add_finding_no_site_does_not_collapse(tmp_path: Path) -> None:
    """Two findings with no title/location must not collapse to one via the
    degenerate ("", 0, "") key (pre-fix: the second overwrote the first)."""
    add_finding(tmp_path, description="first bug", severity="Low")
    result = add_finding(tmp_path, description="second bug", severity="High")
    assert len(result.findings) == 2
    assert {f.description for f in result.findings} == {"first bug", "second bug"}


def test_add_finding_preserves_unknown_lineage_key(tmp_path: Path) -> None:
    """An unknown per-finding key (a #1292 lineage trail) on an existing finding
    survives a subsequent unrelated add (pre-fix: rebuilt from dataclass → dropped)."""
    (tmp_path / "findings.json").write_text(json.dumps({
        "findings": [
            {"id": "F-001", "title": "Reentrancy", "file": "V.sol", "line": 10,
             "status": "open", "description": "d",
             "lineage": [{"phase": "p1", "note": "seeded from fingerprint"}]},
        ],
        "notes": "",
    }))
    add_finding(tmp_path, title="Other", file="X.sol", line=5, description="x")
    raw = json.loads((tmp_path / "findings.json").read_text())
    f1 = next(f for f in raw["findings"] if f["id"] == "F-001")
    assert f1["lineage"] == [{"phase": "p1", "note": "seeded from fingerprint"}]


def test_add_finding_upsert_preserves_unknown_lineage_key(tmp_path: Path) -> None:
    """The upsert path (updating an existing record in place) also preserves the
    unknown key while updating the changed fields."""
    (tmp_path / "findings.json").write_text(json.dumps({
        "findings": [
            {"id": "F-001", "title": "Reentrancy", "file": "V.sol", "line": 10,
             "status": "open", "severity": "Low", "lineage": ["seed"]},
        ],
        "notes": "",
    }))
    add_finding(tmp_path, finding_id="F-001", title="Reentrancy", file="V.sol",
                line=10, severity="High")
    raw = json.loads((tmp_path / "findings.json").read_text())
    assert raw["findings"][0]["lineage"] == ["seed"]     # unknown key survives
    assert raw["findings"][0]["severity"] == "High"      # changed field applied


# ── #2351 — a partial re-add must not reset the fields it omits ─────────


def test_partial_re_add_preserves_omitted_fields(tmp_path: Path) -> None:
    """`add_finding` overlaid the full `asdict(Finding(...))`, so a re-touch of
    an existing finding silently reset every field the caller did not supply to
    its signature default — most damagingly `status` back to "open" and
    `needsPoc`/`needsFuzz`/`needsFormal` back to False, plus `lane`,
    `hypothesis`, `riskCluster` and `description`. (#2351)"""
    add_finding(
        tmp_path, title="Reentrancy", file="V.sol", line=10, severity="High",
        description="full write-up", hypothesis="drain vault", lane="4.1",
        riskCluster="reentrancy", needsPoc=True, status="confirmed",
    )
    add_finding(tmp_path, title="Reentrancy", file="V.sol", line=10, severity="Critical")

    row = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert row["severity"] == "Critical", "the supplied field must be applied"
    assert row["status"] == "confirmed"
    assert row["description"] == "full write-up"
    assert row["hypothesis"] == "drain vault"
    assert row["lane"] == "4.1"
    assert row["riskCluster"] == "reentrancy"
    assert row["needsPoc"] is True


def test_new_finding_still_defaults_status_open(tmp_path: Path) -> None:
    add_finding(tmp_path, title="T", file="V.sol", line=1, severity="Low")
    row = json.loads((tmp_path / "findings.json").read_text())["findings"][0]
    assert row["status"] == "open"


def test_partial_re_add_preserves_sites_candidates_and_invariants(tmp_path: Path) -> None:
    """The same overlay bug in the three sibling recorders. (#2351)"""
    add_suspicious_site(
        tmp_path, file="V.sol", function="withdraw", reason="unchecked",
        lane="4.2", severity="High", hypothesis="drain", riskCluster="reentrancy",
    )
    add_suspicious_site(
        tmp_path, file="V.sol", function="withdraw", reason="unchecked",
        severity="Critical",
    )
    site = json.loads((tmp_path / "suspicious-sites.json").read_text())["sites"][0]
    assert (site["severity"], site["lane"], site["hypothesis"]) == (
        "Critical", "4.2", "drain",
    )

    promote_to_exploit_candidate(
        tmp_path, findingId="F-001", title="Drain", severity="High",
        attackPath="deposit→withdraw", lane="4.2", readyForPoc=True,
    )
    promote_to_exploit_candidate(tmp_path, findingId="F-001", severity="Critical")
    cand = json.loads((tmp_path / "exploit-candidates.json").read_text())["candidates"][0]
    assert (cand["severity"], cand["title"], cand["attackPath"], cand["readyForPoc"]) == (
        "Critical", "Drain", "deposit→withdraw", True,
    )

    add_untested_invariant(
        tmp_path, description="sum(balances)==totalSupply",
        category="accounting", source="p2",
    )
    add_untested_invariant(
        tmp_path, description="sum(balances)==totalSupply", category="accounting",
    )
    inv = json.loads((tmp_path / "untested-invariants.json").read_text())["invariants"][0]
    assert inv["source"] == "p2"
