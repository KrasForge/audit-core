"""Lock-in tests for cross-tier finding dedup/merge by code-locus (#1305).

The same bug reported by static (p3), manual (p4) and dynamic (p5) must collapse
to ONE finding carrying the union of the evidence, while two genuinely different
bug classes on the same function stay separate and a lone finding is untouched.
"""

from __future__ import annotations

from audit_core.dedup import locus_fingerprint, merge_findings_by_locus
from audit_core.phases.p8_reporting.automated_report_prep import (
    run_automated_report_prep,
)

# ── code-locus fingerprint ────────────────────────────────────────────────


def test_fingerprint_stable_across_tiers_same_locus():
    # Static reports "src/Vault.sol", dynamic reports the bare basename; both
    # name the same function + classification → identical fingerprint.
    static = {
        "file": "contracts/src/Vault.sol",
        "function": "deposit",
        "classification": "theft",
    }
    dynamic = {
        "affectedCode": "Vault.sol:deposit()",
        "classification": "theft",
    }
    assert locus_fingerprint(static) == locus_fingerprint(dynamic)


def test_fingerprint_differs_by_classification():
    a = {"file": "Vault.sol", "function": "deposit", "classification": "theft"}
    b = {"file": "Vault.sol", "function": "deposit", "classification": "reentrancy"}
    assert locus_fingerprint(a) != locus_fingerprint(b)


def test_fingerprint_empty_when_no_locus():
    assert locus_fingerprint({"classification": "theft"}) == ""
    assert locus_fingerprint({"title": "something"}) == ""


# ── merge behaviour ───────────────────────────────────────────────────────


def test_same_locus_two_tiers_merge_and_union_evidence():
    static = {
        "id": "S-1",
        "sourcePhase": "p3_automated_triage",
        "title": "Reentrancy in withdraw",
        "severity": "Medium",
        "classification": "reentrancy",
        "file": "src/Vault.sol",
        "function": "withdraw",
        "rootCause": "external call before state update",
        "poc": "",
    }
    dynamic = {
        "id": "D-1",
        "sourcePhase": "p5_dynamic_analysis",
        "title": "Reentrancy PoC",
        "severity": "High",
        "classification": "reentrancy",
        "affectedCode": "Vault.sol:withdraw()",
        "rootCause": "",
        "poc": {"file": "test/Reentrancy.t.sol", "command": "forge test"},
    }

    merged = merge_findings_by_locus([static, dynamic])

    assert len(merged) == 1
    m = merged[0]
    # mergedFrom lists BOTH source ids.
    assert set(m["mergedFrom"]) == {"S-1", "D-1"}
    # Evidence unioned: static's root cause AND dynamic's PoC both survive.
    assert m["rootCause"] == "external call before state update"
    assert isinstance(m["poc"], dict) and m["poc"]["file"] == "test/Reentrancy.t.sol"
    # Strongest severity kept.
    assert m["severity"] == "High"


def test_same_locus_different_rootcause_stay_separate():
    # #1965: two genuinely different bugs at the same file+function+classification
    # (a `_burn` revert DoS vs a post-slash underflow) must NOT be folded into one
    # flagship — different root cause ⇒ separately gradeable.
    burn_dos = {
        "id": "F-1", "title": "snapshot DoS", "severity": "Medium",
        "classification": "dos", "file": "SlashStore.sol", "function": "_burn",
        "rootCause": "uncapped _burn reverts when previewWithdraw exceeds balanceOf",
    }
    underflow = {
        "id": "F-2", "title": "post-slash underflow", "severity": "High",
        "classification": "dos", "file": "SlashStore.sol", "function": "_burn",
        "rootCause": "transferToSlashStore subtracts more than held causing underflow",
    }
    merged = merge_findings_by_locus([burn_dos, underflow])
    assert len(merged) == 2                       # not absorbed into one flagship
    assert all("mergedFrom" not in f for f in merged)


def test_same_locus_same_rootcause_still_merges():
    # #1965 regression guard: the anti-absorption guard must NOT block a genuine
    # cross-tier duplicate — a bare confirmation (no root cause) still merges.
    manual = {
        "id": "F-1", "title": "Reentrancy in withdraw", "severity": "Medium",
        "classification": "reentrancy", "file": "Vault.sol", "function": "withdraw",
        "rootCause": "external call before state update",
    }
    fuzz = {
        "id": "F-2", "title": "Reentrancy confirmed", "severity": "High",
        "classification": "reentrancy", "file": "Vault.sol", "function": "withdraw",
        "rootCause": "",  # bare confirmation of the same bug
        "poc": {"file": "test/Re.t.sol"},
    }
    merged = merge_findings_by_locus([manual, fuzz])
    assert len(merged) == 1
    assert set(merged[0]["mergedFrom"]) == {"F-1", "F-2"}


def test_different_classifications_same_function_stay_separate():
    theft = {
        "id": "F-1",
        "title": "Theft in deposit",
        "severity": "High",
        "classification": "theft",
        "file": "Vault.sol",
        "function": "deposit",
    }
    rounding = {
        "id": "F-2",
        "title": "Rounding in deposit",
        "severity": "Low",
        "classification": "rounding",
        "file": "Vault.sol",
        "function": "deposit",
    }

    merged = merge_findings_by_locus([theft, rounding])

    assert len(merged) == 2
    # No over-merge: neither gains a mergedFrom.
    assert all("mergedFrom" not in f for f in merged)


def test_lone_finding_unchanged():
    lone = {
        "id": "F-9",
        "title": "Unbounded loop",
        "severity": "Low",
        "classification": "dos",
        "file": "Pool.sol",
        "function": "sweep",
    }
    merged = merge_findings_by_locus([lone])
    assert merged == [lone]
    assert merged[0] is lone  # byte-for-byte same object, no mergedFrom
    assert "mergedFrom" not in merged[0]


def test_locusless_findings_never_collapse():
    # Two findings with no code locus must NOT merge together (would over-merge
    # every unlocated finding into one).
    a = {"id": "A", "title": "a", "classification": "theft"}
    b = {"id": "B", "title": "b", "classification": "theft"}
    merged = merge_findings_by_locus([a, b])
    assert len(merged) == 2


# ── integration through 8A report prep ─────────────────────────────────────


def test_report_prep_collapses_cross_tier_duplicates(tmp_path):
    triaged = {
        "findings": [
            {
                "findingId": "F-1",
                "sourcePhase": "p3_automated_triage",
                "title": "Reentrancy in withdraw",
                "severity": "Medium",
                "confidence": "medium",
                "classification": "reentrancy",
                "affectedCode": "src/Vault.sol:withdraw()",
                "rootCause": "external call before state update",
            },
            {
                "findingId": "F-2",
                "sourcePhase": "p5_dynamic_analysis",
                "title": "Reentrancy confirmed by fuzzer",
                "severity": "High",
                "confidence": "high",
                "classification": "reentrancy",
                "affectedCode": "src/Vault.sol:withdraw()",
                "poc": {"file": "test/Reentrancy.t.sol", "command": "forge test"},
            },
            {
                "findingId": "F-3",
                "title": "Stale oracle price",
                "severity": "Medium",
                "confidence": "high",
                "classification": "oracle-abuse",
                "affectedCode": "src/PriceOracle.sol:getPrice()",
            },
        ],
    }

    prep = run_automated_report_prep(
        tmp_path, triaged, {}, {}, {}, {}, {},
    )

    # Two distinct findings after the merge (reentrancy dup collapsed).
    assert len(prep.preFilled) == 2

    merged = [pf for pf in prep.preFilled if pf.mergedFrom]
    assert len(merged) == 1
    assert set(merged[0].mergedFrom) == {"F-1", "F-2"}
    # Survivor kept the strongest severity → graded/assigned as High (H-01).
    assert merged[0].severity == "High"
    assert merged[0].assignedId.startswith("H")

    # The distinct oracle finding is untouched (no merge provenance).
    oracle = [pf for pf in prep.preFilled if pf.mergedFrom == []]
    assert len(oracle) == 1


def test_same_basename_different_directory_not_merged():
    # Two different contracts that merely share a filename (Token.sol, Vault.sol,
    # IERC20.sol recur across directories) are distinct loci — merging them would
    # silently drop a real second finding.
    a = {"id": "F-1", "file": "contracts/staking/Token.sol",
         "function": "withdraw", "classification": "reentrancy", "severity": "high"}
    b = {"id": "F-2", "file": "contracts/bridge/Token.sol",
         "function": "withdraw", "classification": "reentrancy", "severity": "high"}
    assert len(merge_findings_by_locus([a, b])) == 2


def test_bare_basename_still_merges_with_full_path():
    # A tool that reports the bare basename and one that reports the full path
    # for the SAME file are path-suffix compatible and must still merge.
    a = {"file": "contracts/src/Vault.sol", "function": "deposit",
         "classification": "theft", "severity": "high"}
    b = {"affectedCode": "Vault.sol:deposit()", "classification": "theft",
         "severity": "medium"}
    assert len(merge_findings_by_locus([a, b])) == 1


def test_shared_poc_file_is_not_a_locus():
    """Findings sharing one PoC test file must not merge. (#3348)

    p6 groups several unrelated bugs into one ``Exploit_*.t.sol``, and p7 writes
    records with no ``file``. ``_raw_file`` used to fall back to ``poc.file``, so
    every such record keyed on the *test* path: on a real run p8's report_prep
    collapsed 80 findings to 64, dropping three Highs and five Mediums.
    """
    a = {"id": "F-1", "function": "cancelAuction", "classification": "theft",
         "severity": "high", "poc": {"file": "test/Exploit_DutchMisc.t.sol"}}
    b = {"id": "F-2", "function": "setDevPercentage", "classification": "theft",
         "severity": "high", "poc": {"file": "test/Exploit_DutchMisc.t.sol"}}
    assert len(merge_findings_by_locus([a, b])) == 2


def test_locus_less_finding_has_empty_fingerprint():
    """A finding with only a PoC path has no code locus, so it is unmergeable."""
    assert locus_fingerprint(
        {"classification": "theft", "poc": {"file": "test/Exploit_A.t.sol"}}
    ) == ""


def test_real_source_locus_still_merges_when_poc_differs():
    """The fix must not block a genuine merge: a real ``file`` still governs."""
    a = {"id": "F-1", "file": "contracts/Vault.sol", "function": "deposit",
         "classification": "theft", "severity": "high",
         "poc": {"file": "test/Exploit_A.t.sol"}}
    b = {"id": "F-2", "file": "contracts/Vault.sol", "function": "deposit",
         "classification": "theft", "severity": "medium",
         "poc": {"file": "test/Exploit_B.t.sol"}}
    assert len(merge_findings_by_locus([a, b])) == 1


class TestAFileAloneIsNotALocus:
    """#3451 — `affectedCode` of the form `file.sol:89` is correctly not parsed
    as a function, so the fingerprint degenerated to `file :: "" :: class` and
    46 hand-curated findings collapsed to 19."""

    def _rows(self):
        return [
            {"id": "F-001", "affectedCode": "contracts/Auction.sol:89",
             "classification": "theft", "severity": "critical",
             "title": "Dutch curve has no floor"},
            {"id": "F-032", "affectedCode": "contracts/Auction.sol:412",
             "classification": "theft", "severity": "low",
             "title": "rebalance bond floors to zero"},
        ]

    def test_two_line_loci_in_one_file_stay_separate(self):
        # They share nothing but a filename.
        assert len(merge_findings_by_locus(self._rows())) == 2

    def test_a_function_locus_still_merges(self):
        rows = [
            {"id": "F-1", "affectedCode": "contracts/Auction.sol:settleAuction()",
             "classification": "theft", "severity": "high"},
            {"id": "F-2", "affectedCode": "contracts/Auction.sol:settleAuction()",
             "classification": "theft", "severity": "medium"},
        ]
        merged = merge_findings_by_locus(rows)
        assert len(merged) == 1
        assert merged[0]["mergedFrom"] == ["F-1", "F-2"]

    def test_a_bare_file_with_no_function_is_unmergeable(self):
        rows = [
            {"id": "F-1", "file": "contracts/Basket.sol", "classification": "dos"},
            {"id": "F-2", "file": "contracts/Basket.sol", "classification": "dos"},
        ]
        assert len(merge_findings_by_locus(rows)) == 2
