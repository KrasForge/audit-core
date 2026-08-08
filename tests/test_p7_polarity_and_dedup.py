"""p7: three ways the severity phase reported something it had not established.

All from Web3Bugs 039 (Swivel, Code4rena 2021-09):

- **#3534** — all 44 ``DYN-*`` records came through as ``property-violation`` at a
  default Medium, including ``invariant_notional_conservation``, which HELD:
  16,384 calls, 0 reverts, and it sits in the regression set. The polarity was
  never read, so the better the dynamic suite the more noise it produced. Three
  id namespaces then merged undeduped: 122 records against a true 37.
- **#3535** — one record asserted ``calculateReturn`` is unreachable with
  ``maturityRate == 0``; another carried a green PoC reaching exactly that path.
  ``validate`` passed clean. A false refutation deletes a real bug and supplies a
  reason not to look again.
- **#3536** — ``duplicateLikelihood`` matched on title text, so it proposed
  merging the audit's Critical into an unrelated High at a believable 0.564 and
  surfaced none of the 12 genuine clusters.
"""

from __future__ import annotations

from audit_core.claim_polarity import asserts_safety, contradictions
from audit_core.models import SeverityPrepFinding
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    dup_locus,
    score_duplicate_likelihood,
)
from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
    _record_kind,
    assign_severity,
    dedupe_key,
    orphan_warnings,
    property_held,
)

# ── #3534 — a property that HELD is not a finding ──────────────────────


class TestPropertyPolarity:

    def test_a_held_property_is_not_a_violation(self):
        held = {"id": "DYN-001", "title": "invariant_notional_conservation",
                "result": "pass"}
        assert property_held(held) is True
        assert _record_kind(held) == "property-held"

    def test_a_violated_property_still_reads_as_one(self):
        broken = {"id": "DYN-002", "title": "invariant_solvency",
                  "result": "fail", "counterexample": "seq"}
        assert property_held(broken) is False
        assert _record_kind(broken) == "property-violation"

    def test_an_ambiguous_property_stays_a_violation(self):
        """Over-reporting one row is recoverable; losing a real finding is not."""
        assert _record_kind({"id": "DYN-003"}) == "property-violation"

    def test_a_held_property_carries_no_severity(self):
        triaged = assign_severity(
            {}, {},
            {"findings": [
                {"id": "DYN-001", "title": "invariant_notional_conservation",
                 "result": "pass"},
                {"id": "CAND-001", "title": "notional minted from nothing",
                 "classification": "theft"},
            ]},
        )
        by_id = {t.id: t for t in triaged}
        assert by_id["DYN-001"].severity == "", (
            "a property that survived 16,384 calls with 0 reverts is not a "
            "Medium finding"
        )
        assert by_id["DYN-001"].suggestedSeverity == ""
        assert by_id["CAND-001"].severity, "a real finding still gets a grade"

    def test_only_findings_are_countable(self):
        from audit_core.models import TriagedFindings
        triaged = assign_severity(
            {}, {},
            {"findings": [
                {"id": "DYN-001", "title": "inv_a", "result": "pass"},
                {"id": "DYN-002", "title": "inv_b", "result": "fail"},
                {"id": "CAND-001", "title": "real bug", "classification": "theft"},
            ]},
        )
        assert len(TriagedFindings(findings=triaged).realFindings) == 1


class TestDuplicateCollapse:

    def _two_writeups_of_one_bug(self) -> dict:
        return {"findings": [
            {"id": "F-012", "title": "self-transfer inflates notional",
             "file": "src/VaultTracker.sol", "function": "transferNotionalFrom",
             "classification": "theft"},
            {"id": "F-013",
             "title": "memory aliasing lets a holder mint from nothing",
             "file": "src/VaultTracker.sol", "function": "transferNotionalFrom",
             "classification": "theft"},
        ]}

    def test_two_writeups_of_one_bug_collapse(self):
        triaged = assign_severity({}, {}, self._two_writeups_of_one_bug())
        kinds = {t.id: t.recordKind for t in triaged}
        assert kinds["F-012"] == "finding"
        assert kinds["F-013"] == "duplicate", (
            "lane specialists write the same bug up in different language; that "
            "is why it needs detecting"
        )

    def test_the_duplicate_is_marked_not_dropped(self):
        triaged = assign_severity({}, {}, self._two_writeups_of_one_bug())
        assert len(triaged) == 2, "a wrong collapse would delete a real finding"
        dup = next(t for t in triaged if t.recordKind == "duplicate")
        assert dup.duplicateOf == "F-012"

    def test_different_functions_are_not_collapsed(self):
        triaged = assign_severity({}, {}, {"findings": [
            {"id": "F-001", "title": "a", "file": "src/V.sol",
             "function": "redeem", "classification": "theft"},
            {"id": "F-002", "title": "a", "file": "src/V.sol",
             "function": "mint", "classification": "theft"},
        ]})
        assert all(t.recordKind == "finding" for t in triaged)

    def test_a_locusless_record_is_never_collapsed(self):
        """A locus-less finding is exactly one we cannot prove is a duplicate."""
        assert dedupe_key({"title": "x", "classification": "theft"}) == ""
        triaged = assign_severity({}, {}, {"findings": [
            {"id": "F-001", "title": "x", "classification": "theft"},
            {"id": "F-002", "title": "x", "classification": "theft"},
        ]})
        assert all(t.recordKind == "finding" for t in triaged)


def test_orphan_records_warn_on_this_artefact():
    """#3534 point 3 — the diagnosis existed only in a downstream tool's
    output, which is easy to miss and does not travel with the artefact."""
    triaged = assign_severity({}, {}, {"findings": [
        {"id": "CAND-001", "title": "known", "classification": "theft"},
        {"id": "CAND-002", "title": "orphan", "classification": "dos"},
    ]})
    warnings = orphan_warnings(
        triaged, {"findings": [{"findingId": "CAND-001"}]}, {})
    assert warnings
    assert "CAND-002" in warnings[0]
    assert "CAND-001" not in warnings[0]


# ── #3535 — a demonstration outranks an argument ───────────────────────


class TestClaimContradiction:

    def _pair(self) -> list[dict]:
        return [
            {"id": "F-051",
             "rationale": "calculateReturn() is unreachable with maturityRate "
                          "== 0, so the division cannot occur"},
            {"id": "F-006",
             "title": "zero maturityRate latches a permanent panic",
             "rootCause": "redeemZcToken reaches calculateReturn() after "
                          "maturing",
             "poc": {"file": "test/POC.t.sol", "verified": True,
                     "command": "forge test --match-test test_POC_SWV065c"}},
        ]

    def test_the_pair_is_flagged(self):
        hits = contradictions(self._pair())
        assert len(hits) == 1
        assert hits[0]["claimId"] == "F-051"
        assert hits[0]["contradictedBy"] == ["F-006"]

    def test_a_hedged_claim_is_not_an_assertion(self):
        assert asserts_safety("this may be unreachable in practice") == ""
        assert asserts_safety("calculateReturn is unreachable")

    def test_a_refutation_from_the_overlay_is_checked_too(self):
        records = [self._pair()[1]]
        verdicts = [{"conclusionId": "C-3", "refuted": False,
                     "rationale": "calculateReturn() cannot be reached"}]
        hits = contradictions(records, verdicts)
        assert [h["claimId"] for h in hits] == ["C-3"]

    def test_an_unrelated_safety_claim_is_left_alone(self):
        records = [
            {"id": "F-051", "rationale": "setSwivelAddress is safe"},
            self._pair()[1],
        ]
        assert contradictions(records) == []

    def test_a_scaffold_is_not_a_demonstration(self):
        records = [
            {"id": "F-051", "rationale": "calculateReturn() is unreachable"},
            {"id": "F-006", "rootCause": "calculateReturn() divides by zero",
             "poc": {"file": "test/E.t.sol.scaffold", "scaffold": True}},
        ]
        assert contradictions(records) == []

    def test_validate_reports_it(self, tmp_path):
        """As a WARNING. #3535's own framing is "reports the pair, decides
        nothing", and errors are for things that block: shipped as an error it
        fired 38 times out of 50 on a clean run, so the one true positive sat
        39 lines down a list of noise and the gate stopped being read. The pair
        is still surfaced; the severity now matches what the check knows.
        (#3618)"""
        import json

        from audit_core.validate import validate_audit_output
        p7 = tmp_path / "p7_severity_triage"
        p7.mkdir(parents=True)
        (p7 / "triaged-findings.json").write_text(
            json.dumps({"findings": self._pair()}))
        result = validate_audit_output(tmp_path)
        hits = [i for i in result["issues"] if "asserts safety" in i["message"]]
        assert hits, "the contradicting pair must still be surfaced"
        assert all(i["severity"] == "warning" for i in hits)


# ── #3536 — locus first, title text as a tiebreaker ────────────────────


class TestDuplicateLikelihood:

    def test_unrelated_findings_get_no_named_match(self):
        """0.564 on unrelated findings invited merging the audit's Critical
        into an unrelated High."""
        prep = [SeverityPrepFinding(
            findingId="CAND-001",
            title="memory aliasing in transferNotionalFrom mints notional")]
        findings = [
            {"id": "CAND-001", "classification": "theft",
             "file": "src/VaultTracker.sol", "function": "transferNotionalFrom",
             "rootCause": "vaults[f] and vaults[t] are independent copies"},
            {"id": "N1", "classification": "unchecked-return",
             "file": "src/Swivel.sol", "function": "initiate",
             "rootCause": "the ERC-20 return value is discarded"},
        ]
        score_duplicate_likelihood(prep, findings, corpus=[])
        dl = prep[0].duplicateLikelihood
        assert dl.closestMatch == "", (
            "a wrong closestMatch at a believable score is worse output than "
            "none"
        )
        assert dl.knownPattern == "", (
            "an unrelated pattern string lends the match false authority"
        )

    def test_same_locus_different_titles_do_match(self):
        prep = [SeverityPrepFinding(findingId="F-012", title="self-transfer")]
        findings = [
            {"id": "F-012", "classification": "theft",
             "file": "src/VaultTracker.sol", "function": "transferNotionalFrom"},
            {"id": "F-013",
             "title": "holder mints notional from nothing",
             "classification": "theft",
             "file": "src/VaultTracker.sol", "function": "transferNotionalFrom"},
        ]
        score_duplicate_likelihood(prep, findings, corpus=[])
        dl = prep[0].duplicateLikelihood
        assert dl.closestMatch == "holder mints notional from nothing"
        assert dl.band == "high"

    def test_the_call_site_counts_as_a_locus(self):
        assert dup_locus({
            "callSequence": ["LendingPool.withdrawCollateral"],
        }) == "lendingpool.withdrawcollateral"

    def test_a_locusless_finding_has_no_locus_key(self):
        assert dup_locus({"title": "reentrancy somewhere"}) == ""
        assert dup_locus(None) == ""
