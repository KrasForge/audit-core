"""Prior audit reports a target LINKS to rather than vendors. (#3493)

Discovery only ever looked at files already in the repository, so a target that
links its report -- the overwhelmingly common case -- produced
``previousAudits: []`` and ``knownIssues: null``, silently. The empty result was
structural, not target-specific: a repository that links its audit cannot match
a glob over local ``*known*.md``.
"""

from __future__ import annotations

from pathlib import Path

import audit_core.phases.p0_scoping.prior_audits as pa
from audit_core.phases.p0_scoping.intake_readiness import _prior_audit_status
from audit_core.phases.p0_scoping.prior_audits import (
    detect_linked_audits,
    fetch_linked_issues,
    parse_report_findings,
)

#: The reported README, verbatim in shape: the link says "here", so nothing in
#: the link itself names an audit. Only the heading does.
REPORTED_README = """\
# Tempus

Some prose about the protocol.

## Performed Audits

We did a security audit with Coinspect. The full report is available
[here](https://www.coinspect.com/doc/Coinspect%20-%20Smart%20Contract%20Audit%20-%20Tempus%20v211013.pdf).

## Development

Run [the test suite](https://example.com/docs/testing) first.
"""


def _repo(tmp_path: Path, readme: str = REPORTED_README) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text(readme)
    return repo


class TestALinkedReportIsFound:
    def test_the_reported_readme_yields_the_report(self, tmp_path):
        found = detect_linked_audits(_repo(tmp_path))
        assert len(found) == 1
        assert found[0].url.endswith("Tempus%20v211013.pdf")
        # The href names the firm even though the link text is just "here".
        assert found[0].auditor == "Coinspect"

    def test_a_link_whose_text_names_an_audit_is_found_without_a_heading(
        self, tmp_path,
    ):
        repo = _repo(tmp_path, "See the [Trail of Bits audit](https://x/tob.pdf).\n")
        found = detect_linked_audits(repo)
        assert [a.url for a in found] == ["https://x/tob.pdf"]
        assert found[0].auditor == "Trail of Bits"

    def test_an_unrelated_link_under_the_heading_is_not_a_report(self, tmp_path):
        # "the test suite" sits under `## Development`, not the audit heading,
        # and is not a document — recording it would put a docs page into the
        # client-facing scope as a prior audit.
        found = detect_linked_audits(_repo(tmp_path))
        assert all("docs/testing" not in a.url for a in found)

    def test_a_badge_under_the_audit_heading_is_not_a_report(self, tmp_path):
        repo = _repo(tmp_path, (
            "## Audits\n\n[![build](https://img.shields.io/x.svg)](https://ci/x)\n"))
        assert detect_linked_audits(repo) == []

    def test_a_relative_link_is_left_to_the_vendored_scanner(self, tmp_path):
        repo = _repo(tmp_path, "## Audits\n\n[report](./audits/tob.pdf)\n")
        assert detect_linked_audits(repo) == []

    def test_no_readme_is_not_an_error(self, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()
        assert detect_linked_audits(empty) == []


class TestRetrievalIsOptInAndNeverSilent:
    """The URL is read out of the audit TARGET, so following it is an outbound
    request on attacker-influenceable content. Discovery stays on; the fetch
    does not. What must never happen is an unstated gap."""

    def test_it_is_off_by_default_and_says_so(self, tmp_path, monkeypatch):
        monkeypatch.delenv(pa.FETCH_ENV_VAR, raising=False)
        audits = detect_linked_audits(_repo(tmp_path))
        issues, limits = fetch_linked_issues(audits)
        assert issues == []
        assert len(limits) == 1
        assert "opt-in" in limits[0] and pa.FETCH_ENV_VAR in limits[0]
        # The URL is in the limitation, so it can be fetched by hand.
        assert "coinspect.com" in limits[0]

    def test_no_links_means_no_limitation(self, tmp_path, monkeypatch):
        monkeypatch.delenv(pa.FETCH_ENV_VAR, raising=False)
        assert fetch_linked_issues([]) == ([], [])

    def test_the_env_var_enables_it(self, monkeypatch):
        monkeypatch.setenv(pa.FETCH_ENV_VAR, "1")
        assert pa.fetch_enabled() is True
        monkeypatch.setenv(pa.FETCH_ENV_VAR, "0")
        assert pa.fetch_enabled() is False

    def test_an_explicit_argument_beats_the_env(self, monkeypatch):
        monkeypatch.setenv(pa.FETCH_ENV_VAR, "1")
        assert pa.fetch_enabled(False) is False


class TestTheFindingsTableIsParsed:
    """Coinspect's `Id | Title | Total Risk | Fixed` layout, which is
    representative across firms. `pdftotext -layout` renders the columns as runs
    of whitespace, which is what makes the row parseable at all."""

    TABLE = """\
      Id      Title                                              Total Risk   Fixed

      TEM-1   Function deposit mints more tokens than it should  Medium       Fixed
      TEM-2   Lack of reentrancy protection mechanisms           Medium       Fixed
      TEM-3   Pool owner can set arbitrary fees                  Medium       Not fixed
"""

    def test_every_row_becomes_a_known_issue(self):
        issues = parse_report_findings(self.TABLE, "https://x/report.pdf")
        assert [i.id for i in issues] == ["TEM-1", "TEM-2", "TEM-3"]
        assert issues[0].title.startswith("Function deposit mints")
        assert issues[0].severity == "medium"
        assert issues[0].source == "https://x/report.pdf"

    def test_fixed_status_is_carried(self):
        # The FIXED rows are the interesting ones: they turn an ordinary
        # finding into a regression against a paid, published, fixed issue.
        issues = parse_report_findings(self.TABLE, "x")
        by_id = {i.id: i for i in issues}
        assert by_id["TEM-1"].status == "fixed"
        assert by_id["TEM-3"].status == "acknowledged"

    def test_a_fix_reference_is_recorded(self):
        issues = parse_report_findings(
            "  TEM-1   Deposit mints too much. Fixed in PR #310    Medium   Fixed\n",
            "x")
        assert issues[0].note == "fix reference: #310"

    def test_the_header_row_is_not_a_finding(self):
        issues = parse_report_findings(self.TABLE, "x")
        assert all(i.title.lower() != "title" for i in issues)

    def test_empty_and_malformed_input_do_not_raise(self):
        assert parse_report_findings("", "x") == []
        assert parse_report_findings("no table here at all", "x") == []


class TestTheReadinessSignalDistinguishesNotSearched:
    """"No prior audits" is a measurement claim, and it was made without a
    search. The distinction that matters is whether the finding set was screened
    against a prior audit or merely not screened."""

    def test_nothing_found(self):
        assert _prior_audit_status({}) == "none-found"

    def test_found_but_not_fetched(self):
        assert _prior_audit_status({
            "previousAudits": [{"url": "https://x/r.pdf"}],
        }) == "found-but-not-fetched"

    def test_found_and_read(self):
        assert _prior_audit_status({
            "previousAudits": [{"url": "https://x/r.pdf"}],
            "knownIssues": [{"id": "TEM-1", "title": "t"}],
        }) == "found-and-read"


class TestScopeReconRecordsTheGap:
    def test_a_linked_report_reaches_scope_and_stamps_the_limitation(
        self, tmp_path, monkeypatch,
    ):
        from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

        monkeypatch.delenv(pa.FETCH_ENV_VAR, raising=False)
        repo = _repo(tmp_path)
        (repo / "src").mkdir()
        (repo / "src" / "A.sol").write_text("contract A {}\n")
        scope = run_scope_recon(repo, skip_tools=True)

        assert [a.url for a in scope.previousAudits if a.url]
        # Never `previousAudits: []` when the README named one, and never a
        # silent gap when it was not read.
        assert "UNKNOWN, not clean" in scope.notes
        assert scope.completeness < 1.0


class TestPriorFixesReachTheReviewQueue:
    """#3493 item 6 — the highest-value use of prior-audit data.

    A fix is applied by a human under time pressure to the sites they happened
    to think of, so the question worth asking is not "does this bug still
    exist" but "did the fix reach everywhere the bug did". On the target that
    prompted this, one prior Medium's remediation shipped to two of three
    adapters; another added the recommended fee ceiling and never bounded the
    ceiling itself; a third's second recommendation was never implemented.
    """

    KNOWN = {"knownIssues": [
        {"id": "TEM-1", "title": "Function deposit mints more tokens than it should",
         "severity": "medium", "status": "fixed",
         "source": "https://x/report.pdf", "note": "fix reference: #310"},
        {"id": "TEM-2", "title": "Lack of reentrancy protection mechanisms",
         "severity": "medium", "status": "fixed"},
        {"id": "TEM-3", "title": "Pool owner can set arbitrary fees",
         "severity": "medium", "status": "acknowledged"},
    ]}

    def test_only_the_fixed_findings_become_leads(self):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            incomplete_fix_leads,
        )

        leads = incomplete_fix_leads(self.KNOWN)
        # TEM-3 is acknowledged-and-unfixed: a limitation the client already
        # accepted, not a candidate regression.
        assert [lead["factIds"][0] for lead in leads] == ["TEM-1", "TEM-2"]

    def test_each_lead_routes_to_the_lane_that_can_check_it(self):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            incomplete_fix_leads,
        )

        by_id = {
            lead["factIds"][0]: lead for lead in incomplete_fix_leads(self.KNOWN)
        }
        assert by_id["TEM-1"]["lane"] == "accounting"
        assert by_id["TEM-2"]["lane"] == "reentrancy-composition"

    def test_the_question_asks_about_coverage_of_the_fix_not_the_bug(self):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            incomplete_fix_leads,
        )

        lead = incomplete_fix_leads(self.KNOWN)[0]
        assert "EVERY site" in lead["question"]
        assert "itself bounded" in lead["question"]
        assert "regression" in lead["why"]
        # The fix reference travels so the reviewer can read the diff.
        assert "#310" in lead["why"]
        assert lead["evidence"][0]["file"] == "https://x/report.pdf"

    def test_no_known_issues_yields_no_leads(self):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            incomplete_fix_leads,
        )

        assert incomplete_fix_leads(None) == []
        assert incomplete_fix_leads({}) == []
        assert incomplete_fix_leads({"knownIssues": "malformed"}) == []

    def test_they_reach_the_briefing_through_scope(self, tmp_path):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            build_briefing,
        )

        briefing = build_briefing([], {}, scope=self.KNOWN)
        routed = [
            lead
            for lane in briefing.get("laneBriefings") or []
            for lead in (lane.get("leads") or [])
            if str(lead.get("factKind")) == "prior-audit-fix"
        ]
        assert {lead["factIds"][0] for lead in routed} == {"TEM-1", "TEM-2"}
