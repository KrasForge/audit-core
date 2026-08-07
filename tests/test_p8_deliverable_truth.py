"""p8: five ways the deliverable said something the run did not support.

All from Web3Bugs 039 (Swivel, Code4rena 2021-09). The report is the artefact a
client acts on, so each of these is the same defect class as the earlier phases'
silent empties, one step further downstream and one step harder to notice:

- **#3537** — the redaction guard masked four EIP-712 typehashes across 28 files
  including ``report.md``, leaving a write-up asserting a difference between two
  values it refuses to show. ``report_validation`` passed 37/37 over it.
- **#3538** — 74 "Informationals" drawn from the discarded pool: 45 were p5 test
  names, and 6 restated findings the report itself confirms, tagged
  "insufficient confidence signals". The document contradicted itself.
- **#3539** — four permissionless findings, each with a green PoC, annotated
  "the attacker must hold: owner / admin" — the single most common reason a
  submission is invalidated, in the artefact whose purpose is submission.
- **#3540** — the one required author field with no upstream producer could not
  be written by the authoring step either.
- **#3541** — a 90-day coordinated private embargo generated for a public
  contest, where following it means missing the judging deadline.
"""

from __future__ import annotations

import json

from audit_core.phases.p8_reporting.disclosure_embargo import run_disclosure_embargo
from audit_core.phases.p8_reporting.disclosure_policy import load_disclosure_policy_data
from audit_core.phases.p8_reporting.immunefi_reports import _required_privilege
from audit_core.phases.p8_reporting.manual_report_writing import (
    _extract_informationals,
    tools_from_ledger,
)
from audit_core.phases.p8_reporting.report_proposals import (
    _FINDING_FIELDS,
    apply_report_writeups,
)
from audit_core.redact import (
    clear_redaction_log,
    forget_public_constants,
    learn_public_constants,
    redact,
    redaction_log,
)

#: The reported constant: `PERMIT_TYPEHASH`, whose preimage carries a trailing
#: comma so `permit` rejects every conformant EIP-2612 signature. It IS the
#: finding.
_TYPEHASH = "80772249b4aef1688b30651778f4249b05cb73b517d98482439b9d8999b30602"

_SOURCE = f"""
pragma solidity 0.8.4;
library Hash {{
    bytes32 constant PERMIT_TYPEHASH = 0x{_TYPEHASH};
}}
"""


# ── #3537 — a typehash quoted from shipped source is not a secret ───────


class TestPublicConstantProvenance:

    def teardown_method(self):
        forget_public_constants()
        clear_redaction_log()

    def test_a_constant_quoted_in_a_report_survives(self):
        """The declaration is not in sight in `report.md` — the value is quoted
        in a fenced block next to prose — so the #3500 declaration-site rule
        structurally cannot see it."""
        report = (
            "PERMIT_TYPEHASH at tokens/Hash.sol:32 is\n\n"
            f"```\n0x{_TYPEHASH}\n```\n\nrather than the canonical value."
        )
        assert "[REDACTED]" in redact(report)

        learn_public_constants([("src/Hash.sol", _SOURCE)])
        assert _TYPEHASH in redact(report)

    def test_a_value_absent_from_source_is_still_masked(self):
        learn_public_constants([("src/Hash.sol", _SOURCE)])
        key = "a" * 64
        assert "[REDACTED]" in redact(f"PRIVATE_KEY={key}")

    def test_learning_is_reported_and_reversible(self):
        assert learn_public_constants([("src/Hash.sol", _SOURCE)]) == 1
        assert learn_public_constants([("src/Hash.sol", _SOURCE)]) == 0
        forget_public_constants()
        assert "[REDACTED]" in redact(f"see 0x{_TYPEHASH} here")

    def test_the_guard_says_what_it_masked(self):
        """It redacted SILENTLY, which is how a destroyed finding survived into
        a deliverable that validated 37/37 clean."""
        clear_redaction_log()
        redact(f"the operator key is 0x{'b' * 64} in the runbook")
        log = redaction_log()
        assert log and log[0]["rule"] == "hex64-private-key"
        assert "b" * 64 not in json.dumps(log), (
            "the log locates the site; it must not reconstruct the secret"
        )

    def test_the_assignment_heuristic_logs_under_its_own_name(self):
        clear_redaction_log()
        redact(f"PRIVATE_KEY={'c' * 64}")
        assert redaction_log()[0]["rule"] == "assignment-heuristic"

    def test_malformed_input_is_a_no_op(self):
        assert learn_public_constants(None) == 0
        assert learn_public_constants([None, 42, ("x",)]) == 0


# ── #3538 — the report cannot contradict itself about its own findings ──


class TestInformationals:

    def test_a_reported_finding_is_not_an_informational(self):
        vf = {"discarded": [
            {"id": "CAND-006", "sourceId": "M-06",
             "title": "zcToken exit fee routed to the maker",
             "reason": "insufficient confidence signals"},
        ]}
        tf = {"findings": [{"id": "M-06", "title": "zcToken exit fee routed "
                                                   "to the maker"}]}
        assert _extract_informationals(vf, tf) == [], (
            "the report would state M-06 is a confirmed Medium with a runnable "
            "PoC, then a few pages later that it was dismissed"
        )

    def test_a_p5_property_row_is_not_a_candidate(self):
        vf = {"discarded": [
            {"id": "DYN-001", "title": "invariant_notional_conservation"},
            {"id": "CAND-090", "title": "a real dismissed candidate"},
        ]}
        info = _extract_informationals(vf, {"findings": []})
        assert info == ["a real dismissed candidate"]

    def test_the_join_works_on_any_of_the_three_backrefs(self):
        tf = {"findings": [{"id": "H-02", "title": "different title here"}]}
        vf = {"discarded": [{"id": "CAND-002", "sourceId": "H-02",
                             "title": "different title here"}]}
        assert _extract_informationals(vf, tf) == []


def test_tools_appendix_is_read_from_the_ledger(tmp_path):
    """#3538 — the deliverable shipped with no tools appendix while the ledger
    held every fact and nothing read it."""
    (tmp_path / "phase-ledger.json").write_text(json.dumps({"runs": {
        "scope_recon": {"phase": "p0", "status": "ran"},
        "slither": {"phase": "p3", "status": "degraded"},
    }}))
    tools, notes = tools_from_ledger(tmp_path)
    assert set(tools) == {"scope_recon", "slither"}
    assert notes and "degraded" in notes[0] and "slither" in notes[0]


def test_no_ledger_is_a_clean_no_op(tmp_path):
    assert tools_from_ledger(tmp_path) == ([], [])
    assert tools_from_ledger(None) == ([], [])


# ── #3539 — a PoC that runs unprivileged settles the question ───────────


class TestPrivilegeHeuristic:

    def _permissionless_with_admin_prose(self) -> dict:
        return {
            "id": "C-01",
            "attackScenario": "any fresh address calls redeem after maturity",
            "description": "no admin role is needed; the admin cannot prevent "
                           "this and the owner has no pause",
            "poc": {"file": "test/POC.t.sol", "verified": True},
        }

    def test_a_passing_poc_outranks_the_keyword(self):
        assert _required_privilege(
            self._permissionless_with_admin_prose()) == "none, permissionless"

    def test_recorded_metadata_outranks_the_keyword(self):
        finding = self._permissionless_with_admin_prose()
        finding.pop("poc")
        finding["access"] = "permissionless"
        assert _required_privilege(finding) == "none, permissionless"

    def test_a_genuinely_gated_finding_still_names_the_role(self):
        finding = {
            "id": "L-09",
            "access": "privileged",
            "privilegeFlag": "trusted",
            "attackScenario": "onlyOwner setFeeRecipient redirects the fee",
            "description": "only the owner can call setFeeRecipient",
            "poc": {"file": "test/POC.t.sol", "verified": True},
        }
        assert _required_privilege(finding) != "none, permissionless"

    def test_an_explicit_field_still_wins(self):
        finding = self._permissionless_with_admin_prose()
        finding["requiredPrivilege"] = "keeper"
        assert _required_privilege(finding) == "keeper"

    def test_an_unimplemented_scaffold_is_not_evidence(self):
        finding = {
            "attackScenario": "the admin can drain",
            "description": "onlyAdmin gated withdrawal",
            "access": "privileged",
            "poc": {"file": "test/E.t.sol.scaffold", "scaffold": True},
        }
        assert _required_privilege(finding) != "none, permissionless"


# ── #3540 — the authoring step can write the field only it can supply ───


class TestWriteupAuthoring:

    def test_rootcause_is_authorable(self):
        assert "rootCause" in _FINDING_FIELDS, (
            "it is a required section of every write-up and the one author "
            "field with no upstream producer; excluded here, nothing can "
            "supply it"
        )

    def test_a_rootcause_proposal_lands_on_the_finding(self):
        report = {"findings": [{"id": "H-01", "title": "t", "rootCause": ""}]}
        result = apply_report_writeups(
            report,
            [{"id": "H-01", "rootCause": "vaults[f] and vaults[t] are two "
                                         "independent memory copies"}],
        )
        assert "independent memory copies" in result["report"]["findings"][0][
            "rootCause"]

    def test_an_authored_rootcause_is_never_overwritten(self):
        report = {"findings": [{"id": "H-01", "title": "t",
                                "rootCause": "the auditor's own words"}]}
        result = apply_report_writeups(
            report, [{"id": "H-01", "rootCause": "a draft"}])
        assert result["report"]["findings"][0]["rootCause"] == (
            "the auditor's own words")


# ── #3541 — a contest is not a coordinated private disclosure ───────────


class TestContestDisclosure:

    def _plan(self, platform: str) -> dict:
        return run_disclosure_embargo(
            {"findings": [{"id": "H-01", "severity": "high"}]},
            None,
            report_date="2021-10-01",
            today="2021-10-02",
            policy=load_disclosure_policy_data({}, {"platform": platform}),
        )

    def test_a_contest_has_no_vendor_acknowledgement_step(self):
        milestones = {e["milestone"] for e in self._plan("code4rena")["timeline"]}
        assert "vendor-ack" not in milestones, (
            "there is no vendor to wait on; findings go to the platform's "
            "judging process"
        )
        assert "submitted" in milestones

    def test_the_contest_timeline_is_keyed_to_judging(self):
        plan = self._plan("code4rena")
        assert any(e["milestone"] == "judging-complete" for e in plan["timeline"])
        assert any("judging" in p for p in plan["parties"])

    def test_a_private_engagement_keeps_the_coordinated_default(self):
        milestones = {e["milestone"] for e in self._plan("")["timeline"]}
        assert {"report-delivered", "vendor-ack", "fix-deployed",
                "public-release"} <= milestones

    def test_the_platform_is_read_from_the_scope_source_block(self):
        from audit_core.cli import _platform_from_scope

        assert _platform_from_scope(
            {"source": {"platform": "Code4rena"}}) == "code4rena"
        assert _platform_from_scope({"source": {}}) == ""
        assert _platform_from_scope({}) == ""
        assert _platform_from_scope(None) == ""
