"""Empty ≠ clean ≠ not-applicable, across four producers.

#3308 erc_compliance · #3311 composability sub-scans · #3312 storage baseline ·
#3314 economic attack patterns.

One shared defect: an integer `0` standing for three different situations —
*nothing was examined*, *nothing applies*, and *examined and clean*. A reviewer
reconciling the phase checklist reads `0` and records the tool as run-and-clean,
which is how four silently-dead analyzers survived for months.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p1_fingerprinting.composability_detectors import (
    composability_outcomes,
    scan_outcome,
)
from audit_core.phases.p1_fingerprinting.erc_compliance import run_erc_compliance
from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
    capture_layout_baseline,
    diff_against_baseline,
)
from audit_core.phases.p6_exploit_development.economic_paths import _value_blob

PLAIN = [("c/TM.sol", "contract TM { function prepare(uint256 a) external {} }")]
WITH_SURFACE = [(
    "c/V.sol",
    """
    contract V {
      function totalAssets() public view returns (uint256) {
        return IERC20(t).balanceOf(address(this));
      }
      function p() external { IPermit2(x).permitTransferFrom(); }
    }
    """,
)]


class TestThreeStateOutcome:
    def test_absent_precondition_is_not_applicable(self) -> None:
        out = scan_outcome(precondition=False, finding_count=0, reason="no surface")
        assert out["outcome"] == "notApplicable"
        assert out["examined"] is False
        assert out["reason"] == "no surface"

    def test_present_precondition_with_nothing_found_is_clean(self) -> None:
        out = scan_outcome(precondition=True, finding_count=0, reason="x")
        assert out["outcome"] == "clean"
        assert out["examined"] is True

    def test_present_precondition_with_findings(self) -> None:
        assert scan_outcome(
            precondition=True, finding_count=3, reason="x",
        )["outcome"] == "findings"

    def test_not_applicable_and_clean_are_distinguishable(self) -> None:
        """The whole point: both have count 0 and must not serialise alike."""
        na = scan_outcome(precondition=False, finding_count=0, reason="r")
        clean = scan_outcome(precondition=True, finding_count=0, reason="r")
        assert na["count"] == clean["count"] == 0
        assert na["outcome"] != clean["outcome"]


class TestComposabilityPreconditions:
    def test_connext_shape_reports_not_applicable_with_a_reason(self) -> None:
        """The #3311 acceptance: `notApplicable` with a stated reason, not `0`."""
        out = composability_outcomes(
            PLAIN, permit2_count=0, ro_reentrancy_count=0, integration_count=0,
            erc_diff_count=0, integration_deps=0, fingerprint_ercs=0,
        )
        assert out["permit2Usage"]["outcome"] == "notApplicable"
        assert "no Permit2" in out["permit2Usage"]["reason"]
        assert out["readOnlyReentrancy"]["outcome"] == "notApplicable"
        assert "balance/reserve" in out["readOnlyReentrancy"]["reason"]

    def test_a_target_with_the_surface_reports_distinguishably(self) -> None:
        out = composability_outcomes(
            WITH_SURFACE, permit2_count=0, ro_reentrancy_count=2,
            integration_count=0, erc_diff_count=0, integration_deps=0,
            fingerprint_ercs=0,
        )
        assert out["permit2Usage"]["outcome"] == "clean"
        assert out["readOnlyReentrancy"]["outcome"] == "findings"

    def test_erc_diff_needs_a_detected_standard(self) -> None:
        out = composability_outcomes(
            PLAIN, permit2_count=0, ro_reentrancy_count=0, integration_count=0,
            erc_diff_count=0, integration_deps=0, fingerprint_ercs=2,
        )
        assert out["ercComplianceDiff"]["outcome"] == "clean"


class TestErcComplianceScope:
    def test_the_targets_own_nested_lib_is_scanned(self, tmp_path: Path) -> None:
        """`contracts/lib/*.sol` are the target's OWN libraries — on Connext,
        where the ERC-20 handling actually lives. The private heuristic dropped
        them as "test/mock/script"."""
        (tmp_path / "contracts" / "lib").mkdir(parents=True)
        (tmp_path / "contracts" / "lib" / "LibERC20.sol").write_text(
            "library LibERC20 { function wrapCall(address a) internal {} }",
        )
        result = run_erc_compliance(tmp_path, {}, {})
        assert "scanned 1 files" in result.notes
        assert "1 test/mock/script file(s) excluded" not in result.notes

    def test_a_vendored_package_under_lib_is_still_excluded(
        self, tmp_path: Path,
    ) -> None:
        """Anchoring `lib` to the root alone would pull OpenZeppelin in as target
        source; depth past the segment is the discriminator."""
        deep = tmp_path / "contracts" / "lib" / "openzeppelin-contracts" / "token"
        deep.mkdir(parents=True)
        (deep / "ERC20.sol").write_text("contract ERC20 {}")
        result = run_erc_compliance(tmp_path, {}, {})
        assert result.coverage == "nothing-scanned"
        assert "no Solidity source files found" in result.notes

    def test_a_fingerprint_disagreement_is_a_first_class_verdict(
        self, tmp_path: Path,
    ) -> None:
        """Two producers disagreeing is a signal, not a footnote that declines to
        resolve it."""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "T.sol").write_text("contract T { uint256 x; }")
        result = run_erc_compliance(tmp_path, {}, {"ercsDetected": ["ERC-20"]})
        assert result.coverage == "disagreement"
        assert result.fingerprintDisagreement == ["ERC-20"]
        assert "not checked here" not in result.notes

    def test_no_standard_surface_is_distinct_from_nothing_scanned(
        self, tmp_path: Path,
    ) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "T.sol").write_text("contract T { uint256 x; }")
        assert run_erc_compliance(tmp_path, {}, {}).coverage == "no-standard-surface"

        empty = tmp_path / "empty"
        empty.mkdir()
        assert run_erc_compliance(empty, {}, {}).coverage == "nothing-scanned"


class TestStorageBaseline:
    def test_an_immutable_target_is_not_applicable(self, tmp_path: Path) -> None:
        """A layout shift is only a defect when the contract is upgradeable."""
        out = capture_layout_baseline(tmp_path, {}, {"upgradeModel": "none"})
        assert out["status"] == "notApplicable"
        assert "not upgradeable" in out["reason"]

    def test_an_upgradeable_target_without_forge_reports_skipped(
        self, tmp_path: Path,
    ) -> None:
        out = capture_layout_baseline(
            tmp_path, {}, {"upgradeModel": "uups"}, skip_tools=True,
        )
        assert out["status"] == "skipped"
        assert out["layouts"] == {}

    def test_an_absent_baseline_is_not_an_empty_diff(self, tmp_path: Path) -> None:
        """The p9 consequence: "not checked" must not read as "layout
        unchanged"."""
        out = diff_against_baseline(tmp_path, None)
        assert out["status"] == "skipped"
        assert "not checked" in out["reason"]
        assert out["diffs"] == {}

    def test_a_not_applicable_baseline_stays_not_applicable(
        self, tmp_path: Path,
    ) -> None:
        baseline = capture_layout_baseline(tmp_path, {}, {"upgradeModel": "none"})
        assert diff_against_baseline(tmp_path, baseline)["status"] == "notApplicable"

    def test_an_undetermined_upgrade_model_is_skipped_not_not_applicable(
        self, tmp_path: Path,
    ) -> None:
        """"Nobody has answered yet" is a missing input, not an immutable
        target.

        ``fingerprint["upgradeModel"]`` is written by ``surface_scan`` (1.2) and
        the phase-order gate does not sequence it before this tool (1.7.2), so a
        run in the other order read ``""`` and called the target not-upgradeable.
        ``notApplicable`` then propagates into p9 as "an immutable target's
        layout may shift freely" — a false upgrade-safety pass. (#3697)
        """
        out = capture_layout_baseline(tmp_path, {}, {})
        assert out["status"] == "skipped"
        assert "could not run" in out["reason"]
        assert "surface_scan" in out["reason"]

    def test_the_p0_scope_answers_when_the_p1_fingerprint_has_not(
        self, tmp_path: Path,
    ) -> None:
        """scope.json is a p0 artefact, so the gate DOES guarantee it. (#3697)"""
        scope = {"upgradeModel": "Beacon, InitializerBased",
                 "upgradeSurface": "detected"}
        out = capture_layout_baseline(tmp_path, scope, {}, skip_tools=True)
        assert out["status"] == "skipped"
        assert "--skip-tools" in out["reason"]

    def test_a_scanned_scope_that_found_nothing_is_still_not_applicable(
        self, tmp_path: Path,
    ) -> None:
        """The tri-state's negative arm must keep its old meaning. (#3412)"""
        out = capture_layout_baseline(
            tmp_path, {"upgradeModel": "", "upgradeSurface": "none-found"}, {},
        )
        assert out["status"] == "notApplicable"

    def test_the_baseline_is_written_where_p9_looks(self, tmp_path: Path) -> None:
        out_dir = tmp_path / "p1"
        capture_layout_baseline(
            tmp_path, {}, {"upgradeModel": "none"}, output_dir=out_dir,
        )
        written = json.loads(
            (out_dir / "storage-layout-baseline.json").read_text(),
        )
        assert written["status"] == "notApplicable"


class TestEconomicCapabilityPrecondition:
    def test_field_names_are_not_capability_signals(self) -> None:
        """The root cause of the phantom Connext path: an EMPTY value-flow.json
        contains "flash" (`flashLoanRisk`) and "oracle" (`oracleRisks`) as KEYS,
        so both capabilities were present on any target that merely had the
        artifact."""
        empty = json.loads(
            (Path(__file__).resolve().parents[1]
             / "src/audit_core/json/p1_fingerprinting/value-flow.json").read_text(),
        )
        blob = _value_blob(empty)
        assert "flash" not in blob
        assert "oracle" not in blob

    def test_real_content_still_signals(self) -> None:
        assert "oracle" in _value_blob(
            {"oracleRisks": [{"note": "chainlink oracle used"}]},
        )
        assert "flash" in _value_blob({"anything": ["flashLoan available"]})

    def test_keys_alone_never_signal(self) -> None:
        assert _value_blob({"flashLoanRisk": None, "oracleRisks": []}).strip() == ""

    def test_booleans_are_not_stringified_into_the_blob(self) -> None:
        """`True` would otherwise contribute the substring "true" and match a
        token like "tru" — the same class of accident."""
        assert _value_blob({"hasOracle": True, "flash": False}).strip() == ""
