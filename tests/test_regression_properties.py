"""Findings → regression properties: gen_invariants as a regression net. (#3304)

Generic invariant generation is mis-sold as discovery — measured over 102 real
targets it reaches ~12% of bugs by construction, because 62% of real bugs need a
high-level semantic spec no generic oracle can express. Its durable role is a
**regression net**, and that role needs no family taxonomy at all, because the
property comes from the finding.

The end-to-end case is the Connext C-02 shape: `fulfill()` pays `toSend` twice.
The regression property derived from that confirmed finding must fail on the
vulnerable code and pass on the fix.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    _regressed_finding_id,
    generate_from_repo,
    run_invariants,
)
from audit_core.phases.p5_dynamic_analysis.regression_properties import (
    MECHANISM_TO_FAMILY,
    NO_GENERIC_ORACLE,
    build_report,
    regression_properties,
)

LEDGER_SRC = """
contract Manager {
    mapping(address => uint256) public routerBalances;
    IERC20 public token;
    function addLiquidity(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        routerBalances[msg.sender] += amount;
    }
}
"""

NO_STRUCTURE_SRC = "contract Plain { uint256 public count; }"

DOUBLE_PAYOUT = {
    "id": "F-002", "severity": "Critical",
    "title": "fulfill() pays toSend two or three times",
    "description": "Along the failure path the payout runs twice, draining the "
                   "router balance.",
}
ACCESS_CONTROL = {
    "id": "F-003", "severity": "High",
    "title": "Missing onlyOwner on setToken",
    "description": "Anyone can call it — unauthorized privilege escalation.",
}
SPEC_BUG = {
    "id": "F-004", "severity": "Medium",
    "title": "sortVaultsByDelta doesn't work as expected",
    "description": "The ordering does not match what the docs describe.",
}


class TestFindingToProperty:
    def test_a_confirmed_finding_yields_a_property(self) -> None:
        """The path that did not exist: finding → property."""
        props, _ = regression_properties([DOUBLE_PAYOUT], LEDGER_SRC)
        assert len(props) == 1
        assert props[0].findingId == "F-002"
        assert props[0].family == "fam-solvency"
        assert props[0].expression

    def test_the_property_is_the_finding_s_consequence_class(self) -> None:
        """Not invented for the finding: the family its consequence falls under,
        instantiated against the target's own structure. That is what makes it
        fail pre-fix and pass post-fix."""
        props, _ = regression_properties([DOUBLE_PAYOUT], LEDGER_SRC)
        assert props[0].mechanism in MECHANISM_TO_FAMILY
        assert "handler.ledgerTotal()" in props[0].expression

    def test_provenance_names_the_finding(self) -> None:
        props, _ = regression_properties([DOUBLE_PAYOUT], LEDGER_SRC)
        assert "F-002" in props[0].provenance
        assert "fails while the bug is present" in props[0].provenance

    def test_the_same_finding_is_not_emitted_twice(self) -> None:
        props, _ = regression_properties(
            [DOUBLE_PAYOUT, dict(DOUBLE_PAYOUT)], LEDGER_SRC,
        )
        assert len(props) == 1


class TestHonestUnmapping:
    def test_an_s_class_finding_gets_no_property(self) -> None:
        """62% of real bugs need a high-level semantic spec. Emitting a property
        that cannot fail for the right reason would be worse than emitting none.

        `sortVaultsByDelta doesn't work as expected` reads as an ordering
        question, so it lands on the specific `timing` reason rather than the
        generic S-class one — a better answer, not a different verdict."""
        props, unmapped = regression_properties([SPEC_BUG], LEDGER_SRC)
        assert props == []
        assert unmapped[0].findingId == "F-004"
        assert unmapped[0].reason == NO_GENERIC_ORACLE["timing"]

    def test_an_unrecognised_mechanism_falls_back_to_s_class(self) -> None:
        finding = {
            "id": "F-005", "title": "Reward basis is computed from the wrong pool",
            "description": "The distribution uses a different pool than intended.",
        }
        props, unmapped = regression_properties([finding], LEDGER_SRC)
        assert props == []
        assert "S-class" in unmapped[0].reason

    def test_a_class_with_no_generic_oracle_says_which(self) -> None:
        props, unmapped = regression_properties([ACCESS_CONTROL], LEDGER_SRC)
        assert props == []
        assert unmapped[0].reason == NO_GENERIC_ORACLE["access-control"]

    def test_no_structural_anchor_means_no_property(self) -> None:
        """The right consequence class with nothing to anchor it to: emitting it
        against nothing produces a property that cannot fail for the right
        reason."""
        props, unmapped = regression_properties([DOUBLE_PAYOUT], NO_STRUCTURE_SRC)
        assert props == []
        assert "no structure to anchor it to" in unmapped[0].reason

    def test_the_report_frames_unmapped_as_expected_not_as_failure(self) -> None:
        props, unmapped = regression_properties(
            [DOUBLE_PAYOUT, ACCESS_CONTROL, SPEC_BUG], LEDGER_SRC,
        )
        report = build_report(props, unmapped)
        assert report["summary"]["propertyCount"] == 1
        assert report["summary"]["unmappedCount"] == 2
        assert "expected case, not a defect" in report["summary"]["note"]


class TestManifestReframing:
    def _manifest(self, tmp_path: Path, findings: dict | None = None) -> dict:
        return generate_from_repo(
            tmp_path, [("src/M.sol", LEDGER_SRC)], findings=findings,
        )

    def test_manifest_states_the_role(self, tmp_path: Path) -> None:
        """`gen_invariants` describes itself as a regression + structural net, not
        as a discovery tool."""
        m = self._manifest(tmp_path)
        assert "regression net + structural net" in m["role"]
        assert "NOT a discovery tool" in m["role"]

    def test_coverage_is_stated_against_what_is_reachable(self, tmp_path: Path) -> None:
        m = self._manifest(tmp_path)
        assert "REACH" in m["coverageAgainstReachable"]
        assert "review lanes" in m["coverageAgainstReachable"]

    def test_gap_reason_no_longer_blames_a_missing_template(
        self, tmp_path: Path,
    ) -> None:
        """Under-coverage is the expected steady state. Labelling it a failure —
        "add a template family for this target's shape" — trains readers to
        ignore the one case that IS a defect."""
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            Invariant,
            extract_entry_points,
            write_harness,
        )

        m = write_harness(
            tmp_path, "Manager", "src/M.sol",
            extract_entry_points(LEDGER_SRC, "Manager"),
            [Invariant("prose_only", "", "no expression")],
            source_text=LEDGER_SRC, seed_ghosts=False,
        )
        assert m["familyGapSuspected"] is True
        assert "Add a template family" not in m["familyGapReason"]
        assert "out of reach of any generic generator" in m["familyGapReason"]
        # The one thing that must stay loud: a suite asserting nothing.
        assert "asserts NOTHING" in m["familyGapReason"]

    def test_regression_net_rides_in_the_manifest(self, tmp_path: Path) -> None:
        m = self._manifest(tmp_path, {"findings": [DOUBLE_PAYOUT]})
        ids = [p["id"] for p in m["regressionNet"]["regressionProperties"]]
        assert ids == ["reg-F-002-fam-solvency"]
        assert "reg-F-002-fam-solvency" in m["machineChecked"]

    def test_no_findings_is_a_no_op(self, tmp_path: Path) -> None:
        m = self._manifest(tmp_path)
        assert m["regressionNet"]["regressionProperties"] == []


class TestViolationLinksBackToTheFinding:
    def test_regression_property_name_carries_the_finding_id(self) -> None:
        """Without the link a re-break arrives as an anonymous high, which is the
        opposite of what a regression net is for."""
        assert _regressed_finding_id("invariant_reg_F_002_fam_solvency") == "F-002"

    def test_an_ordinary_invariant_has_no_finding_id(self) -> None:
        assert _regressed_finding_id("invariant_fam_solvency") == ""


# ── end-to-end, needs Foundry ───────────────────────────────────────────

BUGGY = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address,uint256) external returns (bool);
    function transferFrom(address,address,uint256) external returns (bool);
}
contract BuggyManager {
    mapping(address => uint256) public routerBalances;
    IERC20 public token;
    constructor() { token = IERC20(address(new Tok())); }
    function addLiquidity(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        routerBalances[msg.sender] += amount;
    }
    function fulfill(uint256 toSend) external {
        require(routerBalances[msg.sender] >= toSend, "bal");
        routerBalances[msg.sender] -= toSend;
        token.transfer(msg.sender, toSend);
        token.transfer(msg.sender, toSend);
    }
}
contract Tok {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a; return true;
    }
    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a; balanceOf[to] += a; return true;
    }
    function transferFrom(address f, address t, uint256 a) external returns (bool) {
        balanceOf[f] -= a; balanceOf[t] += a; return true;
    }
}
"""
FIXED = BUGGY.replace("BuggyManager", "FixedManager").replace(
    "        token.transfer(msg.sender, toSend);\n"
    "        token.transfer(msg.sender, toSend);\n",
    "        token.transfer(msg.sender, toSend);\n",
)


def _foundry_project(tmp_path: Path, name: str, source: str) -> Path:
    repo = tmp_path / "proj"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / f"src/{name}.sol").write_text(source)
    (repo / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\ntest = "test"\n'
    )
    std = Path.home() / ".foundry" / "forge-std-cache"
    lib = repo / "lib" / "forge-std"
    lib.parent.mkdir(parents=True, exist_ok=True)
    if std.is_dir():
        shutil.copytree(std, lib)
    else:
        subprocess.run(
            ["forge", "install", "foundry-rs/forge-std", "--no-git"],
            cwd=repo, capture_output=True, timeout=300, check=False,
        )
    return repo


needs_forge = pytest.mark.skipif(
    shutil.which("forge") is None, reason="forge not installed",
)

FINDINGS = {"findings": [DOUBLE_PAYOUT]}


@needs_forge
def test_regression_property_fails_on_the_vulnerable_code(tmp_path: Path) -> None:
    """The acceptance case: the Connext C-02 shape (`fulfill()` double payout)."""
    repo = _foundry_project(tmp_path, "Buggy", BUGGY)
    generate_from_repo(
        repo, [("src/Buggy.sol", BUGGY)], target_name="BuggyManager",
        findings=FINDINGS,
    )
    result = run_invariants(repo)
    assert result["ran"] is True, result["skippedReason"]
    broken = {v["property"]: v for v in result["violations"]}
    assert "invariant_reg_F_002_fam_solvency" in broken
    assert broken["invariant_reg_F_002_fam_solvency"]["findingId"] == "F-002"


@needs_forge
def test_regression_property_passes_on_the_fix(tmp_path: Path) -> None:
    repo = _foundry_project(tmp_path, "Fixed", FIXED)
    generate_from_repo(
        repo, [("src/Fixed.sol", FIXED)], target_name="FixedManager",
        findings=FINDINGS,
    )
    result = run_invariants(repo)
    assert result["ran"] is True, result["skippedReason"]
    assert result["violations"] == []
    assert result["ok"] is True


@needs_forge
def test_the_campaign_is_not_vacuous(tmp_path: Path) -> None:
    """Without funded actors every value path reverts and is swallowed, so the
    ledger never moves and every conservation invariant holds trivially — a
    0-violation run that means 'nothing was exercised'. The buggy target
    breaking is the proof the actors are actually funded."""
    repo = _foundry_project(tmp_path, "Buggy", BUGGY)
    generate_from_repo(
        repo, [("src/Buggy.sol", BUGGY)], target_name="BuggyManager",
        findings=FINDINGS,
    )
    suite = (repo / "test/audit-core/Invariants.t.sol").read_text()
    handler = (repo / "test/audit-core/Handler.sol").read_text()
    assert "try handler.fundActors() {} catch {}" in suite
    assert "function fundActors() external" in handler
    assert run_invariants(repo)["violations"]
