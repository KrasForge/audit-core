"""Golden good/bad tests for the spec-conformance detector. (#1979)"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.spec_conformance_scan import (
    fold_into_static_analysis,
    scan_findings,
)


def _shapes(src: str) -> list[str]:
    return [f.detector for f in scan_findings([("T.sol", src)])]


# ── BAD: NatSpec-vs-code access contradiction (Karak F-002) ──────────────────

BAD_OWNER_VS_ROLE = """\
contract Vault {
    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");

    /// @notice Allows the owner to change the manager address.
    function setManager(address m) external onlyRole(MANAGER_ROLE) {
        manager = m;
    }
}
"""

BAD_OWNER_VS_GOVERNANCE = """\
contract Params {
    /// @notice Only the owner can update the fee.
    function setFee(uint256 f) external onlyGovernance {
        fee = f;
    }
}
"""

BAD_ADMIN_VS_OPERATOR = """\
contract Ctrl {
    /// @dev Restricted to the admin.
    function pause() external onlyOperator {}
}
"""

# ── BAD: spec/incompleteness marker (Karak F-006) ────────────────────────────

BAD_SPEC_TODO = """\
contract Snap {
    function snapshot() external {
        // TODO: make the more recent snapshot compulsory before slashing
        _snap();
    }
}
"""

# ── GOOD: doc and code agree / no access claim / cosmetic TODO — stay quiet ──

GOOD_OWNER_MATCHES = """\
contract Vault {
    /// @notice Only the owner can pause the vault.
    function pause() external onlyOwner {}
}
"""

GOOD_OWNER_ROLE_MATCHES = """\
contract Vault {
    bytes32 public constant OWNER_ROLE = keccak256("OWNER_ROLE");
    /// @notice Allows the owner to sweep dust.
    function sweep() external onlyRole(OWNER_ROLE) {}
}
"""

GOOD_DESCRIPTIVE_MENTION = """\
contract Vault {
    /// @notice Returns the owner's accrued reward balance.
    function rewardOf(address u) external view returns (uint256) {
        return rewards[u];
    }
}
"""

GOOD_UNPROTECTED_NOT_OUR_JOB = """\
contract Vault {
    /// @notice Only the owner should call this.
    function risky() external {}   // no modifier -> access_scan's concern
}
"""

GOOD_NO_NATSPEC = """\
contract Vault {
    function setManager(address m) external onlyRole(MANAGER_ROLE) { manager = m; }
}
"""

GOOD_COSMETIC_TODO = """\
contract Vault {
    function f() external {
        // TODO: rename this variable later
        x = 1;
    }
}
"""


def test_bad_natspec_contradiction_flags():
    assert "natspec-access-contradiction" in _shapes(BAD_OWNER_VS_ROLE)
    assert "natspec-access-contradiction" in _shapes(BAD_OWNER_VS_GOVERNANCE)
    assert "natspec-access-contradiction" in _shapes(BAD_ADMIN_VS_OPERATOR)


def test_bad_spec_todo_flags():
    assert "spec-todo-marker" in _shapes(BAD_SPEC_TODO)


def test_good_fixtures_quiet():
    for src in (
        GOOD_OWNER_MATCHES, GOOD_OWNER_ROLE_MATCHES, GOOD_DESCRIPTIVE_MENTION,
        GOOD_UNPROTECTED_NOT_OUR_JOB, GOOD_NO_NATSPEC, GOOD_COSMETIC_TODO,
    ):
        assert _shapes(src) == [], src


def test_finding_shape_and_tag():
    findings = scan_findings([("Vault.sol", BAD_OWNER_VS_ROLE)])
    f = next(f for f in findings if f.detector == "natspec-access-contradiction")
    assert f.description.startswith("[spec-conformance]")
    assert "owner" in f.description and "manager" in f.description
    assert f.file == "Vault.sol"


def test_folds_into_static_analysis():
    findings = scan_findings([("Vault.sol", BAD_OWNER_VS_ROLE)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "spec-conformance-scan"
    assert len(data["runs"][-1]["findings"]) >= 1


def test_malformed_input_does_not_crash():
    assert scan_findings(None) == []                     # type: ignore[arg-type]
    assert scan_findings([("only-one",)]) == []          # type: ignore[list-item]
    assert scan_findings([("T.sol", None)]) == []        # type: ignore[list-item]
    assert fold_into_static_analysis(None, [])["runs"][-1]["findings"] == []


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(BAD_OWNER_VS_ROLE)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", BAD_OWNER_VS_ROLE)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(BAD_OWNER_VS_ROLE)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]
