"""Tests for token/signature static-analysis output (#265)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.token_signature_scan import (
    fold_into_static_analysis,
    scan_repo_signatures,
    scan_repo_tokens,
    signature_findings,
    token_findings,
)

TOKEN_SRC = "function f() external { IERC20(t).transfer(to, amount); }"
SIG_SRC = """
contract T {
    function permit(address o, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(x, o));
        address rec = ecrecover(d, v, r, s);
    }
}
"""


def test_token_findings_have_dasp_and_confidence():
    findings = token_findings([("T.sol", TOKEN_SRC)])
    assert findings
    f = findings[0]
    assert f.detector == "unchecked-transfer"
    assert "DASP-4" in f.description
    assert f.confidence in {"high", "medium", "low"}


_REPLAY_SHAPES = {"missing-chainid", "missing-nonce", "missing-deadline"}


def test_signature_findings_high_severity_and_tag():
    findings = signature_findings([("T.sol", SIG_SRC)])
    replay = [f for f in findings if f.detector in _REPLAY_SHAPES]
    assert replay
    assert all(f.severity == "high" for f in replay)
    assert all("signature-replay" in f.description for f in replay)


def test_signature_safety_shapes_carry_own_tag():
    findings = signature_findings([("T.sol", SIG_SRC)])
    safety = {f.detector: f for f in findings if "signature-safety" in f.description}
    # SIG_SRC recovers a signer and never compares it
    assert "unchecked-ecrecover" in safety
    assert safety["unchecked-ecrecover"].confidence == "high"


def test_new_weird_erc20_shapes_carry_meta():
    src = """
    contract W {
        function f() external { IERC20(t).approve(spender, amount); }
        function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
            external { credited[msg.sender] += 1; }
        function price(uint256 a) external {
            uint256 s = a * 1e18 / IERC20(t).balanceOf(address(this));
            IERC20(t).safeTransfer(msg.sender, s);
        }
    }
    """
    by_detector = {f.detector: f for f in token_findings([("W.sol", src)])}
    assert "DASP-9" in by_detector["unsafe-approve"].description
    assert by_detector["unsafe-approve"].confidence == "medium"
    assert "DASP-1" in by_detector["erc777-reentrancy"].description
    assert by_detector["hardcoded-decimals"].severity == "low"


def test_no_arrows_in_descriptions():
    for f in token_findings([("T.sol", TOKEN_SRC)]) + signature_findings([("T.sol", SIG_SRC)]):
        assert "->" not in f.description


def test_fold_appends_named_run():
    data = fold_into_static_analysis(None, token_findings([("T.sol", TOKEN_SRC)]), "token-scan")
    assert data["runs"][-1]["tool"] == "token-scan"
    assert data["runs"][-1]["findings"]


def test_fold_preserves_existing():
    existing = {"runs": [{"tool": "slither", "command": "", "pathFilters": [], "findings": []}]}
    data = fold_into_static_analysis(
        existing, signature_findings([("T.sol", SIG_SRC)]), "signature-scan")
    assert {r["tool"] for r in data["runs"]} == {"slither", "signature-scan"}


def test_scan_repo_reads_sources(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "T.sol").write_text(TOKEN_SRC)
    (tmp_path / "src" / "P.sol").write_text(SIG_SRC)
    assert scan_repo_tokens(tmp_path)
    assert scan_repo_signatures(tmp_path)
