"""Tests for Permit2 approval & signature-transfer detection (#527)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.composability_detectors import (
    run_permit2_scan,
)
from audit_core.phases.p1_fingerprinting.value_flow_scan import (
    _scan_permit2_usage,
)

PERMIT2_ALLOWANCE_SOL = """\
pragma solidity ^0.8.0;
interface IAllowanceTransfer {
    function approve(address token, address spender, uint160 amount, uint48 expiration) external;
}
contract Router {
    IAllowanceTransfer constant permit2 = IAllowanceTransfer(0x000000000022D473030F116dDEE9F6B43aC78BA3);
    address public immutable pool;
    function setup(address token) external {
        token.approve(address(permit2), type(uint256).max);
        permit2.approve(token, pool, type(uint160).max, type(uint48).max);
    }
}
"""

PERMIT2_SIGTRANSFER_BAD_SOL = """\
pragma solidity ^0.8.0;
contract Consumer {
    ISignatureTransfer constant permit2 = ISignatureTransfer(address(0));
    function pull(bytes calldata sig) external {
        permit2.permitTransferFrom(permit, details, msg.sender, sig);
    }
}
"""

PERMIT2_SIGTRANSFER_GOOD_SOL = """\
pragma solidity ^0.8.0;
contract Consumer {
    ISignatureTransfer constant permit2 = ISignatureTransfer(address(0));
    function pull(uint256 nonce, uint256 deadline, bytes calldata sig) external {
        require(block.timestamp <= deadline, "expired");
        _useNonce(nonce);
        permit2.permitTransferFrom(permit, details, msg.sender, sig);
    }
}
"""

NO_PERMIT2_SOL = """\
pragma solidity ^0.8.0;
contract Plain {
    function a(address t, address s) external { t.approve(s, 1); }
}
"""


class TestScanPermit2Usage:
    def test_no_permit2_context(self):
        assert _scan_permit2_usage(NO_PERMIT2_SOL, "Plain.sol") == []

    def test_allowance_transfer_unbounded_upgradeable(self):
        entries = _scan_permit2_usage(PERMIT2_ALLOWANCE_SOL, "Router.sol")
        kinds = {e.kind for e in entries}
        assert "approve-permit2" in kinds
        assert "allowance-transfer" in kinds
        at = next(e for e in entries if e.kind == "allowance-transfer")
        # spender `pool` is immutable (upgradeable-ish) + unbounded amount
        assert at.risk in ("high", "medium")
        assert "unbounded" in at.note

    def test_signature_transfer_missing_deadline_nonce(self):
        entries = _scan_permit2_usage(PERMIT2_SIGTRANSFER_BAD_SOL, "C.sol")
        st = [e for e in entries if e.kind == "signature-transfer"]
        assert len(st) == 1
        assert st[0].risk == "high"
        assert "replay" in st[0].note

    def test_signature_transfer_with_guards(self):
        entries = _scan_permit2_usage(PERMIT2_SIGTRANSFER_GOOD_SOL, "C.sol")
        st = [e for e in entries if e.kind == "signature-transfer"]
        assert len(st) == 1
        assert st[0].risk == "low"


class TestRunPermit2Scan:
    def test_end_to_end(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Router.sol").write_text(PERMIT2_ALLOWANCE_SOL)
        result = run_permit2_scan(tmp_path, {})
        assert result["summary"]["total"] >= 2
        assert "allowance-transfer" in result["summary"]["byKind"]

    def test_scope_filter_excludes(self, tmp_path):
        src = tmp_path / "test"
        src.mkdir()
        (src / "Router.sol").write_text(PERMIT2_ALLOWANCE_SOL)
        result = run_permit2_scan(tmp_path, {"outOfScope": ["test/"]})
        assert result["summary"]["total"] == 0


def test_value_flow_includes_permit2():
    """Permit2 usage is surfaced on the ValueFlow model."""
    from audit_core.models import ValueFlow
    vf = ValueFlow()
    assert hasattr(vf, "permit2Usage")
    assert vf.permit2Usage == []
