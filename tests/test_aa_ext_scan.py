"""Golden fixtures and wiring tests for the aa-ext-scan pass (7710/7484/7674)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.aa_ext_scan import find_aa_ext_issues

# Bad: redeemDelegation runs no caveat enforcers, installModule skips the ERC-7484
# registry check, and pull() sets a transient approval then calls out without
# clearing it.
BAD = """
contract BadAccount {
    IERC7484 public registry;

    function redeemDelegation(bytes calldata data, bytes calldata execData)
        external
    {
        _execute(execData);
    }

    function installModule(uint256 moduleType, address module, bytes calldata initData)
        external
    {
        _install(module, initData);
    }

    function pull(address token, address spender, uint256 amount) external {
        IERC20(token).temporaryApprove(spender, amount);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
"""

# Good: caveats enforced, registry.check() before install, transient approval
# cleared after the call.
GOOD = """
contract GoodAccount {
    IERC7484 public registry;

    function redeemDelegation(bytes calldata data, bytes calldata execData)
        external
    {
        _enforceCaveats(data);
        _execute(execData);
    }

    function installModule(uint256 moduleType, address module, bytes calldata initData)
        external
    {
        registry.check(module);
        _install(module, initData);
    }

    function pull(address token, address spender, uint256 amount) external {
        IERC20(token).temporaryApprove(spender, amount);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        IERC20(token).temporaryApprove(spender, 0);
    }
}
"""

# Not a smart-account-extension contract at all.
NOT_AA = """
contract Plain {
    function foo() external { bar(); }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_aa_ext_issues([("A.sol", src)])}


def test_delegation_no_caveat_flagged():
    assert "erc7710-delegation-no-caveat" in _shapes(BAD)


def test_module_no_attestation_flagged():
    assert "erc7484-module-no-attestation" in _shapes(BAD)


def test_transient_approval_live_callout_flagged():
    assert "erc7674-transient-approval-live-callout" in _shapes(BAD)


def test_good_account_quiet():
    assert _shapes(GOOD) == set()


def test_non_aa_ignored():
    assert _shapes(NOT_AA) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Account.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "aa-ext-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "aa-ext-scan")
    assert any(
        f["detector"] == "erc7710-delegation-no-caveat" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import aa_ext_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(aa_ext_scan(str(repo), str(out)))
    assert any(r["tool"] == "aa-ext-scan" for r in payload["runs"])


# -- regression: _CLEAR_RE must tie the clear to the approve identifier ---------

# An unrelated `foo(x, 0)` call is NOT a transient-approval clear; the live-callout
# must still fire even though the body ends in `, 0)`.
UNRELATED_ZERO = """
contract UnrelatedZero {
    function pull(address token, address spender, uint256 amount) external {
        IERC20(token).temporaryApprove(spender, amount);
        someRegistry.record(spender, 0);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
"""

# A genuine transient-approve clear (`temporaryApprove(spender, 0)`) still
# suppresses the callout.
REAL_CLEAR = """
contract RealClear {
    function pull(address token, address spender, uint256 amount) external {
        IERC20(token).temporaryApprove(spender, amount);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        IERC20(token).temporaryApprove(spender, 0);
    }
}
"""


def test_unrelated_zero_call_not_read_as_clear():
    # Previously the `, 0)` of `record(spender, 0)` was mistaken for a clear and
    # suppressed the finding; it must now still fire.
    assert "erc7674-transient-approval-live-callout" in _shapes(UNRELATED_ZERO)


def test_real_transient_clear_suppresses_callout():
    assert "erc7674-transient-approval-live-callout" not in _shapes(REAL_CLEAR)


# -- regression: tokens in comments must not suppress findings ------------------

# The caveat enforcer is only mentioned in a comment, so the delegation is still
# unenforced and must be flagged.
CAVEAT_IN_COMMENT = """
contract CommentCaveat {
    function redeemDelegation(bytes calldata data, bytes calldata execData)
        external
    {
        // _enforceCaveats(data) should be called here but is not
        _execute(execData);
    }
}
"""

# The registry check is only in a comment, so the module install is still
# unattested and must be flagged.
REGISTRY_IN_COMMENT = """
contract CommentRegistry {
    IERC7484 public registry;

    function installModule(uint256 moduleType, address module, bytes calldata initData)
        external
    {
        // registry.check(module) is skipped for now
        _install(module, initData);
    }
}
"""

# The clear is only in a comment, so the transient approval is still live and the
# callout must be flagged.
CLEAR_IN_COMMENT = """
contract CommentClear {
    function pull(address token, address spender, uint256 amount) external {
        IERC20(token).temporaryApprove(spender, amount);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        // IERC20(token).temporaryApprove(spender, 0);
    }
}
"""


def test_caveat_in_comment_does_not_suppress():
    assert "erc7710-delegation-no-caveat" in _shapes(CAVEAT_IN_COMMENT)


def test_registry_check_in_comment_does_not_suppress():
    assert "erc7484-module-no-attestation" in _shapes(REGISTRY_IN_COMMENT)


def test_clear_in_comment_does_not_suppress():
    assert "erc7674-transient-approval-live-callout" in _shapes(CLEAR_IN_COMMENT)
