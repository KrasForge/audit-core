"""Golden fixtures and wiring tests for the Permit2/EIP-2612 permit-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.permit_scan import find_permit_issues

# Bad (9.10): a Permit2 SignatureTransfer implementation that never consumes the
# unordered nonce → the signed transfer is replayable.
BAD_SIGTRANSFER_IMPL = """
contract Permit2Impl {
    function permitTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external {
        bytes32 digest = _hashTypedData(permit);
        require(_recover(digest, signature) == owner, "bad sig");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# Good (9.10): consumes the unordered nonce before transferring.
GOOD_SIGTRANSFER_IMPL = """
contract Permit2ImplSafe {
    function permitTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external {
        _useUnorderedNonce(owner, permit.nonce);
        bytes32 digest = _hashTypedData(permit);
        require(_recover(digest, signature) == owner, "bad sig");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# Bad (9.12): permitWitnessTransferFrom consumes the nonce (so 9.10 stays quiet)
# but never binds the witness into the digest.
BAD_WITNESS_IMPL = """
contract Permit2Witness {
    function permitWitnessTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes32 witness,
        string calldata witnessTypeString,
        bytes calldata signature
    ) external {
        _useUnorderedNonce(owner, permit.nonce);
        bytes32 digest = _hashTypedData(permit);
        require(_recover(digest, signature) == owner, "bad sig");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# Good (9.12): binds the witness (with its type string) into the verified digest.
GOOD_WITNESS_IMPL = """
contract Permit2WitnessSafe {
    function permitWitnessTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes32 witness,
        string calldata witnessTypeString,
        bytes calldata signature
    ) external {
        _useUnorderedNonce(owner, permit.nonce);
        bytes32 digest = _hashWithWitness(permit, witness, witnessTypeString);
        require(_recover(digest, signature) == owner, "bad sig");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# Bad (9.11): a Permit2 AllowanceTransfer permit that sets the allowance without
# honouring the signed expiration → a standing allowance.
BAD_ALLOWANCE_IMPL = """
contract Permit2Allowance {
    function permit(
        address owner, PermitSingle calldata permitSingle, bytes calldata signature
    ) external {
        _verify(signature, permitSingle);
        allowance[owner][permitSingle.details.token][permitSingle.spender].amount =
            permitSingle.details.amount;
    }
}
"""

# Good (9.11): stores and enforces the signed expiration.
GOOD_ALLOWANCE_IMPL = """
contract Permit2AllowanceSafe {
    function permit(
        address owner, PermitSingle calldata permitSingle, bytes calldata signature
    ) external {
        _verify(signature, permitSingle);
        require(block.timestamp <= permitSingle.details.expiration, "expired");
        allowance[owner][permitSingle.details.token][permitSingle.spender] =
            Allowance(
                permitSingle.details.amount,
                permitSingle.details.expiration,
                permitSingle.details.nonce);
    }
}
"""

# Bad (9.30): an EIP-2612 integrator submits the user's permit and acts on it in
# the same call with no try/catch → front-runnable griefing DoS.
BAD_INTEGRATOR_2612 = """
contract DepositRouter {
    function depositWithPermit(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s);
        IERC20(token).transferFrom(owner, address(this), value);
        _credit(owner, value);
    }
}
"""

# Good (9.30): wraps the permit in a real try/catch — a front-run is harmless.
GOOD_INTEGRATOR_TRYCATCH = """
contract DepositRouterSafe {
    function depositWithPermit(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        try IERC20Permit(token).permit(
            owner, address(this), value, deadline, v, r, s
        ) {} catch {}
        IERC20(token).transferFrom(owner, address(this), value);
        _credit(owner, value);
    }
}
"""

# Good (9.30): gates the permit on an allowance pre-check.
GOOD_INTEGRATOR_ALLOWANCE_PRECHECK = """
contract DepositRouterCheck {
    function depositWithPermit(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        if (IERC20(token).allowance(owner, address(this)) < value) {
            IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s);
        }
        IERC20(token).transferFrom(owner, address(this), value);
    }
}
"""

# Bad integrator whose body mentions entryPoint — the substring "try" inside that
# word must not be mistaken for a real try/catch. (mirrors #1071)
BAD_INTEGRATOR_ENTRYPOINT = """
contract Relayer {
    address public entryPoint;
    function relay(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(msg.sender == entryPoint, "only entryPoint");
        IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s);
        IERC20(token).transferFrom(owner, address(this), value);
    }
}
"""

# A Permit2 AllowanceTransfer permit *call* (struct-taking) must not be mistaken
# for an EIP-2612 permit-then-act front-run: no top-level deadline / v,r,s.
PERMIT2_ALLOWANCE_CALL = """
contract Permit2Router {
    function pull(
        address owner, IAllowanceTransfer.PermitSingle calldata permitSingle,
        bytes calldata sig
    ) external {
        PERMIT2.permit(owner, permitSingle, sig);
        PERMIT2.transferFrom(
            owner, address(this),
            uint160(permitSingle.details.amount), permitSingle.details.token);
    }
}
"""

# A bare permit-forwarding call with no bundled action is not the front-run DoS.
PERMIT_FORWARD_ONLY = """
contract Forwarder {
    function forwardPermit(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s);
    }
}
"""

# Not a permit contract at all.
NOT_PERMIT = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_permit_issues([("C.sol", src)])}


def test_sigtransfer_nonce_not_consumed_flagged():
    assert "permit2-sigtransfer-nonce-not-consumed" in _shapes(BAD_SIGTRANSFER_IMPL)


def test_sigtransfer_nonce_consumed_quiet():
    assert _shapes(GOOD_SIGTRANSFER_IMPL) == set()


def test_witness_unbound_flagged():
    shapes = _shapes(BAD_WITNESS_IMPL)
    assert "permit2-witness-unbound" in shapes
    # consuming the nonce keeps the 9.10 detector quiet — isolates 9.12.
    assert "permit2-sigtransfer-nonce-not-consumed" not in shapes


def test_witness_bound_quiet():
    assert _shapes(GOOD_WITNESS_IMPL) == set()


def test_allowance_expiration_ignored_flagged():
    assert "permit2-allowance-expiration-ignored" in _shapes(BAD_ALLOWANCE_IMPL)


def test_allowance_expiration_honored_quiet():
    assert _shapes(GOOD_ALLOWANCE_IMPL) == set()


def test_eip2612_frontrun_flagged():
    assert "permit-frontrun-dos" in _shapes(BAD_INTEGRATOR_2612)


def test_eip2612_trycatch_quiet():
    assert "permit-frontrun-dos" not in _shapes(GOOD_INTEGRATOR_TRYCATCH)


def test_eip2612_allowance_precheck_quiet():
    assert "permit-frontrun-dos" not in _shapes(GOOD_INTEGRATOR_ALLOWANCE_PRECHECK)


def test_entrypoint_substring_not_trycatch():
    # #1071: "try" inside entryPoint must not suppress the detector.
    assert "permit-frontrun-dos" in _shapes(BAD_INTEGRATOR_ENTRYPOINT)


def test_permit2_allowance_call_not_frontrun():
    # A Permit2 struct-taking permit call is not an EIP-2612 permit-then-act.
    assert _shapes(PERMIT2_ALLOWANCE_CALL) == set()


def test_permit_forward_only_quiet():
    # No bundled action after the permit → not the front-run DoS.
    assert "permit-frontrun-dos" not in _shapes(PERMIT_FORWARD_ONLY)


def test_non_permit_ignored():
    assert _shapes(NOT_PERMIT) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Router.sol").write_text(BAD_INTEGRATOR_2612)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "permit-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "permit-scan")
    assert any(f["detector"] == "permit-frontrun-dos" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import permit_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(permit_scan(str(repo), str(out)))
    assert any(r["tool"] == "permit-scan" for r in payload["runs"])


# -- comment / string stripping (no strip_noncode → suppressible findings) -----
#
# Each fixture is a genuinely-vulnerable body whose *only* occurrence of the
# suppressor token lives in a comment or string literal. Without strip_noncode
# that token satisfies the "already handled" guard and the finding is silently
# dropped (false negative); after stripping the comment/string is blanked and the
# finding fires.

# 9.10: the nonce is *not* consumed; `_useUnorderedNonce` appears only in a
# comment. A raw-text scan would treat the comment as the consume site.
NONCE_TOKEN_IN_COMMENT = """
contract Permit2ImplComment {
    function permitTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external {
        // caller must have already called _useUnorderedNonce upstream
        bytes32 digest = _hashTypedData(permit);
        require(_recover(digest, signature) == owner, "bad sig");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# 9.12: the witness is never bound; `witness` appears only in a comment. Nonce is
# consumed so the 9.10 detector stays quiet and 9.12 is isolated.
WITNESS_TOKEN_IN_COMMENT = """
contract Permit2WitnessComment {
    function permitWitnessTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes32 w,
        string calldata typeStr,
        bytes calldata signature
    ) external {
        _useUnorderedNonce(owner, permit.nonce);
        // TODO: bind the witness into the digest here
        bytes32 digest = _hashTypedData(permit);
        require(_recover(digest, signature) == owner, "bad sig");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# 9.11: the signed expiration is ignored; `expiration` appears only in a comment.
EXPIRATION_TOKEN_IN_COMMENT = """
contract Permit2AllowanceComment {
    function permit(
        address owner, PermitSingle calldata permitSingle, bytes calldata signature
    ) external {
        _verify(signature, permitSingle);
        // note: expiration handling is done elsewhere
        allowance[owner][permitSingle.details.token][permitSingle.spender].amount =
            permitSingle.details.amount;
    }
}
"""

# 9.30: permit-then-act with no real try/catch; the word `try` appears only in a
# comment. A raw-text scan would read the comment as a try/catch guard.
TRY_TOKEN_IN_COMMENT = """
contract DepositRouterTryComment {
    function depositWithPermit(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        // wrap in try/catch later (TODO)
        IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s);
        IERC20(token).transferFrom(owner, address(this), value);
        _credit(owner, value);
    }
}
"""

# 9.30: permit-then-act with no allowance pre-check; `.allowance(` appears only in
# a comment. A raw-text scan would read the comment as the pre-check.
ALLOWANCE_TOKEN_IN_COMMENT = """
contract DepositRouterAllowanceComment {
    function depositWithPermit(
        address token, address owner, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        // consider IERC20(token).allowance(owner, spender) pre-check
        IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s);
        IERC20(token).transferFrom(owner, address(this), value);
        _credit(owner, value);
    }
}
"""

# 9.12: the witness is never bound; `witness` appears only inside a revert-string
# literal — exercises string (not just comment) blanking.
WITNESS_TOKEN_IN_STRING = """
contract Permit2WitnessString {
    function permitWitnessTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes32 w,
        string calldata typeStr,
        bytes calldata signature
    ) external {
        _useUnorderedNonce(owner, permit.nonce);
        bytes32 digest = _hashTypedData(permit);
        require(_recover(digest, signature) == owner, "witness bound elsewhere");
        _transfer(owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""


def test_nonce_consume_token_in_comment_still_flagged():
    assert "permit2-sigtransfer-nonce-not-consumed" in _shapes(NONCE_TOKEN_IN_COMMENT)


def test_witness_token_in_comment_still_flagged():
    shapes = _shapes(WITNESS_TOKEN_IN_COMMENT)
    assert "permit2-witness-unbound" in shapes
    assert "permit2-sigtransfer-nonce-not-consumed" not in shapes


def test_expiration_token_in_comment_still_flagged():
    assert "permit2-allowance-expiration-ignored" in _shapes(
        EXPIRATION_TOKEN_IN_COMMENT)


def test_try_token_in_comment_still_flagged():
    assert "permit-frontrun-dos" in _shapes(TRY_TOKEN_IN_COMMENT)


def test_allowance_token_in_comment_still_flagged():
    assert "permit-frontrun-dos" in _shapes(ALLOWANCE_TOKEN_IN_COMMENT)


def test_witness_token_in_string_still_flagged():
    assert "permit2-witness-unbound" in _shapes(WITNESS_TOKEN_IN_STRING)


# -- delegation to same-file internal helpers (#2565, #2653) -------------------
#
# Real Permit2 implementations move the security-relevant step out of the entry
# point: the nonce is consumed, and the signed `expiration` written, in a shared
# private helper. A body-local token search read the canonical Uniswap sources as
# unsafe; the checks now search the same-file call closure.

# Canonical Uniswap Permit2 `SignatureTransfer.sol` shape: both entry points are
# pure delegations to the private `_permitTransferFrom`, which is where
# `_useUnorderedNonce` (and hence the `nonceBitmap` flip) actually happens.
PERMIT2_SIGTRANSFER_DELEGATES = """
contract SignatureTransfer is ISignatureTransfer, EIP712 {
    mapping(address => mapping(uint256 => uint256)) public nonceBitmap;

    function permitTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external {
        _permitTransferFrom(
            permit, transferDetails, owner, permit.hash(), signature);
    }

    function permitWitnessTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes32 witness,
        string calldata witnessTypeString,
        bytes calldata signature
    ) external {
        _permitTransferFrom(
            permit, transferDetails, owner,
            permit.hashWithWitness(witness, witnessTypeString), signature);
    }

    function _permitTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes32 dataHash,
        bytes calldata signature
    ) private {
        uint256 requestedAmount = transferDetails.requestedAmount;
        if (block.timestamp > permit.deadline) revert SignatureExpired();
        _useUnorderedNonce(owner, permit.nonce);
        signature.verify(_hashTypedData(dataHash), owner);
        ERC20(permit.permitted.token).safeTransferFrom(
            owner, transferDetails.to, requestedAmount);
    }

    function _useUnorderedNonce(address from, uint256 nonce) internal {
        (uint256 wordPos, uint256 bitPos) = bitmapPositions(nonce);
        uint256 bit = 1 << bitPos;
        uint256 flipped = nonceBitmap[from][wordPos] ^= bit;
        if (flipped & bit == 0) revert InvalidNonce();
    }
}
"""

# The genuinely-replayable delegation: the entry point hands off to a same-file
# helper that never touches the nonce. Following the call closure must not turn
# 9.10 off wholesale.
BAD_SIGTRANSFER_DELEGATES_NO_NONCE = """
contract SignatureTransferBroken {
    function permitTransferFrom(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) external {
        _doTransfer(permit, transferDetails, owner, signature);
    }

    function _doTransfer(
        PermitTransferFrom memory permit,
        SignatureTransferDetails calldata transferDetails,
        address owner,
        bytes calldata signature
    ) private {
        require(_recover(_hashTypedData(permit), signature) == owner, "bad sig");
        ERC20(permit.permitted.token).safeTransferFrom(
            owner, transferDetails.to, transferDetails.requestedAmount);
    }
}
"""

# Canonical Uniswap Permit2 `AllowanceTransfer.sol` shape: both `permit`
# overloads delegate the allowance write to the private `_updateApproval`, which
# is where the signed `expiration` is read and stored.
PERMIT2_ALLOWANCE_DELEGATES = """
contract AllowanceTransfer is IAllowanceTransfer, EIP712 {
    mapping(address => mapping(address => mapping(address => PackedAllowance)))
        public allowance;

    function permit(
        address owner, PermitSingle memory permitSingle, bytes calldata signature
    ) external {
        if (block.timestamp > permitSingle.sigDeadline) revert SignatureExpired();
        signature.verify(_hashTypedData(permitSingle.hash()), owner);
        _updateApproval(permitSingle.details, owner, permitSingle.spender);
    }

    function permit(
        address owner, PermitBatch memory permitBatch, bytes calldata signature
    ) external {
        if (block.timestamp > permitBatch.sigDeadline) revert SignatureExpired();
        signature.verify(_hashTypedData(permitBatch.hash()), owner);
        address spender = permitBatch.spender;
        for (uint256 i = 0; i < permitBatch.details.length; ++i) {
            _updateApproval(permitBatch.details[i], owner, spender);
        }
    }

    function _updateApproval(
        PermitDetails memory details, address owner, address spender
    ) private {
        uint48 nonce = details.nonce;
        uint48 expiration = details.expiration;
        PackedAllowance storage allowed = allowance[owner][details.token][spender];
        if (allowed.nonce != nonce) revert InvalidNonce();
        allowed.updateAll(details.amount, expiration, nonce);
    }
}
"""

# The genuinely-standing allowance: `permit` delegates to a same-file helper that
# writes the amount and drops the signed expiration on the floor.
BAD_ALLOWANCE_DELEGATES_NO_EXPIRATION = """
contract AllowanceTransferBroken {
    function permit(
        address owner, PermitSingle memory permitSingle, bytes calldata signature
    ) external {
        signature.verify(_hashTypedData(permitSingle.hash()), owner);
        _store(permitSingle.details, owner, permitSingle.spender);
    }

    function _store(
        PermitDetails memory details, address owner, address spender
    ) private {
        allowance[owner][details.token][spender].amount = details.amount;
    }
}
"""


def test_sigtransfer_nonce_consumed_in_helper_quiet():
    # Canonical Uniswap Permit2 SignatureTransfer.sol consumes the unordered
    # nonce in the shared private `_permitTransferFrom`, so a body-local search
    # reported the reference implementation as replayable — four HIGH false
    # positives on the file every Permit2 integrator vendors. (#2565)
    assert _shapes(PERMIT2_SIGTRANSFER_DELEGATES) == set()


def test_sigtransfer_helper_without_nonce_still_flagged():
    # Following the call closure must not blanket-silence 9.10: an entry point
    # delegating to a helper that never touches the nonce is still replayable.
    # (#2565)
    assert "permit2-sigtransfer-nonce-not-consumed" in _shapes(
        BAD_SIGTRANSFER_DELEGATES_NO_NONCE)


def test_allowance_expiration_honored_in_helper_quiet():
    # Canonical Uniswap Permit2 AllowanceTransfer.sol honours the signed
    # `expiration` in the private `_updateApproval`, so requiring the token
    # inside the `permit` body flagged both overloads of the reference
    # implementation. (#2653)
    assert _shapes(PERMIT2_ALLOWANCE_DELEGATES) == set()


def test_allowance_helper_without_expiration_still_flagged():
    # The converse guard for 9.11: a `permit` that delegates the allowance write
    # to a helper which drops `expiration` still yields a standing allowance.
    # (#2653)
    assert "permit2-allowance-expiration-ignored" in _shapes(
        BAD_ALLOWANCE_DELEGATES_NO_EXPIRATION)
