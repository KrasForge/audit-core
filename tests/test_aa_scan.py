"""Golden fixtures and wiring tests for the ERC-4337 aa-scan pass (#544)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.aa_scan import find_aa_issues

# Bad: paymaster sponsors unconditionally, no EntryPoint check, banned env read.
BAD = """
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
contract BadPaymaster is IPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 maxCost)
        external returns (bytes memory context, uint256 validationData) {
        return ("", 0);
    }
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 m)
        external returns (uint256) {
        uint256 t = block.timestamp;
        return 0;
    }
    function execute(address to, uint256 v, bytes calldata d) external {
        (bool s, ) = to.call{value: v}(d);
    }
}
"""

# Bad factory: CREATE2 salt not bound to a signature.
FACTORY = """
import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
contract Factory {
    function createAccount(address owner, uint256 salt) external returns (address) {
        return address(new Account{salt: bytes32(salt)}(owner));
    }
}
"""

# Good: EntryPoint-gated, spend-limited, no banned env reads.
GOOD = """
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
contract GoodPaymaster is IPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 maxCost)
        external returns (bytes memory context, uint256 validationData) {
        _requireFromEntryPoint();
        require(allowlist[userOp.sender], "not sponsored");
        require(maxCost <= budget);
        return ("", 0);
    }
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 m)
        external returns (uint256) {
        _requireFromEntryPoint();
        return 0;
    }
    function execute(address to, uint256 v, bytes calldata d) external {
        _requireFromEntryPoint();
    }
}
"""

NOT_AA = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""

# Bad aggregator surface (taxonomy 17.5, aa-validation):
#  * validateUserOp trusts an aggregator it never pins to an expected value, and
#  * validateSignatures accepts the aggregate without looping over / verifying
#    every UserOp in the batch.
AGG_BAD = """
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
contract BadAggregatedAccount is IAggregator {
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 m)
        external returns (uint256 validationData) {
        _requireFromEntryPoint();
        require(userOp.nonce > 0, "nonce");
        address aggregator = address(bytes20(userOp.signature[0:20]));
        return uint256(uint160(aggregator));
    }
    function validateSignatures(PackedUserOperation[] calldata ops, bytes calldata signature)
        external view {
        require(signature.length == 65, "len");
    }
}
"""

# Bad: a contract that declares itself an aggregator but never implements the
# EntryPoint-facing per-UserOp verification hook (validateSignatures).
AGG_MISSING = """
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
contract MissingAggregator is IAggregator {
    function aggregateSignatures(PackedUserOperation[] calldata ops)
        external view returns (bytes memory) {
        return "";
    }
}
"""

# Good: validateUserOp pins the aggregator to a trusted value, and
# validateSignatures loops over every UserOp and verifies each signature.
AGG_GOOD = """
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
contract GoodAggregatedAccount is IAggregator {
    address public trustedAggregator;
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 m)
        external returns (uint256 validationData) {
        _requireFromEntryPoint();
        address aggregator = address(bytes20(userOp.signature[0:20]));
        require(aggregator == trustedAggregator, "bad aggregator");
        return uint256(uint160(aggregator));
    }
    function validateSignatures(PackedUserOperation[] calldata ops, bytes calldata signature)
        external view {
        for (uint256 i = 0; i < ops.length; i++) {
            require(_validateSignature(ops[i], signature), "bad sig");
        }
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_aa_issues([("A.sol", src)])}


def test_missing_entrypoint_check_flagged():
    assert "missing-entrypoint-check" in _shapes(BAD)


def test_paymaster_drain_flagged():
    assert "paymaster-drain" in _shapes(BAD)


def test_validation_storage_access_flagged():
    assert "validation-storage-access" in _shapes(BAD)


def test_initcode_frontrun_flagged():
    assert "initcode-frontrun" in _shapes(FACTORY)


def test_good_paymaster_quiet():
    assert _shapes(GOOD) == set()


def test_non_aa_ignored():
    assert _shapes(NOT_AA) == set()


def test_aggregator_not_pinned_flagged():
    # 17.5: an aggregator trusted by validateUserOp but never pinned to an
    # expected / allowlisted value.
    assert "aggregator-not-pinned" in _shapes(AGG_BAD)


def test_aggregate_batch_unverified_flagged():
    # 17.5: validateSignatures accepts the aggregate without looping over and
    # verifying every UserOp in the batch.
    assert "aggregate-batch-unverified" in _shapes(AGG_BAD)


def test_aggregate_verify_missing_flagged():
    # 17.5: an IAggregator with no validateSignatures hook at all.
    assert "aggregate-verify-missing" in _shapes(AGG_MISSING)


def test_good_aggregator_quiet():
    # A correctly-validated aggregator (pinned + per-op verified) stays silent.
    assert _shapes(AGG_GOOD) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Paymaster.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "aa-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "aa-scan")
    assert any(f["detector"] == "missing-entrypoint-check" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import aa_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(aa_scan(str(repo), str(out)))
    assert any(r["tool"] == "aa-scan" for r in payload["runs"])


def test_verifying_paymaster_without_budget_flagged():
    # #1024: a VerifyingPaymaster that recovers a signer via require(sig) but
    # enforces no per-user budget must be flagged — a bare require( no longer
    # counts as a spend gate.
    vp = """contract VP {
        function validatePaymasterUserOp(bytes calldata op, bytes32 h, uint256 maxCost)
            external returns (bytes memory, uint256) {
            address signer = ECDSA.recover(h, sig);
            require(signer == verifyingSigner, "bad sig");
            return ("", 0);
        }
    }"""
    assert "paymaster-drain" in _shapes(vp)


def test_owner_gate_is_not_entrypoint_check():
    # #1072: a validateUserOp gated by require(msg.sender == owner) — not the
    # EntryPoint — must still be flagged missing-entrypoint-check.
    a = """contract A {
        function validateUserOp(bytes calldata op, bytes32 h, uint256 m)
            external returns (uint256) {
            require(msg.sender == owner, "not owner");
            return 0;
        }
    }"""
    assert "missing-entrypoint-check" in _shapes(a)


# -- #1880: comment/string stripping ----------------------------------------


def test_commented_entrypoint_guard_not_credited():
    # A guard token that appears only in a comment must NOT satisfy the
    # EntryPoint check — the function is unguarded and must be flagged.
    src = """contract A {
        function validateUserOp(bytes calldata op, bytes32 h, uint256 m)
            external returns (uint256) {
            // caller must be msg.sender == entryPoint
            return 0;
        }
    }"""
    assert "missing-entrypoint-check" in _shapes(src)


def test_commented_banned_env_not_flagged():
    # A banned-env token that appears only in a comment must NOT raise
    # validation-storage-access (the code performs no such read).
    src = """contract A {
        function validateUserOp(bytes calldata op, bytes32 h, uint256 m)
            external returns (uint256) {
            _requireFromEntryPoint();
            // do not read block.timestamp during validation
            return 0;
        }
    }"""
    assert "validation-storage-access" not in _shapes(src)


def test_brace_in_string_does_not_truncate_body():
    # A "}" inside a string literal must not close the brace-matched body early;
    # the real _requireFromEntryPoint() guard after it must still be seen.
    src = """contract A {
        function validateUserOp(bytes calldata op, bytes32 h, uint256 m)
            external returns (uint256) {
            bytes memory sep = "}";
            _requireFromEntryPoint();
            return 0;
        }
    }"""
    assert "missing-entrypoint-check" not in _shapes(src)


def test_string_literal_banned_env_not_flagged():
    # block.timestamp inside a string literal is not a live read.
    src = """contract A {
        function validateUserOp(bytes calldata op, bytes32 h, uint256 m)
            external returns (uint256) {
            _requireFromEntryPoint();
            emit Log("uses block.timestamp");
            return 0;
        }
    }"""
    assert "validation-storage-access" not in _shapes(src)


# -- #1880 (Low): _SPONSOR_GATE_RE broad-token false negative -----------------


def test_unrelated_limit_no_longer_suppresses_paymaster_drain():
    # A bare local ``limit`` mention is not a spend gate and must not suppress
    # paymaster-drain on an otherwise-unconditional sponsor.
    src = """contract P {
        function validatePaymasterUserOp(bytes calldata op, bytes32 h, uint256 maxCost)
            external returns (bytes memory, uint256) {
            uint256 limit = op.length;
            return ("", 0);
        }
    }"""
    assert "paymaster-drain" in _shapes(src)


def test_unrelated_budget_no_longer_suppresses_paymaster_drain():
    src = """contract P {
        function validatePaymasterUserOp(bytes calldata op, bytes32 h, uint256 maxCost)
            external returns (bytes memory, uint256) {
            uint256 budget = op.length;
            return ("", 0);
        }
    }"""
    assert "paymaster-drain" in _shapes(src)


def test_real_spend_gate_still_suppresses_paymaster_drain():
    # The narrower, meaningful gate tokens must still be honoured.
    src = """contract P {
        function validatePaymasterUserOp(bytes calldata op, bytes32 h, uint256 maxCost)
            external returns (bytes memory, uint256) {
            require(maxCost <= spendingCap, "cap");
            return ("", 0);
        }
    }"""
    assert "paymaster-drain" not in _shapes(src)


# -- #2611: paymaster policy lives in the wrapper *or* the internal impl -------

# The canonical eth-infinitism BasePaymaster layout: an EntryPoint-gated
# external wrapper that dispatches straight to the internal impl holding the
# real (here: unbounded) sponsorship policy.
BASE_PAYMASTER = """
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
contract BasePaymaster is IPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 maxCost)
        external returns (bytes memory context, uint256 validationData) {
        _requireFromEntryPoint();
        return _validatePaymasterUserOp(userOp, h, maxCost);
    }
    function _validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 maxCost)
        internal returns (bytes memory, uint256) {
        return ("", 0);
    }
}
"""


def _issues(src: str) -> list:
    return find_aa_issues([("A.sol", src)])


def test_paymaster_drain_reported_on_internal_impl_not_the_wrapper():
    # #2611: paymaster-drain keyed on the exact external name, so the canonical
    # BasePaymaster wrapper (which only dispatches and decides nothing) was
    # reported high-severity while the internal _validatePaymasterUserOp holding
    # the unbounded sponsorship was never examined. The finding must land on the
    # body that actually makes the sponsorship decision.
    drains = [i for i in _issues(BASE_PAYMASTER) if i.shape == "paymaster-drain"]
    assert len(drains) == 1
    assert "_validatePaymasterUserOp" in drains[0].rationale


def test_paymaster_drain_quiet_when_internal_impl_gates_spend():
    # #2611: with the policy in the internal impl honoured, a BasePaymaster whose
    # _validatePaymasterUserOp enforces a real spend gate must stay silent —
    # previously the dispatch-only wrapper was flagged regardless.
    src = BASE_PAYMASTER.replace(
        '        return ("", 0);\n    }\n}',
        '        require(maxCost <= spendingCap, "cap");\n'
        '        return ("", 0);\n    }\n}')
    assert "paymaster-drain" not in _shapes(src)


def test_internal_paymaster_impl_not_flagged_missing_entrypoint_check():
    # #2611: normalising the name for the sponsorship check must not leak into
    # the caller gate — an internal _validatePaymasterUserOp is unreachable from
    # outside and is gated by its wrapper, so flagging it would be a false alarm.
    shapes = _shapes(BASE_PAYMASTER)
    assert "missing-entrypoint-check" not in shapes


# -- #2766: aggregate (BLS) batch verification --------------------------------

# The canonical eth-infinitism BLSSignatureAggregator: it loops over every op to
# build the message/pubkey arrays and verifies the whole batch with one pairing
# check (BLSOpen.verifyMultiple) rather than a per-op ecrecover.
BLS_AGGREGATOR = """
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
contract BLSSignatureAggregator is IAggregator {
    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata signature)
        external view {
        uint256[2] memory blsSignature = abi.decode(signature, (uint256[2]));
        uint256[4][] memory blsPublicKeys = new uint256[4][](userOps.length);
        uint256[2][] memory messages = new uint256[2][](userOps.length);
        for (uint256 i = 0; i < userOps.length; i++) {
            blsPublicKeys[i] = getUserOpPublicKey(userOps[i]);
            messages[i] = _userOpToMessage(userOps[i], _getPublicKeyHash(blsPublicKeys[i]));
        }
        require(BLSOpen.verifyMultiple(blsSignature, blsPublicKeys, messages), "BLS");
    }
}
"""


def test_bls_aggregator_not_flagged_batch_unverified():
    # #2766: aggregate-batch-unverified demanded an ECDSA/EIP-1271 token, so the
    # canonical BLSSignatureAggregator — which verifies the whole batch with a
    # pairing check — was reported as verifying nothing. A false alarm on the
    # reference implementation costs the auditor as much as a missed bug.
    assert "aggregate-batch-unverified" not in _shapes(BLS_AGGREGATOR)


def test_batch_unverified_rationale_names_only_the_missing_half():
    # #2766: the rationale asserted both halves were missing ("lacks a loop
    # over the ops and/or a per-op signature check") even when only one was.
    # An aggregator that verifies but never loops must be described as such.
    src = """
    import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
    contract A is IAggregator {
        function validateSignatures(PackedUserOperation[] calldata ops, bytes calldata sig)
            external view {
            require(ecrecover(hash, v, r, s) == ops[0].sender, "sig");
        }
    }
    """
    found = [i for i in _issues(src) if i.shape == "aggregate-batch-unverified"]
    assert len(found) == 1
    assert "without looping over every op" in found[0].rationale
    assert "neither" not in found[0].rationale


def test_batch_unverified_rationale_names_missing_verification():
    # #2766: the mirror case — a loop over the batch with no verification call at
    # all must say the signature check is missing, not that the loop is too.
    src = """
    import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
    contract A is IAggregator {
        function validateSignatures(PackedUserOperation[] calldata ops, bytes calldata sig)
            external view {
            for (uint256 i = 0; i < ops.length; i++) {
                total += ops[i].nonce;
            }
        }
    }
    """
    found = [i for i in _issues(src) if i.shape == "aggregate-batch-unverified"]
    assert len(found) == 1
    assert "loops over the ops but performs no signature check" in found[0].rationale


# -- #2694: AaIssue.to_dict() had no test executing it ------------------------


def test_aa_issue_to_dict_matches_dataclass_fields():
    # #2694: AaIssue.to_dict() was executed by no test and called from nowhere in
    # src/, yet has to stay hand-in-sync with the dataclass fields — a field
    # added to AaIssue and forgotten here would silently drop from any consumer
    # that serialises an issue. Pin the two together.
    from dataclasses import asdict, fields

    from audit_core.phases.p3_automated_triage.aa_scan import AaIssue

    issue = next(i for i in _issues(BAD) if i.shape == "paymaster-drain")
    assert set(issue.to_dict()) == {f.name for f in fields(AaIssue)}
    assert issue.to_dict() == asdict(issue)
