"""Mutation-based RECALL guard for the EVM clean corpus (#750).

``tests/evm_clean.py`` (``CLEAN``) and ``tests/test_evm_precision.py`` assert
ZERO findings when the full ``scan_all`` pass set runs over a corpus of
fully-defensive Solidity contracts: a *precision* floor. #750 deepened that
corpus so each pass's risky-but-guarded shape is genuinely PRESENT-but-guarded
(traversed at zero findings) rather than merely absent. But a zero-findings
benchmark proves nothing about *recall*: a pass that silently stopped
recognizing an unsafe shape -- or one whose guard the clean contract leans on
turns out never to have been load-bearing -- would keep the precision benchmark
green while quietly going blind.

This module adds the missing direction, mirroring
``tests/test_pack_corpus_recall.py`` for the EVM ``scan-all`` passes. Each
``RecallCase`` names a guard substring that exists in at least one clean
contract and a minimal unsafe/removed replacement, then checks BOTH directions
against the FIRST clean contract that contains the guard:

* the CLEAN contract -> the target ``(tool, detector)`` does NOT fire (a sanity
  check that the guard really is what keeps the pass quiet), and
* the MUTATED contract (``original.replace(find, replace, 1)``) -> the target
  ``(tool, detector)`` DOES fire (proof the pass still recognizes the unsafe
  shape, so the guard the clean contract carries is load-bearing).

A stale ``find`` (a guard the corpus no longer contains) fails loudly rather
than passing silently, so this test also pins the exact defensive idioms the
clean corpus is built on. Every unsafe replacement puts its operator / call /
value in REAL code, never in a string literal.

``shape`` is the coverage key -- the high-value pass this case exercises;
``tests/test_evm_precision.py`` imports :data:`CASES` / :func:`exercised_shapes`
to assert the corpus exercises a curated REQUIRED set of passes.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from audit_core.phases.p3_automated_triage.scan_all import run_findings
from tests.evm_clean import CLEAN


@dataclass(frozen=True)
class RecallCase:
    """One curated mutation: locate the first ``CLEAN`` contract containing
    ``find``; ``(tool, detector)`` must be quiet on it and must fire once ``find``
    is replaced by the unsafe/removed ``replace``."""

    shape: str      # coverage key: the pass this case exercises
    find: str       # guard substring present in >= 1 clean contract
    replace: str    # unsafe/removed replacement that makes the pass fire
    tool: str       # the scan_all pass tool expected to fire
    detector: str   # the finding detector expected after mutation


CASES: list[RecallCase] = [
    # oracle-guard-scan: the L2 reader compares the answer against the
    # aggregator's on-chain circuit-breaker bounds; drop the bounds check and the
    # answer is trusted with no min/max guard.
    RecallCase(
        "oracle-guard-scan",
        'require(\n            answer > IAggregatorMinMax(priceFeed.aggregator()).minAnswer()\n'
        '                && answer < IAggregatorMinMax(priceFeed.aggregator()).maxAnswer(),\n'
        '            "answer outside circuit-breaker bounds"\n        );',
        'require(answer > 0, "positive");',
        "oracle-guard-scan", "unchecked-chainlink-bounds"),
    # oracle-scan: the Chainlink read is guarded by a positive-answer check
    # alongside its staleness checks; drop the positive-answer check and a
    # negative/zero price is trusted.
    RecallCase(
        "oracle-scan",
        'require(answer > 0, "invalid price");',
        'require(answer != 0, "invalid price");',
        "oracle-scan", "stale-oracle"),
    # storage-copy-scan: the withdrawal is taken as a `storage` reference, so
    # `w.completed = true` lands in storage; take it as `memory` instead and the
    # completion flag is written to a copy that is thrown away, leaving every
    # queued withdrawal completable again. (#3418)
    RecallCase(
        "storage-copy-scan",
        "Withdrawal storage w = queuedWithdrawals[root_];",
        "Withdrawal memory w = queuedWithdrawals[root_];",
        "storage-copy-scan", "storage-copy-discarded-write"),
    # access-scan: the price-feed setter is onlyOwner; delete the modifier and a
    # privileged setter is reachable by anyone.
    RecallCase(
        "access-scan",
        "function setPriceFeed(AggregatorV3Interface feed_) external onlyOwner {",
        "function setPriceFeed(AggregatorV3Interface feed_) external {",
        "access-scan", "unprotected-setter"),
    # arithmetic-scan: the narrowing cast goes through SafeCast; swap it for a raw
    # uint128() cast that truncates the high bits.
    RecallCase(
        "arithmetic-scan",
        "SafeCast.toUint128(deposits[user_])",
        "uint128(deposits[user_])",
        "arithmetic-scan", "unsafe-downcast"),
    # reentrancy: the safe mint is behind nonReentrant while the minted flag is
    # written after the onERC721Received hook; drop the guard and the write races
    # the receiver hook.
    RecallCase(
        "reentrancy",
        "function mintReward(address to_, uint256 tokenId_) external nonReentrant {",
        "function mintReward(address to_, uint256 tokenId_) external {",
        "nft-scan", "erc721-safemint-reentrancy"),
    # vault-scan: the share price carries a decimals-offset virtual-shares term;
    # remove the offset and the first depositor can inflate the price.
    RecallCase(
        "vault-scan",
        "10 ** decimals()",
        "0",
        "vault-scan", "inflation-attack"),
    # dos-scan: the batch loop is bound by a caller-supplied calldata array; point
    # it at the growable registeredRecipients state array instead.
    RecallCase(
        "dos-scan",
        "i < recipients_.length; i++",
        "i < registeredRecipients.length; i++",
        "dos-scan", "unbounded-loop"),
    # lowlevel-scan: the proposal action's low-level call captures and checks its
    # success bool; discard the bool and a failed call is silently ignored.
    RecallCase(
        "lowlevel-scan",
        "(bool ok,) = p.target.call(p.data);",
        "p.target.call(p.data);",
        "lowlevel-scan", "unchecked-call"),
    # mev-scan: the reward swap passes a real minimum-out; pass 0 and the trade
    # accepts any output (sandwichable).
    RecallCase(
        "mev-scan",
        "amountIn_, minAmountOut_, path_, address(this), deadline_",
        "amountIn_, 0, path_, address(this), deadline_",
        "mev-scan", "missing-slippage"),
    # proxy-scan: the upgradeable implementation disables initializers in its
    # constructor; remove the call and the implementation is initializable.
    RecallCase(
        "proxy-scan",
        "_disableInitializers();",
        "owner = msg.sender;",
        "proxy-scan", "missing-disable-initializers"),
    # token-scan: the vault moves tokens with SafeERC20; swap in a bare transfer
    # whose missing return goes unchecked.
    RecallCase(
        "token-scan",
        "asset.safeTransfer(msg.sender, amount_);",
        "asset.transfer(msg.sender, amount_);",
        "token-scan", "unchecked-transfer"),
    # randomness-scan: the raffle draws from a provider-delivered seed; swap it
    # for block.prevrandao, which is proposer-biasable.
    RecallCase(
        "randomness-scan",
        "uint256 index = _seed % players.length;",
        "uint256 index = block.prevrandao % players.length;",
        "randomness-scan", "weak-randomness"),
    # bridge-scan: the cross-chain receive verifies the source peer; drop the
    # check and any chain can deliver a forged message.
    RecallCase(
        "bridge-scan",
        'require(peers[origin_.srcEid] == origin_.sender, "untrusted peer");\n',
        "",
        "bridge-scan", "untrusted-remote"),
    # hook-scan: the PoolManager unlock callback is onlyPoolManager; drop the
    # guard and anyone can drive pool accounting.
    RecallCase(
        "hook-scan",
        "function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {",
        "function unlockCallback(bytes calldata data) external returns (bytes memory) {",
        "hook-scan", "callback-auth"),
    # eip7702-scan: the delegate initializer is bound to the account owner; remove
    # the caller check and a fresh delegation can be front-run and seized.
    RecallCase(
        "eip7702-scan",
        'require(msg.sender == owner_, "only owner can initialize");\n',
        "",
        "eip7702-scan", "unprotected-delegation-init"),
    # aa-scan: the paymaster validation is restricted to the EntryPoint; remove
    # the modifier and a direct caller can drain the deposit.
    RecallCase(
        "aa-scan",
        "function validatePaymasterUserOp(PackedUserOperation calldata userOp_, bytes32, uint256 maxCost_)\n"
        "        external\n        onlyEntryPoint\n"
        "        returns (bytes memory context, uint256 validationData)\n    {",
        "function validatePaymasterUserOp(PackedUserOperation calldata userOp_, bytes32, uint256 maxCost_)\n"
        "        external\n        returns (bytes memory context, uint256 validationData)\n    {",
        "aa-scan", "missing-entrypoint-check"),
    # intent-scan: the fill enforces the order's fillDeadline; remove the check
    # and a stale order stays fillable forever.
    RecallCase(
        "intent-scan",
        'require(block.timestamp <= order.fillDeadline, "order expired");\n',
        "",
        "intent-scan", "missing-deadline-enforcement"),
    # modular-account-scan: installModule is gated by onlyEntryPointOrSelf; remove
    # the gate and anyone can install a module and seize the account.
    RecallCase(
        "modular-account-scan",
        "function installModule(uint256 moduleTypeId_, address module_, bytes calldata initData_)\n"
        "        external\n        onlyEntryPointOrSelf\n    {",
        "function installModule(uint256 moduleTypeId_, address module_, bytes calldata initData_)\n"
        "        external\n    {",
        "modular-account-scan", "unguarded-module-install"),
    # gas-scan: the escrow pays out with a checked call{value}; swap it for a
    # fixed-2300-gas transfer that breaks smart-contract recipients.
    RecallCase(
        "gas-scan",
        '(bool ok,) = payable(msg.sender).call{value: amount}("");\n'
        '        require(ok, "eth transfer failed");',
        "payable(msg.sender).transfer(amount);",
        "gas-scan", "fixed-gas-stipend"),
    # validation-scan: the endpoint setter guards its address argument against
    # zero; break the guard so a zero endpoint can be stored.
    RecallCase(
        "validation-scan",
        'require(endpoint_ != address(0), "endpoint not set");',
        'require(endpoint_ != address(1), "endpoint not set");',
        "validation-scan", "missing-zero-address-check"),
    # storage-scan: cancellation deletes a single mapping key; turn it into a
    # whole-mapping delete, which is a silent no-op.
    RecallCase(
        "storage-scan",
        "delete pending[beneficiary_];",
        "delete pending;",
        "storage-scan", "delete-mapping-noop"),
    # emergency-scan: the pause switch is role-guarded; remove the guard and
    # anyone can halt the protocol.
    RecallCase(
        "emergency-scan",
        "function pause() external onlyOwner {",
        "function pause() external {",
        "emergency-scan", "unprotected-pause"),
    # governance-scan: voting weight is read from a past-block snapshot; swap it
    # for a live balanceOf, which a flash loan can inflate.
    RecallCase(
        "governance-scan",
        "uint256 weight = token.getPastVotes(msg.sender, p.snapshotBlock);",
        "uint256 weight = token.balanceOf(msg.sender);",
        "governance-scan", "live-balance-voting"),
    # nft-scan: the ERC1155-style batch checks its parallel arrays are the same
    # length; drop the check and mismatched arrays desync accounting.
    RecallCase(
        "nft-scan",
        'require(ids.length == amounts.length, "length mismatch");\n',
        "",
        "nft-scan", "erc1155-length-mismatch"),
    # ethvalue-scan: the escrow's only ETH-out is the checked call{value};
    # replace it with pure accounting so deposited ether is stranded.
    RecallCase(
        "ethvalue-scan",
        '(bool ok,) = payable(msg.sender).call{value: amount}("");',
        "pending[msg.sender] = amount;",
        "ethvalue-scan", "locked-ether"),
    # balance-scan: withdrawal checks internal accounting; swap it for a live
    # address(this).balance, which a forced send can manipulate.
    RecallCase(
        "balance-scan",
        'require(totalEscrowed >= amount, "accounting underflow");',
        'require(address(this).balance >= amount, "accounting underflow");',
        "balance-scan", "self-balance-accounting"),
    # restaking-scan: completing a queued withdrawal marks the record completed
    # before paying out; remove the mark and it can be replayed.
    RecallCase(
        "restaking-scan",
        "w.completed = true;\n",
        "",
        "restaking-scan", "withdrawal-queue-accounting"),
    # async-vault-scan: the claim decrements the claimable balance; remove the
    # decrement and the same request is claimed repeatedly.
    RecallCase(
        "async-vault-scan",
        "claimableDepositRequest[controller_] -= assets_;\n",
        "",
        "async-vault-scan", "double-claim"),
    # rounding-scan: reward-per-token multiplies before dividing; reorder to
    # divide first, losing precision the multiply cannot recover.
    RecallCase(
        "rounding-scan",
        "rewardPerTokenStored + elapsed * rewardRate * 1e18 / totalStaked",
        "rewardPerTokenStored + elapsed / totalStaked * rewardRate * 1e18",
        "rounding-scan", "divide-before-multiply"),
    # account-compat-scan: NFT recovery uses safeTransferFrom; swap in a bare
    # transferFrom that skips the onERC721Received hook.
    RecallCase(
        "account-compat-scan",
        "IERC721(address(this)).safeTransferFrom(from_, to_, tokenId_);",
        "IERC721(address(this)).transferFrom(from_, to_, tokenId_);",
        "account-compat-scan", "unsafe-erc721-transfer"),
    # pragma-scan (bonus, not in REQUIRED): every fixture pins its pragma; loosen
    # the first one to a caret and the compiler version floats.
    RecallCase(
        "pragma-scan",
        "pragma solidity 0.8.24;",
        "pragma solidity ^0.8.24;",
        "pragma-scan", "floating-pragma"),
    # slippage-scan: the reward-swap bounds its minimum-out with a caller
    # parameter (minAmountOut_); swap that for an in-tx spot quote and the bound
    # becomes sandwich-manipulable, arming the spoofable-slippage detector.
    RecallCase(
        "slippage-scan",
        "amountIn_, minAmountOut_, path_",
        "amountIn_, router_.getAmountsOut(amountIn_, path_)[1], path_",
        "slippage-scan", "spoofable-slippage"),
    # vrf-scan: the VRF callback checks the coordinator caller; remove that check
    # and the fulfillment is forgeable, arming the unauthenticated-callback
    # detector.
    RecallCase(
        "vrf-scan",
        'require(msg.sender == vrfCoordinator, "only VRF coordinator");',
        "",
        "vrf-scan", "unauthenticated-vrf-callback"),
]

_CASE_IDS = [f"{c.shape}:{c.detector}" for c in CASES]


def _fired_pairs(src: str) -> set[tuple[str, str]]:
    """The ``(tool, detector)`` pairs raised by the whole pass set on one source."""
    return {
        (tool, f.detector)
        for tool, findings in run_findings([("Case.sol", src)], include_demoted=True)
        for f in findings
    }


def _first_clean_with(find: str) -> str:
    for src in CLEAN:
        if find in src:
            return src
    raise AssertionError(
        f"stale mutation anchor: no clean contract contains {find!r} -- update "
        "the RecallCase to a guard the corpus still has"
    )


def exercised_shapes() -> set[str]:
    """The set of case shapes whose mutation actually re-arms its pass.

    A pass counts as *exercised* by the corpus when the recall table has a case
    for it that (a) is quiet on the clean contract and (b) fires on the mutated
    variant. ``tests/test_evm_precision.py`` uses this to assert the corpus
    covers the curated high-value REQUIRED set.
    """
    exercised: set[str] = set()
    for case in CASES:
        original = _first_clean_with(case.find)
        if (case.tool, case.detector) in _fired_pairs(original):
            continue  # already firing on the clean contract: not a clean signal
        mutated = original.replace(case.find, case.replace, 1)
        if mutated != original and (case.tool, case.detector) in _fired_pairs(mutated):
            exercised.add(case.shape)
    return exercised


def test_every_case_shape_is_unique() -> None:
    shapes = [c.shape for c in CASES]
    dupes = sorted({s for s in shapes if shapes.count(s) > 1})
    assert not dupes, f"duplicate case shapes (one case per pass): {dupes}"


def test_enough_recall_cases() -> None:
    assert len(CASES) >= 20, f"want >= 20 EVM recall cases, have {len(CASES)}"


@pytest.mark.parametrize("case", CASES, ids=_CASE_IDS)
def test_guard_is_load_bearing(case: RecallCase) -> None:
    original = _first_clean_with(case.find)
    target = (case.tool, case.detector)

    # Direction 1 (sanity): the clean contract is quiet on the target, so the
    # guard we are about to remove really is what keeps it quiet.
    clean_fired = _fired_pairs(original)
    assert target not in clean_fired, (
        f"[{case.shape}] {case.tool}/{case.detector} already fires on the CLEAN "
        f"contract before mutation; this mutation cannot prove the guard is "
        f"load-bearing"
    )

    # Direction 2 (recall): removing the guard makes the pass fire again.
    mutated = original.replace(case.find, case.replace, 1)
    assert mutated != original, (
        f"[{case.shape}] replacing {case.find!r} did not change the contract"
    )
    mutated_fired = _fired_pairs(mutated)
    assert target in mutated_fired, (
        f"[{case.shape}] {case.tool}/{case.detector} did NOT fire after removing "
        f"the guard {case.find!r} -> {case.replace!r}; the pass no longer "
        f"recognizes the unsafe shape (tool findings after mutation: "
        f"{sorted(d for t, d in mutated_fired if t == case.tool)})"
    )
