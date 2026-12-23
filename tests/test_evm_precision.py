"""EVM ``scan-all`` cross-pass false-positive precision benchmark (#746).

``tests/_benchmark_corpus.py`` (the ``detector-benchmark`` seed corpus) proves
each source-level pass fires on its own labeled positive and stays quiet on a
matched near-miss negative -- but every negative there is deliberately minimal
and single-axis: it is safe for *its* shape only and may still carry another
pass's unsafe pattern. Running the full ``scan_all`` pass set over those cases is
not a clean cross-pass signal.

This module is the EVM analogue of ``tests/test_pack_precision.py`` (which does
the same for the 11 non-EVM ecosystem packs): it runs **every** ``scan_all``
source-level pass over a small corpus of fully-defensive Solidity contracts
(``tests/evm_clean.py``, ``CLEAN: list[str]``) and asserts **zero** findings.
Any detector that fires here is a genuine cross-pass false positive -- either the
clean contract is missing a defensive measure (fix the contract) or the pass's
heuristic is too aggressive (tighten it, without regressing its
``detector-benchmark`` recall). See openwiki/integrations/ecosystem-packs.md for the write-up.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.scan_all import (
    registered_tools,
    run_findings,
)
from tests.evm_clean import CLEAN
from tests.test_evm_corpus_recall import CASES, exercised_shapes

# Every registered scan_all pass lands in exactly one of the three buckets
# below, and test_every_registered_pass_is_classified asserts that partition
# holds. Before #2585 only REQUIRED and UNEXERCISED existed and nothing checked
# them against registered_tools(), so 26 of the 60 passes sat outside *both*
# guards: a new _PASSES row joined the pipeline with neither a coverage claim nor
# a recorded reason for not having one.

# The curated high-value passes the clean corpus must positively EXERCISE: for
# each, the recall table (tests/test_evm_corpus_recall.py) carries a case whose
# guard, when mutated away, re-arms the pass -- proof the corpus traverses that
# pass's risky-but-guarded safe path rather than merely avoiding it. "reentrancy"
# is a shape (nft-scan's erc721-safemint-reentrancy detector), not its own tool.
REQUIRED: frozenset[str] = frozenset({
    "oracle-guard-scan", "oracle-scan", "access-scan", "arithmetic-scan",
    "reentrancy", "vault-scan", "dos-scan", "lowlevel-scan", "mev-scan",
    "proxy-scan", "token-scan", "randomness-scan", "bridge-scan", "hook-scan",
    "eip7702-scan", "aa-scan", "intent-scan", "modular-account-scan", "gas-scan",
    "validation-scan", "storage-scan", "emergency-scan", "governance-scan",
    "nft-scan", "ethvalue-scan", "balance-scan", "restaking-scan",
    "async-vault-scan", "rounding-scan", "account-compat-scan",
    "slippage-scan", "vrf-scan", "storage-copy-scan",
})

# Passes intentionally left UNEXERCISED: their only trigger is a contrived
# lexical byte shape that has no place in a realistic, idiomatic contract, so
# adding it to the clean corpus would be artificial. They keep full recall via
# their own detector-benchmark seeds; the cross-pass precision corpus just does
# not carry their (dangerous) trigger bytes.
#   * unicode-scan   -- bidirectional-control / invisible Unicode code points
#   * identifier-scan -- Latin/Cyrillic homoglyphs and shadowing warnings
UNEXERCISED: frozenset[str] = frozenset({"unicode-scan", "identifier-scan"})

# Passes the corpus does not yet positively exercise, each with the reason why.
# Unlike UNEXERCISED these are *not* a deliberate permanent exception -- they are
# a declared backlog. They still run over every clean contract, so they remain
# inside the zero-false-positive floor, and they keep full recall via their own
# detector-benchmark seeds; what is missing is a recall case proving the corpus
# traverses their risky-but-guarded safe path. Promote an entry to REQUIRED by
# adding the guarded shape to tests/evm_clean.py plus its RecallCase (#2585).
UNCOVERED: dict[str, str] = {
    # Shapes the clean corpus does not model at all yet.
    "aa-ext-scan": "no batched-approval / spend-limit account extension",
    "account-sig-scan": "no ERC-6492 / ERC-7739 wrapped-signature validator",
    "attested-settlement-scan": "no Merkle-distributor / attested reward claim",
    "blob-scan": "no EIP-4844 blobhash / blobbasefee path",
    "callback-auth-scan": "no flash-loan or DEX-pool callback receiver",
    "checkpoint-scan": "the governor reads snapshots; it writes no checkpoints",
    "circom-scan": (
        "reads .circom circuits, never Solidity; its precision floor is the "
        "circomlib reference set in tests/test_circom_scan.py"),
    "codeless-call-scan": "no extcodesize / code.length guard before a call",
    "erc2771-scan": "no trusted-forwarder / _msgSender() context",
    "erc3009-scan": "no transferWithAuthorization implementation",
    "erc777-scan": "no ERC-1820 registry, ERC-777 token or tokensReceived hook",
    "fiat-shamir-scan": "no ZK verifier or Fiat-Shamir transcript",
    "permit-scan": "no EIP-2612 or Permit2 permit path",
    "safe-module-scan": "no Safe module or transaction guard",
    "selfdestruct-scan": "no SELFDESTRUCT path; EIP-6780 makes one unidiomatic",
    "tba-scan": "no ERC-6551 token-bound account",
    "token-standard-scan": "no ERC-6909 / ERC-2981 / ERC-4907 token",
    "transient-scan": "no EIP-1153 tstore/tload path",
    "xerc20-scan": "no ERC-7281 / ERC-7802 crosschain mint-burn token",
    # Shapes the corpus DOES carry, but whose load-bearing guard is already
    # claimed by another pass's case (one case per pass -- see
    # test_every_case_shape_is_unique) or has no single guard to mutate.
    "accrual-scan": "StakingRewards syncs before mutating; no case pins it",
    "array-length-scan": "the parallel-array guard is pinned by the nft-scan case",
    "context-hazard-scan": "latent-context heuristics have no one guard to mutate",
    "encoding-scan": "the EIP-712 / ERC-7201 encodings are fixed, guardless idioms",
    "erc20-scan": "return-value safety is pinned by the token-scan case",
    "gasparam-scan": "the fixed-stipend shape is pinned by the gas-scan case",
    "l2-scan": "the sequencer-uptime guard is pinned by the oracle-guard-scan case",
    "precompile-crypto-scan": "no case yet mutates the ecrecover zero-address guard",
    "signature-scan": "SignatureEscrow's ECDSA guards have no mutation case yet",
    "slot-alias-scan": (
        "the clean corpus holds no proxy, no assembly sstore and no ERC-7201 "
        "namespace, so every shape this pass reads is absent rather than guarded"),
    "stuck-value-scan": "sink-with-no-drain is pinned by the ethvalue-scan case",
}

# Escape hatch (kept empty on purpose): (contract-index, detector-shape) pairs
# that are a legitimate low-confidence lead which genuinely cannot be removed
# without weakening a pass or writing unnatural Solidity. Prefer zero -- fix the
# contract or tighten the pass first. Every entry must carry a comment saying
# why it is unavoidable.
ALLOWLIST: frozenset[tuple[int, str]] = frozenset()


def _findings(idx: int) -> list[tuple[str, str, int, str]]:
    """(tool, detector, line, description) for every finding on clean contract idx."""
    out: list[tuple[str, str, int, str]] = []
    for tool, findings in run_findings([(f"Clean{idx}.sol", CLEAN[idx])]):
        for f in findings:
            if (idx, f.detector) in ALLOWLIST:
                continue
            out.append((tool, f.detector, f.line, f.description))
    return out


def test_corpus_has_enough_clean_contracts() -> None:
    assert len(CLEAN) >= 4, f"need at least 4 clean EVM contracts, have {len(CLEAN)}"


def test_clean_contracts_are_substantive() -> None:
    """Guard against a vacuous corpus: a benchmark over empty/trivial strings is
    green for the wrong reason. Every clean contract must be a real, non-trivial
    Solidity contract (a declaration block with several functions, not a stub)."""
    trivial: list[str] = []
    for idx, src in enumerate(CLEAN):
        body = src.strip()
        if len(body) < 400 or body.count("function ") < 3 or "contract " not in body:
            trivial.append(f"CLEAN[{idx}] ({len(body)} chars)")
    assert not trivial, f"trivial/empty clean contracts (fill them): {trivial}"


@pytest.mark.parametrize("idx", range(len(CLEAN)), ids=[f"clean[{i}]" for i in range(len(CLEAN))])
def test_clean_contract_trips_nothing(idx: int) -> None:
    fired = _findings(idx)
    assert not fired, (
        f"false positive(s) on EVM clean contract #{idx}: "
        + ", ".join(f"{det} ({tool} L{line})" for tool, det, line, _desc in fired)
    )


def test_positive_control_still_fires() -> None:
    """A companion unsafe contract must still trip several passes -- proof the
    full pass set actually runs and the clean-corpus zero is a real result, not a
    silent no-op."""
    unsafe = """
pragma solidity ^0.7.0;
contract Bad {
    address public owner;
    function setOwner(address o) external { owner = o; }
    function draw() external view returns (uint256) {
        return uint256(block.prevrandao) % 10;
    }
    function pay(address payable to) external { to.transfer(1 ether); }
    function auth() external view { require(tx.origin == msg.sender); }
}
"""
    detectors = {
        f.detector for _tool, findings in run_findings(
            [("Bad.sol", unsafe)], include_demoted=True) for f in findings
    }
    # one representative from several independent passes
    for expected in (
        "floating-pragma",          # pragma-scan
        "outdated-pragma",          # pragma-scan
        "weak-randomness",          # randomness-scan
        "fixed-gas-stipend",        # gas-scan
        "unprotected-setter",       # access-scan
        "missing-zero-address-check",  # validation-scan
        "tx-origin-auth",           # access-scan
    ):
        assert expected in detectors, f"positive control lost {expected}: {sorted(detectors)}"


def test_precision_summary(capsys: pytest.CaptureFixture[str]) -> None:
    """Print a per-pass table (findings across the whole clean corpus) so a
    regression is easy to localize, and assert the grand total is zero."""
    tools = registered_tools()
    per_pass: dict[str, int] = dict.fromkeys(tools, 0)
    grand_total = 0
    for idx in range(len(CLEAN)):
        for tool, findings in run_findings([(f"Clean{idx}.sol", CLEAN[idx])]):
            live = [f for f in findings if (idx, f.detector) not in ALLOWLIST]
            per_pass[tool] += len(live)
            grand_total += len(live)

    lines = [
        f"evm-precision summary ({len(tools)} scan-all passes over "
        f"{len(CLEAN)} clean contracts):"
    ]
    for tool in tools:
        lines.append(f"  {tool:<22} findings={per_pass[tool]}")
    lines.append(f"  {'TOTAL':<22} findings={grand_total}")
    print("\n".join(lines))

    assert grand_total == 0


def test_corpus_exercises_required_passes(capsys: pytest.CaptureFixture[str]) -> None:
    """The zero-findings floor proves precision; this proves *coverage*.

    A pass is "exercised" when the recall table has a case for it that fires on
    its mutated-unsafe variant (so the corpus genuinely traverses that pass's
    safe path). Assert the exercised set covers every REQUIRED high-value pass,
    print any gap so it is visible, and pin the intentionally-unexercised lexical
    passes so the exception stays explicit."""
    exercised = exercised_shapes()

    missing = sorted(REQUIRED - exercised)
    extra = sorted(exercised - REQUIRED)
    lines = [
        f"evm-coverage: {len(exercised)}/{len(REQUIRED)} REQUIRED passes exercised "
        f"by {len(CASES)} recall cases",
    ]
    if missing:
        lines.append(f"  MISSING (required, not exercised): {missing}")
    if extra:
        lines.append(f"  bonus (exercised beyond required): {extra}")
    print("\n".join(lines))

    assert not missing, (
        f"REQUIRED passes with no firing recall case (gap in the clean corpus): "
        f"{missing}"
    )

    # The lexical passes must stay out of the exercised set: they are covered by
    # their own detector-benchmark seeds, not this cross-pass corpus.
    tools = set(registered_tools())
    assert UNEXERCISED <= tools, (
        f"UNEXERCISED names must be real scan_all tools: {sorted(UNEXERCISED - tools)}"
    )
    leaked = sorted(UNEXERCISED & exercised)
    assert not leaked, f"lexical passes unexpectedly exercised: {leaked}"

    # UNCOVERED is a backlog, not a permanent exception: once the recall table
    # gains a firing case for one of its entries the pass is genuinely exercised
    # and must be promoted, so the bookkeeping cannot drift behind it (#2585).
    promotable = sorted(set(UNCOVERED) & exercised)
    assert not promotable, (
        f"UNCOVERED passes are now exercised by the recall table -- move them "
        f"to REQUIRED: {promotable}"
    )


def test_required_passes_are_real_tools() -> None:
    """Every REQUIRED entry is a real scan_all tool, except the "reentrancy"
    shape (raised by nft-scan). Guards against a typo silently weakening the
    coverage floor."""
    tools = set(registered_tools())
    unknown = sorted(REQUIRED - tools - {"reentrancy"})
    assert not unknown, f"REQUIRED references non-existent passes: {unknown}"
    # Every REQUIRED pass is backed by at least one recall case shape.
    case_shapes = {c.shape for c in CASES}
    assert REQUIRED <= case_shapes, (
        f"REQUIRED passes with no recall case at all: {sorted(REQUIRED - case_shapes)}"
    )


def test_every_registered_pass_is_classified() -> None:
    # The coverage bookkeeping used to account for only 33 of the 60 registered
    # scan_all passes, and nothing asserted the buckets covered the pass set --
    # so 26 detectors sat outside BOTH the precision-coverage and the recall
    # guard, and a new _PASSES row could join the pipeline silently uncovered.
    # Every registered pass must now be classified, so an unexercised detector
    # is a recorded decision rather than an oversight. (#2585)
    tools = set(registered_tools()) | {"reentrancy"}
    classified = REQUIRED | UNEXERCISED | set(UNCOVERED)
    unclassified = sorted(tools - classified)
    assert not unclassified, (
        f"scan_all passes outside the coverage bookkeeping -- classify each as "
        f"REQUIRED (with a recall case), UNEXERCISED, or UNCOVERED (with a "
        f"written reason): {unclassified}"
    )
    stale = sorted(classified - tools)
    assert not stale, (
        f"coverage bookkeeping names passes scan_all no longer registers: {stale}"
    )


def test_coverage_buckets_are_disjoint_and_reasoned() -> None:
    # The three-way partition only means anything if a pass cannot be in two
    # buckets at once (REQUIRED wins by accident of set-union order otherwise,
    # hiding an entry that was meant to be promoted) and if every UNCOVERED
    # entry actually carries the written reason the bucket promises. (#2585)
    uncovered = set(UNCOVERED)
    for left, right, names in (
        (REQUIRED, UNEXERCISED, "REQUIRED/UNEXERCISED"),
        (REQUIRED, uncovered, "REQUIRED/UNCOVERED"),
        (UNEXERCISED, uncovered, "UNEXERCISED/UNCOVERED"),
    ):
        overlap = sorted(left & right)
        assert not overlap, f"{names} overlap (a pass has two classifications): {overlap}"

    unreasoned = sorted(name for name, why in UNCOVERED.items() if not why.strip())
    assert not unreasoned, f"UNCOVERED entries with no written reason: {unreasoned}"
