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
``detector-benchmark`` recall). See docs/pack-precision.md for the write-up.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.scan_all import (
    registered_tools,
    run_findings,
)
from tests.evm_clean import CLEAN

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
        f.detector for _tool, findings in run_findings([("Bad.sol", unsafe)]) for f in findings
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
