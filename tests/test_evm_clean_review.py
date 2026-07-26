"""Mainstream-idiom coverage guard for the EVM clean corpus (#2587).

``tests/test_evm_precision.py`` asserts the ``scan_all`` pass set finds ZERO
issues on ``tests/evm_clean.py`` (``CLEAN``) -- a zero-false-positive floor. But a
floor only holds over the shapes the corpus actually *contains*: a detector that
fires on canonical OpenZeppelin AccessControl, a UUPS proxy, a Merkle
distributor, an ERC-2612 permit, an ERC-2771 forwarder, an EIP-1153 transient
lock or an ``unchecked`` block kept the precision benchmark green simply because
none of those shapes existed in the 22-contract corpus. That is exactly how the
known signature / encoding / transient / randomness / rounding false alarms
shipped: the benchmark never traversed the code that raises them.

This module pins the *coverage* half of the contract, in two directions:

* :data:`IDIOMS` -- every mainstream Solidity surface the corpus must carry, each
  probed against comment-stripped code (a token parked in a NatSpec block is not
  a traversed shape), plus the assertion that each carrier trips nothing; and
* :data:`GUARDS` -- one curated mutation per newly-carried surface, in the style
  of ``tests/test_evm_corpus_recall.py``: removing the guard must re-arm its
  pass, proving the corpus traverses that pass's risky-but-guarded path rather
  than merely avoiding it.

An idiom that falls back out of the corpus therefore fails loudly here instead of
silently narrowing the zero-false-positive floor.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import pytest

from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.phases.p3_automated_triage.scan_all import run_findings
from tests.evm_clean import CLEAN


@dataclass(frozen=True)
class Idiom:
    """One mainstream Solidity surface the clean corpus must carry.

    ``pattern`` is matched against each contract with comments and string
    literals blanked, so only live code counts -- except for ``natspec``, whose
    whole point is to live in a comment.
    """

    name: str
    pattern: str
    natspec: bool = False


# The surfaces #2587 found ABSENT from the corpus (its evidence probe), each now
# carried by a fully-defensive contract. Ordered as the issue lists them.
IDIOMS: list[Idiom] = [
    Idiom("access-control", r"hasRole|_grantRole|onlyRole|DEFAULT_ADMIN_ROLE"),
    Idiom("uups-erc1967", r"UUPS|_authorizeUpgrade"),
    Idiom("merkle-distributor", r"MerkleProof|merkleRoot"),
    Idiom("flash-loan", r"flashLoan|onFlashLoan|IERC3156"),
    Idiom("l2-messenger", r"CrossDomainMessenger|xDomainMessageSender|AddressAliasHelper"),
    Idiom("erc2612-permit", r"function permit\s*\("),
    Idiom("permit-nonce", r"_useNonce"),
    Idiom("erc3009", r"WithAuthorization"),
    Idiom("erc2771-forwarder", r"trustedForwarder|_msgSender|_msgData"),
    Idiom("xerc20", r"XERC20|mintingMaxLimit|burningCurrentLimit"),
    Idiom("safe-module", r"execTransactionFromModule|isModuleEnabled"),
    Idiom("zk-verifier", r"verifyProof|Groth16"),
    Idiom("crypto-precompile", r"staticcall\s*\("),
    Idiom("create2-clones", r"Clones|cloneDeterministic"),
    Idiom("transient-storage", r"\btstore\s*\(|\btload\s*\("),
    Idiom("eip1271", r"SignatureChecker|isValidSignatureNow"),
    Idiom("erc20-implementation", r"function transfer\s*\(\s*address"),
    Idiom("unchecked-block", r"unchecked\s*\{"),
    Idiom("custom-error", r"(?m)^\s*error\s+\w+\s*\("),
    Idiom("try-catch", r"(?m)^\s*try\s+\w|\}\s*catch\b"),
    Idiom("library-declaration", r"(?m)^library\s+\w"),
    Idiom("abstract-contract", r"(?m)^abstract\s+contract\s+\w"),
    Idiom("natspec", r"@notice|@dev|@param", natspec=True),
]

_IDIOM_IDS = [i.name for i in IDIOMS]


@dataclass(frozen=True)
class GuardCase:
    """One curated mutation on a newly-carried surface: the corpus must be quiet
    on the original and the named ``(tool, detector)`` must fire once ``find`` is
    replaced by the unguarded ``replace``."""

    name: str
    find: str
    replace: str
    tool: str
    detector: str


# One mutation per newly-carried surface, proving the guard the clean contract
# leans on is load-bearing (same contract as tests/test_evm_corpus_recall.py).
GUARDS: list[GuardCase] = [
    # AccessControl: the fee setter is onlyRole; drop the modifier and a
    # privileged setter is reachable by anyone.
    GuardCase(
        "access-control",
        "function setFeeBps(uint256 feeBps_) external onlyRole(PARAM_SETTER_ROLE) {",
        "function setFeeBps(uint256 feeBps_) external {",
        "access-scan", "unprotected-setter"),
    # UUPS: the upgrade-authorisation hook is owner-gated; remove the gate and
    # anyone can point the proxy at their own implementation.
    GuardCase(
        "uups-erc1967",
        "function _authorizeUpgrade(address newImplementation_) internal override onlyOwner {",
        "function _authorizeUpgrade(address newImplementation_) internal override {",
        "proxy-scan", "unprotected-upgrade-authorization"),
    # EIP-1153: the transient lock is cleared in the modifier's tail; drop the
    # clear and the slot leaks into the next call of the same transaction.
    GuardCase(
        "transient-storage",
        """        // Clear the transient lock before returning: a slot left set would make
        // the next call in the same transaction look reentrant.
        assembly ("memory-safe") {
            tstore(slot, 0)
        }""",
        "",
        "transient-scan", "transient-lock-not-cleared"),
    # Safe module: the spend entry point is gated on the Safe or one of its
    # registered delegates; remove the gate and the module is a universal key.
    GuardCase(
        "safe-module",
        "        onlySafeOrDelegate(safe_)\n",
        "",
        "safe-module-scan", "safe-module-unguarded"),
    # xERC20: minting spends the caller bridge's rate limit; remove the spend and
    # a compromised bridge mints without bound.
    GuardCase(
        "xerc20",
        "        _spendLimit(_mintingLimits[msg.sender], amount_);\n",
        "",
        "xerc20-scan", "xerc20-mint-no-rate-limit"),
    # EIP-2612: the permit digest consumes a per-owner nonce; drop it and the
    # same signature is replayable forever.
    GuardCase(
        "erc2612-permit",
        "abi.encode(PERMIT_TYPEHASH, owner_, spender_, value_, _useNonce(owner_), deadline_)",
        "abi.encode(PERMIT_TYPEHASH, owner_, spender_, value_, deadline_)",
        "signature-scan", "missing-nonce"),
    # bn254 precompile: the pairing result is trusted only when the staticcall
    # succeeded; drop the flag and an empty-input failure reads as a valid proof.
    GuardCase(
        "crypto-precompile",
        "return success && out[0] == 1;",
        "return out[0] == 1;",
        "precompile-crypto-scan", "bn254-unchecked-precompile-success"),
    # ERC-3156: the borrower's callback authenticates the lender; remove the
    # check and anyone can push a forged loan through it.
    GuardCase(
        "flash-loan",
        '        require(msg.sender == address(lender), "untrusted lender");\n',
        "",
        "callback-auth-scan", "unauthenticated-callback"),
    # ERC-3156 fee: the fee rounds up (the protocol's favour); round it down and
    # a dust loan is taken for free.
    GuardCase(
        "flash-fee-rounding",
        "return Math.mulDiv(amount_, FEE_BPS, 10000, Math.Rounding.Ceil);",
        "return amount_ * FEE_BPS / 10000;",
        "rounding-scan", "rounding-direction"),
]

_GUARD_IDS = [g.name for g in GUARDS]


def _carriers(idiom: Idiom) -> list[int]:
    """Indices of the clean contracts whose *live code* carries ``idiom``."""
    rx = re.compile(idiom.pattern)
    return [
        idx for idx, src in enumerate(CLEAN)
        if rx.search(src if idiom.natspec else strip_noncode(src))
    ]


def _fired(src: str) -> set[tuple[str, str]]:
    """The ``(tool, detector)`` pairs the whole pass set raises on one source."""
    return {
        (tool, f.detector)
        for tool, findings in run_findings([("Case.sol", src)])
        for f in findings
    }


@pytest.mark.parametrize("idiom", IDIOMS, ids=_IDIOM_IDS)
def test_corpus_carries_every_mainstream_idiom(idiom: Idiom) -> None:
    # The clean corpus skipped most mainstream Solidity shapes, so whole detector
    # families were never traversed and their false positives could not be caught
    # by test_evm_precision -- a green zero-findings floor over code that never
    # exercised the pass. Each idiom must be present in live code (not merely in
    # a comment), or the floor silently narrows again. (#2587)
    assert _carriers(idiom), (
        f"no clean contract carries the {idiom.name} idiom ({idiom.pattern!r}); "
        f"the detector family it traverses is untested by test_evm_precision"
    )


@pytest.mark.parametrize("idiom", IDIOMS, ids=_IDIOM_IDS)
def test_idiom_carriers_trip_nothing(idiom: Idiom) -> None:
    # Carrying the shape is only half the contract: the contract that carries it
    # must still be a zero-findings clean contract, otherwise the idiom would
    # have to be dropped again and the coverage gap would reopen. (#2587)
    fired: list[str] = []
    for idx in _carriers(idiom):
        for tool, detector in sorted(_fired(CLEAN[idx])):
            fired.append(f"CLEAN[{idx}] {detector} ({tool})")
    assert not fired, f"false positive(s) on the {idiom.name} carrier(s): {fired}"


@pytest.mark.parametrize("case", GUARDS, ids=_GUARD_IDS)
def test_new_guards_are_load_bearing(case: GuardCase) -> None:
    # A shape added to the corpus proves nothing if the pass would stay quiet on
    # it either way. Removing the guard must re-arm the pass, so the added
    # contract genuinely traverses that pass's risky-but-guarded path. (#2587)
    matches = [src for src in CLEAN if case.find in src]
    assert matches, (
        f"[{case.name}] stale mutation anchor: no clean contract contains "
        f"{case.find!r}"
    )
    original = matches[0]
    target = (case.tool, case.detector)

    assert target not in _fired(original), (
        f"[{case.name}] {case.tool}/{case.detector} already fires on the clean "
        f"contract; the mutation cannot prove the guard is load-bearing"
    )

    mutated = original.replace(case.find, case.replace, 1)
    assert mutated != original, (
        f"[{case.name}] replacing {case.find!r} did not change the contract"
    )
    assert target in _fired(mutated), (
        f"[{case.name}] {case.tool}/{case.detector} did NOT fire after removing "
        f"the guard {case.find!r}; the corpus does not actually traverse that pass"
    )
