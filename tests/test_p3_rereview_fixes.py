"""Regression tests for the Phase-3 re-review fixes (batch 2).

Each test pins a defect that the adversarial re-review confirmed a Phase-3 fix
had INTRODUCED or left incomplete, and that was then repaired in the main thread.
They fail on the pre-repair code and pass after, while the original Phase-3 fix
each one sits on is kept working (asserted alongside where relevant).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.fp_classification import (
    classify_context_fp,
    classify_static_fp,
)
from audit_core.phases.p3_automated_triage.nft_scan import find_nft_issues
from audit_core.phases.p3_automated_triage.rounding_scan import (
    find_precision_shapes,
)
from audit_core.phases.p3_automated_triage.signature_replay import (
    find_signature_issues,
)
from audit_core.phases.p3_automated_triage.token_assumptions import (
    find_token_issues,
)
from audit_core.phases.p3_automated_triage.token_standard_scan import (
    _has_modifier_gate,
)
from audit_core.phases.p3_automated_triage.transient_scan import (
    find_transient_issues,
)
from audit_core.phases.p3_automated_triage.validation_scan import (
    find_validation_issues,
)
from audit_core.phases.p3_automated_triage.vrf_scan import (
    _tracks_single_request,
    find_vrf_issues,
)
from audit_core.phases.p3_automated_triage.vyper_scan import _uses_nonreentrant


def _shapes(fn, src):
    return {i.shape for i in fn([("T.sol", src)])}


# ── nft_scan: HIGH safe-mint FP + length-guard FN ───────────────────────────

def test_nft_safemint_inline_counter_not_reentrancy():
    # The `nextId++` is evaluated BEFORE _safeMint runs its hook, so it is not a
    # write-after-hook — must not flag erc721-safemint-reentrancy.
    src = "contract N is ERC721 { function mint(address to) external { _safeMint(to, nextId++); } }"
    assert "erc721-safemint-reentrancy" not in _shapes(find_nft_issues, src)


def test_nft_real_post_hook_write_still_flagged():
    src = "contract N is ERC721 { function mint(address to) external { _safeMint(to, 1); bal[to]++; } }"
    assert "erc721-safemint-reentrancy" in _shapes(find_nft_issues, src)


def test_nft_length_neq_zero_is_not_a_length_guard():
    # `ids.length != 0` is an emptiness guard, not a paired length check, so a
    # batch fn that only has it must still flag the missing length check.
    src = ("contract N is ERC1155 { function batchBurn(address from, uint256[] ids,"
           " uint256[] amounts) external { require(ids.length != 0); for (uint256 i;"
           " i < ids.length; i++) { _burn(from, ids[i], amounts[i]); } } }")
    assert "erc1155-length-mismatch" in _shapes(find_nft_issues, src)


# ── signature_replay: validated-helper nonce/deadline delegation ────────────

def test_sig_validated_helper_missing_nonce_when_absent_filewide():
    # An internal recover-helper delegates nonce/deadline to its caller — but when
    # NO nonce exists anywhere in the file, missing-nonce must still fire.
    src = ("contract C { function _recover(bytes32 h, uint8 v, bytes32 r, bytes32 s)"
           " internal returns (address) { return ecrecover(h,v,r,s); }"
           " function verify(bytes32 h,uint8 v,bytes32 r,bytes32 s) external {"
           " require(_recover(h,v,r,s)==owner); } }")
    shapes = _shapes(find_signature_issues, src)
    assert "missing-nonce" in shapes


def test_sig_validated_helper_no_false_nonce_when_caller_has_it():
    # If the caller DOES consume a nonce, the helper must not be flagged for it.
    src = ("contract C { mapping(address=>uint256) public nonces;"
           " function _recover(bytes32 h, uint8 v, bytes32 r, bytes32 s)"
           " internal returns (address) { return ecrecover(h,v,r,s); }"
           " function verify(address a,uint8 v,bytes32 r,bytes32 s) external {"
           " bytes32 h = keccak256(abi.encode(a, nonces[a]++));"
           " require(_recover(h,v,r,s)==a); } }")
    assert "missing-nonce" not in _shapes(find_signature_issues, src)


# ── rounding_scan: exponent divisor + cross-statement div→sub ───────────────

def test_rounding_div_by_pow_then_mul_flagged():
    src = "contract C { function f(uint a, uint p) external pure returns (uint) { return a / 10 ** 18 * p; } }"
    assert "div-before-mul" in {i.shape for i in find_precision_shapes(src)}


def test_rounding_bare_pow_scale_idiom_quiet():
    src = "contract C { function f(uint a) external pure returns (uint) { return a / 10 ** 18; } }"
    assert "div-before-mul" not in {i.shape for i in find_precision_shapes(src)}


def test_rounding_cross_statement_div_then_sub_flagged():
    src = "contract C { function f() external { unchecked { uint q = a / b; z = q - 1; } } }"
    assert "unchecked-sub-after-div" in {i.shape for i in find_precision_shapes(src)}


def test_rounding_unrelated_div_and_sub_quiet():
    src = "contract C { function f() external { unchecked { uint x = a / b; uint y = c - d; } } }"
    assert "unchecked-sub-after-div" not in {i.shape for i in find_precision_shapes(src)}


# ── token_standard_scan: non-access modifiers are not gates ─────────────────

def test_token_std_access_modifier_gates():
    assert _has_modifier_gate("function setUser(uint x) public onlyOwner")


def test_token_std_nonreentrant_only_is_not_a_gate():
    assert not _has_modifier_gate("function setUser(uint x) public nonReentrant")
    assert not _has_modifier_gate("function init() public initializer")


# ── vyper_scan: @nonreentrant must be a decorator, not a mention ────────────

def test_vyper_nonreentrant_decorator_counts():
    assert _uses_nonreentrant("@nonreentrant(\"lock\")\ndef withdraw():\n    pass\n")


def test_vyper_nonreentrant_in_comment_does_not_count():
    assert not _uses_nonreentrant("def withdraw():\n    # protect with @nonreentrant later\n    pass\n")


# ── token_assumptions: comparison ops are not a return-consumed signal ──────

def test_token_assumptions_guard_comparison_not_consumed():
    # A discarded transfer return preceded by an `if (x >= 0)` guard must still
    # be flagged — the `>=` is a comparison, not a `=` that consumes the return
    # (pre-fix the `>=` matched the assignment alternative and silenced it).
    src = ("contract C { function f(uint256 x) external { if (x >= 0) {}"
           " token.transfer(msg.sender, x); } }")
    assert "unchecked-transfer" in _shapes(find_token_issues, src)


# ── validation_scan: base-ctor / auth modifiers don't suppress zero-check ───

def test_validation_authorization_modifier_does_not_suppress():
    # `onlyOwner` mentions no guard on `feed`, so a missing zero-check must fire.
    src = ("contract C { address feed; function setFeed(address feed_) external"
           " onlyOwner { feed = feed_; } }")
    # feed_ is stored with no zero-check and the modifier does not guard it.
    assert "missing-zero-address-check" in _shapes(find_validation_issues, src)


# ── vrf_scan: request-valued mapping disqualifies single-outstanding ────────

def test_vrf_local_decl_store_is_not_single_outstanding():
    # `uint256 id = requestRandomWords(...)` is a LOCAL declaration, not durable
    # state, so it must not qualify the consumer as single-outstanding.
    assert not _tracks_single_request(
        "{ uint256 id = requestRandomWords(x); }")


def test_vrf_state_store_without_keyed_map_is_single_outstanding():
    assert _tracks_single_request(
        "contract C { uint256 s_req;"
        " function f() external { s_req = requestRandomWords(x); } }")


def test_vrf_request_valued_mapping_disqualifies_single_outstanding():
    # A `=> uint256` request map tracks multiple outstanding requests, so the
    # single-outstanding shortcut must not apply even with a scalar store.
    assert not _tracks_single_request(
        "contract C { uint256 s_req; mapping(address => uint256) reqOf;"
        " function f() external { s_req = requestRandomWords(x); } }")


def test_vrf_request_valued_mapping_requires_rebind():
    src = ("contract C is VRFConsumerBaseV2 { mapping(address => uint256) public reqOf;"
           " function req() external { reqOf[msg.sender] = COORDINATOR.requestRandomWords(k,s,c,g,n); }"
           " function fulfillRandomWords(uint256 requestId, uint256[] memory words) internal override"
           " { winner = words[0]; } }")
    assert "unchecked-vrf-request-id" in _shapes(find_vrf_issues, src)


# ── transient_scan: a clear in a different contract must not suppress ────────

def test_transient_clear_in_other_contract_does_not_suppress():
    src = ("contract Leaky { function lock() external { assembly { tstore(0, 1) } } }"
           " contract Other { function clear() external { assembly { tstore(0, 0) } } }")
    # Leaky never clears its own lock; Other's clear is a different contract and
    # must not suppress the leak in Leaky.
    shapes = _shapes(find_transient_issues, src)
    assert shapes  # a not-cleared-on-exit finding survives


# ── fp_classification: word-boundary + negated-guard ────────────────────────

def test_fp_review_substring_does_not_dismiss_reentrancy():
    # "review" contains "view" but must NOT trigger the reentrancy-on-view FP rule.
    reason = classify_static_fp(
        "reentrancy-eth", "src/Vault.sol",
        "flagged for further manual review by the auditor")
    assert reason is None


def test_fp_view_word_still_dismisses_real_view_reentrancy():
    reason = classify_static_fp(
        "reentrancy", "src/Getter.sol",
        "reentrancy on a view function, no state mutation")
    assert reason is not None


def test_fp_negated_ownable_is_not_guard_evidence():
    # "missing onlyOwner" describes the bug, not a guard, so it must not be read
    # as Ownable-guarded positive evidence.
    reason = classify_context_fp(
        "unprotected-setter", "src/A.sol",
        "setter is missing onlyOwner, unprotected", {"model": "ownable"})
    assert reason is None or "Ownable guard" not in (reason or "")
