"""Regression fixtures for the EIP-6780 SELFDESTRUCT-semantics detector.

Companion to ``test_selfdestruct_detectors.py``: these pin body kinds the header
matcher used to be blind to, and the constructor / interface cases that must stay
quiet now that it sees more.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.selfdestruct_scan import (
    find_selfdestruct_issues,
)

RECEIVE_SELFDESTRUCT = """
contract C {
    address payable owner;
    receive() external payable { selfdestruct(owner); }
}
"""

FALLBACK_SELFDESTRUCT = """
contract C {
    address payable owner;
    fallback() external payable { selfdestruct(owner); }
}
"""

MODIFIER_SELFDESTRUCT = """
contract C {
    address payable owner;
    modifier teardown() { _; selfdestruct(owner); }
    function step() external teardown {}
}
"""

# A modifier may be declared without a parameter list at all.
MODIFIER_NO_PARAMS = """
contract C {
    address payable owner;
    modifier killAfter { _; selfdestruct(owner); }
}
"""

# `receive` / `fallback` declared without a body (interface) — no live code.
INTERFACE_SPECIAL_FUNCS = """
interface I {
    receive() external payable;
    fallback() external payable;
}
"""

# A member call named `fallback` is not a body header; nothing here executes a
# selfdestruct outside the constructor.
MEMBER_CALL_NOT_A_HEADER = """
contract C {
    constructor(address payable refund) { selfdestruct(refund); }
    function poke(IThing t) external { t.fallback(); }
}
"""


def _issues(src: str):
    return find_selfdestruct_issues([("C.sol", src)])


def _shapes(src: str) -> set[str]:
    return {i.shape for i in _issues(src)}


def test_receive_selfdestruct_is_flagged():
    # A `selfdestruct` in `receive()` fell outside every function span and was
    # dropped as if it were constructor-time (EIP-6780-safe); it is not — the
    # receive body runs long after creation, so the removal never happens and the
    # auditor never saw the call at all. (#2752)
    assert _shapes(RECEIVE_SELFDESTRUCT) == {"deprecated-selfdestruct"}
    assert _issues(RECEIVE_SELFDESTRUCT)[0].line == 4


def test_fallback_selfdestruct_is_flagged():
    # Same silent drop for the `fallback()` special function, which likewise
    # carries no `function` keyword for the header matcher to key off. (#2752)
    assert _shapes(FALLBACK_SELFDESTRUCT) == {"deprecated-selfdestruct"}
    assert _issues(FALLBACK_SELFDESTRUCT)[0].line == 4


def test_modifier_selfdestruct_is_flagged():
    # A `selfdestruct` in a `modifier` body was dropped too, even though the
    # modifier runs on every call to every function that wears it. (#2752)
    assert _shapes(MODIFIER_SELFDESTRUCT) == {"selfdestruct-removal-reliance"}
    assert _issues(MODIFIER_SELFDESTRUCT)[0].line == 4


def test_parameterless_modifier_selfdestruct_is_flagged():
    # `modifier NAME { ... }` has no parameter list; the header matcher must not
    # require one or the body is skipped and the call goes unreported. (#2752)
    assert _shapes(MODIFIER_NO_PARAMS) == {"selfdestruct-removal-reliance"}


def test_modifier_rationale_names_the_modifier():
    # The removal-reliance rationale hard-coded "function <name>()"; a modifier
    # body must not be described to the client as a function. (#2752)
    assert _issues(MODIFIER_NO_PARAMS)[0].rationale.startswith(
        "modifier killAfter() uses SELFDESTRUCT")


def test_interface_special_funcs_quiet():
    # Bodyless `receive`/`fallback` declarations are not executable code and must
    # not open a span that swallows unrelated source. (#2752)
    assert _shapes(INTERFACE_SPECIAL_FUNCS) == set()


def test_member_call_is_not_a_body_header():
    # `t.fallback()` is a call, not a special-function header; treating it as one
    # would invent a body span and misattribute the constructor's (EIP-6780-safe)
    # selfdestruct to it. (#2752)
    assert _shapes(MEMBER_CALL_NOT_A_HEADER) == set()
