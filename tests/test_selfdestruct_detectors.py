"""Golden fixtures for the EIP-6780 SELFDESTRUCT-semantics detector.

After Dencun, SELFDESTRUCT only clears code/storage in the creation transaction;
elsewhere it merely forwards the balance. These fixtures pin the three tiers the
pass emits and the two cases it must stay quiet on (constructor-time
self-destruction, which is still delete-safe, and a selfdestruct that appears
only inside a comment or string literal).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.selfdestruct_scan import (
    find_selfdestruct_issues,
)

# A kill switch: the enclosing function name signals a teardown that relies on
# the contract being removed / disabled — the assumption EIP-6780 breaks.
KILL_SWITCH = """
contract C {
    address owner;
    function kill() external { require(msg.sender == owner); selfdestruct(payable(owner)); }
}
"""

# A CREATE2 factory whose neutrally-named method self-destructs: the
# destroy-then-redeploy-different-code pattern no longer works.
CREATE2_REDEPLOY = """
contract Factory {
    function deploy(bytes32 salt) external { new Child{salt: salt}(); }
    function recycle() external { selfdestruct(payable(msg.sender)); }
}
"""

# A plain, neutrally-named selfdestruct: still forwards the balance but no longer
# removes the contract -> deprecated.
PLAIN_SELFDESTRUCT = """
contract C {
    function sweep(address payable to) external { selfdestruct(to); }
}
"""

# The legacy `suicide` alias must be caught too.
LEGACY_SUICIDE = """
contract C {
    function destroyIt(address payable to) external { suicide(to); }
}
"""

# Constructor-time self-destruction runs in the creation transaction, so it keeps
# the pre-EIP-6780 delete semantics and must NOT be flagged.
CONSTRUCTOR_ONLY = """
contract C {
    constructor(address payable refund) { selfdestruct(refund); }
}
"""

# A selfdestruct that appears only inside a comment / string is not live code.
COMMENT_AND_STRING_ONLY = """
contract C {
    // emergency path used to selfdestruct(payable(owner));
    string constant NOTE = "call selfdestruct(x) to exit";
    function ok() external pure {}
}
"""

# An interface declaration (no function body) must not crash the body matcher.
INTERFACE_NO_BODY = """
interface IThing {
    function kill() external;
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_selfdestruct_issues([("C.sol", src)])}


def test_kill_switch_is_removal_reliance():
    assert _shapes(KILL_SWITCH) == {"selfdestruct-removal-reliance"}


def test_create2_factory_is_redeploy_reliance():
    assert "selfdestruct-redeploy-reliance" in _shapes(CREATE2_REDEPLOY)


def test_plain_selfdestruct_is_deprecated():
    assert _shapes(PLAIN_SELFDESTRUCT) == {"deprecated-selfdestruct"}


def test_legacy_suicide_flagged():
    # `destroyIt` name is a teardown -> removal-reliance, and `suicide` matches.
    assert _shapes(LEGACY_SUICIDE) == {"selfdestruct-removal-reliance"}


def test_constructor_selfdestruct_is_safe():
    # EIP-6780 keeps constructor-time deletion working -> no finding.
    assert _shapes(CONSTRUCTOR_ONLY) == set()


def test_comment_and_string_quiet():
    assert _shapes(COMMENT_AND_STRING_ONLY) == set()


def test_interface_without_body_quiet():
    assert _shapes(INTERFACE_NO_BODY) == set()


def test_line_points_at_the_call():
    issues = find_selfdestruct_issues([("C.sol", KILL_SWITCH)])
    assert len(issues) == 1
    # `selfdestruct(...)` sits on line 4 of KILL_SWITCH.
    assert issues[0].line == 4


def test_redeploy_only_when_name_is_neutral():
    # If the self-destructing function is itself named as a teardown, the more
    # specific removal-reliance shape wins over redeploy-reliance.
    named_teardown_in_factory = """
contract Factory {
    function deploy(bytes32 salt) external { new Child{salt: salt}(); }
    function destroy() external { selfdestruct(payable(msg.sender)); }
}
"""
    assert _shapes(named_teardown_in_factory) == {"selfdestruct-removal-reliance"}
