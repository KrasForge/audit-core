"""Golden fixtures for the ETH value-accounting detector (ethvalue_scan).

Two shapes: ``msgvalue-in-loop`` (a payable batch / multicall re-reads the same
``msg.value`` each iteration, crediting one deposit N times) and ``locked-ether``
(a contract that accepts ETH but exposes no way to send it back out).

These fixtures pin the fixes from issue #1912:

* the pass strips comments / string literals before matching, so a ``for`` /
  ``{`` / ``msg.value`` / ``.transfer(`` that lives only inside a comment or a
  string can neither fabricate a ``msgvalue-in-loop`` finding, desync the
  loop-body brace matcher, nor suppress a genuine ``locked-ether``; and
* the ETH-out set that keeps ``locked-ether`` quiet recognises the
  inline-assembly ``call`` opcode and the common library helpers
  (``SafeTransferLib.safeTransferETH``, OpenZeppelin ``Address.sendValue`` /
  ``functionCallWithValue``) — not just ``.transfer`` / ``.send`` /
  ``.call{value:…}`` / ``selfdestruct`` — while still ignoring value-less
  high-level ``.call`` and the value-less ``staticcall`` / ``delegatecall``
  opcodes.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.ethvalue_scan import (
    find_ethvalue_issues,
    fold_into_static_analysis,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_ethvalue_issues([("E.sol", src)])}


# ── msgvalue-in-loop ────────────────────────────────────────────────────────

# A genuine payable batch that re-reads msg.value each iteration. Has a real
# ETH-out (the withdraw) so only the loop shape fires.
MSGVALUE_IN_LOOP = """
contract Batch {
    mapping(address => uint256) credit;
    function deposit(address[] calldata tos) external payable {
        for (uint256 i; i < tos.length; i++) {
            credit[tos[i]] += msg.value;
        }
    }
    function withdraw(uint256 a) external { payable(msg.sender).transfer(a); }
}
"""

# msg.value read once, outside any loop -> must stay quiet.
MSGVALUE_ONCE = """
contract Vault {
    mapping(address => uint256) credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
    function withdraw(uint256 a) external { payable(msg.sender).transfer(a); }
}
"""

# The whole loop-with-msg.value lives inside a // comment: no live code, so
# stripping comments must keep the pass quiet (raw-text matching false-positives).
MSGVALUE_LOOP_IN_COMMENT = """
contract C {
    // for (uint256 i; i < n; i++) { total += msg.value; }
    function withdraw(uint256 a) external { payable(msg.sender).transfer(a); }
}
"""

# A string literal carries an unbalanced `{`. On raw text the loop-body brace
# matcher counts the string's `{`, so the loop span runs past its real `}` and
# swallows the msg.value that sits *after* the loop -> a false positive. Stripping
# the string blanks that brace and the span closes correctly.
STRING_BRACE_DESYNC = """
contract C {
    mapping(address => uint256) credit;
    event Log(string s);
    function deposit(uint256 n) external payable {
        for (uint256 i; i < n; i++) {
            emit Log("stray { open brace in a string");
            tally += 1;
        }
        credit[msg.sender] += msg.value;
        payable(msg.sender).transfer(0);
    }
}
"""


def test_msgvalue_in_loop_flagged():
    assert "msgvalue-in-loop" in _shapes(MSGVALUE_IN_LOOP)


def test_msgvalue_outside_loop_quiet():
    assert "msgvalue-in-loop" not in _shapes(MSGVALUE_ONCE)


def test_msgvalue_loop_in_comment_is_not_fabricated():
    # A for-loop + msg.value that exist only inside a comment must not fire.
    assert "msgvalue-in-loop" not in _shapes(MSGVALUE_LOOP_IN_COMMENT)


def test_string_brace_does_not_desync_loop_span():
    # The msg.value sits after the loop; a `{` in a string must not extend the
    # loop-body span to swallow it.
    assert "msgvalue-in-loop" not in _shapes(STRING_BRACE_DESYNC)


# ── locked-ether ────────────────────────────────────────────────────────────

# Accepts ETH, no way out -> locked.
LOCKED_ETHER = """
contract Sink {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
}
"""

# A real .call{value:} withdraw -> not locked.
WITHDRAWABLE = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
    function withdraw(uint256 a) external {
        credit[msg.sender] -= a;
        (bool ok, ) = msg.sender.call{value: a}("");
        require(ok);
    }
}
"""

# ETH leaves via the inline-assembly `call` opcode (value is the 3rd arg) — a
# real egress path the old `.transfer/.send/.call{value}/selfdestruct` set missed,
# so the contract was falsely reported as locking ether.
ASSEMBLY_CALL_EGRESS = """
contract Payer {
    receive() external payable {}
    function pay(address to, uint256 amount) external {
        assembly {
            let ok := call(gas(), to, amount, 0, 0, 0, 0)
        }
    }
}
"""

# ETH leaves via a SafeTransferLib helper.
SAFETRANSFERLIB_EGRESS = """
contract Payer {
    receive() external payable {}
    function pay(address to, uint256 amount) external {
        SafeTransferLib.safeTransferETH(to, amount);
    }
}
"""

# ETH leaves via OpenZeppelin Address.sendValue.
SENDVALUE_EGRESS = """
contract Payer {
    receive() external payable {}
    function pay(address payable to, uint256 amount) external {
        Address.sendValue(to, amount);
    }
}
"""

# The only `.transfer(` egress lives inside a comment: it is NOT a real egress,
# so on raw text it wrongly suppressed the locked-ether finding. Stripping the
# comment re-arms it.
COMMENTED_TRANSFER_ONLY = """
contract Sink {
    mapping(address => uint256) credit;
    receive() external payable {}
    // a withdraw path would payable(msg.sender).transfer(bal) but is missing
}
"""

# A real .transfer( egress -> not locked (must stay quiet after broadening).
REAL_TRANSFER = """
contract Vault {
    receive() external payable {}
    function withdraw(uint256 a) external { payable(msg.sender).transfer(a); }
}
"""

# The only call-like token is the value-less `staticcall` opcode, which forwards
# NO ether — the contract still locks ether and must be flagged (guards that the
# broadened ETH-out set did not start treating staticcall as an egress).
STATICCALL_NOT_EGRESS = """
contract Sink {
    receive() external payable {}
    function peek(address t) external view returns (bool ok) {
        assembly { ok := staticcall(gas(), t, 0, 0, 0, 0) }
    }
}
"""

# A value-less high-level `.call("")` sends no ether, so the contract still locks
# ether (guards that broadening did not fold value-less member calls into egress).
VALUELESS_HIGH_LEVEL_CALL = """
contract Sink {
    receive() external payable {}
    function ping(address t) external {
        (bool ok, ) = t.call("");
        require(ok);
    }
}
"""

# The inline-assembly `call` opcode is present but its value (3rd) argument is a
# literal 0, so NO ether leaves — the contract still locks ether. The ETH-out set
# must be value-aware: a value-agnostic bare `call(` match (commit 9eac137)
# wrongly treated this as an egress path and suppressed the finding.
ASSEMBLY_CALL_ZERO_VALUE_NOT_EGRESS = """
contract Sink {
    receive() external payable {}
    function ping(address t) external {
        assembly { let ok := call(gas(), t, 0, 0, 0, 0, 0) }
    }
}
"""

# A function literally *named* `call` is not an ETH egress path. Matching a bare
# `call(` token wrongly suppressed the locked-ether finding; the value-aware
# ETH-out set (which needs gas, addr, then a non-zero value arg — three
# comma-separated args) must not be fooled by a single-arg `call`-named function.
FUNCTION_NAMED_CALL_NOT_EGRESS = """
contract Sink {
    receive() external payable {}
    function call(uint256 x) external {}
}
"""


# An interface only *declares* payable entry points; it deploys no code and can
# hold no ether, so it can never lock any. The old `_PAYABLE_FN_RE` stopped at
# `payable` and so matched the bodiless `function … external payable;`, firing
# locked-ether on every interface in the tree.
INTERFACE_PAYABLE_DECLARATIONS = """
interface IVault {
    function deposit() external payable;
    function depositFor(address to) external payable returns (uint256);
}
"""

# Same shape for an abstract contract: an unimplemented payable function is a
# declaration, not an ETH-accepting definition.
ABSTRACT_PAYABLE_DECLARATION = """
abstract contract Base {
    function deposit() external payable virtual override;
}
"""

# The bodiless receive/fallback declarations of an abstract base are likewise not
# ETH-accepting definitions.
ABSTRACT_RECEIVE_FALLBACK_DECLARATIONS = """
abstract contract Base {
    receive() external payable virtual;
    fallback() external payable virtual;
}
"""

# A payable *definition* whose brace is separated from `payable` by modifiers,
# `virtual`/`override` and a `returns (...)` tail must still count as ETH-
# accepting — requiring the body must not lose the real positives.
PAYABLE_DEFINITION_WITH_TAIL = """
contract Sink {
    mapping(address => uint256) credit;
    function deposit(address to)
        external
        payable
        virtual
        override
        onlyWhitelisted
        returns (uint256 shares)
    {
        credit[to] += msg.value;
        return msg.value;
    }
}
"""

# An interface declaring a payable function next to the concrete contract that
# implements it: the definition still arms locked-ether, so requiring a body is
# not a blanket "file contains an interface -> stay quiet".
INTERFACE_PLUS_CONCRETE_SINK = """
interface IVault {
    function deposit() external payable;
}
contract Sink is IVault {
    mapping(address => uint256) credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
}
"""


def test_locked_ether_flagged():
    assert "locked-ether" in _shapes(LOCKED_ETHER)


def test_interface_payable_declaration_is_not_locked_ether():
    # `function deposit() external payable;` is a declaration, not an ETH-
    # accepting definition; reporting locked-ether on every interface in a repo
    # buries the real finding under one false alarm per interface file. (#2624)
    assert "locked-ether" not in _shapes(INTERFACE_PAYABLE_DECLARATIONS)


def test_abstract_payable_declaration_is_not_locked_ether():
    # An unimplemented payable function in an abstract contract accepts no ether
    # at runtime, so it must not arm the locked-ether check. (#2624)
    assert "locked-ether" not in _shapes(ABSTRACT_PAYABLE_DECLARATION)


def test_abstract_receive_fallback_declarations_are_not_locked_ether():
    # Bodiless `receive()`/`fallback()` declarations are the same false alarm as
    # the bodiless function declaration and must stay quiet too. (#2624)
    assert "locked-ether" not in _shapes(ABSTRACT_RECEIVE_FALLBACK_DECLARATIONS)


def test_payable_definition_with_modifier_tail_still_flagged():
    # Requiring the body's `{` must not drop a real positive: a payable
    # definition with modifiers / virtual / override / returns before its brace
    # still accepts ETH and still locks it. (#2624)
    assert "locked-ether" in _shapes(PAYABLE_DEFINITION_WITH_TAIL)


def test_interface_declaration_alongside_concrete_sink_still_flagged():
    # The fix keys on the missing body, not on the presence of an interface: a
    # concrete payable definition in the same file still fires. (#2624)
    assert "locked-ether" in _shapes(INTERFACE_PLUS_CONCRETE_SINK)


def test_withdrawable_quiet():
    assert "locked-ether" not in _shapes(WITHDRAWABLE)


def test_assembly_call_egress_not_locked():
    assert "locked-ether" not in _shapes(ASSEMBLY_CALL_EGRESS)


def test_safe_transfer_eth_helper_not_locked():
    assert "locked-ether" not in _shapes(SAFETRANSFERLIB_EGRESS)


def test_send_value_helper_not_locked():
    assert "locked-ether" not in _shapes(SENDVALUE_EGRESS)


def test_commented_transfer_does_not_suppress_locked_ether():
    # The .transfer( is only in a comment; the contract genuinely locks ether.
    assert "locked-ether" in _shapes(COMMENTED_TRANSFER_ONLY)


def test_real_transfer_egress_still_quiet():
    assert "locked-ether" not in _shapes(REAL_TRANSFER)


def test_staticcall_opcode_is_not_egress():
    # staticcall forwards no value, so ether is still locked.
    assert "locked-ether" in _shapes(STATICCALL_NOT_EGRESS)


def test_valueless_high_level_call_is_not_egress():
    # `t.call("")` sends no value, so ether is still locked.
    assert "locked-ether" in _shapes(VALUELESS_HIGH_LEVEL_CALL)


def test_zero_value_assembly_call_is_not_egress():
    # `call(gas(), t, 0, ...)` forwards a literal-0 value, so no ether leaves and
    # the contract still locks ether (guards the value-agnostic `call(` regression
    # from commit 9eac137 that suppressed the finding).
    assert "locked-ether" in _shapes(ASSEMBLY_CALL_ZERO_VALUE_NOT_EGRESS)


def test_function_named_call_is_not_egress():
    # A function *named* `call` is not an ETH egress; a bare `call(` token match
    # wrongly suppressed the finding.
    assert "locked-ether" in _shapes(FUNCTION_NAMED_CALL_NOT_EGRESS)


# ── static-analysis output ──────────────────────────────────────────────────


def test_finding_metadata_msgvalue():
    findings = [f for f in scan_findings([("t.sol", MSGVALUE_IN_LOOP)])
                if f.detector == "msgvalue-in-loop"]
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "high"
    assert f.confidence == "medium"
    assert f.description.startswith("[eth-accounting]")
    assert f.line > 0


def test_finding_metadata_locked_ether():
    findings = scan_findings([("t.sol", LOCKED_ETHER)])
    assert [f.detector for f in findings] == ["locked-ether"]
    f = findings[0]
    assert f.severity == "medium"
    assert f.confidence == "low"
    assert f.description.startswith("[eth-accounting]")


class TestFold:
    def test_fold_appends_a_run(self):
        findings = scan_findings([("t.sol", LOCKED_ETHER)])
        data = fold_into_static_analysis(None, findings)
        run = next(r for r in data["runs"] if r["tool"] == "ethvalue-scan")
        assert run["findings"] and run["findings"][0]["detector"] == "locked-ether"

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(
            None, scan_findings([("t.sol", LOCKED_ETHER)]))
        merged = fold_into_static_analysis(
            base, scan_findings([("u.sol", MSGVALUE_IN_LOOP)]))
        assert sum(1 for r in merged["runs"] if r["tool"] == "ethvalue-scan") == 2
