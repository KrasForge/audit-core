"""Tests for the shared def-use / taint layer (#548).

Covers the source model (parse_functions), intra-procedural taint,
inter-procedural taint across helper calls, return-value taint, every sink /
source kind, negative (no-path) cases, and a realistic two-hop Solidity snippet.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.taint import (
    Sink,
    TaintEngine,
    TaintSource,
    any_param,
    arithmetic_sink,
    call_arg_sink,
    call_return,
    env,
    external_call_sink,
    param,
    parse_functions,
    reaches,
    reaches_any,
    state_write_sink,
)

# ── source model ────────────────────────────────────────────────────────────

_CONTRACT = """
contract Vault {
    uint256 public total;
    mapping(address => uint256) public balance;

    function deposit(uint256 amount, address to) external returns (uint256 shares) {
        shares = amount;
        balance[to] += amount;
    }

    function _helper(uint256 x) internal view returns (uint256) {
        return x + 1;
    }
}
"""


def test_parse_functions_basic():
    fns = parse_functions(_CONTRACT, "Vault.sol")
    names = {f.name for f in fns}
    assert names == {"deposit", "_helper"}
    dep = next(f for f in fns if f.name == "deposit")
    assert dep.param_names == ("amount", "to")
    assert dep.return_names == ("shares",)
    assert dep.is_external is True
    assert dep.is_view is False
    assert dep.file == "Vault.sol"
    helper = next(f for f in fns if f.name == "_helper")
    assert helper.is_view is True
    assert helper.is_external is False
    assert helper.return_names == ()  # unnamed return


def test_parse_skips_interface_declarations():
    src = """
    interface IFoo { function bar(uint256 x) external returns (uint256); }
    contract C { function real() external {} }
    """
    fns = parse_functions(src, "C.sol")
    # `bar` has no body (`;`) so is skipped; `real` is kept.
    assert {f.name for f in fns} == {"real"}


def test_engine_introspection():
    eng = TaintEngine([("Vault.sol", _CONTRACT)])
    assert {f.name for f in eng.functions()} == {"deposit", "_helper"}
    assert eng.function("deposit").name == "deposit"
    assert eng.function("missing") is None
    assert eng.state_vars("Vault.sol") == {"total", "balance"}


# ── intra-procedural taint ──────────────────────────────────────────────────

_INTRA_EXT_CALL = """
contract A {
    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""


def test_intra_param_to_external_call():
    paths = reaches([("A.sol", _INTRA_EXT_CALL)], any_param(), external_call_sink())
    assert len(paths) == 1
    p = paths[0]
    assert p.functions == ["withdraw"]
    assert p.hops == 0
    assert "external call" in p.sink_detail


def test_intra_param_to_state_write():
    src = """
    contract S {
        uint256 public total;
        function set(uint256 amount) external { total = amount + 1; }
    }
    """
    paths = reaches([("S.sol", src)], param("amount"), state_write_sink())
    assert len(paths) == 1
    assert "total" in paths[0].sink_detail


def test_intra_arithmetic_sink():
    src = """
    contract M {
        function f(uint256 a) external { uint256 y = a * 3; }
    }
    """
    assert reaches_any([("M.sol", src)], param("a"), arithmetic_sink())


def test_taint_propagates_through_intermediate_assignment():
    src = """
    contract P {
        function withdraw(uint256 amount) external {
            uint256 net = amount;
            uint256 fee = net;
            (bool ok,) = msg.sender.call{value: fee}("");
        }
    }
    """
    # amount -> net -> fee -> external call, all within one function.
    assert reaches_any([("P.sol", src)], param("amount"), external_call_sink())


# ── inter-procedural taint ──────────────────────────────────────────────────

_INTER_TWO_HOP = """
contract B {
    function entry(uint256 amt) external {
        _mid(amt);
    }
    function _mid(uint256 x) internal {
        _sink(x);
    }
    function _sink(uint256 y) internal {
        (bool ok,) = msg.sender.call{value: y}("");
    }
}
"""


def test_inter_procedural_two_hops():
    paths = reaches([("B.sol", _INTER_TWO_HOP)], param("amt"), external_call_sink())
    assert len(paths) == 1
    p = paths[0]
    assert p.functions == ["entry", "_mid", "_sink"]
    assert p.hops == 2


def test_inter_procedural_arg_position_matters():
    # Only the *second* argument is tainted; the sink uses the first param.
    src = """
    contract Q {
        function entry(uint256 clean, uint256 dirty) external {
            _use(clean, dirty);
        }
        function _use(uint256 a, uint256 b) internal {
            (bool ok,) = msg.sender.call{value: a}("");
        }
    }
    """
    # `dirty` maps to `b`, but the sink consumes `a` (from `clean`) -> no path.
    assert reaches([("Q.sol", src)], param("dirty"), external_call_sink()) == []
    # `clean` maps to `a`, which reaches the sink.
    assert reaches_any([("Q.sol", src)], param("clean"), external_call_sink())


def test_return_value_taint_through_helper():
    src = """
    contract F {
        function entry(uint256 amt) external {
            uint256 y = _double(amt);
            (bool ok,) = msg.sender.call{value: y}("");
        }
        function _double(uint256 x) internal returns (uint256) {
            return x * 2;
        }
    }
    """
    # amt -> _double(amt) returns taint -> y -> external call.
    assert reaches_any([("F.sol", src)], param("amt"), external_call_sink())


def test_max_depth_limits_inter_procedural_search():
    src = """
    contract D {
        function e(uint256 a) external { _1(a); }
        function _1(uint256 x) internal { _2(x); }
        function _2(uint256 x) internal { _3(x); }
        function _3(uint256 x) internal {
            (bool ok,) = msg.sender.call{value: x}("");
        }
    }
    """
    # Reaches with a generous depth.
    assert reaches_any([("D.sol", src)], param("a"), external_call_sink(),
                       max_depth=6)
    # A too-shallow depth prunes the chain before the sink.
    assert reaches([("D.sol", src)], param("a"), external_call_sink(),
                   max_depth=1) == []


# ── call_return and env sources ─────────────────────────────────────────────

def test_call_return_source_oracle():
    src = """
    contract O {
        function px(address feed) external {
            (, int256 price,,,) = feed.latestRoundData();
            uint256 v = uint256(price) * 2;
        }
    }
    """
    paths = reaches([("O.sol", src)], call_return("latestRoundData"),
                    arithmetic_sink())
    assert len(paths) == 1
    assert paths[0].functions == ["px"]


def test_env_source_msg_value():
    src = """
    contract G {
        function pay() external payable { uint256 v = msg.value * 3; }
    }
    """
    assert reaches_any([("G.sol", src)], env("msg.value"), arithmetic_sink())


def test_call_arg_sink_pattern():
    src = """
    contract T {
        function f(uint256 amt) external {
            token.transfer(msg.sender, amt);
        }
    }
    """
    assert reaches_any([("T.sol", src)], param("amt"), call_arg_sink(r"\.transfer\s*\("))
    # A non-matching arg pattern finds nothing.
    assert reaches([("T.sol", src)], param("amt"), call_arg_sink(r"\.approve\s*\(")) == []


# ── negative cases ──────────────────────────────────────────────────────────

def test_no_path_when_sink_uses_untainted_local():
    src = """
    contract C {
        function entry(uint256 amt) external {
            uint256 z = 5;
            (bool ok,) = msg.sender.call{value: z}("");
        }
    }
    """
    assert reaches([("C.sol", src)], param("amt"), external_call_sink()) == []


def test_no_path_when_no_sink_present():
    src = """
    contract C {
        function entry(uint256 amt) external { uint256 y = amt; }
    }
    """
    assert reaches([("C.sol", src)], param("amt"), external_call_sink()) == []
    assert reaches([("C.sol", src)], param("amt"), state_write_sink()) == []


def test_no_path_across_unlinked_functions():
    # Two functions that never call each other: taint must not leak between them.
    src = """
    contract C {
        function a(uint256 amt) external { uint256 y = amt; }
        function b() external {
            (bool ok,) = msg.sender.call{value: address(this).balance}("");
        }
    }
    """
    assert reaches([("C.sol", src)], param("amt"), external_call_sink()) == []


def test_empty_sources():
    assert reaches([], any_param(), external_call_sink()) == []
    assert TaintEngine([]).functions() == []


# ── realistic snippet: tainted param to external call two hops away ─────────

_REALISTIC = """
// A withdrawal router: user-supplied `requested` amount is threaded through a
// fee helper and a settlement helper before an external low-level call.
contract Router {
    mapping(address => uint256) public balance;
    uint256 public feeBps = 30;

    function withdraw(uint256 requested, address payable recipient) external {
        require(balance[msg.sender] >= requested, "insufficient");
        balance[msg.sender] -= requested;
        uint256 net = _applyFee(requested);
        _settle(recipient, net);
    }

    function _applyFee(uint256 gross) internal view returns (uint256) {
        return gross - (gross * feeBps) / 10000;
    }

    function _settle(address payable to, uint256 payout) internal {
        (bool ok, ) = to.call{value: payout}("");
        require(ok, "transfer failed");
    }
}
"""


def test_realistic_two_hop_param_to_external_call():
    eng = TaintEngine([("Router.sol", _REALISTIC)])
    paths = eng.reaches(param("requested"), external_call_sink())
    assert paths, "expected a taint path from `requested` to the external call"
    # The winning path threads requested -> net (via _applyFee return) -> _settle.
    settle_paths = [p for p in paths if p.functions[-1] == "_settle"]
    assert settle_paths
    p = settle_paths[0]
    assert p.functions[0] == "withdraw"
    assert "_settle" in p.functions
    assert p.hops >= 1
    assert p.file == "Router.sol"
    assert str(p).startswith("Router.sol:")


def test_realistic_negative_untainted_source():
    # `feeBps` is a constant-ish state var, not one of our taint sources; a
    # made-up parameter name yields no entry and therefore no path.
    eng = TaintEngine([("Router.sol", _REALISTIC)])
    assert eng.reaches(param("nonexistent"), external_call_sink()) == []


# ── spec constructors ───────────────────────────────────────────────────────

def test_spec_constructors_shape():
    assert param("x") == TaintSource("parameter", "x")
    assert any_param() == TaintSource("parameter", "")
    assert call_return("foo") == TaintSource("call_return", "foo")
    assert env("msg.value") == TaintSource("env", "msg.value")
    assert external_call_sink() == Sink("external_call", "")
    assert state_write_sink("total") == Sink("state_write", "total")
    assert arithmetic_sink() == Sink("arithmetic", "")
    assert call_arg_sink("t") == Sink("call_arg", "t")


def test_first_only_short_circuits():
    eng = TaintEngine([("B.sol", _INTER_TWO_HOP)])
    one = eng.reaches(param("amt"), external_call_sink(), first_only=True)
    assert len(one) == 1


def test_interface_cast_external_call_sink():
    # #1015: an interface-cast external call is a taint sink (Uniswap V4 hook
    # settle/take, pool.swap) — previously missed as a false negative.
    cast_src = """
    contract Hook {
        function afterSwap(uint256 amount) external {
            IPoolManager(manager).settle(amount);
        }
    }
    """
    assert reaches_any([("H.sol", cast_src)], param("amount"), external_call_sink())


def test_member_call_external_call_sink():
    # #1015: a high-level member call on a variable receiver is a sink.
    member_src = """
    contract Router {
        function route(uint256 amountIn) external {
            pool.swap(amountIn, 0);
        }
    }
    """
    assert reaches_any([("R.sol", member_src)], param("amountIn"), external_call_sink())
