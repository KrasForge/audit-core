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
    _lhs_names,
    _statements,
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


# ── #1856: accuracy-gap regressions ─────────────────────────────────────────


def test_lhs_names_array_typed_declaration():
    # #1856: an array/bytes-typed local decl must taint the *variable*, not the
    # leading type keyword (previously `uint256[] memory data` -> "uint256").
    assert _lhs_names("uint256[] memory data") == ["data"]
    assert _lhs_names("bytes memory raw") == ["raw"]
    assert _lhs_names("address[] storage addrs") == ["addrs"]
    # Unchanged for the existing shapes.
    assert _lhs_names("uint256 x") == ["x"]
    assert _lhs_names("x") == ["x"]
    assert _lhs_names("bal[msg.sender]") == ["bal"]     # indexed lvalue -> base
    assert _lhs_names("foo.bar") == ["foo"]             # member lvalue  -> base


def test_lhs_names_indexed_member_write_taints_base():
    # Regression: an indexed-member lvalue (`positions[id].amount`) debrackets to
    # `positions .amount`, whose fabricated space must NOT be read as a two-token
    # declaration — the base state var `positions` is what gets written, not the
    # member `amount`. (re-review of the #1856 fix)
    assert _lhs_names("positions[id].amount") == ["positions"]
    assert _lhs_names("accounts[msg.sender].balance") == ["accounts"]
    assert _lhs_names("x[i].y[j]") == ["x"]
    # The #1856 declaration case must still resolve to the declared name.
    assert _lhs_names("uint256[3] memory data") == ["data"]


def test_struct_in_mapping_write_taint_reaches_state_sink():
    # End-to-end: a tainted param written into a struct field of a mapping state
    # var must reach the state-write sink (0 paths was the fix-introduced FN).
    src = """
    contract C {
        struct Pos { uint256 amount; }
        mapping(uint256 => Pos) public positions;
        function set(uint256 id, uint256 amount) external {
            positions[id].amount = amount;
        }
    }
    """
    assert reaches([("C.sol", src)], param("amount"), state_write_sink())


def test_array_typed_decl_taint_reaches_sink():
    # End-to-end: taint threaded through an array-typed declaration reaches the
    # external call (would be a false negative before the _lhs_names fix).
    src = """
    contract C {
        function f(uint256 amount) external {
            uint256[] memory data = new uint256[](amount);
            (bool ok,) = msg.sender.call{value: data[0]}("");
        }
    }
    """
    assert reaches_any([("C.sol", src)], param("amount"), external_call_sink())


def test_statements_flatten_nested_blocks():
    # #1856: assignments/sinks inside `{}` blocks are surfaced as their own
    # statements; a call-option brace (`.call{...}(`) stays inline.
    body = '{ if (c) { x = 1; } (bool ok,) = a.call{value: x}(""); }'
    stmts = _statements(body)
    assert "if (c)" in stmts
    assert "x = 1" in stmts
    assert any(s.startswith("(bool ok,)") and ".call" in s for s in stmts)


def test_nested_if_block_assignment_propagates_taint():
    # #1856: an assignment inside an if-block must propagate taint to a sink
    # placed *after* the block. The trailing tuple call must not be swallowed
    # into the block either (statement-block vs call-option discrimination).
    src = """
    contract C {
        function f(uint256 amount) external {
            uint256 net;
            if (amount > 0) {
                net = amount;
            }
            (bool ok,) = msg.sender.call{value: net}("");
        }
    }
    """
    assert reaches_any([("C.sol", src)], param("amount"), external_call_sink())


def test_unchecked_block_assignment_propagates_taint():
    # #1856: same for an `unchecked { }` block (keyword ends in a word char, so
    # it must still be recognised as a statement block, not a call-option brace).
    src = """
    contract C {
        uint256 public total;
        function f(uint256 amount) external {
            uint256 net;
            unchecked { net = amount + 1; }
            total = net;
        }
    }
    """
    assert reaches_any([("C.sol", src)], param("amount"), state_write_sink())


def test_string_literal_brace_does_not_truncate_body():
    # #1856: a `}` inside a string literal must not desync brace matching and
    # truncate the parsed body (which would drop the real external-call sink).
    src = """
    contract C {
        event Log(string s);
        function f(uint256 amount) external {
            emit Log("}");
            (bool ok,) = msg.sender.call{value: amount}("");
        }
    }
    """
    assert reaches_any([("C.sol", src)], param("amount"), external_call_sink())


def test_call_token_inside_string_is_not_a_sink():
    # #1856: a `.call(` appearing only inside a string literal must not be
    # mistaken for an external call (false positive).
    src = """
    contract C {
        event Info(string s, uint256 v);
        function f(uint256 amount) external {
            emit Info("target.call(value)", amount);
        }
    }
    """
    assert reaches([("C.sol", src)], param("amount"), external_call_sink()) == []


def test_library_member_call_not_external_sink():
    # #1856: internal `using for` library / SafeCast member calls are not
    # external-call sinks and must not produce a taint path.
    src = """
    contract C {
        function f(uint256 amount) external {
            uint128 x = amount.toUint128();
            uint256 y = amount.add(1);
        }
    }
    """
    assert reaches([("C.sol", src)], param("amount"), external_call_sink()) == []


def test_real_member_call_still_external_after_lib_filter():
    # A genuine high-level external call is still detected even when a library
    # member call sits in the same function (the filter is selective).
    src = """
    contract C {
        function f(uint256 amount) external {
            uint128 x = amount.toUint128();
            pool.swap(x, amount);
        }
    }
    """
    assert reaches_any([("C.sol", src)], param("amount"), external_call_sink())


def test_sink_line_accounts_for_multiline_signature():
    # #1856: the sink line is computed from the body's `{` line, not the
    # `function` keyword line — so a multi-line signature no longer undercounts.
    src = (
        "contract C {\n"                                          # 1
        "    function f(\n"                                       # 2 (function kw)
        "        uint256 amount,\n"                               # 3
        "        address to\n"                                    # 4
        "    ) external {\n"                                      # 5 (opening `{`)
        "        (bool ok,) = to.call{value: amount}(\"\");\n"    # 6 (sink)
        "    }\n"                                                 # 7
        "}\n"                                                     # 8
    )
    paths = reaches([("C.sol", src)], param("amount"), external_call_sink())
    assert len(paths) == 1
    assert paths[0].sink_line == 6


def test_propagation_is_memoized_and_result_preserving():
    # #1856: fixpoints are memoized; repeated queries return identical results
    # and the cache is populated (no behavioural change, just reuse).
    eng = TaintEngine([("B.sol", _INTER_TWO_HOP)])
    first = eng.reaches(param("amt"), external_call_sink())
    assert eng._prop_cache  # cache populated after a query
    second = eng.reaches(param("amt"), external_call_sink())
    assert [str(p) for p in first] == [str(p) for p in second]


def test_unnamed_parameter_is_not_tainted_as_its_type_keyword():
    # #2745: `_param_list` took the last token of each declaration as the
    # parameter name, so an UNNAMED parameter recorded its type keyword as a
    # name. `any_param()` then seeded `address`/`uint256` as tainted
    # identifiers and every statement holding an `address(...)` cast reported a
    # bogus source-to-sink path — a pure false alarm on a function that takes
    # no named input at all.
    src = """
    contract C {
        function sweep(address, uint256) external {
            payable(address(this)).transfer(1);
        }
    }
    """
    fns = parse_functions(src, "C.sol")
    assert fns[0].param_names == ("", "")
    assert fns[0].params[0].type == "address"
    assert reaches([("C.sol", src)], any_param(), external_call_sink()) == []


def test_unnamed_parameter_keeps_its_positional_slot():
    # #2745: an unnamed parameter must keep its slot (with an empty name) rather
    # than be dropped — dropping it would shift every later parameter left and
    # map a tainted call argument onto the wrong callee parameter.
    src = """
    contract C {
        function entry(uint256 amount) external {
            _sink(address(0), amount);
        }

        function _sink(address, uint256 value) internal {
            payable(msg.sender).transfer(value);
        }
    }
    """
    fns = {f.name: f for f in parse_functions(src, "C.sol")}
    assert fns["_sink"].param_names == ("", "value")
    paths = reaches([("C.sol", src)], param("amount"), external_call_sink())
    assert [p.functions for p in paths] == [["entry", "_sink"]]


def test_data_location_keyword_is_not_a_named_parameter():
    # #2745: `bytes calldata` / `uint256[] memory` / `address payable` are
    # unnamed parameters; recording `calldata`/`memory`/`payable` as their names
    # seeded a keyword as a taint source.
    src = """
    contract C {
        function f(bytes calldata, uint256[] memory, address payable) external {
            IPool(pool).swap(1);
        }
    }
    """
    fns = parse_functions(src, "C.sol")
    assert fns[0].param_names == ("", "", "")
    assert reaches([("C.sol", src)], any_param(), external_call_sink()) == []


def test_named_parameters_with_data_locations_still_taint():
    # #2745 guard rail: the unnamed-declaration rule must not swallow a real
    # name that follows a data location — `bytes calldata data` still taints.
    src = """
    contract C {
        function f(bytes calldata data, uint256[] memory amounts) external {
            IPool(pool).swap(data, amounts[0]);
        }
    }
    """
    fns = parse_functions(src, "C.sol")
    assert fns[0].param_names == ("data", "amounts")
    assert reaches_any([("C.sol", src)], param("data"), external_call_sink())
    assert reaches_any([("C.sol", src)], param("amounts"), external_call_sink())


def test_unnamed_return_with_data_location_has_no_return_name():
    # #2750: `_return_names` treated any 2-token return declaration as
    # "type name", so an unnamed return carrying a data location / mutability
    # keyword recorded that keyword as the return variable — `returns (bytes
    # memory)` reported a return named `memory`.
    src = """
    contract C {
        function a() external returns (bytes memory) { return ""; }
        function b() external returns (uint256[] memory) { return new uint256[](0); }
        function c() external returns (address payable) { return payable(msg.sender); }
        function d() external returns (uint256 amount) { amount = 1; }
        function e() external returns (uint256) { return 1; }
    }
    """
    names = {f.name: f.return_names for f in parse_functions(src, "C.sol")}
    assert names["a"] == ()
    assert names["b"] == ()
    assert names["c"] == ()
    assert names["d"] == ("amount",)
    assert names["e"] == ()


def test_mixed_named_and_unnamed_returns():
    # #2750: only the genuinely named return is recorded; the unnamed
    # `bytes memory` slot must not contribute `memory`.
    src = """
    contract C {
        function f() external returns (uint256 shares, bytes memory) {
            shares = 1;
        }
    }
    """
    assert parse_functions(src, "C.sol")[0].return_names == ("shares",)
