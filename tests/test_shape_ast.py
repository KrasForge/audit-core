"""Normalized cross-pack shape AST (#2069)."""

from __future__ import annotations

from audit_core.shape_ast import Shape, ShapeFunction, from_sources

SRC = """
contract Pool {
    uint256 private _reserve;
    address public owner;

    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;              // state write AFTER the external call
    }

    function guardedWithdraw(uint256 amount) external onlyOwner {
        _reserve -= amount;
    }

    function peek() external view returns (uint256) {
        return _reserve;                 // read only
    }
}
"""


def _shapes():
    return from_sources([("Pool.sol", SRC)])


class TestShaping:
    def test_module_and_functions(self):
        shapes = _shapes()
        assert len(shapes) == 1
        pool = shapes[0]
        assert pool.module == "Pool" and pool.lang == "solidity"
        assert {f.name for f in pool.functions} == {"withdraw", "guardedWithdraw", "peek"}

    def test_external_calls_captured(self):
        fn = next(f for f in _shapes()[0].functions if f.name == "withdraw")
        assert fn.calls  # the msg.sender.call{...} is a call
        assert fn.external is True

    def test_write_after_call_detected(self):
        fn = next(f for f in _shapes()[0].functions if f.name == "withdraw")
        assert "_reserve" in fn.writes
        assert fn.write_after_call is True

    def test_guard_via_modifier(self):
        fn = next(f for f in _shapes()[0].functions if f.name == "guardedWithdraw")
        assert fn.guarded is True

    def test_require_counts_as_guard(self):
        fn = next(f for f in _shapes()[0].functions if f.name == "withdraw")
        assert fn.guarded is True  # has require(ok)

    def test_read_only_function(self):
        fn = next(f for f in _shapes()[0].functions if f.name == "peek")
        assert "_reserve" in fn.reads
        assert fn.writes == ()
        assert fn.write_after_call is False


class TestSExpr:
    def test_module_sexpr(self):
        s = _shapes()[0].sexpr()
        assert s.startswith("(module Pool :lang solidity")
        assert "(fn withdraw" in s
        assert "write-after-call" in s

    def test_function_sexpr_flags(self):
        fn = ShapeFunction("f", external=True, guarded=False, calls=("x",),
                           reads=("a",), writes=("a",), write_after_call=True)
        out = fn.sexpr()
        assert "external" in out and "write-after-call" in out
        assert "(writes a)" in out


def test_shape_is_frozen():
    import dataclasses

    import pytest

    s = _shapes()[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        s.module = "x"  # type: ignore[misc]
    assert isinstance(s, Shape)
