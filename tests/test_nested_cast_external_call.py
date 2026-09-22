"""Nested-cast external calls must be visible to every external-call regex (#3701).

The cast argument in ``Interface(x).method(...)`` is very often itself a call —
``IERC20(asset()).balanceOf(this)`` is the canonical ERC-4626 ``totalAssets``
body, and ``IPool(factory.getPool(a,b)).swap(...)`` the canonical AMM hop. A
flat ``[^()]*`` class for that argument cannot cross the inner parentheses, so
the whole call matched neither the interface-cast alternative nor the
plain-receiver one and was invisible to the reentrancy pass, the taint engine,
the behavioural static checks, the shape AST and the value-flow scan alike.

Two of those regexes did worse than miss it: ``taint`` and ``value_flow_scan``
have a plain-receiver alternative that matched the *inner* ``factory.getPool(``,
attributing the flow to the wrong callee.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p1_fingerprinting.value_flow_scan import _EXT_CALL_PATTERN
from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    _EXTERNAL_CALL_RE as _REENTRANCY_RE,
)
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    _RE_EXTERNAL_CALL,
)
from audit_core.phases.p3_automated_triage.taint import _EXTERNAL_CALL_RE as _TAINT_RE
from audit_core.shape_ast import _CALL_RE

_CALL_REGEXES = pytest.mark.parametrize(
    "rx",
    [
        pytest.param(_REENTRANCY_RE, id="reentrancy_pass"),
        pytest.param(_TAINT_RE, id="taint"),
        pytest.param(_RE_EXTERNAL_CALL, id="standard_static_analyzers"),
        pytest.param(_CALL_RE, id="shape_ast"),
        pytest.param(_EXT_CALL_PATTERN, id="value_flow_scan"),
    ],
)

# A method name deliberately absent from every low-level alternative
# (``.transfer`` / ``.send`` / ``safeTransfer``), so a match can only come from
# the interface-cast alternative under test.
_NESTED_CAST_CALLS = [
    "IERC20(asset()).balanceOf(address(this));",
    "IPool(factory.getPool(a, b)).swap(0, 1, address(this));",
    "FiatTokenV2_2(address(innerToken)).burn(amount);",
]


@_CALL_REGEXES
@pytest.mark.parametrize("stmt", _NESTED_CAST_CALLS)
def test_nested_cast_call_is_matched(rx, stmt):
    assert rx.search(stmt) is not None, f"{rx.pattern!r} is blind to {stmt!r}"


@_CALL_REGEXES
def test_nested_cast_match_names_the_outer_callee(rx):
    """The match must cover the outer call, not stop at the inner one.

    ``factory.getPool(`` is a real member call, so a regex with a plain-receiver
    alternative "matches" the nested-cast line while pointing at the wrong
    callee. Requiring the match to reach ``.swap(`` pins the distinction.
    """
    m = rx.search("IPool(factory.getPool(a, b)).swap(0, 1, address(this));")
    assert m is not None
    assert "swap" in m.group(0), f"{rx.pattern!r} matched inner call {m.group(0)!r}"


@_CALL_REGEXES
def test_flat_cast_and_low_level_forms_still_match(rx):
    """The nesting allowance must not cost the shapes that already worked."""
    assert rx.search("IPool(pool).swap(0, 1, address(this));") is not None


@_CALL_REGEXES
def test_no_match_without_a_call(rx):
    """Widening the cast argument must not make a bare expression a call."""
    assert rx.search("uint256 total = supply + reserve;") is None


def test_nested_cast_return_capture_keeps_pace_with_the_finder():
    """A checked nested-cast return must still read as checked (#3701).

    ``_EXT_CALL_PATTERN`` now finds ``IERC20(asset()).transfer(...)``, so the
    capture pattern that decides whether its bool return was bound has to see
    the same shape. If only the finder moves, a correctly-written transfer is
    reported as a discarded return — the fix manufacturing a false positive.
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _RETURN_CAPTURE_PATTERN,
    )

    m = _RETURN_CAPTURE_PATTERN.search("bool ok = IERC20(asset()).transfer(to, amt);")
    assert m is not None
    assert m.group(1) == "ok"


def test_nested_cast_latest_round_data_destructure_keeps_pace():
    """Same coupling for the Chainlink destructure binding (#3701)."""
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _LATEST_ROUND_DESTRUCTURE_RE,
    )

    m = _LATEST_ROUND_DESTRUCTURE_RE.search(
        "(, int256 answer, , uint256 updatedAt, ) = "
        "AggregatorV3Interface(feedFor(token)).latestRoundData();"
    )
    assert m is not None
    assert "answer" in m.group(1)
