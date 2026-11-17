"""Quint counterexample traces are parsed, not dropped.

The trace parser used to recognise only Apalache's bare `State N:` header.
Quint writes `[State N]` with the state record on the same line, so every Quint
violation came back `violated` with an empty trace and a zero-step p6 scenario.
"""

from __future__ import annotations

from audit_core.modelcheck.driver import ModelCheckResult, parse_quint_output
from audit_core.modelcheck.model_check import scenario_from_result

QUINT_INLINE = """An example execution:

[State 0] { balance: 0, paused: false }

[State 1] { balance: 10, paused: true }

[violation] Found an issue (22ms).
error: Invariant violated
"""

QUINT_PRETTY = """An example execution:

[State 0]
{
  balances: Map("alice" -> 0, "bob" -> 5),
  paused: false
}

[State 1]
{
  balances: Map("alice" -> 3, "bob" -> 2),
  paused: true
}

[violation] Found an issue (31ms).
"""

APALACHE = """
[violation] Invariant violated
State 0:
  paused: false
  balance: 100
State 1:
  paused: true
  balance: 0
"""


def test_quint_inline_record_trace():
    status, trace = parse_quint_output(QUINT_INLINE)
    assert status == "violated"
    assert trace == ({"balance": "0", "paused": "false"},
                     {"balance": "10", "paused": "true"})


def test_quint_verdict_line_not_folded_into_last_state():
    _, trace = parse_quint_output(QUINT_INLINE)
    assert "error" not in trace[-1]


def test_quint_pretty_printed_trace_keeps_nested_commas():
    status, trace = parse_quint_output(QUINT_PRETTY)
    assert status == "violated"
    assert len(trace) == 2
    assert trace[0]["balances"] == 'Map("alice" -> 0, "bob" -> 5)'
    assert trace[1]["paused"] == "true"


def test_quint_inline_record_keeps_nested_commas():
    out = '[State 0] { m: Map("a" -> 1, "b" -> 2), x: 3 }\n[violation] Found an issue'
    _, trace = parse_quint_output(out)
    assert trace == ({"m": 'Map("a" -> 1, "b" -> 2)', "x": "3"},)


def test_apalache_format_still_parsed():
    status, trace = parse_quint_output(APALACHE)
    assert status == "violated"
    assert trace == ({"paused": "false", "balance": "100"},
                     {"paused": "true", "balance": "0"})


def test_quint_violation_yields_non_empty_scenario():
    status, trace = parse_quint_output(QUINT_INLINE)
    scenario = scenario_from_result(
        ModelCheckResult("quint", status, "solvency", trace))
    assert scenario is not None
    assert len(scenario.steps) == 2
