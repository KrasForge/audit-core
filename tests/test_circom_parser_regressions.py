"""Regressions for three Circom parser / check slips that hid real findings.

* A subcomponent port (`z.out`, `n2b.in`) used to count as a constraint on the
  template's own signal of the same name, so the commonest signal names were
  the ones the under-constrained and public-binding checks could not see.
* `signal input a, b;` used to record only `a`, so every check was blind to `b`.
* `template parallel` / `template custom` used to be skipped outright.
"""

from __future__ import annotations

from pathlib import Path

import audit_core.circom.checks as checks
from audit_core.circom.circuit import parse_sources
from audit_core.circom.detectors import DetectorContext


def _detectors(src: str) -> list[str]:
    ctx = DetectorContext.from_sources(Path("."), [("x.circom", src)])
    return [f["detector"] for f in checks.run_findings(ctx)["findings"]]


def test_component_port_does_not_bind_same_named_own_signal():
    src = """pragma circom 2.1.6;
template T() { signal input a; signal out; component z = IsZero();
  z.in <== a; out <-- a * 7; z.out === 1; }
component main = T();"""
    assert "circom.under-constrained" in _detectors(src)


def test_public_input_masked_by_component_port_is_reported():
    src = """pragma circom 2.1.6;
template Main() { signal input in; signal input x; signal output out;
  component n2b = Num2Bits(8); n2b.in <== x; out <== n2b.out[0]; }
component main {public [in]} = Main();"""
    assert "circom.public-signal-binding" in _detectors(src)


def test_comma_separated_signals_are_all_declared():
    src = """pragma circom 2.1.6;
template T() { signal input a, b; signal output c; b <-- a*a; c <== a*a; }
component main {public [a]} = T();"""
    tmpl = parse_sources([("x.circom", src)]).template_named("T")
    assert tmpl is not None
    assert {s.name for s in tmpl.signals} >= {"a", "b", "c"}
    assert "circom.under-constrained" in _detectors(src)


def test_parallel_and_custom_templates_are_parsed():
    for kw in ("parallel", "custom"):
        src = f"""pragma circom 2.1.6;
template {kw} T() {{ signal input a; signal output c; c <-- a*a; }}
component main = T();"""
        assert parse_sources([("x.circom", src)]).template_named("T") is not None
        assert "circom.under-constrained" in _detectors(src)


def test_textbook_unconstrained_assignment_still_reported():
    src = """pragma circom 2.1.6;
template T() { signal input a; signal input b; signal output c; c <-- a*b; }
component main = T();"""
    assert "circom.under-constrained" in _detectors(src)


def test_circomlib_iszero_and_num2bits_stay_clean():
    src = """pragma circom 2.1.6;
template IsZero() { signal input in; signal output out; signal inv;
  inv <-- in!=0 ? 1/in : 0; out <== -in*inv +1; in*out === 0; }
template Num2Bits(n) { signal input in; signal output out[n]; var lc1=0; var e2=1;
  for (var i = 0; i<n; i++) { out[i] <-- (in >> i) & 1;
    out[i] * (out[i] -1 ) === 0; lc1 += out[i] * e2; e2 = e2+e2; }
  lc1 === in; }
component main = Num2Bits(8);"""
    assert _detectors(src) == []
