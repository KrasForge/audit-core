"""Tests for Phase 6D.8 — token sink/source sweep (cadCAD / TokenSPICE)."""

from __future__ import annotations

import importlib.util
import py_compile

import pytest

from audit_core.models import TokenSinkSourceReport
from audit_core.phases.p6_exploit_development.token_sink_source import (
    parse_sink_source_summary,
    scaffold_token_sink_source_sweep,
)

FP = {"protocol": "Acme"}
VF = {"economicParams": {"feeRates": ["0.002", "0.004"]}}
SCOPE: dict = {}


def test_scaffold_type_and_params():
    r = scaffold_token_sink_source_sweep(FP, VF, SCOPE)
    assert isinstance(r, TokenSinkSourceReport)
    assert r.protocol == "Acme"
    names = [p.name for p in r.sweepParameters]
    assert names == ["emission_rate", "reward_apr", "fee_rate", "inflow_decay"]


def test_scaffold_uses_value_flow_fee_rates():
    r = scaffold_token_sink_source_sweep(FP, VF, SCOPE)
    fee = next(p for p in r.sweepParameters if p.name == "fee_rate")
    assert fee.values == ["0.002", "0.004"]


def test_scaffold_defaults_fee_rates_when_absent():
    r = scaffold_token_sink_source_sweep(FP, {}, SCOPE)
    fee = next(p for p in r.sweepParameters if p.name == "fee_rate")
    assert fee.values == ["0.001", "0.003", "0.01"]


def test_scaffold_writes_two_runnable_scripts(tmp_path):
    r = scaffold_token_sink_source_sweep(FP, VF, SCOPE, output_dir=tmp_path)
    cadcad = tmp_path / "token_sink_source" / "cadcad_sink_source.py"
    tokenspice = tmp_path / "token_sink_source" / "tokenspice_sink_source.py"
    assert cadcad.exists() and tokenspice.exists()
    assert r.cadcadScript == str(cadcad)
    assert r.tokenspiceScript == str(tokenspice)
    # both emitted scaffolds are valid Python
    py_compile.compile(str(cadcad), doraise=True)
    py_compile.compile(str(tokenspice), doraise=True)
    # backend markers present
    assert "from cadCAD" in cadcad.read_text()
    assert "Sink/source sweep complete" in cadcad.read_text()
    assert "Sink/source sweep complete" in tokenspice.read_text()
    assert "Acme" in cadcad.read_text()


def test_absent_backends_stay_scaffold_only(tmp_path):
    # Posture-B gate: with neither backend importable, scripts are written but
    # never executed — the report stays scaffold-only (Ran flags False, no runway).
    if (importlib.util.find_spec("cadCAD") is not None
            or importlib.util.find_spec("tokenspice") is not None):
        pytest.skip("a token-sim backend is installed in this environment")
    r = scaffold_token_sink_source_sweep(FP, VF, SCOPE, output_dir=tmp_path)
    assert r.cadcadScript and r.tokenspiceScript  # scaffolds emitted
    assert r.cadcadRan is False
    assert r.tokenspiceRan is False
    assert r.minRunwayPeriods == -1
    assert r.scenarios == 0
    assert r.insolventScenarios == 0


def test_no_output_dir_emits_no_scripts():
    r = scaffold_token_sink_source_sweep(FP, VF, SCOPE)
    assert r.cadcadScript == ""
    assert r.tokenspiceScript == ""
    assert r.cadcadRan is False and r.tokenspiceRan is False


def test_parse_summary_ingests_captured_output():
    captured = (
        "…running sweep…\n"
        "Sink/source sweep complete: 24 scenarios, 9 insolvent, min runway 3\n"
    )
    assert parse_sink_source_summary(captured) == {
        "scenarios": 24, "insolvent": 9, "minRunway": 3, "ran": True,
    }


def test_parse_summary_sustainable_and_absent():
    # a fully sustainable sweep reports min runway -1
    s = parse_sink_source_summary(
        "Sink/source sweep complete: 12 scenarios, 0 insolvent, min runway -1")
    assert s == {"scenarios": 12, "insolvent": 0, "minRunway": -1, "ran": True}
    # no summary line → not ran
    assert parse_sink_source_summary("")["ran"] is False
    assert parse_sink_source_summary("garbage")["ran"] is False


def test_to_dict_roundtrips():
    r = scaffold_token_sink_source_sweep(FP, VF, SCOPE)
    d = r.to_dict()
    assert d["protocol"] == "Acme"
    assert d["cadcadRan"] is False
    assert [p["name"] for p in d["sweepParameters"]][0] == "emission_rate"
