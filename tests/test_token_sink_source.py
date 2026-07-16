"""Tests for Phase 6D.8 — token sink/source sweep (cadCAD / TokenSPICE)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import itertools
import py_compile
import sys
import types
from collections import OrderedDict, deque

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


# ─────────────────────────────────────────────────────────────────────────────
# Regression harness for #1797 — actually *run* the generated backend scripts.
#
# cadCAD / TokenSPICE are not installed in the sandbox, so we register faithful
# stub modules that drive the emitted scripts exactly as the real engines would.
# The cadCAD stub crucially feeds each state function the *string* sweep values
# (as real cadCAD does), so the pre-fix string-arithmetic TypeError would surface
# here — the whole point of the Medium finding.
# ─────────────────────────────────────────────────────────────────────────────


class _FakeSeries:
    def __init__(self, data):
        self._data = list(data)

    def __ne__(self, other):
        return _FakeSeries([v != other for v in self._data])

    def sum(self):
        return sum(1 for v in self._data if bool(v))

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)


class _FakeGroupBy:
    def __init__(self, rows, col):
        self._rows = rows
        self._col = col

    def tail(self, n=1):
        buckets: OrderedDict = OrderedDict()
        for row in self._rows:
            buckets.setdefault(row[self._col], deque(maxlen=n)).append(row)
        out = []
        for dq in buckets.values():
            out.extend(dq)
        return _FakeDataFrame(out)


class _FakeDataFrame:
    def __init__(self, rows):
        self._rows = list(rows)

    def sort_values(self, col):
        return _FakeDataFrame(sorted(self._rows, key=lambda r: r[col]))

    def groupby(self, col):
        return _FakeGroupBy(self._rows, col)

    def __getitem__(self, col):
        return _FakeSeries([r[col] for r in self._rows])

    def __len__(self):
        return len(self._rows)


def _fake_cadcad_modules():
    """Faithful-enough cadCAD + pandas stubs: the Executor actually runs the
    swept model, passing string params to the state functions like real cadCAD."""

    def config_sim(spec):
        return spec

    class Experiment:
        def __init__(self):
            self.configs = None

        def append_configs(self, initial_state=None,
                            partial_state_update_blocks=None, sim_configs=None):
            self.configs = {
                "initial_state": initial_state,
                "psubs": partial_state_update_blocks,
                "sim_config": sim_configs,
            }

    class ExecutionContext:
        def __init__(self, *a, **k):
            pass

    class Executor:
        def __init__(self, exec_context=None, configs=None):
            self._configs = configs

        def execute(self):
            cfg = self._configs
            init = cfg["initial_state"]
            psubs = cfg["psubs"]
            sim = cfg["sim_config"]
            grid = sim["M"]
            steps = len(list(sim["T"]))
            keys = list(grid.keys())
            records = []
            for subset, combo in enumerate(
                    itertools.product(*[grid[k] for k in keys])):
                params = dict(zip(keys, combo, strict=True))  # string scalars
                state = dict(init)
                for ts in range(1, steps + 1):
                    new_state = dict(state)
                    for _var, fn in psubs[0]["variables"].items():
                        key, val = fn(params, 0, [], state, {})
                        new_state[key] = val
                    state = new_state
                    rec = dict(state)
                    rec["subset"] = subset
                    rec["timestep"] = ts
                    records.append(rec)
            return records, None, None

    cadcad = types.ModuleType("cadCAD")
    conf = types.ModuleType("cadCAD.configuration")
    conf.Experiment = Experiment
    utils = types.ModuleType("cadCAD.configuration.utils")
    utils.config_sim = config_sim
    engine = types.ModuleType("cadCAD.engine")
    engine.ExecutionContext = ExecutionContext
    engine.Executor = Executor
    conf.utils = utils
    cadcad.configuration = conf
    cadcad.engine = engine
    pandas = types.ModuleType("pandas")
    pandas.DataFrame = _FakeDataFrame
    return {
        "cadCAD": cadcad,
        "cadCAD.configuration": conf,
        "cadCAD.configuration.utils": utils,
        "cadCAD.engine": engine,
        "pandas": pandas,
    }


def _fake_tokenspice_modules():
    """The generated TokenSPICE script imports engine.* but its arithmetic is
    self-contained, so trivial stubs let it run to completion."""
    engine = types.ModuleType("engine")
    mods = {"engine": engine}
    for sub, cls in (("SimEngine", "SimEngine"),
                     ("SimStateBase", "SimStateBase"),
                     ("SimStrategyBase", "SimStrategyBase")):
        mod = types.ModuleType(f"engine.{sub}")
        setattr(mod, cls, type(cls, (), {}))
        setattr(engine, sub, mod)
        mods[f"engine.{sub}"] = mod
    return mods


def _run_generated(script_path, stub_modules):
    code = compile(script_path.read_text(), str(script_path), "exec")
    saved = {name: sys.modules.get(name) for name in stub_modules}
    sys.modules.update(stub_modules)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            exec(code, {"__name__": "__main__"})
    finally:
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old
    return buf.getvalue()


def test_generated_cadcad_script_runs_without_typeerror(tmp_path):
    # #1797 Medium: the emitted cadCAD script did string arithmetic on the swept
    # params ("0.05" + 1.0) → TypeError, so the backend was dead-on-arrival and
    # silently fell back to scaffold-only. Execute it against a cadCAD stub that
    # feeds string params exactly as real cadCAD would; it must run and print a
    # parseable summary (pre-fix this raised TypeError inside the state fns).
    scaffold_token_sink_source_sweep(FP, VF, SCOPE, output_dir=tmp_path)
    cadcad = tmp_path / "token_sink_source" / "cadcad_sink_source.py"
    summary = parse_sink_source_summary(
        _run_generated(cadcad, _fake_cadcad_modules()))
    assert summary["ran"] is True
    assert summary["scenarios"] == 54  # 3 × 3 × 2(fee) × 3
    assert summary["insolvent"] > 0    # this grid drains the pool


def test_generated_backends_agree_on_runway(tmp_path):
    # #1797 Low: cadCAD and TokenSPICE computed the runway with a one-period
    # offset (s_runway read the *prev* pool). Run both generated scripts on the
    # same grid and require identical scenario / insolvency / min-runway results.
    scaffold_token_sink_source_sweep(FP, VF, SCOPE, output_dir=tmp_path)
    d = tmp_path / "token_sink_source"
    cad = parse_sink_source_summary(
        _run_generated(d / "cadcad_sink_source.py", _fake_cadcad_modules()))
    tsp = parse_sink_source_summary(
        _run_generated(d / "tokenspice_sink_source.py",
                       _fake_tokenspice_modules()))
    assert cad["ran"] and tsp["ran"]
    assert cad["scenarios"] == tsp["scenarios"]
    assert cad["insolvent"] == tsp["insolvent"]
    assert cad["minRunway"] == tsp["minRunway"]
    assert cad["minRunway"] >= 0  # some scenario is insolvent → non-trivial check


def test_sweep_values_tolerates_malformed_economic_params():
    # #1797 Low: _sweep_values assumed economicParams is a dict. A non-dict
    # value_flow / economicParams / feeRates must degrade to defaults, not crash.
    for bad in (None, [], "nope", 123,
                {"economicParams": []},
                {"economicParams": "x"},
                {"economicParams": {"feeRates": 7}},
                {"economicParams": {"feeRates": None}},
                {"economicParams": 5}):
        r = scaffold_token_sink_source_sweep(FP, bad, SCOPE)
        fee = next(p for p in r.sweepParameters if p.name == "fee_rate")
        assert fee.values == ["0.001", "0.003", "0.01"]


def test_maybe_run_notes_backend_crash(monkeypatch, tmp_path):
    # #1797 Nit: _maybe_run could not distinguish a crashed backend from an
    # uninstalled one. When the backend imports but the run exits non-zero with
    # no parseable summary, the note must flag the failure (not just "scaffold").
    import audit_core.phases.p6_exploit_development.token_sink_source as mod
    import audit_core.runner as runner

    monkeypatch.setattr(mod.importlib.util, "find_spec", lambda name: object())

    class _Proc:
        returncode = 1
        stdout = "Traceback (most recent call last):\n"
        stderr = "RuntimeError: boom\n"

    monkeypatch.setattr(runner, "run", lambda *a, **k: _Proc())
    report = TokenSinkSourceReport(protocol="X")
    script = tmp_path / "cadcad_sink_source.py"
    script.write_text("print('noop')")
    mod._maybe_run(report, "cadCAD", "cadCAD", script)
    assert report.cadcadRan is False
    assert "cadCAD run failed" in report.notes
    assert "exit 1" in report.notes


def test_maybe_run_notes_clean_but_unparseable(monkeypatch, tmp_path):
    # Complement to the crash case: a clean exit with no summary stays the
    # softer "no parseable summary" note (regression guard on the new branch).
    import audit_core.phases.p6_exploit_development.token_sink_source as mod
    import audit_core.runner as runner

    monkeypatch.setattr(mod.importlib.util, "find_spec", lambda name: object())

    class _Proc:
        returncode = 0
        stdout = "did nothing useful\n"
        stderr = ""

    monkeypatch.setattr(runner, "run", lambda *a, **k: _Proc())
    report = TokenSinkSourceReport(protocol="X")
    script = tmp_path / "cadcad_sink_source.py"
    script.write_text("print('noop')")
    mod._maybe_run(report, "cadCAD", "cadCAD", script)
    assert report.cadcadRan is False
    assert "no parseable summary" in report.notes
    assert "run failed" not in report.notes
