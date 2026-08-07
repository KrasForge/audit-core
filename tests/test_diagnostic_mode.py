"""A throwaway diagnostic tree is not an engagement. (#3505)

Isolating a framework bug wants the cheapest possible technique: run the same
tool on the same bytes at a different path and see whether the directory name
alone changed the result. The phase gate refused every such run
(`p0: not started; 13 open`) — correct for an engagement, wrong for a two-minute
scratch tree. The available workaround wrote a waiver into a phase ledger, which
is a real audit record, for a directory about to be deleted.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phase_closure import (
    check_phase_order,
    diagnostic_mode,
    stamp_diagnostic,
)


@pytest.fixture
def diagnostic(monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_DIAGNOSTIC", "1")


class TestTheTrigger:
    def test_off_by_default(self, monkeypatch):
        monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)
        assert diagnostic_mode() is False

    def test_on_ish_values_enable_it(self, monkeypatch):
        for value in ("1", "on", "true", "yes", "TRUE"):
            monkeypatch.setenv("AUDIT_CORE_DIAGNOSTIC", value)
            assert diagnostic_mode() is True, value

    def test_off_ish_values_do_not(self, monkeypatch):
        for value in ("", "0", "off", "false", "no"):
            monkeypatch.setenv("AUDIT_CORE_DIAGNOSTIC", value)
            assert diagnostic_mode() is False, value

    def test_a_temp_path_alone_is_not_a_diagnostic(self, monkeypatch, tmp_path):
        # Deliberately explicit rather than inferred from the target's path:
        # "under the system temp directory" also describes a CI checkout and
        # this repo's own fixtures, and silently disabling the gate for those
        # is a worse failure than the one this fixes.
        monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)
        assert diagnostic_mode() is False
        assert str(tmp_path).startswith("/tmp")


class TestTheGateStandsDownForADiagnostic:
    def test_a_phase_command_is_refused_on_a_fresh_tree(self, monkeypatch, tmp_path):
        monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)
        monkeypatch.delenv("AUDIT_CORE_PHASE_GATE", raising=False)
        report = check_phase_order("surface_scan", tmp_path / "audit-output")
        assert report is not None, "the gate must still guard an engagement"

    def test_the_same_command_runs_in_diagnostic_mode(
        self, monkeypatch, diagnostic, tmp_path,
    ):
        monkeypatch.delenv("AUDIT_CORE_PHASE_GATE", raising=False)
        assert check_phase_order("surface_scan", tmp_path / "audit-output") is None


class TestSkippingTheGateIsNotFree:
    """The resulting artifacts self-identify, so this cannot become a quiet way
    to skip phases on a real target."""

    def test_the_stamp_is_applied(self, diagnostic):
        assert stamp_diagnostic({"a": 1}) == {"a": 1, "diagnostic": True}

    def test_nothing_is_stamped_outside_diagnostic_mode(self, monkeypatch):
        monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)
        assert stamp_diagnostic({"a": 1}) == {"a": 1}

    def test_the_input_is_not_mutated(self, diagnostic):
        data = {"a": 1}
        stamp_diagnostic(data)
        assert data == {"a": 1}

    def test_a_non_dict_payload_is_a_no_op(self, diagnostic):
        assert stamp_diagnostic(None) is None      # type: ignore[arg-type]
        assert stamp_diagnostic([1, 2]) == [1, 2]  # type: ignore[arg-type]

    def test_stamping_twice_is_idempotent(self, diagnostic):
        once = stamp_diagnostic({"a": 1})
        assert stamp_diagnostic(once) == once

    def test_the_cli_write_path_stamps(self, diagnostic, tmp_path):
        from audit_core.cli import _emit

        out = tmp_path / "audit-output" / "p1_fingerprinting" / "fingerprint.json"
        _emit(out, {"protocol": "x"})
        assert json.loads(out.read_text())["diagnostic"] is True

    def test_the_cli_write_path_is_clean_otherwise(self, monkeypatch, tmp_path):
        from audit_core.cli import _emit

        monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)
        out = tmp_path / "audit-output" / "p1_fingerprinting" / "fingerprint.json"
        _emit(out, {"protocol": "x"})
        assert "diagnostic" not in json.loads(out.read_text())

    def test_the_mcp_write_path_stamps(self, diagnostic, tmp_path):
        import asyncio

        from audit_core.mcp_server import _write_and_return

        out: Path = tmp_path / "audit-output" / "p1_fingerprinting" / "f.json"
        asyncio.run(_write_and_return(out, {"protocol": "x"}, None))
        assert json.loads(out.read_text())["diagnostic"] is True
