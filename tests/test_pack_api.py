"""The pack seam, and what core reports when a pack is not there (AUDIT-209).

Core CI installs no pack, so absence is the shipped default. Every place that
used to import one must say "not measured" and never look like a clean result.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core import pack_api
from audit_core.pack_api import PackDescriptor, PackUnavailable
from audit_core.phases.p1_fingerprinting.control_plane_scan import run_control_plane_scan
from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
    run_fingerprinting_questions,
)
from audit_core.phases.p3_automated_triage import circom_scan
from audit_core.validate import validate_audit_output


class _EP:
    def __init__(self, name: str, value: object) -> None:
        self.name, self._value = name, value

    def load(self) -> object:
        if isinstance(self._value, Exception):
            raise self._value
        return self._value


def _entry_points(monkeypatch, *eps: _EP) -> None:
    monkeypatch.setattr(pack_api.metadata, "entry_points", lambda group: list(eps))


@pytest.fixture
def no_packs(monkeypatch):
    _entry_points(monkeypatch)


def test_only_a_contract_compatible_pack_is_installed(monkeypatch) -> None:
    good = PackDescriptor("solana", "json", "solana", "active")
    old = PackDescriptor("cairo", "json", "cairo", "active", api="v0")
    _entry_points(monkeypatch, _EP("solana", good), _EP("cairo", old),
                  _EP("move", RuntimeError("boom")))
    assert set(pack_api.installed_packs()) == {"solana"}
    assert pack_api.pack_module("solana", "decoder").__name__ == "json.decoder"
    with pytest.raises(PackUnavailable, match="v0"):
        pack_api.get_pack("cairo")
    with pytest.raises(PackUnavailable, match="boom"):
        pack_api.get_pack("move")


def test_absent_and_misspelt_packs_are_told_apart(no_packs) -> None:
    assert "audit-packs" in pack_api.pack_skip_reason("ton")
    assert "unknown pack" in pack_api.pack_skip_reason("tonn")


SOROBAN = """use soroban_sdk::{contract, contractimpl, Address, Env};
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, from: Address, amount: i128) {
        env.storage().persistent().set(&from, &amount);
    }
}
"""


def test_soroban_scans_say_not_measured_without_the_pack(tmp_path: Path, no_packs) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text(SOROBAN)
    actors = run_control_plane_scan(
        tmp_path, scope={}, fingerprint={}, environment={"framework": "soroban"},
        skip_tools=True)
    assert "NOT MEASURED" in actors.coverageLimitation
    surface = run_fingerprinting_questions(
        tmp_path, scope={}, fingerprint={"framework": "soroban"}, actors={}, value_flow={})
    assert any("NOT MEASURED" in g for g in surface.gaps)


def test_circom_scan_is_skipped_not_clean_without_the_pack(tmp_path: Path, no_packs) -> None:
    (tmp_path / "a.circom").write_text("template T() { signal input a; }")
    findings = circom_scan.scan_repo(tmp_path)
    (run,) = [r for r in circom_scan.fold_into_static_analysis(None, findings)["runs"]
              if r["tool"] == "circom-scan"]
    assert run["status"] == "skipped"
    assert "audit-packs" in run["skippedReason"]


def test_validate_warns_that_a_foreign_pack_subtree_went_unchecked(tmp_path, no_packs) -> None:
    (tmp_path / "solana").mkdir()
    issues = validate_audit_output(tmp_path)["issues"]
    assert any(i["severity"] == "warning" and "NOT validated" in i["message"] for i in issues)
