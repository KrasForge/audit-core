"""Tests for the rust_wasm p2 threat model (issue #647)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from audit_core.rust_wasm.artefacts import ARTEFACTS, init_rust_wasm_output
from audit_core.rust_wasm.detectors import SourceFile
from audit_core.rust_wasm.taxonomy import ids as taxonomy_ids
from audit_core.rust_wasm.threat_model import run_threat_model

# A small framework-agnostic contract exercising every signal the model reads:
# an owner-gated upgrade path, a cross-contract call, a token transfer, native
# value, an env/host read, and unbounded iteration.
_CONTRACT = """
pub fn deposit(&mut self, amount: u128) {
    let caller = self.env().caller();
    self.balance = self.balance.checked_add(amount).unwrap();
}

pub fn withdraw(&mut self, amount: u128) {
    require(self.env().caller() == self.owner, "only owner");
    token.transfer(self.owner, amount);
    self.balance -= amount;
}

pub fn upgrade(&mut self, code_hash: Hash) {
    require(self.env().caller() == self.owner, "only owner");
    self.env().set_code_hash(&code_hash);
}

pub fn distribute(&mut self, users: Vec<AccountId>) {
    for u in users.iter() {
        other.call(u);
    }
}
"""


def _sources(text: str = _CONTRACT) -> list[SourceFile]:
    return [SourceFile("lib.rs", text)]


def test_shape_has_four_sections():
    tm = run_threat_model(Path("."), sources=_sources())
    assert set(tm) == {"actors", "trustBoundaries", "invariants", "assumptions"}
    assert tm["actors"] and tm["trustBoundaries"]
    assert tm["invariants"] and tm["assumptions"]


def test_actors_cover_caller_owner_and_upgrade_authority():
    tm = run_threat_model(Path("."), sources=_sources())
    names = {a["name"] for a in tm["actors"]}
    assert "exported-entrypoint caller" in names
    assert "contract owner / admin" in names
    assert "code-replacement authority" in names

    caller = next(a for a in tm["actors"] if a["name"] == "exported-entrypoint caller")
    assert set(caller["powers"]) >= {"deposit", "withdraw", "upgrade", "distribute"}

    upgrade = next(
        a for a in tm["actors"] if a["name"] == "code-replacement authority"
    )
    assert upgrade["present"] is True
    assert "upgrade" in upgrade["powers"]


def test_trust_boundaries_detected_and_tied_to_taxonomy():
    tm = run_threat_model(Path("."), sources=_sources())
    valid = set(taxonomy_ids())
    by_name = {b["name"]: b for b in tm["trustBoundaries"]}

    expected = {
        "host imports / env calls",
        "cross-contract calls",
        "code-replacement / upgrade path",
        "external token interfaces",
    }
    assert expected <= set(by_name)

    for b in tm["trustBoundaries"]:
        assert b["category"] in valid
        assert b["categoryTitle"]
        assert b["severity"] in {"high", "medium", "low", "info"}
        # Every boundary in this contract is exercised, so all are present.
        assert b["present"] is True
        assert b["evidence"]

    upgrade = by_name["code-replacement / upgrade path"]
    assert upgrade["category"] == "upgrade-authority"
    assert any(e["context"] == "upgrade" for e in upgrade["evidence"])


def test_invariants_tied_to_taxonomy():
    tm = run_threat_model(Path("."), sources=_sources())
    valid = set(taxonomy_ids())
    inv_ids = {i["id"] for i in tm["invariants"]}
    assert {
        "inv-value-conservation",
        "inv-state-before-external-call",
        "inv-arithmetic-bounds",
        "inv-bounded-iteration",
    } <= inv_ids
    for inv in tm["invariants"]:
        assert inv["category"] in valid
        assert inv["statement"] and inv["rationale"]


def test_assumptions_enforced_flags():
    tm = run_threat_model(Path("."), sources=_sources())
    by_text = {a["assumption"]: a for a in tm["assumptions"]}
    assert len(by_text) == 4
    # checked_add is present -> overflow assumption reads as enforced.
    overflow = next(
        a for a in tm["assumptions"] if "overflow checks disabled" in a["assumption"]
    )
    assert overflow["enforcedInCode"] is True
    # An owner-gated pub fn exists -> entrypoint-gating assumption is enforced.
    gating = next(
        a for a in tm["assumptions"] if "callable by anyone" in a["assumption"]
    )
    assert gating["enforcedInCode"] is True


def test_quiet_contract_reports_absent_boundaries():
    plain = "pub fn get_balance(&self) -> u128 { self.balance }"
    tm = run_threat_model(Path("."), sources=_sources(plain))
    # Sections are always present (static), but boundaries flag absence.
    upgrade = next(
        b for b in tm["trustBoundaries"]
        if b["name"] == "code-replacement / upgrade path"
    )
    assert upgrade["present"] is False
    assert upgrade["evidence"] == []
    authority = next(
        a for a in tm["actors"] if a["name"] == "code-replacement authority"
    )
    assert authority["present"] is False


def test_init_scaffolds_threat_model_template(tmp_path):
    out = init_rust_wasm_output(tmp_path)
    assert "threat-model.json" in ARTEFACTS
    template = json.loads((out / "threat-model.json").read_text())
    assert set(template) == {"actors", "trustBoundaries", "invariants", "assumptions"}


def test_threat_model_command_writes_artefact(tmp_path, monkeypatch):
    from audit_core.cli import main

    prog = tmp_path / "contract"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(_CONTRACT)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rust-wasm-threat-model", str(prog), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "rust_wasm" / "threat-model.json").read_text())
    assert set(data) == {"actors", "trustBoundaries", "invariants", "assumptions"}
    assert any(a["name"] == "code-replacement authority" for a in data["actors"])
