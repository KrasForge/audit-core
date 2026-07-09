"""Tests for the Cairo one-command pipeline runner (`cairo-run`, part of #700)."""

from __future__ import annotations

import json
import sys

from audit_core.cairo.dynamic import prover

# A contract that exercises several detectors (unauthorised replace_class,
# l1_handler, missing caller checks) so the pipeline produces real findings.
_CONTRACT = """\
#[starknet::contract]
mod vault {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        total: felt252,
    }

    #[external(v0)]
    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        self.owner.write(new_owner);
    }

    #[external(v0)]
    fn upgrade(ref self: ContractState, new_class: ClassHash) {
        replace_class_syscall(new_class);
    }

    #[l1_handler]
    fn handle_deposit(ref self: ContractState, from_address: felt252, amount: felt252) {
        self.total.write(self.total.read() + amount);
    }
}
"""


def _pkg(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "vault.cairo").write_text(_CONTRACT)
    return tmp_path


def _run(argv, monkeypatch):
    from audit_core.cli import main

    # No snforge binary in CI: the prover degrades gracefully.
    monkeypatch.setattr(prover.shutil, "which", lambda name: None)
    monkeypatch.setattr(sys, "argv", argv)
    main()


class TestCli:
    def test_writes_all_artefacts_and_prints_summary(self, tmp_path, monkeypatch, capsys):
        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(["audit-core", "cairo-run", str(pkg), "--output-dir", str(out)], monkeypatch)

        cairo = out / "cairo"
        for name in (
            "fingerprint.json",
            "threat-model.json",
            "findings.json",
            "exploit-prep.json",
        ):
            assert (cairo / name).is_file(), name
            assert isinstance(json.loads((cairo / name).read_text()), dict)

        captured = capsys.readouterr().out
        assert "cairo-run:" in captured
        assert "artefacts" in captured
        assert "findings:" in captured
        assert "tools available:" in captured

    def test_bridges_findings_into_validated_shape(self, tmp_path, monkeypatch):
        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(["audit-core", "cairo-run", str(pkg), "--output-dir", str(out)], monkeypatch)

        bridged = json.loads((out / "cairo" / "validated-findings.json").read_text())
        assert bridged["pack"] == "cairo"
        assert "findings" in bridged and isinstance(bridged["findings"], list)

    def test_skip_tools_flag_tolerated(self, tmp_path, monkeypatch, capsys):
        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(
            ["audit-core", "cairo-run", str(pkg), "--skip-tools", "--output-dir", str(out)],
            monkeypatch,
        )
        assert (out / "cairo" / "cairo-prover.json").is_file()
        prover_payload = json.loads((out / "cairo" / "cairo-prover.json").read_text())
        assert prover_payload["available"] is False
        assert "tools available: none" in capsys.readouterr().out

    def test_default_output_dir_under_contract(self, tmp_path, monkeypatch):
        pkg = _pkg(tmp_path)
        _run(["audit-core", "cairo-run", str(pkg)], monkeypatch)
        assert (pkg / "audit-output" / "cairo" / "fingerprint.json").is_file()

    def test_prover_missing_binary_does_not_crash(self, tmp_path, monkeypatch):
        # shutil.which is monkeypatched to None inside _run; the pipeline must
        # still complete and write the detector findings.
        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(["audit-core", "cairo-run", str(pkg), "--output-dir", str(out)], monkeypatch)
        assert (out / "cairo" / "findings.json").is_file()


class TestArtefactRegistration:
    def test_generated_tree_validates(self, tmp_path, monkeypatch):
        from audit_core.validate import validate_audit_output

        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        _run(["audit-core", "cairo-run", str(pkg), "--output-dir", str(out)], monkeypatch)
        result = validate_audit_output(out)
        assert result["errorCount"] == 0
