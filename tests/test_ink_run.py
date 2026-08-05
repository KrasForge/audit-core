"""Tests for the ink! one-command pipeline runner (``ink-run``, #700)."""

from __future__ import annotations

import json

# A small vault that trips several detectors: a payable deposit ignoring the
# transferred value, an ungated set_code_hash upgrade, a cross-contract call and
# a value-moving withdraw.
LIB = '''
#[ink::contract]
mod vault {
    #[ink(storage)]
    pub struct Vault { owner: AccountId, total: Balance }

    impl Vault {
        #[ink(constructor)]
        pub fn new() -> Self { Self { owner: Self::env().caller(), total: 0 } }

        #[ink(message, payable)]
        pub fn deposit(&mut self) { self.total += 1; }

        #[ink(message)]
        pub fn upgrade(&mut self, hash: Hash) {
            self.env().set_code_hash(&hash).unwrap();
        }

        #[ink(message)]
        pub fn withdraw(&mut self, amount: Balance) {
            self.env().transfer(self.env().caller(), amount).unwrap();
        }
    }
}
'''


def _pkg(tmp_path):
    pkg = tmp_path / "contract"
    (pkg / "src").mkdir(parents=True)
    (pkg / "src" / "lib.rs").write_text(LIB)
    (pkg / "Cargo.toml").write_text('[dependencies]\nink = "4.3"\n')
    return pkg


def _run(tmp_path, monkeypatch, extra=None):
    import sys

    from audit_core.cli import main

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    argv = ["audit-core", "ink-run", str(pkg), "--output-dir", str(out)]
    if extra:
        argv.extend(extra)
    monkeypatch.setattr(sys, "argv", argv)
    main()
    return out / "ink"


class TestArtefacts:
    def test_core_artefacts_written(self, tmp_path, monkeypatch):
        # No kani binary needed: --skip-tools keeps the run hermetic.
        ink = _run(tmp_path, monkeypatch, ["--skip-tools"])
        for name in (
            "fingerprint.json",
            "threat-model.json",
            "findings.json",
            "exploit-prep.json",
        ):
            assert (ink / name).is_file(), name

    def test_findings_have_expected_shape(self, tmp_path, monkeypatch):
        ink = _run(tmp_path, monkeypatch, ["--skip-tools"])
        payload = json.loads((ink / "findings.json").read_text())
        assert isinstance(payload["findings"], list)
        assert isinstance(payload["counts"], dict)

    def test_exploit_prep_scaffolds(self, tmp_path, monkeypatch):
        ink = _run(tmp_path, monkeypatch, ["--skip-tools"])
        prep = json.loads((ink / "exploit-prep.json").read_text())
        assert prep["framework"] == "ink"
        assert isinstance(prep["candidates"], list)

    def test_bridge_writes_validated_findings(self, tmp_path, monkeypatch):
        ink = _run(tmp_path, monkeypatch, ["--skip-tools"])
        bridged = json.loads((ink / "validated-findings.json").read_text())
        assert bridged["pack"] == "ink"
        assert isinstance(bridged["findings"], list)

    def test_no_bridge_flag_skips_validated_findings(self, tmp_path, monkeypatch):
        ink = _run(tmp_path, monkeypatch, ["--skip-tools", "--no-bridge"])
        assert not (ink / "validated-findings.json").exists()


class TestSummary:
    def test_summary_printed(self, tmp_path, monkeypatch, capsys):
        # `kaniAvailable` reports whether the binary is on PATH, which
        # `--skip-tools` does not change — so asserting False here only held on
        # a machine without kani. Make its absence the fixture, the same way
        # TestKaniTolerance does.
        import shutil

        real_which = shutil.which
        monkeypatch.setattr(
            shutil, "which",
            lambda name, *a, **k: None if "kani" in name else real_which(name, *a, **k),
        )
        _run(tmp_path, monkeypatch, ["--skip-tools"])
        out = capsys.readouterr().out
        assert "ink-run summary" in out
        # machine-readable trailer is valid JSON with the run metadata
        blob = out[out.index("{"):]
        data = json.loads(blob)
        assert "fingerprint.json" in data["artefacts"]
        assert "findings.json" in data["artefacts"]
        assert data["kaniAvailable"] is False


class TestKaniTolerance:
    def test_tolerates_missing_kani_via_monkeypatch(self, tmp_path, monkeypatch):
        # Even without --skip-tools the run must not blow up when the kani
        # binary is absent; run_kani degrades gracefully.
        import shutil

        real_which = shutil.which
        monkeypatch.setattr(
            shutil, "which",
            lambda name, *a, **k: None if "kani" in name else real_which(name, *a, **k),
        )
        ink = _run(tmp_path, monkeypatch)
        assert (ink / "kani.json").is_file()
        kani = json.loads((ink / "kani.json").read_text())
        assert kani["available"] is False
