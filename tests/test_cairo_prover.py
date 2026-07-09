"""Tests for the Cairo/Starknet formal / bounded-verification layer (p5, #656)."""

from __future__ import annotations

import json

from audit_core.cairo import artefacts
from audit_core.cairo.dynamic import prover

# The four p2 invariants as produced by
# ``audit_core.cairo.threat_model._build_invariants`` (all applicable here).
INVARIANTS = [
    {"id": "felt-arith-bounds", "statement": "value math stays in u256 bounds",
     "category": "felt-overflow", "severity": "high", "applies": True},
    {"id": "storage-layout-stable", "statement": "layout survives replace_class",
     "category": "storage-collision", "severity": "high", "applies": True},
    {"id": "message-nonce-monotonic", "statement": "message nonce is monotonic",
     "category": "l1l2-message-replay", "severity": "high", "applies": True},
    {"id": "no-unauthorized-replace-class", "statement": "replace_class is gated",
     "category": "upgrade-authority", "severity": "high", "applies": True},
]


def _pkg(tmp_path, text="#[starknet::contract]\nmod vault { fn replace_class() {} }\n"):
    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "vault.cairo").write_text(text)
    return tmp_path


class TestHarnessGeneration:
    def test_one_harness_per_invariant(self):
        harnesses = prover.generate_property_harnesses(INVARIANTS)
        assert set(harnesses) == {
            "prop_felt_arith_bounds.cairo",
            "prop_storage_layout_stable.cairo",
            "prop_message_nonce_monotonic.cairo",
            "prop_no_unauthorized_replace_class.cairo",
        }

    def test_harness_is_snforge_property_skeleton(self):
        src = prover.generate_property_harnesses(INVARIANTS)["prop_felt_arith_bounds.cairo"]
        assert "use snforge_std::" in src
        assert "#[test]" in src
        assert "#[fuzzer]" in src  # felt bounds is a fuzz property
        assert "fn prop_felt-arith-bounds" not in src  # dashes not allowed in Cairo idents
        assert "assert(" in src
        assert "// TODO" in src

    def test_fn_name_is_valid_identifier(self):
        src = prover.generate_property_harnesses(INVARIANTS)["prop_felt_arith_bounds.cairo"]
        # invariant id dashes are sanitised to underscores in the fn name
        assert "fn prop_felt_arith_bounds(a: u256, b: u256)" in src

    def test_storage_and_replace_class_properties(self):
        harnesses = prover.generate_property_harnesses(INVARIANTS)
        storage = harnesses["prop_storage_layout_stable.cairo"]
        assert "replace_class" in storage
        assert "storage layout" in storage.lower()
        replace = harnesses["prop_no_unauthorized_replace_class.cairo"]
        assert "owner" in replace.lower()

    def test_message_replay_property(self):
        src = prover.generate_property_harnesses(INVARIANTS)["prop_message_nonce_monotonic.cairo"]
        assert "replay" in src.lower()
        assert "nonce" in src.lower()

    def test_non_applicable_invariant_skipped(self):
        invs = [
            {"id": "felt-arith-bounds", "category": "felt-overflow", "applies": True},
            {"id": "storage-layout-stable", "category": "storage-collision",
             "applies": False},
        ]
        harnesses = prover.generate_property_harnesses(invs)
        assert set(harnesses) == {"prop_felt_arith_bounds.cairo"}

    def test_unknown_invariant_uses_default_recipe(self):
        invs = [{"id": "brand-new", "category": "mystery", "applies": True}]
        src = prover.generate_property_harnesses(invs)["prop_brand_new.cairo"]
        assert "#[test]" in src
        assert "// TODO" in src


class TestRunProver:
    def test_skip_tools_generates_but_does_not_run(self, tmp_path):
        out = tmp_path / "audit-output"
        res = prover.run_prover(_pkg(tmp_path), invariants=INVARIANTS,
                                output_dir=out, skip_tools=True)
        assert res["available"] is False
        assert res["ran"] is False
        assert res["skippedReason"] == "skipped (--skip-tools)"
        assert res["harnessesGenerated"] == 4
        written = sorted(p.name for p in (out / "cairo" / "prover").glob("*.cairo"))
        assert len(written) == 4

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: None)
        res = prover.run_prover(_pkg(tmp_path), invariants=INVARIANTS)
        assert res["available"] is False
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_mocked_success_path(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: "/usr/bin/snforge")

        class _Proc:
            returncode = 0
            stdout = "[PASS] prover::prop_felt_arith_bounds\nTests: 4 passed, 0 failed\n"
            stderr = ""

        monkeypatch.setattr(prover, "run", lambda *a, **k: _Proc())
        res = prover.run_prover(_pkg(tmp_path), invariants=INVARIANTS,
                                output_dir=tmp_path / "out")
        assert res["available"] is True
        assert res["ran"] is True
        assert res["ok"] is True
        assert res["findings"] == []

    def test_mocked_violation_becomes_finding(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: "/usr/bin/snforge")

        class _Proc:
            returncode = 1
            stdout = "[FAIL] prover::prop_storage_layout_stable\nFailure data: 'layout drifted'\n"
            stderr = ""

        monkeypatch.setattr(prover, "run", lambda *a, **k: _Proc())
        res = prover.run_prover(_pkg(tmp_path), invariants=INVARIANTS)
        assert res["available"] is True
        assert res["ok"] is False
        assert res["findings"]
        assert res["findings"][0]["detector"] == "cairo.prover"

    def test_invariants_default_to_threat_model(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: None)
        # replace_class in source => storage + upgrade invariants apply
        res = prover.run_prover(_pkg(tmp_path))
        assert res["harnessesGenerated"] >= 1
        ids = {h["invariant"] for h in res["harnesses"]}
        assert "felt-arith-bounds" in ids

    def test_toolspec_registered(self):
        import audit_core.cairo.integrations  # noqa: F401
        from audit_core.cairo import toolspec

        assert any(t.name == "cairo-prover" for t in toolspec.all_tools())


class TestCli:
    def test_cli_reads_threat_model_and_writes_payload(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        (out / "cairo").mkdir(parents=True)
        (out / "cairo" / "threat-model.json").write_text(
            json.dumps({"invariants": INVARIANTS})
        )
        monkeypatch.setattr(prover.shutil, "which", lambda name: None)
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "cairo-prove", str(pkg), "--output-dir", str(out)],
        )
        main()
        data = json.loads((out / "cairo" / "cairo-prover.json").read_text())
        assert data["framework"] == "starknet-foundry"
        assert data["backend"] == "snforge"
        assert data["harnessesGenerated"] == 4
        assert (out / "cairo" / "prover").is_dir()

    def test_cli_regenerates_invariants_when_no_threat_model(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        pkg = _pkg(tmp_path)
        out = tmp_path / "out"
        monkeypatch.setattr(prover.shutil, "which", lambda name: None)
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "cairo-prove", str(pkg), "--skip-tools", "--output-dir", str(out)],
        )
        main()
        assert (out / "cairo" / "cairo-prover.json").is_file()


class TestArtefactRegistration:
    def test_registered_in_artefacts(self):
        assert "cairo-prover.json" in artefacts.ARTEFACTS

    def test_init_scaffolds_prover(self, tmp_path):
        out = artefacts.init_cairo_output(tmp_path)
        assert (out / "cairo-prover.json").is_file()

    def test_generated_payload_validates(self, tmp_path):
        from audit_core.validate import validate_audit_output

        out_dir = tmp_path / "audit-output"
        artefacts.init_cairo_output(out_dir)
        payload = prover.run_prover(_pkg(tmp_path), invariants=INVARIANTS,
                                    output_dir=out_dir, skip_tools=True)
        (out_dir / "cairo" / "cairo-prover.json").write_text(json.dumps(payload, indent=2))
        result = validate_audit_output(out_dir)
        assert result["errorCount"] == 0
