"""Tests for the TON dynamic-analysis harness generator (#1685).

The TON parity of the Solana Trident / Soroban Kani harness generators: turns
the p2 threat-model invariants into property/invariant-shaped ``@ton/sandbox``
``*.spec.ts`` scaffolds. Exercises the generator directly (well-formed scaffold
+ expected markers), the ``ton-dynamic`` CLI wiring (artefact + graceful
degradation when ``blueprint`` is absent), the offline output parser, and the
``ton-run`` pipeline step. Mirrors ``test_solana_dyn_trident`` /
``test_soroban_kani`` and the TON pack test style in ``test_ton_pack``.
"""

from __future__ import annotations

import argparse
import json

from audit_core.ton.dynamic import sandbox
from audit_core.ton.dynamic.sandbox import (
    generate_harness,
    parse_violations,
    run_dynamic,
    write_harness,
)

# A couple of invariants shaped like the p2 threat-model output.
_INVARIANTS = [
    {
        "id": "inv-value-conservation",
        "statement": "Total TON value accounted equals credited positions.",
        "category": "native-value-accounting",
        "severity": "high",
    },
    {
        "id": "inv-replay-protection",
        "statement": "recv_external checks a seqno before accept_message().",
        "category": "replay-seqno",
        "severity": "high",
    },
]

# A FunC contract that trips the fingerprint entrypoint + send signals so the
# threat model derives applicable invariants for the self-sourcing path.
_CONTRACT = (
    "() recv_internal(int bal, int v, cell f, slice b) impure {\n"
    "    send_raw_message(begin_cell().end_cell(), 0);\n"
    "}\n"
)


def _write_contract(root):
    program = root / "contract"
    program.mkdir(parents=True)
    (program / "main.fc").write_text(_CONTRACT)
    return program


class TestGenerator:
    def test_one_spec_per_invariant(self):
        files = generate_harness(_INVARIANTS)
        assert set(files) == {
            "holds_inv_value_conservation.spec.ts",
            "holds_inv_replay_protection.spec.ts",
        }

    def test_scaffold_is_well_formed_sandbox_spec(self):
        spec = generate_harness(_INVARIANTS)["holds_inv_value_conservation.spec.ts"]
        # @ton/sandbox scaffold markers.
        assert "from '@ton/sandbox'" in spec
        assert "@ton/test-utils" in spec
        assert "Blockchain.create()" in spec
        assert "TreasuryContract" in spec
        # property/invariant-shaped: randomized rounds + invariant assertion.
        assert "const ROUNDS" in spec
        assert "for (let round" in spec
        assert "describe('invariant: inv-value-conservation'" in spec
        # clear TODO-marked wiring spots.
        assert "// TODO" in spec
        assert "=== DRIVE ===" in spec
        assert "=== ASSERT INVARIANT ===" in spec
        # category-specific drive hint woven in.
        assert "msg_value" in spec

    def test_invariant_statement_and_entrypoints_woven_in(self):
        files = generate_harness(_INVARIANTS, ["recv_internal", "recv_external"])
        spec = files["holds_inv_replay_protection.spec.ts"]
        assert "seqno" in spec
        assert "recv_internal, recv_external" in spec

    def test_write_harness(self, tmp_path):
        written = write_harness(_INVARIANTS, tmp_path / "dyn")
        assert {p.name for p in written} == {
            "holds_inv_value_conservation.spec.ts",
            "holds_inv_replay_protection.spec.ts",
        }
        for p in written:
            assert p.is_file()

    def test_empty_invariants_generate_nothing(self):
        assert generate_harness([]) == {}

    def test_colliding_ids_get_unique_names(self):
        dupes = [
            {"id": "inv-x", "statement": "a", "category": "reentrancy"},
            {"id": "inv/x", "statement": "b", "category": "reentrancy"},
        ]
        files = generate_harness(dupes)
        assert len(files) == 2  # slugs collide -> disambiguated


class TestParseViolations:
    def test_seeded_test_failure_is_caught_offline(self):
        out = (
            "  ✕ invariant: inv-value-conservation holds_inv_value_conservation\n"
            "  ● should conserve value\n"
        )
        violations = parse_violations(out)
        messages = {v["message"] for v in violations}
        assert any("holds_inv_value_conservation" in m for m in messages)
        assert all(v["kind"] == "test-failure" for v in violations)

    def test_nonzero_tvm_exit_code_is_caught(self):
        violations = parse_violations("compute phase exit code: 37\n")
        assert violations and violations[0]["kind"] == "tvm-exit"

    def test_clean_output_has_no_violations(self):
        assert parse_violations("Tests: 3 passed\nexit code: 0\n") == []


class TestRunDynamicDegraded:
    def test_scaffold_written_when_binary_absent(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        payload = run_dynamic(program, output_dir=out, skip_tools=False)

        assert payload["pack"] == "ton"
        assert payload["available"] is False
        assert payload["ran"] is False
        assert "not found" in payload["skippedReason"]
        # Harnesses derived from the pack's own threat-model invariants.
        assert payload["harnesses"]
        assert list((out / "ton" / "dynamic").glob("*.spec.ts"))

    def test_skip_tools_is_graceful(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/blueprint")
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        payload = run_dynamic(program, output_dir=out, skip_tools=True)
        assert payload["available"] is True
        assert payload["ran"] is False
        assert payload["skippedReason"] == "skipped (--skip-tools)"

    def test_mocked_failure_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = "  ● invariant: inv-value-conservation > should hold\n"
            stderr = ""

        monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/blueprint")
        monkeypatch.setattr(sandbox, "run", lambda *a, **k: _Proc())
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        payload = run_dynamic(program, output_dir=out, skip_tools=False)
        assert payload["ran"] is True
        assert payload["ok"] is False
        assert payload["findings"]
        assert payload["findings"][0]["detector"] == "ton.dynamic"

    def test_explicit_invariants_override_self_sourcing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        payload = run_dynamic(
            program, invariants=_INVARIANTS, entrypoints=[], output_dir=out,
        )
        assert [h["id"] for h in payload["harnesses"]] == [
            "inv-value-conservation",
            "inv-replay-protection",
        ]


class TestCli:
    def _run(self, argv):
        from audit_core.ton.cli import register

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers()
        register(sub)
        args = parser.parse_args(argv)
        args.func(args)

    def test_ton_dynamic_via_cli(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        self._run(["ton-dynamic", str(program), "--output-dir", str(out)])

        dyn = out / "ton" / "dynamic.json"
        assert dyn.is_file()
        payload = json.loads(dyn.read_text())
        assert payload["tool"] == "blueprint test (@ton/sandbox)"
        assert payload["available"] is False
        assert list((out / "ton" / "dynamic").glob("*.spec.ts"))

    def test_ton_run_includes_dynamic_step(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        self._run(["ton-run", str(program), "--output-dir", str(out), "--skip-tools"])

        assert (out / "ton" / "dynamic.json").is_file()
        summary = json.loads((out / "ton" / "run-summary.json").read_text())
        assert "dynamic.json" in summary["artefacts"]
