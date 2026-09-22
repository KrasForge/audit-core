"""Tests for Phase 2.5 — VM semantic diff."""

from __future__ import annotations

import argparse
import json
import re

import pytest

from audit_core.models import (
    ChainSemanticProfile,
    SemanticMismatch,
    SuggestedHarness,
    SuggestedInvariant,
    VmSemanticDiffInput,
    VmSemanticDiffReport,
)
from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
    _CATEGORIES,
    _CATEGORY_FIELD,
    _compute_risk_summary,
    _default_comparator,
    _escape_cell,
    _fields_match,
    _generate_harnesses,
    _generate_invariants,
    _normalise,
    _render_markdown,
    build_vm_semantic_diff,
    build_vm_semantic_diff_from_names,
    get_framework_profile,
    list_framework_profiles,
    register_comparator,
    register_framework_profile,
)

# ── Model tests ────────────────────────────────────────────────────────


class TestModels:
    def test_chain_semantic_profile_defaults(self):
        p = ChainSemanticProfile()
        assert p.chain == ""
        assert p.addressFormat == ""
        assert p.notes == ""

    def test_semantic_mismatch_defaults(self):
        m = SemanticMismatch()
        assert m.id == ""
        assert m.riskScore == 0.0
        assert m.invariants == []
        assert m.testIdeas == []

    def test_suggested_invariant_defaults(self):
        inv = SuggestedInvariant()
        assert inv.mismatchId == ""

    def test_suggested_harness_defaults(self):
        h = SuggestedHarness()
        assert h.testStrategy == ""

    def test_vm_semantic_diff_input_defaults(self):
        inp = VmSemanticDiffInput()
        assert inp.source.chain == ""
        assert inp.dest.chain == ""

    def test_vm_semantic_diff_report_to_dict(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="A"),
            dest=ChainSemanticProfile(chain="B"),
            mismatches=[SemanticMismatch(id="VM-DIFF-001", category="auth")],
            riskSummary="test",
        )
        d = r.to_dict()
        assert d["source"]["chain"] == "A"
        assert d["dest"]["chain"] == "B"
        assert len(d["mismatches"]) == 1
        assert d["mismatches"][0]["id"] == "VM-DIFF-001"

    def test_report_roundtrip_json(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="EVM"),
            dest=ChainSemanticProfile(chain="Soroban"),
        )
        s = json.dumps(r.to_dict())
        parsed = json.loads(s)
        assert parsed["source"]["chain"] == "EVM"


# ── Normalisation tests ───────────────────────────────────────────────


class TestNormalisation:
    def test_normalise_strips_whitespace(self):
        assert _normalise("  foo  ") == "foo"

    def test_normalise_lowercases(self):
        assert _normalise("FOO") == "foo"

    def test_fields_match_case_insensitive(self):
        assert _fields_match("MSG.SENDER", "msg.sender")

    def test_fields_match_whitespace(self):
        assert _fields_match("  gas  ", "gas")

    def test_fields_no_match(self):
        assert not _fields_match("gas", "resource fees")


# ── Framework registry tests ──────────────────────────────────────────


class TestFrameworkRegistry:
    def test_builtin_profiles_exist(self):
        names = list_framework_profiles()
        assert "evm" in names
        assert "soroban" in names
        assert "cosmwasm" in names
        assert "solana" in names

    def test_get_existing_profile(self):
        p = get_framework_profile("evm")
        assert p is not None
        assert p.chain == "EVM"

    def test_get_nonexistent_profile(self):
        assert get_framework_profile("nonexistent-chain") is None

    def test_get_case_insensitive(self):
        p = get_framework_profile("EVM")
        assert p is not None
        assert p.chain == "EVM"

    def test_register_custom_profile(self):
        custom = ChainSemanticProfile(chain="TestChain", addressFormat="custom")
        register_framework_profile("test-chain", custom)
        p = get_framework_profile("test-chain")
        assert p is not None
        assert p.addressFormat == "custom"

    def test_evm_profile_fields_populated(self):
        p = get_framework_profile("evm")
        assert p is not None
        for cat in _CATEGORIES:
            fn = _CATEGORY_FIELD[cat]
            assert getattr(p, fn), f"EVM profile missing {fn}"

    def test_soroban_profile_fields_populated(self):
        p = get_framework_profile("soroban")
        assert p is not None
        for cat in _CATEGORIES:
            fn = _CATEGORY_FIELD[cat]
            assert getattr(p, fn), f"Soroban profile missing {fn}"


# ── Default comparator tests ─────────────────────────────────────────


class TestDefaultComparator:
    def test_match_returns_empty(self):
        src = ChainSemanticProfile(addressFormat="20-byte hex")
        dst = ChainSemanticProfile(addressFormat="20-byte hex")
        result = _default_comparator(src, dst, "address", 1)
        assert result == []

    def test_mismatch_returns_one(self):
        src = ChainSemanticProfile(chain="EVM", addressFormat="20-byte hex")
        dst = ChainSemanticProfile(chain="Soroban", addressFormat="32-byte Ed25519")
        result = _default_comparator(src, dst, "address", 1)
        assert len(result) == 1
        assert result[0].category == "address"

    def test_empty_src_skips(self):
        src = ChainSemanticProfile(addressFormat="")
        dst = ChainSemanticProfile(addressFormat="32-byte")
        result = _default_comparator(src, dst, "address", 1)
        assert result == []

    def test_empty_dst_skips(self):
        src = ChainSemanticProfile(addressFormat="20-byte")
        dst = ChainSemanticProfile(addressFormat="")
        result = _default_comparator(src, dst, "address", 1)
        assert result == []

    def test_normalised_match_no_mismatch(self):
        src = ChainSemanticProfile(authModel="msg.sender")
        dst = ChainSemanticProfile(authModel="  MSG.SENDER  ")
        result = _default_comparator(src, dst, "auth", 1)
        assert result == []

    def test_mismatch_has_risk_score(self):
        src = ChainSemanticProfile(chain="A", integerModel="uint256")
        dst = ChainSemanticProfile(chain="B", integerModel="i128")
        result = _default_comparator(src, dst, "integers", 1)
        assert len(result) == 1
        assert result[0].riskScore > 0

    def test_mismatch_confidence_observed_for_known(self):
        evm = get_framework_profile("evm")
        soroban = get_framework_profile("soroban")
        result = _default_comparator(evm, soroban, "auth", 1)
        assert len(result) == 1
        assert result[0].confidence == "observed"

    def test_mismatch_confidence_heuristic_for_unknown(self):
        src = ChainSemanticProfile(chain="Custom1", authModel="a")
        dst = ChainSemanticProfile(chain="Custom2", authModel="b")
        result = _default_comparator(src, dst, "auth", 1)
        assert len(result) == 1
        assert result[0].confidence == "heuristic"


# ── Identical profiles → zero mismatches ─────────────────────────────


class TestIdenticalProfiles:
    def test_identical_evm_evm(self):
        # This used to assert the defect: a self-comparison returned
        # "low cross-chain semantic risk". Zero mismatches from one profile
        # compared with itself is guaranteed, not measured. (#3697)
        evm = get_framework_profile("evm")
        inp = VmSemanticDiffInput(source=evm, dest=evm)
        report = build_vm_semantic_diff(inp)
        assert report.mismatches == []
        assert report.riskSummary.startswith("unknown:")

    def test_identical_soroban_soroban(self):
        sor = get_framework_profile("soroban")
        inp = VmSemanticDiffInput(source=sor, dest=sor)
        report = build_vm_semantic_diff(inp)
        assert report.mismatches == []

    def test_identical_from_names(self):
        report = build_vm_semantic_diff_from_names("evm", "evm")
        assert report.mismatches == []

    def test_identical_invariants_empty(self):
        evm = get_framework_profile("evm")
        inp = VmSemanticDiffInput(source=evm, dest=evm)
        report = build_vm_semantic_diff(inp)
        assert report.suggestedInvariants == []
        assert report.suggestedHarnesses == []


# ── EVM vs Soroban → flags known mismatches ──────────────────────────


class TestEvmVsSoroban:
    @pytest.fixture()
    def report(self):
        return build_vm_semantic_diff_from_names("evm", "soroban")

    def test_has_mismatches(self, report):
        assert len(report.mismatches) > 0

    def test_known_categories_flagged(self, report):
        cats = {m.category for m in report.mismatches}
        # These should always differ between EVM and Soroban
        assert "auth" in cats
        assert "storage" in cats
        assert "callback" in cats
        assert "address" in cats
        assert "integers" in cats

    def test_mismatches_have_sequential_ids(self, report):
        for i, m in enumerate(report.mismatches, 1):
            assert m.id == f"VM-DIFF-{i:03d}"

    def test_mismatches_have_invariants(self, report):
        for m in report.mismatches:
            assert len(m.invariants) > 0

    def test_mismatches_have_test_ideas(self, report):
        for m in report.mismatches:
            assert len(m.testIdeas) > 0

    def test_suggested_invariants_generated(self, report):
        assert len(report.suggestedInvariants) > 0

    def test_suggested_harnesses_generated(self, report):
        assert len(report.suggestedHarnesses) > 0

    def test_risk_summary_not_empty(self, report):
        assert report.riskSummary
        assert "heuristic" in report.riskSummary.lower()

    def test_source_preserved(self, report):
        assert report.source.chain == "EVM"

    def test_dest_preserved(self, report):
        assert report.dest.chain == "Soroban"

    def test_confidence_is_observed(self, report):
        for m in report.mismatches:
            assert m.confidence == "observed"


# ── Missing fields → graceful handling ───────────────────────────────


class TestMissingFields:
    def test_empty_profiles_no_crash(self):
        inp = VmSemanticDiffInput(
            source=ChainSemanticProfile(),
            dest=ChainSemanticProfile(),
        )
        report = build_vm_semantic_diff(inp)
        assert report.mismatches == []

    def test_partial_source_no_crash(self):
        src = ChainSemanticProfile(chain="X", authModel="custom-auth")
        dst = ChainSemanticProfile()
        inp = VmSemanticDiffInput(source=src, dest=dst)
        report = build_vm_semantic_diff(inp)
        # No crash; auth won't flag because dest is empty
        assert all(m.category != "auth" for m in report.mismatches)

    def test_partial_dest_no_crash(self):
        src = ChainSemanticProfile()
        dst = ChainSemanticProfile(chain="Y", storageModel="kv store")
        inp = VmSemanticDiffInput(source=src, dest=dst)
        report = build_vm_semantic_diff(inp)
        assert all(m.category != "storage" for m in report.mismatches)


# ── Unregistered chain degrades, never crashes (#3855) ─────────────────


class TestUnregisteredChainSkips:
    """An unprofiled chain name is a recorded skip, not a traceback. (#3855)

    Reported from a Phase 2 run on a bridge whose two build roots are EVM and
    TVM: `vm-diff --source-chain evm --dest-chain tron` raised `ValueError` out
    through `main()`, so the run exited 1 with no artifact and no ledger row,
    and `phase_status` could not tell "did not apply" from "crashed" from
    "never run". These pin the degradation, NOT a TVM profile: `tron` stays
    unregistered on purpose, because a fabricated VM profile would make the
    diff report confident mismatches against semantics nobody researched.
    """

    def test_unknown_dest_chain_returns_skipped_report(self):
        report = build_vm_semantic_diff_from_names("evm", "tron")
        assert report.skippedReason
        assert "'tron'" in report.skippedReason
        assert report.mismatches == []

    def test_unknown_source_chain_returns_skipped_report(self):
        report = build_vm_semantic_diff_from_names("tron", "evm")
        assert report.skippedReason
        assert "'tron'" in report.skippedReason
        assert report.mismatches == []

    def test_skip_reason_enumerates_the_registered_set(self):
        report = build_vm_semantic_diff_from_names("evm", "tron")
        for name in list_framework_profiles():
            assert name in report.skippedReason

    def test_both_chains_unknown_names_both(self):
        report = build_vm_semantic_diff_from_names("tron", "ton")
        assert "'tron'" in report.skippedReason
        assert "'ton'" in report.skippedReason

    def test_requested_names_are_recorded_without_inventing_semantics(self):
        report = build_vm_semantic_diff_from_names("evm", "tron")
        assert report.dest.chain == "tron"
        # Every semantic field stays empty: the placeholder records the request,
        # it does not model the VM.
        assert report.dest.addressFormat == ""
        assert report.dest.integerModel == ""
        assert report.source.chain == "EVM"

    def test_skip_is_written_to_the_artifact_and_the_markdown(self, tmp_path):
        report = build_vm_semantic_diff_from_names(
            "evm", "tron", output_dir=tmp_path,
        )
        raw = (tmp_path / "raw" / "vm-semantic-diff.txt").read_text()
        assert "Skipped:" in raw
        assert "skippedReason" in report.to_dict()
        assert report.to_dict()["skippedReason"] == report.skippedReason

    def test_deliverable_markdown_states_the_skip(self):
        from audit_core.render import render

        report = build_vm_semantic_diff_from_names("evm", "tron")
        md = render("vm-semantic-diff.json", report.to_dict())
        assert "Skipped:" in md

    def test_cli_writes_an_artifact_and_does_not_raise(self, tmp_path):
        from audit_core.cli import _cmd_vm_semantic_diff

        args = argparse.Namespace(
            input_file=None,
            output_format="both",
            framework=None,
            strict=False,
            skip_markdown=False,
            repo=tmp_path,
            source_chain="evm",
            dest_chain="tron",
            output_dir=tmp_path / "out",
        )
        _cmd_vm_semantic_diff(args)
        written = (tmp_path / "out" / "p2_threat_modeling"
                   / "vm-semantic-diff.json")
        body = json.loads(written.read_text())
        assert body["skippedReason"]
        assert body["mismatches"] == []

    def test_skipped_artifact_reads_as_a_ledger_skip(self, tmp_path):
        """The recorder maps `skippedReason` to ledger `skipped`. (#3855)"""
        from audit_core.phase_closure import (
            note_artifact_decision,
            reset_decisions,
            undecided_reason,
        )

        report = build_vm_semantic_diff_from_names("evm", "tron")
        reset_decisions()
        note_artifact_decision("vm-semantic-diff.json", report.to_dict())
        assert undecided_reason()
        reset_decisions()

    def test_two_known_chains_are_unchanged(self):
        report = build_vm_semantic_diff_from_names("evm", "solana")
        assert report.skippedReason == ""
        assert report.mismatches

    def test_help_text_names_the_registered_set(self):
        """`--help` must not drift from the registry. (#3855)

        The old help said "e.g. evm, soroban, cosmwasm, solana", which reads as
        an open-ended example when it is in fact the entire registry, so an
        operator had no way to learn the set except by crashing the tool.
        """
        import contextlib
        import io

        from audit_core.cli import build_parser

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), pytest.raises(SystemExit):
            build_parser().parse_args(["vm-diff", "--help"])
        text = buf.getvalue()
        # The four built-ins, spelled out rather than read from the live
        # registry: other tests in this module call
        # `register_framework_profile` and leave their fixtures behind.
        for name in ("cosmwasm", "evm", "solana", "soroban"):
            assert name in list_framework_profiles()
            assert name in text, f"{name} is registered but --help omits it"


# ── Normalisation avoids false positives ─────────────────────────────


class TestNormalisationNoFalsePositives:
    def test_case_difference_not_flagged(self):
        src = ChainSemanticProfile(chain="A", authModel="msg.sender")
        dst = ChainSemanticProfile(chain="B", authModel="MSG.SENDER")
        inp = VmSemanticDiffInput(source=src, dest=dst)
        report = build_vm_semantic_diff(inp)
        auth_mismatches = [m for m in report.mismatches if m.category == "auth"]
        assert auth_mismatches == []

    def test_whitespace_difference_not_flagged(self):
        src = ChainSemanticProfile(chain="A", feeModel="gas")
        dst = ChainSemanticProfile(chain="B", feeModel="  gas  ")
        inp = VmSemanticDiffInput(source=src, dest=dst)
        report = build_vm_semantic_diff(inp)
        fee_mismatches = [m for m in report.mismatches if m.category == "fees"]
        assert fee_mismatches == []


# ── Custom comparator registration ───────────────────────────────────


class TestCustomComparator:
    def test_custom_comparator_replaces_default(self):
        def always_match(src, dst, cat, idx):
            return []  # never flag

        register_comparator("address", always_match)
        try:
            src = ChainSemanticProfile(chain="A", addressFormat="abc")
            dst = ChainSemanticProfile(chain="B", addressFormat="xyz")
            inp = VmSemanticDiffInput(source=src, dest=dst)
            report = build_vm_semantic_diff(inp)
            addr_mismatches = [m for m in report.mismatches if m.category == "address"]
            assert addr_mismatches == []
        finally:
            # Clean up: remove custom comparator so other tests use default
            from audit_core.phases.p2_threat_modeling.vm_semantic_diff import _COMPARATORS
            _COMPARATORS.pop("address", None)


# ── Risk scoring tests ───────────────────────────────────────────────


class TestRiskScoring:
    def test_no_mismatches_low_risk(self):
        s = _compute_risk_summary([])
        assert "no mismatch" in s.lower() or "low" in s.lower()

    def test_high_risk_detected(self):
        m = SemanticMismatch(riskScore=0.9)
        s = _compute_risk_summary([m])
        assert "HIGH" in s

    def test_medium_risk(self):
        m = SemanticMismatch(riskScore=0.6)
        s = _compute_risk_summary([m])
        assert "MEDIUM" in s

    def test_low_risk_all_below_threshold(self):
        m = SemanticMismatch(riskScore=0.3)
        s = _compute_risk_summary([m])
        assert "LOW" in s

    def test_heuristic_label_present(self):
        m = SemanticMismatch(riskScore=0.5)
        s = _compute_risk_summary([m])
        assert "heuristic" in s.lower()


# ── Invariant / harness generation tests ─────────────────────────────


class TestGeneration:
    def test_invariants_from_mismatches(self):
        m = SemanticMismatch(
            id="VM-DIFF-001", category="auth",
            invariants=["check auth", "verify sender"],
        )
        invs = _generate_invariants([m])
        assert len(invs) == 2
        assert invs[0].mismatchId == "VM-DIFF-001"

    def test_harnesses_from_mismatches(self):
        m = SemanticMismatch(
            id="VM-DIFF-001", category="auth",
            testIdeas=["fuzz auth boundaries"],
        )
        harnesses = _generate_harnesses([m])
        assert len(harnesses) == 1
        assert harnesses[0].mismatchId == "VM-DIFF-001"

    def test_empty_mismatches_empty_output(self):
        assert _generate_invariants([]) == []
        assert _generate_harnesses([]) == []


# ── Markdown rendering tests ─────────────────────────────────────────


class TestMarkdownRendering:
    def test_render_contains_header(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="EVM"),
            dest=ChainSemanticProfile(chain="Soroban"),
        )
        md = _render_markdown(r)
        assert "# VM Semantic Diff Report" in md

    def test_render_contains_env_table(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="EVM", authModel="msg.sender"),
            dest=ChainSemanticProfile(chain="Soroban", authModel="require_auth()"),
        )
        md = _render_markdown(r)
        assert "Environment Summary" in md
        assert "msg.sender" in md
        assert "require_auth()" in md

    def test_render_no_mismatches_says_so(self):
        # A report that actually compared two profiles and found nothing still
        # says so. An EMPTY report used to render the same line, which is the
        # defect the sibling test below pins. (#3697)
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="A", authModel="msg.sender"),
            dest=ChainSemanticProfile(chain="B", authModel="msg.sender"),
        )
        md = _render_markdown(r)
        assert "No semantic mismatches detected" in md

    def test_render_empty_report_is_unknown_not_clean(self):
        md = _render_markdown(VmSemanticDiffReport())
        assert "No semantic mismatches detected" not in md
        assert "unknown:" in md

    def test_render_with_mismatches_has_table(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="EVM"),
            dest=ChainSemanticProfile(chain="Soroban"),
            mismatches=[SemanticMismatch(
                id="VM-DIFF-001", category="auth",
                riskScore=0.9, confidence="observed",
                difference="auth model differs",
            )],
        )
        md = _render_markdown(r)
        assert "VM-DIFF-001" in md
        assert "auth" in md

    def test_render_high_risk_clusters(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="EVM"),
            dest=ChainSemanticProfile(chain="Soroban"),
            mismatches=[SemanticMismatch(
                id="VM-DIFF-001", category="callback",
                riskScore=0.9, confidence="observed",
                difference="reentrancy differs",
                sourceEnv="EVM: reentrancy possible",
                destEnv="Soroban: no reentrancy",
                impact="critical",
            )],
        )
        md = _render_markdown(r)
        assert "Highest-Risk Clusters" in md

    def test_render_invariants_section(self):
        r = VmSemanticDiffReport(
            suggestedInvariants=[SuggestedInvariant(
                id="INV-001", mismatchId="VM-DIFF-001",
                description="check auth", category="auth",
            )],
        )
        md = _render_markdown(r)
        assert "Suggested Invariants" in md

    def test_render_harnesses_section(self):
        r = VmSemanticDiffReport(
            suggestedHarnesses=[SuggestedHarness(
                id="HARNESS-001", mismatchId="VM-DIFF-001",
                description="fuzz auth", targetFunction="transfer",
                testStrategy="boundary fuzz",
            )],
        )
        md = _render_markdown(r)
        assert "Suggested Test Harnesses" in md


# ── Markdown pipe-escaping tests ─────────────────────────────────────


def _split_md_row(row: str) -> list[str]:
    """Split a Markdown table row into cells on *unescaped* pipes."""
    parts = re.split(r"(?<!\\)\|", row)
    # Drop the empty leading/trailing segments produced by the outer pipes.
    return [p.strip() for p in parts[1:-1]]


class TestMarkdownPipeEscaping:
    def test_escape_cell_escapes_pipe(self):
        assert _escape_cell("u128 | i128") == "u128 \\| i128"

    def test_escape_cell_no_pipe_unchanged(self):
        assert _escape_cell("plain value") == "plain value"

    def test_escape_cell_multiple_pipes(self):
        assert _escape_cell("a|b|c") == "a\\|b\\|c"

    def test_env_table_cell_pipe_escaped(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="A", integerModel="u128 | i128"),
            dest=ChainSemanticProfile(chain="B", integerModel="uint256"),
        )
        md = _render_markdown(r)
        assert "u128 \\| i128" in md
        # The raw, unescaped form must not leak into the table.
        assert "u128 | i128" not in md

    def test_env_table_row_column_count_preserved(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="A", integerModel="u128 | i128"),
            dest=ChainSemanticProfile(chain="B", integerModel="uint256"),
        )
        md = _render_markdown(r)
        row = next(
            ln for ln in md.splitlines() if ln.startswith("| integers ")
        )
        cells = _split_md_row(row)
        # Category + source + destination — exactly three columns, even though
        # the source value contains a literal pipe.
        assert len(cells) == 3
        assert cells[0] == "integers"

    def test_mismatch_table_difference_pipe_escaped(self):
        r = VmSemanticDiffReport(
            source=ChainSemanticProfile(chain="EVM"),
            dest=ChainSemanticProfile(chain="Soroban"),
            mismatches=[SemanticMismatch(
                id="VM-DIFF-001", category="auth",
                riskScore=0.9, confidence="observed",
                difference="a | b differs",
            )],
        )
        md = _render_markdown(r)
        assert "a \\| b differs" in md
        row = next(
            ln for ln in md.splitlines() if ln.startswith("| VM-DIFF-001 ")
        )
        cells = _split_md_row(row)
        # ID + Category + Risk + Confidence + Difference — exactly five columns.
        assert len(cells) == 5


# ── Output artefact tests ────────────────────────────────────────────


class TestOutputArtefacts:
    def test_saves_raw_markdown(self, tmp_path):
        build_vm_semantic_diff_from_names(
            "evm", "soroban", output_dir=tmp_path,
        )
        raw_file = tmp_path / "raw" / "vm-semantic-diff.txt"
        assert raw_file.exists()
        content = raw_file.read_text()
        assert "VM Semantic Diff Report" in content

    def test_report_to_dict_is_json_serialisable(self):
        report = build_vm_semantic_diff_from_names("evm", "soroban")
        s = json.dumps(report.to_dict())
        assert isinstance(json.loads(s), dict)


# ── Cross-chain pair tests ───────────────────────────────────────────


class TestCrossChainPairs:
    @pytest.mark.parametrize("src,dst", [
        ("evm", "soroban"),
        ("evm", "cosmwasm"),
        ("evm", "solana"),
        ("soroban", "cosmwasm"),
        ("soroban", "solana"),
        ("cosmwasm", "solana"),
    ])
    def test_different_chains_have_mismatches(self, src, dst):
        report = build_vm_semantic_diff_from_names(src, dst)
        assert len(report.mismatches) > 0

    @pytest.mark.parametrize("chain", ["evm", "soroban", "cosmwasm", "solana"])
    def test_same_chain_no_mismatches(self, chain):
        report = build_vm_semantic_diff_from_names(chain, chain)
        assert report.mismatches == []


# ── Category coverage test ───────────────────────────────────────────


class TestCategoryCoverage:
    def test_all_categories_have_field_mapping(self):
        for cat in _CATEGORIES:
            assert cat in _CATEGORY_FIELD

    def test_all_field_mappings_exist_on_profile(self):
        p = ChainSemanticProfile()
        for fn in _CATEGORY_FIELD.values():
            assert hasattr(p, fn), f"ChainSemanticProfile missing field {fn}"


def test_render_vm_semantic_diff_uses_real_mismatch_fields():
    """Regression (#1844 re-review): the renderer read stale field names
    (sourceValue/destValue/risk/note) yielding empty cells; it must read the
    model's real fields (sourceEnv/destEnv/riskScore/difference)."""
    from audit_core.render import render
    data = {
        "source": {"chain": "ethereum"}, "dest": {"chain": "solana"},
        "mismatches": [{
            "category": "integer-model", "sourceEnv": "checked-256",
            "destEnv": "wrapping-64", "riskScore": 7.5,
            "difference": "overflow semantics differ",
        }],
    }
    md = render("vm-semantic-diff.json", data)
    assert "checked-256" in md and "wrapping-64" in md
    assert "overflow semantics differ" in md and "7.5" in md


# ── Registered-extension categories (#2536) ──────────────────────────


def test_comparator_registered_outside_builtin_categories_runs():
    # register_comparator accepted any category name but the diff only walked
    # the hard-coded 11-element _CATEGORIES list, so a comparator registered
    # for e.g. "precompiles" was never invoked and the caller got a clean,
    # apparently successful report that silently omitted their extension. (#2536)
    from audit_core.phases.p2_threat_modeling.vm_semantic_diff import _COMPARATORS

    calls: list[str] = []

    def precompile_comparator(src, dst, cat, idx):
        calls.append(cat)
        return [SemanticMismatch(
            category=cat,
            sourceEnv=f"{src.chain}: ecrecover/modexp precompiles",
            destEnv=f"{dst.chain}: no equivalent precompile",
            difference="precompile availability differs",
            riskScore=0.9,
        )]

    register_comparator("precompiles", precompile_comparator)
    try:
        report = build_vm_semantic_diff_from_names("evm", "solana")
    finally:
        _COMPARATORS.pop("precompiles", None)

    assert calls == ["precompiles"]
    cats = [m.category for m in report.mismatches]
    assert "precompiles" in cats


def test_registered_extension_category_flows_into_invariants_and_harnesses():
    # A mismatch from an extension comparator must reach the downstream
    # artefacts (invariants/harnesses/risk summary) like a built-in one does,
    # not just the mismatch list. (#2536)
    from audit_core.phases.p2_threat_modeling.vm_semantic_diff import _COMPARATORS

    def opcode_comparator(src, dst, cat, idx):
        return [SemanticMismatch(
            category=cat,
            difference="opcode availability differs",
            invariants=["Verify every opcode used exists on dest"],
            testIdeas=["Replay each opcode on dest"],
            riskScore=0.9,
        )]

    register_comparator("opcodes", opcode_comparator)
    try:
        src = ChainSemanticProfile(chain="A")
        dst = ChainSemanticProfile(chain="B")
        report = build_vm_semantic_diff(VmSemanticDiffInput(source=src, dest=dst))
    finally:
        _COMPARATORS.pop("opcodes", None)

    assert [m.category for m in report.mismatches] == ["opcodes"]
    assert [i.category for i in report.suggestedInvariants] == ["opcodes"]
    assert len(report.suggestedHarnesses) == 1
    assert "HIGH" in report.riskSummary


def test_diff_categories_are_deterministic_and_builtins_first():
    # Extension categories must not perturb the built-in category order (the
    # sequential VM-DIFF ids depend on it) and must not depend on registration
    # order. (#2536)
    from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
        _COMPARATORS,
        _diff_categories,
    )

    def noop(src, dst, cat, idx):
        return []

    register_comparator("zz-late", noop)
    register_comparator("aa-early", noop)
    try:
        cats = _diff_categories()
    finally:
        _COMPARATORS.pop("zz-late", None)
        _COMPARATORS.pop("aa-early", None)

    assert cats[:len(_CATEGORIES)] == _CATEGORIES
    assert cats[len(_CATEGORIES):] == ["aa-early", "zz-late"]


# ── Soroban upgrade mechanism (#2555) ────────────────────────────────


def test_soroban_profile_names_the_real_upgrade_mechanism():
    # The Soroban profile claimed upgrades go through a "set_upgrade flag",
    # which does not exist; an auditor reading the vm-diff artefact hunts a
    # nonexistent flag instead of the update_current_contract_wasm call site
    # and its require_auth guard. (#2555)
    p = get_framework_profile("soroban")
    assert p is not None
    assert "set_upgrade" not in p.upgradeModel
    assert "update_current_contract_wasm" in p.upgradeModel
    assert "require_auth" in p.upgradeModel


def test_soroban_upgrade_model_matches_pack_detector_pattern():
    # Consistency guard: the mechanism named in the vm-diff profile must be the
    # one the Soroban pack detector actually greps for, so the threat model and
    # the detectors point an auditor at the same call site. (#2555)
    from audit_core.soroban.checks.upgrade_authority import _UPGRADE

    p = get_framework_profile("soroban")
    assert p is not None
    assert _UPGRADE.search(p.upgradeModel) is not None


# ── #3697: an unearned "low risk" from a self-comparison ─────────────


class TestSelfComparisonIsUnknownNotLow:
    """A diff of a profile against itself cannot yield a risk verdict.

    Reported on an ERC-4337 EntryPoint audit: `vm_semantic_diff` was called
    with source "ethereum" and dest "arbitrum". Both alias to the one `evm`
    profile, so all eleven fields matched, the mismatch list was empty, and the
    tool reported "No mismatches detected: low cross-chain semantic risk".
    Nothing had been compared. (#3697)
    """

    def test_evm_to_evm_by_name_is_unknown(self):
        report = build_vm_semantic_diff_from_names("ethereum", "arbitrum")
        assert report.mismatches == []
        assert report.riskSummary.startswith("unknown:")
        assert "low cross-chain semantic risk" not in (
            report.riskSummary.split("NOT")[0]
        )

    def test_unknown_summary_names_both_requested_chains(self):
        report = build_vm_semantic_diff_from_names("ethereum", "arbitrum")
        assert "'ethereum'" in report.riskSummary
        assert "'arbitrum'" in report.riskSummary
        # and which profiles exist at all, so the reader can tell whether this
        # tool can ever be non-vacuous for the pair they care about
        for name in list_framework_profiles():
            assert name in report.riskSummary

    def test_empty_profiles_are_unknown_not_low(self):
        inp = VmSemanticDiffInput(
            source=ChainSemanticProfile(),
            dest=ChainSemanticProfile(),
        )
        report = build_vm_semantic_diff(inp)
        assert report.riskSummary.startswith("unknown:")
        assert "had nothing to assess" in report.riskSummary

    def test_markdown_does_not_claim_no_mismatches_detected(self):
        report = build_vm_semantic_diff_from_names("ethereum", "arbitrum")
        md = _render_markdown(report)
        assert "No semantic mismatches detected." not in md
        assert "unknown:" in md

    def test_real_cross_vm_pair_still_gets_a_verdict(self):
        # The guard must not swallow a diff that did compare two profiles.
        report = build_vm_semantic_diff_from_names("evm", "soroban")
        assert report.mismatches
        assert not report.riskSummary.startswith("unknown:")

    def test_matching_distinct_profiles_report_what_was_compared(self):
        # Two different chains whose compared fields agree is a real (if thin)
        # result, so it keeps a low-risk verdict — but it must say how many
        # categories carried data on both sides.
        src = ChainSemanticProfile(chain="A", authModel="msg.sender")
        dst = ChainSemanticProfile(chain="B", authModel="msg.sender")
        report = build_vm_semantic_diff(VmSemanticDiffInput(source=src, dest=dst))
        assert report.mismatches == []
        assert "1 category(ies)" in report.riskSummary
        assert "low cross-chain semantic risk" in report.riskSummary
