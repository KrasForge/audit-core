"""Tests for the external-tool availability report (`tools` / `doctor`)."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from audit_core.tools_report import (
    APPLICABILITY,
    NOT_APPLICABLE,
    PHASE_LABELS,
    TOOLS,
    UNCONDITIONAL,
    UNDETERMINED,
    TargetFacts,
    ToolSpec,
    _startup_failure,
    format_report,
    probe_tools,
    report_dict,
    target_facts,
    tool_applicability,
)

#: The p1 bytecode suite: recovers from bytecode what source already states, so
#: it applies only to a source-less target. Ethpector and Erever are named in
#: the same breath upstream but were retired from this registry, so the live
#: suite is these four. (#3393)
BYTECODE_SUITE = ("heimdall", "evmole", "evm-cfg-builder", "ethersolve")


@pytest.fixture(autouse=True)
def path_only(monkeypatch):
    """Soufflé and Logos are also found off PATH, where a patched ``which`` does not
    reach them, so these tests depended on what the machine has installed."""
    monkeypatch.setattr("audit_core.tools_report._FINDERS", {})


class TestRegistry:
    def test_nonempty(self):
        assert len(TOOLS) > 30

    def test_binaries_unique(self):
        binaries = [t.binary for t in TOOLS]
        assert len(binaries) == len(set(binaries))

    def test_names_unique(self):
        names = [t.name for t in TOOLS]
        assert len(names) == len(set(names))

    def test_phases_are_known(self):
        for t in TOOLS:
            assert t.phases  # at least one phase
            for p in t.phases:
                assert p in PHASE_LABELS

    def test_slither_present(self):
        slither = next(t for t in TOOLS if t.binary == "slither")
        assert slither.category == "Static analysis"
        assert "p3" in slither.phases

    def test_forge_is_tagged_p0(self):
        # Phase 0's `provenance_check` runs `forge build`, but Foundry was
        # tagged p1/p3/p5/p6 only — so the p0 pre-flight never reported it as a
        # Phase-0 dependency and a Foundry repo without Foundry installed
        # produced `buildReproducible: false`, which an auditor reconciling the
        # p0 checklist reads as a provenance red flag instead of a missing
        # binary. (#3104)
        forge = next(t for t in TOOLS if t.binary == "forge")
        assert "p0" in forge.phases

    def test_hardhat_npx_is_registered_for_the_phases_that_probe_it(self):
        # Hardhat had no ToolSpec at all, so `npx` — probed by p0
        # `provenance_check`, p1 `environment_setup`/`hardhat_coverage`, p3
        # `coverage_analysis` and p5 `automated_test_prep` — was invisible to
        # the pre-flight and to every generated checklist. (#3104)
        npx = next(t for t in TOOLS if t.binary == "npx")
        assert npx.install, "npx needs an install hint to be actionable"
        assert set(npx.phases) == {"p0", "p1", "p3", "p5"}

    def test_forge_is_tagged_p4(self):
        # `check_upgradeability` shells out to `forge build` / `forge inspect`
        # for the storage-layout upgrade check, but Foundry was tagged
        # p0/p1/p3/p5/p6 only — so the generated p4 checklist listed 3 binaries
        # (slither, cargo-audit, osv-scanner) and `/doctor` never filed forge
        # under Phase 4. An auditor reconciling that checklist read the phase's
        # binary surface as satisfied while the upgrade check ran degraded.
        # (#2469)
        forge = next(t for t in TOOLS if t.binary == "forge")
        assert "p4" in forge.phases

    def test_npm_is_registered_for_the_phases_that_probe_it(self):
        # `npm` had no ToolSpec at all, so the binary behind p1
        # `dependency_scan`'s and p4 `check_dependency_cves`'s `npm audit` and
        # p3 `bytecode_evm_analysis`'s WhatsABI runner was invisible to
        # `tools_report` and to every generated checklist — a container without
        # Node reconciled those lanes as complete while the dependency-CVE scan
        # silently produced nothing, which reads as "no CVEs". (#2469)
        npm = next(t for t in TOOLS if t.binary == "npm")
        assert npm.install, "npm needs an install hint to be actionable"
        assert set(npm.phases) == {"p1", "p3", "p4"}

    def test_p4_phase_summary_names_forge_and_npm(self):
        # The per-phase pre-flight view is what the p4 completeness contract is
        # reconciled against; with forge untagged and npm unregistered it
        # reported a 3-binary Phase 4. (#2469)
        with patch("audit_core.tools_report.which", return_value=False):
            d = report_dict()
        p4 = next(s for s in d["phaseSummary"] if s["phase"] == "p4")
        assert {"forge", "npm"} <= set(p4["missingTools"])

    def test_load_bearing_tools_carry_install_hints(self):
        # The static-analysis / fuzzing / formal workhorses must tell the
        # pre-flight how to install them when they are missing.
        for binary in ("slither", "myth", "semgrep", "forge", "echidna",
                       "medusa", "halmos"):
            t = next(t for t in TOOLS if t.binary == binary)
            assert t.install, f"{binary} is missing an install hint"


class TestProbe:
    def test_all_available(self):
        # Library-only tools (EVMole) are probed by import, not PATH, so an
        # "everything installed" world has to force both probes.
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._importable", return_value=True):
            results = probe_tools()
        assert all(r["available"] for r in results)
        assert len(results) == len(TOOLS)

    def test_none_available(self):
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.tools_report._importable", return_value=False):
            results = probe_tools()
        assert not any(r["available"] for r in results)

    def test_record_shape(self):
        # `load_install_outcomes` is pinned empty rather than left to read the
        # real `~/.local/state/audit-core/toolchain-install.json`: a missing tool
        # gains `unavailableReason`/`archUnavailable` when the installer recorded
        # a reason for it (#3328), so on a developer machine that has actually
        # run the installer this exact-key assertion would depend on machine
        # state instead of on the code.
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.toolchain_arch.load_install_outcomes", return_value={}):
            r = probe_tools()[0]
        assert set(r) == {
            "name", "binary", "category", "phases", "available", "install",
            # The second, independent axis: availability is about the machine,
            # applicability about the target. (#3393)
            "appliesWhen", "applicability", "applicabilityReason",
        }


class TestDependencyIsPartOfAvailability:
    """#3433 — echidna/medusa answer `which` and then cannot compile anything."""

    def _row(self, binary, present):
        with patch("audit_core.tools_report.which",
                   side_effect=lambda n: n in present), \
             patch("audit_core.toolchain_arch.load_install_outcomes",
                   return_value={}):
            return next(r for r in probe_tools() if r["binary"] == binary)

    def test_the_engine_alone_is_not_available(self):
        row = self._row("echidna", {"echidna", "medusa"})
        assert row["available"] is False
        assert row["missingDependencies"] == ["crytic-compile"]
        assert "crytic-compile" in row["unavailableReason"]

    def test_both_present_is_available(self):
        assert self._row("medusa", {"medusa", "crytic-compile"})["available"] is True

    def test_crytic_compile_is_registered_in_its_own_right(self):
        # So the table can say which of the three is the one that is missing.
        assert any(t.binary == "crytic-compile" for t in TOOLS)

    def test_a_tool_with_no_dependency_is_unaffected(self):
        row = self._row("slither", {"slither"})
        assert row["available"] is True
        assert "missingDependencies" not in row


class TestReportDict:
    def test_counts(self):
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._importable", return_value=True):
            d = report_dict()
        assert d["available"] == d["total"] == len(TOOLS)
        assert d["phaseSummary"]  # non-empty
        # every phase-summary row has available == total when all installed
        assert all(s["available"] == s["total"] for s in d["phaseSummary"])

    def test_phase_summary_names_the_tools_per_phase(self):
        # The MCP payload documented as "grouped by the phase that invokes
        # each" was a flat tool list plus aggregate counts, so every caller had
        # to re-derive the grouping from each record's `phases` list — and one
        # that trusted the documented shape lost the per-phase gap call-out
        # entirely. (#3106)
        def fake_which(binary: str) -> bool:
            return binary == "forge"

        with patch("audit_core.tools_report.which", side_effect=fake_which):
            d = report_dict()
        p0 = next(s for s in d["phaseSummary"] if s["phase"] == "p0")
        assert p0["availableTools"] == ["forge"]
        assert "cast" in p0["missingTools"]
        # The names must still reconcile with the counts they sit beside.
        for s in d["phaseSummary"]:
            assert len(s["availableTools"]) == s["available"]
            assert len(s["availableTools"]) + len(s["missingTools"]) == s["total"]

    def test_phase_summary_ordered(self):
        with patch("audit_core.tools_report.which", return_value=False):
            d = report_dict()
        phases = [s["phase"] for s in d["phaseSummary"]]
        # p0 < p1 < ... < p10 preserves pipeline order (numerically: p10 is the
        # last phase, not the one after p1)
        assert phases == sorted(phases, key=lambda p: int(p[1:]))


class TestFormatReport:
    def test_contains_marks_and_summary(self):
        # slither present, everything else absent
        def fake_which(binary: str) -> bool:
            return binary == "slither"

        with patch("audit_core.tools_report.which", side_effect=fake_which):
            text = format_report()
        assert "✓ Slither" in text
        assert "✗" in text
        assert "Per-phase availability:" in text
        assert "external tools installed" in text

    def test_per_phase_section_marks_each_tool(self):
        # Five Phase-0 prose surfaces describe this report as a ✓/✗ table
        # "grouped by the phase that invokes each", and `/scope` tells the agent
        # to present it that way and call out the load-bearing gaps per phase.
        # The per-phase section was bare counts, so an agent taking the
        # documented shape at face value could only print "Phase 3: 4/24
        # available" with no names. (#3106)
        def fake_which(binary: str) -> bool:
            return binary == "forge"

        with patch("audit_core.tools_report.which", side_effect=fake_which):
            text = format_report()
        section = text[text.index("Per-phase availability:"):]
        assert "✓ forge" in section
        assert "✗ slither" in section

    def test_missing_tool_shows_install_hint(self):
        # Mythril absent → its install hint is surfaced; nothing installed for
        # slither present means its hint is not shown.
        def fake_which(binary: str) -> bool:
            return binary == "slither"

        with patch("audit_core.tools_report.which", side_effect=fake_which):
            text = format_report()
        assert "install: pipx install mythril" in text


# ── deep liveness probe ────────────────────────────────────────────────────


class TestStartupFailure:
    """A binary can answer `which` and still be unable to start.

    evm-cfg-builder was installed here and died importing the `pkg_resources`
    setuptools>=81 removed. It answered PATH, so it reported ✓ across p1 and
    p3 and the phases that invoke it simply produced nothing.
    """

    def test_python_startup_crash_detected(self):
        out = (
            "Traceback (most recent call last):\n"
            '  File "/x/bin/evm-cfg-builder", line 4, in <module>\n'
            "    from pkg_resources import require\n"
            "ModuleNotFoundError: No module named 'pkg_resources'\n"
        )
        assert "ModuleNotFoundError" in _startup_failure(out)

    def test_node_startup_crash_detected(self):
        out = (
            "TypeError: _commander.default.version is not a function\n"
            "    at Object.<anonymous> (/x/tool/dist/bin.js:9:37)\n"
            "    at Module._compile (node:internal/modules/cjs/loader:1705:14)\n"
        )
        assert "is not a function" in _startup_failure(out)

    def test_healthy_tool_rejecting_the_flag_is_not_a_crash(self):
        """gambit and c4udit exit non-zero on `--version` and work fine; a
        probe that read the exit code would call both of them broken."""
        assert _startup_failure("error: unexpected argument '--version' found") == ""
        assert _startup_failure("flag provided but not defined: -version") == ""

    def test_plain_version_output_is_not_a_crash(self):
        assert _startup_failure("0.11.6") == ""
        assert _startup_failure("") == ""

    def test_traceback_without_a_startup_marker_is_not_a_crash(self):
        """A tool that runs and then raises on its input is working."""
        out = (
            "Traceback (most recent call last):\n"
            '  File "/x/tool.py", line 9, in main\n'
            "ValueError: bad contract\n"
        )
        assert _startup_failure(out) == ""


class TestDeepProbe:
    def test_deep_marks_a_crashing_tool_missing(self):
        crash = "Traceback (most recent call last):\nModuleNotFoundError: No module named 'x'\n"
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._liveness_error", return_value=crash):
            rows = probe_tools(deep=True)
        path_probed = {t.binary for t in TOOLS if not t.module}
        assert path_probed
        marked = [r for r in rows if r["binary"] in path_probed]
        assert all(not r["available"] for r in marked)
        assert all(r["error"] == crash for r in marked)

    def test_shallow_probe_does_not_run_anything(self):
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._liveness_error") as probe:
            rows = probe_tools(deep=False)
        probe.assert_not_called()
        assert all("error" not in r for r in rows)

    def test_healthy_tool_survives_the_deep_probe(self):
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._liveness_error", return_value=""):
            rows = probe_tools(deep=True)
        path_probed = {t.binary for t in TOOLS if not t.module}
        assert all(r["available"] for r in rows if r["binary"] in path_probed)


# ── target applicability (#3393) ───────────────────────────────────────────


class TestBytecodeSuitePrecondition:
    """The bytecode tools carry a stated source-availability precondition.

    They recover selectors, ABIs, CFGs and pseudocode *from bytecode*, which is
    exactly what a source-shipping target does not need. Nothing expressed that:
    the guards are `which(...)`/import probes, i.e. availability, so the
    generated p1 checklist listed them flat and an auditor on a contest repo
    hand-reconciled the same entries as N/A on every single run.
    """

    def test_every_bytecode_tool_states_its_precondition(self):
        for binary in BYTECODE_SUITE:
            spec = next(t for t in TOOLS if t.binary == binary)
            assert spec.applies_when == "bytecode-only", binary
            assert spec.applies_when in APPLICABILITY

    def test_the_whole_bytecode_category_is_conditional(self):
        # If a bytecode tool is ever added without the tag, the checklist goes
        # back to listing it flat — so hold the category, not a name list.
        for spec in TOOLS:
            if spec.category == "Bytecode":
                assert spec.applies_when == "bytecode-only", spec.binary

    def test_the_whole_zk_category_is_conditional(self):
        # Same rule for the ZK toolchain: circom/snarkjs apply only to a target
        # that ships circuit sources, which is rare, so an untagged entry would
        # hand every non-ZK audit one more N/A to reconcile by hand. (#3702)
        for spec in TOOLS:
            if spec.category == "ZK":
                assert spec.applies_when == "zk-circuits", spec.binary

    def test_only_the_conditional_categories_are_conditional(self):
        # This used to read "every non-Bytecode tool is unconditional", which
        # was the same statement while bytecode-only was the only condition in
        # the registry. Stated that way it also forbade ever adding a second
        # one, so it is now pinned to the set of conditional categories: a tool
        # outside them acquiring a precondition is still caught.
        conditional = {"Bytecode": "bytecode-only", "ZK": "zk-circuits"}
        for spec in TOOLS:
            assert spec.applies_when == conditional.get(spec.category, ""), (
                spec.binary
            )

    def test_every_declared_precondition_is_a_known_key(self):
        # `tool_applicability` refuses to guess at an unknown key and returns
        # undetermined, so a typo does not silently reconcile a tool away — but
        # it would still leave the entry permanently undecidable. Catch it here.
        for spec in TOOLS:
            if spec.applies_when:
                assert spec.applies_when in APPLICABILITY, spec.binary


class TestToolApplicability:
    _BYTECODE = ToolSpec("X", "x", "Bytecode", ("p1",),
                         applies_when="bytecode-only")
    _PLAIN = ToolSpec("Y", "y", "Static analysis", ("p3",))

    def test_an_unconditional_tool_is_never_gated(self):
        verdict, reason = tool_applicability(self._PLAIN, None)
        assert verdict == UNCONDITIONAL
        assert reason == ""

    def test_source_available_reconciles_to_not_applicable(self):
        facts = TargetFacts(source_available=True, source_files=6,
                            evidence="6 in-scope Solidity source file(s)")
        verdict, reason = tool_applicability(self._BYTECODE, facts)
        assert verdict == NOT_APPLICABLE
        assert "6 in-scope Solidity source file(s)" in reason

    def test_a_bytecode_only_target_still_runs_the_suite(self):
        facts = TargetFacts(source_available=False, onchain_addresses=1,
                            evidence="no in-scope Solidity source file under x")
        verdict, reason = tool_applicability(self._BYTECODE, facts)
        assert verdict == "applicable"
        assert "no source was found" in reason

    def test_no_target_is_undetermined_not_applicable_and_not_na(self):
        """"we did not look" must never read as "it does not apply"."""
        verdict, reason = tool_applicability(self._BYTECODE, None)
        assert verdict == UNDETERMINED
        assert "no target was supplied" in reason

    def test_an_unknown_condition_key_refuses_to_guess(self):
        spec = ToolSpec("Z", "z", "Bytecode", ("p1",), applies_when="martian")
        verdict, _ = tool_applicability(spec, TargetFacts(source_available=True))
        assert verdict == UNDETERMINED


class TestZkToolchainPrecondition:
    """circom/snarkjs apply only to a target that ships circuit sources.

    Both binaries were invoked by `zk_provenance` from the start and registered
    nowhere, so `/doctor` could not answer for the ZK toolchain at all and its
    absence surfaced only afterwards as `degraded: true`. (#3702)
    """

    _ZK = ToolSpec("C", "c", "ZK", ("p1",), applies_when="zk-circuits")

    def test_both_binaries_are_registered_for_phase_1(self):
        for binary in ("circom", "snarkjs"):
            spec = next((t for t in TOOLS if t.binary == binary), None)
            assert spec is not None, f"{binary} is invoked but unregistered"
            assert spec.phases == ("p1",), binary

    def test_a_circuit_bearing_target_applies(self):
        facts = TargetFacts(circuit_files=2,
                            circuit_evidence="2 ZK circuit source file(s) under z")
        verdict, reason = tool_applicability(self._ZK, facts)
        assert verdict == "applicable"
        assert "2 ZK circuit source file(s)" in reason

    def test_a_target_with_no_circuit_reconciles_to_not_applicable(self):
        facts = TargetFacts(circuit_files=0,
                            circuit_evidence="no ZK circuit source (*.circom) under z")
        verdict, reason = tool_applicability(self._ZK, facts)
        assert verdict == NOT_APPLICABLE
        assert "no circuit to recompile" in reason

    def test_not_having_looked_is_undetermined_not_na(self):
        """`None` circuits is "we did not look", which is not "there are none".

        Reconciling the ZK toolchain away on a target nobody searched is the
        same "empty is not clean" failure the phase producers guard against.
        """
        verdict, reason = tool_applicability(self._ZK, TargetFacts())
        assert verdict == UNDETERMINED
        assert "not searched" in reason


class TestTargetFacts:
    def test_a_repo_with_solidity_is_source_available(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text("contract V {}")
        facts = target_facts(tmp_path)
        assert facts.source_available is True
        assert facts.source_files == 1

    def test_a_repo_with_no_contract_source_is_bytecode_only(self, tmp_path):
        (tmp_path / "README.md").write_text("# deployed only")
        facts = target_facts(tmp_path, {"chains": [
            {"addresses": {"Vault": "0x" + "ab" * 20}},
        ]})
        assert facts.source_available is False
        assert facts.onchain_addresses == 1

    def test_scope_narrows_the_source_scan(self, tmp_path):
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Vault.t.sol").write_text("contract T {}")
        # Only test sources: the shared selector drops them, so this is a
        # target that ships no protocol source.
        assert target_facts(tmp_path).source_available is False

    def test_no_repo_reports_no_source_with_the_reason(self):
        facts = target_facts(None)
        assert facts.source_available is False
        assert "no repository supplied" in facts.evidence

    def test_a_repo_with_circuits_counts_them(self, tmp_path):
        (tmp_path / "circuits").mkdir()
        (tmp_path / "circuits" / "main.circom").write_text("template M() {}")
        assert target_facts(tmp_path).circuit_files == 1

    def test_vendored_and_test_circuits_do_not_count(self, tmp_path):
        # The exclusion set is zk_provenance's own: a bundled circomlib circuit
        # is not the audited artifact, which is the lesson of #2938 / #2940. A
        # repo whose only *.circom lives in node_modules must not light up the
        # ZK toolchain as applicable.
        vendored = tmp_path / "node_modules" / "circomlib"
        vendored.mkdir(parents=True)
        (vendored / "poseidon.circom").write_text("template P() {}")
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "fixture.circom").write_text("template F() {}")
        assert target_facts(tmp_path).circuit_files == 0

    def test_a_solidity_only_repo_reports_zero_circuits_not_unknown(self, tmp_path):
        # 0 is a real answer here — we looked. It is what lets the ZK entries
        # reconcile to N/A instead of staying open on every EVM audit.
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text("contract V {}")
        facts = target_facts(tmp_path)
        assert facts.circuit_files == 0
        assert "no ZK circuit source" in facts.circuit_evidence

    def test_no_repo_did_not_look_for_circuits(self):
        facts = target_facts(None)
        assert facts.circuit_files is None
        assert "no repository supplied" in facts.circuit_evidence

    def test_a_nonexistent_repo_did_not_look_either(self, tmp_path):
        # `rglob` on a missing directory yields nothing instead of raising, so
        # without the is_dir guard this reports a confident 0 and reconciles the
        # ZK toolchain away against a tree that was never searched.
        facts = target_facts(tmp_path / "nope")
        assert facts.circuit_files is None


class TestAutoReconciliation:
    """The auditor does not hand-answer the conditional blocks on every run."""

    def test_report_marks_the_suite_na_on_a_source_available_target(
        self, tmp_path,
    ):
        (tmp_path / "Vault.sol").write_text("contract V {}")
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.tools_report._importable", return_value=False):
            d = report_dict(target=target_facts(tmp_path))
        rows = {r["binary"]: r for r in d["tools"]}
        for binary in BYTECODE_SUITE:
            assert rows[binary]["applicability"] == NOT_APPLICABLE, binary
            assert "ships source" in rows[binary]["applicabilityReason"]
        # A Solidity target with no circuits reconciles the ZK pair away too, so
        # the N/A set is named rather than counted: `== len(BYTECODE_SUITE)` was
        # the same assertion only while bytecode-only was the sole condition,
        # and it would have to be re-tuned for every condition added after.
        na = {r["binary"] for r in d["tools"]
              if r["applicability"] == NOT_APPLICABLE}
        assert na == set(BYTECODE_SUITE) | {"circom", "snarkjs", "circomspect"}
        p1 = next(s for s in d["phaseSummary"] if s["phase"] == "p1")
        assert set(BYTECODE_SUITE) <= set(p1["notApplicableTools"])
        assert p1["undeterminedTools"] == []

    def test_a_bytecode_only_target_reconciles_them_as_expected_to_run(
        self, tmp_path,
    ):
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._importable", return_value=True):
            d = report_dict(target=target_facts(tmp_path))
        rows = {r["binary"]: r for r in d["tools"]}
        for binary in BYTECODE_SUITE:
            assert rows[binary]["applicability"] == "applicable", binary
        # Nothing in the bytecode block is reconciled away here. The empty tree
        # ships no circuits either, so the ZK pair is legitimately N/A — which
        # is why this asserts over the block under test instead of over the
        # report-wide `notApplicable` total.
        assert not {r["binary"] for r in d["tools"]
                    if r["applicability"] == NOT_APPLICABLE} & set(BYTECODE_SUITE)

    def test_availability_is_not_rewritten_by_applicability(self, tmp_path):
        """A tool that is both absent and N/A is still absent: a target fact
        must not overwrite an environment fact."""
        (tmp_path / "Vault.sol").write_text("contract V {}")
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.tools_report._importable", return_value=False):
            d = report_dict(target=target_facts(tmp_path))
        p1 = next(s for s in d["phaseSummary"] if s["phase"] == "p1")
        assert set(BYTECODE_SUITE) <= set(p1["missingTools"])
        assert len(p1["availableTools"]) + len(p1["missingTools"]) == p1["total"]

    def test_without_a_target_the_report_says_undetermined(self):
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.tools_report._importable", return_value=False):
            d = report_dict()
        rows = {r["binary"]: r for r in d["tools"]}
        assert rows["heimdall"]["applicability"] == UNDETERMINED
        assert d["target"] is None
        p1 = next(s for s in d["phaseSummary"] if s["phase"] == "p1")
        assert set(BYTECODE_SUITE) <= set(p1["undeterminedTools"])

    def test_the_text_report_states_the_condition_and_the_verdict(
        self, tmp_path,
    ):
        (tmp_path / "Vault.sol").write_text("contract V {}")
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.tools_report._importable", return_value=False):
            text = format_report(target=target_facts(tmp_path))
        assert "only when: the target ships no source" in text
        assert "N/A for this target: " in text
        assert "reconciled N/A for this target" in text

    def test_an_na_tool_gets_no_install_hint(self, tmp_path):
        """Telling an auditor to install a decompiler for a repo that ships
        source is the noise this gating removes."""
        (tmp_path / "Vault.sol").write_text("contract V {}")
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.tools_report._importable", return_value=False):
            text = format_report(target=target_facts(tmp_path))
        assert "install: curl -L https://get.heimdall.rs" not in text
        # ... while a genuinely missing, applicable tool still gets one.
        assert "install: pipx install mythril" in text


class TestDiffyscanIsAPhaseZeroTool:
    def test_diffyscan_is_tagged_p0_as_well_as_p1(self):
        # "is the source I audited what is actually deployed?" is Phase 0's
        # ground-truth question and diffyscan is the tool that answers it, but
        # it was tagged p1 only — so the p0 pre-flight never listed it and the
        # generated p0 checklist never named it. (#3395)
        spec = next(t for t in TOOLS if t.binary == "diffyscan")
        assert "p0" in spec.phases
        assert "p1" in spec.phases  # the similarity/fork use is unaffected

    def test_the_p0_phase_summary_names_it(self):
        with patch("audit_core.tools_report.which", return_value=False):
            d = report_dict()
        p0 = next(s for s in d["phaseSummary"] if s["phase"] == "p0")
        assert "diffyscan" in p0["missingTools"]
