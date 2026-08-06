"""Tests for the external-tool availability report (`tools` / `doctor`)."""

from __future__ import annotations

from unittest.mock import patch

from audit_core.tools_report import (
    PHASE_LABELS,
    TOOLS,
    _startup_failure,
    format_report,
    probe_tools,
    report_dict,
)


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
        assert set(r) == {"name", "binary", "category", "phases", "available", "install"}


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
        assert phases == sorted(phases)  # p0 < p1 < ... preserves pipeline order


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
