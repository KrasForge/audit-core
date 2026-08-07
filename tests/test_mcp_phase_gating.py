"""Tests for phase-based MCP tool gating (audit_core.mcp_phases + server wiring)."""

from __future__ import annotations

import asyncio

import pytest

from audit_core import mcp_phases as mp


# ── pure classifier / selector logic ────────────────────────────────────────
class TestGroupFor:
    def test_phase_from_description(self):
        assert mp.group_for("surface_scan", "Phase 1 — classify protocol") == "p1"
        assert mp.group_for("severity_triage", "Phase 7 severity") == "p7"

    def test_p3_scanner_subgrouped(self):
        assert mp.group_for("oracle_scan", "Phase 3.1.7 — oracle") == "p3-scan:core"
        assert mp.group_for("erc20_scan", "Phase 3.1.27 — ERC20") == "p3-scan:erc"
        assert mp.group_for("aa_scan", "Phase 3.1.37 — ERC-4337") == "p3-scan:aa"
        assert mp.group_for("fiat_shamir_scan", "Phase 3.1.50 — Frozen Heart") == "p3-scan:crypto"

    def test_p3_non_scanner_stays_p3(self):
        assert mp.group_for("scan_all", "Phase 3.1.26 — run every detector") == "p3"
        assert mp.group_for("triage_workflow", "Phase 3.2 triage") == "p3"

    def test_unlabeled_is_core(self):
        assert mp.group_for("list_artifacts", "List the artifacts") == "core"
        assert mp.group_for("set_phase", "Narrow the visible tools") == "core"


class TestParseSelector:
    def test_none_and_all(self):
        assert mp.parse_phase_selector(None) is None
        assert mp.parse_phase_selector("") is None
        assert mp.parse_phase_selector("all") is None

    def test_single_and_multi(self):
        assert mp.parse_phase_selector("p3") == {"p3"}
        assert mp.parse_phase_selector("p1, p2 p3") == {"p1", "p2", "p3"}
        assert mp.parse_phase_selector("p3-scan:erc") == {"p3-scan:erc"}


class TestExternalServerGroups:
    def test_leading_integer_becomes_phase_group(self):
        assert mp.external_server_groups(["3.2.2 cross-referencing"]) == {"p3"}
        assert mp.external_server_groups(["6A exploit-prep"]) == {"p6"}
        assert mp.external_server_groups(["10 monitoring"]) == {"p10"}
        assert mp.external_server_groups(["0.2 provenance"]) == {"p0"}

    def test_multiple_phases_union(self):
        assert mp.external_server_groups(
            ["1.2.3 value-flow", "4.4 external-deps", "10 monitoring"]
        ) == {"p1", "p4", "p10"}

    def test_no_mappable_phase_is_core(self):
        assert mp.external_server_groups([]) == {"core"}
        assert mp.external_server_groups(["exploit-prep"]) == {"core"}


class TestActiveToolNames:
    _GM = {
        "surface_scan": "p1", "scan_all": "p3", "oracle_scan": "p3-scan:core",
        "erc20_scan": "p3-scan:erc", "list_artifacts": "core",
    }

    def test_phase_includes_core_excludes_scanners(self):
        keep = mp.active_tool_names(self._GM, {"p3"})
        assert "scan_all" in keep and "list_artifacts" in keep       # p3 + always-on core
        assert "oracle_scan" not in keep and "surface_scan" not in keep

    def test_p3_scan_umbrella_matches_all_subgroups(self):
        keep = mp.active_tool_names(self._GM, {"p3-scan"})
        assert {"oracle_scan", "erc20_scan"} <= keep
        assert "scan_all" not in keep  # umbrella is scanners only, not p3 orchestration

    def test_specific_subgroup(self):
        keep = mp.active_tool_names(self._GM, {"p3-scan:erc"})
        assert "erc20_scan" in keep and "oracle_scan" not in keep

    def test_classification_is_total(self):
        from audit_core.mcp_server import _ALL_TOOLS, _GROUP_MAP
        assert set(_GROUP_MAP) == set(_ALL_TOOLS)
        assert all(g for g in _GROUP_MAP.values())


# ── live-server gating (mutates module state — restored in a fixture) ────────
@pytest.fixture
def server_gating():
    import audit_core.mcp_server as m
    yield m
    m._active_groups = None
    m._apply_gating()  # always restore the full surface


class TestServerGating:
    def test_default_is_full_surface(self, server_gating):
        m = server_gating
        m._active_groups = None
        m._apply_gating()
        assert len(m.mcp._tool_manager._tools) == len(m._ALL_TOOLS)

    def test_gate_to_p3_hides_scanners_keeps_controls(self, server_gating):
        m = server_gating
        m._active_groups = mp.parse_phase_selector("p3")
        m._apply_gating()
        vis = m.mcp._tool_manager._tools
        assert "scan_all" in vis and "set_phase" in vis and "list_tool_groups" in vis
        assert "oracle_scan" not in vis and "surface_scan" not in vis
        assert len(vis) < len(m._ALL_TOOLS)

    def test_set_phase_tool_roundtrip(self, server_gating):
        m = server_gating
        res = asyncio.run(m.set_phase("p7", ctx=None))
        assert res["activeGroups"] == ["p7"]
        assert res["visibleToolCount"] == len(m.mcp._tool_manager._tools)
        # restore via the tool itself
        res2 = asyncio.run(m.set_phase("all", ctx=None))
        assert res2["activeGroups"] == "all"
        assert res2["visibleToolCount"] == len(m._ALL_TOOLS)

    def test_list_tool_groups(self, server_gating):
        m = server_gating
        out = m.list_tool_groups()
        assert "p3" in out["groups"] and "p3-scan:erc" in out["groups"]
        assert out["groups"]["p3-scan:core"]["count"] > 0
        assert "core" in out["alwaysOn"]


class TestExternalServerGating:
    """list_external_servers is phase-gated the same way the internal tools are."""

    def test_ungated_returns_all(self, server_gating):
        m = server_gating
        m._active_groups = None
        assert len(m.list_external_servers()) == len(m._EXTERNAL_SERVERS)

    def test_explicit_phase_narrows(self, server_gating):
        m = server_gating
        p0 = {s["name"] for s in m.list_external_servers(phase="p0")}
        # p0 provenance servers present; a p1/p4-only server (goplus) absent
        assert "depsdev" in p0 and "etherscan" in p0
        assert "goplus" not in p0
        assert len(p0) < len(m._EXTERNAL_SERVERS)

    def test_follows_active_set_phase(self, server_gating):
        m = server_gating
        m._active_groups = mp.parse_phase_selector("p1")
        names = {s["name"] for s in m.list_external_servers()}
        # goplus + depsdev both declare a 1.x phase
        assert {"goplus", "depsdev"} <= names
        # a server with no p1 phase is excluded (dune is exploit-economics, 6A -> p6)
        assert "dune" not in names

    def test_phase_all_overrides_active(self, server_gating):
        m = server_gating
        m._active_groups = mp.parse_phase_selector("p1")
        assert len(m.list_external_servers(phase="all")) == len(m._EXTERNAL_SERVERS)

    def test_phase_and_tier_compose(self, server_gating):
        m = server_gating
        out = m.list_external_servers(phase="p4", tier=4)
        assert out and all(s["tier"] == 4 for s in out)
        assert all("p4" in mp.external_server_groups(s["phases"]) for s in out)


# ── response verbosity / terse mode (token efficiency) ───────────────────────
@pytest.fixture
def terse_reset():
    import audit_core.mcp_server as m
    yield m
    m._terse = False


class TestTerseMode:
    _DATA = {
        "runs": [
            {"tool": "oracle-scan", "findings": [{"x": 1}, {"x": 2}]},
            {"tool": "dos-scan", "findings": [{"x": 3}]},
        ],
        "notes": "n", "degraded": False,
    }

    def test_digest_rolls_up_findings(self):
        import audit_core.mcp_server as m
        dig = m._digest(self._DATA)
        assert dig["runs"] == 2               # list → count
        assert dig["_findingsTotal"] == 3     # summed across runs
        assert dig["degraded"] is False

    def test_full_vs_terse_write_and_return(self, tmp_path, terse_reset):
        m = terse_reset
        p = tmp_path / "static-analysis.json"
        m._terse = False
        full = asyncio.run(m._write_and_return(p, self._DATA, None))
        # Full artifact returned, plus the derived scope/degraded summary the
        # static-analysis write recomputes on every producer (#3478, #3480) —
        # the in-memory return and the on-disk file must not disagree.
        assert {k: full[k] for k in self._DATA} == self._DATA
        assert full["degradedTools"] == [] and full["coverageUnknownTools"] == 0
        assert full["outOfScopeFindingsDropped"] == 0
        m._terse = True
        terse = asyncio.run(m._write_and_return(p, self._DATA, None))
        assert "summary" in terse and "runs" not in terse   # digest, not full data
        assert terse["resource"] == "audit://static-analysis.json"
        assert terse["summary"]["_findingsTotal"] == 3
        assert p.is_file()                              # artifact still on disk both ways

    def test_set_verbosity_tool(self, terse_reset):
        m = terse_reset
        assert m.set_verbosity("terse") == {"mode": "terse"} and m._terse is True
        assert m.set_verbosity("full") == {"mode": "full"} and m._terse is False


class TestRecordingSinksNeverGated:
    """Gating is process-global and physically removes tools from the shared
    server, so one agent's ``set_phase`` disarms every other concurrent agent.
    When that removed a recording sink mid-review, six Phase-4 lanes lost their
    findings and invariants outright (``Unknown tool: add_finding``) and
    ``untested-invariants.json`` was never written. Write sinks must survive."""

    _MAP = {
        "add_finding": "p4",
        "add_suspicious_site": "p4",
        "promote_to_exploit_candidate": "p4",
        "add_untested_invariant": "p4",
        "surface_scan": "p1",
        "scan_all": "p3",
        "list_artifacts": "core",
    }

    @pytest.mark.parametrize("phase", ["p0", "p1", "p3", "p7", "p8", "p10"])
    def test_sinks_survive_every_unrelated_phase(self, phase):
        keep = mp.active_tool_names(self._MAP, {phase})
        for sink in mp.ALWAYS_ON_TOOLS:
            assert sink in keep, f"{sink} was gated away by set_phase({phase})"

    def test_gating_still_narrows_non_sink_tools(self):
        keep = mp.active_tool_names(self._MAP, {"p1"})
        assert "surface_scan" in keep
        assert "scan_all" not in keep      # p3 tool stays hidden
        assert "list_artifacts" in keep    # always-on core group

    def test_sinks_survive_even_when_their_own_phase_is_active(self):
        keep = mp.active_tool_names(self._MAP, {"p4"})
        assert {"add_finding", "surface_scan"} & keep == {"add_finding"}

    def test_sinks_keep_their_phase_group_for_the_checklists(self):
        # They are ungateable, NOT reclassified — the generated p4 checklist
        # must still list them.
        assert mp.group_for("add_finding", "Phase 4 — record a confirmed finding") == "p4"
