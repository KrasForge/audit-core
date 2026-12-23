"""A gated-out MCP tool must not read as a non-existent one (issue #3301).

Phase gating removes a tool from the live registry, so calling it raised
``Unknown tool: X`` — byte-identical to what a genuinely non-existent tool
produces. An agent reading that concludes the capability does not exist and moves
on, which is silent coverage loss: the tool is one ``set_phase`` away. Observed
on a real run — ``code_hygiene_scan`` under ``set_phase("p3")`` reads as missing
when it merely sits in a ``p3-scan`` sub-group.

The second half is the shared-state hazard: ``_active_groups`` was module-global,
so one server process had one phase shared by the main agent and every subagent
granted the server. A lead that called ``set_phase`` changed what its parent saw.

Phase state is now keyed per session and **enforcement** is per session — a call
is judged against the calling session's phase, and a tool that session is
entitled to is dispatched even when another session narrowed the shared registry.
``tools/list`` remains shared, because MCPServer serves it from one registry dict,
so the *advertised* surface is still last-writer-wins and ``set_phase`` says so.
``TestPerSessionPhase`` pins both halves so neither is mistaken for the other.

That per-session guarantee had a hole, closed in #3348: a session which had
never called ``set_phase`` fell back to ``_active_groups``, and since every
``set_phase`` overwrites that, "the process default" was really "whatever phase
the last session chose". Two concurrent audits on one server were enough — one
shell finishing at p9 left a second shell working in p3 with every call refused,
and its operator dropped to the CLI mid-audit. The fallback is now a separate
startup-only default that ``set_phase`` never moves.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from audit_core import mcp_server as m
from audit_core.mcp_phases import CLIENT_KEY


def _call(tool: str, args: dict) -> dict:
    loop = asyncio.new_event_loop()
    try:
        result = loop.run_until_complete(m.mcp.call_tool(tool, args))
    finally:
        loop.close()
    return json.loads(result.content[0].text)


def _call_raw(tool: str, args: dict) -> None:
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(m.mcp.call_tool(tool, args))
    finally:
        loop.close()


@pytest.fixture(autouse=True)
def _restore_full_surface():
    """Gating is process-global, so every test must hand it back ungated."""
    yield
    _call("set_phase", {"phase": "all"})


def test_gated_tool_says_it_is_gated_not_missing() -> None:
    _call("set_phase", {"phase": "p3"})
    with pytest.raises(ToolError) as exc:
        _call_raw("code_hygiene_scan", {"repo": "/tmp"})

    msg = str(exc.value)
    assert "gated out of the active phase, not absent" in msg
    # Actionable: names the group it lives in and how to get it back.
    assert "p3-scan" in msg
    assert "set_phase" in msg
    assert "Unknown tool" not in msg


def test_a_genuinely_absent_tool_still_reads_as_unknown() -> None:
    """The diagnostic must not swallow the real not-found case."""
    with pytest.raises(ToolError) as exc:
        _call_raw("no_such_tool_at_all", {})
    assert "Unknown tool" in str(exc.value)
    assert "gated out" not in str(exc.value)


def test_a_visible_tool_is_unaffected() -> None:
    """Wrapping the lookup must not disturb a normal in-phase call."""
    _call("set_phase", {"phase": "p3"})
    data = _call("list_tool_groups", {})
    assert data["activeGroups"] == ["p3"]


def test_gating_still_narrows_the_visible_surface() -> None:
    """The diagnostic works at the *call* boundary, so tools/list stays small.

    Keeping gated tools in the registry would have been the easy way to make the
    call loud, and would have defeated the entire point of gating.
    """
    ungated = _call("set_phase", {"phase": "all"})["visibleToolCount"]
    gated = _call("set_phase", {"phase": "p3"})["visibleToolCount"]
    assert gated < ungated
    assert "code_hygiene_scan" not in m.mcp._tool_manager._tools


def test_set_phase_reports_the_phase_it_replaced() -> None:
    """Within one session, re-phasing still reports what it displaced.

    No cross-session warning here: the default session is the only one, so there
    is no other phase to diverge from. ``TestPerSessionPhase`` covers that.
    """
    m._active_groups_by_session.clear()
    _call("set_phase", {"phase": "p3"})
    data = _call("set_phase", {"phase": "p5"})

    assert data["activeGroups"] == ["p5"]
    assert data["replacedActiveGroups"] == ["p3"]
    assert "otherSessionPhases" not in data


def test_first_gating_call_carries_no_replacement_warning() -> None:
    """Going from the ungated surface to a phase replaces nothing."""
    _call("set_phase", {"phase": "all"})
    data = _call("set_phase", {"phase": "p4"})
    assert "replacedActiveGroups" not in data
    assert "warning" not in data


def test_reselecting_the_same_phase_is_not_reported_as_a_change() -> None:
    _call("set_phase", {"phase": "p4"})
    data = _call("set_phase", {"phase": "p4"})
    assert "warning" not in data


def test_groups_exposing_is_derived_from_the_live_registry() -> None:
    """Not a hand-kept table — a newly registered tool must be nameable."""
    # conservation_scan was registered in the same change; its group must resolve.
    assert m._GROUP_MAP["conservation_scan"].startswith("p3-scan")
    exposing = m._groups_exposing("conservation_scan")
    assert exposing[0] == m._GROUP_MAP["conservation_scan"]
    assert "p3-scan" in exposing and "all" in exposing


def test_unknown_tool_name_falls_back_to_all() -> None:
    assert m._groups_exposing("not_a_registered_tool") == ["all"]


def test_installing_the_diagnostic_twice_is_a_no_op() -> None:
    """Import-time install must be idempotent — double-wrapping would nest."""
    before = m.mcp._tool_manager.call_tool
    m._install_gated_call_diagnostic()
    assert m.mcp._tool_manager.call_tool is before


# ── per-session phase state (#3301) ─────────────────────────────────────────

class _FakeSession:
    """Two distinct identities stand in for two connections."""

    def __init__(self, name: str) -> None:
        self.name = name


class _FakeCtx:
    """One call of a client that came over HTTP."""

    def __init__(self, session: _FakeSession) -> None:
        self.session = session
        self.request_context = SimpleNamespace(request=SimpleNamespace(
            scope={CLIENT_KEY: "reviewer"}, headers={"mcp-session-id": session.name}))


class TestPerSessionPhase:
    """`_active_groups` was one phase for the whole process.

    A lead subagent calling `set_phase` changed what its parent could see, and the
    symptom was a tool that read as non-existent. Enforcement is now per session.

    What is deliberately NOT fixed: `tools/list` is served from a single
    `mcp._tool_manager._tools` dict MCPServer does not partition, so the *advertised*
    surface is still last-writer-wins. These tests pin both halves so neither is
    mistaken for the other.
    """

    @pytest.fixture(autouse=True)
    def _clean(self):
        m._active_groups_by_session.clear()
        yield
        m._active_groups_by_session.clear()
        _call("set_phase", {"phase": "all"})

    @pytest.fixture
    def repo(self, tmp_path: Path) -> str:
        """A repo path whose *sibling* output dir is writable.

        These two tests let the tool actually run, and they passed `/tmp`. Since
        #3509 the default output dir is a sibling of the target rather than a
        directory inside it, so `/tmp` resolves to `/tmp-audit-output` — at the
        filesystem root, which no unprivileged user can create. The tool then
        raised `[Errno 13] Permission denied` and the ToolError was read as the
        phase gate refusing the call, which is the exact thing these tests
        exist to distinguish. Nothing here is about `/tmp`; it only needed a
        directory. (#3509 fallout)
        """
        d = tmp_path / "repo"
        (d / "src").mkdir(parents=True)
        return str(d)

    def _call(self, tool: str, args: dict, ctx: object | None):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(
                m.mcp._tool_manager.call_tool(
                    tool, args, context=ctx, convert_result=False),
            )
        finally:
            loop.close()

    def test_two_sessions_hold_independent_phases(self) -> None:
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        self._call("set_phase", {"phase": "p5"}, b)

        assert m._groups_for_session(m._session_key(a)) == {"p3"}
        assert m._groups_for_session(m._session_key(b)) == {"p5"}

    def test_another_sessions_phase_cannot_deny_a_permitted_call(self, repo) -> None:
        """The actual regression: B narrowing the registry broke A's calls."""
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        self._call("set_phase", {"phase": "p5"}, b)

        # Since #3473 the registry is the UNION, so A's p3 tool is still
        # ADVERTISED after B moves -- B can no longer make A read "this phase
        # exposes no tools" and skip the work.
        assert "scan_all" in m.mcp._tool_manager._tools
        # …and A is entitled to it, so the call goes through.
        self._call("scan_all", {"repo": repo}, a)

    def test_the_union_does_not_widen_what_a_session_may_call(self) -> None:
        """Over-advertising is only safe because enforcement is unchanged: B's
        p5 tool is now in A's listing, and A still cannot call it. (#3473)"""
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        self._call("set_phase", {"phase": "p5"}, b)

        assert "certora_prep" in m.mcp._tool_manager._tools   # advertised…
        with pytest.raises(ToolError) as exc:                  # …but refused
            self._call("certora_prep", {"repo": "/tmp"}, a)
        assert "gated out of the active phase" in str(exc.value)

    def test_a_session_is_never_advertised_less_than_its_own_phase(self) -> None:
        # The property that matters: whatever any other session does, every
        # tool in my phase stays in the listing I am served.
        a = _FakeCtx(_FakeSession("A"))
        self._call("set_phase", {"phase": "p3"}, a)
        mine = set(m.mcp._tool_manager._tools)
        for phase in ("p5", "p8", "p0"):
            self._call("set_phase", {"phase": phase}, _FakeCtx(_FakeSession(phase)))
            assert mine <= set(m.mcp._tool_manager._tools)

    def test_a_tool_outside_the_callers_own_phase_is_still_refused(self) -> None:
        a = _FakeCtx(_FakeSession("A"))
        self._call("set_phase", {"phase": "p3"}, a)
        with pytest.raises(ToolError) as exc:
            self._call("code_hygiene_scan", {"repo": "/tmp"}, a)
        assert "gated out of the active phase" in str(exc.value)
        assert "this session's active group(s)" in str(exc.value)

    def test_the_refusal_names_the_callers_phase_not_the_registrys(self) -> None:
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        self._call("set_phase", {"phase": "p5"}, b)
        with pytest.raises(ToolError) as exc:
            self._call("code_hygiene_scan", {"repo": "/tmp"}, a)
        # A is on p3; the message must say p3, not the registry's p5.
        assert "['p3']" in str(exc.value)

    def test_an_unknown_tool_still_reads_as_unknown_per_session(self) -> None:
        a = _FakeCtx(_FakeSession("A"))
        self._call("set_phase", {"phase": "p3"}, a)
        with pytest.raises(ToolError) as exc:
            self._call("no_such_tool_at_all", {}, a)
        assert "Unknown tool" in str(exc.value)

    def test_set_phase_reports_other_sessions_on_a_different_phase(self) -> None:
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        result = self._call("set_phase", {"phase": "p5"}, b)

        assert result["otherSessionPhases"], "divergence must be surfaced"
        note = result["note"]
        # Since #3473 the listing is the union, so the honest statement is that
        # this call cannot narrow another session's surface -- not a warning
        # that it just did.
        assert "union of every session" in note
        assert "cannot narrow" in note
        assert "warning" not in result

    def test_no_warning_when_every_session_agrees(self) -> None:
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        result = self._call("set_phase", {"phase": "p3"}, b)
        assert "otherSessionPhases" not in result
        assert "warning" not in result

    def test_a_session_that_never_set_a_phase_uses_the_startup_default(self) -> None:
        """Startup `--phase` / AUDIT_CORE_MCP_PHASES must still apply.

        This is what the test always claimed to check. Its body checked
        something else: it had session A call `set_phase` and asserted a fresh
        session inherited *that*, which is the defect, not the requirement. The
        startup default is now its own state and is the only thing a fresh
        session is held to. (#3348)
        """
        original = m._default_groups
        try:
            m._default_groups = {"p3"}          # as `--phase p3` would set it
            fresh = _FakeCtx(_FakeSession("FRESH"))
            assert m._groups_for_session(m._session_key(fresh)) == {"p3"}
        finally:
            m._default_groups = original

    def test_another_sessions_phase_does_not_leak_to_a_fresh_session(self) -> None:
        """The live failure. (#3348)

        `_groups_for_session` fell back to `_active_groups`, which every
        `set_phase` overwrites — so "the process default" silently became
        "whatever phase the last session chose". With one shell's audit ending
        at p9, a second shell working in p3 had every p3 call refused, and its
        operator abandoned the MCP surface for the CLI mid-audit.
        """
        a = _FakeCtx(_FakeSession("A"))
        self._call("set_phase", {"phase": "p9"}, a)
        fresh = _FakeCtx(_FakeSession("FRESH"))
        assert m._groups_for_session(m._session_key(fresh)) is None, (
            "a session that never narrowed must not inherit another's phase"
        )

    def test_a_fresh_session_can_still_call_a_tool_outside_the_other_phase(self, repo):
        """The symptom, end to end: A on p9, FRESH calls a p3 tool."""
        a = _FakeCtx(_FakeSession("A"))
        self._call("set_phase", {"phase": "p9"}, a)
        assert "scan_all" not in m.mcp._tool_manager._tools   # listing is p9
        fresh = _FakeCtx(_FakeSession("FRESH"))
        self._call("scan_all", {"repo": repo}, fresh)         # must not raise

    def test_list_tool_groups_reports_the_callers_own_phase(self) -> None:
        """The diagnostic must answer "what phase am I in", not "what did the
        last session pick". Reporting the shared listing is what hid a
        cross-session phase leak from the operator debugging it. (#3348)"""
        a, b = _FakeCtx(_FakeSession("A")), _FakeCtx(_FakeSession("B"))
        self._call("set_phase", {"phase": "p3"}, a)
        self._call("set_phase", {"phase": "p9"}, b)
        seen = self._call("list_tool_groups", {}, a)
        assert seen["activeGroups"] == ["p3"], "A must be told it is on p3"
        # The listing is the UNION since #3473, so A's own p3 tools are still
        # advertised -- which is the whole point: A can never be told its phase
        # is empty because B moved.
        assert seen["advertisedGroups"] == ["p3", "p9"]
        assert "note" in seen

    def test_list_tool_groups_is_quiet_when_the_listing_agrees(self) -> None:
        a = _FakeCtx(_FakeSession("A"))
        self._call("set_phase", {"phase": "p3"}, a)
        seen = self._call("list_tool_groups", {}, a)
        assert seen["activeGroups"] == ["p3"]
        assert "advertisedGroups" not in seen
        assert "note" not in seen

    def test_set_phase_does_not_move_the_startup_default(self) -> None:
        original = m._default_groups
        try:
            m._default_groups = None
            self._call("set_phase", {"phase": "p5"}, _FakeCtx(_FakeSession("A")))
            assert m._default_groups is None, (
                "set_phase must move the listing, never the startup default"
            )
        finally:
            m._default_groups = original

    def test_no_context_falls_back_to_the_default_session(self) -> None:
        """The in-process `mcp.call_tool` path must behave exactly as before."""
        assert m._session_key(None) == "default"
        self._call("set_phase", {"phase": "p4"}, None)
        assert m._groups_for_session("default") == {"p4"}

    def test_a_context_without_a_session_is_tolerated(self) -> None:
        class NoSession:
            @property
            def session(self):
                raise RuntimeError("no active request context")

        assert m._session_key(NoSession()) == "default"


def test_a_tool_visible_in_the_registry_is_never_refused() -> None:
    """The registry is the authority on visibility; the phase only covers absence.

    Checking the phase before the registry made the gate *stricter* than
    `tools/list`: a caller that sets `_active_groups` directly (without
    `_apply_gating`) leaves a narrow phase over a full registry, and a perfectly
    visible tool started raising. Three tests in the suite do exactly that, and
    refusing something you advertise is incoherent regardless. (#3301)
    """
    m._active_groups_by_session.clear()
    original = m._active_groups
    try:
        # Narrow phase, full registry — the inconsistent state.
        m._active_groups = {"p3"}
        m.mcp._tool_manager._tools = dict(m._ALL_TOOLS)
        assert m.mcp._tool_manager.get_tool("taint_scan") is not None
        # `taint_scan` is not in p3, but it IS advertised, so it must dispatch.
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(m.mcp._tool_manager.call_tool(
                "taint_scan", {"repo": ".", "skip_tools": True},
                context=None, convert_result=False))
        finally:
            loop.close()
    finally:
        m._active_groups = original
        m._active_groups_by_session.clear()
        _call("set_phase", {"phase": "all"})
