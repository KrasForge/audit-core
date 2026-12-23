"""Suite-wide fixtures.

The phase-order gate (:mod:`audit_core.phase_closure`) refuses a phase-N tool
while an earlier phase has unaccounted tools. That is the right default for an
audit run and the wrong one for this suite: a unit test invokes one tool against
a fixture repo with no pipeline behind it, which is exactly the shape the gate is
built to refuse. Every such test would have to close ten phases first to assert
anything about one detector.

So the gate is off by default here and the tests that own it
(``test_phase_gate.py``) switch it back on explicitly — including a case that
asserts the *unset* environment gates, so the shipped default is covered rather
than assumed.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _phase_gate_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "off")


@pytest.fixture(autouse=True)
def _reset_mcp_phase_state():
    """Undo any ``set_phase`` a test performed, per session and shared. (#3473)

    ``_active_groups_by_session`` is process-global, and every in-process caller
    that passes no ``ctx`` shares the one ``"default"`` key — so a test that
    narrows the phase leaks it into every later test in the same process.

    That was survivable while the dispatch gate treated presence in the live
    registry as permission: a leaked phase changed the listing, and the listing
    let the call through anyway. #3473 made the caller's own phase the authority
    (it had to: the registry is now the union of every session's phase, so
    registry-as-permission would widen every session to the union), which turns
    the leak into five unrelated tests refusing tools they never gated.

    Imported lazily so a test run that never touches the MCP server does not pay
    to import it.
    """
    try:
        import audit_core.mcp_server as mod
    except Exception:  # noqa: BLE001 — the server is optional for most tests
        yield
        return
    saved_shared = mod._active_groups
    saved_sessions = dict(mod._active_groups_by_session)
    yield
    mod._active_groups = saved_shared
    mod._active_groups_by_session.clear()
    mod._active_groups_by_session.update(saved_sessions)
    mod._apply_gating()


@pytest.fixture(autouse=True)
def _sandbox_only_on_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Most tests fake a tool with a stub binary or a patched ``subprocess``.

    Confining those would test bwrap's presence on the host instead.
    ``test_confinement.py`` unsets this and covers the shipped default.
    """
    monkeypatch.setenv("AUDIT_CORE_SANDBOX", "off")


@pytest.fixture(autouse=True)
def _no_memory_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whether a tool gets a memory cgroup depends on the host's service manager.

    ``test_runner.py`` covers it, against a real one where there is one.
    """
    from audit_core import runner

    monkeypatch.setattr(runner, "_memory_scope_usable", lambda: False)


@pytest.fixture
def reference_logos(monkeypatch: pytest.MonkeyPatch) -> None:
    """Optimisation problems answered by the solvers Logos replaced (AUDIT-210).

    ``test_logos_parity.py`` shows that the real one gives the same answers.
    """
    from audit_core import logos_client
    from tests.reference_solvers import answer

    monkeypatch.setattr(logos_client, "solve_opt", lambda problem: answer(problem)["result"])


@pytest.fixture
def no_logos(monkeypatch: pytest.MonkeyPatch) -> None:
    """A machine without Logos, whatever this one has."""
    from audit_core import logos_client

    monkeypatch.setattr(logos_client, "available", lambda: False)
