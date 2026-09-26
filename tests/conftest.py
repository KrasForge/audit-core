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
def _jev_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reaches the real Jev API, whatever the developer's shell holds.

    `audit_core.jev` is on whenever TYPESAFE_API_KEY is set, and it sends
    target source to a third party. A test that wants a model answer uses
    `jev.override_transport(StubTransport(...))`, which sets a fake key for
    its block only. The memoised function state is per phase, so it is reset
    per test too. (#3849, #3859)
    """
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    from audit_core import jev_state

    jev_state.reset_memo()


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
