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
