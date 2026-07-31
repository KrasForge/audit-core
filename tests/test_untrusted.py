"""Tests for the untrusted-code consent/isolation gate (#3332).

The gate this replaced asked for permission and then ran the target's build
with the auditor's full ambient authority anyway, because ``AUDIT_CORE_SANDBOX``
defaults to ``off`` and no build call site requested isolation. These tests pin
the property that inversion exists to establish: **a refusal must mean the host
cannot confine the target's code, and an allowed run must actually confine it.**
"""

from __future__ import annotations

from unittest.mock import patch

from audit_core.untrusted import (
    ALLOW_VAR,
    BuildGate,
    build_gate_note,
    untrusted_build_gate,
)

_MOD = "audit_core.untrusted.sandbox_backend"


def _gate(*, backend: str, consent: str | None) -> BuildGate:
    env = {} if consent is None else {ALLOW_VAR: consent}
    with patch.dict("os.environ", env, clear=False), \
            patch(_MOD, return_value=backend):
        if consent is None:
            import os
            os.environ.pop(ALLOW_VAR, None)
        return untrusted_build_gate()


# ── the inversion ───────────────────────────────────────────────────────────


def test_sandbox_available_runs_without_consent():
    # The whole point: where the host can isolate the target's code, running it
    # needs no prompt — because refusing is what pushed operators to run the
    # same build by hand outside the framework, unsandboxed and unscrubbed.
    gate = _gate(backend="bwrap", consent=None)
    assert gate.allowed is True
    assert gate.isolated is True
    assert gate.backend == "bwrap"


def test_no_sandbox_and_no_consent_refuses():
    # Without a backend there is nothing between the target's code and the
    # host, which is the case that genuinely warrants a human decision.
    gate = _gate(backend="", consent=None)
    assert gate.allowed is False
    assert gate.isolated is False
    assert "no sandbox backend" in gate.reason


def test_no_sandbox_with_consent_runs_unisolated_and_says_so():
    # The escape hatch still works, but the artifact must not imply isolation
    # that did not happen — unsandboxed ≠ isolated, the way empty ≠ clean.
    gate = _gate(backend="", consent="1")
    assert gate.allowed is True
    assert gate.isolated is False
    assert "UNISOLATED" in gate.reason


def test_explicit_opt_out_beats_an_available_sandbox():
    # An operator who wants the pre-#3332 default back can have it.
    for value in ("0", "false", "off", "no", "never", "deny"):
        gate = _gate(backend="bwrap", consent=value)
        assert gate.allowed is False, value
        assert "DISABLED" in gate.reason


def test_sandbox_property_is_what_callers_pass_to_run():
    # `run(sandbox=...)` overrides the `off` policy default; leaving isolation
    # to the policy is exactly the bug — so the gate hands callers an explicit
    # request rather than None.
    assert _gate(backend="bwrap", consent=None).sandbox is True
    assert _gate(backend="", consent="1").sandbox is False


# ── the note ────────────────────────────────────────────────────────────────


def test_refusal_note_leads_with_the_disambiguation():
    # A refusal leaves every tally at its zero/false default; the note has to
    # say those are UNKNOWN rather than clean, or "0 findings" reads as a pass.
    note = build_gate_note(_gate(backend="", consent=None), subject="build")
    assert note.startswith("BUILD NOT ATTEMPTED")
    assert "UNKNOWN, not clean" in note


def test_caller_supplied_consequence_names_the_actual_fields():
    # The calling phase knows which fields go stale; this module does not, and
    # a vague "the values below" is the vagueness #3111 replaced.
    note = build_gate_note(
        _gate(backend="", consent=None),
        subject="build",
        consequence="buildSuccess=false means no compiler ran.",
    )
    assert "buildSuccess=false means no compiler ran." in note


def test_allowed_note_still_records_how_it_ran():
    # "It ran" and "it ran with nothing between it and your host" are different
    # facts, and the artifact has to be able to distinguish them.
    isolated = build_gate_note(_gate(backend="bwrap", consent=None))
    bare = build_gate_note(_gate(backend="", consent="1"))
    assert "ISOLATED under bwrap" in isolated
    assert "UNISOLATED" in bare
