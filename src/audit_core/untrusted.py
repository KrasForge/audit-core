"""Consent + isolation policy for executing the audit target's own code.

Building or testing the target runs ITS build, test and dependency scripts on
this host — ``forge test``/``vm.ffi``, ``npm`` postinstall, ``hardhat.config.js``,
``build.rs``, a pytm model. That is arbitrary code execution, and every phase
that does it has to make the same decision the same way. This module owns that
decision so there is exactly one of it.

**The decision is about isolation, not permission.** (#3332)

The original gate (#1800) asked only "did the operator consent?", then ran the
build with the auditor's full ambient authority anyway, because
:data:`audit_core.runner.SANDBOX_VAR` defaults to ``off`` and none of the build
call sites requested a sandbox. That inverted the incentive it meant to create:

* a phase that refused to build recorded ``buildStatus="not-attempted"``, and
  the completeness contract pushes an agent to un-degrade the phase;
* the obvious way to un-degrade it is to run the same build **by hand outside
  the framework** — no env allowlist, no process-group kill boundary, no memory
  cap, no sandbox, full ambient environment;
* so the gate's real effect was to move the untrusted build from the more
  controlled path to the less controlled one, while the "protection" it bought
  on the controlled path was a prompt and nothing else.

It was also only ever consulted by two phases (p1 ``environment_setup``, p2
``run_pytm``). Phase 5 ran the same target's test suite, and the p1 coverage
runners ran ``forge coverage`` / ``hardhat coverage``, without asking at all —
so advancing one phase bypassed it.

The rule here instead: **when the host can isolate the target's code, run it
isolated and don't ask. Ask only when there is nothing between that code and
the host** — which is the case that actually warrants a human decision.

``AUDIT_CORE_ALLOW_UNTRUSTED_BUILD`` keeps working and keeps its old spelling,
but now means "run the target's code even though this host cannot isolate it".
Setting it to a false-y value (``0``/``off``/``no``/``never``) refuses the
target's code unconditionally, sandbox or not, for operators who want the
pre-#3332 default back.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from audit_core.runner import sandbox_backend

#: Operator consent for running the target's own code with no isolation.
#: Truthy → run it anyway; false-y → never run it; unset → let the sandbox decide.
ALLOW_VAR = "AUDIT_CORE_ALLOW_UNTRUSTED_BUILD"

_TRUE = ("1", "true", "on", "yes", "allow")
_FALSE = ("0", "false", "off", "no", "never", "deny")


@dataclass(frozen=True)
class BuildGate:
    """The resolved decision for running the untrusted target's own code.

    ``allowed`` says whether to run it at all; ``isolated`` whether it will be
    confined when it does. ``reason`` is always populated — including on the
    allowed path — because "it ran" and "it ran with nothing between it and
    your host" are different facts and the artifact has to be able to say
    which one happened. Unsandboxed ≠ isolated, the same way empty ≠ clean.
    """

    allowed: bool
    isolated: bool
    backend: str
    reason: str

    @property
    def sandbox(self) -> bool:
        """The ``sandbox=`` argument to pass to :func:`audit_core.runner.run`.

        Requesting isolation per call is what overrides the ``off`` default of
        ``AUDIT_CORE_SANDBOX``; leaving it to the policy would silently give
        the untrusted build the auditor's full ambient authority.
        """
        return self.isolated


def untrusted_build_gate() -> BuildGate:
    """Resolve whether — and how — the target's own code may run here.

    Isolation first: a host with ``bwrap``/``sandbox-exec`` runs the build
    confined and needs no prompt. Without a backend the operator must opt in
    explicitly, because then the target's code really does get the host.
    """
    consent = os.environ.get(ALLOW_VAR, "").strip().lower()
    if consent in _FALSE:
        return BuildGate(
            allowed=False,
            isolated=False,
            backend="",
            reason=(
                f"execution of the target's own build/test scripts is DISABLED "
                f"({ALLOW_VAR}={consent}). Unset it to run the target's code "
                f"under this host's sandbox, or set it to 1 to run it "
                f"unisolated."
            ),
        )

    backend = sandbox_backend()
    if backend:
        return BuildGate(
            allowed=True,
            isolated=True,
            backend=backend,
            reason=(
                f"the target's build/test scripts ran ISOLATED under "
                f"{backend}; its filesystem writes were confined and it saw an "
                f"allowlisted, secret-free environment."
            ),
        )

    if consent in _TRUE:
        return BuildGate(
            allowed=True,
            isolated=False,
            backend="",
            reason=(
                f"the target's build/test scripts ran UNISOLATED — no sandbox "
                f"backend (bwrap/sandbox-exec) on this host and {ALLOW_VAR} is "
                f"set. They executed with this host's ambient authority "
                f"(filesystem, network), limited only by the runner's "
                f"environment allowlist and resource caps."
            ),
        )

    return BuildGate(
        allowed=False,
        isolated=False,
        backend="",
        reason=(
            f"the target's build/test scripts were NOT executed: no sandbox "
            f"backend on this host, so running them would be arbitrary code "
            f"execution with your ambient authority. Install bubblewrap "
            f"(`bwrap`) to run them isolated, or set {ALLOW_VAR}=1 to run them "
            f"unisolated anyway — ideally inside a container/VM."
        ),
    )


def build_gate_note(
    gate: BuildGate, *, subject: str = "build", consequence: str = ""
) -> str:
    """A phase note for *gate*, leading with the disambiguation when refused.

    A refusal leaves every downstream tally at its zero/false default, and
    ``buildSuccess=false`` / ``0 tests`` then reads as "this target is broken"
    rather than "we never looked". *consequence* spells out which fields those
    are for the calling phase — the caller knows them and this module does not,
    and a generic "the false/zero values below" is exactly the vagueness #3111
    replaced with named fields. (#3111, #3332)
    """
    if gate.allowed:
        return f"[{subject}] {gate.reason}\n"
    detail = consequence or (
        f"the false/zero {subject} values below mean no tool was ever invoked, "
        f"NOT that the target failed; they are UNKNOWN, not clean."
    )
    return f"{subject.upper()} NOT ATTEMPTED — {detail} {gate.reason}\n"
