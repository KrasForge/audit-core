"""Phase 5 for the Circom pack — the proving round-trip.

The dynamic check available to a circuit is that its own toolchain agrees with
itself: compile the circuit, and verify the ceremony transcript the project
ships. Both need `circom` / `snarkjs` and the project's own artefacts, so both
degrade with a `skippedReason` rather than a verdict when either is absent —
the rule Phase 1.9 learned the hard way, where an infrastructure failure
reported as `ceremonyVerified: false` announced one of the most severe ZK
findings about a ceremony that was never checked (#2944).
"""

from __future__ import annotations

from pathlib import Path

from audit_core.runner import result_skip_reason, run, tool_skip_reason

_TIMEOUT = 600


def _step(name: str, ran: bool, ok: bool, reason: str = "", detail: str = "") -> dict:
    return {"step": name, "ran": ran, "ok": ok, "skippedReason": reason,
            "detail": detail[:300]}


def run_prove(
    circuit_dir: Path, *, skip_tools: bool = False, timeout: int = _TIMEOUT,
) -> dict:
    """Compile the circuit and verify the ceremony transcript, where possible."""
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_circuit_paths

    circuit_dir = Path(circuit_dir).resolve()
    steps: list[dict] = []

    circuits = iter_circuit_paths(circuit_dir)
    if not circuits:
        return {
            "pack": "circom", "tool": "snarkjs", "ran": False, "ok": False,
            "skippedReason": "no ZK circuit source (*.circom) to prove",
            "steps": [], "notes": "",
        }

    # ── compile ──────────────────────────────────────────────────────────
    reason = tool_skip_reason(
        "circom", skip_tools=skip_tools,
        install_hint="cargo install --git https://github.com/iden3/circom circom")
    if reason:
        steps.append(_step("compile", False, False, reason))
    else:
        import tempfile

        with tempfile.TemporaryDirectory(prefix="audit-core-circom-prove-") as td:
            proc = run(["circom", str(circuits[0]), "--r1cs", "-o", td],
                       circuit_dir, timeout=timeout)
            unfinished = result_skip_reason(proc)
            if unfinished:
                steps.append(_step("compile", False, False, f"circom {unfinished}"))
            else:
                steps.append(_step(
                    "compile", True, proc.returncode == 0, "",
                    (proc.stderr or proc.stdout or "").strip()))

    # ── ceremony verify ──────────────────────────────────────────────────
    reason = tool_skip_reason(
        "snarkjs", skip_tools=skip_tools, install_hint="npm install -g snarkjs")
    if reason:
        steps.append(_step("ceremony-verify", False, False, reason))
    else:
        from audit_core.phases.p1_fingerprinting.zk_provenance import (
            _find_zkey,
            _verify_ceremony,
        )

        zkey = _find_zkey(circuit_dir, None)
        if zkey is None:
            steps.append(_step(
                "ceremony-verify", False, False,
                "no *.zkey outside vendored paths, so there is no transcript "
                "to verify"))
        else:
            verdict = _verify_ceremony(circuit_dir, zkey, None)
            if verdict == "unknown":
                steps.append(_step(
                    "ceremony-verify", False, False,
                    "the transcript could not be verified; unknown, not failed"))
            else:
                steps.append(_step("ceremony-verify", True, bool(verdict)))

    ran = any(s["ran"] for s in steps)
    return {
        "pack": "circom",
        "tool": "snarkjs",
        "ran": ran,
        "ok": ran and all(s["ok"] for s in steps if s["ran"]),
        "skippedReason": "" if ran else "no proving step could run",
        "steps": steps,
        "notes": "",
    }
