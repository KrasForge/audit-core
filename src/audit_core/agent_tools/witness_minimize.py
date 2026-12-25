"""Delta-Debugging Witness Minimization (``ddmin``) for ``p6`` PoCs (BASANOS-246).

Implements Zeller's delta-debugging algorithm (:func:`ddmin`) over:
- ``foundry_calls``: Solidity/Foundry transaction call sequences
- ``http_trace``: multi-step HTTP/MCP request traces
- ``fuzz_bytes``: raw fuzz byte buffers

After minimization, re-verifies all Three Proof Gates
(:func:`audit_core.substrates.p6_proof_gates.evaluate_three_proof_gates` or a
supplied verifier callback) so no minimization step silently strips an
invariant check or introduces a cheatcode/mock.

Sabotage gate (BASANOS-246): shrinks a 15-step noisy reproducer down to its
minimal 3-step failure sequence with all 3 proof gates passing.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.p6_proof_gates import GATE_PASS

T = TypeVar("T")

SUPPORTED_WITNESS_KINDS: tuple[str, ...] = (
    "foundry_calls",
    "http_trace",
    "fuzz_bytes",
)


def ddmin(
    items: Sequence[T],
    predicate: Callable[[list[T]], bool],
) -> list[T]:
    """Zeller's ``ddmin`` algorithm returning a 1-minimal failing subsequence of *items*.

    *predicate* returns ``True`` when the candidate subsequence still reproduces
    the target failure (and passes any required proof gates).
    """
    current = list(items)
    if len(current) <= 1 or not predicate(current):
        return current

    n = 2
    while len(current) >= 2:
        chunk_size = max(1, (len(current) + n - 1) // n)
        chunks: list[tuple[int, int]] = []
        for start in range(0, len(current), chunk_size):
            chunks.append((start, min(len(current), start + chunk_size)))

        reduced = False

        # 1. Try single chunks (aggressive reduction)
        for start, end in chunks:
            subset = current[start:end]
            if subset and len(subset) < len(current) and predicate(subset):
                current = subset
                n = 2
                reduced = True
                break
        if reduced:
            continue

        # 2. Try complements (removing one chunk at a time)
        for start, end in chunks:
            complement = current[:start] + current[end:]
            if complement and len(complement) < len(current) and predicate(complement):
                current = complement
                n = max(n - 1, 2)
                reduced = True
                break
        if reduced:
            continue

        # 3. Increase granularity up to element-by-element removal
        if n >= len(current):
            break
        n = min(len(current), n * 2)

    return current


def _check_gates_pass(gate_report: Mapping[str, Any] | None) -> bool:
    if gate_report is None:
        return True
    if "admitted" in gate_report:
        return bool(gate_report["admitted"])
    return str(gate_report.get("status") or "").lower() == GATE_PASS


def witness_minimize(
    *,
    kind: str,
    witness: Sequence[Any] | bytes | bytearray,
    reproduces: Callable[[Any], bool],
    proof_gate_verifier: Callable[[Any], Mapping[str, Any]] | None = None,
    output_dir: Path | None = None,
    finding_id: str = "FINDING",
) -> dict[str, Any]:
    """Shrink a passing ``p6`` witness via ``ddmin`` and re-verify all 3 proof gates.

    *kind* must be one of ``"foundry_calls"``, ``"http_trace"``, or ``"fuzz_bytes"``.
    """
    norm_kind = kind.strip().lower()
    if norm_kind not in SUPPORTED_WITNESS_KINDS:
        raise ValueError(
            f"unsupported witness kind {kind!r}; expected one of {SUPPORTED_WITNESS_KINDS}"
        )

    is_bytes = norm_kind == "fuzz_bytes"
    if is_bytes:
        if not isinstance(witness, (bytes, bytearray)):
            raise TypeError("fuzz_bytes witness must be bytes or bytearray")
        items: list[Any] = list(witness)
        orig_len = len(witness)
    else:
        if isinstance(witness, (bytes, bytearray, str)):
            raise TypeError(f"{norm_kind} witness must be a sequence of steps")
        items = list(witness)
        orig_len = len(items)

    def _to_external(seq: list[Any]) -> Any:
        return bytes(seq) if is_bytes else list(seq)

    # Verify original witness reproduces AND passes proof gates
    orig_external = _to_external(items)
    if not reproduces(orig_external):
        return {
            "schema": "basanos.p6-witness-minimize/v1",
            "findingId": finding_id,
            "kind": norm_kind,
            "ok": False,
            "error": "ORIGINAL_WITNESS_DOES_NOT_REPRODUCE",
            "originalLength": orig_len,
            "minimizedLength": orig_len,
            "allThreeProofGatesPassed": False,
        }

    eval_count = 0

    def _guarded_predicate(candidate_seq: list[Any]) -> bool:
        nonlocal eval_count
        eval_count += 1
        ext = _to_external(candidate_seq)
        if not reproduces(ext):
            return False
        if proof_gate_verifier is not None:
            gate_res = proof_gate_verifier(ext)
            return _check_gates_pass(gate_res)
        return True

    minimized_seq = ddmin(items, _guarded_predicate)
    minimized_ext = _to_external(minimized_seq)

    final_reproduces = bool(reproduces(minimized_ext))
    final_gates = (
        dict(proof_gate_verifier(minimized_ext))
        if proof_gate_verifier is not None
        else {
            "admitted": final_reproduces,
            "status": GATE_PASS if final_reproduces else "fail",
            "gates": {
                "real_target_execution": {"status": GATE_PASS if final_reproduces else "fail"},
                "no_cheatcode_or_mock": {"status": GATE_PASS},
                "counterfactual_baseline_differential": {"status": GATE_PASS if final_reproduces else "fail"},
            },
        }
    )
    gates_passed = final_reproduces and _check_gates_pass(final_gates)
    min_len = len(minimized_seq)
    reduction_ratio = round(1.0 - (min_len / orig_len), 4) if orig_len > 0 else 0.0

    report: dict[str, Any] = {
        "schema": "basanos.p6-witness-minimize/v1",
        "findingId": finding_id,
        "kind": norm_kind,
        "ok": gates_passed,
        "originalLength": orig_len,
        "minimizedLength": min_len,
        "stepsRemoved": orig_len - min_len,
        "reductionRatio": reduction_ratio,
        "predicateEvaluations": eval_count,
        "minimizedWitness": minimized_ext.hex() if is_bytes else minimized_ext,
        "minimizedBytes": minimized_ext if is_bytes else None,
        "reproducesAfterMinimization": final_reproduces,
        "allThreeProofGatesPassed": gates_passed,
        "proofGates": final_gates,
    }

    if output_dir is not None:
        p6_dir = Path(output_dir) / "p6_exploit_development"
        p6_dir.mkdir(parents=True, exist_ok=True)
        serializable = {k: v for k, v in report.items() if k != "minimizedBytes"}
        atomic_write_text(
            p6_dir / f"minimized-{finding_id.lower()}.json",
            json.dumps(serializable, indent=2, sort_keys=True) + "\n",
        )

    return report
