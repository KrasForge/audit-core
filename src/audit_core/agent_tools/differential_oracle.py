"""Differential Oracle Probe for ``p5`` & ``p6`` (BASANOS-240).

Executes identical edge-input batches against two targets:
- Implementation vs. executable spec / Python reference model
- Current code vs. prior ``fork-delta`` baseline
- Target parser/crypto library vs. peer library

Detects non-crashing logic, rounding (down to 1 ULP), and claims-parsing
divergences that memory sanitizers (``ASan``/``UBSan``) never catch.
"""

from __future__ import annotations

import json
import math
import struct
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text


@dataclass(frozen=True, slots=True)
class TargetOutcome:
    """Result of executing one input against one differential target."""

    ok: bool
    value: Any = None
    error: str = ""
    crashed: bool = False


def float_ulp_distance(a: float, b: float) -> int:
    """Exact IEEE-754 binary64 ULP distance between finite floats *a* and *b*."""
    if math.isnan(a) or math.isnan(b):
        return (1 << 63) - 1
    if math.isinf(a) or math.isinf(b):
        return 0 if a == b else (1 << 63) - 1
    if a == b:
        return 0

    def _ordered_bits(x: float) -> int:
        bits = struct.unpack(">Q", struct.pack(">d", x))[0]
        if bits & (1 << 63):
            return (~bits) & ((1 << 64) - 1)
        return bits | (1 << 63)

    return abs(_ordered_bits(a) - _ordered_bits(b))


def _diff_structures(a: Any, b: Any, *, path: str = "$", max_ulp: int = 0) -> list[dict[str, Any]]:
    """Deep structural & numeric diff between *a* and *b*."""
    if type(a) is bool or type(b) is bool:
        if a != b or type(a) is not type(b):
            return [{"path": path, "kind": "bool_mismatch", "targetA": a, "targetB": b}]
        return []

    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        if isinstance(a, float) or isinstance(b, float):
            ulps = float_ulp_distance(float(a), float(b))
            if ulps > max_ulp:
                return [{
                    "path": path,
                    "kind": "float_ulp_divergence",
                    "targetA": a,
                    "targetB": b,
                    "ulpDistance": ulps,
                    "maxAllowedUlp": max_ulp,
                }]
            return []
        if a != b:
            return [{
                "path": path,
                "kind": "int_mismatch",
                "targetA": a,
                "targetB": b,
                "delta": a - b,
            }]
        return []

    if isinstance(a, Mapping) and isinstance(b, Mapping):
        diffs: list[dict[str, Any]] = []
        all_keys = sorted(set(a.keys()) | set(b.keys()), key=str)
        for k in all_keys:
            subpath = f"{path}.{k}"
            if k not in a:
                diffs.append({"path": subpath, "kind": "missing_in_target_a", "targetA": None, "targetB": b[k]})
            elif k not in b:
                diffs.append({"path": subpath, "kind": "missing_in_target_b", "targetA": a[k], "targetB": None})
            else:
                diffs.extend(_diff_structures(a[k], b[k], path=subpath, max_ulp=max_ulp))
        return diffs

    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        diffs = []
        if len(a) != len(b):
            diffs.append({
                "path": f"{path}.length",
                "kind": "length_mismatch",
                "targetA": len(a),
                "targetB": len(b),
            })
        for idx in range(min(len(a), len(b))):
            diffs.extend(_diff_structures(a[idx], b[idx], path=f"{path}[{idx}]", max_ulp=max_ulp))
        return diffs

    if a != b:
        return [{"path": path, "kind": "value_mismatch", "targetA": a, "targetB": b}]
    return []


def _invoke_target(
    target: Callable[[Any], Any] | Sequence[str],
    inp: Any,
    *,
    timeout_s: float = 10.0,
) -> TargetOutcome:
    """Invoke a callable target or argv-only subprocess target safely (zero shell strings)."""
    if callable(target):
        try:
            return TargetOutcome(ok=True, value=target(inp))
        except Exception as exc:  # noqa: BLE001
            return TargetOutcome(ok=False, error=f"{type(exc).__name__}: {exc}", crashed=False)

    # Subprocess mode: strict argv sequence (never shell=True)
    argv = [str(a) for a in target]
    if not argv:
        return TargetOutcome(ok=False, error="empty argv", crashed=False)
    try:
        proc = subprocess.run(
            argv,
            input=json.dumps(inp),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return TargetOutcome(ok=False, error=str(exc), crashed=True)

    crashed = proc.returncode < 0 or proc.returncode in (134, 139)
    if proc.returncode != 0:
        return TargetOutcome(
            ok=False,
            error=(proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:300],
            crashed=crashed,
        )
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        parsed = proc.stdout.strip()
    return TargetOutcome(ok=True, value=parsed, crashed=False)


def differential_oracle_probe(
    *,
    target_a: Callable[[Any], Any] | Sequence[str],
    target_b: Callable[[Any], Any] | Sequence[str],
    inputs: Sequence[Any],
    target_a_label: str = "implementation",
    target_b_label: str = "reference_spec",
    max_ulp: int = 0,
    output_dir: Path | None = None,
    probe_name: str = "differential-oracle",
) -> dict[str, Any]:
    """Run identical edge-input batches against *target_a* and *target_b* to detect silent divergences.

    Sabotage gate (BASANOS-240): catches seeded 1-ulp rounding bugs and JWT
    claims-parsing discrepancies that produce zero crashes under sanitizers.
    """
    divergences: list[dict[str, Any]] = []
    crashes = 0
    matched = 0

    for idx, inp in enumerate(inputs):
        out_a = _invoke_target(target_a, inp)
        out_b = _invoke_target(target_b, inp)
        if out_a.crashed or out_b.crashed:
            crashes += 1

        if out_a.ok != out_b.ok:
            divergences.append({
                "inputIndex": idx,
                "input": inp,
                "kind": "accept_reject_divergence",
                "crashed": out_a.crashed or out_b.crashed,
                "targetA": {"ok": out_a.ok, "value": out_a.value, "error": out_a.error},
                "targetB": {"ok": out_b.ok, "value": out_b.value, "error": out_b.error},
                "diffs": [{
                    "path": "$.ok",
                    "kind": "accept_reject_divergence",
                    "targetA": out_a.ok,
                    "targetB": out_b.ok,
                }],
            })
            continue

        if not out_a.ok and not out_b.ok:
            matched += 1
            continue

        diffs = _diff_structures(out_a.value, out_b.value, max_ulp=max_ulp)
        if diffs:
            divergences.append({
                "inputIndex": idx,
                "input": inp,
                "kind": str(diffs[0]["kind"]),
                "crashed": False,
                "targetA": out_a.value,
                "targetB": out_b.value,
                "diffs": diffs,
            })
        else:
            matched += 1

    status = "diverged" if divergences else "equivalent"
    report: dict[str, Any] = {
        "schema": "basanos.p5-differential-oracle/v1",
        "probeName": probe_name,
        "targetA": target_a_label,
        "targetB": target_b_label,
        "maxAllowedUlp": max_ulp,
        "totalInputs": len(inputs),
        "matchedCount": matched,
        "divergenceCount": len(divergences),
        "crashesDetected": crashes,
        "status": status,
        "divergences": divergences,
    }

    if output_dir is not None:
        out_path = Path(output_dir) / "p5_dynamic_analysis" / f"{probe_name}.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out_path, json.dumps(report, indent=2, sort_keys=True) + "\n")

    return report


def fixed_u256_differential_oracle_probe(
    *,
    target_impl: Callable[[Any], Any] | Sequence[str],
    cases: Sequence[Mapping[str, Any]],
    target_label: str = "solidity_or_rust_impl",
    output_dir: Path | None = None,
    probe_name: str = "chora-fixed-u256-differential",
) -> dict[str, Any]:
    """Compare Solidity/Rust WAD/RAY integer math against Chora's exact ``fixed_u256`` oracle (BASANOS-265)."""
    from audit_core.chora_v1_bridge import chora_fixed_u256_differential_probe

    return chora_fixed_u256_differential_probe(
        target_impl=target_impl,
        cases=cases,
        target_label=target_label,
        output_dir=output_dir,
        probe_name=probe_name,
    )
