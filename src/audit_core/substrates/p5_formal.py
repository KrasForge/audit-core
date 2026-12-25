"""Non-EVM Bounded Symbolic & Formal ``invariant-discharge`` Adapters (BASANOS-242).

Provides formal verification adapters alongside EVM ``Halmos``:
- ``Kani`` (Rust / ``systems_native``)
- ``CBMC`` (C/C++ / ``systems_native``)
- ``Logos`` Z3 / Apalache (``infra_policy``, ``app_service``, and bounded
  bitvector transition kernels)

Sabotage gate (BASANOS-242):
- Proves bounded integer-overflow freedom (``UNSAT`` over bounded bitvector
  domain -> ``status == "proved"``) on a transition kernel.
- Refutes a seeded off-by-one array index (``SAT`` -> ``status == "refuted"``)
  with a concrete counterexample witness.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.protocol import SubstrateId, parse_substrate_id

try:
    import z3  # type: ignore[import-untyped]

    _Z3_AVAILABLE = True
except ImportError:
    z3 = None
    _Z3_AVAILABLE = False

STATUS_PROVED = "proved"
STATUS_REFUTED = "refuted"
STATUS_UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class TransitionKernelSpec:
    """Bounded bitvector transition kernel specification for formal discharge."""

    name: str
    substrate: str = SubstrateId.SYSTEMS_NATIVE.value
    engine: str = "kani"  # "kani" | "cbmc" | "logos-z3" | "apalache"
    bit_width: int = 32
    signed: bool = False
    #: Variable bounds: ``{var_name: (min_val, max_val)}``
    var_bounds: Mapping[str, tuple[int, int]] = field(default_factory=dict)
    #: Property kind: ``"overflow_free_add"`` | ``"array_index_bounds"`` | ``"policy_deny_invariant"``
    property_kind: str = "overflow_free_add"
    #: Operation parameters (e.g., ``{"lhs": "balance", "rhs": "delta", "max_value": 1000000}``
    #: or ``{"index_var": "idx", "array_len": 16, "guard_op": "<="}``)
    params: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class FormalDischargeResult:
    """Result of discharging one formal property."""

    property_name: str
    engine: str
    substrate: str
    status: str  # "proved" | "refuted" | "unknown"
    discharged: bool
    witness: dict[str, Any] = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "property": self.property_name,
            "engine": self.engine,
            "substrate": self.substrate,
            "status": self.status,
            "discharged": self.discharged,
            "witness": self.witness,
            "reason": self.reason,
        }


# ── Native Tool Output Parsers (Kani, CBMC, Apalache) ────────────────────────


_KANI_RESULT_RE = re.compile(
    r"Check\s+\d+:\s+(?P<name>[^\n]+?)\n\s*-\s*Status:\s*(?P<status>SUCCESS|FAILURE|UNREACHABLE)",
    re.MULTILINE,
)
_KANI_OVERALL_RE = re.compile(r"VERIFICATION:-\s*(SUCCESSFUL|FAILED)")


def parse_kani_output(raw: str, *, property_name: str = "kani_harness") -> list[FormalDischargeResult]:
    """Parse ``cargo kani`` stdout into normalized :class:`FormalDischargeResult` entries."""
    results: list[FormalDischargeResult] = []
    for m in _KANI_RESULT_RE.finditer(raw or ""):
        st = m.group("status").upper()
        proved = st == "SUCCESS"
        results.append(FormalDischargeResult(
            property_name=m.group("name").strip(),
            engine="kani",
            substrate=SubstrateId.SYSTEMS_NATIVE.value,
            status=STATUS_PROVED if proved else STATUS_REFUTED,
            discharged=proved,
            reason=f"kani check status: {st}",
        ))
    if not results:
        ov = _KANI_OVERALL_RE.search(raw or "")
        if ov:
            proved = ov.group(1) == "SUCCESSFUL"
            results.append(FormalDischargeResult(
                property_name=property_name,
                engine="kani",
                substrate=SubstrateId.SYSTEMS_NATIVE.value,
                status=STATUS_PROVED if proved else STATUS_REFUTED,
                discharged=proved,
                reason=f"VERIFICATION:- {ov.group(1)}",
            ))
    return results


def parse_cbmc_json_output(raw: str | Sequence[Mapping[str, Any]]) -> list[FormalDischargeResult]:
    """Parse ``cbmc --json-ui`` output into normalized :class:`FormalDischargeResult` entries."""
    items = json.loads(raw) if isinstance(raw, str) else list(raw)
    results: list[FormalDischargeResult] = []
    for entry in items:
        if not isinstance(entry, Mapping):
            continue
        for res in entry.get("result") or []:
            if not isinstance(res, Mapping):
                continue
            prop = str(res.get("property") or res.get("description") or "cbmc_property")
            st = str(res.get("status") or "").upper()
            proved = st == "SUCCESS"
            witness: dict[str, Any] = {}
            trace = res.get("trace")
            if isinstance(trace, list):
                for step in trace:
                    if isinstance(step, Mapping) and step.get("stepType") == "assignment":
                        lhs = str(step.get("lhs") or "")
                        val = (step.get("value") or {}).get("data") if isinstance(step.get("value"), Mapping) else step.get("value")
                        if lhs:
                            witness[lhs] = val
            results.append(FormalDischargeResult(
                property_name=prop,
                engine="cbmc",
                substrate=SubstrateId.SYSTEMS_NATIVE.value,
                status=STATUS_PROVED if proved else (STATUS_REFUTED if st == "FAILURE" else STATUS_UNKNOWN),
                discharged=proved,
                witness=witness,
                reason=str(res.get("description") or f"cbmc status: {st}"),
            ))
    return results


# ── Z3-Backed Bounded Symbolic Verifier (Transition Kernels & Policies) ──────


def verify_bounded_transition_kernel(spec: TransitionKernelSpec) -> FormalDischargeResult:
    """Formally prove or refute a bounded transition kernel via Z3 bitvector SMT.

    Supports:
    - ``overflow_free_add``: checks whether ``lhs + rhs`` can exceed ``2**bit_width - 1``
      (or optional ``max_value``) within ``var_bounds``. Proves ``UNSAT`` -> ``proved``,
      or produces concrete overflow witness -> ``refuted``.
    - ``array_index_bounds``: given an index guard (e.g. ``idx < array_len`` vs. buggy
      off-by-one ``idx <= array_len``), checks whether any guard-passing ``idx`` can
      violate ``0 <= idx < array_len`` (or ``idx + offset >= array_len``).
    - ``policy_deny_invariant``: verifies ``infra_policy`` / ``app_service`` access
      rules cannot admit an untrusted principal without required grants.
    """
    sub = parse_substrate_id(spec.substrate)
    max_uint = (1 << spec.bit_width) - 1

    if not _Z3_AVAILABLE:
        return _verify_kernel_fallback(spec, sub.value, max_uint)

    solver = z3.Solver()
    # Use wider bitvector (+2 bits) to detect unsigned/signed wraparound without silent truncation
    wide_bits = spec.bit_width + 2
    bvs: dict[str, Any] = {}
    for var_name, (lo, hi) in spec.var_bounds.items():
        bv = z3.BitVec(var_name, wide_bits)
        solver.add(z3.UGE(bv, lo))
        solver.add(z3.ULE(bv, hi))
        bvs[var_name] = bv

    if spec.property_kind == "overflow_free_add":
        lhs_name = str(spec.params.get("lhs") or "a")
        rhs_name = str(spec.params.get("rhs") or "b")
        limit = int(spec.params.get("limit") or max_uint)
        lhs = bvs.get(lhs_name)
        rhs = bvs.get(rhs_name)
        if lhs is None:
            lhs = z3.BitVec(lhs_name, wide_bits)
            solver.add(z3.ULE(lhs, max_uint))
            bvs[lhs_name] = lhs
        if rhs is None:
            rhs = z3.BitVec(rhs_name, wide_bits)
            solver.add(z3.ULE(rhs, max_uint))
            bvs[rhs_name] = rhs

        # Optional transition guard (e.g., checked_add / saturating guard lhs <= limit - rhs)
        if spec.params.get("checked_guard"):
            solver.add(z3.ULE(lhs + rhs, limit))

        # Search for counterexample: sum > limit
        solver.add(z3.UGT(lhs + rhs, limit))
        res = solver.check()
        if res == z3.unsat:
            return FormalDischargeResult(
                property_name=spec.name,
                engine=spec.engine,
                substrate=sub.value,
                status=STATUS_PROVED,
                discharged=True,
                reason=f"Z3 proved {lhs_name} + {rhs_name} <= {limit} (no {spec.bit_width}-bit overflow) across all bounded states",
            )
        if res == z3.sat:
            model = solver.model()
            witness = {k: model.eval(v, model_completion=True).as_long() for k, v in bvs.items()}
            witness["computed_sum"] = witness[lhs_name] + witness[rhs_name]
            witness["limit"] = limit
            return FormalDischargeResult(
                property_name=spec.name,
                engine=spec.engine,
                substrate=sub.value,
                status=STATUS_REFUTED,
                discharged=False,
                witness=witness,
                reason=f"Z3 found integer overflow counterexample: {witness}",
            )
        return FormalDischargeResult(spec.name, spec.engine, sub.value, STATUS_UNKNOWN, False, reason="Z3 returned unknown")

    if spec.property_kind == "array_index_bounds":
        idx_name = str(spec.params.get("index_var") or "idx")
        array_len = int(spec.params.get("array_len") or 16)
        guard_op = str(spec.params.get("guard_op") or "<")
        access_offset = int(spec.params.get("access_offset") or 0)

        idx = bvs.get(idx_name)
        if idx is None:
            idx = z3.BitVec(idx_name, wide_bits)
            solver.add(z3.ULE(idx, max_uint))
            bvs[idx_name] = idx

        # Encode the code's actual bounds check
        if guard_op == "<":
            solver.add(z3.ULT(idx, array_len))
        elif guard_op == "<=":
            # Classic off-by-one bug!
            solver.add(z3.ULE(idx, array_len))
        elif guard_op == "none":
            pass
        else:
            raise ValueError(f"unsupported guard_op {guard_op!r}")

        # Search for out-of-bounds access: idx + access_offset >= array_len
        solver.add(z3.UGE(idx + access_offset, array_len))
        res = solver.check()
        if res == z3.unsat:
            return FormalDischargeResult(
                property_name=spec.name,
                engine=spec.engine,
                substrate=sub.value,
                status=STATUS_PROVED,
                discharged=True,
                reason=f"Z3 proved {idx_name} + {access_offset} < {array_len} under guard '{idx_name} {guard_op} {array_len}'",
            )
        if res == z3.sat:
            model = solver.model()
            witness = {k: model.eval(v, model_completion=True).as_long() for k, v in bvs.items()}
            witness["array_len"] = array_len
            witness["accessed_index"] = witness[idx_name] + access_offset
            return FormalDischargeResult(
                property_name=spec.name,
                engine=spec.engine,
                substrate=sub.value,
                status=STATUS_REFUTED,
                discharged=False,
                witness=witness,
                reason=(
                    f"Z3 refuted array bounds invariant: off-by-one/OOB access at "
                    f"index {witness['accessed_index']} >= array_len {array_len}"
                ),
            )
        return FormalDischargeResult(spec.name, spec.engine, sub.value, STATUS_UNKNOWN, False, reason="Z3 returned unknown")

    if spec.property_kind == "policy_deny_invariant":
        # Verify infra_policy / app_service authorization model:
        # Can an untrusted principal (role != admin) obtain allow == True?
        is_admin = z3.Bool("is_admin")
        has_tenant_match = z3.Bool("has_tenant_match")
        has_network_policy = z3.Bool("has_network_policy")
        require_tenant_match = bool(spec.params.get("require_tenant_match", True))
        allow_wildcard = bool(spec.params.get("allow_wildcard", False))

        if allow_wildcard:
            allowed = z3.BoolVal(True)
        elif require_tenant_match:
            allowed = z3.Or(is_admin, z3.And(has_tenant_match, has_network_policy))
        else:
            allowed = z3.Or(is_admin, has_network_policy)

        # Violation: non-admin without tenant match gets allowed
        solver.add(z3.Not(is_admin))
        solver.add(z3.Not(has_tenant_match))
        solver.add(allowed)
        res = solver.check()
        if res == z3.unsat:
            return FormalDischargeResult(
                property_name=spec.name,
                engine=spec.engine,
                substrate=sub.value,
                status=STATUS_PROVED,
                discharged=True,
                reason="Logos Z3 proved non-admin without tenant match is denied in all policy states",
            )
        model = solver.model()
        witness = {
            "is_admin": bool(model.eval(is_admin, model_completion=True)),
            "has_tenant_match": bool(model.eval(has_tenant_match, model_completion=True)),
            "has_network_policy": bool(model.eval(has_network_policy, model_completion=True)),
        }
        return FormalDischargeResult(
            property_name=spec.name,
            engine=spec.engine,
            substrate=sub.value,
            status=STATUS_REFUTED,
            discharged=False,
            witness=witness,
            reason="Logos Z3 found policy bypass witness permitting non-admin without tenant match",
        )

    raise ValueError(f"unsupported property_kind: {spec.property_kind!r}")


def _verify_kernel_fallback(spec: TransitionKernelSpec, substrate: str, max_uint: int) -> FormalDischargeResult:
    """Deterministic interval fallback if Z3 is unavailable."""
    if spec.property_kind == "overflow_free_add":
        lhs_name = str(spec.params.get("lhs") or "a")
        rhs_name = str(spec.params.get("rhs") or "b")
        limit = int(spec.params.get("limit") or max_uint)
        _, hi_a = spec.var_bounds.get(lhs_name, (0, max_uint))
        _, hi_b = spec.var_bounds.get(rhs_name, (0, max_uint))
        if spec.params.get("checked_guard") or (hi_a + hi_b) <= limit:
            return FormalDischargeResult(spec.name, spec.engine, substrate, STATUS_PROVED, True, reason="interval bound proved overflow-free")
        return FormalDischargeResult(
            spec.name, spec.engine, substrate, STATUS_REFUTED, False,
            witness={lhs_name: hi_a, rhs_name: hi_b, "computed_sum": hi_a + hi_b, "limit": limit},
            reason="interval bound found overflow witness",
        )
    if spec.property_kind == "array_index_bounds":
        idx_name = str(spec.params.get("index_var") or "idx")
        array_len = int(spec.params.get("array_len") or 16)
        guard_op = str(spec.params.get("guard_op") or "<")
        access_offset = int(spec.params.get("access_offset") or 0)
        _, hi = spec.var_bounds.get(idx_name, (0, max_uint))
        max_guard_idx = (array_len - 1) if guard_op == "<" else (array_len if guard_op == "<=" else hi)
        eff_max = min(hi, max_guard_idx)
        if eff_max + access_offset < array_len:
            return FormalDischargeResult(spec.name, spec.engine, substrate, STATUS_PROVED, True, reason="interval bound proved array bounds")
        return FormalDischargeResult(
            spec.name, spec.engine, substrate, STATUS_REFUTED, False,
            witness={idx_name: eff_max, "array_len": array_len, "accessed_index": eff_max + access_offset},
            reason="interval bound refuted array bounds (off-by-one/OOB)",
        )
    return FormalDischargeResult(spec.name, spec.engine, substrate, STATUS_UNKNOWN, False, reason="Z3 unavailable")


def run_multi_substrate_invariant_discharge(
    output_dir: Path,
    *,
    specs: Sequence[TransitionKernelSpec],
) -> dict[str, Any]:
    """Run bounded formal discharge across *specs* and persist ``invariant-discharge.json``."""
    results = [verify_bounded_transition_kernel(sp) for sp in specs]
    proved = [r for r in results if r.status == STATUS_PROVED]
    refuted = [r for r in results if r.status == STATUS_REFUTED]
    unknown = [r for r in results if r.status == STATUS_UNKNOWN]

    report: dict[str, Any] = {
        "schema": "basanos.p5-invariant-discharge/v1",
        "solverBackend": "logos-z3" if _Z3_AVAILABLE else "interval-fallback",
        "totalProperties": len(results),
        "provedCount": len(proved),
        "refutedCount": len(refuted),
        "unknownCount": len(unknown),
        "results": [r.to_dict() for r in results],
    }
    out_path = Path(output_dir) / "p5_dynamic_analysis" / "invariant-discharge.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_path, json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report
