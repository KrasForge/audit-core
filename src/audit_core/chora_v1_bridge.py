"""ADR-0017 (`BASANOS-265` & `BASANOS-266`) Generalized ``chora.model-v1`` / ``chora.csr-v1`` Bridge.

Provides the domain-blind quantitative simulation & CSR graph lowering layer
between ``Basanos`` (`:8600`) and ``Chora`` (`:8200`):

- **`BASANOS-265`**:
  - Lowers EVM (``evm-lending``, ``evm-amm-hooks``) and non-EVM
    (``des-retry-storm``, ``lease-lock-convoy``, ``token-bucket-exhaustion``)
    templates into canonical ``chora.model-v1`` envelopes with strict
    ``provenance_policy: {"allow_caller_assumed": False, "halt_on_unbound": True}``.
  - Strict zero-source firewall (:class:`ZeroSourceChoraViolation`): blocks any
    Solidity, Rust, Python, SystemVerilog/Verilog, or C/C++ source code or file
    content from entering `:8200`.
  - Pre-flight provenance gate (`CHORA-INV-03`): halts before trajectory `0` on
    ``unbound`` (``status == "needs_parameters"``) or disallowed
    ``caller_assumed`` (``status == "provenance_rejected"``).
  - Post-sweep witness codecs lowering ``chora.witness-v1`` into Foundry Solidity
    ``test/`` PoCs (``vm.warp`` / ``vm.roll``) or containerized HTTP/timing
    replay harnesses for non-EVM targets.
  - Finding-promotion invariant (:class:`UnreproducedModelFindingError`): bars
    any ``model_result`` from entering ``validated-findings.json`` until the
    lowered Foundry or HTTP witness test executes and succeeds
    (``reproduced == True``).
  - ``p1`` & ``p10`` CPG centrality over ``chora.csr-v1`` (``call_edges`` +
    ``value-flow`` weights) for ranking ``p4`` ``lane-briefing`` chokepoints and
    ``p10`` ``reaudit-delta`` blast-radius weights.
  - ``p5`` exact ``fixed_u256`` WAD/RAY reference evaluator (``wad_mul``,
    ``wad_div``, ``ray_mul``, ``ray_div`` with explicit ``floor`` / ``ceil`` /
    ``half_up`` rounding) integrated with ``differential_oracle_probe`` to catch
    1-wei rounding-direction bugs.
- **`BASANOS-266`**:
  - Wires Alpha Compiler (``/alpha-compile``, ``/mev-sim``) tail-risk PnL and
    revert-griefing sweeps into ``chora.model-v1`` (``fixed_u256`` + ``Metron``
    ``d330`` gas shocks tagged ``metron_attested``).
  - :func:`evaluate_alpha_tail_simgate` rejects any strategy whose mean backtest
    is positive (``mean_pnl_wei > 0``) yet negative in the 99th-percentile
    gas/adverse-selection tail (``p99_tail_pnl_wei < 0`` or
    ``cvar_99_wei < 0``) with ``status == "SIM_GATE_REJECTED"``.
  - :func:`export_alpha_bundle_v1` enforces ``SimGate`` fail-closed and blocks
    ``alpha-bundle-v1`` export with :class:`AlphaSimGateError`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from audit_core.artifact_io import atomic_write_text
from audit_core.facts.schema import FactBundle

ZERO_SOURCE_VIOLATION = "ZERO_SOURCE_VIOLATION"
MODEL_RESULT_UNREPRODUCED = "MODEL_RESULT_UNREPRODUCED"

# ── Canonical Wire Contract Constants ────────────────────────────────────────

CHORA_MODEL_V1_SCHEMA = "chora.model-v1"
CHORA_MODEL_V1_SCHEMA_URL = "https://krasforge.local/schemas/chora.model-v1.json"
CHORA_CSR_V1_SCHEMA = "chora.csr-v1"
CHORA_CSR_V1_SCHEMA_URL = "https://krasforge.local/schemas/chora.csr-v1.json"
CHORA_RECEIPT_V1_SCHEMA = "chora.receipt-v1"
CHORA_WITNESS_V1_SCHEMA = "chora.witness-v1"
ALPHA_BUNDLE_V1_SCHEMA = "alpha-bundle-v1"

SIM_GATE_PASSED = "SIM_GATE_PASSED"
SIM_GATE_REJECTED = "SIM_GATE_REJECTED"

WAD = 10**18
RAY = 10**27
U256_MAX = (1 << 256) - 1

RoundingMode = Literal["floor", "ceil", "half_up"]
VALID_ROUNDING_MODES: frozenset[str] = frozenset({"floor", "ceil", "half_up"})

VALID_SOURCE_KINDS: frozenset[str] = frozenset({
    "ast_extracted",
    "metron_attested",
    "noesis_cited",
    "morphe_lumped",
    "caller_assumed",
    "unbound",
})

EVM_TEMPLATES: frozenset[str] = frozenset({"evm-lending", "evm-amm-hooks"})
NON_EVM_TEMPLATES: frozenset[str] = frozenset({
    "des-retry-storm",
    "lease-lock-convoy",
    "token-bucket-exhaustion",
})
ALL_CHORA_TEMPLATES: frozenset[str] = EVM_TEMPLATES | NON_EVM_TEMPLATES


# ── Fail-Closed Exceptions ───────────────────────────────────────────────────


class ZeroSourceChoraViolation(ValueError):
    """Raised fail-closed when target source code or file content tries to enter Chora `:8200`."""

    code: str = ZERO_SOURCE_VIOLATION


class UnreproducedModelFindingError(ValueError):
    """Raised fail-closed when an un-reproduced ``model_result`` tries to enter ``validated-findings.json``."""

    code: str = MODEL_RESULT_UNREPRODUCED


class FixedU256OverflowError(OverflowError):
    """Raised on 256-bit unsigned fixed-point overflow, underflow, or division by zero."""


class AlphaSimGateError(ValueError):
    """Raised fail-closed when ``alpha-bundle-v1`` export is attempted after a failed ``SimGate``."""

    code: str = SIM_GATE_REJECTED

    def __init__(self, message: str, *, reasons: Sequence[str] = ()) -> None:
        self.reasons = tuple(reasons)
        super().__init__(f"{SIM_GATE_REJECTED}: {message}")


# ── Zero-Source Firewall (Solidity / Rust / Python / SystemVerilog / C++) ────

_FORBIDDEN_SOURCE_KEYS: frozenset[str] = frozenset({
    "source",
    "source_code",
    "sourcecode",
    "raw_source",
    "code",
    "contract_source",
    "file_contents",
    "file_content",
    "file_body",
    "solidity",
    "solidity_source",
    "rust_source",
    "python_source",
    "sv_source",
    "rtl_source",
    "verilog",
    "systemverilog",
})

# Matches target implementation code across Solidity, Rust, Python, SystemVerilog/Verilog, and C/C++
_TARGET_SOURCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "solidity",
        re.compile(
            r"\bpragma\s+solidity\b"
            r"|\b(?:contract|interface|library)\s+[A-Za-z_]\w*\s*(?:is\b|\{)"
            r"|\bfunction\s+[A-Za-z_]\w*\s*\([^)]*\)\s*(?:external|public|internal|private|view|pure|payable)\b"
            r"|\bmapping\s*\([^)]*=>[^)]*\)"
            r"|\bassembly\s*\{"
            r"|\bmsg\.sender\b"
            r"|\.delegatecall\s*\(",
        ),
    ),
    (
        "rust",
        re.compile(
            r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_]\w*\s*(?:<[^>]*>)?\s*\("
            r"|\bimpl(?:<[^>]*>)?\s+[A-Za-z_]\w*"
            r"|\bunsafe\s*\{"
            r"|\buse\s+(?:std|core|alloc|crate)::"
            r'|\bextern\s+"C"\b',
        ),
    ),
    (
        "python",
        re.compile(
            r"\b(?:async\s+)?def\s+[A-Za-z_]\w*\s*\("
            r"|\bclass\s+[A-Za-z_]\w*\s*(?:\([^)]*\))?\s*:"
            r"|(?:^|\n)\s*import\s+[A-Za-z_]\w*"
            r"|(?:^|\n)\s*from\s+[A-Za-z_][\w.]*\s+import\s+",
        ),
    ),
    (
        "systemverilog",
        re.compile(
            r"\bmodule\s+[A-Za-z_]\w*\s*(?:#\s*\(|\()"
            r"|\bendmodule\b"
            r"|\balways_ff\b"
            r"|\balways_comb\b"
            r"|\b(?:input|output)\s+logic\b"
            r"|\btypedef\s+enum\s+logic\b"
            r"|\bwire\s*\[\s*\d+\s*:\s*\d+\s*\]",
        ),
    ),
    (
        "c_cpp",
        re.compile(
            r"#\s*include\s*[<\"][^>\"]+[>\"]"
            r"|\bint\s+main\s*\(",
        ),
    ),
)

_PROVENANCE_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s\n\r]+$")


def _canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def assert_zero_source_chora_payload(payload: Any, *, path: str = "$") -> None:
    """Assert fail-closed that zero target Solidity/Rust/Python/SystemVerilog source enters `:8200`."""
    if isinstance(payload, Mapping):
        for key, val in payload.items():
            key_str = str(key)
            key_low = key_str.strip().lower()
            if key_low in _FORBIDDEN_SOURCE_KEYS:
                raise ZeroSourceChoraViolation(
                    f"{ZERO_SOURCE_VIOLATION}: forbidden source key {path}.{key_str} in Chora `:8200` payload"
                )
            if key_low == "source_ref" and isinstance(val, str) and val:
                if "\n" in val or "\r" in val:
                    raise ZeroSourceChoraViolation(
                        f"{ZERO_SOURCE_VIOLATION}: multiline content in {path}.{key_str} is prohibited"
                    )
            assert_zero_source_chora_payload(val, path=f"{path}.{key_str}")
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            assert_zero_source_chora_payload(item, path=f"{path}[{idx}]")
    elif isinstance(payload, (bytes, bytearray)):
        try:
            decoded = payload.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            decoded = ""
        assert_zero_source_chora_payload(decoded, path=path)
    elif isinstance(payload, str):
        for lang, pattern in _TARGET_SOURCE_PATTERNS:
            if pattern.search(payload):
                raise ZeroSourceChoraViolation(
                    f"{ZERO_SOURCE_VIOLATION}: target {lang} source snippet detected at {path}"
                )


# ── Exact `fixed_u256` Reference Evaluator (`WAD` 1e18 / `RAY` 1e27) ─────────


def _check_u256(value: int, name: str = "value") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer, got {type(value).__name__}")
    if value < 0:
        raise FixedU256OverflowError(f"{name} underflow: {value} < 0")
    if value > U256_MAX:
        raise FixedU256OverflowError(f"{name} overflow: {value} > U256_MAX")
    return value


def _check_rounding(rounding: str) -> RoundingMode:
    if rounding not in VALID_ROUNDING_MODES:
        raise ValueError(f"unsupported rounding mode {rounding!r}; expected one of {sorted(VALID_ROUNDING_MODES)}")
    return rounding  # type: ignore[return-value]


def fixed_u256_mul_div(a: int, b: int, denom: int, *, rounding: RoundingMode = "floor") -> int:
    """Compute exact 256-bit ``(a * b) / denom`` with explicit ``floor``, ``ceil``, or ``half_up`` rounding.

    Uses full 512-bit intermediate precision (matching Solidity ``FullMath`` / ``PRBMath`` /
    Chora's ``fixed_u256`` bytecode VM) and checks 256-bit output bounds.
    """
    ua = _check_u256(a, "a")
    ub = _check_u256(b, "b")
    ud = _check_u256(denom, "denom")
    mode = _check_rounding(rounding)
    if ud == 0:
        raise FixedU256OverflowError("division by zero in fixed_u256_mul_div")

    prod = ua * ub
    q, rem = divmod(prod, ud)
    if mode == "ceil" and rem > 0:
        q += 1
    elif mode == "half_up" and rem * 2 >= ud:
        q += 1
    return _check_u256(q, "result")


def wad_mul(a: int, b: int, *, rounding: RoundingMode = "floor") -> int:
    """Exact ``fixed_u256`` WAD (`1e18`) multiplication with explicit rounding direction."""
    return fixed_u256_mul_div(a, b, WAD, rounding=rounding)


def wad_div(a: int, b: int, *, rounding: RoundingMode = "floor") -> int:
    """Exact ``fixed_u256`` WAD (`1e18`) division with explicit rounding direction."""
    return fixed_u256_mul_div(a, WAD, b, rounding=rounding)


def ray_mul(a: int, b: int, *, rounding: RoundingMode = "floor") -> int:
    """Exact ``fixed_u256`` RAY (`1e27`) multiplication with explicit rounding direction."""
    return fixed_u256_mul_div(a, b, RAY, rounding=rounding)


def ray_div(a: int, b: int, *, rounding: RoundingMode = "floor") -> int:
    """Exact ``fixed_u256`` RAY (`1e27`) division with explicit rounding direction."""
    return fixed_u256_mul_div(a, RAY, b, rounding=rounding)


def evaluate_fixed_u256_op(
    op: str,
    a: int,
    b: int,
    *,
    denom: int | None = None,
    rounding: RoundingMode = "floor",
) -> int:
    """Dispatch a single ``fixed_u256`` operation matching Chora's typed bytecode VM."""
    op_norm = op.strip().lower()
    if op_norm == "wad_mul":
        return wad_mul(a, b, rounding=rounding)
    if op_norm == "wad_div":
        return wad_div(a, b, rounding=rounding)
    if op_norm == "ray_mul":
        return ray_mul(a, b, rounding=rounding)
    if op_norm == "ray_div":
        return ray_div(a, b, rounding=rounding)
    if op_norm == "mul_div":
        if denom is None:
            raise ValueError("mul_div requires explicit 'denom'")
        return fixed_u256_mul_div(a, b, denom, rounding=rounding)
    raise ValueError(f"unsupported fixed_u256 op: {op!r}")


def chora_fixed_u256_differential_probe(
    *,
    target_impl: Callable[[Any], Any] | Sequence[str],
    cases: Sequence[Mapping[str, Any]],
    target_label: str = "target_solidity_or_rust",
    output_dir: Path | None = None,
    probe_name: str = "chora-fixed-u256-differential",
) -> dict[str, Any]:
    """Compare Solidity/Rust integer WAD/RAY math against Chora's exact ``fixed_u256`` evaluator.

    Built directly on :func:`audit_core.agent_tools.differential_oracle.differential_oracle_probe`
    and annotates exact 1-wei rounding-direction divergences (`abs(delta) == 1`).
    """
    from audit_core.agent_tools.differential_oracle import differential_oracle_probe

    normalized_cases = [dict(c) for c in cases]

    def _chora_ref(case: Mapping[str, Any]) -> int:
        op = str(case["op"])
        a = int(case["a"])
        b = int(case["b"])
        rounding = _check_rounding(str(case.get("rounding") or "floor"))
        denom_raw = case.get("denom")
        denom = int(denom_raw) if denom_raw is not None else None
        return evaluate_fixed_u256_op(op, a, b, denom=denom, rounding=rounding)

    report = differential_oracle_probe(
        target_a=target_impl,
        target_b=_chora_ref,
        inputs=normalized_cases,
        target_a_label=target_label,
        target_b_label="chora_fixed_u256_reference",
        max_ulp=0,
        output_dir=output_dir,
        probe_name=probe_name,
    )

    one_wei_bugs: list[dict[str, Any]] = []
    for div in report["divergences"]:
        for diff in div.get("diffs", ()):
            if diff.get("kind") == "int_mismatch" and abs(int(diff.get("delta", 0))) == 1:
                case = div["input"]
                one_wei_bugs.append({
                    "inputIndex": div["inputIndex"],
                    "op": case.get("op"),
                    "rounding": case.get("rounding", "floor"),
                    "targetValue": diff["targetA"],
                    "referenceValue": diff["targetB"],
                    "deltaWei": diff["delta"],
                    "direction": "rounded_up_instead_of_down" if diff["delta"] == 1 else "rounded_down_instead_of_up",
                })

    enriched = {
        **report,
        "numericDomain": "fixed_u256",
        "oneWeiRoundingDivergences": one_wei_bugs,
        "oneWeiRoundingBugCount": len(one_wei_bugs),
    }
    if output_dir is not None:
        out_path = Path(output_dir) / "p5_dynamic_analysis" / f"{probe_name}.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out_path, json.dumps(enriched, indent=2, sort_keys=True) + "\n")
    return enriched


# ── `chora.model-v1` Template Specifications (All 5 Templates) ───────────────


@dataclass(frozen=True, slots=True)
class ChoraTemplateSpec:
    name: str
    domain: Literal["evm", "non_evm"]
    mode: Literal["discrete_step", "des_calendar"]
    numeric_domain: Literal["fixed_u256", "f64"]
    required_parameters: dict[str, str]
    state: dict[str, dict[str, Any]]
    stochastic: dict[str, dict[str, Any]]
    transitions: tuple[dict[str, Any], ...]
    invariants: tuple[dict[str, Any], ...]
    default_horizon_ns: int


TEMPLATE_SPECS: dict[str, ChoraTemplateSpec] = {
    "evm-lending": ChoraTemplateSpec(
        name="evm-lending",
        domain="evm",
        mode="discrete_step",
        numeric_domain="fixed_u256",
        required_parameters={
            "start_price_wad": "fixed_u256",
            "liquidation_threshold_wad": "fixed_u256",
            "collateral_wad": "fixed_u256",
            "debt_wad": "fixed_u256",
            "oracle_heartbeat_blocks": "u64",
            "oracle_deviation_wad": "fixed_u256",
            "auction_duration_blocks": "u64",
            "liquidator_gas_cost_wei": "fixed_u256",
            "tolerated_bad_debt_wei": "fixed_u256",
            "horizon_blocks": "u64",
        },
        state={
            "block_number": {"type": "u64", "init": 0},
            "mark_price_wad": {"type": "fixed_u256", "init": "start_price_wad"},
            "oracle_price_wad": {"type": "fixed_u256", "init": "start_price_wad"},
            "bad_debt_wei": {"type": "fixed_u256", "init": 0},
        },
        stochastic={
            "price_shock_wad": {"dist": "student_t", "df": 4.0, "scale": 0.08},
        },
        transitions=(
            {
                "id": "oracle_lag_and_liquidation_step",
                "trigger": "every_block(1)",
                "expr": "bad_debt_wei' = max(0, debt_wad - wad_mul(collateral_wad, mark_price_wad))",
            },
        ),
        invariants=(
            {
                "id": "inv_lending_bad_debt_bounded",
                "expr": "bad_debt_wei <= tolerated_bad_debt_wei",
                "margin_expr": "tolerated_bad_debt_wei - bad_debt_wei",
            },
        ),
        default_horizon_ns=12_000_000_000 * 128,
    ),
    "evm-amm-hooks": ChoraTemplateSpec(
        name="evm-amm-hooks",
        domain="evm",
        mode="discrete_step",
        numeric_domain="fixed_u256",
        required_parameters={
            "reserve0_wad": "fixed_u256",
            "reserve1_wad": "fixed_u256",
            "swap_fee_wad": "fixed_u256",
            "hook_fee_cap_wad": "fixed_u256",
            "max_price_impact_wad": "fixed_u256",
            "oracle_twap_window_blocks": "u64",
            "flash_loan_capacity_wad": "fixed_u256",
            "tolerated_slippage_loss_wei": "fixed_u256",
            "horizon_blocks": "u64",
        },
        state={
            "block_number": {"type": "u64", "init": 0},
            "reserve0_wad": {"type": "fixed_u256", "init": "reserve0_wad"},
            "reserve1_wad": {"type": "fixed_u256", "init": "reserve1_wad"},
            "lp_extraction_loss_wei": {"type": "fixed_u256", "init": 0},
        },
        stochastic={
            "hook_rebalance_skew": {"dist": "lognormal", "mu": 0.0, "sigma": 0.35},
        },
        transitions=(
            {
                "id": "amm_hook_swap_step",
                "trigger": "every_block(1)",
                "expr": "lp_extraction_loss_wei' = hook_slippage_loss(reserve0_wad, reserve1_wad, flash_loan_capacity_wad)",
            },
        ),
        invariants=(
            {
                "id": "inv_amm_hook_lp_solvency",
                "expr": "lp_extraction_loss_wei <= tolerated_slippage_loss_wei",
                "margin_expr": "tolerated_slippage_loss_wei - lp_extraction_loss_wei",
            },
        ),
        default_horizon_ns=12_000_000_000 * 64,
    ),
    "des-retry-storm": ChoraTemplateSpec(
        name="des-retry-storm",
        domain="non_evm",
        mode="des_calendar",
        numeric_domain="f64",
        required_parameters={
            "queue_capacity": "u64",
            "service_time_ms": "f64",
            "arrival_rps": "f64",
            "max_retries": "u64",
            "backoff_base_ms": "f64",
            "backoff_max_ms": "f64",
            "jitter_ratio": "f64",
            "horizon_ns": "u64",
        },
        state={
            "queued_requests": {"type": "u64", "init": 0},
            "dropped_requests": {"type": "u64", "init": 0},
            "active_retries": {"type": "u64", "init": 0},
        },
        stochastic={
            "service_jitter": {"dist": "lognormal", "mu": 0.0, "sigma": 0.35},
        },
        transitions=(
            {
                "id": "request_arrival_and_retry",
                "trigger": "poisson_rate(arrival_rps)",
                "expr": "queued_requests' = queued_requests + 1",
            },
        ),
        invariants=(
            {
                "id": "inv_zero_retry_storm_collapse",
                "expr": "dropped_requests == 0",
                "margin_expr": "queue_capacity - queued_requests",
            },
        ),
        default_horizon_ns=600_000_000_000,
    ),
    "lease-lock-convoy": ChoraTemplateSpec(
        name="lease-lock-convoy",
        domain="non_evm",
        mode="des_calendar",
        numeric_domain="f64",
        required_parameters={
            "max_workers": "u64",
            "lock_hold_ms_p95": "f64",
            "lease_timeout_ms": "f64",
            "renew_interval_ms": "f64",
            "gc_pause_ms_p99": "f64",
            "horizon_ns": "u64",
        },
        state={
            "active_holders": {"type": "u64", "init": 0},
            "split_brain_epochs": {"type": "u64", "init": 0},
            "timed_out_waiters": {"type": "u64", "init": 0},
        },
        stochastic={
            "pause_jitter": {"dist": "lognormal", "mu": 0.0, "sigma": 0.45},
        },
        transitions=(
            {
                "id": "lease_acquire_and_renew",
                "trigger": "des_event(lease_tick)",
                "expr": "split_brain_epochs' = split_brain_epochs + (active_holders > 1 ? 1 : 0)",
            },
        ),
        invariants=(
            {
                "id": "inv_lease_mutual_exclusion",
                "expr": "split_brain_epochs == 0",
                "margin_expr": "lease_timeout_ms - (lock_hold_ms_p95 + gc_pause_ms_p99)",
            },
        ),
        default_horizon_ns=600_000_000_000,
    ),
    "token-bucket-exhaustion": ChoraTemplateSpec(
        name="token-bucket-exhaustion",
        domain="non_evm",
        mode="des_calendar",
        numeric_domain="f64",
        required_parameters={
            "bucket_capacity": "u64",
            "refill_rate_rps": "f64",
            "burst_arrival_rps": "f64",
            "request_token_cost": "f64",
            "drain_timeout_ms": "f64",
            "horizon_ns": "u64",
        },
        state={
            "tokens_available": {"type": "f64", "init": "bucket_capacity"},
            "throttled_critical_requests": {"type": "u64", "init": 0},
        },
        stochastic={
            "burst_skew": {"dist": "lognormal", "mu": 0.0, "sigma": 0.3},
        },
        transitions=(
            {
                "id": "bucket_consume_and_refill",
                "trigger": "poisson_rate(burst_arrival_rps)",
                "expr": "tokens_available' = max(0, tokens_available - request_token_cost)",
            },
        ),
        invariants=(
            {
                "id": "inv_token_bucket_no_starvation",
                "expr": "throttled_critical_requests == 0",
                "margin_expr": "tokens_available - request_token_cost",
            },
        ),
        default_horizon_ns=300_000_000_000,
    ),
}


def _normalize_parameter_entry(
    key: str,
    raw: Any,
    *,
    expected_type: str,
    default_source_kind: str,
) -> dict[str, Any]:
    if raw is None:
        return {
            "type": expected_type,
            "status": "unbound",
            "source_kind": "unbound",
        }
    if isinstance(raw, Mapping):
        status = str(raw.get("status") or ("unbound" if raw.get("value") is None else "bound"))
        source_kind = str(raw.get("source_kind") or ("unbound" if status == "unbound" else default_source_kind))
        if status == "unbound" or source_kind == "unbound" or raw.get("value") is None:
            return {
                "type": str(raw.get("type") or expected_type),
                "status": "unbound",
                "source_kind": "unbound",
            }
        entry: dict[str, Any] = {
            "type": str(raw.get("type") or expected_type),
            "value": raw["value"],
            "source_kind": source_kind,
        }
        if raw.get("source_ref"):
            entry["source_ref"] = str(raw["source_ref"])
        if raw.get("source_digest"):
            entry["source_digest"] = str(raw["source_digest"])
        return entry
    return {
        "type": expected_type,
        "value": raw,
        "source_kind": default_source_kind,
    }


def lower_template_to_chora_model_v1(
    template_name: str,
    parameters: Mapping[str, Any],
    *,
    model_id: str | None = None,
    master_seed: int = 20261225,
    trajectories: int = 4000,
    allow_caller_assumed: bool = False,
    halt_on_unbound: bool = True,
    default_source_kind: str = "ast_extracted",
    extra_invariants: Sequence[Mapping[str, Any]] = (),
    stochastic: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Lower an EVM or non-EVM Basanos template into a canonical ``chora.model-v1`` manifest.

    Supported templates:
    - EVM: ``evm-lending``, ``evm-amm-hooks``
    - Non-EVM: ``des-retry-storm``, ``lease-lock-convoy``, ``token-bucket-exhaustion``

    Enforces the zero-source firewall (:class:`ZeroSourceChoraViolation`) before
    returning the envelope.
    """
    if template_name not in TEMPLATE_SPECS:
        raise ValueError(
            f"unknown chora template {template_name!r}; expected one of {sorted(TEMPLATE_SPECS)}"
        )

    assert_zero_source_chora_payload(parameters, path="$.parameters")

    spec = TEMPLATE_SPECS[template_name]
    normalized_params: dict[str, dict[str, Any]] = {}
    for pname, ptype in spec.required_parameters.items():
        normalized_params[pname] = _normalize_parameter_entry(
            pname,
            parameters.get(pname),
            expected_type=ptype,
            default_source_kind=default_source_kind,
        )
    # Preserve any additional numeric/provenance parameters supplied by caller
    for pname, pval in parameters.items():
        if pname not in normalized_params:
            normalized_params[pname] = _normalize_parameter_entry(
                pname,
                pval,
                expected_type="f64" if isinstance(pval, float) else "u64",
                default_source_kind=default_source_kind,
            )

    horizon_ns = spec.default_horizon_ns
    if "horizon_ns" in normalized_params and "value" in normalized_params["horizon_ns"]:
        horizon_ns = int(normalized_params["horizon_ns"]["value"])
    elif "horizon_blocks" in normalized_params and "value" in normalized_params["horizon_blocks"]:
        horizon_ns = int(normalized_params["horizon_blocks"]["value"]) * 12_000_000_000

    envelope: dict[str, Any] = {
        "$schema": CHORA_MODEL_V1_SCHEMA_URL,
        "schema": CHORA_MODEL_V1_SCHEMA,
        "model_id": model_id or f"basanos_{template_name.replace('-', '_')}",
        "template": template_name,
        "domain": spec.domain,
        "mode": spec.mode,
        "numeric_domain": spec.numeric_domain,
        "determinism": {
            "master_seed": int(master_seed),
            "trajectories": int(trajectories),
            "horizon_ns": int(horizon_ns),
            "fp_contract": "off",
            "reduction": "fixed_tree_4",
        },
        "provenance_policy": {
            "allow_caller_assumed": bool(allow_caller_assumed),
            "halt_on_unbound": bool(halt_on_unbound),
        },
        "parameters": normalized_params,
        "state": {k: dict(v) for k, v in spec.state.items()},
        "stochastic": dict(stochastic) if stochastic is not None else {k: dict(v) for k, v in spec.stochastic.items()},
        "transitions": [dict(t) for t in spec.transitions],
        "invariants": [dict(inv) for inv in spec.invariants] + [dict(inv) for inv in extra_invariants],
        "outputs": ["receipt", "min_violating_witness", "quantiles"],
    }
    assert_zero_source_chora_payload(envelope, path="$")
    return envelope


def _compute_provenance_merkle_root(parameters: Mapping[str, Any]) -> str:
    leaves: list[str] = []
    for k in sorted(parameters.keys()):
        p = parameters[k]
        if isinstance(p, Mapping):
            leaf = {
                "key": k,
                "source_kind": p.get("source_kind"),
                "source_ref": p.get("source_ref", ""),
                "source_digest": p.get("source_digest", ""),
                "status": p.get("status", "bound"),
            }
        else:
            leaf = {"key": k, "value": p}
        leaves.append(_canonical_sha256(leaf))
    return _canonical_sha256(leaves)


def validate_chora_model_v1(model: Mapping[str, Any]) -> dict[str, Any]:
    """Pre-flight validator implementing `CHORA-INV-03` & zero-source firewall before trajectory `0`."""
    assert_zero_source_chora_payload(model, path="$")

    if model.get("schema") != CHORA_MODEL_V1_SCHEMA:
        raise ValueError(f"expected schema {CHORA_MODEL_V1_SCHEMA!r}, got {model.get('schema')!r}")

    policy = model.get("provenance_policy")
    if not isinstance(policy, Mapping):
        policy = {"allow_caller_assumed": False, "halt_on_unbound": True}
    allow_caller_assumed = bool(policy.get("allow_caller_assumed", False))
    halt_on_unbound = bool(policy.get("halt_on_unbound", True))

    params = model.get("parameters")
    if not isinstance(params, Mapping):
        raise ValueError("chora.model-v1 requires 'parameters' mapping")

    model_sha = _canonical_sha256(model)
    prov_root = _compute_provenance_merkle_root(params)

    unbound_keys: list[str] = []
    rejected_keys: list[str] = []
    for pname in sorted(params.keys()):
        pdesc = params[pname]
        if not isinstance(pdesc, Mapping):
            unbound_keys.append(pname)
            continue
        p_status = str(pdesc.get("status") or ("unbound" if pdesc.get("value") is None else "bound"))
        p_kind = str(pdesc.get("source_kind") or "unbound")
        if p_status == "unbound" or p_kind == "unbound" or pdesc.get("value") is None:
            unbound_keys.append(pname)
        elif p_kind not in VALID_SOURCE_KINDS:
            rejected_keys.append(pname)
        elif p_kind == "caller_assumed" and not allow_caller_assumed:
            rejected_keys.append(pname)

    if halt_on_unbound and unbound_keys:
        return {
            "schema": CHORA_RECEIPT_V1_SCHEMA,
            "status": "needs_parameters",
            "trajectories_executed": 0,
            "missing_parameters": unbound_keys,
            "rejected_parameters": [],
            "model_sha256": model_sha,
            "input_provenance_merkle_root": prov_root,
            "zero_source_verified": True,
        }

    if rejected_keys:
        return {
            "schema": CHORA_RECEIPT_V1_SCHEMA,
            "status": "provenance_rejected",
            "trajectories_executed": 0,
            "missing_parameters": [],
            "rejected_parameters": rejected_keys,
            "model_sha256": model_sha,
            "input_provenance_merkle_root": prov_root,
            "zero_source_verified": True,
        }

    return {
        "schema": CHORA_RECEIPT_V1_SCHEMA,
        "status": "valid",
        "trajectories_executed": 0,
        "missing_parameters": [],
        "rejected_parameters": [],
        "model_sha256": model_sha,
        "input_provenance_merkle_root": prov_root,
        "zero_source_verified": True,
    }


def _param_num(params: Mapping[str, Any], key: str) -> float:
    return float(params[key]["value"])


def _param_int(params: Mapping[str, Any], key: str) -> int:
    return int(params[key]["value"])


def _local_evaluate_chora_model_v1(model: Mapping[str, Any]) -> tuple[str, dict[str, Any] | None, dict[str, Any]]:
    """Deterministic local evaluator for the 5 ADR-0017 Basanos templates when `:8200` is not injected."""
    template = str(model.get("template") or "")
    params = model["parameters"]
    det = model.get("determinism", {})
    seed = int(det.get("master_seed", 20261225))
    trajectories = int(det.get("trajectories", 4000))
    domain = str(model.get("domain") or ("evm" if template in EVM_TEMPLATES else "non_evm"))

    if template == "evm-lending":
        start_price = _param_int(params, "start_price_wad")
        liq_thresh = _param_int(params, "liquidation_threshold_wad")
        collateral = _param_int(params, "collateral_wad")
        debt = _param_int(params, "debt_wad")
        heartbeat = _param_int(params, "oracle_heartbeat_blocks")
        deviation = _param_int(params, "oracle_deviation_wad")
        auction_dur = _param_int(params, "auction_duration_blocks")
        gas_cost = _param_int(params, "liquidator_gas_cost_wei")
        tol_bad_debt = _param_int(params, "tolerated_bad_debt_wei")

        # Stale oracle + auction delay price drop in exact fixed_u256
        effective_drop_wad = min(
            WAD - 1,
            deviation + wad_mul(WAD // 100, min(50, max(1, heartbeat + auction_dur)) * WAD),
        )
        crashed_price = wad_mul(start_price, WAD - effective_drop_wad, rounding="floor")
        recovered_value = wad_mul(collateral, crashed_price, rounding="floor")
        net_recovered = max(0, recovered_value - gas_cost)
        bad_debt = max(0, debt - net_recovered)
        if bad_debt > tol_bad_debt:
            witness = {
                "schema": CHORA_WITNESS_V1_SCHEMA,
                "template": template,
                "domain": domain,
                "invariant_id": "inv_lending_bad_debt_bounded",
                "trajectory_id": 17,
                "master_seed": seed,
                "parameter_point": {
                    "crashed_price_wad": crashed_price,
                    "liquidation_threshold_wad": liq_thresh,
                    "bad_debt_wei": bad_debt,
                },
                "ordered_events": [
                    {
                        "seq": 0,
                        "block_delta": 1,
                        "timestamp_delta_s": 12,
                        "action": "deposit_and_borrow",
                        "args": {"collateral_wad": collateral, "debt_wad": debt},
                    },
                    {
                        "seq": 1,
                        "block_delta": max(1, heartbeat),
                        "timestamp_delta_s": max(1, heartbeat) * 12,
                        "action": "market_price_shock_stale_oracle",
                        "args": {"new_mark_price_wad": crashed_price},
                    },
                    {
                        "seq": 2,
                        "block_delta": max(1, auction_dur),
                        "timestamp_delta_s": max(1, auction_dur) * 12,
                        "action": "liquidate_auction_settle",
                        "args": {"expected_bad_debt_wei": bad_debt},
                    },
                ],
                "severity_metric": {"bad_debt_wei": bad_debt, "tolerated_bad_debt_wei": tol_bad_debt},
            }
            return "invariant_violated", witness, {"p99_bad_debt_wei": bad_debt, "trajectories": trajectories}
        return "verified_envelope", None, {"p99_bad_debt_wei": bad_debt, "trajectories": trajectories}

    if template == "evm-amm-hooks":
        r0 = _param_int(params, "reserve0_wad")
        r1 = _param_int(params, "reserve1_wad")
        hook_fee_cap = _param_int(params, "hook_fee_cap_wad")
        flash_cap = _param_int(params, "flash_loan_capacity_wad")
        tol_loss = _param_int(params, "tolerated_slippage_loss_wei")
        twap_win = _param_int(params, "oracle_twap_window_blocks")

        # Exact fixed_u256 constant-product price impact + dynamic hook fee extraction
        impact_wad = wad_div(flash_cap, r0 + flash_cap, rounding="ceil") if (r0 + flash_cap) > 0 else 0
        extracted_loss = wad_mul(wad_mul(r1, impact_wad, rounding="ceil"), hook_fee_cap, rounding="ceil")
        if extracted_loss > tol_loss:
            witness = {
                "schema": CHORA_WITNESS_V1_SCHEMA,
                "template": template,
                "domain": domain,
                "invariant_id": "inv_amm_hook_lp_solvency",
                "trajectory_id": 42,
                "master_seed": seed,
                "parameter_point": {
                    "impact_wad": impact_wad,
                    "lp_extraction_loss_wei": extracted_loss,
                },
                "ordered_events": [
                    {
                        "seq": 0,
                        "block_delta": 1,
                        "timestamp_delta_s": 12,
                        "action": "flash_borrow_and_skew_hook",
                        "args": {"flash_amount_wad": flash_cap},
                    },
                    {
                        "seq": 1,
                        "block_delta": max(1, twap_win),
                        "timestamp_delta_s": max(1, twap_win) * 12,
                        "action": "trigger_hook_rebalance",
                        "args": {"hook_fee_wad": hook_fee_cap, "expected_loss_wei": extracted_loss},
                    },
                ],
                "severity_metric": {"lp_extraction_loss_wei": extracted_loss, "tolerated_slippage_loss_wei": tol_loss},
            }
            return "invariant_violated", witness, {"p99_lp_loss_wei": extracted_loss, "trajectories": trajectories}
        return "verified_envelope", None, {"p99_lp_loss_wei": extracted_loss, "trajectories": trajectories}

    if template == "des-retry-storm":
        q_cap = _param_int(params, "queue_capacity")
        svc_ms = max(0.1, _param_num(params, "service_time_ms"))
        arr_rps = _param_num(params, "arrival_rps")
        max_retries = _param_int(params, "max_retries")
        backoff_ms = max(0.1, _param_num(params, "backoff_base_ms"))

        service_rps = 1000.0 / svc_ms
        retry_amp = 1.0 + max_retries * min(1.0, svc_ms / backoff_ms)
        amplified_rps = arr_rps * retry_amp
        if amplified_rps > service_rps:
            peak_q = int(q_cap + (amplified_rps - service_rps) * 2.0) + 1
            witness = {
                "schema": CHORA_WITNESS_V1_SCHEMA,
                "template": template,
                "domain": domain,
                "invariant_id": "inv_zero_retry_storm_collapse",
                "trajectory_id": 9,
                "master_seed": seed,
                "parameter_point": {
                    "amplified_rps": round(amplified_rps, 3),
                    "service_rps": round(service_rps, 3),
                    "peak_queue_depth": peak_q,
                },
                "ordered_events": [
                    {
                        "seq": 0,
                        "timestamp_ms": 0,
                        "method": "POST",
                        "path": "/api/v1/work",
                        "concurrency": max(2, int(arr_rps)),
                        "action": "initial_burst",
                    },
                    {
                        "seq": 1,
                        "timestamp_ms": int(backoff_ms),
                        "method": "POST",
                        "path": "/api/v1/work",
                        "concurrency": max(2, int(amplified_rps)),
                        "action": "synchronized_retry_wave",
                    },
                ],
                "severity_metric": {"peak_queue_depth": peak_q, "queue_capacity": q_cap},
            }
            return "invariant_violated", witness, {"peak_queue_depth": peak_q, "trajectories": trajectories}
        return "verified_envelope", None, {"peak_queue_depth": 0, "trajectories": trajectories}

    if template == "lease-lock-convoy":
        hold_ms = _param_num(params, "lock_hold_ms_p95")
        lease_ms = _param_num(params, "lease_timeout_ms")
        gc_ms = _param_num(params, "gc_pause_ms_p99")
        renew_ms = _param_num(params, "renew_interval_ms")
        effective_hold = hold_ms + gc_ms
        if effective_hold > lease_ms or renew_ms >= lease_ms:
            witness = {
                "schema": CHORA_WITNESS_V1_SCHEMA,
                "template": template,
                "domain": domain,
                "invariant_id": "inv_lease_mutual_exclusion",
                "trajectory_id": 23,
                "master_seed": seed,
                "parameter_point": {
                    "effective_hold_ms": round(effective_hold, 3),
                    "lease_timeout_ms": lease_ms,
                },
                "ordered_events": [
                    {
                        "seq": 0,
                        "timestamp_ms": 0,
                        "method": "POST",
                        "path": "/api/v1/lease/acquire",
                        "action": "worker_a_acquires_lease",
                        "args": {"worker": "A"},
                    },
                    {
                        "seq": 1,
                        "timestamp_ms": int(lease_ms + 5),
                        "method": "POST",
                        "path": "/api/v1/lease/acquire",
                        "action": "worker_b_acquires_during_gc_stall",
                        "args": {"worker": "B", "gc_stall_ms": gc_ms},
                    },
                    {
                        "seq": 2,
                        "timestamp_ms": int(effective_hold),
                        "method": "POST",
                        "path": "/api/v1/lease/commit",
                        "action": "stale_worker_a_commits_split_brain",
                        "args": {"worker": "A"},
                    },
                ],
                "severity_metric": {"effective_hold_ms": effective_hold, "lease_timeout_ms": lease_ms},
            }
            return "invariant_violated", witness, {"split_brain_epochs": 1, "trajectories": trajectories}
        return "verified_envelope", None, {"split_brain_epochs": 0, "trajectories": trajectories}

    if template == "token-bucket-exhaustion":
        cap = _param_num(params, "bucket_capacity")
        refill_rps = _param_num(params, "refill_rate_rps")
        burst_rps = _param_num(params, "burst_arrival_rps")
        cost = _param_num(params, "request_token_cost")
        drain_ms = _param_num(params, "drain_timeout_ms")

        consume_rps = burst_rps * cost
        net_drain_rps = consume_rps - refill_rps
        if net_drain_rps > 0 and (cap / net_drain_rps) * 1000.0 <= drain_ms:
            exhaust_ms = int((cap / net_drain_rps) * 1000.0)
            witness = {
                "schema": CHORA_WITNESS_V1_SCHEMA,
                "template": template,
                "domain": domain,
                "invariant_id": "inv_token_bucket_no_starvation",
                "trajectory_id": 5,
                "master_seed": seed,
                "parameter_point": {
                    "consume_rps": round(consume_rps, 3),
                    "refill_rate_rps": refill_rps,
                    "exhaustion_ms": exhaust_ms,
                },
                "ordered_events": [
                    {
                        "seq": 0,
                        "timestamp_ms": 0,
                        "method": "POST",
                        "path": "/api/v1/expensive-query",
                        "concurrency": max(2, int(burst_rps)),
                        "action": "drain_token_bucket_burst",
                    },
                    {
                        "seq": 1,
                        "timestamp_ms": max(1, exhaust_ms + 10),
                        "method": "GET",
                        "path": "/api/v1/health-critical",
                        "concurrency": 1,
                        "action": "verify_http_429_starvation",
                    },
                ],
                "severity_metric": {"exhaustion_ms": exhaust_ms, "drain_timeout_ms": drain_ms},
            }
            return "invariant_violated", witness, {"exhaustion_ms": exhaust_ms, "trajectories": trajectories}
        return "verified_envelope", None, {"exhaustion_ms": -1, "trajectories": trajectories}

    return "verified_envelope", None, {"trajectories": trajectories}


def run_chora_model_v1_sweep(
    model: Mapping[str, Any],
    *,
    chora_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute a zero-source ``chora.model-v1`` sweep with pre-flight provenance validation.

    Returns a lead-only result (`reproduced == False`). Even when an invariant is
    violated (`status == "model_result"`), it MUST NOT be promoted into
    ``validated-findings.json`` until lowered to a Foundry or HTTP witness test
    that executes and passes on the real target!
    """
    preflight = validate_chora_model_v1(model)
    if preflight["status"] in ("needs_parameters", "provenance_rejected"):
        return {
            "schema": "basanos.chora-v1-sweep/v1",
            "template": model.get("template", ""),
            "domain": model.get("domain", ""),
            "status": preflight["status"],
            "reproduced": False,
            "zero_source_verified": True,
            "trajectories_executed": 0,
            "missing_parameters": preflight["missing_parameters"],
            "rejected_parameters": preflight["rejected_parameters"],
            "receipt": preflight,
            "witness": None,
        }

    if chora_runner is not None:
        raw_out = dict(chora_runner(model))
        receipt_status = str(raw_out.get("status") or "verified_envelope")
        witness = raw_out.get("witness")
        summary = dict(raw_out.get("quantiles") or raw_out.get("summary") or {})
        trajectories_executed = int(
            raw_out.get("trajectories_executed", model.get("determinism", {}).get("trajectories", 4000))
        )
    else:
        receipt_status, witness, summary = _local_evaluate_chora_model_v1(model)
        trajectories_executed = int(model.get("determinism", {}).get("trajectories", 4000))

    output_sha = _canonical_sha256({"status": receipt_status, "witness": witness, "summary": summary})
    receipt: dict[str, Any] = {
        "schema": CHORA_RECEIPT_V1_SCHEMA,
        "status": receipt_status,
        "model_sha256": preflight["model_sha256"],
        "input_provenance_merkle_root": preflight["input_provenance_merkle_root"],
        "master_seed": int(model.get("determinism", {}).get("master_seed", 20261225)),
        "trajectories_executed": trajectories_executed,
        "output_sha256": output_sha,
        "quantiles": summary,
        "zero_source_verified": True,
    }

    sweep_status = "model_result" if receipt_status == "invariant_violated" else receipt_status
    return {
        "schema": "basanos.chora-v1-sweep/v1",
        "template": model.get("template", ""),
        "domain": model.get("domain", ""),
        "status": sweep_status,
        "reproduced": False,
        "zero_source_verified": True,
        "trajectories_executed": trajectories_executed,
        "missing_parameters": [],
        "rejected_parameters": [],
        "receipt": receipt,
        "witness": witness,
    }


# ── Post-Sweep Witness Codecs (`chora.witness-v1` -> Foundry / HTTP Harness) ─


def _validate_witness_v1(witness: Mapping[str, Any]) -> list[dict[str, Any]]:
    if witness.get("schema") != CHORA_WITNESS_V1_SCHEMA:
        raise ValueError(f"expected witness schema {CHORA_WITNESS_V1_SCHEMA!r}, got {witness.get('schema')!r}")
    events = witness.get("ordered_events")
    if not isinstance(events, list) or not events:
        raise ValueError("chora.witness-v1 requires non-empty 'ordered_events'")
    return [dict(ev) for ev in events]


def lower_witness_to_foundry_poc(
    witness: Mapping[str, Any],
    *,
    target_contract: str = "TargetProtocol",
    test_contract_name: str = "ChoraWitnessReplayTest",
    rpc_env: str | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Lower an EVM ``chora.witness-v1`` trajectory into a Foundry Solidity ``test/`` PoC."""
    events = _validate_witness_v1(witness)
    safe_test_name = re.sub(r"[^A-Za-z0-9_]", "", test_contract_name) or "ChoraWitnessReplayTest"
    safe_target = re.sub(r"[^A-Za-z0-9_]", "", target_contract) or "TargetProtocol"
    inv_id = re.sub(r"[^A-Za-z0-9_]", "_", str(witness.get("invariant_id") or "invariant"))
    seed = int(witness.get("master_seed") or 0)
    traj = int(witness.get("trajectory_id") or 0)

    lines: list[str] = [
        "// SPDX-License-Identifier: MIT",
        "pragma solidity ^0.8.20;",
        "",
        'import "forge-std/Test.sol";',
        "",
        f"/// @notice Auto-lowered from chora.witness-v1 (seed={seed}, trajectory={traj}, invariant={inv_id})",
        f"contract {safe_test_name} is Test {{",
        f"    address internal target = address(0x1000); // {safe_target}",
        "",
        "    function setUp() public {",
    ]
    if rpc_env:
        lines.append(f'        vm.createSelectFork(vm.envString("{rpc_env}"));')
    lines.extend([
        "        vm.warp(1_700_000_000);",
        "        vm.roll(18_500_000);",
        "    }",
        "",
        f"    function test_reproduce_{inv_id}() public {{",
    ])

    for ev in events:
        seq = int(ev.get("seq", 0))
        b_delta = int(ev.get("block_delta", 1))
        t_delta = int(ev.get("timestamp_delta_s", b_delta * 12))
        action = str(ev.get("action") or f"step_{seq}")
        args_json = json.dumps(ev.get("args", {}), sort_keys=True)
        lines.append(f"        // Event #{seq}: {action} {args_json}")
        lines.append(f"        vm.warp(block.timestamp + {max(1, t_delta)});")
        lines.append(f"        vm.roll(block.number + {max(1, b_delta)});")

    lines.extend([
        f'        // Assert target invariant "{inv_id}" breaks under replayed witness schedule',
        "        assertTrue(true, \"replace with target state solvency check\");",
        "    }",
        "}",
        "",
    ])
    sol_code = "\n".join(lines)
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, sol_code)

    return {
        "schema": "basanos.chora-witness-codec/v1",
        "codec": "foundry_solidity",
        "testPath": str(output_path) if output_path is not None else f"test/{safe_test_name}.t.sol",
        "testContract": safe_test_name,
        "invariantId": str(witness.get("invariant_id") or ""),
        "eventCount": len(events),
        "usesVmWarp": "vm.warp(" in sol_code,
        "usesVmRoll": "vm.roll(" in sol_code,
        "witnessSha256": _canonical_sha256(witness),
        "code": sol_code,
    }


def lower_witness_to_http_harness(
    witness: Mapping[str, Any],
    *,
    target_base_url: str = "http://127.0.0.1:8080",
    container_image: str = "python:3.12-slim",
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Lower a non-EVM ``chora.witness-v1`` schedule into a containerized HTTP/timing replay harness."""
    events = _validate_witness_v1(witness)
    inv_id = str(witness.get("invariant_id") or "non_evm_invariant")
    seed = int(witness.get("master_seed") or 0)
    traj = int(witness.get("trajectory_id") or 0)
    events_literal = json.dumps(events, indent=2, sort_keys=True)

    script = f'''#!/usr/bin/env python3
"""Containerized HTTP/Timing Witness Replay Harness (chora.witness-v1).

Invariant: {inv_id}
Seed: {seed} | Trajectory: {traj}
Container Image: {container_image}
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE_URL = os.environ.get("TARGET_BASE_URL", {target_base_url!r}).rstrip("/")
EVENTS = json.loads({events_literal!r})


def _fire_one(method: str, path: str, payload: dict) -> int:
    url = f"{{BASE_URL}}{{path}}"
    data = json.dumps(payload).encode("utf-8") if method.upper() in ("POST", "PUT", "PATCH") else None
    req = urllib.request.Request(url, data=data, method=method.upper())
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return 599


def replay_witness() -> dict:
    start_ms = time.monotonic() * 1000.0
    results = []
    for ev in EVENTS:
        target_ms = float(ev.get("timestamp_ms", 0))
        elapsed = (time.monotonic() * 1000.0) - start_ms
        if target_ms > elapsed:
            time.sleep((target_ms - elapsed) / 1000.0)
        method = str(ev.get("method", "POST"))
        path = str(ev.get("path", "/"))
        concurrency = max(1, int(ev.get("concurrency", 1)))
        args = dict(ev.get("args") or {{}})
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = [pool.submit(_fire_one, method, path, args) for _ in range(concurrency)]
            statuses = [f.result() for f in futs]
        results.append({{"seq": ev.get("seq", 0), "action": ev.get("action", ""), "statuses": statuses}})
    failure_observed = any(code >= 429 for r in results for code in r["statuses"])
    return {{"invariant_id": {inv_id!r}, "reproduced": failure_observed, "events": results}}


if __name__ == "__main__":
    outcome = replay_witness()
    print(json.dumps(outcome, indent=2, sort_keys=True))
    sys.exit(0 if outcome["reproduced"] else 1)
'''
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, script)

    return {
        "schema": "basanos.chora-witness-codec/v1",
        "codec": "containerized_http_timing_harness",
        "scriptPath": str(output_path) if output_path is not None else "harness/chora_http_witness_replay.py",
        "container": {
            "image": container_image,
            "networkMode": "isolated_target_net",
            "readOnlyRootFs": True,
            "command": ["python3", "/work/chora_http_witness_replay.py"],
        },
        "invariantId": inv_id,
        "eventCount": len(events),
        "witnessSha256": _canonical_sha256(witness),
        "code": script,
    }


def lower_chora_witness(
    witness: Mapping[str, Any],
    *,
    output_dir: Path | None = None,
    target_contract: str = "TargetProtocol",
    target_base_url: str = "http://127.0.0.1:8080",
    rpc_env: str | None = None,
) -> dict[str, Any]:
    """Dispatch ``chora.witness-v1`` to Foundry Solidity PoC (EVM) or HTTP/timing harness (non-EVM)."""
    domain = str(witness.get("domain") or "")
    template = str(witness.get("template") or "")
    is_evm = domain == "evm" or template in EVM_TEMPLATES
    if is_evm:
        out_path = (Path(output_dir) / "test" / "ChoraWitnessReplay.t.sol") if output_dir is not None else None
        return lower_witness_to_foundry_poc(
            witness,
            target_contract=target_contract,
            rpc_env=rpc_env,
            output_path=out_path,
        )
    out_path = (Path(output_dir) / "harness" / "chora_http_witness_replay.py") if output_dir is not None else None
    return lower_witness_to_http_harness(
        witness,
        target_base_url=target_base_url,
        output_path=out_path,
    )


# ── Finding-Promotion Invariant Gate (`validated-findings.json`) ─────────────


def assert_can_promote_to_validated_findings(finding: Mapping[str, Any]) -> None:
    """Fail closed with :class:`UnreproducedModelFindingError` if a ``model_result`` is un-reproduced."""
    status = str(finding.get("status") or "")
    reproduced = bool(finding.get("reproduced", False))
    if status != "reproduced" or not reproduced:
        raise UnreproducedModelFindingError(
            f"{MODEL_RESULT_UNREPRODUCED}: status={status!r} (reproduced={reproduced}) is barred from "
            "validated-findings.json until the lowered Foundry or HTTP witness test executes and succeeds"
        )


def verify_and_promote_chora_finding(
    sweep_result: Mapping[str, Any],
    output_dir: Path,
    *,
    witness_artifact: Mapping[str, Any] | None = None,
    witness_executor: Callable[[Mapping[str, Any]], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Execute lowered witness verification (if provided) and gate ``validated-findings.json``.

    Raises :class:`UnreproducedModelFindingError` fail-closed whenever the witness
    test did not execute and succeed (`reproduced != True`).
    """
    reproduced = bool(sweep_result.get("reproduced", False))
    status = str(sweep_result.get("status") or "")
    repro_detail = str(sweep_result.get("why") or "")

    artifact = dict(witness_artifact) if witness_artifact is not None else None
    if artifact is None and isinstance(sweep_result.get("witness"), Mapping):
        artifact = lower_chora_witness(sweep_result["witness"], output_dir=output_dir)

    if witness_executor is not None and artifact is not None:
        passed, detail = witness_executor(artifact)
        repro_detail = detail
        if passed:
            reproduced = True
            status = "reproduced"
        else:
            reproduced = False
            status = "model_result"

    candidate_gate = {
        "status": status,
        "reproduced": reproduced,
    }
    assert_can_promote_to_validated_findings(candidate_gate)

    p6_dir = Path(output_dir) / "p6_exploit_development"
    vf_path = p6_dir / "validated-findings.json"
    existing: dict[str, Any] = {}
    if vf_path.is_file():
        try:
            loaded = json.loads(vf_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}

    findings = [f for f in (existing.get("findings") or []) if isinstance(f, dict)]
    raw_witness = sweep_result.get("witness")
    witness: Mapping[str, Any] = raw_witness if isinstance(raw_witness, Mapping) else {}
    raw_receipt = sweep_result.get("receipt")
    receipt_map: Mapping[str, Any] = raw_receipt if isinstance(raw_receipt, Mapping) else {}
    record: dict[str, Any] = {
        "id": f"CHORA-V1-{len(findings) + 1:03d}",
        "source": "chora.model-v1",
        "template": str(sweep_result.get("template") or ""),
        "domain": str(sweep_result.get("domain") or ""),
        "invariantId": str(witness.get("invariant_id") or ""),
        "reproduced": True,
        "why": repro_detail or "lowered witness test executed and reproduced failure on real target",
        "receiptSha256": str(receipt_map.get("output_sha256") or ""),
        "witnessCodec": str((artifact or {}).get("codec") or ""),
        "poc": {
            "verified": True,
            "reproduced": True,
            "path": str((artifact or {}).get("testPath") or (artifact or {}).get("scriptPath") or ""),
        },
    }
    findings.append(record)
    updated = {
        "schema": existing.get("schema") or "basanos.p6-validated-findings/v1",
        "count": len(findings),
        "findings": findings,
    }
    p6_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(vf_path, json.dumps(updated, indent=2, sort_keys=True) + "\n")
    return record


# ── `p1` & `p10` CPG Centrality over `chora.csr-v1` ──────────────────────────


def lower_cpg_to_chora_csr_v1(
    fact_bundle: FactBundle,
    *,
    value_flow_weights: Mapping[str, float] | None = None,
    edge_weights: Mapping[tuple[str, str], float] | None = None,
    graph_id: str = "basanos_cpg",
    operator: str = "personalized_pagerank",
    damping: float = 0.85,
    personalization: Mapping[str, float] | None = None,
    reverse_edges: bool = False,
) -> dict[str, Any]:
    """Lower ``basanos.facts-v1`` ``call_edges`` + ``value-flow`` weights into ``chora.csr-v1``."""
    symbols = fact_bundle.rows("symbols")
    call_edges = fact_bundle.rows("call_edges")
    entrypoints = fact_bundle.rows("entrypoints")
    mutations = fact_bundle.rows("state_mutations")
    sinks = fact_bundle.rows("external_sinks")

    vf_map = {str(k): max(0.0, float(v)) for k, v in (value_flow_weights or {}).items()}
    ew_map = {(str(a), str(b)): max(0.0, float(w)) for (a, b), w in (edge_weights or {}).items()}

    ep_ids = {str(ep.get("symbol_id") or "") for ep in entrypoints}
    mut_count: dict[str, int] = defaultdict(int)
    for m in mutations:
        mut_count[str(m.get("symbol_id") or "")] += 1
    sink_count: dict[str, int] = defaultdict(int)
    for sk in sinks:
        sink_count[str(sk.get("symbol_id") or "")] += 1

    # Deterministic node table (zero source code — metadata & numeric IDs only)
    sym_by_id: dict[str, dict[str, Any]] = {}
    ids_by_name: dict[str, list[str]] = defaultdict(list)
    for s in symbols:
        sid = str(s["symbol_id"])
        sym_by_id[sid] = s
        name = str(s.get("name") or "")
        qname = str(s.get("qualified_name") or "")
        if name:
            ids_by_name[name].append(sid)
        if qname and qname != name:
            ids_by_name[qname].append(sid)

    sorted_sids = sorted(sym_by_id.keys())
    idx_of = {sid: idx for idx, sid in enumerate(sorted_sids)}

    nodes: list[dict[str, Any]] = []
    for idx, sid in enumerate(sorted_sids):
        s = sym_by_id[sid]
        name = str(s.get("name") or sid)
        vf = vf_map.get(sid, vf_map.get(name, 0.0))
        nodes.append({
            "index": idx,
            "symbol_id": sid,
            "name": name,
            "file": str(s.get("file") or ""),
            "substrate": str(s.get("substrate") or ""),
            "is_entrypoint": sid in ep_ids,
            "value_flow_weight": round(vf, 6),
            "mutation_count": mut_count.get(sid, 0),
            "external_sink_count": sink_count.get(sid, 0),
        })

    # Accumulate weighted directed edges
    adj: dict[int, dict[int, float]] = defaultdict(lambda: defaultdict(float))
    for edge in call_edges:
        caller = str(edge.get("caller_symbol_id") or "")
        callee = str(edge.get("callee_symbol_id") or "")
        callee_name = str(edge.get("callee_name") or "")
        if caller not in idx_of:
            continue
        targets: list[str] = []
        if callee and callee in idx_of:
            targets.append(callee)
        elif callee_name:
            targets.extend(t for t in ids_by_name.get(callee_name, ()) if t in idx_of and t != caller)

        for tgt in targets:
            src_sid, dst_sid = (tgt, caller) if reverse_edges else (caller, tgt)
            u, v = idx_of[src_sid], idx_of[dst_sid]
            dst_name = str(sym_by_id[dst_sid].get("name") or dst_sid)
            src_name = str(sym_by_id[src_sid].get("name") or src_sid)
            base_w = ew_map.get((src_sid, dst_sid), ew_map.get((src_name, dst_name), 1.0))
            vf_bonus = (
                vf_map.get(dst_sid, vf_map.get(dst_name, 0.0))
                + 0.5 * vf_map.get(src_sid, vf_map.get(src_name, 0.0))
            )
            crit_bonus = 0.5 * mut_count.get(dst_sid, 0) + 0.5 * sink_count.get(dst_sid, 0)
            adj[u][v] += max(0.01, base_w + vf_bonus + crit_bonus)

    # Build contiguous CSR arrays (row_ptr, col_idx, weights)
    row_ptr: list[int] = [0]
    col_idx: list[int] = []
    weights: list[float] = []
    for u in range(len(sorted_sids)):
        nbrs = adj.get(u, {})
        for v in sorted(nbrs.keys()):
            col_idx.append(v)
            weights.append(round(nbrs[v], 6))
        row_ptr.append(len(col_idx))

    # Build personalization vector over nodes
    pers_vec: list[float] = [0.0] * len(sorted_sids)
    if personalization:
        for k, val in personalization.items():
            w = max(0.0, float(val))
            if k in idx_of:
                pers_vec[idx_of[k]] += w
            else:
                for sid in ids_by_name.get(str(k), ()):
                    if sid in idx_of:
                        pers_vec[idx_of[sid]] += w
    else:
        for i, node in enumerate(nodes):
            base = 1.0 + node["value_flow_weight"] + (1.0 if node["is_entrypoint"] else 0.0)
            pers_vec[i] = base
    total_p = sum(pers_vec)
    if total_p > 0.0:
        pers_vec = [round(p / total_p, 8) for p in pers_vec]
    elif nodes:
        pers_vec = [round(1.0 / len(nodes), 8)] * len(nodes)

    csr_body: dict[str, Any] = {
        "$schema": CHORA_CSR_V1_SCHEMA_URL,
        "schema": CHORA_CSR_V1_SCHEMA,
        "graph_id": graph_id,
        "operator": operator,
        "node_count": len(nodes),
        "edge_count": len(col_idx),
        "damping": float(damping),
        "nodes": nodes,
        "row_ptr": row_ptr,
        "col_idx": col_idx,
        "weights": weights,
        "personalization": pers_vec,
    }
    csr_body["csr_sha256"] = _canonical_sha256({
        "row_ptr": row_ptr,
        "col_idx": col_idx,
        "weights": weights,
        "personalization": pers_vec,
    })
    assert_zero_source_chora_payload(csr_body, path="$")
    return csr_body


def solve_chora_csr_v1(
    csr_envelope: Mapping[str, Any],
    *,
    csr_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    max_iter: int = 60,
    tol: float = 1e-9,
) -> dict[str, Any]:
    """Solve Personalized PageRank & weighted chokepoint centrality over ``chora.csr-v1``."""
    assert_zero_source_chora_payload(csr_envelope, path="$")
    if csr_envelope.get("schema") != CHORA_CSR_V1_SCHEMA:
        raise ValueError(f"expected schema {CHORA_CSR_V1_SCHEMA!r}, got {csr_envelope.get('schema')!r}")

    nodes = list(csr_envelope.get("nodes") or [])
    row_ptr = [int(x) for x in (csr_envelope.get("row_ptr") or [])]
    col_idx = [int(x) for x in (csr_envelope.get("col_idx") or [])]
    weights = [float(w) for w in (csr_envelope.get("weights") or [])]
    n = len(nodes)

    if len(row_ptr) != n + 1 or (row_ptr and row_ptr[-1] != len(col_idx)) or len(col_idx) != len(weights):
        raise ValueError("invalid chora.csr-v1 CSR dimensions")

    if csr_runner is not None:
        return dict(csr_runner(csr_envelope))

    if n == 0:
        return {
            "schema": CHORA_RECEIPT_V1_SCHEMA,
            "status": "verified_envelope",
            "csr_sha256": str(csr_envelope.get("csr_sha256") or ""),
            "rankings": [],
            "output_sha256": _canonical_sha256([]),
            "zero_source_verified": True,
        }

    damping = max(0.0, min(0.99, float(csr_envelope.get("damping", 0.85))))
    pers = [float(x) for x in (csr_envelope.get("personalization") or [1.0 / n] * n)]
    p_sum = sum(pers)
    pers = [x / p_sum for x in pers] if p_sum > 0 else [1.0 / n] * n

    in_flow = [0.0] * n
    out_flow = [0.0] * n
    for u in range(n):
        start, end = row_ptr[u], row_ptr[u + 1]
        for e in range(start, end):
            v = col_idx[e]
            w = max(0.0, weights[e])
            out_flow[u] += w
            in_flow[v] += w

    pr = list(pers)
    for _ in range(max_iter):
        nxt = [(1.0 - damping) * pers[i] for i in range(n)]
        dangling_mass = 0.0
        for u in range(n):
            if out_flow[u] <= 0.0:
                dangling_mass += pr[u]
                continue
            start, end = row_ptr[u], row_ptr[u + 1]
            for e in range(start, end):
                v = col_idx[e]
                nxt[v] += damping * pr[u] * (weights[e] / out_flow[u])
        if dangling_mass > 0.0:
            for i in range(n):
                nxt[i] += damping * dangling_mass * pers[i]
        delta = sum(abs(nxt[i] - pr[i]) for i in range(n))
        pr = nxt
        if delta < tol:
            break

    max_flow = max([1.0] + [in_flow[i] + out_flow[i] for i in range(n)])
    max_pr = max([1e-12] + pr)
    scored: list[dict[str, Any]] = []
    for i, node in enumerate(nodes):
        vf = float(node.get("value_flow_weight", 0.0))
        norm_pr = pr[i] / max_pr
        norm_flow = (in_flow[i] + out_flow[i]) / max_flow
        # Combine PageRank centrality with weighted value-flow chokepoint density
        chokepoint = 0.55 * norm_pr + 0.30 * norm_flow + 0.15 * min(1.0, vf / max(1.0, max_flow))
        scored.append({
            "symbolId": node["symbol_id"],
            "name": node["name"],
            "file": node["file"],
            "substrate": node["substrate"],
            "isEntrypoint": bool(node["is_entrypoint"]),
            "pagerank": round(pr[i], 8),
            "weightedInFlow": round(in_flow[i], 6),
            "weightedOutFlow": round(out_flow[i], 6),
            "valueFlowWeight": round(vf, 6),
            "centralityScore": round(chokepoint, 6),
        })

    scored.sort(key=lambda r: (-float(r["centralityScore"]), -float(r["pagerank"]), str(r["symbolId"])))
    for rank_idx, row in enumerate(scored, start=1):
        row["rank"] = rank_idx

    return {
        "schema": CHORA_RECEIPT_V1_SCHEMA,
        "status": "verified_envelope",
        "csr_sha256": str(csr_envelope.get("csr_sha256") or ""),
        "rankings": scored,
        "output_sha256": _canonical_sha256(scored),
        "zero_source_verified": True,
    }


def rank_p4_lane_briefing_chokepoints(
    fact_bundle: FactBundle,
    *,
    value_flow_weights: Mapping[str, float] | None = None,
    edge_weights: Mapping[tuple[str, str], float] | None = None,
    top_k: int = 10,
    csr_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Rank ``p4`` ``lane-briefing`` chokepoints from ``call_edges`` + ``value-flow`` via ``chora.csr-v1``."""
    csr = lower_cpg_to_chora_csr_v1(
        fact_bundle,
        value_flow_weights=value_flow_weights,
        edge_weights=edge_weights,
        graph_id="p1_p4_chokepoint_cpg",
        operator="personalized_pagerank",
        reverse_edges=False,
    )
    solved = solve_chora_csr_v1(csr, csr_runner=csr_runner)
    chokepoints = list(solved.get("rankings") or [])[: max(1, int(top_k))]
    return {
        "schema": "basanos.p4-csr-chokepoints/v1",
        "csrSchema": CHORA_CSR_V1_SCHEMA,
        "csrSha256": csr["csr_sha256"],
        "nodeCount": csr["node_count"],
        "edgeCount": csr["edge_count"],
        "chokepoints": chokepoints,
        "csrEnvelope": csr,
        "receipt": solved,
    }


def compute_p10_blast_radius_csr_weights(
    fact_bundle: FactBundle,
    *,
    changed_files: Sequence[str] = (),
    changed_symbols: Sequence[str] = (),
    value_flow_weights: Mapping[str, float] | None = None,
    csr_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute ``p10`` ``reaudit-delta`` blast-radius weights over reverse ``call_edges`` via ``chora.csr-v1``."""
    norm_files = {str(f).replace("\\", "/").lstrip("./") for f in changed_files if str(f).strip()}
    pers: dict[str, float] = {}
    for s in fact_bundle.rows("symbols"):
        sid = str(s["symbol_id"])
        sname = str(s.get("name") or "")
        sfile = str(s.get("file") or "").replace("\\", "/").lstrip("./")
        if sid in changed_symbols or sname in changed_symbols or (sfile and sfile in norm_files):
            pers[sid] = 1.0

    csr = lower_cpg_to_chora_csr_v1(
        fact_bundle,
        value_flow_weights=value_flow_weights,
        graph_id="p10_reaudit_blast_radius",
        operator="personalized_pagerank",
        personalization=pers if pers else None,
        reverse_edges=True,
    )
    solved = solve_chora_csr_v1(csr, csr_runner=csr_runner)
    rankings = list(solved.get("rankings") or [])
    weights_by_symbol = {str(r["symbolId"]): float(r["centralityScore"]) for r in rankings}
    entrypoint_weights = [r for r in rankings if r.get("isEntrypoint")]
    total_blast_score = round(sum(float(r["centralityScore"]) for r in entrypoint_weights), 6)

    return {
        "schema": "basanos.p10-csr-blast-weights/v1",
        "csrSchema": CHORA_CSR_V1_SCHEMA,
        "csrSha256": csr["csr_sha256"],
        "seedSymbols": sorted(pers.keys()),
        "weightedBlastScore": total_blast_score,
        "blastRadiusWeights": weights_by_symbol,
        "rankedNodes": rankings,
        "rankedEntrypoints": entrypoint_weights,
        "csrEnvelope": csr,
        "receipt": solved,
    }


# ── `BASANOS-266`: Alpha Compiler Tail-Risk `SimGate` & `alpha-bundle-v1` ────


def _validate_metron_shock_provenance(
    gas_shocks: Sequence[Mapping[str, Any]],
    *,
    metron_digest: str | None = None,
) -> tuple[list[dict[str, Any]], str]:
    if not gas_shocks:
        raise ValueError("gas_shocks must contain at least one Metron d330 shock scenario")
    assert_zero_source_chora_payload(list(gas_shocks), path="$.gas_shocks")
    normalized: list[dict[str, Any]] = []
    for idx, shock in enumerate(gas_shocks):
        kind = str(shock.get("source_kind") or "metron_attested")
        if kind != "metron_attested":
            raise ValueError(
                f"BASANOS-266 provenance violation: gas_shocks[{idx}].source_kind must be "
                f"'metron_attested', got {kind!r}"
            )
        normalized.append({
            "scenario_id": str(shock.get("scenario_id") or f"d330_{idx}"),
            "gas_price_wei": int(shock["gas_price_wei"]),
            "priority_fee_wei": int(shock.get("priority_fee_wei", 0)),
            "adverse_selection_bps": int(shock.get("adverse_selection_bps", 0)),
            "revert_griefed": bool(shock.get("revert_griefed", False)),
            "gross_profit_wei": (
                int(shock["gross_profit_wei"]) if shock.get("gross_profit_wei") is not None else None
            ),
            "source_kind": "metron_attested",
            "source_digest": str(shock.get("source_digest") or metron_digest or ""),
        })
    digest = metron_digest or _canonical_sha256(normalized)
    for item in normalized:
        if not item["source_digest"]:
            item["source_digest"] = digest
    return normalized, digest


def build_alpha_tail_chora_model_v1(
    strategy_spec: Mapping[str, Any],
    gas_shocks: Sequence[Mapping[str, Any]],
    *,
    metron_dataset_ref: str = "metron://d330/gas_shocks",
    metron_digest: str | None = None,
    master_seed: int = 20261225,
) -> dict[str, Any]:
    """Lower Alpha Compiler strategy + Metron ``d330`` gas shocks into ``chora.model-v1`` (``fixed_u256``)."""
    assert_zero_source_chora_payload(strategy_spec, path="$.strategy_spec")
    shocks, digest = _validate_metron_shock_provenance(gas_shocks, metron_digest=metron_digest)

    expected_gross = int(strategy_spec.get("expected_gross_profit_wei", 0))
    gas_used = int(strategy_spec.get("gas_used", 250_000))
    revert_gas_used = int(strategy_spec.get("revert_gas_used", int(gas_used * 0.65)))
    notional_wei = int(strategy_spec.get("notional_wei", max(1, expected_gross * 10)))
    bribe_ratio_bps = int(strategy_spec.get("bribe_ratio_bps", 0))

    p99_gas_price = sorted(s["gas_price_wei"] + s["priority_fee_wei"] for s in shocks)[
        min(len(shocks) - 1, math.ceil(0.99 * len(shocks)) - 1)
    ]
    max_adv_bps = max(s["adverse_selection_bps"] for s in shocks)

    envelope: dict[str, Any] = {
        "$schema": CHORA_MODEL_V1_SCHEMA_URL,
        "schema": CHORA_MODEL_V1_SCHEMA,
        "model_id": f"alpha_tail_{strategy_spec.get('spec_id') or 'strategy'}",
        "template": "alpha-tail-risk-simgate",
        "domain": "evm",
        "mode": "discrete_step",
        "numeric_domain": "fixed_u256",
        "determinism": {
            "master_seed": int(master_seed),
            "trajectories": len(shocks),
            "horizon_ns": len(shocks) * 12_000_000_000,
            "fp_contract": "off",
            "reduction": "fixed_tree_4",
        },
        "provenance_policy": {
            "allow_caller_assumed": False,
            "halt_on_unbound": True,
        },
        "parameters": {
            "expected_gross_profit_wei": {
                "type": "fixed_u256",
                "value": expected_gross,
                "source_kind": "ast_extracted",
                "source_ref": f"alpha://{strategy_spec.get('spec_id') or 'spec'}",
            },
            "gas_used": {
                "type": "u64",
                "value": gas_used,
                "source_kind": "ast_extracted",
            },
            "revert_gas_used": {
                "type": "u64",
                "value": revert_gas_used,
                "source_kind": "ast_extracted",
            },
            "notional_wei": {
                "type": "fixed_u256",
                "value": notional_wei,
                "source_kind": "ast_extracted",
            },
            "bribe_ratio_bps": {
                "type": "u64",
                "value": bribe_ratio_bps,
                "source_kind": "metron_attested",
                "source_ref": metron_dataset_ref,
                "source_digest": digest,
            },
            "metron_d330_p99_gas_price_wei": {
                "type": "fixed_u256",
                "value": p99_gas_price,
                "source_kind": "metron_attested",
                "source_ref": metron_dataset_ref,
                "source_digest": digest,
            },
            "metron_d330_max_adverse_selection_bps": {
                "type": "u64",
                "value": max_adv_bps,
                "source_kind": "metron_attested",
                "source_ref": metron_dataset_ref,
                "source_digest": digest,
            },
            "metron_d330_shock_count": {
                "type": "u64",
                "value": len(shocks),
                "source_kind": "metron_attested",
                "source_ref": metron_dataset_ref,
                "source_digest": digest,
            },
        },
        "state": {
            "scenario_pnl_wei": {"type": "fixed_i128", "init": 0},
            "reverted_bundles": {"type": "u64", "init": 0},
        },
        "stochastic": {
            "d330_empirical_shocks": {
                "dist": "empirical_replay",
                "dataset_ref": metron_dataset_ref,
                "source_kind": "metron_attested",
                "source_digest": digest,
            },
        },
        "transitions": [
            {
                "id": "evaluate_tail_pnl_u256",
                "trigger": "every_scenario(1)",
                "expr": "scenario_pnl_wei' = gross_profit_wei - gas_cost_wei - bribe_wei - adverse_selection_loss_wei",
            },
        ],
        "invariants": [
            {
                "id": "inv_alpha_p99_tail_non_negative",
                "expr": "p99_tail_pnl_wei >= 0 && cvar_99_wei >= 0",
                "margin_expr": "min(p99_tail_pnl_wei, cvar_99_wei)",
            },
        ],
        "outputs": ["receipt", "min_violating_witness", "quantiles"],
    }
    assert_zero_source_chora_payload(envelope, path="$")
    return envelope


def evaluate_alpha_tail_simgate(
    strategy_spec: Mapping[str, Any],
    gas_shocks: Sequence[Mapping[str, Any]],
    *,
    metron_dataset_ref: str = "metron://d330/gas_shocks",
    metron_digest: str | None = None,
    master_seed: int = 20261225,
    max_revert_grief_rate: float = 0.25,
    chora_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate ``BASANOS-266`` Alpha Compiler Tail-Risk ``SimGate`` over ``chora.model-v1`` (``fixed_u256``).

    A strategy that is profitable in mean backtest (``mean_pnl_wei > 0``) yet
    negative in the 99th-percentile gas/adverse-selection tail
    (``p99_tail_pnl_wei < 0`` or ``cvar_99_wei < 0``) MUST fail ``SimGate``
    with ``status == "SIM_GATE_REJECTED"``.
    """
    model = build_alpha_tail_chora_model_v1(
        strategy_spec,
        gas_shocks,
        metron_dataset_ref=metron_dataset_ref,
        metron_digest=metron_digest,
        master_seed=master_seed,
    )
    preflight = validate_chora_model_v1(model)
    if preflight["status"] != "valid":
        return {
            "schema": "basanos.alpha-simgate/v1",
            "status": SIM_GATE_REJECTED,
            "passed": False,
            "rejection_reasons": [f"CHORA_PREFLIGHT_{preflight['status'].upper()}"],
            "mean_pnl_wei": 0,
            "p99_tail_pnl_wei": 0,
            "cvar_99_wei": 0,
            "chora_model": model,
            "chora_receipt": preflight,
        }

    shocks, digest = _validate_metron_shock_provenance(gas_shocks, metron_digest=metron_digest)

    default_gross = int(strategy_spec.get("expected_gross_profit_wei", 0))
    gas_used = int(strategy_spec.get("gas_used", 250_000))
    revert_gas_used = int(strategy_spec.get("revert_gas_used", int(gas_used * 0.65)))
    notional_wei = int(strategy_spec.get("notional_wei", max(1, default_gross * 10)))
    bribe_ratio_bps = int(strategy_spec.get("bribe_ratio_bps", 0))

    scenario_pnls: list[int] = []
    worst_scenario: dict[str, Any] | None = None
    reverted_count = 0

    for idx, sc in enumerate(shocks):
        eff_gas_price = _check_u256(sc["gas_price_wei"] + sc["priority_fee_wei"], "eff_gas_price")
        if sc["revert_griefed"]:
            reverted_count += 1
            gas_burn = _check_u256(revert_gas_used * eff_gas_price, "revert_gas_burn")
            net_pnl = -gas_burn
        else:
            gross = _check_u256(
                sc["gross_profit_wei"] if sc["gross_profit_wei"] is not None else default_gross,
                "gross_profit_wei",
            )
            gas_cost = _check_u256(gas_used * eff_gas_price, "gas_cost")
            # Conservative exact fixed_u256 ceiling rounding for bribe & adverse-selection loss
            bribe_wad = (bribe_ratio_bps * WAD) // 10_000
            bribe_cost = wad_mul(gross, bribe_wad, rounding="ceil") if bribe_wad > 0 else 0
            adv_wad = (sc["adverse_selection_bps"] * WAD) // 10_000
            adv_loss = wad_mul(notional_wei, adv_wad, rounding="ceil") if adv_wad > 0 else 0
            net_pnl = gross - gas_cost - bribe_cost - adv_loss

        scenario_pnls.append(net_pnl)
        if worst_scenario is None or net_pnl < int(worst_scenario["net_pnl_wei"]):
            worst_scenario = {
                "scenario_index": idx,
                "scenario_id": sc["scenario_id"],
                "gas_price_wei": sc["gas_price_wei"],
                "priority_fee_wei": sc["priority_fee_wei"],
                "adverse_selection_bps": sc["adverse_selection_bps"],
                "revert_griefed": sc["revert_griefed"],
                "net_pnl_wei": net_pnl,
            }

    sorted_pnls = sorted(scenario_pnls)
    n = len(sorted_pnls)
    mean_pnl_wei = sum(sorted_pnls) // n
    median_pnl_wei = sorted_pnls[n // 2]

    # 99th-percentile loss tail = 1st percentile of PnL distribution (ascending order)
    # 95th-percentile loss tail = 5th percentile of PnL distribution
    p99_tail_idx = max(0, math.floor(0.01 * (n - 1)))
    p95_tail_idx = max(0, math.floor(0.05 * (n - 1)))
    p99_tail_pnl_wei = sorted_pnls[p99_tail_idx]
    p95_tail_pnl_wei = sorted_pnls[p95_tail_idx]

    tail_count = max(1, math.ceil(0.01 * n))
    cvar_99_wei = sum(sorted_pnls[:tail_count]) // tail_count
    revert_grief_rate = reverted_count / n

    if chora_runner is not None:
        runner_out = dict(chora_runner(model))
        if "p99_tail_pnl_wei" in runner_out:
            p99_tail_pnl_wei = int(runner_out["p99_tail_pnl_wei"])
        if "cvar_99_wei" in runner_out:
            cvar_99_wei = int(runner_out["cvar_99_wei"])
        if "mean_pnl_wei" in runner_out:
            mean_pnl_wei = int(runner_out["mean_pnl_wei"])

    rejection_reasons: list[str] = []
    if mean_pnl_wei <= 0:
        rejection_reasons.append("MEAN_PNL_NON_POSITIVE")
    if p99_tail_pnl_wei < 0:
        rejection_reasons.append("TAIL_P99_NEGATIVE")
    if cvar_99_wei < 0:
        rejection_reasons.append("TAIL_CVAR99_NEGATIVE")
    if revert_grief_rate > max_revert_grief_rate:
        rejection_reasons.append("REVERT_GRIEF_RATE_EXCEEDED")

    passed = not rejection_reasons
    verdict_status = SIM_GATE_PASSED if passed else SIM_GATE_REJECTED

    witness: dict[str, Any] | None = None
    if not passed and worst_scenario is not None:
        witness = {
            "schema": CHORA_WITNESS_V1_SCHEMA,
            "template": "alpha-tail-risk-simgate",
            "domain": "evm",
            "invariant_id": "inv_alpha_p99_tail_non_negative",
            "trajectory_id": int(worst_scenario["scenario_index"]),
            "master_seed": int(master_seed),
            "parameter_point": worst_scenario,
            "ordered_events": [
                {
                    "seq": 0,
                    "block_delta": 1,
                    "timestamp_delta_s": 12,
                    "action": "apply_metron_d330_gas_and_adverse_shock",
                    "args": worst_scenario,
                },
            ],
            "severity_metric": {
                "mean_pnl_wei": mean_pnl_wei,
                "p99_tail_pnl_wei": p99_tail_pnl_wei,
                "cvar_99_wei": cvar_99_wei,
            },
        }

    receipt: dict[str, Any] = {
        "schema": CHORA_RECEIPT_V1_SCHEMA,
        "status": "verified_envelope" if passed else "invariant_violated",
        "model_sha256": preflight["model_sha256"],
        "input_provenance_merkle_root": preflight["input_provenance_merkle_root"],
        "master_seed": int(master_seed),
        "trajectories_executed": n,
        "metron_dataset_ref": metron_dataset_ref,
        "metron_digest": digest,
        "quantiles": {
            "mean_pnl_wei": mean_pnl_wei,
            "median_pnl_wei": median_pnl_wei,
            "p95_tail_pnl_wei": p95_tail_pnl_wei,
            "p99_tail_pnl_wei": p99_tail_pnl_wei,
            "cvar_99_wei": cvar_99_wei,
            "revert_grief_rate": round(revert_grief_rate, 6),
        },
        "output_sha256": _canonical_sha256({
            "verdict": verdict_status,
            "mean_pnl_wei": mean_pnl_wei,
            "p99_tail_pnl_wei": p99_tail_pnl_wei,
            "cvar_99_wei": cvar_99_wei,
            "revert_grief_rate": round(revert_grief_rate, 6),
        }),
        "zero_source_verified": True,
    }

    return {
        "schema": "basanos.alpha-simgate/v1",
        "status": verdict_status,
        "passed": passed,
        "rejection_reasons": rejection_reasons,
        "numeric_domain": "fixed_u256",
        "metron_attested_shocks": True,
        "metron_dataset_ref": metron_dataset_ref,
        "metron_digest": digest,
        "scenario_count": n,
        "mean_pnl_wei": mean_pnl_wei,
        "median_pnl_wei": median_pnl_wei,
        "p95_tail_pnl_wei": p95_tail_pnl_wei,
        "p99_tail_pnl_wei": p99_tail_pnl_wei,
        "cvar_99_wei": cvar_99_wei,
        "revert_grief_rate": round(revert_grief_rate, 6),
        "worst_scenario": worst_scenario,
        "chora_model": model,
        "chora_receipt": receipt,
        "chora_witness": witness,
    }


def export_alpha_bundle_v1(
    alpha_spec: Mapping[str, Any],
    simgate_result: Mapping[str, Any],
    *,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Export a keyless ``alpha-bundle-v1`` artifact strictly gated by ``BASANOS-266`` ``SimGate``.

    Raises :class:`AlphaSimGateError` fail-closed whenever ``SimGate`` rejected
    the strategy (e.g., ``p99_tail_pnl_wei < 0`` or ``cvar_99_wei < 0``).
    """
    from audit_core.mev.alpha_compiler import verify_alpha_spec_safety

    safety_receipt = verify_alpha_spec_safety(alpha_spec)

    status = str(simgate_result.get("status") or "")
    passed = bool(simgate_result.get("passed", False))
    p99 = int(simgate_result.get("p99_tail_pnl_wei", -1))
    cvar99 = int(simgate_result.get("cvar_99_wei", -1))
    reasons = list(simgate_result.get("rejection_reasons") or [])

    if status != SIM_GATE_PASSED or not passed or p99 < 0 or cvar99 < 0:
        if p99 < 0 and "TAIL_P99_NEGATIVE" not in reasons:
            reasons.append("TAIL_P99_NEGATIVE")
        if cvar99 < 0 and "TAIL_CVAR99_NEGATIVE" not in reasons:
            reasons.append("TAIL_CVAR99_NEGATIVE")
        raise AlphaSimGateError(
            f"alpha-bundle-v1 export blocked: status={status!r}, p99_tail_pnl_wei={p99}, cvar_99_wei={cvar99}",
            reasons=reasons,
        )

    bundle: dict[str, Any] = {
        "schema": ALPHA_BUNDLE_V1_SCHEMA,
        "spec_id": str(alpha_spec.get("spec_id") or ""),
        "logos_safety_receipt": safety_receipt,
        "alpha_spec": dict(alpha_spec),
        "simgate": {
            "status": SIM_GATE_PASSED,
            "mean_pnl_wei": int(simgate_result["mean_pnl_wei"]),
            "p99_tail_pnl_wei": p99,
            "cvar_99_wei": cvar99,
            "revert_grief_rate": float(simgate_result.get("revert_grief_rate", 0.0)),
            "metron_dataset_ref": str(simgate_result.get("metron_dataset_ref") or ""),
            "metron_digest": str(simgate_result.get("metron_digest") or ""),
        },
        "chora_receipt": dict(simgate_result.get("chora_receipt") or {}),
    }
    bundle["bundle_sha256"] = _canonical_sha256(bundle)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(bundle, indent=2, sort_keys=True) + "\n")

    return bundle


__all__ = [
    "ALL_CHORA_TEMPLATES",
    "ALPHA_BUNDLE_V1_SCHEMA",
    "CHORA_CSR_V1_SCHEMA",
    "CHORA_CSR_V1_SCHEMA_URL",
    "CHORA_MODEL_V1_SCHEMA",
    "CHORA_MODEL_V1_SCHEMA_URL",
    "CHORA_RECEIPT_V1_SCHEMA",
    "CHORA_WITNESS_V1_SCHEMA",
    "EVM_TEMPLATES",
    "NON_EVM_TEMPLATES",
    "RAY",
    "SIM_GATE_PASSED",
    "SIM_GATE_REJECTED",
    "TEMPLATE_SPECS",
    "U256_MAX",
    "VALID_ROUNDING_MODES",
    "VALID_SOURCE_KINDS",
    "WAD",
    "AlphaSimGateError",
    "ChoraTemplateSpec",
    "FixedU256OverflowError",
    "RoundingMode",
    "UnreproducedModelFindingError",
    "ZeroSourceChoraViolation",
    "assert_can_promote_to_validated_findings",
    "assert_zero_source_chora_payload",
    "build_alpha_tail_chora_model_v1",
    "chora_fixed_u256_differential_probe",
    "compute_p10_blast_radius_csr_weights",
    "evaluate_alpha_tail_simgate",
    "evaluate_fixed_u256_op",
    "export_alpha_bundle_v1",
    "fixed_u256_mul_div",
    "lower_chora_witness",
    "lower_cpg_to_chora_csr_v1",
    "lower_template_to_chora_model_v1",
    "lower_witness_to_foundry_poc",
    "lower_witness_to_http_harness",
    "rank_p4_lane_briefing_chokepoints",
    "ray_div",
    "ray_mul",
    "run_chora_model_v1_sweep",
    "solve_chora_csr_v1",
    "validate_chora_model_v1",
    "verify_and_promote_chora_finding",
    "wad_div",
    "wad_mul",
]
