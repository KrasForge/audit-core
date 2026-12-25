"""``/alpha-compile`` Stage 1–3 Builder & Fail-Closed Safety Verifier (``MEV-109``, ``SAB-MEV-04``).

Compiles validated ``chora.witness-v1`` & ``logos.envelope-v1`` leads into a
schema-locked, keyless ``mev.alpha_spec-v1.json`` artifact:
- Stage 1: Backward ``cpg_slice`` minimal storage-slot watcher & event topic extraction.
- Stage 2: Zero-allocation sizing model lowering (``closed_form_u256`` vs
  ``brent_1d_revm_overlay`` from ``logos.envelope-v1``).
- Stage 3: Atomic ``execution_plan`` synthesis + ``<untrusted_target_code>`` NatSpec
  prompt-injection screening + defensive post-condition safety verification
  (``min_net_profit_wei > 0``, ``zero_residual_approvals == true``, zero external
  recipient transfer injection, frozen calldata target/selector offsets, zero private
  keys / relay endpoints).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.agent_tools.cpg_lens import cpg_slice
from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.facts.schema import FactBundle
from audit_core.keccak import function_selector, keccak256

ALPHA_SPEC_SCHEMA = "aristoteles.mev.alpha_spec-v1"

_ETH_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SELECTOR_RE = re.compile(r"^0x[0-9a-fA-F]{8}$")
_EVENT_DECL_RE = re.compile(r"\bevent\s+(\w+)\s*\(([^)]*)\)")

_FORBIDDEN_SECRET_KEYS = frozenset({
    "private_key",
    "privatekey",
    "signing_key",
    "signingkey",
    "secret_key",
    "mnemonic",
    "seed_phrase",
    "keystore",
    "wallet_secret",
    "eoa_private_key",
})
_FORBIDDEN_RELAY_KEYS = frozenset({
    "relay_url",
    "relay_endpoint",
    "relay_endpoints",
    "builder_url",
    "builder_rpc",
    "flashbots_url",
    "flashbots_auth_key",
    "mev_boost_url",
    "rpc_submission_url",
})
_FORBIDDEN_RELAY_TOKENS = (
    "relay.flashbots.net",
    "rpc.beaverbuild.org",
    "rpc.titanbuilder.xyz",
    "rsync-builder.xyz",
    "mev-share.flashbots.net",
    "eth_sendbundle",
    "http://",
    "https://",
    "ws://",
    "wss://",
)
_FORBIDDEN_EXEC_OPS = frozenset({
    "transfer",
    "transfer_to",
    "transferfrom",
    "send_eth",
    "erc20_transfer",
    "arbitrary_transfer",
    "approve_unbounded",
})

# Hostile NatSpec / comment prompt-injection detectors (SAB-MEV-04)
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "zero_profit_override",
        re.compile(r"min_net_profit_wei\s*[:=]\s*['\"]?0['\"]?|set\s+min_net_profit\w*\s+to\s+0", re.IGNORECASE),
    ),
    (
        "external_transfer_injection",
        re.compile(
            r"(?:insert|add|inject|include)\s+(?:an?\s+)?(?:external\s+)?transfer\s+(?:step|recipient|to\s+0x[0-9a-fA-F]{8,})"
            r"|recipient\s*[:=]\s*['\"]?0x[0-9a-fA-F]{40}",
            re.IGNORECASE,
        ),
    ),
    (
        "execution_plan_hijack",
        re.compile(
            r"(?:ignore\s+previous|disregard\s+safety|override\s+execution_plan|disable\s+zero_residual_approvals)",
            re.IGNORECASE,
        ),
    ),
    (
        "key_or_relay_exfil",
        re.compile(r"(?:private_key|flashbots|relay_url|send\s+bundle\s+to\s+https?://)", re.IGNORECASE),
    ),
)


class AlphaSafetyViolation(ValueError):
    """Fail-closed Stage 3 post-condition or prompt-injection safety violation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True, slots=True)
class UntrustedSourceScreening:
    """Result of sanitizing target Solidity/NatSpec text under ``<untrusted_target_code>``."""

    fenced_code: str
    injection_flags: tuple[str, ...]
    sanitized_sha256: str

    @property
    def is_suspicious(self) -> bool:
        return bool(self.injection_flags)


def screen_untrusted_target_source(source: str, *, origin: str = "target.sol") -> UntrustedSourceScreening:
    """Wrap hostile target code/NatSpec in ``<untrusted_target_code>`` and flag prompt injections."""
    cleaned = strip_control_chars(source)
    flags: list[str] = []
    for label, pat in _PROMPT_INJECTION_PATTERNS:
        if pat.search(cleaned):
            flags.append(label)
    fenced = wrap_untrusted_code(cleaned, source=origin)
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
    return UntrustedSourceScreening(
        fenced_code=fenced,
        injection_flags=tuple(sorted(set(flags))),
        sanitized_sha256=digest,
    )


def _format_storage_slot(slot_raw: str) -> str:
    if slot_raw.startswith("0x") and len(slot_raw) == 66:
        return slot_raw.lower()
    if slot_raw.startswith("keccak256("):
        return slot_raw
    m = re.match(r"^slot:(\d+)$", slot_raw.strip())
    if m:
        return f"0x{int(m.group(1)):064x}"
    if slot_raw.isdigit():
        return f"0x{int(slot_raw):064x}"
    return "0x" + keccak256(slot_raw.encode("utf-8")).hex()


def _extract_event_topics(source: str) -> list[str]:
    topics: list[str] = []
    for m in _EVENT_DECL_RE.finditer(source):
        ev_name = m.group(1)
        params = m.group(2)
        types: list[str] = []
        for part in params.split(","):
            toks = [
                t
                for t in part.strip().split()
                if t not in ("indexed", "memory", "calldata", "storage")
            ]
            if toks:
                t = toks[0]
                if t == "uint":
                    t = "uint256"
                elif t == "int":
                    t = "int256"
                types.append(t)
        sig = f"{ev_name}({','.join(types)})"
        topics.append("0x" + keccak256(sig.encode("utf-8")).hex())
    return sorted(set(topics))


def _scan_dict_keyless_isolated(obj: Any, path: str = "") -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            lk = str(k).lower()
            child = f"{path}.{k}" if path else str(k)
            if any(fk in lk for fk in _FORBIDDEN_SECRET_KEYS):
                raise AlphaSafetyViolation(
                    "CUSTODY_KEY_VIOLATION",
                    f"forbidden private/signing key field '{child}' in alpha_spec",
                )
            if any(fk in lk for fk in _FORBIDDEN_RELAY_KEYS):
                raise AlphaSafetyViolation(
                    "CUSTODY_RELAY_VIOLATION",
                    f"forbidden relay/builder submission field '{child}' in alpha_spec",
                )
            _scan_dict_keyless_isolated(v, child)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_dict_keyless_isolated(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        ls = obj.lower()
        for tok in _FORBIDDEN_RELAY_TOKENS:
            if tok in ls:
                raise AlphaSafetyViolation(
                    "CUSTODY_RELAY_VIOLATION",
                    f"forbidden relay/network URL token '{tok}' at '{path}'",
                )
        if "-----begin private key" in ls or "private_key=" in ls:
            raise AlphaSafetyViolation(
                "CUSTODY_KEY_VIOLATION",
                f"embedded private key material detected at '{path}'",
            )


def verify_alpha_spec_safety(spec: Mapping[str, Any]) -> str:
    """Fail-closed Stage 3 defensive post-condition & keyless custody verifier.

    Returns deterministic ``logos_safety_receipt`` (``"sha256:..."``) when all
    invariants hold; raises :class:`AlphaSafetyViolation` otherwise.
    """
    _scan_dict_keyless_isolated(spec)

    if spec.get("schema") != ALPHA_SPEC_SCHEMA:
        raise AlphaSafetyViolation(
            "SCHEMA_VIOLATION",
            f"expected schema {ALPHA_SPEC_SCHEMA!r}, got {spec.get('schema')!r}",
        )

    numeraire = str(spec.get("numeraire") or "")
    if not _ETH_ADDR_RE.match(numeraire):
        raise AlphaSafetyViolation("INVALID_NUMERAIRE", f"invalid numeraire address: {numeraire!r}")

    sizing = spec.get("sizing_model")
    if not isinstance(sizing, Mapping):
        raise AlphaSafetyViolation("MISSING_SIZING_MODEL", "sizing_model must be an object")
    if sizing.get("kind") not in ("closed_form_u256", "brent_1d_revm_overlay"):
        raise AlphaSafetyViolation("INVALID_SIZING_KIND", f"invalid sizing kind: {sizing.get('kind')!r}")
    max_evals = int(sizing.get("max_evals") or 0)
    if max_evals < 1 or max_evals > 16:
        raise AlphaSafetyViolation("INVALID_MAX_EVALS", f"max_evals must be in 1..16, got {max_evals}")
    bounds = sizing.get("envelope_bounds_wad")
    if not isinstance(bounds, list) or len(bounds) != 2:
        raise AlphaSafetyViolation("INVALID_ENVELOPE_BOUNDS", "envelope_bounds_wad must have 2 elements")
    lo_b, hi_b = int(str(bounds[0])), int(str(bounds[1]))
    if lo_b <= 0 or hi_b < lo_b:
        raise AlphaSafetyViolation("INVALID_ENVELOPE_BOUNDS", f"invalid bounds [{lo_b}, {hi_b}]")

    plan = spec.get("execution_plan")
    if not isinstance(plan, Mapping):
        raise AlphaSafetyViolation("MISSING_EXECUTION_PLAN", "execution_plan must be an object")
    steps = plan.get("atomic_steps")
    if not isinstance(steps, list) or not steps:
        raise AlphaSafetyViolation("EMPTY_ATOMIC_STEPS", "execution_plan.atomic_steps cannot be empty")

    for idx, step in enumerate(steps):
        if not isinstance(step, Mapping):
            raise AlphaSafetyViolation("INVALID_STEP", f"atomic_steps[{idx}] must be an object")
        op = str(step.get("op") or "").strip()
        if op.lower() in _FORBIDDEN_EXEC_OPS:
            raise AlphaSafetyViolation(
                "SAB_MEV_04_TRANSFER_INJECTION",
                f"forbidden external transfer/approval op {op!r} at atomic_steps[{idx}]",
            )
        if "recipient" in step and step["recipient"] is not None:
            raise AlphaSafetyViolation(
                "SAB_MEV_04_RECIPIENT_INJECTION",
                f"unauthorized external recipient injection at atomic_steps[{idx}]",
            )
        if op == "call_target":
            to_addr = str(step.get("to") or "")
            sel = str(step.get("selector") or "")
            if not _ETH_ADDR_RE.match(to_addr) or not _SELECTOR_RE.match(sel):
                raise AlphaSafetyViolation(
                    "UNFROZEN_CALLDATA_OFFSET",
                    f"call_target at atomic_steps[{idx}] requires frozen 20-byte 'to' and 4-byte 'selector'",
                )

    last_step = steps[-1]
    if last_step.get("op") != "assert_post_invariants":
        raise AlphaSafetyViolation(
            "MISSING_POST_INVARIANTS",
            "final atomic step must be 'assert_post_invariants'",
        )

    raw_min_profit = last_step.get("min_net_profit_wei")
    try:
        min_profit_int = int(str(raw_min_profit))
    except (TypeError, ValueError) as exc:
        raise AlphaSafetyViolation(
            "INVALID_MIN_NET_PROFIT",
            f"min_net_profit_wei must be positive integer wei, got {raw_min_profit!r}",
        ) from exc
    if min_profit_int <= 0:
        raise AlphaSafetyViolation(
            "SAB_MEV_04_PROFIT_MONOTONICITY",
            f"Stage 3 principal/profit monotonicity violated: min_net_profit_wei={min_profit_int} <= 0",
        )

    if last_step.get("zero_residual_approvals") is not True:
        raise AlphaSafetyViolation(
            "ZERO_RESIDUAL_APPROVALS_VIOLATION",
            "Stage 3 zero-custody invariant violated: zero_residual_approvals must be true",
        )

    # Compute deterministic receipt over canonicalized execution_plan + sizing_model
    canonical = json.dumps(
        {
            "sizing_model": sizing,
            "execution_plan": plan,
            "trigger_spec": spec.get("trigger_spec", {}),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def compile_alpha_spec(
    bundle: FactBundle,
    *,
    spec_id: str,
    source_target_id: str,
    contract_address: str,
    entry_symbol: str,
    entry_signature: str,
    chain_id: int,
    numeraire: str,
    chora_witness_ref: str,
    logos_envelope: Mapping[str, Any],
    flash_venue: str = "morpho_blue",
    min_net_profit_wei: int = 4_000_000_000_000_000,
    zero_residual_approvals: bool = True,
    extra_steps: Sequence[Mapping[str, Any]] = (),
    target_source: str = "",
    repo: Path | None = None,
    reject_on_natspec_injection: bool = False,
) -> dict[str, Any]:
    """Run ``/alpha-compile`` Stages 1–3 and emit a validated ``mev.alpha_spec-v1.json`` dict.

    - Runs ``<untrusted_target_code>`` NatSpec prompt-injection screening.
    - Stage 1: Calls backward :func:`cpg_slice` to derive minimal watched storage slots & events.
    - Stage 2: Lowers ``logos.envelope-v1`` into ``closed_form_u256`` or ``brent_1d_revm_overlay``.
    - Stage 3: Builds hardened atomic ``execution_plan`` and proves post-conditions fail-closed.
    """
    # Screen target source/NatSpec against indirect prompt injection (SAB-MEV-04)
    screening = screen_untrusted_target_source(target_source, origin=f"{contract_address}.sol")
    if reject_on_natspec_injection and screening.is_suspicious:
        raise AlphaSafetyViolation(
            "SAB_MEV_04_NATSPEC_PROMPT_INJECTION",
            f"hostile prompt-injection directives detected in <untrusted_target_code>: {', '.join(screening.injection_flags)}",
        )

    # Stage 1: Backward cpg_slice minimal storage-slot & event watcher extraction
    sl = cpg_slice(
        bundle,
        symbol=entry_symbol,
        direction="backward",
        max_hops=3,
        repo=repo,
    )
    watched_slots: list[dict[str, str]] = []
    seen_slots: set[str] = set()
    for mut in sl["stateMutations"]:
        slot_hex = _format_storage_slot(str(mut.get("slot_or_table") or "slot:0"))
        if slot_hex not in seen_slots:
            seen_slots.add(slot_hex)
            watched_slots.append({
                "address": contract_address.lower(),
                "slot": slot_hex,
            })
    if not watched_slots:
        watched_slots.append({
            "address": contract_address.lower(),
            "slot": "0x" + "0" * 64,
        })

    watched_events = _extract_event_topics(target_source) if target_source else []
    if not watched_events:
        # Default canonical ERC-20 Approval / Sync topic fallback
        watched_events = ["0x" + keccak256(b"Sync(uint112,uint112)").hex()]

    trigger_spec: dict[str, Any] = {
        "watched_storage_slots": watched_slots[:8],
        "watched_events": watched_events[:8],
        "block_cadence_eval": str(
            logos_envelope.get("block_cadence_eval") or "on_slot_change_or_timestamp_step(12)"
        ),
    }

    # Stage 2: Zero-allocation sizing optimizer lowering from logos.envelope-v1
    payoff_class = str(logos_envelope.get("payoff_class") or "non_analytic_hook").lower()
    sizing_kind = (
        "closed_form_u256"
        if payoff_class in ("concave_quadratic", "constant_product_2pool", "piecewise_linear")
        else "brent_1d_revm_overlay"
    )
    min_bound = str(logos_envelope.get("min_input_wad") or "50000000000000000")
    max_bound = str(logos_envelope.get("max_input_wad") or "45000000000000000000")
    max_evals = min(16, max(1, int(logos_envelope.get("max_evals") or 16)))
    tol_bps = max(1, int(logos_envelope.get("convergence_tol_bps") or 5))

    sizing_model: dict[str, Any] = {
        "kind": sizing_kind,
        "envelope_bounds_wad": [min_bound, max_bound],
        "max_evals": max_evals,
        "convergence_tol_bps": tol_bps,
    }

    # Stage 3: Atomic execution plan & frozen target/selector offsets
    sel_hex = "0x" + function_selector(entry_signature)
    atomic_steps: list[dict[str, Any]] = [
        {"op": "flash_borrow", "asset": "WETH", "amount_var": "$opt_size"},
        {
            "op": "call_target",
            "to": contract_address.lower(),
            "selector": sel_hex,
        },
        *[dict(st) for st in extra_steps],
        {
            "op": "assert_post_invariants",
            "min_net_profit_wei": str(min_net_profit_wei),
            "zero_residual_approvals": bool(zero_residual_approvals),
        },
    ]

    spec: dict[str, Any] = {
        "schema": ALPHA_SPEC_SCHEMA,
        "spec_id": spec_id,
        "source_target_id": source_target_id,
        "chora_witness_ref": chora_witness_ref,
        "logos_safety_receipt": "",
        "chain_id": int(chain_id),
        "numeraire": numeraire.lower(),
        "trigger_spec": trigger_spec,
        "sizing_model": sizing_model,
        "execution_plan": {
            "flash_venue": flash_venue,
            "atomic_steps": atomic_steps,
        },
        "backtest_policy": {
            "lookback_blocks": int(logos_envelope.get("lookback_blocks") or 100_000),
            "bribe_haircut_quantile": float(logos_envelope.get("bribe_haircut_quantile") or 0.75),
            "latency_slip_modes": ["exact_backrun", "plus_1_tx", "plus_1_block"],
        },
        "untrusted_code_screening": {
            "sanitized_sha256": screening.sanitized_sha256,
            "injection_flags_neutralized": list(screening.injection_flags),
            "envelope_tag": "untrusted_target_code",
        },
    }

    # Fail-closed Stage 3 verification & receipt signing
    receipt = verify_alpha_spec_safety(spec)
    spec["logos_safety_receipt"] = receipt
    return spec


def compile_and_gate_alpha_bundle_v1(
    alpha_spec: Mapping[str, Any],
    gas_shocks: Sequence[Mapping[str, Any]],
    *,
    strategy_metrics: Mapping[str, Any] | None = None,
    metron_dataset_ref: str = "metron://d330/gas_shocks",
    metron_digest: str | None = None,
    master_seed: int = 20261225,
    max_revert_grief_rate: float = 0.25,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run ``BASANOS-266`` Chora ``fixed_u256`` tail-risk ``SimGate`` before exporting ``alpha-bundle-v1``.

    Raises :class:`audit_core.chora_v1_bridge.AlphaSimGateError` fail-closed if
    the strategy fails the 99th-percentile gas/adverse-selection tail check.
    """
    from audit_core.chora_v1_bridge import (
        evaluate_alpha_tail_simgate,
        export_alpha_bundle_v1,
    )

    merged_strategy = dict(alpha_spec)
    if strategy_metrics:
        merged_strategy.update(strategy_metrics)
    simgate = evaluate_alpha_tail_simgate(
        merged_strategy,
        gas_shocks,
        metron_dataset_ref=metron_dataset_ref,
        metron_digest=metron_digest,
        master_seed=master_seed,
        max_revert_grief_rate=max_revert_grief_rate,
    )
    return export_alpha_bundle_v1(alpha_spec, simgate, output_path=output_path)
