"""End-to-End 5-Stage Domain I v3.0 Funnel (``/target-select``, ``/econ-assay``,
``/alpha-compile``, ``/mev-sim``) and Isolated Rust Runner Bridge.

Emits schema-locked ``targets.ranked-v1.json`` and ``mev.alpha_spec-v1.json``,
enforces ``engagement_airgap`` exclusion (``SAB-MEV-01``), invokes the compiled
keyless ``aristoteles-mev-runner`` binary for historical backtesting, and records
strictly ADR-0014 zero-content ``aristoteles.mev.*`` telemetry spans (timings,
gate counts, and status codes only — zero contract addresses or alpha params).
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core.facts.evm_extractor import extract_evm_facts
from audit_core.mev.alpha_compiler import compile_alpha_spec
from audit_core.mev.archetypes import evaluate_longtail_archetypes
from audit_core.mev.fork_corpus import score_fork_delta

TARGETS_RANKED_SCHEMA = "aristoteles.mev.targets.ranked-v1"
CUSTODY_BLOCKED_AUDIT_SCOPE = "CUSTODY_BLOCKED_AUDIT_SCOPE"

DEFAULT_WEIGHTS: dict[str, float] = {
    "asymmetry": 0.30,
    "liquidity": 0.25,
    "competition_scarcity": 0.25,
    "frequency": 0.12,
    "provenance": 0.08,
}

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_DEFAULT_RUNNER_CANDIDATES: tuple[Path, ...] = (
    _REPO_ROOT / "rust" / "aristoteles-mev-runner" / "target" / "release" / "aristoteles-mev-runner",
    _REPO_ROOT / "rust" / "aristoteles-mev-runner" / "target" / "debug" / "aristoteles-mev-runner",
)


# ── ADR-0014 Zero-Content OTLP Telemetry Span ───────────────────────────────


@dataclass(frozen=True, slots=True)
class ZeroContentMevSpan:
    """ADR-0014 zero-content telemetry record (omits contract addresses & alpha params)."""

    span_name: str
    stage: str
    status: str
    duration_ms: float
    candidate_count: int
    dropped_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "span_name": self.span_name,
            "stage": self.stage,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
            "candidate_count": self.candidate_count,
            "dropped_count": self.dropped_count,
        }


# ── Air-Gap Bloom Registry (Python Parity with Rust G0 Collector) ───────────


class AirgapBloomFilter:
    """SHA-256 ``engagement_airgap.bloom`` exclusion registry (``SAB-MEV-01``)."""

    def __init__(self, entries: Sequence[str] = ()) -> None:
        self._hashes: set[str] = set()
        for item in entries:
            self.add(item)

    @staticmethod
    def _normalize(raw: str) -> str:
        return raw.strip().lower()

    @classmethod
    def sha256_identifier(cls, raw: str) -> str:
        return hashlib.sha256(cls._normalize(raw).encode("utf-8")).hexdigest()

    def add(self, item: str) -> None:
        norm = self._normalize(item)
        if not norm:
            return
        stripped = norm.removeprefix("sha256:")
        if len(stripped) == 64 and all(c in "0123456789abcdef" for c in stripped):
            self._hashes.add(stripped)
        else:
            self._hashes.add(self.sha256_identifier(norm))

    def contains(self, raw: str) -> bool:
        norm = self._normalize(raw)
        if not norm:
            return False
        if self.sha256_identifier(norm) in self._hashes:
            return True
        stripped = norm.removeprefix("sha256:")
        return stripped in self._hashes

    @property
    def registry_sha256(self) -> str:
        if not self._hashes:
            return hashlib.sha256(b"").hexdigest()
        payload = "\n".join(sorted(self._hashes)) + "\n"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @classmethod
    def from_file(cls, path: Path) -> AirgapBloomFilter:
        raw = Path(path).read_text(encoding="utf-8").strip()
        if not raw:
            return cls()
        if raw.startswith("{"):
            data = json.loads(raw)
            items = list(data.get("sha256_entries") or []) + list(data.get("identifiers") or [])
            return cls(items)
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        return cls(lines)


def compute_competition_density(
    *,
    trailing_14d_unique_searchers: int,
    top_of_block_bundle_concentration: float,
    median_bribe_ratio: float,
) -> float:
    """Parity computation of trailing-14d Competition Density ``C_comp in [0, 1]`` (``MEV-102``)."""
    searcher_norm = (
        0.0
        if trailing_14d_unique_searchers <= 0
        else min(1.0, math.log1p(trailing_14d_unique_searchers) / math.log1p(16.0))
    )
    tob = max(0.0, min(1.0, float(top_of_block_bundle_concentration)))
    bribe = max(0.0, min(1.0, float(median_bribe_ratio)))
    c = 0.55 * bribe + 0.25 * searcher_norm + 0.20 * tob
    if bribe >= 0.90:
        floor = 0.85 + 0.15 * ((bribe - 0.90) / 0.10)
        c = max(c, floor)
    return max(0.0, min(1.0, c))


def compute_target_priority_score(
    *,
    airgap_clear: bool,
    solvency_ok: bool,
    asymmetry_a: float,
    liquidity_depth_l: float,
    competition_density_c: float,
    frequency_f: float,
    provenance_p: float,
    weights: Mapping[str, float] | None = None,
) -> float:
    """Compute Gate G4 composite Target Priority Score ``S_target in [0, 100]`` (§2 Gate G4)."""
    if not airgap_clear or not solvency_ok:
        return 0.0
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update(weights)
    raw = (
        w["asymmetry"] * max(0.0, min(1.0, asymmetry_a))
        + w["liquidity"] * max(0.0, min(1.0, liquidity_depth_l))
        + w["competition_scarcity"] * (1.0 - max(0.0, min(1.0, competition_density_c)))
        + w["frequency"] * max(0.0, min(1.0, frequency_f))
        + w["provenance"] * max(0.0, min(1.0, provenance_p))
    )
    return round(100.0 * max(0.0, min(1.0, raw)), 2)


@dataclass(slots=True)
class TargetCandidateSpec:
    """Input descriptor for a candidate contract entering the 5-stage ``/target-select`` funnel."""

    target_id: str
    contract_address: str
    entry_selector: str
    entry_signature: str
    entry_symbol: str
    source_code: str
    reference_source: str | None = None
    bytecode_hash: str = ""
    repo_remote: str = ""
    deployer_address: str = ""
    verified_source: bool = True
    accessible_liquidity_usd: float = 250_000.0
    optimal_trade_size_usd: float = 40_000.0
    flash_source: str = "morpho_blue_singleton"
    hops_to_numeraire: int = 2
    roundtrip_numeraire: str = "0x4200000000000000000000000000000000000006"
    g1_max_gas_observed: int = 380_000
    g1_net_non_amm_tax_bps: int = 0
    g1_sell_reverted: bool = False
    g1_opaque_destructive_proxy: bool = False
    trailing_14d_unique_searchers: int = 1
    top_of_block_bundle_concentration: float = 0.10
    median_bribe_ratio: float = 0.18
    trigger_frequency_score: float = 0.70
    oracle_lag_feeds: tuple[str, ...] = ()
    token_quirks: tuple[tuple[str, str, str, bool], ...] = ()
    csr_cycles: tuple[dict[str, Any], ...] = ()
    extra_sources: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class FunnelRunResult:
    """Result of executing the 5-stage ``/target-select`` funnel."""

    ranked_manifest: dict[str, Any]
    dropped: tuple[dict[str, Any], ...]
    telemetry_spans: tuple[ZeroContentMevSpan, ...]


def run_target_select_funnel(
    candidates: Sequence[TargetCandidateSpec],
    *,
    chain_id: int = 8453,
    snapshot_block: int = 28_419_200,
    airgap_bloom: AirgapBloomFilter | None = None,
    min_liquidity_usd: float = 25_000.0,
    max_liquidity_usd: float = 15_000_000.0,
    max_roundtrip_tax_bps: int = 350,
    max_probe_gas: int = 1_200_000,
    weights: Mapping[str, float] | None = None,
) -> FunnelRunResult:
    """Execute the 5-stage ``/target-select`` funnel (G0 -> G1 -> G2 -> G3 -> G4)."""
    bloom = airgap_bloom or AirgapBloomFilter()
    dropped: list[dict[str, Any]] = []
    spans: list[ZeroContentMevSpan] = []

    # ── Gate G0: Custody Airgap, Liquidity Band & Competition Density ───────
    t0 = time.perf_counter()
    g0_survivors: list[tuple[TargetCandidateSpec, float]] = []
    g0_dropped = 0
    for c in candidates:
        identifiers = [c.contract_address, c.bytecode_hash, c.repo_remote, c.deployer_address]
        if any(ident and bloom.contains(ident) for ident in identifiers):
            g0_dropped += 1
            dropped.append({
                "target_id": c.target_id,
                "gate": "G0",
                "reason_code": CUSTODY_BLOCKED_AUDIT_SCOPE,
            })
            continue
        if c.accessible_liquidity_usd < min_liquidity_usd or c.accessible_liquidity_usd > max_liquidity_usd:
            g0_dropped += 1
            dropped.append({
                "target_id": c.target_id,
                "gate": "G0",
                "reason_code": "LIQUIDITY_OUT_OF_BAND",
            })
            continue
        c_comp = compute_competition_density(
            trailing_14d_unique_searchers=c.trailing_14d_unique_searchers,
            top_of_block_bundle_concentration=c.top_of_block_bundle_concentration,
            median_bribe_ratio=c.median_bribe_ratio,
        )
        g0_survivors.append((c, c_comp))
    spans.append(
        ZeroContentMevSpan(
            span_name="aristoteles.mev.g0_collector",
            stage="G0",
            status="ok",
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            candidate_count=len(g0_survivors),
            dropped_count=g0_dropped,
        )
    )

    # ── Gate G1: Anti-Honeypot & Gas-Grief Sieve ────────────────────────────
    t1 = time.perf_counter()
    g1_survivors: list[tuple[TargetCandidateSpec, float]] = []
    g1_dropped = 0
    for c, c_comp in g0_survivors:
        honeypot_flags: list[str] = []
        if c.g1_sell_reverted:
            honeypot_flags.append("SELL_REVERTED")
        if c.g1_net_non_amm_tax_bps > max_roundtrip_tax_bps:
            honeypot_flags.append("EXCESSIVE_ROUNDTRIP_TAX")
        if c.g1_max_gas_observed > max_probe_gas:
            honeypot_flags.append("GAS_GRIEF_EXCEEDED")
        if not c.verified_source and c.g1_opaque_destructive_proxy:
            honeypot_flags.append("OPAQUE_DESTRUCTIVE_PROXY")
        if honeypot_flags:
            g1_dropped += 1
            dropped.append({
                "target_id": c.target_id,
                "gate": "G1",
                "reason_code": "HONEYPOT_OR_GAS_GRIEF",
                "flags": honeypot_flags,
            })
            continue
        g1_survivors.append((c, c_comp))
    spans.append(
        ZeroContentMevSpan(
            span_name="aristoteles.mev.g1_honeypot",
            stage="G1",
            status="ok",
            duration_ms=(time.perf_counter() - t1) * 1000.0,
            candidate_count=len(g1_survivors),
            dropped_count=g1_dropped,
        )
    )

    # ── Gate G2 + G3 + G4: Only executed when G1 survivors exist (0 spans for SAB-MEV-01!) ──
    ranked_entries: list[dict[str, Any]] = []
    if g1_survivors:
        t2 = time.perf_counter()
        g2_g3_dropped = 0
        for c, c_comp in g1_survivors:
            # G2: Basanos EVM fact extraction + fork-delta novelty scorer
            with tempfile.TemporaryDirectory(prefix="basanos-mev-g2-") as tmpdir:
                tmp_path = Path(tmpdir)
                main_file = tmp_path / "Target.sol"
                main_file.write_text(c.source_code, encoding="utf-8")
                sources_map: dict[str, str] = {"Target.sol": c.source_code}
                for rel_name, extra_src in c.extra_sources.items():
                    ep = tmp_path / rel_name
                    ep.parent.mkdir(parents=True, exist_ok=True)
                    ep.write_text(extra_src, encoding="utf-8")
                    sources_map[rel_name] = extra_src
                bundle = extract_evm_facts(tmp_path)
                fd = score_fork_delta(
                    c.source_code,
                    reference_source=c.reference_source,
                    fact_bundle=bundle,
                )
                # G3: Soufflé Datalog archetype matching + guard_chain_inspect
                arch_res = evaluate_longtail_archetypes(
                    bundle,
                    repo=tmp_path,
                    sources_override=sources_map,
                    modified_functions=fd.modified_functions,
                    oracle_lag_feeds=c.oracle_lag_feeds,
                    token_quirks=c.token_quirks,
                    csr_cycles=c.csr_cycles,
                )

            # Check CHORAVP1 flash-route closure (bottleneck depth >= 3x trade size)
            has_flash_closure = (
                bool(c.flash_source)
                and c.accessible_liquidity_usd >= 3.0 * max(1.0, c.optimal_trade_size_usd)
            )
            if not has_flash_closure:
                g2_g3_dropped += 1
                dropped.append({
                    "target_id": c.target_id,
                    "gate": "G3",
                    "reason_code": "INSUFFICIENT_FLASH_ROUTE_DEPTH",
                })
                continue

            # Select most specific matching archetype for entry_symbol (or first match)
            _specificity = {"LT-03": 0, "LT-04": 1, "LT-05": 2, "LT-06": 3, "LT-02": 4, "LT-01": 5}
            matching_for_entry = sorted(
                [m for m in arch_res.matches if m.symbol_name == c.entry_symbol] or list(arch_res.matches),
                key=lambda m: (_specificity.get(m.archetype, 99), m.archetype),
            )
            if not matching_for_entry:
                g2_g3_dropped += 1
                reason = (
                    "REJECTED_GUARDED_CRANK"
                    if arch_res.rejected_guarded_cranks
                    else "NO_ARCHETYPE_MATCH"
                )
                dropped.append({
                    "target_id": c.target_id,
                    "gate": "G3",
                    "reason_code": reason,
                    "guard_rejections": [r.to_dict() for r in arch_res.rejected_guarded_cranks],
                })
                continue

            chosen_arch = matching_for_entry[0].archetype
            # G4: Composite Target Priority Score
            liq_norm = min(
                1.0,
                max(
                    0.0,
                    math.log10(max(1.0, c.accessible_liquidity_usd) / max(1.0, min_liquidity_usd))
                    / math.log10(max_liquidity_usd / max(1.0, min_liquidity_usd)),
                ),
            )
            prov_score = 1.0 if c.verified_source else 0.45
            priority = compute_target_priority_score(
                airgap_clear=True,
                solvency_ok=True,
                asymmetry_a=fd.asymmetry_score,
                liquidity_depth_l=liq_norm,
                competition_density_c=c_comp,
                frequency_f=c.trigger_frequency_score,
                provenance_p=prov_score,
                weights=weights,
            )

            ranked_entries.append({
                "target_id": c.target_id,
                "contract_address": c.contract_address.lower(),
                "entry_selector": c.entry_selector.lower(),
                "entry_signature": c.entry_signature,
                "archetype": chosen_arch,
                "provenance": {
                    "status": "verified_source" if c.verified_source else "degraded_bytecode",
                    "fork_base": fd.fork_base,
                    "fork_delta_ratio": round(fd.fork_delta_ratio, 4),
                    "classification": fd.classification,
                    "bypass_llm_z3": fd.bypass_llm_z3,
                    "modified_functions": list(fd.modified_functions),
                },
                "g1_probe": {
                    "roundtrip_numeraire": c.roundtrip_numeraire.lower(),
                    "max_gas_observed": c.g1_max_gas_observed,
                    "honeypot_flags": [],
                },
                "routing": {
                    "flash_source": c.flash_source,
                    "bottleneck_liquidity_usd": round(c.accessible_liquidity_usd, 2),
                    "hops_to_numeraire": c.hops_to_numeraire,
                },
                "competition": {
                    "trailing_14d_unique_searchers": c.trailing_14d_unique_searchers,
                    "median_bribe_ratio": round(c.median_bribe_ratio, 4),
                    "competition_density_c": round(c_comp, 4),
                },
                "priority_score": priority,
            })

        ranked_entries.sort(key=lambda e: (-float(e["priority_score"]), str(e["target_id"])))
        spans.append(
            ZeroContentMevSpan(
                span_name="aristoteles.mev.g2_g4_basanos_logos_rank",
                stage="G2-G4",
                status="ok",
                duration_ms=(time.perf_counter() - t2) * 1000.0,
                candidate_count=len(ranked_entries),
                dropped_count=g2_g3_dropped,
            )
        )

    manifest: dict[str, Any] = {
        "schema": TARGETS_RANKED_SCHEMA,
        "chain_id": chain_id,
        "snapshot_block": snapshot_block,
        "airgap_registry_sha256": bloom.registry_sha256,
        "candidates": ranked_entries,
    }
    return FunnelRunResult(
        ranked_manifest=manifest,
        dropped=tuple(dropped),
        telemetry_spans=tuple(spans),
    )


# ── Isolated Rust `aristoteles-mev-runner` Subprocess Bridge (`/mev-sim`) ───


def find_mev_runner_binary(explicit_path: Path | None = None) -> Path | None:
    """Locate the compiled keyless ``aristoteles-mev-runner`` binary if built."""
    if explicit_path is not None and explicit_path.is_file():
        return explicit_path
    for cand in _DEFAULT_RUNNER_CANDIDATES:
        if cand.is_file():
            return cand
    return None


def run_mev_sim(
    alpha_spec: Mapping[str, Any],
    archive_dataset: Mapping[str, Any],
    *,
    runner_bin: Path | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Invoke the compiled keyless Rust ``aristoteles-mev-runner`` binary for ``/mev-sim``.

    Writes ``mev.alpha_spec-v1.json`` and ``archive.json`` to disk, runs
    ``aristoteles-mev-runner --spec ... --archive ... --out ...``, and returns
    the parsed ``sim_scorecard.json``. Raises :class:`RuntimeError` fail-closed
    if the Rust binary rejects the spec (e.g. private key, relay URL, or Stage 3 violation).
    """
    binary = find_mev_runner_binary(runner_bin)
    if binary is None:
        raise FileNotFoundError(
            "compiled aristoteles-mev-runner binary not found; build via "
            "`cd rust/aristoteles-mev-runner && cargo build --release`"
        )

    def _execute(base: Path) -> dict[str, Any]:
        spec_path = base / "mev.alpha_spec-v1.json"
        archive_path = base / "archive.json"
        out_path = base / "sim_scorecard.json"
        spec_path.write_text(json.dumps(alpha_spec, indent=2), encoding="utf-8")
        archive_path.write_text(json.dumps(archive_dataset, indent=2), encoding="utf-8")

        proc = subprocess.run(
            [
                str(binary),
                "--spec",
                str(spec_path),
                "--archive",
                str(archive_path),
                "--out",
                str(out_path),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"aristoteles-mev-runner exited with code {proc.returncode}: {proc.stderr.strip()}"
            )
        return dict(json.loads(out_path.read_text(encoding="utf-8")))

    if work_dir is not None:
        work_dir = Path(work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        return _execute(work_dir)

    with tempfile.TemporaryDirectory(prefix="aristoteles-mev-sim-") as td:
        return _execute(Path(td))


def run_mev_sim_tail_simgate(
    strategy_spec: Mapping[str, Any],
    gas_shocks: Sequence[Mapping[str, Any]],
    *,
    metron_dataset_ref: str = "metron://d330/gas_shocks",
    metron_digest: str | None = None,
    master_seed: int = 20261225,
    max_revert_grief_rate: float = 0.25,
) -> dict[str, Any]:
    """Execute ``/mev-sim`` ``BASANOS-266`` tail-risk ``SimGate`` over ``chora.model-v1`` (``fixed_u256``)."""
    from audit_core.chora_v1_bridge import evaluate_alpha_tail_simgate

    return evaluate_alpha_tail_simgate(
        strategy_spec,
        gas_shocks,
        metron_dataset_ref=metron_dataset_ref,
        metron_digest=metron_digest,
        master_seed=master_seed,
        max_revert_grief_rate=max_revert_grief_rate,
    )


__all__ = [
    "AirgapBloomFilter",
    "CUSTODY_BLOCKED_AUDIT_SCOPE",
    "DEFAULT_WEIGHTS",
    "FunnelRunResult",
    "TARGETS_RANKED_SCHEMA",
    "TargetCandidateSpec",
    "ZeroContentMevSpan",
    "compile_alpha_spec",
    "compute_competition_density",
    "compute_target_priority_score",
    "find_mev_runner_binary",
    "run_mev_sim",
    "run_mev_sim_tail_simgate",
    "run_target_select_funnel",
]
