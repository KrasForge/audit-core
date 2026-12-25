"""Multi-substrate ``p4`` Blind Review Lanes, Safety Assumptions & ``--leads-only`` Checkpoint (BASANOS-232, BASANOS-233, BASANOS-235).

Implements:
- ``BASANOS-232``:
  - Substrate-specific ``p4`` blind lane briefings (:func:`build_lane_briefing`)
    with ``basanos.facts-v1`` CPG slices & ``BASANOS-INV-03`` envelopes.
  - Multi-substrate ``surface-sweep`` consequence checklists
    (:func:`build_surface_sweep`) across all 5 verification substrates.
  - Strictly isolated per-lane shard storage (:class:`IsolatedLaneShardStore`,
    :func:`verify_shard_isolation`) guaranteeing zero shared memory/files across
    parallel blind lanes.
  - :func:`merge_lane_shards` & :func:`compute_lane_convergence` counting
    **distinct independent lanes** (5 notes from 1 lane = ``1`` opinion; 1 note
    each from 3 lanes = ``3`` opinions).
- ``BASANOS-233``:
  - :func:`record_safety_assumption` writing ``safety-assumptions.json`` with
    required non-empty ``(site, assumed_predicate, purported_enforcer)``.
  - :func:`validate_lane_shard` & :func:`record_suspicious_site` enforcing the
    sabotage gate: closing a ``p4`` ``suspicious_site`` as
    ``"benign_upstream_guard"`` without a valid matching
    ``record_safety_assumption`` record fails shard schema validation
    (:class:`ShardValidationError`).
- ``BASANOS-235``:
  - ``--leads-only`` checkpoint export (:func:`export_leads_only_checkpoint`)
    clustering ``exploit-candidates.json`` and emitting an
    ``inbox.basanos_finding_triage`` prioritization card payload for ``Modulo``
    Inbox before ``p5``/``p6`` compute burn, returning cleanly in ``< 2s``.
  - :func:`resume_p5_from_prioritized_leads` verifying the checkpoint digest
    and resuming ``p5`` strictly on human-prioritized leads.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core.agent_tools.cpg_lens import cpg_slice
from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.artifact_io import atomic_write_text
from audit_core.facts.schema import FactBundle
from audit_core.phase_specialists import SUBSTRATE_P4_LANES, p4_lanes_for_substrates
from audit_core.substrates.protocol import SubstrateId, parse_substrate_id

DISPOSITION_BENIGN_UPSTREAM_GUARD = "benign_upstream_guard"
MODULO_TRIAGE_CARD_KIND = "inbox.basanos_finding_triage"
MODULO_CARD_SCHEMA = "audit-core.inbox-card/v1"

_SLUG_RE = re.compile(r"[^a-z0-9]+")

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "info": 4,
}

#: Curated cross-substrate mechanism vocabulary for convergence clustering.
_MECHANISM_VOCAB: dict[str, tuple[str, ...]] = {
    "authz-bypass": (
        "authz", "authorization", "missing check", "unauthorized", "access control",
        "onlyowner", "preauthorize", "tenant", "rls", "owner_id", "privilege",
    ),
    "memory-ffi": (
        "use-after-free", "uaf", "overflow", "oob", "out-of-bounds", "unsafe",
        "ffi", "panic", "aliasing", "raw pointer", "unchecked length", "transmute",
    ),
    "concurrency": (
        "race", "toctou", "deadlock", "lock order", "fsync", "flush barrier",
        "reentrancy", "re-entrancy", "callback",
    ),
    "accounting": (
        "double spend", "double payout", "accounting", "solvency", "rounding",
        "conservation", "balance", "inflation", "fee",
    ),
    "injection": (
        "sql injection", "command injection", "ssrf", "deserialization",
        "path traversal", "prompt injection", "spill",
    ),
    "crypto-session": (
        "replay", "nonce", "signature", "jwt", "expiry", "token", "weak hash",
    ),
    "infra-supply-chain": (
        "privileged", "hostpath", "egress", "wildcard", "build.rs", "postinstall",
        "supply chain", "cve",
    ),
}

#: Substrate-specific surface-sweep consequence checklists (ADR-0015 §3 p4).
SUBSTRATE_CONSEQUENCE_CHECKLISTS: dict[SubstrateId, tuple[str, ...]] = {
    SubstrateId.EVM_PROTOCOL: (
        "Does entrypoint mutate accounting/balances before external callbacks (CEI)?",
        "Can caller manipulate oracle price/TWAP or flash-loan share ratio in same tx?",
        "Are access control modifiers / pause checks enforced on all state-mutating paths?",
        "Can rounding direction or dust deposits extract value from the vault/pool?",
    ),
    SubstrateId.SYSTEMS_NATIVE: (
        "Can untrusted input reach unsafe block, raw pointer dereference, or unchecked slice length?",
        "Can panic/unwind cross an extern \"C\" FFI boundary?",
        "Are lock acquisitions ordered consistently and flush/fsync barriers enforced before state visibility?",
        "Can integer truncation/overflow bypass buffer allocation or bounds checks?",
    ),
    SubstrateId.APP_SERVICE: (
        "Does every DB/ORM read/write enforce tenant isolation (WHERE owner_id/tenant_id = :ctx or RLS)?",
        "Are authn/authz guards applied symmetrically across all sibling REST/RPC/MCP routes?",
        "Can untrusted input reach SQL, shell, template, SSRF, or unsafe deserialization sinks?",
        "Are tokens/sessions bound to expiry, audience, and revocation state per spec?",
    ),
    SubstrateId.INFRA_POLICY: (
        "Does workload grant privileged, hostPath, hostNetwork, or wildcard IAM/RBAC capabilities?",
        "Is egress constrained by default-deny Cilium/K8s NetworkPolicy?",
        "Are container images and GitHub Actions pinned by immutable SHA-256 digest?",
    ),
    SubstrateId.SUPPLY_CHAIN: (
        "Do build hooks (build.rs, setup.py, postinstall) access env/filesystem or open sockets?",
        "Are transitive vulnerable dependencies reachable from public entrypoints?",
        "Does lockfile provenance match signed attestations and reproducible build hashes?",
    ),
    SubstrateId.HW_RTL: (
        "Can unprivileged MMIO/CSR writes bypass privilege rings or lock-bits after secure boot?",
        "Do secret/AES key registers flow combinationally or sequentially to JTAG/UART/debug/status buses?",
        "Are multi-bit CDC crossings Gray-coded or async-FIFO synchronized, and are async resets glitch-free?",
        "Can DMA initiators address protected OTP/key apertures or violate bus isolation boundaries?",
        "Do rare magic-value comparison cones or debug lifecycle transitions expose unauthorized backdoors?",
    ),
}


class ShardValidationError(ValueError):
    """Fail-closed error raised when a ``p4`` lane shard violates schema or safety-assumption rules."""

    code: str = "SHARD_VALIDATION_ERROR"


def _slug(text: str) -> str:
    return _SLUG_RE.sub("-", (text or "").strip().lower()).strip("-") or "unnamed"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _extract_mechanism(text: str) -> str:
    low = (text or "").lower().replace("-", " ")
    for mech, terms in _MECHANISM_VOCAB.items():
        if any(t.replace("-", " ") in low for t in terms):
            return mech
    return "general"


# ── BASANOS-232: Blind Lane Briefings & Surface-Sweep Checklists ─────────────


def build_lane_briefing(
    lane: str,
    bundle: FactBundle,
    *,
    substrates: Sequence[str | SubstrateId],
    repo: Path | None = None,
    cve_leads: Sequence[Mapping[str, Any]] = (),
    output_dir: Path | None = None,
    max_slices: int = 10,
    value_flow_weights: Mapping[str, float] | None = None,
    include_csr_chokepoints: bool = False,
) -> dict[str, Any]:
    """Emit an isolated CPG slice briefing package for one ``p4`` blind specialist lane."""
    active_subs = [parse_substrate_id(s) for s in substrates]
    valid_lanes = set(p4_lanes_for_substrates([s.value for s in active_subs]))
    for sub_lanes in SUBSTRATE_P4_LANES.values():
        valid_lanes.update(sub_lanes)

    entrypoints = bundle.rows("entrypoints")
    slices: list[dict[str, Any]] = []
    for ep in entrypoints[:max_slices]:
        sl = cpg_slice(
            bundle,
            symbol=str(ep["symbol_id"]),
            direction="forward",
            max_hops=2,
            repo=repo,
        )
        slices.append({
            "entrypoint": strip_control_chars(str(ep["route_or_selector"])),
            "symbolId": ep["symbol_id"],
            "file": ep["file"],
            "line": int(ep["line"]),
            "authRequired": bool(ep["auth_required"]),
            "hopCount": len(sl["hops"]),
            "stateMutationCount": len(sl["stateMutations"]),
            "externalSinkCount": len(sl["externalSinks"]),
            "snippets": sl["snippets"][:3],
        })

    checklists = [
        question
        for sub in active_subs
        for question in SUBSTRATE_CONSEQUENCE_CHECKLISTS[sub]
    ]

    briefing: dict[str, Any] = {
        "schema": "basanos.p4-lane-briefing/v1",
        "lane": lane,
        "recognizedLane": lane in valid_lanes,
        "isolated": True,
        "sharedContextWithOtherLanes": False,
        "substrates": [s.value for s in active_subs],
        "entrypointCount": len(entrypoints),
        "cpgSlices": slices,
        "trustBoundaries": bundle.rows("trust_boundaries")[:20],
        "reachableCveLeads": list(cve_leads),
        "consequenceChecklist": checklists,
    }

    if include_csr_chokepoints or value_flow_weights is not None:
        from audit_core.chora_v1_bridge import rank_p4_lane_briefing_chokepoints

        csr_rank = rank_p4_lane_briefing_chokepoints(
            bundle,
            value_flow_weights=value_flow_weights,
            top_k=max_slices,
        )
        briefing["csrChokepoints"] = csr_rank["chokepoints"]
        briefing["csrSha256"] = csr_rank["csrSha256"]

    if output_dir is not None:
        brief_dir = Path(output_dir) / "p4_manual_review" / "lane-briefings"
        brief_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            brief_dir / f"{_slug(lane)}.briefing.json",
            json.dumps(briefing, indent=2, sort_keys=True) + "\n",
        )
    return briefing


def build_surface_sweep(
    bundle: FactBundle,
    *,
    substrates: Sequence[str | SubstrateId],
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate substrate-specific ``surface-sweep`` consequence checklists across all entrypoints."""
    active_subs = [parse_substrate_id(s) for s in substrates]
    authz_by_sym: dict[str, list[dict[str, Any]]] = {}
    for p in bundle.rows("authz_predicates"):
        authz_by_sym.setdefault(p["symbol_id"], []).append(p)
    muts_by_sym: dict[str, list[dict[str, Any]]] = {}
    for m in bundle.rows("state_mutations"):
        muts_by_sym.setdefault(m["symbol_id"], []).append(m)
    sinks_by_sym: dict[str, list[dict[str, Any]]] = {}
    for s in bundle.rows("external_sinks"):
        sinks_by_sym.setdefault(s["symbol_id"], []).append(s)

    items: list[dict[str, Any]] = []
    for ep in bundle.rows("entrypoints"):
        sid = ep["symbol_id"]
        sub = parse_substrate_id(str(ep.get("substrate") or active_subs[0].value))
        checklist = list(SUBSTRATE_CONSEQUENCE_CHECKLISTS[sub])
        items.append({
            "entrypointId": ep["entrypoint_id"],
            "symbolId": sid,
            "substrate": sub.value,
            "route": strip_control_chars(str(ep["route_or_selector"])),
            "file": ep["file"],
            "line": int(ep["line"]),
            "authRequired": bool(ep["auth_required"]),
            "guardCount": len(authz_by_sym.get(sid, ())),
            "stateMutationCount": len(muts_by_sym.get(sid, ())),
            "externalSinkCount": len(sinks_by_sym.get(sid, ())),
            "consequencesToVerify": checklist,
        })

    payload: dict[str, Any] = {
        "schema": "basanos.p4-surface-sweep/v1",
        "substrates": [s.value for s in active_subs],
        "recommendedLanes": list(p4_lanes_for_substrates([s.value for s in active_subs])),
        "entrypointCount": len(items),
        "checklistBySubstrate": {
            sub.value: list(SUBSTRATE_CONSEQUENCE_CHECKLISTS[sub]) for sub in active_subs
        },
        "entries": items,
    }
    if output_dir is not None:
        p4_dir = Path(output_dir) / "p4_manual_review"
        p4_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p4_dir / "surface-sweep.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


# ── BASANOS-232 & BASANOS-233: Isolated Shard Storage & Safety Assumptions ───


@dataclass
class IsolatedLaneHandle:
    """Strictly isolated per-lane shard handle (no shared memory or files across lanes)."""

    lane: str
    writer_id: str
    shard_path: Path
    _records: list[dict[str, Any]] = field(default_factory=list)


def _validate_safety_assumption_fields(rec: Mapping[str, Any]) -> None:
    for req in ("site", "assumed_predicate", "purported_enforcer"):
        val = rec.get(req)
        if not isinstance(val, str) or not val.strip():
            raise ShardValidationError(
                f"safety_assumption requires non-empty string field {req!r}"
            )


def validate_lane_shard(shard: Mapping[str, Any]) -> None:
    """Validate a ``p4`` lane shard schema & enforce the ``BASANOS-233`` safety-assumption gate.

    Sabotage gate: closing a ``suspicious_site`` as ``"benign_upstream_guard"``
    without a valid matching ``safety_assumption`` record containing non-empty
    ``(site, assumed_predicate, purported_enforcer)`` raises
    :class:`ShardValidationError`.
    """
    if not isinstance(shard, Mapping):
        raise ShardValidationError("lane shard must be a JSON object")
    lane = str(shard.get("lane") or "").strip()
    if not lane:
        raise ShardValidationError("lane shard must declare a non-empty 'lane'")
    records = shard.get("records")
    if not isinstance(records, list):
        raise ShardValidationError("lane shard must contain a 'records' list")

    valid_assumptions_by_site: dict[str, list[dict[str, Any]]] = {}
    valid_assumptions_by_id: dict[str, dict[str, Any]] = {}

    # Pass 1: validate every safety_assumption record
    for idx, rec in enumerate(records):
        if not isinstance(rec, Mapping):
            raise ShardValidationError(f"records[{idx}] must be an object")
        kind = str(rec.get("kind") or "")
        if kind == "safety_assumption":
            _validate_safety_assumption_fields(rec)
            site = str(rec["site"]).strip()
            aid = str(rec.get("assumptionId") or rec.get("id") or "")
            valid_assumptions_by_site.setdefault(site, []).append(dict(rec))
            if aid:
                valid_assumptions_by_id[aid] = dict(rec)

    # Pass 2: enforce BASANOS-233 on every suspicious_site closed as benign_upstream_guard
    for idx, rec in enumerate(records):
        if str(rec.get("kind") or "") != "suspicious_site":
            continue
        disposition = str(rec.get("disposition") or "open").strip().lower()
        if disposition == DISPOSITION_BENIGN_UPSTREAM_GUARD:
            site = str(rec.get("site") or "").strip()
            ref_id = str(rec.get("assumptionId") or rec.get("safetyAssumptionId") or "").strip()
            has_match = bool(
                (ref_id and ref_id in valid_assumptions_by_id)
                or (site and site in valid_assumptions_by_site)
            )
            if not has_match:
                raise ShardValidationError(
                    f"records[{idx}] closes suspicious_site {site!r} as "
                    f"{DISPOSITION_BENIGN_UPSTREAM_GUARD!r} without a valid "
                    "record_safety_assumption(site, assumed_predicate, purported_enforcer) record"
                )


class IsolatedLaneShardStore:
    """Factory issuing strictly isolated per-lane shard handles under ``p4_manual_review/lane-shards/``."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = Path(output_dir)
        self.shards_root = self.output_dir / "p4_manual_review" / "lane-shards"
        self.shards_root.mkdir(parents=True, exist_ok=True)
        self._handles: dict[str, IsolatedLaneHandle] = {}

    def open_lane(self, lane: str, *, writer_id: str = "") -> IsolatedLaneHandle:
        """Open a dedicated, non-overlapping shard file and private in-memory buffer for *lane*."""
        wid = writer_id or f"w-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        lane_dir = self.shards_root / _slug(lane)
        lane_dir.mkdir(parents=True, exist_ok=True)
        shard_path = lane_dir / f"{_slug(wid)}.shard.json"
        handle = IsolatedLaneHandle(lane=lane, writer_id=wid, shard_path=shard_path)
        self._handles[f"{lane}::{wid}"] = handle
        return handle

    def append(self, handle: IsolatedLaneHandle, record: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and atomically persist *record* into *handle*'s isolated shard only."""
        rec = dict(record)
        rec.setdefault("lane", handle.lane)
        rec.setdefault("recordedAt", _now_iso())
        rec.setdefault("localId", f"L-{len(handle._records) + 1:03d}-{uuid.uuid4().hex[:6]}")
        candidate_records = [*handle._records, rec]
        shard_payload = {
            "schema": "basanos.p4-lane-shard/v1",
            "lane": handle.lane,
            "writer": handle.writer_id,
            "records": candidate_records,
        }
        # Fail-closed validation BEFORE mutating handle or disk!
        validate_lane_shard(shard_payload)
        handle._records.append(rec)
        atomic_write_text(
            handle.shard_path,
            json.dumps(shard_payload, indent=2, sort_keys=True) + "\n",
        )
        return rec

    def handles(self) -> list[IsolatedLaneHandle]:
        return list(self._handles.values())


def verify_shard_isolation(handles: Sequence[IsolatedLaneHandle]) -> dict[str, Any]:
    """Verify zero shared mutable memory objects and zero shared file paths across parallel lanes."""
    paths = [h.shard_path.resolve() for h in handles]
    buf_ids = [id(h._records) for h in handles]
    unique_paths = len(set(paths)) == len(paths)
    unique_buffers = len(set(buf_ids)) == len(buf_ids)
    # Also verify each distinct lane has its own parent directory
    lane_dirs: dict[str, set[Path]] = {}
    dir_to_lanes: dict[Path, set[str]] = {}
    for h in handles:
        pdir = h.shard_path.resolve().parent
        lane_dirs.setdefault(h.lane, set()).add(pdir)
        dir_to_lanes.setdefault(pdir, set()).add(h.lane)
    no_cross_lane_dir_sharing = all(len(lanes) == 1 for lanes in dir_to_lanes.values())

    isolated = unique_paths and unique_buffers and no_cross_lane_dir_sharing
    return {
        "isolated": isolated,
        "handleCount": len(handles),
        "uniqueShardPaths": unique_paths,
        "uniqueMemoryBuffers": unique_buffers,
        "noCrossLaneDirSharing": no_cross_lane_dir_sharing,
    }


def record_safety_assumption(
    output_dir: Path,
    *,
    lane: str,
    site: str,
    assumed_predicate: str,
    purported_enforcer: str,
    rationale: str = "",
    handle: IsolatedLaneHandle | None = None,
    store: IsolatedLaneShardStore | None = None,
    write_canonical: bool = True,
) -> dict[str, Any]:
    """Record a structured safety assumption (``BASANOS-233``) in the lane shard & ``safety-assumptions.json``."""
    rec: dict[str, Any] = {
        "kind": "safety_assumption",
        "assumptionId": f"SA-{uuid.uuid4().hex[:8]}",
        "lane": lane,
        "site": site.strip() if isinstance(site, str) else "",
        "assumed_predicate": assumed_predicate.strip() if isinstance(assumed_predicate, str) else "",
        "purported_enforcer": purported_enforcer.strip() if isinstance(purported_enforcer, str) else "",
        "rationale": rationale.strip(),
        "status": "unverified",
        "recordedAt": _now_iso(),
    }
    _validate_safety_assumption_fields(rec)

    if store is not None and handle is not None:
        store.append(handle, rec)

    if write_canonical:
        p4_dir = Path(output_dir) / "p4_manual_review"
        p4_dir.mkdir(parents=True, exist_ok=True)
        path = p4_dir / "safety-assumptions.json"
        existing: list[dict[str, Any]] = []
        if path.is_file():
            try:
                body = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(body, dict) and isinstance(body.get("assumptions"), list):
                    existing = [x for x in body["assumptions"] if isinstance(x, dict)]
            except (OSError, ValueError):
                existing = []
        existing.append(rec)
        payload = {
            "schema": "basanos.p4-safety-assumptions/v1",
            "count": len(existing),
            "assumptions": existing,
        }
        atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    return rec


def record_suspicious_site(
    store: IsolatedLaneShardStore,
    handle: IsolatedLaneHandle,
    *,
    site: str,
    description: str,
    disposition: str = "open",
    assumption_id: str = "",
    file: str = "",
    line: int = 0,
) -> dict[str, Any]:
    """Record a ``p4`` ``suspicious_site`` into *handle*'s isolated shard, enforcing ``BASANOS-233``."""
    rec: dict[str, Any] = {
        "kind": "suspicious_site",
        "site": site.strip(),
        "file": file or (site.split(":", 1)[0] if ":" in site else ""),
        "line": line or (int(site.split(":", 1)[1]) if ":" in site and site.split(":", 1)[1].isdigit() else 0),
        "description": strip_control_chars(description),
        "disposition": disposition.strip(),
        **({"assumptionId": assumption_id.strip()} if assumption_id.strip() else {}),
    }
    return store.append(handle, rec)


# ── Merge Shards & Independent-Lane Convergence (BASANOS-232) ────────────────


def merge_lane_shards(output_dir: Path) -> dict[str, Any]:
    """Validate and merge all isolated ``p4`` lane shards into canonical ``p4_manual_review/*.json``."""
    p4_dir = Path(output_dir) / "p4_manual_review"
    shards_root = p4_dir / "lane-shards"
    shard_files = sorted(shards_root.rglob("*.shard.json")) if shards_root.is_dir() else []

    findings: list[dict[str, Any]] = []
    sites: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    invariants: list[dict[str, Any]] = []
    assumptions: list[dict[str, Any]] = []
    lanes_seen: set[str] = set()

    for sfile in shard_files:
        raw = json.loads(sfile.read_text(encoding="utf-8"))
        # Fail closed if any shard violates schema or BASANOS-233
        validate_lane_shard(raw)
        lane = str(raw["lane"])
        lanes_seen.add(lane)
        for rec in raw["records"]:
            kind = str(rec.get("kind") or "")
            entry = {**rec, "lane": lane, "shardFile": sfile.name}
            if kind == "finding":
                entry["id"] = f"F-{len(findings) + 1:03d}"
                findings.append(entry)
            elif kind == "suspicious_site":
                entry["id"] = f"S-{len(sites) + 1:03d}"
                sites.append(entry)
            elif kind == "exploit_candidate":
                entry["id"] = f"CAND-{len(candidates) + 1:03d}"
                candidates.append(entry)
            elif kind == "untested_invariant":
                entry["id"] = f"UI-{len(invariants) + 1:03d}"
                invariants.append(entry)
            elif kind == "safety_assumption":
                assumptions.append(entry)

    p4_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p4_dir / "findings.json",
        json.dumps({"schema": "basanos.p4-findings/v1", "count": len(findings), "findings": findings}, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(
        p4_dir / "suspicious-sites.json",
        json.dumps({"schema": "basanos.p4-suspicious-sites/v1", "count": len(sites), "sites": sites}, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(
        p4_dir / "exploit-candidates.json",
        json.dumps({"schema": "basanos.p4-exploit-candidates/v1", "count": len(candidates), "candidates": candidates}, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(
        p4_dir / "untested-invariants.json",
        json.dumps({"schema": "basanos.p4-untested-invariants/v1", "count": len(invariants), "invariants": invariants}, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(
        p4_dir / "safety-assumptions.json",
        json.dumps({"schema": "basanos.p4-safety-assumptions/v1", "count": len(assumptions), "assumptions": assumptions}, indent=2, sort_keys=True) + "\n",
    )

    return {
        "schema": "basanos.p4-shard-merge/v1",
        "shardsMerged": len(shard_files),
        "lanes": sorted(lanes_seen),
        "findingCount": len(findings),
        "suspiciousSiteCount": len(sites),
        "exploitCandidateCount": len(candidates),
        "untestedInvariantCount": len(invariants),
        "safetyAssumptionCount": len(assumptions),
    }


def compute_lane_convergence(
    output_dir: Path,
    *,
    findings: Sequence[Mapping[str, Any]] | None = None,
    line_window: int = 25,
) -> dict[str, Any]:
    """Cluster ``p4`` findings by locus + mechanism and count **distinct independent lanes**.

    Guarantee (BASANOS-232):
    - 5 notes from 1 lane hitting the same locus/mechanism count as ``1`` opinion
      (``independentLanes == 1``, ``noteCount == 5``).
    - 1 note each from 3 distinct lanes hitting the same locus/mechanism count as
      ``3`` opinions (``independentLanes == 3``, ``noteCount == 3``).
    """
    p4_dir = Path(output_dir) / "p4_manual_review"
    if findings is None:
        fpath = p4_dir / "findings.json"
        if fpath.is_file():
            raw = json.loads(fpath.read_text(encoding="utf-8"))
            rows: list[Mapping[str, Any]] = [
                r for r in (raw.get("findings") or []) if isinstance(r, Mapping)
            ]
        else:
            rows = []
    else:
        rows = list(findings)

    clusters: list[dict[str, Any]] = []
    for row in rows:
        file_name = str(row.get("file") or "").strip()
        line_no = int(row.get("line") or 0)
        lane = str(row.get("lane") or "").strip() or "unattributed"
        text = " ".join(
            str(row.get(k) or "") for k in ("mechanism", "title", "description", "hypothesis")
        )
        mech = str(row.get("mechanism") or "").strip().lower() or _extract_mechanism(text)
        sev = str(row.get("severity") or "medium").strip().lower()

        matched_cluster: dict[str, Any] | None = None
        for cl in clusters:
            if cl["file"] == file_name and cl["mechanism"] == mech:
                if abs(line_no - cl["lineCenter"]) <= line_window:
                    matched_cluster = cl
                    break
        if matched_cluster is None:
            clusters.append({
                "clusterId": f"CL-{len(clusters) + 1:03d}",
                "file": file_name,
                "lineMin": line_no,
                "lineMax": line_no,
                "lineCenter": line_no,
                "mechanism": mech,
                "lanesSet": {lane},
                "noteCount": 1,
                "severities": [sev],
                "findingIds": [str(row.get("id") or row.get("localId") or "")],
                "titles": [str(row.get("title") or row.get("description") or "")[:140]],
            })
        else:
            matched_cluster["lineMin"] = min(matched_cluster["lineMin"], line_no)
            matched_cluster["lineMax"] = max(matched_cluster["lineMax"], line_no)
            matched_cluster["lineCenter"] = (matched_cluster["lineMin"] + matched_cluster["lineMax"]) // 2
            matched_cluster["lanesSet"].add(lane)
            matched_cluster["noteCount"] += 1
            matched_cluster["severities"].append(sev)
            matched_cluster["findingIds"].append(str(row.get("id") or row.get("localId") or ""))
            matched_cluster["titles"].append(str(row.get("title") or row.get("description") or "")[:140])

    finalized: list[dict[str, Any]] = []
    for cl in clusters:
        lanes_sorted = sorted(cl["lanesSet"])
        distinct_opinions = len(lanes_sorted)
        best_sev = min(cl["severities"], key=lambda s: _SEVERITY_RANK.get(s, 9))
        finalized.append({
            "clusterId": cl["clusterId"],
            "file": cl["file"],
            "lineMin": cl["lineMin"],
            "lineMax": cl["lineMax"],
            "mechanism": cl["mechanism"],
            "lanes": lanes_sorted,
            "independentLanes": distinct_opinions,
            "opinions": distinct_opinions,
            "noteCount": cl["noteCount"],
            "highestSeverity": best_sev,
            "findingIds": [fid for fid in cl["findingIds"] if fid],
            "title": next((t for t in cl["titles"] if t), cl["mechanism"]),
        })

    finalized.sort(
        key=lambda c: (-int(c["independentLanes"]), _SEVERITY_RANK.get(c["highestSeverity"], 9), c["file"], int(c["lineMin"]))
    )

    payload: dict[str, Any] = {
        "schema": "basanos.p4-lane-convergence/v1",
        "totalNotes": len(rows),
        "clusterCount": len(finalized),
        "clusters": finalized,
    }
    p4_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p4_dir / "lane-convergence.json",
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )
    return payload


# ── BASANOS-235: --leads-only Checkpoint Export & Modulo Inbox Resume ────────


def _checkpoint_digest(clusters: Sequence[Mapping[str, Any]]) -> str:
    canonical = json.dumps(list(clusters), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def export_leads_only_checkpoint(
    output_dir: Path,
    *,
    engagement: str = "engagement",
    candidates: Sequence[Mapping[str, Any]] | None = None,
    line_window: int = 25,
) -> dict[str, Any]:
    """Cluster ``exploit-candidates.json`` and emit a ``Modulo`` Inbox ``inbox.basanos_finding_triage`` card.

    Designed for ``--leads-only`` exit at ``p4`` closure so workers reclaim
    ``Praxis`` slots cleanly in ``< 2s`` before ``p5``/``p6`` compute burn.
    """
    t0 = time.monotonic()
    p4_dir = Path(output_dir) / "p4_manual_review"
    p4_dir.mkdir(parents=True, exist_ok=True)

    if candidates is None:
        cpath = p4_dir / "exploit-candidates.json"
        if cpath.is_file():
            raw = json.loads(cpath.read_text(encoding="utf-8"))
            rows: list[Mapping[str, Any]] = [
                r for r in (raw.get("candidates") or raw.get("findings") or []) if isinstance(r, Mapping)
            ]
        else:
            rows = []
    else:
        rows = list(candidates)

    # Cluster candidates by locus + mechanism & count independent lanes
    clusters: list[dict[str, Any]] = []
    for idx, cand in enumerate(rows, start=1):
        cid = str(cand.get("id") or f"CAND-{idx:03d}")
        file_name = str(cand.get("file") or "").strip()
        line_no = int(cand.get("line") or 0)
        lane = str(cand.get("lane") or "unknown").strip()
        title = strip_control_chars(str(cand.get("title") or cand.get("hypothesis") or cid))
        sev = str(cand.get("severity") or "high").strip().lower()
        mech = str(cand.get("mechanism") or "").strip().lower() or _extract_mechanism(
            f"{title} {cand.get('description', '')}"
        )

        match = None
        for cl in clusters:
            if cl["file"] == file_name and cl["mechanism"] == mech and abs(line_no - cl["line"]) <= line_window:
                match = cl
                break
        if match is None:
            clusters.append({
                "leadId": f"LEAD-{len(clusters) + 1:03d}",
                "file": file_name,
                "line": line_no,
                "mechanism": mech,
                "title": title[:160],
                "severity": sev,
                "lanes": [lane],
                "candidateIds": [cid],
                "snippet": wrap_untrusted_code(
                    str(cand.get("snippet") or title), source=f"{file_name}:{line_no}"
                ),
            })
        else:
            if lane not in match["lanes"]:
                match["lanes"].append(lane)
            match["lanes"].sort()
            if cid not in match["candidateIds"]:
                match["candidateIds"].append(cid)
            if _SEVERITY_RANK.get(sev, 9) < _SEVERITY_RANK.get(match["severity"], 9):
                match["severity"] = sev

    for cl in clusters:
        cl["independentLanes"] = len(cl["lanes"])
    clusters.sort(
        key=lambda c: (-int(c["independentLanes"]), _SEVERITY_RANK.get(c["severity"], 9), c["file"], int(c["line"]))
    )

    artifact_sha = _checkpoint_digest(clusters)
    card_id = hashlib.sha256(f"{engagement}\0leads-only\0{artifact_sha}".encode()).hexdigest()[:32]
    modulo_card: dict[str, Any] = {
        "schema": MODULO_CARD_SCHEMA,
        "kind": MODULO_TRIAGE_CARD_KIND,
        "id": card_id,
        "source": "audit-core",
        "engagement": engagement,
        "phase": "p4",
        "checkpoint": "leads_only",
        "status": "awaiting_human_prioritization",
        "praxisSlotReclaimable": True,
        "actions": ["PRIORITIZE", "DEFER", "DISMISS"],
        "leadCount": len(clusters),
        "candidateCount": len(rows),
        "leads": clusters,
        "artifact": {
            "path": "p4_manual_review/exploit-candidates.json",
            "sha256": artifact_sha,
        },
        "createdAt": _now_iso(),
    }

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)
    checkpoint: dict[str, Any] = {
        "schema": "basanos.p4-leads-checkpoint/v1",
        "leadsOnly": True,
        "engagement": engagement,
        "status": "paused_before_p5",
        "p5ComputeStarted": False,
        "p6ComputeStarted": False,
        "elapsedMs": elapsed_ms,
        "artifactSha256": artifact_sha,
        "moduloCard": modulo_card,
    }

    atomic_write_text(
        p4_dir / "modulo-triage-card.json",
        json.dumps(modulo_card, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(
        p4_dir / "leads-checkpoint.json",
        json.dumps(checkpoint, indent=2, sort_keys=True) + "\n",
    )
    return checkpoint


def resume_p5_from_prioritized_leads(
    output_dir: Path,
    *,
    prioritized_lead_ids: Sequence[str],
    artifact_sha256: str,
    reviewer: str = "",
) -> dict[str, Any]:
    """Resume ``p5`` strictly on human-prioritized leads from a ``--leads-only`` checkpoint.

    Verifies ``artifact_sha256`` against ``leads-checkpoint.json`` (failing
    closed with ``ArtifactDrift`` on mismatch) and excludes all non-prioritized
    or dismissed leads from the resumed ``p5`` queue.
    """
    out = Path(output_dir)
    cp_path = out / "p4_manual_review" / "leads-checkpoint.json"
    if not cp_path.is_file():
        raise FileNotFoundError(f"leads-only checkpoint not found: {cp_path}")

    checkpoint = json.loads(cp_path.read_text(encoding="utf-8"))
    expected_sha = str(checkpoint.get("artifactSha256") or "")
    if artifact_sha256 != expected_sha:
        raise ValueError(
            f"409 ArtifactDrift: decision artifact_sha256={artifact_sha256!r} "
            f"does not match checkpoint {expected_sha!r}"
        )

    card = checkpoint.get("moduloCard") or {}
    all_leads = [lead for lead in (card.get("leads") or []) if isinstance(lead, Mapping)]
    wanted = {str(lid).strip() for lid in prioritized_lead_ids if str(lid).strip()}
    known_ids = {str(lead.get("leadId") or "") for lead in all_leads}
    unknown = sorted(wanted - known_ids)
    if unknown:
        raise ValueError(f"unknown prioritized lead ID(s): {', '.join(unknown)}")

    selected = [dict(lead) for lead in all_leads if str(lead.get("leadId") or "") in wanted]
    excluded = [str(lead.get("leadId") or "") for lead in all_leads if str(lead.get("leadId") or "") not in wanted]

    p5_queue: dict[str, Any] = {
        "schema": "basanos.p5-prioritized-leads/v1",
        "resumedFromCheckpoint": str(cp_path),
        "artifactSha256": expected_sha,
        "reviewer": reviewer,
        "resumedAt": _now_iso(),
        "prioritizedCount": len(selected),
        "excludedCount": len(excluded),
        "prioritizedLeadIds": [str(lead["leadId"]) for lead in selected],
        "excludedLeadIds": excluded,
        "leads": selected,
    }
    p5_dir = out / "p5_dynamic_analysis"
    p5_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p5_dir / "prioritized-leads.json",
        json.dumps(p5_queue, indent=2, sort_keys=True) + "\n",
    )
    return p5_queue
