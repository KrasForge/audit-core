"""Compact 8-namespace ``basanos-mcp`` server on default port ``:8600`` (BASANOS-215).

Implements ADR-0015 §6 while leaving the legacy ``:8350`` ``mcp_http.py`` server
completely intact:
- 8 compact MCP namespaces:
  1. ``phase_status_and_waive`` (``basanos:ledger``)
  2. ``run_unattended_prefix`` (``basanos:run``)
  3. ``inspect_code_and_spec`` (``basanos:lens``)
  4. ``manage_review_lanes`` (``basanos:p4``)
  5. ``run_dynamic_and_oracles`` (``basanos:p5``)
  6. ``run_exploit_and_replay`` (``basanos:p6``)
  7. ``triage_severity_and_report`` (``basanos:p7_p8``)
  8. ``verify_remediation_and_monitor`` (``basanos:p9_p10``)
- Strict ``phase-ledger.json`` pre-call ordering enforcement: calling a phase-N
  namespace while any earlier phase has open tools returns
  ``PHASE_ORDER_VIOLATION`` and leaves ``phase-ledger.json`` untouched.
- Deterministic ``> 2,048`` byte spill to ``.praxis/artifacts/<sha256>``.
- ``ADR-0014`` W3C ``_meta.traceparent`` / ``tracestate`` extraction with
  zero-content OTLP span recording (``aristoteles.basanos.phase``,
  ``aristoteles.basanos.tool``, ``aristoteles.basanos.ledger_status``,
  ``aristoteles.techne.spill_bytes``) into local-only ``traces.parquet`` (`0600`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import uvicorn
from opentelemetry import trace as otel_trace
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from audit_core import phase_closure as pc
from audit_core.agent_tools.coverage_diagnose import (
    coverage_blocker_diagnose,
    grade_multi_substrate_coverage,
    parse_coverage_py_json,
    parse_jacoco_xml,
    parse_llvm_cov_json,
    synthesize_guard_witness,
)
from audit_core.agent_tools.cpg_lens import cpg_slice, guard_chain_inspect
from audit_core.agent_tools.envelope import wrap_untrusted_code
from audit_core.agent_tools.fork_delta import run_multi_language_fork_delta
from audit_core.agent_tools.laplace_bridge import (
    detonate_supply_chain_package,
    laplace_trace_inspect,
    summarize_syscalls,
)
from audit_core.agent_tools.layout_lens import macro_and_layout_expand
from audit_core.agent_tools.monitor_dryrun import monitor_dryrun_replay
from audit_core.agent_tools.spec_crosswalk import spec_claim_crosswalk
from audit_core.agent_tools.variant_sweep import semantic_variant_sweep
from audit_core.facts.parquet_io import ColumnSpec, read_parquet, write_parquet
from audit_core.facts.schema import FactBundle
from audit_core.logic import souffle_aot
from audit_core.negative_receipts import validate_negative_receipt
from audit_core.proxy import proxy_traffic_slice, verify_finding_exchange_bindings
from audit_core.substrates import (
    CUSTODY_ENGAGEMENT_AIRGAP,
    AirgapKnowledgeBase,
    ArtifactDriftError,
    IsolatedLaneShardStore,
    SeverityOrderViolation,
    ShardValidationError,
    TlpCeilingViolation,
    TransitionKernelSpec,
    UnreproducedModelResultError,
    UnverifiedMonitorError,
    ZeroSourceViolationError,
    apply_assumption_challenges,
    apply_harness_stages,
    apply_multi_substrate_invariant_repairs,
    apply_multi_substrate_refutations,
    apply_multi_substrate_rootcause_verdicts,
    apply_multi_substrate_severity_decisions,
    build_lane_briefing,
    build_multi_substrate_autofix_patch,
    build_multi_substrate_exploit_chains,
    build_sarif_210_bundle,
    build_stix_21_bundle,
    build_surface_sweep,
    build_tlp_disclosure_capsule,
    compile_multi_substrate_monitors,
    compile_multi_substrate_report,
    compute_lane_convergence,
    default_registry,
    evaluate_three_proof_gates,
    export_leads_only_checkpoint,
    finalize_multi_substrate_remediation,
    init_engagement_airgap_kb,
    lint_poc_no_cheatcode_or_mock,
    merge_lane_shards,
    merge_modulo_decision_receipts,
    parse_cargo_mutants_outcomes,
    parse_mull_report,
    parse_mutmut_output,
    parse_pit_mutations_xml,
    place_verified_monitors,
    prepare_assumption_challenges,
    prepare_harness_stages,
    prepare_multi_substrate_invariant_repairs,
    prepare_multi_substrate_refutations,
    prepare_multi_substrate_rootcause_verdicts,
    prepare_multi_substrate_severity_decisions,
    promote_chora_result_to_validated_findings,
    record_compile_round,
    record_safety_assumption,
    record_suspicious_site,
    resume_p5_from_prioritized_leads,
    run_cross_language_reaudit_delta,
    run_generalized_chora_sweep,
    run_multi_substrate_invariant_discharge,
    run_multi_substrate_remediation_check,
    run_multi_substrate_remediation_review,
    run_multi_substrate_sbom,
    run_multi_substrate_scope_recon,
    run_multi_substrate_severity_triage,
    run_unattended_p0_to_p3,
    score_multi_substrate_finding,
    score_mutants,
)
from audit_core.tools_report import ToolchainGap, require_strict_toolchain

logger = logging.getLogger(__name__)

PORT = 8600
SPILL_THRESHOLD_BYTES = 2048
PHASE_ORDER_VIOLATION = "PHASE_ORDER_VIOLATION"

_TRACEPARENT_RE = re.compile(
    r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)

_TRACE_COLUMNS: tuple[ColumnSpec, ...] = (
    ColumnSpec("timestamp", "string"),
    ColumnSpec("trace_id", "string"),
    ColumnSpec("parent_span_id", "string"),
    ColumnSpec("trace_flags", "string"),
    ColumnSpec("tracestate", "string"),
    ColumnSpec("custody_class", "string"),
    ColumnSpec("aristoteles.basanos.phase", "string"),
    ColumnSpec("aristoteles.basanos.tool", "string"),
    ColumnSpec("aristoteles.basanos.ledger_status", "string"),
    ColumnSpec("aristoteles.techne.spill_bytes", "int64"),
)


@dataclass(frozen=True, slots=True)
class NamespaceSpec:
    """Metadata for one of the 8 compact ``basanos-mcp`` namespaces."""

    name: str
    scope: str
    default_phase: str | None
    description: str


NAMESPACES: tuple[NamespaceSpec, ...] = (
    NamespaceSpec(
        name="phase_status_and_waive",
        scope="basanos:ledger",
        default_phase=None,
        description="Read phase-ledger.json + computed closure (status), record phase waivers, or set engagement mode.",
    ),
    NamespaceSpec(
        name="run_unattended_prefix",
        scope="basanos:run",
        default_phase="p0",
        description="Execute deterministic p0->p3 prefix for detected substrates and emit basanos.facts-v1.",
    ),
    NamespaceSpec(
        name="inspect_code_and_spec",
        scope="basanos:lens",
        default_phase="p1",
        description="Read-only lens dispatcher for cpg_slice, guard_chain_inspect, macro_and_layout_expand, spec_claim_crosswalk, and semantic_variant_sweep.",
    ),
    NamespaceSpec(
        name="manage_review_lanes",
        scope="basanos:p4",
        default_phase="p4",
        description="Emit p4 lane briefings, record isolated lane shards (including safety assumptions), and run lane convergence.",
    ),
    NamespaceSpec(
        name="run_dynamic_and_oracles",
        scope="basanos:p5",
        default_phase="p5",
        description="Run p5 assumption challenges, 3-stage harness construction, invariant repairs, coverage diagnosis, and differential probes.",
    ),
    NamespaceSpec(
        name="run_exploit_and_replay",
        scope="basanos:p6",
        default_phase="p6",
        description="Run p6 3-gate exploit validation, refutations, Laplace trace/fault probes, witness minimization, and chora-sweep.",
    ),
    NamespaceSpec(
        name="triage_severity_and_report",
        scope="basanos:p7_p8",
        default_phase="p7",
        description="Enforce #1959 p7 severity ordering, merge Modulo Inbox receipts, and run p8 engagement gates.",
    ),
    NamespaceSpec(
        name="verify_remediation_and_monitor",
        scope="basanos:p9_p10",
        default_phase="p9",
        description="Run p9 PoC replay + sibling root-cause review, or p10 monitor dry-run replay, Clingo placement, and reaudit-delta.",
    ),
)

NAMESPACE_BY_NAME: dict[str, NamespaceSpec] = {ns.name: ns for ns in NAMESPACES}


# ── ADR-0014 W3C Trace Context & Zero-Content OTLP Recorder ──────────────────


@dataclass(frozen=True, slots=True)
class TraceContext:
    """Extracted W3C ``traceparent`` / ``tracestate`` (ADR-0014)."""

    trace_id: str = ""
    parent_span_id: str = ""
    trace_flags: str = ""
    tracestate: str = ""


def extract_trace_context(
    meta: Mapping[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
) -> TraceContext:
    """Extract W3C ``traceparent`` and ``tracestate`` from ``_meta`` or HTTP headers."""
    raw_tp = ""
    raw_ts = ""
    if isinstance(meta, Mapping):
        if isinstance(meta.get("traceparent"), str):
            raw_tp = meta["traceparent"].strip()
        if isinstance(meta.get("tracestate"), str):
            raw_ts = meta["tracestate"].strip()
    if not raw_tp and isinstance(headers, Mapping):
        for k, v in headers.items():
            lk = k.lower()
            if lk == "traceparent" and not raw_tp:
                raw_tp = v.strip()
            elif lk == "tracestate" and not raw_ts:
                raw_ts = v.strip()

    m = _TRACEPARENT_RE.match(raw_tp.lower())
    if not m:
        return TraceContext(tracestate=raw_ts)
    _ver, trace_id, span_id, flags = m.groups()
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return TraceContext(tracestate=raw_ts)
    return TraceContext(
        trace_id=trace_id,
        parent_span_id=span_id,
        trace_flags=flags,
        tracestate=raw_ts,
    )


class ZeroContentTraceRecorder:
    """Records strictly zero-content ADR-0014 spans to local ``traces.parquet`` (`0600`)."""

    def __init__(self, traces_path: Path) -> None:
        self.traces_path = Path(traces_path)
        self._tracer = otel_trace.get_tracer("audit_core.basanos_mcp")
        self._rows: list[dict[str, Any]] = []
        if self.traces_path.is_file():
            try:
                _, existing = read_parquet(self.traces_path)
                self._rows = list(existing)
            except (OSError, ValueError):
                self._rows = []

    def record(
        self,
        *,
        ctx: TraceContext,
        phase: str,
        tool: str,
        ledger_status: str,
        spill_bytes: int,
    ) -> dict[str, Any]:
        attrs = {
            "aristoteles.basanos.phase": phase,
            "aristoteles.basanos.tool": tool,
            "aristoteles.basanos.ledger_status": ledger_status,
            "aristoteles.techne.spill_bytes": int(spill_bytes),
        }
        with self._tracer.start_as_current_span(f"basanos.{tool}") as span:
            span.set_attribute("aristoteles.basanos.phase", phase)
            span.set_attribute("aristoteles.basanos.tool", tool)
            span.set_attribute("aristoteles.basanos.ledger_status", ledger_status)
            span.set_attribute("aristoteles.techne.spill_bytes", int(spill_bytes))
            if ctx.trace_id:
                span.set_attribute("w3c.trace_id", ctx.trace_id)
            if ctx.parent_span_id:
                span.set_attribute("w3c.parent_span_id", ctx.parent_span_id)
            if ctx.tracestate:
                span.set_attribute("w3c.tracestate", ctx.tracestate)

        row: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "trace_id": ctx.trace_id,
            "parent_span_id": ctx.parent_span_id,
            "trace_flags": ctx.trace_flags,
            "tracestate": ctx.tracestate,
            "custody_class": CUSTODY_ENGAGEMENT_AIRGAP,
            **attrs,
        }
        self._rows.append(row)
        write_parquet(self.traces_path, _TRACE_COLUMNS, self._rows)
        try:
            os.chmod(self.traces_path, 0o600)
        except OSError:
            pass
        return row


# ── Deterministic > 2 KiB Spill Handler ──────────────────────────────────────


def maybe_spill_payload(
    payload: Mapping[str, Any],
    *,
    tool: str,
    spill_root: Path,
    threshold: int = SPILL_THRESHOLD_BYTES,
) -> tuple[dict[str, Any], int]:
    """Spill serialized JSON ``> threshold`` bytes deterministically to ``.praxis/artifacts/<sha256>``.

    Returns ``(final_response_dict, spill_bytes)`` where ``spill_bytes`` is 0
    when the payload fit inline, or the exact byte size of the spilled canonical
    JSON payload when spilled.
    """
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    size = len(canonical)
    if size <= threshold:
        return dict(payload), 0

    digest = hashlib.sha256(canonical).hexdigest()
    artifacts_dir = Path(spill_root) / ".praxis" / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifacts_dir / digest
    artifact_path.write_bytes(canonical)

    envelope: dict[str, Any] = {
        "spilled": True,
        "tool": tool,
        "sha256": digest,
        "spill_bytes": size,
        "artifact_path": str(artifact_path),
        "threshold_bytes": threshold,
        "keys": sorted(str(k) for k in payload.keys())[:20],
    }
    return envelope, size


# ── Compact 8-Namespace Server Core ──────────────────────────────────────────


class BasanosMcpServer:
    """Dispatcher enforcing phase-ledger ordering, ``> 2 KiB`` spill, and ADR-0014 spans."""

    def __init__(
        self,
        *,
        workspace: Path,
        spill_root: Path | None = None,
        traces_path: Path | None = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.spill_root = Path(spill_root).resolve() if spill_root else self.workspace
        self.recorder = ZeroContentTraceRecorder(
            traces_path or (self.spill_root / ".praxis" / "traces.parquet")
        )

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": ns.name,
                "scope": ns.scope,
                "phase": ns.default_phase or "core",
                "description": ns.description,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string"},
                        "output_dir": {"type": "string"},
                        "repo": {"type": "string"},
                        "phase": {"type": "string"},
                        "_meta": {"type": "object"},
                    },
                },
            }
            for ns in NAMESPACES
        ]

    def _resolve_phase(self, tool: str, args: Mapping[str, Any]) -> str | None:
        ns = NAMESPACE_BY_NAME[tool]
        if tool == "triage_severity_and_report":
            req_phase = str(args.get("phase") or "")
            if req_phase in ("p7", "p8"):
                return req_phase
            action = str(args.get("action") or "")
            if any(
                tok in action
                for tok in ("report", "disclosure", "engagement_gate", "sarif", "stix", "dossier", "tlp")
            ):
                return "p8"
            return "p7"
        if tool == "verify_remediation_and_monitor":
            req_phase = str(args.get("phase") or "")
            if req_phase in ("p9", "p10"):
                return req_phase
            action = str(args.get("action") or "")
            if "monitor" in action or "reaudit" in action:
                return "p10"
            return "p9"
        if tool == "inspect_code_and_spec":
            req_phase = str(args.get("phase") or "")
            if req_phase in pc.PHASES:
                return req_phase
            return None  # exploratory read-only lens when phase is unspecified
        return ns.default_phase

    def _resolve_output_dir(self, args: Mapping[str, Any]) -> Path:
        raw = args.get("output_dir")
        if isinstance(raw, str) and raw:
            p = Path(raw)
            return p if p.is_absolute() else (self.workspace / p)
        repo = args.get("repo")
        if isinstance(repo, str) and repo:
            rp = Path(repo)
            base = rp if rp.is_absolute() else (self.workspace / rp)
            return base / "audit-output"
        return self.workspace / "audit-output"

    def _resolve_repo(self, args: Mapping[str, Any]) -> Path:
        raw = args.get("repo")
        if isinstance(raw, str) and raw:
            p = Path(raw)
            return p if p.is_absolute() else (self.workspace / p)
        return self.workspace

    def call_tool(
        self,
        tool: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        meta: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Dispatch one of the 8 compact namespaces with full gate, spill & trace enforcement."""
        args = dict(arguments or {})
        effective_meta = meta if meta is not None else (
            args.get("_meta") if isinstance(args.get("_meta"), Mapping) else None
        )
        tctx = extract_trace_context(effective_meta, headers)

        if tool not in NAMESPACE_BY_NAME:
            self.recorder.record(
                ctx=tctx, phase="unknown", tool=tool,
                ledger_status="unknown_tool", spill_bytes=0,
            )
            return {"ok": False, "error": "UNKNOWN_TOOL", "tool": tool}

        phase = self._resolve_phase(tool, args)
        output_dir = self._resolve_output_dir(args)

        # Strict phase-ledger.json pre-call ordering gate (NEVER mutates ledger!)
        if phase is not None and phase != pc.PHASES[0] and pc.gate_enabled() and not pc.diagnostic_mode():
            blocked = pc.open_before(output_dir, phase)
            if blocked:
                self.recorder.record(
                    ctx=tctx,
                    phase=phase,
                    tool=tool,
                    ledger_status=PHASE_ORDER_VIOLATION,
                    spill_bytes=0,
                )
                return {
                    "ok": False,
                    "code": PHASE_ORDER_VIOLATION,
                    "error": PHASE_ORDER_VIOLATION,
                    "tool": tool,
                    "phase": phase,
                    "blockedBy": [
                        {
                            "phase": rep.phase,
                            "openCount": len(rep.open_tools),
                            "open": list(rep.open_tools[:12]),
                        }
                        for rep in blocked
                    ],
                }

        # Execute namespace handler
        raw_result = self._dispatch(tool, args, output_dir)
        final_payload, spill_bytes = maybe_spill_payload(
            raw_result,
            tool=tool,
            spill_root=self.spill_root,
        )
        ledger_status = "ok" if raw_result.get("ok", True) else str(raw_result.get("error") or "error")
        self.recorder.record(
            ctx=tctx,
            phase=phase or "core",
            tool=tool,
            ledger_status=ledger_status,
            spill_bytes=spill_bytes,
        )
        return final_payload

    def _dispatch(
        self, tool: str, args: dict[str, Any], output_dir: Path
    ) -> dict[str, Any]:
        action = str(args.get("action") or "")

        if tool == "phase_status_and_waive":
            if action == "waive":
                phase = str(args.get("phase") or "")
                raw_tools = args.get("tools") or args.get("tool") or ()
                tools_tuple = (
                    (str(raw_tools),)
                    if isinstance(raw_tools, str)
                    else tuple(str(t) for t in raw_tools)
                )
                reason = str(args.get("reason") or "")
                kind = str(args.get("kind") or pc.WAIVER_NOT_APPLICABLE)
                res = pc.record_waiver(output_dir, phase, tools_tuple, reason, via="basanos-mcp", kind=kind)
                return {"ok": True, "action": "waive", "result": res}
            if action == "set_mode":
                mode = str(args.get("mode") or "formal")
                res = pc.set_engagement_mode(
                    output_dir, mode, base=str(args.get("base") or ""), via="basanos-mcp"
                )
                return {"ok": True, "action": "set_mode", "result": res}
            # Default: phase-status
            closures = [c.to_dict() for c in pc.closure(output_dir)]
            return {
                "ok": True,
                "action": "status",
                "mode": pc.engagement_mode(output_dir),
                "phases": closures,
            }

        if tool == "run_unattended_prefix":
            repo = self._resolve_repo(args)
            res = run_unattended_p0_to_p3(
                repo,
                output_dir,
                engagement_id=str(args.get("engagement_id") or repo.name or "engagement"),
                mode=str(args.get("mode") or "internal_dogfood"),
                advisories=args.get("advisories") or (),
            )
            scope = run_multi_substrate_scope_recon(repo)
            sbom = run_multi_substrate_sbom(repo, output_dir=output_dir)
            facts_dir = output_dir / "p1_fingerprinting" / "facts"
            bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
            fork_surface = None
            if args.get("base_ref") or args.get("base_dir"):
                fork_surface = run_multi_language_fork_delta(
                    repo,
                    base_ref=str(args.get("base_ref") or ""),
                    base_dir=Path(args["base_dir"]) if args.get("base_dir") else None,
                    fact_bundle=bundle,
                )
            return {
                **res,
                "scopeCount": len(scope.in_scope),
                "dependencyCount": sbom["totalDependencies"],
                "forkDelta": fork_surface["forkDelta"] if fork_surface else None,
            }

        if tool == "inspect_code_and_spec":
            repo = self._resolve_repo(args)
            facts_dir = output_dir / "p1_fingerprinting" / "facts"
            bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
            if action == "spec_claim_crosswalk":
                req_phase = str(args.get("phase") or "")
                if req_phase and req_phase not in ("p2", "p4", "p6"):
                    return {
                        "ok": False,
                        "code": PHASE_ORDER_VIOLATION,
                        "error": f"spec_claim_crosswalk is only allowed in p2/p4/p6, not {req_phase!r}",
                    }
                p0_dir = output_dir / "p0_scoping"
                kb_candidates = sorted(p0_dir.glob("kb_audit_*.duckdb")) if p0_dir.is_dir() else []
                if kb_candidates:
                    db_path = kb_candidates[0]
                    eng_id = db_path.stem.removeprefix("kb_audit_")
                    kb = AirgapKnowledgeBase(engagement_id=eng_id, db_path=db_path)
                else:
                    eng_id = str(args.get("engagement_id") or repo.name or "engagement")
                    kb, _ = init_engagement_airgap_kb(eng_id, repo, output_dir)
                res = spec_claim_crosswalk(
                    bundle,
                    kb,
                    repo=repo,
                    symbol=str(args.get("symbol") or ""),
                    query=str(args.get("query") or ""),
                )
                return {"ok": True, **res}
            if action == "semantic_variant_sweep":
                req_phase = str(args.get("phase") or "")
                if req_phase and req_phase not in ("p4", "p9"):
                    return {
                        "ok": False,
                        "code": PHASE_ORDER_VIOLATION,
                        "error": f"semantic_variant_sweep is only allowed in p4/p9, not {req_phase!r}",
                    }
                res = semantic_variant_sweep(
                    bundle,
                    repo=repo,
                    seed_symbol=str(args.get("symbol") or args.get("seed_symbol") or ""),
                    seed_file=str(args.get("file") or args.get("seed_file") or ""),
                    seed_line=int(args["line"]) if args.get("line") is not None else (
                        int(args["seed_line"]) if args.get("seed_line") is not None else None
                    ),
                    patch_diff=str(args.get("patch_diff") or ""),
                )
                return {"ok": True, **res}
            if action == "guard_chain_inspect":
                res = guard_chain_inspect(
                    bundle,
                    symbol=str(args.get("symbol") or ""),
                    file=str(args.get("file") or ""),
                    line=int(args["line"]) if args.get("line") is not None else None,
                    repo=repo,
                )
                return {"ok": True, **res}
            if action == "macro_and_layout_expand":
                target_file = repo / str(args.get("file") or "")
                compare_file = (repo / str(args["compare_file"])) if args.get("compare_file") else None
                res = macro_and_layout_expand(
                    target_file,
                    compare_file=compare_file,
                    struct_name=str(args.get("struct_name") or ""),
                )
                return {"ok": True, **res}
            if action == "raw_payload":
                # Helper action for testing deterministic > 2 KiB spill with fenced content
                text = str(args.get("text") or "")
                return {"ok": True, "payload": wrap_untrusted_code(text, source="inline")}
            # Default: cpg_slice
            direction = str(args.get("direction") or "backward")
            res = cpg_slice(
                bundle,
                file=str(args.get("file") or ""),
                line=int(args["line"]) if args.get("line") is not None else None,
                symbol=str(args.get("symbol") or ""),
                direction="forward" if direction == "forward" else "backward",
                max_hops=int(args.get("max_hops") or 3),
                repo=repo,
            )
            return {"ok": True, **res}

        if tool == "manage_review_lanes":
            repo = self._resolve_repo(args)
            facts_dir = output_dir / "p1_fingerprinting" / "facts"
            raw_subs = args.get("substrates")
            if isinstance(raw_subs, list) and raw_subs:
                active_subs = [str(s) for s in raw_subs]
            else:
                active_subs = [d.substrate.value for d in default_registry().detect_all(repo) if d.detected] or ["app_service"]

            if action == "lane_briefing":
                bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
                brief = build_lane_briefing(
                    str(args.get("lane") or "access-control-reviewer"),
                    bundle,
                    substrates=active_subs,
                    repo=repo,
                    cve_leads=args.get("cve_leads") or (),
                    output_dir=output_dir,
                )
                return {"ok": True, **brief}
            if action == "surface_sweep":
                bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
                sweep = build_surface_sweep(bundle, substrates=active_subs, output_dir=output_dir)
                return {"ok": True, **sweep}
            if action == "record_safety_assumption":
                try:
                    rec = record_safety_assumption(
                        output_dir,
                        lane=str(args.get("lane") or "manual-reviewer"),
                        site=str(args.get("site") or ""),
                        assumed_predicate=str(args.get("assumed_predicate") or ""),
                        purported_enforcer=str(args.get("purported_enforcer") or ""),
                        rationale=str(args.get("rationale") or ""),
                    )
                except ShardValidationError as exc:
                    return {"ok": False, "code": exc.code, "error": str(exc)}
                return {"ok": True, "assumption": rec}
            if action == "record_suspicious_site":
                store = IsolatedLaneShardStore(output_dir)
                handle = store.open_lane(
                    str(args.get("lane") or "manual-reviewer"),
                    writer_id=str(args.get("writer_id") or ""),
                )
                try:
                    rec = record_suspicious_site(
                        store,
                        handle,
                        site=str(args.get("site") or ""),
                        description=str(args.get("description") or ""),
                        disposition=str(args.get("disposition") or "open"),
                        assumption_id=str(args.get("assumption_id") or ""),
                    )
                except ShardValidationError as exc:
                    return {"ok": False, "code": exc.code, "error": str(exc)}
                return {"ok": True, "record": rec, "shardPath": str(handle.shard_path)}
            if action == "merge_shards":
                try:
                    merged = merge_lane_shards(output_dir)
                except ShardValidationError as exc:
                    return {"ok": False, "code": exc.code, "error": str(exc)}
                return {"ok": True, **merged}
            if action == "lane_convergence":
                conv = compute_lane_convergence(output_dir)
                return {"ok": True, **conv}
            if action in ("leads_only_checkpoint", "leads_only"):
                cp = export_leads_only_checkpoint(
                    output_dir,
                    engagement=str(args.get("engagement") or repo.name or "engagement"),
                    candidates=args.get("candidates"),
                )
                return {"ok": True, **cp}
            if action == "resume_p5_leads":
                try:
                    resumed = resume_p5_from_prioritized_leads(
                        output_dir,
                        prioritized_lead_ids=args.get("prioritized_lead_ids") or (),
                        artifact_sha256=str(args.get("artifact_sha256") or ""),
                        reviewer=str(args.get("reviewer") or ""),
                    )
                except (FileNotFoundError, ValueError) as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": True, **resumed}

        if tool == "run_dynamic_and_oracles":
            if action == "prepare_assumption_challenges":
                res = prepare_assumption_challenges(
                    output_dir,
                    substrate=str(args.get("substrate") or "app_service"),
                    assumptions=args.get("assumptions"),
                )
                return {"ok": True, **res}
            if action == "apply_assumption_challenges":
                res = apply_assumption_challenges(
                    output_dir,
                    challenges=args.get("challenges"),
                    outcomes=args.get("outcomes"),
                )
                return {"ok": True, **res}
            if action == "prepare_harness_stages":
                try:
                    res = prepare_harness_stages(
                        output_dir,
                        harness_id=str(args.get("harness_id") or "default"),
                        substrate=str(args.get("substrate") or "app_service"),
                        framework=str(args.get("framework") or "hypothesis"),
                        target_symbol=str(args.get("target_symbol") or "target"),
                        stage=str(args["stage"]) if args.get("stage") else None,
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": True, **res}
            if action == "apply_harness_stages":
                try:
                    res = apply_harness_stages(
                        output_dir,
                        harness_id=str(args.get("harness_id") or "default"),
                        stage=str(args.get("stage") or "stage1_bootstrap"),
                        code=str(args.get("code") or ""),
                        substrate=str(args.get("substrate") or "app_service"),
                        framework=str(args.get("framework") or "hypothesis"),
                        target_symbol=str(args.get("target_symbol") or ""),
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": not bool(res.get("rolledBack")), **res}
            if action == "record_compile_round":
                try:
                    res = record_compile_round(
                        output_dir,
                        compiler=str(args.get("compiler") or "rustc"),
                        entries=args.get("entries") or (),
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": True, **res}
            if action == "prepare_invariant_repairs":
                res = prepare_multi_substrate_invariant_repairs(
                    output_dir,
                    public_members=args.get("public_members") or (),
                )
                return {"ok": True, **res}
            if action == "apply_invariant_repairs":
                res = apply_multi_substrate_invariant_repairs(
                    output_dir,
                    args.get("proposals") or {},
                )
                return {"ok": True, **res}
            if action == "coverage_grade":
                fmt = str(args.get("format") or "coverage.py").lower()
                raw = args.get("report") or ""
                if fmt == "llvm-cov":
                    cov = parse_llvm_cov_json(raw)
                elif fmt == "jacoco":
                    cov = parse_jacoco_xml(str(raw))
                else:
                    cov = parse_coverage_py_json(raw)
                graded = grade_multi_substrate_coverage(
                    cov,
                    floor=float(args["floor"]) if args.get("floor") is not None else 0.05,
                )
                return {"ok": graded["status"] != "fail", **graded}
            if action == "coverage_blocker_diagnose":
                diag = coverage_blocker_diagnose(
                    handler=str(args.get("handler") or "handler"),
                    source_text=str(args.get("source_text") or ""),
                    branch_histogram=args.get("branch_histogram") or (),
                    source_path=str(args.get("source_path") or "<target>"),
                    total_inputs=int(args.get("total_inputs") or 0),
                    rejected_inputs=int(args.get("rejected_inputs") or 0),
                )
                diag.pop("seedBytes", None)
                return {"ok": True, **diag}
            if action == "synthesize_guard_witness":
                magic_hex = str(args.get("magic_hex") or "")
                w = synthesize_guard_witness(
                    magic_bytes=bytes.fromhex(magic_hex) if magic_hex else b"",
                    min_length=int(args.get("min_length") or 0),
                    byte_constraints=args.get("byte_constraints") or (),
                    int_constraints=args.get("int_constraints") or (),
                    crc32_tail=bool(args.get("crc32_tail", False)),
                )
                w.pop("seedBytes", None)
                return {"ok": bool(w.get("sat")), **w}
            if action == "mutation_score":
                mtool = str(args.get("tool") or "mutmut").lower()
                raw = args.get("report") or ""
                if mtool == "cargo-mutants":
                    outcomes = parse_cargo_mutants_outcomes(raw)
                elif mtool == "mull":
                    outcomes = parse_mull_report(raw)
                elif mtool == "pit":
                    outcomes = parse_pit_mutations_xml(str(raw))
                else:
                    outcomes = parse_mutmut_output(str(raw))
                scored = score_mutants(
                    outcomes,
                    substrate=str(args.get("substrate") or "app_service"),
                    tool=mtool,
                    min_kill_rate=float(args["min_kill_rate"]) if args.get("min_kill_rate") is not None else 0.60,
                )
                return {"ok": scored["gateStatus"] == "pass", **scored}
            if action == "invariant_discharge":
                raw_specs = args.get("specs") or ()
                specs = [
                    TransitionKernelSpec(
                        name=str(sp.get("name") or "kernel"),
                        substrate=str(sp.get("substrate") or "systems_native"),
                        engine=str(sp.get("engine") or "kani"),
                        bit_width=int(sp.get("bit_width") or 32),
                        var_bounds={
                            str(k): (int(v[0]), int(v[1]))
                            for k, v in (sp.get("var_bounds") or {}).items()
                        },
                        property_kind=str(sp.get("property_kind") or "overflow_free_add"),
                        params=dict(sp.get("params") or {}),
                    )
                    for sp in raw_specs
                    if isinstance(sp, Mapping)
                ]
                res = run_multi_substrate_invariant_discharge(output_dir, specs=specs)
                return {"ok": res["refutedCount"] == 0, **res}
            if action == "proxy_traffic_slice":
                traffic_path = Path(str(args.get("traffic_parquet") or (output_dir / "traffic.parquet")))
                mode_str = str(args.get("mode") or "compare_principals")
                if mode_str not in ("compare_principals", "search_headers_or_tokens"):
                    return {"ok": False, "error": f"unsupported proxy_traffic_slice mode: {mode_str}"}
                sliced = proxy_traffic_slice(
                    traffic_path,
                    mode=mode_str,  # type: ignore[arg-type]
                    artifacts_dir=output_dir / ".praxis" / "artifacts",
                    route_filter=str(args["route_filter"]) if args.get("route_filter") else None,
                    query=str(args["query"]) if args.get("query") else None,
                    max_bytes=min(int(args.get("max_bytes") or 2048), 2048),
                )
                return {"ok": True, **sliced}
            if action == "validate_negative_receipt":
                verdict = validate_negative_receipt(args.get("receipt") or {})
                return {
                    "ok": verdict.valid,
                    "code": verdict.code,
                    "reason": verdict.reason,
                    "receiptId": verdict.receipt_id,
                    "subjectAnchorId": verdict.subject_anchor_id,
                    "dischargeKind": verdict.discharge_kind,
                }

        if tool == "run_exploit_and_replay":
            repo = self._resolve_repo(args)
            if action == "lint_poc":
                try:
                    res = lint_poc_no_cheatcode_or_mock(
                        str(args.get("poc_code") or ""),
                        language=str(args.get("language") or "python"),
                        in_scope_targets=args.get("in_scope_targets") or (),
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": res["status"] == "pass", **res}
            if action == "evaluate_proof_gates":
                try:
                    res = evaluate_three_proof_gates(
                        poc_code=str(args.get("poc_code") or ""),
                        language=str(args.get("language") or "python"),
                        in_scope_targets=args.get("in_scope_targets") or (),
                        real_target=args.get("real_target") or {},
                        counterfactual=args.get("counterfactual") or {},
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": bool(res["admitted"]), **res}
            if action == "laplace_trace_inspect":
                try:
                    res = laplace_trace_inspect(
                        action=str(args.get("inspect_action") or "watch_last_write"),
                        trace=args.get("trace"),
                        address=str(args.get("address") or ""),
                        before_epoch=int(args["before_epoch"]) if args.get("before_epoch") is not None else None,
                        logos_counterexample=args.get("logos_counterexample"),
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return res
            if action == "summarize_syscalls":
                res = summarize_syscalls(args.get("syscalls") or ())
                return {"ok": True, **res}
            if action == "detonate_supply_chain":
                pkg_dir = Path(str(args.get("package_dir") or repo))
                res = detonate_supply_chain_package(pkg_dir, output_dir=output_dir)
                return {"ok": bool(res.get("verified")), **res}
            if action == "prepare_refutations":
                res = prepare_multi_substrate_refutations(
                    output_dir,
                    dismissed_findings=args.get("dismissed_findings") or (),
                    deployment_set=args.get("deployment_set"),
                )
                return {"ok": True, **res}
            if action == "apply_refutations":
                res = apply_multi_substrate_refutations(
                    output_dir,
                    args.get("verdicts") or (),
                )
                return {"ok": True, **res}
            if action == "exploit_chains":
                res = build_multi_substrate_exploit_chains(
                    output_dir,
                    primitives=args.get("primitives") or (),
                )
                return {"ok": True, **res}
            if action == "proxy_traffic_slice":
                traffic_path = Path(str(args.get("traffic_parquet") or (output_dir / "traffic.parquet")))
                mode_str = str(args.get("mode") or "compare_principals")
                if mode_str not in ("compare_principals", "search_headers_or_tokens"):
                    return {"ok": False, "error": f"unsupported proxy_traffic_slice mode: {mode_str}"}
                sliced = proxy_traffic_slice(
                    traffic_path,
                    mode=mode_str,  # type: ignore[arg-type]
                    artifacts_dir=output_dir / ".praxis" / "artifacts",
                    route_filter=str(args["route_filter"]) if args.get("route_filter") else None,
                    query=str(args["query"]) if args.get("query") else None,
                    max_bytes=min(int(args.get("max_bytes") or 2048), 2048),
                )
                return {"ok": True, **sliced}
            if action == "verify_finding_exchange_bindings":
                traffic_path = Path(str(args.get("traffic_parquet") or (output_dir / "traffic.parquet")))
                report = verify_finding_exchange_bindings(args.get("findings") or (), traffic_path)
                return report.to_dict()
            if action == "chora_sweep":
                try:
                    res = run_generalized_chora_sweep(
                        repo,
                        output_dir,
                        mode=str(args.get("mode") or "auto"),
                        params_doc=args.get("params_doc"),
                        runs=int(args.get("runs") or 4000),
                    )
                except ZeroSourceViolationError as exc:
                    return {"ok": False, "code": exc.code, "error": str(exc)}
                return {"ok": True, **res}
            if action == "promote_chora_result":
                try:
                    rec = promote_chora_result_to_validated_findings(
                        args.get("chora_result") or {},
                        output_dir,
                    )
                except UnreproducedModelResultError as exc:
                    return {"ok": False, "code": exc.code, "error": str(exc)}
                return {"ok": True, "finding": rec}

        if tool == "triage_severity_and_report":
            repo = self._resolve_repo(args)
            if action == "score_finding":
                try:
                    scored = score_multi_substrate_finding(
                        args.get("finding") or {},
                        platform=str(args.get("platform") or "default"),
                        engagement_mode=str(args.get("engagement_mode") or "formal"),
                        substrate=str(args.get("substrate") or ""),
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": True, **scored}
            if action == "severity_triage":
                res = run_multi_substrate_severity_triage(
                    output_dir,
                    args.get("findings") or (),
                    platform=str(args.get("platform") or "default"),
                    engagement_mode=str(
                        args.get("engagement_mode") or pc.engagement_mode(output_dir).get("name") or "formal"
                    ),
                )
                return {"ok": True, **res}
            if action == "prepare_severity_decisions":
                try:
                    res = prepare_multi_substrate_severity_decisions(
                        output_dir,
                        severity_prep=args.get("severity_prep"),
                        severity_calibration=args.get("severity_calibration"),
                        triaged_findings=args.get("triaged_findings"),
                        platform=str(args.get("platform") or "default"),
                    )
                except SeverityOrderViolation as exc:
                    return {"ok": False, "code": exc.code, "error": str(exc)}
                return {"ok": True, **res}
            if action == "apply_severity_decisions":
                try:
                    res = apply_multi_substrate_severity_decisions(
                        output_dir,
                        args.get("proposals") or {},
                        triaged_findings=args.get("triaged_findings"),
                    )
                except (SeverityOrderViolation, ValueError) as exc:
                    code = getattr(exc, "code", "INVALID_PROPOSAL")
                    return {"ok": False, "code": code, "error": str(exc)}
                return {"ok": True, **res}
            if action == "merge_modulo_receipts":
                try:
                    res = merge_modulo_decision_receipts(
                        output_dir,
                        args.get("receipts") or (),
                        trusted_public_key=args.get("trusted_public_key") or "",
                        engagement=str(args.get("engagement") or repo.name or "engagement"),
                    )
                except ArtifactDriftError as exc:
                    return {
                        "ok": False,
                        "statusCode": exc.status_code,
                        "code": exc.code,
                        "error": str(exc),
                        "findingId": exc.finding_id,
                    }
                except (SeverityOrderViolation, ValueError) as exc:
                    code = getattr(exc, "code", "RECEIPT_ERROR")
                    return {"ok": False, "code": code, "error": str(exc)}
                return {"ok": True, **res}
            if action == "export_sarif":
                try:
                    sarif = build_sarif_210_bundle(
                        args.get("findings") or (),
                        feed_tlp_ceiling=str(args.get("feed_tlp_ceiling") or "TLP:RED"),
                    )
                except (TlpCeilingViolation, ValueError) as exc:
                    return {"ok": False, "code": getattr(exc, "code", "TLP_ERROR"), "error": str(exc)}
                return {"ok": True, "sarif": sarif}
            if action == "export_stix":
                try:
                    stix = build_stix_21_bundle(
                        args.get("findings") or (),
                        engagement=str(args.get("engagement") or repo.name or "engagement"),
                        feed_tlp_ceiling=str(args.get("feed_tlp_ceiling") or "TLP:RED"),
                    )
                except (TlpCeilingViolation, ValueError) as exc:
                    return {"ok": False, "code": getattr(exc, "code", "TLP_ERROR"), "error": str(exc)}
                return {"ok": True, "stix": stix}
            if action == "export_disclosure":
                try:
                    disc = build_tlp_disclosure_capsule(
                        args.get("findings") or (),
                        feed_tlp_ceiling=str(args.get("feed_tlp_ceiling") or "TLP:AMBER+STRICT"),
                        age_recipients=args.get("age_recipients") or (),
                        engagement=str(args.get("engagement") or repo.name or "engagement"),
                        repo=repo,
                        output_dir=output_dir,
                    )
                except (TlpCeilingViolation, ValueError) as exc:
                    return {"ok": False, "code": getattr(exc, "code", "TLP_ERROR"), "error": str(exc)}
                return {"ok": True, "disclosure": disc}
            if action in ("compile_report", "engagement_gates"):
                try:
                    compiled = compile_multi_substrate_report(
                        output_dir,
                        args.get("findings") or (),
                        engagement=str(args.get("engagement") or repo.name or "engagement"),
                        validated_findings=args.get("validated_findings") or (),
                        intake=args.get("intake"),
                        engagement_terms=args.get("engagement_terms"),
                        signoff=args.get("signoff"),
                        feed_tlp_ceiling=str(args.get("feed_tlp_ceiling") or "TLP:RED"),
                        age_recipients=args.get("age_recipients") or (),
                        repo=repo,
                    )
                except (TlpCeilingViolation, ValueError) as exc:
                    return {"ok": False, "code": getattr(exc, "code", "REPORT_ERROR"), "error": str(exc)}
                return {"ok": True, **compiled}

        if tool == "verify_remediation_and_monitor":
            repo = self._resolve_repo(args)
            facts_dir = output_dir / "p1_fingerprinting" / "facts"
            if action == "remediation_check":
                bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
                res = run_multi_substrate_remediation_check(
                    output_dir,
                    finding=args.get("finding") or {},
                    patch_diff=str(args.get("patch_diff") or ""),
                    fact_bundle=bundle,
                    repo=repo if repo.is_dir() else None,
                    p6_pocs=args.get("p6_pocs") or (),
                    laplace_transcripts=args.get("laplace_transcripts") or (),
                    p5_invariants=args.get("p5_invariants") or (),
                )
                return {"ok": bool(res.get("passed")), **res}
            if action == "remediation_review":
                bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
                res = run_multi_substrate_remediation_review(
                    output_dir,
                    findings=args.get("findings") or (),
                    patches=args.get("patches") or {},
                    fact_bundle=bundle,
                    repo=repo if repo.is_dir() else None,
                    p6_pocs_by_finding=args.get("p6_pocs_by_finding"),
                    laplace_by_finding=args.get("laplace_by_finding"),
                    invariants_by_finding=args.get("invariants_by_finding"),
                )
                return {"ok": res["failedCount"] == 0, **res}
            if action == "prepare_rootcause_verdicts":
                res = prepare_multi_substrate_rootcause_verdicts(
                    output_dir,
                    remediation=args.get("remediation") or {},
                    triaged_findings=args.get("triaged_findings") or {},
                    repo=repo,
                    skip_tools=True,
                )
                return {"ok": True, **res}
            if action == "apply_rootcause_verdicts":
                try:
                    res = apply_multi_substrate_rootcause_verdicts(
                        output_dir,
                        args.get("proposals") or {},
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": True, **res}
            if action == "autofix_patch":
                raw_sources = args.get("sources") or ()
                sources = [(str(item[0]), str(item[1])) for item in raw_sources if len(item) >= 2]
                res = build_multi_substrate_autofix_patch(
                    args.get("findings") or (),
                    sources,
                    output_dir=output_dir,
                )
                return {"ok": True, **res}
            if action == "remediation_finalize":
                res = finalize_multi_substrate_remediation(
                    output_dir,
                    args.get("review_result") or {},
                )
                return {"ok": True, **res}
            if action == "monitor_compile":
                try:
                    res = compile_multi_substrate_monitors(
                        args.get("specs") or (),
                        output_dir=output_dir,
                    )
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
                return {"ok": True, **res}
            if action == "monitor_dryrun_replay":
                res = monitor_dryrun_replay(
                    args.get("monitors") or (),
                    exploit_traces=args.get("exploit_traces") or (),
                    benign_traces=args.get("benign_traces") or (),
                    output_dir=output_dir,
                )
                return {"ok": bool(res.get("allPassed")), **res}
            if action == "monitor_placement":
                try:
                    res = place_verified_monitors(
                        args.get("monitors") or (),
                        flows=args.get("flows") or (),
                        dryrun_report=args.get("dryrun_report"),
                        budget=int(args.get("budget") or 10),
                        strict=bool(args.get("strict", True)),
                        use_logos=bool(args.get("use_logos", False)),
                        output_dir=output_dir,
                    )
                except UnverifiedMonitorError as exc:
                    return {
                        "ok": False,
                        "code": exc.code,
                        "error": str(exc),
                        "rejectedMonitorIds": list(exc.rejected_ids),
                    }
                return {"ok": True, **res}
            if action == "reaudit_delta":
                bundle = FactBundle.load_parquet(facts_dir) if facts_dir.is_dir() else default_registry().extract_all_facts(repo)
                res = run_cross_language_reaudit_delta(
                    bundle,
                    changed_files=args.get("changed_files") or (),
                    changed_symbols=args.get("changed_symbols") or (),
                    changes=args.get("changes") or (),
                    in_scope=args.get("in_scope"),
                    baseline_findings=args.get("baseline_findings") or (),
                    current_findings=args.get("current_findings") or (),
                    baseline_ref=str(args.get("baseline_ref") or ""),
                    repo_label=str(repo),
                    output_dir=output_dir,
                )
                return {"ok": True, **res}

        # Fallback acknowledgement when action is omitted
        return {
            "ok": True,
            "namespace": tool,
            "action": action or "ready",
            "phase": self._resolve_phase(tool, args),
            "outputDir": str(output_dir),
        }

    def handle_jsonrpc(
        self,
        body: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Handle a JSON-RPC 2.0 MCP request (``initialize``, ``tools/list``, ``tools/call``)."""
        req_id = body.get("id")
        method = str(body.get("method") or "")
        raw_params = body.get("params")
        params: Mapping[str, Any] = raw_params if isinstance(raw_params, Mapping) else {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "basanos-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }
        if method == "tools/call":
            name = str(params.get("name") or "")
            arguments = params.get("arguments") if isinstance(params.get("arguments"), Mapping) else {}
            meta = params.get("_meta") if isinstance(params.get("_meta"), Mapping) else None
            result = self.call_tool(name, arguments, meta=meta, headers=headers)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
                    "structuredContent": result,
                    "isError": not bool(result.get("ok", True)),
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def create_basanos_mcp_app(server: BasanosMcpServer) -> Starlette:
    """Build the Starlette ASGI app for ``basanos-mcp`` (:8600)."""

    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok", "server": "basanos-mcp", "port": PORT})

    async def mcp_endpoint(request: Request) -> Response:
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"error": "invalid JSON"}, status_code=400)
        if not isinstance(body, Mapping):
            return JSONResponse({"error": "JSON-RPC payload must be an object"}, status_code=400)
        resp = server.handle_jsonrpc(body, headers=dict(request.headers))
        return JSONResponse(resp)

    async def tool_endpoint(request: Request) -> Response:
        tool_name = request.path_params["name"]
        try:
            body = await request.json()
        except ValueError:
            body = {}
        if not isinstance(body, Mapping):
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400)
        resp = server.call_tool(tool_name, body, headers=dict(request.headers))
        status = (
            409
            if resp.get("code") == PHASE_ORDER_VIOLATION or resp.get("statusCode") == 409
            else 200
        )
        return JSONResponse(resp, status_code=status)

    return Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/mcp", mcp_endpoint, methods=["POST"]),
            Route("/v1/tools/{name}", tool_endpoint, methods=["POST"]),
        ]
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="basanos-mcp", description=__doc__)
    parser.add_argument("--host", default=os.environ.get("BASANOS_MCP_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("BASANOS_MCP_PORT", str(PORT)))
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(os.environ.get("BASANOS_MCP_WORKSPACE", ".")),
    )
    parser.add_argument(
        "--strict-toolchain", action="store_true",
        help="Do not start when souffle or logos is missing "
             "(also: AUDIT_CORE_STRICT_TOOLCHAIN=1)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    opts = parse_args(argv)
    try:
        require_strict_toolchain(opts.strict_toolchain)
    except ToolchainGap as exc:
        raise SystemExit(f"error: {exc}") from None
    if souffle_aot.cache_dir() is not None:
        for name, problem in souffle_aot.precompile().items():
            if problem:
                logger.warning("no native Datalog binary for %s: %s", name, problem)
    server = BasanosMcpServer(workspace=opts.workspace)
    app = create_basanos_mcp_app(server)
    uvicorn.run(app, host=opts.host, port=opts.port, access_log=False)


if __name__ == "__main__":
    main()
