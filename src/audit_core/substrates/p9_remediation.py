"""Multi-substrate Phase 9 root-cause remediation, variant sweep & autofix (BASANOS-251).

Implements ADR-0015 Wave G (`BASANOS-251`):
- Multi-substrate ``remediation_check``: replays minimized ``p6`` PoCs,
  ``.laplace`` transcripts, and ``p5`` invariants against the fixed codebase.
- Multi-substrate ``remediation_review``: auto-invokes
  :func:`audit_core.agent_tools.variant_sweep.semantic_variant_sweep` across
  ``basanos.facts-v1`` to detect unpatched sibling endpoints/handlers and
  distinguish true ``root_cause_fix`` patches from brittle
  ``compensating_control`` symptom masks.
- Sabotage gate: patching a symptom (e.g., adding a rate limit instead of
  fixing an authz bypass) while leaving 1 sibling endpoint vulnerable fails
  ``remediation_check`` and flags ``compensating_control`` naming the exact
  unpatched sibling ``file:line``.
- ``prepare_multi_substrate_rootcause_verdicts`` /
  ``apply_multi_substrate_rootcause_verdicts`` wrapping
  :mod:`audit_core.phases.p9_remediation.fix_verdict_proposals`.
- ``build_multi_substrate_autofix_patch`` distinguishing ``root_cause_fix``
  diffs from ``compensating_control`` suggestions.
"""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core import phase_closure as pc
from audit_core.agent_tools.variant_sweep import semantic_variant_sweep
from audit_core.artifact_io import atomic_write_text
from audit_core.facts.schema import FactBundle
from audit_core.phases.p9_remediation.autofix_patch import build_autofix_patch as _legacy_autofix
from audit_core.phases.p9_remediation.fix_verdict_proposals import (
    apply_rootcause_verdicts as _legacy_apply_verdicts,
)
from audit_core.phases.p9_remediation.fix_verdict_proposals import (
    prepare_rootcause_verdict_tasks as _legacy_prepare_verdicts,
)

FIX_ROOT_CAUSE = "root_cause_fix"
FIX_COMPENSATING_CONTROL = "compensating_control"
FIX_INCOMPLETE_SIBLINGS = "incomplete_sibling_fix"
FIX_UNRESOLVED = "unresolved"

#: Patterns indicating a patch added a symptom mask rather than fixing the root cause.
_COMPENSATING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rate_limit", re.compile(r"\b(?:rate_?limit|throttle|limiter|slowapi|bucket4j|RateLimiter)\b", re.IGNORECASE)),
    ("sleep_backoff", re.compile(r"\b(?:time\.sleep|asyncio\.sleep|thread::sleep|Thread\.sleep)\b")),
    ("swallow_exception", re.compile(r"\bexcept\s*(?:Exception)?\s*:\s*(?:pass|return\s+None)\b")),
    ("waf_header_mask", re.compile(r"\b(?:x-forwarded-for|waf_block|ip_blacklist|denylist)\b", re.IGNORECASE)),
    ("log_only_guard", re.compile(r"\b(?:logger\.warn|log::warn|console\.warn)\b")),
)

#: Patterns indicating a real structural root-cause fix for authz/bounds/tenant/safety classes.
_ROOT_CAUSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("authz_guard", re.compile(r"(?:@(?:require_auth|PreAuthorize|Secured|RolesAllowed|login_required)|Depends\s*\(\s*[A-Za-z_]*auth|verify_permission|check_authz|onlyOwner|require\s*\(\s*msg\.sender)", re.IGNORECASE)),
    ("tenant_rls", re.compile(r"(?:WHERE\s+.*tenant_id|WHERE\s+.*owner_id|ENABLE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY)", re.IGNORECASE)),
    ("checked_arith", re.compile(r"\b(?:checked_add|checked_sub|checked_mul|saturating_add|SafeMath|overflow_check)\b")),
    ("fsync_barrier", re.compile(r"\b(?:sync_all|fsync|fdatasync|O_SYNC|memory_order_seq_cst|Ordering::SeqCst)\b")),
    ("bounds_validation", re.compile(r"\b(?:validate_|sanitize_|canonicalize|realpath|bounds_check|len\(\)\s*<)\b")),
)


def classify_patch_diff(
    patch_diff: str,
    *,
    root_cause_class: str = "",
) -> dict[str, Any]:
    """Classify a unified patch diff as ``root_cause_fix`` vs. ``compensating_control``."""
    added_lines = [
        line[1:]
        for line in str(patch_diff or "").splitlines()
        if line.startswith("+") and not line.startswith("+++")
    ]
    added_text = "\n".join(added_lines)

    comp_hits = [name for name, pat in _COMPENSATING_PATTERNS if pat.search(added_text)]
    root_hits = [name for name, pat in _ROOT_CAUSE_PATTERNS if pat.search(added_text)]

    # If the root cause is authz/access-control and the patch only adds a rate limit/sleep/WAF -> compensating_control
    rc_lower = str(root_cause_class or "").lower()
    authz_issue = any(
        tok in rc_lower for tok in ("auth", "access", "bypass", "idor", "rls", "tenant", "privilege", "permission")
    )

    if comp_hits and not root_hits:
        classification = FIX_COMPENSATING_CONTROL
        reason = (
            f"patch introduces symptom-masking control(s) ({', '.join(comp_hits)}) "
            f"without addressing underlying {root_cause_class or 'root cause'}"
        )
    elif authz_issue and "authz_guard" not in root_hits and "tenant_rls" not in root_hits:
        classification = FIX_COMPENSATING_CONTROL if comp_hits else FIX_UNRESOLVED
        reason = (
            "authz/access-control defect patched without adding an authorization or RLS check"
            + (f" (only added {', '.join(comp_hits)})" if comp_hits else "")
        )
    elif root_hits:
        classification = FIX_ROOT_CAUSE
        reason = f"patch adds structural root-cause enforcement ({', '.join(root_hits)})"
    else:
        classification = FIX_UNRESOLVED
        reason = "patch diff shows neither a recognizable root-cause guard nor a verified structural fix"

    return {
        "classification": classification,
        "compensatingSignals": comp_hits,
        "rootCauseSignals": root_hits,
        "reason": reason,
    }


def _replay_poc_check(
    poc: Mapping[str, Any],
    *,
    runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    if runner is not None:
        raw = dict(runner(poc))
        neutralized = bool(raw.get("neutralized", not raw.get("exploitReproduced", False)))
        return {
            "id": str(poc.get("id") or poc.get("findingId") or "poc"),
            "kind": str(poc.get("kind") or "p6_poc"),
            "neutralized": neutralized,
            "exploitReproduced": not neutralized,
            "details": raw,
        }
    # Deterministic replay from pre-recorded verification results / transcript state
    reproduced = bool(poc.get("exploitReproduced", poc.get("exploitStillWorks", False)))
    return {
        "id": str(poc.get("id") or poc.get("findingId") or "poc"),
        "kind": str(poc.get("kind") or "p6_poc"),
        "neutralized": not reproduced,
        "exploitReproduced": reproduced,
    }


def _replay_laplace_transcript(transcript: Mapping[str, Any]) -> dict[str, Any]:
    epochs_diverged = int(transcript.get("epochs_diverged", transcript.get("epochsDiverged", 0)))
    crash_reproduced = bool(
        transcript.get("crashReproduced", transcript.get("exploitReproduced", False))
    )
    deterministic = epochs_diverged == 0
    return {
        "id": str(transcript.get("id") or "laplace-transcript"),
        "epochsDiverged": epochs_diverged,
        "deterministic": deterministic,
        "neutralized": deterministic and not crash_reproduced,
        "crashReproduced": crash_reproduced,
    }


def _replay_p5_invariant(inv: Mapping[str, Any]) -> dict[str, Any]:
    held = bool(inv.get("holds", inv.get("passed", True)))
    return {
        "id": str(inv.get("id") or inv.get("name") or "invariant"),
        "holds": held,
        "status": "pass" if held else "fail",
    }


def run_multi_substrate_remediation_check(
    output_dir: Path,
    *,
    finding: Mapping[str, Any],
    patch_diff: str = "",
    fact_bundle: FactBundle | None = None,
    repo: Path | None = None,
    p6_pocs: Sequence[Mapping[str, Any]] = (),
    laplace_transcripts: Sequence[Mapping[str, Any]] = (),
    p5_invariants: Sequence[Mapping[str, Any]] = (),
    poc_runner: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Run multi-substrate ``remediation_check`` replaying PoCs, `.laplace` transcripts,
    ``p5`` invariants, patch root-cause analysis, and sibling variant sweep.

    Sabotage gate (BASANOS-251): patching a symptom (adding a rate limit instead of
    fixing an authz bypass) while leaving 1 sibling endpoint vulnerable fails
    ``remediation_check`` (``passed == False``) and flags ``compensating_control``
    naming the exact unpatched sibling ``file:line``.
    """
    fid = str(finding.get("id") or finding.get("findingId") or "F-001")
    root_cause_class = str(
        finding.get("rootCause") or finding.get("bugClass") or finding.get("title") or ""
    )

    poc_results = [_replay_poc_check(p, runner=poc_runner) for p in p6_pocs]
    laplace_results = [_replay_laplace_transcript(t) for t in laplace_transcripts]
    inv_results = [_replay_p5_invariant(i) for i in p5_invariants]

    patch_eval = classify_patch_diff(patch_diff, root_cause_class=root_cause_class)

    # Auto-invoke semantic_variant_sweep across basanos.facts-v1 / repo to detect unpatched siblings
    sweep: dict[str, Any] | None = None
    unpatched_siblings: list[dict[str, Any]] = []
    if fact_bundle is not None or repo is not None:
        bundle = fact_bundle or FactBundle()
        sweep = semantic_variant_sweep(
            bundle,
            repo=repo,
            seed_symbol=str(finding.get("symbol") or finding.get("function") or ""),
            seed_file=str(finding.get("file") or ""),
            seed_line=int(finding["line"]) if finding.get("line") is not None else None,
            patch_diff=patch_diff,
        )
        for out in sweep.get("outliers") or ():
            file_rel = str(out.get("file") or "")
            line_no = int(out.get("lineStart") or 0)
            unpatched_siblings.append({
                "symbol": str(out.get("name") or ""),
                "file": file_rel,
                "line": line_no,
                "location": f"{file_rel}:{line_no}",
                "route": str(out.get("route") or ""),
                "missingGuards": list(out.get("missingGuards") or ()),
            })

    all_pocs_neutralized = all(r["neutralized"] for r in poc_results)
    all_laplace_neutralized = all(r["neutralized"] for r in laplace_results)
    all_invariants_hold = all(r["holds"] for r in inv_results)

    classification = str(patch_eval["classification"])
    if classification == FIX_ROOT_CAUSE and unpatched_siblings:
        classification = FIX_INCOMPLETE_SIBLINGS

    compensating_detected = classification == FIX_COMPENSATING_CONTROL
    failure_reasons: list[str] = []
    if not all_pocs_neutralized:
        failure_reasons.append("p6_poc_still_reproduces")
    if not all_laplace_neutralized:
        failure_reasons.append("laplace_transcript_still_fails")
    if not all_invariants_hold:
        failure_reasons.append("p5_invariant_broken")
    if compensating_detected:
        failure_reasons.append(FIX_COMPENSATING_CONTROL)
    if unpatched_siblings:
        failure_reasons.append(
            "unpatched_siblings:" + ",".join(s["location"] for s in unpatched_siblings)
        )
    if classification == FIX_UNRESOLVED and patch_diff:
        failure_reasons.append("unresolved_root_cause")

    passed = (
        all_pocs_neutralized
        and all_laplace_neutralized
        and all_invariants_hold
        and not compensating_detected
        and not unpatched_siblings
        and (classification == FIX_ROOT_CAUSE or not patch_diff)
    )

    result: dict[str, Any] = {
        "schema": "basanos.p9-remediation-check/v1",
        "findingId": fid,
        "substrate": str(finding.get("substrate") or "app_service"),
        "status": "pass" if passed else "fail",
        "passed": passed,
        "classification": classification,
        "compensatingControlDetected": compensating_detected,
        "patchAnalysis": patch_eval,
        "pocReplay": {
            "count": len(poc_results),
            "allNeutralized": all_pocs_neutralized,
            "results": poc_results,
        },
        "laplaceReplay": {
            "count": len(laplace_results),
            "allNeutralized": all_laplace_neutralized,
            "results": laplace_results,
        },
        "invariantReplay": {
            "count": len(inv_results),
            "allHold": all_invariants_hold,
            "results": inv_results,
        },
        "unpatchedSiblingCount": len(unpatched_siblings),
        "unpatchedSiblings": unpatched_siblings,
        "unpatchedSiblingLocations": [s["location"] for s in unpatched_siblings],
        "failureReasons": failure_reasons,
        "variantSweep": sweep,
    }

    p9_dir = Path(output_dir) / "p9_remediation"
    p9_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p9_dir / f"remediation-check-{fid}.json",
        json.dumps(result, indent=2, sort_keys=True) + "\n",
    )
    if record_ledger:
        pc.record_run(Path(output_dir), "remediation_check", via="p9_remediation")
    return result


def run_multi_substrate_remediation_review(
    output_dir: Path,
    *,
    findings: Sequence[Mapping[str, Any]],
    patches: Mapping[str, str],
    fact_bundle: FactBundle,
    repo: Path | None = None,
    p6_pocs_by_finding: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    laplace_by_finding: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    invariants_by_finding: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Run ``remediation_review`` over all findings, auto-invoking ``semantic_variant_sweep``."""
    reviews: list[dict[str, Any]] = []
    for f in findings:
        fid = str(f.get("id") or f.get("findingId") or "")
        if not fid:
            continue
        check = run_multi_substrate_remediation_check(
            output_dir,
            finding=f,
            patch_diff=str(patches.get(fid, "")),
            fact_bundle=fact_bundle,
            repo=repo,
            p6_pocs=(p6_pocs_by_finding or {}).get(fid, ()),
            laplace_transcripts=(laplace_by_finding or {}).get(fid, ()),
            p5_invariants=(invariants_by_finding or {}).get(fid, ()),
            record_ledger=False,
        )
        reviews.append(check)

    payload: dict[str, Any] = {
        "schema": "basanos.p9-remediation-review/v1",
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "totalReviewed": len(reviews),
        "passedCount": sum(1 for r in reviews if r["passed"]),
        "failedCount": sum(1 for r in reviews if not r["passed"]),
        "compensatingControlCount": sum(
            1 for r in reviews if r["compensatingControlDetected"]
        ),
        "unpatchedSiblingTotal": sum(int(r["unpatchedSiblingCount"]) for r in reviews),
        "reviews": reviews,
    }
    p9_dir = Path(output_dir) / "p9_remediation"
    p9_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p9_dir / "remediation-review.json",
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )
    if record_ledger:
        pc.record_run(Path(output_dir), "remediation_review", via="p9_remediation")
    return payload


def prepare_multi_substrate_rootcause_verdicts(
    output_dir: Path,
    *,
    remediation: dict[str, Any],
    triaged_findings: dict[str, Any],
    repo: Path,
    skip_tools: bool = True,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Prepare root-cause verdict tasks via existing p9 handshake."""
    p9_dir = Path(output_dir) / "p9_remediation"
    res = _legacy_prepare_verdicts(
        remediation,
        triaged_findings,
        repo=repo,
        skip_tools=skip_tools,
        output_dir=p9_dir,
    )
    if record_ledger:
        pc.record_run(Path(output_dir), "prepare_rootcause_verdicts", via="p9_remediation")
    return res


def apply_multi_substrate_rootcause_verdicts(
    output_dir: Path,
    proposals: object,
    *,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Apply root-cause verdict proposals to durable ``rootcause-verdicts.json`` overlay."""
    p9_dir = Path(output_dir) / "p9_remediation"
    res = _legacy_apply_verdicts(proposals, output_dir=p9_dir)
    if record_ledger:
        pc.record_run(Path(output_dir), "apply_rootcause_verdicts", via="p9_remediation")
    return res


def build_multi_substrate_autofix_patch(
    findings: Sequence[Mapping[str, Any]],
    sources: Sequence[tuple[str, str]],
    *,
    output_dir: Path | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Generate mechanical root-cause unified diffs across EVM, Python, Rust, and K8s YAML.

    Explicitly tags every emitted patch with ``fixKind`` (``root_cause_fix`` vs.
    ``compensating_control``) and never auto-applies patches to disk.
    """
    source_map = dict(sources)
    patches: list[dict[str, Any]] = []

    # 1. Run existing EVM autofix rules when Solidity files are present
    sol_sources = [(p, t) for p, t in sources if p.endswith(".sol")]
    if sol_sources:
        evm_res = _legacy_autofix({"findings": [dict(f) for f in findings]}, sol_sources, skip_tools=True)
        for fp in evm_res.patches:
            patches.append({
                "file": fp.file,
                "substrate": "evm_protocol",
                "rulesApplied": list(fp.rulesApplied),
                "fixKind": FIX_ROOT_CAUSE,
                "diff": fp.diff,
                "appliedToDisk": False,
            })

    # 2. Multi-substrate mechanical root-cause rewrites
    for f in findings:
        rel = str(f.get("file") or "")
        if not rel or rel not in source_map:
            continue
        original = source_map[rel]
        updated = original
        rules_applied: list[str] = []
        substrate = str(f.get("substrate") or "")
        title_blob = " ".join(
            str(f.get(k) or "") for k in ("title", "rootCause", "description", "bugClass")
        ).lower()

        if rel.endswith(".py") and any(k in title_blob for k in ("auth", "missing guard", "bypass")):
            guard_dec = str(f.get("expectedGuard") or "@require_auth")
            fn_name = str(f.get("symbol") or f.get("function") or "")
            if fn_name and guard_dec not in original:
                pattern = re.compile(rf"(^([ \t]*)(?:async\s+)?def\s+{re.escape(fn_name)}\s*\()", re.MULTILINE)
                if pattern.search(updated):
                    updated = pattern.sub(rf"\2{guard_dec}\n\1", updated, count=1)
                    rules_applied.append("python-add-missing-authz-decorator")
                    substrate = substrate or "app_service"

        elif rel.endswith((".yaml", ".yml")) and "privileged" in title_blob:
            if "privileged: true" in updated:
                updated = updated.replace("privileged: true", "privileged: false")
                rules_applied.append("k8s-disable-privileged-container")
                substrate = substrate or "infra_policy"

        elif rel.endswith(".rs") and "overflow" in title_blob:
            # Replace unchecked `+` inside add helper with `.checked_add(...)`
            m_add = re.search(r"\b([a-z_][a-z0-9_]*)\s*\+\s*([a-z_][a-z0-9_]*)\b", updated)
            if m_add:
                updated = updated[: m_add.start()] + f"{m_add.group(1)}.checked_add({m_add.group(2)}).expect(\"overflow\")" + updated[m_add.end() :]
                rules_applied.append("rust-checked-arithmetic")
                substrate = substrate or "systems_native"

        if updated != original and rules_applied:
            diff = "".join(
                difflib.unified_diff(
                    original.splitlines(keepends=True),
                    updated.splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                )
            )
            cls = classify_patch_diff(diff, root_cause_class=title_blob)
            patches.append({
                "file": rel,
                "findingId": str(f.get("id") or f.get("findingId") or ""),
                "substrate": substrate or "app_service",
                "rulesApplied": rules_applied,
                "fixKind": cls["classification"],
                "diff": diff,
                "appliedToDisk": False,
            })

    payload: dict[str, Any] = {
        "schema": "basanos.p9-autofix-patch/v2",
        "status": "run" if patches else "no_applicable_rules",
        "filesPatched": len(patches),
        "appliedToDisk": False,
        "patches": patches,
    }
    if output_dir is not None:
        p9_dir = Path(output_dir) / "p9_remediation"
        p9_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p9_dir / "autofix-patch.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        if record_ledger:
            pc.record_run(Path(output_dir), "autofix_patch", via="p9_remediation")
    return payload


def finalize_multi_substrate_remediation(
    output_dir: Path,
    review_result: Mapping[str, Any],
    *,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Emit canonical ``p9_remediation/remediation.json`` with per-finding disposition & residual risk."""
    fixes: list[dict[str, Any]] = []
    for row in review_result.get("reviews") or ():
        if not isinstance(row, Mapping):
            continue
        passed = bool(row.get("passed"))
        cls = str(row.get("classification") or FIX_UNRESOLVED)
        if passed and cls == FIX_ROOT_CAUSE:
            disposition = "verified_fixed"
            residual_risk = "none"
        elif cls == FIX_COMPENSATING_CONTROL:
            disposition = "rejected_compensating_control"
            residual_risk = "high"
        elif row.get("unpatchedSiblings"):
            disposition = "rejected_unpatched_siblings"
            residual_risk = "high"
        else:
            disposition = "open_unresolved"
            residual_risk = "high"

        fixes.append({
            "findingId": str(row.get("findingId") or ""),
            "substrate": str(row.get("substrate") or ""),
            "status": "fixed" if passed else "not-fixed",
            "disposition": disposition,
            "classification": cls,
            "residualRisk": residual_risk,
            "unpatchedSiblingLocations": list(row.get("unpatchedSiblingLocations") or ()),
            "failureReasons": list(row.get("failureReasons") or ()),
        })

    payload: dict[str, Any] = {
        "schema": "basanos.p9-remediation/v2",
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "fixes": fixes,
        "summary": {
            "total": len(fixes),
            "verifiedFixed": sum(1 for f in fixes if f["disposition"] == "verified_fixed"),
            "rejected": sum(1 for f in fixes if f["disposition"] != "verified_fixed"),
        },
    }
    p9_dir = Path(output_dir) / "p9_remediation"
    p9_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p9_dir / "remediation.json",
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )
    if record_ledger:
        pc.record_run(Path(output_dir), "remediation_finalize", via="p9_remediation")
    return payload


__all__ = [
    "FIX_COMPENSATING_CONTROL",
    "FIX_INCOMPLETE_SIBLINGS",
    "FIX_ROOT_CAUSE",
    "FIX_UNRESOLVED",
    "apply_multi_substrate_rootcause_verdicts",
    "build_multi_substrate_autofix_patch",
    "classify_patch_diff",
    "finalize_multi_substrate_remediation",
    "prepare_multi_substrate_rootcause_verdicts",
    "run_multi_substrate_remediation_check",
    "run_multi_substrate_remediation_review",
]
