"""
Phase 8A — Automated Report Prep

Fully automated, unattended pre-computation:
  8A.1 — Report Skeleton Generation   (meta block from upstream data)
  8A.2 — Finding ID Assignment         (H-01, M-01, L-01 by severity)
  8A.3 — Finding Template Pre-Fill     (map finding fields to report template)
  8A.4 — Platform Template Selection   (rule-based template choice)
  8A.5 — Submission Order Pre-Sort     (severity + confidence ordering, duplicate flags)

→ returns a ``ReportPrep``; when an ``output_dir`` is given it saves a debug
  copy to ``raw/report-prep-summary.txt``. The canonical ``report-prep.json``
  artefact is written by the CLI / MCP caller.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from audit_core.dedup import merge_findings_by_locus
from audit_core.exploit_chaining import severity_rank
from audit_core.models import (
    FindingIdMapping,
    PreFilledFinding,
    ReportMeta,
    ReportPrep,
    canonical_finding_id,
)
from audit_core.runner import log, save_raw

PHASE = "8A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 8A.1  Report Skeleton Generation ────────────────────────────────────


def generate_report_skeleton(
    scope: dict,
    fingerprint: dict,
    test_results: dict,
) -> ReportMeta:
    """8A.1 — Build the report meta block from upstream JSON data."""
    target = scope.get("target") or {}

    # Commit hash
    commit_hash = (
        (target.get("commit") if isinstance(target, dict) else "")
        or scope.get("commitHash")
        or scope.get("commit")
        or (target.get("commitHash") if isinstance(target, dict) else "")
        or ""
    )

    # Platform
    platform = (
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or ""
    ).strip()

    # Scope descriptor
    scope_desc = ""
    if isinstance(target, dict):
        scope_desc = (
            target.get("repository")
            or target.get("name")
            or target.get("description")
            or target.get("repo")
            or ""
        )
    if isinstance(target, str):
        scope_desc = target

    # Tools used — collect from test results proven properties
    tools: list[str] = []
    seen_tools: set[str] = set()
    for prop in test_results.get("provenProperties") or []:
        if isinstance(prop, dict):
            tool = (prop.get("tool") or prop.get("name") or "").strip()
            if tool and tool.lower() not in seen_tools:
                tools.append(tool)
                seen_tools.add(tool.lower())
    # Also check top-level tools list
    for t in test_results.get("tools") or test_results.get("toolsUsed") or []:
        if isinstance(t, str) and t.strip() and t.strip().lower() not in seen_tools:
            tools.append(t.strip())
            seen_tools.add(t.strip().lower())

    # Methodology
    methodology = ""
    fp_method = fingerprint.get("methodology") or fingerprint.get("approach") or ""
    if isinstance(fp_method, str):
        methodology = fp_method.strip()
    elif isinstance(fp_method, list):
        methodology = "; ".join(str(m) for m in fp_method if m)

    # Coverage & Limitations (#1279) — when the dynamic-analysis artefact was
    # degraded (test runners skipped/absent) *and* produced nothing, the absence
    # of violations/proven properties is "unknown", not a clean pass. Surface
    # that in the report rather than letting emptiness read as a positive result.
    coverage_limitations: list[str] = []
    dyn_empty = not (
        test_results.get("violations") or test_results.get("provenProperties")
    )
    if test_results.get("degraded") and dyn_empty:
        coverage_limitations.append(
            "Dynamic analysis did not run (test runners skipped or absent): the "
            "absence of property violations and proven properties is unverified, "
            "not a clean result."
        )

    meta = ReportMeta(
        commitHash=commit_hash,
        platform=platform,
        scope=scope_desc,
        auditor="",
        date=date.today().isoformat(),
        toolsUsed=tools,
        methodology=methodology,
        coverageLimitations=coverage_limitations,
    )

    _log("generated report skeleton")
    return meta


# ── 8A.2  Finding ID Assignment ─────────────────────────────────────────

_SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

_SEVERITY_PREFIX: dict[str, str] = {
    "Critical": "C",
    "High": "H",
    "Medium": "M",
    "Low": "L",
    "Informational": "I",
}


def assign_finding_ids(
    triaged_findings: list[dict],
) -> list[FindingIdMapping]:
    """8A.2 — Auto-assign platform-style IDs grouped by severity."""
    # Group by severity
    groups: dict[str, list[dict]] = {s: [] for s in _SEVERITY_ORDER}

    for f in triaged_findings:
        sev = (f.get("severity") or f.get("typicalSeverity") or "").strip()
        # Normalise to title case
        sev_norm = sev.capitalize() if sev else ""
        # Match against known severities
        matched = False
        for known in _SEVERITY_ORDER:
            if sev_norm.lower() == known.lower():
                groups[known].append(f)
                matched = True
                break
        if not matched:
            # Unknown severity → put in Informational
            groups["Informational"].append(f)

    # Sort within each group: confidence desc, then title asc
    def _sort_key(f: dict) -> tuple[int, str]:
        conf = (f.get("confidence") or f.get("autoConfidence") or "").lower()
        conf_rank = {"high": 0, "medium": 1, "low": 2}.get(conf, 3)
        title = (f.get("title") or "").lower()
        return (conf_rank, title)

    mappings: list[FindingIdMapping] = []

    for sev in _SEVERITY_ORDER:
        items = groups[sev]
        items.sort(key=_sort_key)
        prefix = _SEVERITY_PREFIX[sev]
        for idx, f in enumerate(items, start=1):
            fid = canonical_finding_id(f)
            assigned = f"{prefix}-{idx:02d}"
            mappings.append(FindingIdMapping(
                findingId=fid,
                assignedId=assigned,
                severity=sev,
                title=f.get("title", ""),
            ))

    _log(f"assigned {len(mappings)} finding IDs")
    return mappings


# ── 8A.3  Finding Template Pre-Fill ─────────────────────────────────────


def prefill_finding_templates(
    triaged_findings: list[dict],
    id_mappings: list[FindingIdMapping],
) -> list[PreFilledFinding]:
    """8A.3 — Pre-populate report template fields from triaged findings."""
    # Build id → assigned mapping
    id_to_assigned: dict[str, FindingIdMapping] = {}
    for m in id_mappings:
        if m.findingId:
            id_to_assigned[m.findingId] = m

    results: list[PreFilledFinding] = []

    for f in triaged_findings:
        fid = canonical_finding_id(f)
        mapping = id_to_assigned.get(fid)
        assigned_id = mapping.assignedId if mapping else ""
        sev = mapping.severity if mapping else (f.get("severity") or "")

        confidence = (
            f.get("confidence")
            or f.get("autoConfidence")
            or (f.get("confidenceScore") or {}).get("autoConfidence", "")
        )

        # TriagedFinding carries its PoC location in poc.file (a
        # TriagedPoCInfo dict {file,command,expectedOutput}); there is no
        # affectedCode field, so the nearest real source is poc.file.
        poc = f.get("poc")
        poc_file = poc.get("file", "") if isinstance(poc, dict) else (poc or "")

        # 7C.1 carries the scenario/precondition content in `assumptions` (a
        # list); `conditions` (str) is a secondary carrier. Neither
        # `attackScenario` nor `preconditions` exists on TriagedFinding.
        assumptions = f.get("assumptions")
        assumptions_text = (
            "; ".join(str(a) for a in assumptions if a)
            if isinstance(assumptions, list) else ""
        )

        results.append(PreFilledFinding(
            assignedId=assigned_id,
            title=f.get("title", ""),
            severity=sev,
            confidence=confidence,
            affectedCode=f.get("affectedCode") or poc_file,
            rootCause=f.get("rootCause", ""),
            attackScenario=(
                f.get("attackScenario") or assumptions_text
                or f.get("conditions") or ""
            ),
            impact=f.get("impact", ""),
            poc=poc_file,
            # recommendation has no upstream source on TriagedFinding or
            # ValidatedFinding — 8C / the LLM writer owns this field.
            recommendation=f.get("recommendation", ""),
            # Carry the upstream identity so 8B/8C join on a stable id without
            # re-deriving the assignedId → findingId map (root cause of #1201).
            # `fid` is the triaged/candidate id; `sourceId` the original source
            # id (present on TriagedFinding/ValidatedFinding). (#1281)
            findingId=fid,
            sourceId=f.get("sourceId", ""),
            # Carry the vulnerability class so 8C can derive CWE/SWC tags
            # (8A.6) without re-inferring from prose. (#1208)
            classification=f.get("classification", ""),
            # Carry the cross-tier merge provenance so the report shows one
            # finding backed by the union of static/manual/dynamic evidence and
            # never re-lists the collapsed duplicates. (#1305)
            mergedFrom=list(f.get("mergedFrom") or []),
        ))

    _log(f"pre-filled {len(results)} finding templates")
    return results


# ── 8A.4  Platform Template Selection ───────────────────────────────────

_PLATFORM_TEMPLATES: dict[str, str] = {
    "code4rena": "markdown-c4",
    "c4": "markdown-c4",
    # Cantina/CodeHawks/Hats each have their own report format, not C4's. (#1209)
    "cantina": "markdown-cantina",
    "codehawks": "markdown-codehawks",
    "hats": "markdown-hats",
    "sherlock": "markdown-sherlock",
    "immunefi": "impact-first-immunefi",
    "private": "pdf-private",
}

_DEFAULT_TEMPLATE = "markdown-generic"


def select_platform_template(scope: dict) -> str:
    """8A.4 — Select report format template based on platform."""
    platform = (
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or ""
    ).lower().strip()
    template = _PLATFORM_TEMPLATES.get(platform, "")
    if not template:
        template = _DEFAULT_TEMPLATE
    _log(f"selected template '{template}' for platform '{platform or 'unknown'}'")
    return template


# ── 8A.5  Submission Order Pre-Sort ─────────────────────────────────────

_LOW_VALUE_PATTERNS = frozenset({
    "zero-address", "zero address", "address(0)",
    "missing event", "event emission",
    "floating pragma",
    "unused variable", "unused import",
    "magic number",
})


def _phrase_boundary_re(phrase: str) -> re.Pattern[str]:
    """Compile a phrase into a boundary-aware, case-insensitive matcher.

    Bare substring containment mis-fires: ``"zero address"`` matches inside
    ``"non-zero address"``. Requiring the phrase not be flanked by a word
    character or hyphen (where it begins/ends with a word char) blocks the
    ``non-`` / ``un-`` negation prefixes and mid-word matches.
    """
    body = re.escape(phrase)
    prefix = r"(?<![\w-])" if phrase[:1].isalnum() else ""
    suffix = r"(?![\w-])" if phrase[-1:].isalnum() else ""
    return re.compile(prefix + body + suffix, re.IGNORECASE)


_LOW_VALUE_RES: tuple[re.Pattern[str], ...] = tuple(
    _phrase_boundary_re(p) for p in _LOW_VALUE_PATTERNS
)


def _title_similarity(a: str, b: str) -> float:
    """Simple word-overlap similarity between two titles."""
    words_a = set(re.split(r"\W+", a.lower())) - {"", "the", "a", "an", "in", "of", "to", "for", "is"}
    words_b = set(re.split(r"\W+", b.lower())) - {"", "the", "a", "an", "in", "of", "to", "for", "is"}
    if not words_a or not words_b:
        return 0.0
    overlap = words_a & words_b
    return len(overlap) / min(len(words_a), len(words_b))


def presort_submissions(
    id_mappings: list[FindingIdMapping],
    triaged_findings: list[dict],
) -> list[str]:
    """8A.5 — Pre-sort submission order and flag duplicates / low-value."""
    # Build lookup
    finding_map: dict[str, dict] = {}
    for f in triaged_findings:
        fid = canonical_finding_id(f)
        if fid:
            finding_map[fid] = f

    # Sort mappings by severity rank then confidence
    def _sort_key(m: FindingIdMapping) -> tuple[int, int, str]:
        # Canonical ladder, normalised (case + info/informational tolerant): a
        # title-case or lowercase severity can no longer miss the table and
        # silently sort last. Negated because the canonical rank is descending
        # (critical=4) while this pre-sort wants the most severe first.
        sev_rank = -severity_rank(m.severity)
        f = finding_map.get(m.findingId, {})
        conf = (f.get("confidence") or f.get("autoConfidence") or "").lower()
        conf_rank = {"high": 0, "medium": 1, "low": 2}.get(conf, 3)
        return (sev_rank, conf_rank, m.title.lower())

    sorted_mappings = sorted(id_mappings, key=_sort_key)
    order: list[str] = []

    for m in sorted_mappings:
        entry = m.assignedId
        flags: list[str] = []

        # Low calibrated confidence (#1301): route to review rather than ship.
        f = finding_map.get(m.findingId, {})
        conf = (f.get("confidence") or f.get("autoConfidence") or "").lower()
        if conf == "low":
            flags.append("low-confidence-review")

        # Check for low-value patterns
        title_lower = m.title.lower()
        root_lower = (f.get("rootCause") or "").lower()
        combined = f"{title_lower} {root_lower}"
        for rx in _LOW_VALUE_RES:
            if rx.search(combined):
                flags.append("low-value-pattern")
                break

        # Check for potential self-duplicates (title similarity)
        for other in sorted_mappings:
            if other.assignedId == m.assignedId:
                continue
            if _title_similarity(m.title, other.title) >= 0.7:
                flags.append(f"possible-duplicate:{other.assignedId}")
                break

        if flags:
            entry += f" [{'; '.join(flags)}]"

        order.append(entry)

    _log(f"pre-sorted {len(order)} submissions")
    return order


# ── LLM-assisted report draft generation ────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

_REPORT_DRAFT_LLM_SYSTEM = """\
You are a smart-contract security auditor writing finding reports for a \
professional audit.

Given a finding's metadata (title, severity, affected code, root cause) \
and the Solidity source context, generate polished report sections.

Return a JSON object:
{
  "findings": [
    {
      "index": 0,
      "description": "1-2 paragraph description of the vulnerability",
      "impact": "Clear statement of what an attacker can achieve and \
the financial/operational damage",
      "attackScenario": "Step-by-step exploit scenario with concrete \
actions",
      "recommendation": "Specific, actionable fix with code-level guidance"
    }
  ]
}

Guidelines:
- Be precise and technical — reference specific function names, state \
variables, and code paths.
- Description should explain the root cause clearly to someone reading \
the code for the first time.
- Impact should quantify damage where possible (e.g., "drain all vault \
funds", "permanent DoS").
- Attack scenario should be a numbered list of concrete steps.
- Recommendation should include specific code changes, not just "fix the \
bug".
- Use Solidity code snippets in markdown fences where helpful.
- Maintain a professional, neutral tone appropriate for a published audit \
report.
- Do NOT invent code that doesn't exist — only reference what's in the \
source.
"""


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Solidity source for the LLM prompt."""
    source_root = _find_source_root(repo)
    parts: list[str] = []
    total = 0
    for sol in sorted(source_root.rglob("*.sol")):
        if any(p in sol.parts for p in ("node_modules", "lib", "forge-std", "openzeppelin")):
            continue
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        header = f"// ── {sol.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


def generate_report_drafts_llm(
    repo: Path,
    pre_filled: list[PreFilledFinding],
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> int:
    """Generate report draft sections for pre-filled findings via LLM.

    Mutates ``pre_filled`` in place, enriching empty description/impact/
    attackScenario/recommendation fields.  Returns the number of findings
    successfully enriched.
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, skipping report draft generation")
        return 0

    if not pre_filled:
        return 0

    source_text = _collect_sources(repo)
    if not source_text:
        _log("no Solidity sources found for LLM report drafts")
        return 0

    # ── build user prompt ───────────────────────────────────────────────
    findings_block: list[dict] = []
    for idx, pf in enumerate(pre_filled):
        findings_block.append({
            "index": idx,
            "assignedId": pf.assignedId,
            "title": pf.title,
            "severity": pf.severity,
            "affectedCode": pf.affectedCode,
            "rootCause": pf.rootCause,
            "impact": pf.impact,
            "attackScenario": pf.attackScenario,
            "recommendation": pf.recommendation,
        })

    user_parts = [f"## Solidity Source\n\n{source_text}"]

    if fingerprint:
        fp_summary = {
            k: fingerprint[k]
            for k in (
                "protocol", "category", "ercsDetected",
                "compositionModel", "unusualPatterns",
            )
            if k in fingerprint
        }
        if fp_summary:
            user_parts.append(
                "## Fingerprint\n\n```json\n"
                + json.dumps(fp_summary, indent=2)
                + "\n```"
            )

    user_parts.append(
        "## Findings to Draft\n\n```json\n"
        + json.dumps(findings_block, indent=2)[:12000]
        + "\n```"
    )

    user_prompt = "\n\n".join(user_parts)

    try:
        result = complete_json(
            _REPORT_DRAFT_LLM_SYSTEM, user_prompt,
            model=model_for_task("report_drafts"),
        )
    except Exception:
        _log("LLM report draft generation failed")
        return 0

    drafts = result.get("findings", [])
    if not drafts:
        _log("LLM returned no drafts")
        return 0

    # ── map results back ────────────────────────────────────────────────
    enriched = 0
    for draft in drafts:
        idx = draft.get("index")
        if idx is None or not isinstance(idx, int) or idx < 0 or idx >= len(pre_filled):
            continue
        pf = pre_filled[idx]
        changed = False
        for field in ("description", "impact", "attackScenario", "recommendation"):
            val = draft.get(field, "")
            if val and isinstance(val, str):
                # Only overwrite if current value is empty or very short
                current = getattr(pf, field, "")
                if not current or len(current) < 20:
                    setattr(pf, field, val)
                    changed = True
        if changed:
            enriched += 1

    if output_dir:
        save_raw(output_dir, "llm-report-drafts", json.dumps(result, indent=2))

    _log(f"enriched {enriched}/{len(pre_filled)} findings with LLM drafts")
    return enriched


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_automated_report_prep(
    repo: Path,
    triaged_findings: dict,
    scope: dict,
    fingerprint: dict,
    threat_model: dict,
    test_results: dict,
    validated_findings: dict,
    *,
    output_dir: Path | None = None,
    llm: bool = False,
) -> ReportPrep:
    """Phase 8A orchestrator — run all automated report prep modules.

    ``threat_model`` is accepted as part of the documented 8A input set, but
    the system-overview / trust-boundary / assumption enrichment it feeds is
    realised in 8C (``manual_report_writing``); 8A itself does not consume it.
    """
    _log("starting automated report prep")

    # Extract triaged findings list
    findings: list[dict] = []
    for f in triaged_findings.get("findings") or []:
        if isinstance(f, dict):
            findings.append(f)

    # Also check for discarded findings as informational candidates
    for d in validated_findings.get("discarded") or []:
        if isinstance(d, dict):
            did = d.get("id") or d.get("findingId") or d.get("candidateId") or ""
            if did and not any(
                (f.get("findingId") or f.get("id")) == did for f in findings
            ):
                # Treat discarded as Informational. DiscardedCandidate carries
                # its substance in `reason` (id/title/reason/sourcePhase/
                # sourceId); surface it via rootCause so the note is not blank.
                # Build a NEW dict — never mutate the caller's input.
                reason = d.get("reason", "")
                findings.append({
                    **d,
                    "severity": d.get("severity") or "Informational",
                    "rootCause": d.get("rootCause") or reason,
                })

    # Cross-tier dedup/merge — collapse duplicate findings that the static
    # (p3), manual (p4) and dynamic (p5) tiers reported for the same code locus
    # + classification into one finding carrying the union of their evidence,
    # before ids are assigned so counts and H-/M-/L- numbering reflect the true
    # finding set. Different classifications on the same locus stay separate.
    # (#1305)
    pre_merge = len(findings)
    findings = merge_findings_by_locus(findings)
    if len(findings) != pre_merge:
        _log(
            f"── cross-tier dedup: {pre_merge} → {len(findings)} findings "
            f"({pre_merge - len(findings)} merged) ──"
        )

    # 8A.1
    _log("── 8A.1 Report Skeleton Generation ──")
    meta = generate_report_skeleton(scope, fingerprint, test_results)

    # 8A.2
    _log("── 8A.2 Finding ID Assignment ──")
    id_mappings = assign_finding_ids(findings)

    # 8A.3
    _log("── 8A.3 Finding Template Pre-Fill ──")
    pre_filled = prefill_finding_templates(findings, id_mappings)

    # 8A.6 — LLM Report Draft Generation (optional)
    if llm:
        _log("── 8A.6 LLM Report Draft Generation ──")
        generate_report_drafts_llm(
            repo, pre_filled, fingerprint, output_dir=output_dir,
        )

    # 8A.4
    _log("── 8A.4 Platform Template Selection ──")
    platform_template = select_platform_template(scope)

    # 8A.5
    _log("── 8A.5 Submission Order Pre-Sort ──")
    submission_order = presort_submissions(id_mappings, findings)

    result = ReportPrep(
        meta=meta,
        findingIds=id_mappings,
        preFilled=pre_filled,
        platformTemplate=platform_template,
        submissionPreSort=submission_order,
    )

    if output_dir:
        save_raw(
            output_dir, "report-prep-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("automated report prep complete")
    return result
