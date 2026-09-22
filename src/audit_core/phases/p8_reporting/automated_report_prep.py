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
    ExcludedRecord,
    FindingIdMapping,
    GasOptimization,
    MergeGroup,
    PreFilledFinding,
    ReportMeta,
    ReportPrep,
    canonical_finding_id,
    effective_severity,
)
from audit_core.phases.p8_reporting.platform import (
    DEFAULT_TEMPLATE,
    PLATFORM_TEMPLATES,
    engagement,
    resolve_template,
)
from audit_core.runner import log, save_raw
from audit_core.severity_rubrics import SEVERITY_LADDER, is_gas_tier

PHASE = "8A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# Re-exported so existing 8A callers/tests keep working; the implementation and
# the platform table now live in one shared place for 8A/8B/8C. (#1781, #2195)
_engagement = engagement


# ── 8A.1  Report Skeleton Generation ────────────────────────────────────


def generate_report_skeleton(
    scope: dict,
    fingerprint: dict,
    test_results: dict,
    *,
    report_date: str | None = None,
) -> ReportMeta:
    """8A.1 — Build the report meta block from upstream JSON data.

    ``report_date`` is threaded through so the stamped date is deterministic and
    testable; when omitted it defaults to today's date (previous behaviour).
    Passing an injected value keeps a re-run of the same engagement byte-stable
    rather than embedding a fresh wall-clock ``now()`` each run. (#1781)
    """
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
        _engagement(scope).get("platform")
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
        date=report_date or date.today().isoformat(),
        toolsUsed=tools,
        methodology=methodology,
        coverageLimitations=coverage_limitations,
    )

    _log("generated report skeleton")
    return meta


# ── 8A.2  Finding ID Assignment ─────────────────────────────────────────

# `QA` and `Gas` are real tiers, not unknown labels. Code4rena and CodeHawks
# grade High / Medium / QA / Gas, and `manual_severity_judgment`'s
# `_PLATFORM_LABEL_MAP` writes `qa` itself for those platforms — so with no
# bucket here, an entire C4 tier fell through the unknown-severity fallback and
# was renumbered `I-`. The reporting-side face of the same vocabulary drift
# #3610 fixed in the validator. (#3613)
#: The id-assignment buckets, in ladder order. `Invalid` is deliberately not a
#: bucket: `_TERMINAL_VERDICTS` closes such a record before it reaches id
#: assignment, so minting an `Inv-01` for it would contradict the exclusion.
#: (#3674)
_SEVERITY_ORDER = [t for t in SEVERITY_LADDER if t != "Invalid"]

_SEVERITY_PREFIX: dict[str, str] = {
    "Critical": "C",
    "High": "H",
    "Medium": "M",
    "Low": "L",
    "QA": "Q",
    "Gas": "G",
    "Informational": "I",
}

#: ``recordKind`` values that are not a defect. ``TriagedFinding.recordKind``
#: documents the contract — "only ``finding`` may be counted, graded or
#: reported" (#3348) — and ``TriagedFindings.realFindings`` enforces it, but 8A
#: reads the raw ``findings`` list from JSON and never applied it. (#3613)
_REPORTABLE_RECORD_KIND = "finding"

#: Severity labels that are a CLOSURE verdict about the record rather than a
#: grade. p7 now routes these to ``recordKind`` (#3610), so they appear here
#: only on an artefact written before that, or by another writer — which is
#: exactly when a status filter has to be defensive rather than trusting.
_TERMINAL_VERDICTS: frozenset[str] = frozenset({
    "duplicate", "not-a-finding", "not a finding", "invalid-finding", "invalid",
})


def partition_reportable(
    triaged_findings: list[dict],
) -> tuple[list[dict], list[ExcludedRecord]]:
    """Split p7's records into the reportable set and the closures. (#3613)

    A record is reportable when p7 left it a ``finding`` and did not close it
    with a verdict. Everything else — the duplicates its own dedup collapsed,
    the properties that HELD, the scaffold artefacts, the leads 7A refused to
    grade, and anything marked not-a-finding or invalid — is excluded here
    rather than being renumbered ``I-NN`` by the unknown-severity fallback.

    Excluded, not dropped: each one comes back as an :class:`ExcludedRecord`
    with the label that closed it, so the decision is auditable and arguable.

    A ``Gas``-tier record is excluded from the FINDINGS set for a different
    reason from all of those: it is not closed, it is a different deliverable.
    :func:`gas_optimizations` reads the same input to build it. (#3674)
    """
    keep, _, excluded = _partition(triaged_findings)
    return keep, excluded


def _partition(
    triaged_findings: object,
) -> tuple[list[dict], list[dict], list[ExcludedRecord]]:
    """``(findings, gas, excluded)``. The one pass both callers read. (#3674)"""
    keep: list[dict] = []
    gas: list[dict] = []
    excluded: list[ExcludedRecord] = []
    for f in triaged_findings if isinstance(triaged_findings, list) else []:
        if not isinstance(f, dict):
            continue
        kind = str(f.get("recordKind") or _REPORTABLE_RECORD_KIND).strip()
        sev = str(effective_severity(f) or f.get("typicalSeverity") or "").strip()
        if kind and kind != _REPORTABLE_RECORD_KIND:
            reason, label = "recordKind", kind
        elif sev.lower() in _TERMINAL_VERDICTS:
            reason, label = "verdict", sev
        elif is_gas_tier(sev):
            # Routed, not closed. Recorded in `excluded` too so the security
            # report's own accounting still adds up: 8A's exclusion table is
            # what an operator reads to check that every p7 record went
            # somewhere. (#3674)
            gas.append(f)
            excluded.append(ExcludedRecord(
                findingId=canonical_finding_id(f),
                title=str(f.get("title") or ""),
                reason="tier",
                label="Gas (routed to the gas deliverable)",
            ))
            continue
        else:
            keep.append(f)
            continue
        excluded.append(ExcludedRecord(
            findingId=canonical_finding_id(f),
            title=str(f.get("title") or ""),
            reason=reason,
            label=label,
        ))
    return keep, gas, excluded


def gas_optimizations(triaged_findings: object) -> list[GasOptimization]:
    """The ``Gas``-tier records as the separate deliverable they are. (#3674)

    Code4rena and CodeHawks award the gas pot on its own submission, in its own
    format. audit-core could mint a ``G-01`` id and had nowhere to put the
    result, so the gas report was produced by hand outside the pipeline —
    without id assignment, dedup, the write-up handshake, the redaction pass or
    the renderer, for the one deliverable with an explicit dollar value on it.
    """
    out: list[GasOptimization] = []
    for f in _partition(triaged_findings)[1]:
        location = str(
            f.get("affectedCode") or f.get("location") or f.get("file") or "")
        path, _, line = location.partition(":")
        out.append(GasOptimization(
            id=canonical_finding_id(f),
            title=str(f.get("title") or ""),
            file=path.strip(),
            line=int(line.split("-")[0]) if line.split("-")[0].isdigit() else 0,
            pattern=str(f.get("classification") or f.get("impactCategory") or ""),
            estimatedSaving=str(
                f.get("estimatedSaving") or f.get("gasSaving") or ""),
            suggestedChange=str(f.get("recommendation") or ""),
            sourceId=str(f.get("sourceId") or ""),
        ))
    return out


def assign_finding_ids(
    triaged_findings: list[dict],
) -> list[FindingIdMapping]:
    """8A.2 — Auto-assign platform-style IDs grouped by severity."""
    # Group by severity
    groups: dict[str, list[dict]] = {s: [] for s in _SEVERITY_ORDER}
    #: Labels that matched no bucket, counted so the absorb is stated rather
    #: than silent. 90 records once reached `Informational` this way without a
    #: line of output saying anything had been reinterpreted. (#3613)
    unrecognised: dict[str, int] = {}

    for f in triaged_findings:
        # The calibrated finalSeverity (p7C) is authoritative over the triage-time
        # severity, so a completed calibration drives the H-/M-/L- id + bucket
        # instead of the stale prior. (#1960/#1962)
        sev = (effective_severity(f) or f.get("typicalSeverity") or "").strip()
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
            # Unknown severity → put in Informational, and SAY SO. Absorbing an
            # unrecognised label into a real report tier is a reinterpretation
            # of the auditor's grade; it must not be the quietest branch in the
            # function. (#3613)
            key = sev or "(blank)"
            unrecognised[key] = unrecognised.get(key, 0) + 1
            groups["Informational"].append(f)

    if unrecognised:
        detail = ", ".join(
            f"{label} x{n}" for label, n in sorted(unrecognised.items()))
        _log(
            f"WARNING: {sum(unrecognised.values())} record(s) carried a "
            f"severity label with no bucket and were numbered as "
            f"Informational: {detail}. Accepted tiers: "
            + ", ".join(_SEVERITY_ORDER)
        )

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


def _source_locations(manual_findings: dict | None) -> dict[str, str]:
    """Map each p4 finding id → its ``file:line`` source location. (#1967)

    The p4 ``findings.json`` is the only artefact carrying the *source* location
    of a manual finding (``file``/``line``); it is dropped at p6 (candidates keep
    only a ``sourceId`` back-ref). A report finding rejoins its source location
    through that back-ref so "Affected Code" points at ``src/…:line`` rather than
    the generated PoC scaffold.
    """
    out: dict[str, str] = {}
    for mf in (manual_findings or {}).get("findings") or []:
        if not isinstance(mf, dict):
            continue
        fid = str(mf.get("id") or mf.get("findingId") or "")
        file = str(mf.get("file") or "").strip()
        if not fid or not file:
            continue
        line = mf.get("line") or 0
        out[fid] = f"{file}:{line}" if line else file
    return out


def _attack_scenarios(validated_findings: dict | None) -> dict[str, str]:
    """Map each finding id → a real, code-derived attack-scenario narrative. (#1966)

    Built from the p6 validated finding's actual exploit mechanism — the ordered
    ``callSequence`` (the steps the attacker runs) or, absent that, the red-team
    reasoning — so "Attack Scenario" describes the finding's real attack instead
    of a templated threat-model string. Keyed by the validated finding's id AND
    its sourceId back-ref so a triaged/report finding resolves it either way.
    """
    out: dict[str, str] = {}
    for vf in (validated_findings or {}).get("findings") or []:
        if not isinstance(vf, dict):
            continue
        seq = [str(s).strip() for s in (vf.get("callSequence") or []) if str(s).strip()]
        if seq:
            scenario = "Attacker call sequence: " + ", then ".join(seq)
        else:
            scenario = str(vf.get("redTeamReason") or "").strip()
        if not scenario:
            continue
        for key in (vf.get("id"), vf.get("sourceId")):
            if _is_identity(key):
                out.setdefault(str(key), scenario)
    return out


def _root_causes(validated_findings: dict | None) -> dict[str, str]:
    """Map each finding id → the p6-authored root cause. (#3274)

    Phase 6C is where ``rootCause`` is actually written — it is one of the six
    author fields ``prepare_author_fields`` / ``apply_author_field_proposals``
    exist to fill, and they write it to ``validated-findings.json``. Nothing
    carried it forward, so 8A read only p7's triaged finding (which has no
    ``rootCause``), every pre-filled write-up was emitted with an empty root
    cause, and 8B.1 then flagged *every* finding "Root cause is empty" no
    matter how thoroughly 6C had been run. Same rejoin shape as
    ``_attack_scenarios`` / ``_poc_texts``: keyed by the validated finding's id
    AND its sourceId back-ref.
    """
    out: dict[str, str] = {}
    for vf in (validated_findings or {}).get("findings") or []:
        if not isinstance(vf, dict):
            continue
        root = str(vf.get("rootCause") or "").strip()
        if not root:
            continue
        for key in (vf.get("id"), vf.get("sourceId")):
            if _is_identity(key):
                out.setdefault(str(key), root)
    return out


def _path_like(value: object) -> str:
    """*value* as a source path when it looks like one, else "". (#3274)"""
    text = str(value or "").strip()
    return text if text.endswith(".sol") or text.endswith(".vy") else ""


def _is_identity(key: object) -> bool:
    """Whether *key* can serve as a finding identity for a rejoin. (#3274)

    A file path is not an identity: every suspicious site promoted from one
    contract carried that contract's path as its ``sourceId``, so keying a
    lookup on it silently mapped many findings onto one entry and rejoined the
    wrong record. The producer no longer emits those, but artefacts from
    earlier runs still contain them, so lookups refuse them here too.
    """
    text = str(key or "").strip()
    return bool(text) and "/" not in text and not text.endswith(".sol")


def _poc_texts(validated_findings: dict | None) -> dict[str, str]:
    """Map each finding id → the PoC as *text*, from p6. (#3274)

    Phase 6 is where a PoC is actually built, so it — not the p7 scaffold
    reservation — is the authority on what a finding's PoC is. This previously
    read only p7's ``poc.file`` and forwarded the bare path, which had two
    consequences: a completed PoC recorded in ``validated-findings.json`` never
    reached the report at all, and the path that *was* forwarded pointed into
    ``poc-scaffolds/``. The Immunefi reporter rejects any PoC text matching
    "scaffold", so every finding was excluded as having no runnable PoC while
    the pipeline reported the reports as written.

    A p6 ``poc`` may be free text (a completed PoC's reproduce command and
    result) or the ``{file, command, expectedOutput}`` dict p6 reserves; the
    dict is flattened to text so the renderer can find the path and command in
    it either way. Keyed by id AND sourceId so a triaged/report finding
    resolves it from either back-ref.
    """
    out: dict[str, str] = {}
    for vf in (validated_findings or {}).get("findings") or []:
        if not isinstance(vf, dict):
            continue
        text = _poc_to_text(vf.get("poc"))
        if not text:
            continue
        for key in (vf.get("id"), vf.get("sourceId")):
            if _is_identity(key):
                out.setdefault(str(key), text)
    return out


def _observed_results(validated_findings: dict | None) -> dict[str, str]:
    """Map each finding id → the passing PoC's terminal output. (#3781)

    Same rejoin shape as ``_poc_texts`` / ``_root_causes``, and deliberately
    the same channel: p6 is where a PoC is RUN, so it is the authority on what
    the run printed, and p7's ``TriagedPoCInfo`` has nowhere to put it (the
    p6 -> p7 copy already loses ``verified``, which is why #3671 had to route
    that flag the same way).

    ``poc.observedResult`` is written only off a passing run, so a key here
    means "this exploit reproduced and here is the proof". A finding with no
    key gets no section, which is how an unrun PoC stays distinguishable from a
    demonstrated one.
    """
    out: dict[str, str] = {}
    for vf in (validated_findings or {}).get("findings") or []:
        if not isinstance(vf, dict):
            continue
        poc = vf.get("poc")
        observed = str(
            (poc.get("observedResult") if isinstance(poc, dict) else "") or ""
        ).strip("\n")
        if not observed:
            continue
        for key in (vf.get("id"), vf.get("sourceId")):
            if _is_identity(key):
                out.setdefault(str(key), observed)
    return out


#: A PoC path that names an unimplemented scaffold, whatever the flag says.
#: The `scaffold` boolean is the primary signal; this catches a record whose
#: flag was lost in transit but whose path still ends in the reserved suffix.
#:
#: #3614 also proposed matching p6's `Exploit_CAND_*` basename. That is wrong
#: here and would be a worse bug than the one it closes: #3608 made the WRITTEN
#: PoC the same path minus `.scaffold`, so `Exploit_CAND_001.t.sol` is what a
#: *completed* proof is called. Matching the basename would suppress every real
#: PoC the pipeline produces. The reserved suffix is the only part of the name
#: that actually means "unimplemented". (#3614, #3532, #3608)
_SCAFFOLD_PATH_RE = re.compile(r"\.scaffold$")


def is_scaffold_poc(poc: object) -> bool:
    """Whether *poc* names an unimplemented scaffold. Pure. (#3614)

    One implementation, so the finding body and the traceability table cannot
    disagree about whether a PoC exists.
    """
    if isinstance(poc, str):
        return bool(_SCAFFOLD_PATH_RE.search(poc))
    if not isinstance(poc, dict):
        return False
    if poc.get("scaffold"):
        return True
    return bool(_SCAFFOLD_PATH_RE.search(str(poc.get("file") or "")))


def _poc_to_text(poc: object) -> str:
    """Flatten a PoC record to the text the report carries.

    A plain string is already the authored text. A ``{file, command,
    expectedOutput}`` dict is rendered as those parts so the path and the
    reproduce command survive into the report — forwarding only ``file`` (as
    8A did) dropped the command every renderer looks for.

    A record still flagged ``scaffold`` yields **nothing**. p6 sets that flag
    when the file it names still holds the not-implemented sentinel, and it was
    honest in the artefact — but the renderer forwarded the path anyway, so a
    report would have shown 67 sentinel stubs presented as proofs. The flag
    already exists; this is the renderer honouring it. (#3532)
    """
    if isinstance(poc, str):
        return poc.strip()
    if not isinstance(poc, dict):
        return ""
    if is_scaffold_poc(poc):
        return ""
    parts = [
        str(poc.get(key) or "").strip()
        for key in ("file", "command", "expectedOutput")
    ]
    return " ".join(p for p in parts if p).strip()


def _poc_is_verified(poc: object) -> bool:
    """Whether a PoC record says the exploit ran green. (#3671)

    Kept as a flag alongside the flattened text because `_poc_to_text` drops
    it: on the reported run all 29 report findings carried `poc` as a string,
    so `_poc_proves_permissionless` — #3539's DISPOSITIVE route, the one that
    settles the trusted-admin question with an execution result — could never
    fire on the artefact it was written to read.
    """
    return bool(
        isinstance(poc, dict)
        and poc.get("verified")
        and not is_scaffold_poc(poc)
    )


def _poc_verified_flags(validated_findings: dict | None) -> dict[str, bool]:
    """Map each finding id → "p6 ran this PoC and it passed". (#3789)

    Same rejoin shape and same channel as ``_poc_texts`` /
    ``_observed_results``, and for the same reason: p6 is where a PoC is RUN,
    so it is the only artefact that knows the run went green. #3671 said the
    flag was "routed the same way" and only ever added the READER in
    ``immunefi_reports``; the producer kept reading ``verified`` off the p7
    record, and ``TriagedPoCInfo`` carries ``{file, command, expectedOutput}``
    and nothing else. So on a run with 80 passing PoCs, all 119 prefilled
    records came out ``pocVerified: false`` by construction, and every
    per-finding report was emitted as having no runnable PoC.

    Only a true entry is stored: absence means "p6 does not say this passed",
    which keeps a record's own flag able to answer instead of being overruled
    by a lookup that knows nothing. ``_poc_is_verified`` still gates each p6
    record, so a scaffold — flagged or named by the reserved suffix — is not
    verified here either.
    """
    out: dict[str, bool] = {}
    for vf in (validated_findings or {}).get("findings") or []:
        if not isinstance(vf, dict):
            continue
        if not _poc_is_verified(vf.get("poc")):
            continue
        for key in (vf.get("id"), vf.get("sourceId")):
            if _is_identity(key):
                out.setdefault(str(key), True)
    return out


def _merge_poc_text(upstream: str, own: object) -> str:
    """p6 owns the file and the command; the record owns the caveat. (#3677)

    #3274 made p6's text win because p7's ``poc.file`` pointed into
    ``poc-scaffolds/``. It over-corrected into a four-way ``or``, so a caveat
    authored ON the record — which test inside the file, what the assertion
    shows, why this finding's reproduction differs from its neighbour's — was
    discarded whenever p6 had recorded anything, which is always. On the
    reported run 18 of 29 findings therefore shared 3 file-level
    ``--match-path`` commands: not a reproduction instruction, a pointer to a
    directory.

    Merged rather than chosen, because the two are not competing claims about
    the same fact. Only an authored STRING merges: a dict here is p7's
    structured scaffold reservation, which is the thing #3274 removed, so it
    stays a fallback for when p6 knows nothing.
    """
    up = str(upstream or "").strip()
    if not isinstance(own, str):
        return up or _poc_to_text(own)
    mine = own.strip()
    if not up or up in mine:
        return mine or up
    if not mine or mine in up:
        return up
    return f"{up} {mine}"


#: The `_FINDING_FIELDS` the posture-B writeup handshake can author. Kept here
#: as the set 8A checks for inheritance, so the two cannot drift silently.
#:
#: `requiredPrivilege` is the odd one: a short controlled-vocabulary field
#: rather than prose, so it is NOT subject to the ste pass. It is authorable
#: because the alternative is the state #3671 found — an escape hatch with a
#: reader and no writer, and a keyword heuristic permanently in charge of the
#: annotation that decides whether a submission reads as trusted-admin.
_AUTHORABLE_FIELDS = (
    "title", "impact", "description", "attackScenario", "recommendation",
    "poc", "rootCause", "requiredPrivilege",
)


def _seeded_fields(f: dict, scenario: str, poc_text: str) -> list[str]:
    """Which authorable fields 8A copied from upstream rather than authored.

    A field counts as seeded when 8A gave it a value that came from an upstream
    artefact. That is the whole set the authoring handshake may overwrite; a
    field the auditor writes into report.json afterwards is not in it, because
    8A never sees that value. (#3623)
    """
    seeded: list[str] = []
    values = {
        "title": f.get("title", ""),
        "impact": f.get("impact", ""),
        "description": f.get("description") or f.get("summary") or "",
        "attackScenario": scenario,
        "recommendation": f.get("recommendation", ""),
        "poc": poc_text,
        "rootCause": f.get("rootCause", ""),
    }
    for key in _AUTHORABLE_FIELDS:
        if str(values.get(key) or "").strip():
            seeded.append(key)
    return seeded


def prefill_finding_templates(
    triaged_findings: list[dict],
    id_mappings: list[FindingIdMapping],
    source_locations: dict[str, str] | None = None,
    attack_scenarios: dict[str, str] | None = None,
    poc_texts: dict[str, str] | None = None,
    root_causes: dict[str, str] | None = None,
    observed_results: dict[str, str] | None = None,
    poc_verified: dict[str, bool] | None = None,
) -> list[PreFilledFinding]:
    """8A.3 — Pre-populate report template fields from triaged findings.

    ``source_locations`` maps an upstream finding id → its ``file:line`` source
    location (from p4 ``findings.json``), used to set "Affected Code" to the real
    source rather than the PoC scaffold path (#1967). ``attack_scenarios`` maps a
    finding id → a real exploit narrative for "Attack Scenario", replacing the
    templated threat-model strings that were non-sequiturs on most findings
    (#1966). ``root_causes`` maps a finding id → the root cause Phase 6C
    authored into ``validated-findings.json``, which nothing previously carried
    forward, so every write-up was pre-filled with an empty root cause (#3274).
    ``observed_results`` maps a finding id → the terminal output of the passing
    PoC, the evidence the report's "Observed Result" section renders and which
    had no producer at all until #3781. ``poc_verified`` maps a finding id →
    p6's verdict that the PoC ran green, rejoined the same way because the
    p6 -> p7 copy drops the flag entirely (#3789).
    """
    source_locations = source_locations or {}
    attack_scenarios = attack_scenarios or {}
    poc_texts = poc_texts or {}
    root_causes = root_causes or {}
    observed_results = observed_results or {}
    poc_verified = poc_verified or {}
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
        # Falls back to the calibrated finalSeverity → severity (never the stale
        # triage-time severity alone) so the prefilled grade matches the id. (#1960)
        sev = mapping.severity if mapping else effective_severity(f)

        confidence = (
            f.get("confidence")
            or f.get("autoConfidence")
            or (f.get("confidenceScore") or {}).get("autoConfidence", "")
        )

        # A PoC location is NOT where the bug lives — "Affected Code" must point
        # at the source (file:line), resolved from p4 via the finding's back-refs
        # (sourceId / id / mergedFrom). Only if no source location is known does
        # affectedCode fall back to a value the finding itself carries — never to
        # the misleading scaffold path. (#1967)
        #
        # The PoC itself comes from p6, where PoCs are built, in preference to
        # p7's scaffold reservation, and is carried as whole text rather than a
        # bare path — see _poc_texts. (#3274) The record's own AUTHORED text is
        # merged in rather than losing to it, because a per-finding caveat and
        # p6's file-level command are two halves of one fact. (#3677)
        src_ref = f.get("sourceId", "")
        poc_text = _merge_poc_text(
            (poc_texts.get(src_ref) if _is_identity(src_ref) else "")
            or poc_texts.get(fid)
            or next(
                (poc_texts[m] for m in (f.get("mergedFrom") or [])
                 if m in poc_texts),
                "",
            ),
            f.get("poc"),
        )
        # Rejoined on the same three back-refs as the PoC text itself, so a
        # finding that reaches p8 under its p7 id, its p4 sourceId, or folded
        # into a merge group still carries its own run's output.
        #
        # The record's own value first, same precedence as `rootCause` above:
        # `TriagedPoCInfo` has nowhere to put this today, so in practice the
        # rejoin is what fills it — but a record that DOES carry one has a more
        # specific answer than a lookup, and overwriting it from p6 would be
        # the "p6 always wins" over-correction #3677 had to undo for the PoC
        # text. (#3781)
        observed_result = (
            str(f.get("observedResult") or "").strip("\n")
            or (observed_results.get(src_ref) if _is_identity(src_ref) else "")
            or observed_results.get(fid)
            or next(
                (observed_results[m] for m in (f.get("mergedFrom") or [])
                 if m in observed_results),
                "",
            )
        )
        src_loc = (
            source_locations.get(f.get("sourceId", ""))
            or source_locations.get(fid)
            or next(
                (source_locations[m] for m in (f.get("mergedFrom") or [])
                 if m in source_locations),
                "",
            )
        )

        # Attack Scenario must describe THIS finding's real attack, not borrow the
        # p7 threat-model warning strings / env-assumptions that were joined to it
        # by loose token overlap ("violates 'storage layout…'", "external
        # dependency behaves as expected") — those are non-sequiturs on most
        # findings. Bind it to the finding's own attackScenario, else the validated
        # exploit narrative (call sequence / red-team reason) rejoined via the
        # finding's ids, else nothing (the renderer suppresses an empty scenario).
        # (#1966)
        scenario = (
            f.get("attackScenario")
            or attack_scenarios.get(f.get("sourceId", ""))
            or attack_scenarios.get(fid)
            or ""
        )

        results.append(PreFilledFinding(
            assignedId=assigned_id,
            title=f.get("title", ""),
            severity=sev,
            confidence=confidence,
            # Source location (file:line), NOT the PoC scaffold path. (#1967)
            # Last resort, a ``sourceId`` that is a contract path: findings
            # promoted from a suspicious site carry the contract they were found
            # in there. ``_is_identity`` rightly refuses that as an *identity*
            # (many findings share one path, so a rejoin keyed on it collides),
            # but it is a perfectly good *location*, and dropping it emitted
            # "No affected code reference" for a finding whose file was known
            # all along. (#3274)
            affectedCode=f.get("affectedCode") or src_loc or _path_like(
                f.get("sourceId")),
            rootCause=(
                f.get("rootCause")
                or root_causes.get(f.get("sourceId", ""))
                or root_causes.get(fid)
                or ""
            ),
            attackScenario=scenario,
            impact=f.get("impact", ""),
            # The finding's narrative body. 8A never populated it, so
            # `polish_findings`' "carry the 8A-drafted narrative forward"
            # (#1664) described a source that did not exist and the only writer
            # was the posture-B `apply_report_writeups`. Seed it from whatever
            # narrative the upstream finding already carries. (#2199)
            #
            # The rest of that comment used to claim "the posture-B writeup
            # pass still overwrites it with authored prose", and it did not:
            # `apply_report_writeups` only fills a field that is *blank*, so
            # this seed made `description` permanently unreachable. It is
            # recorded in `seededFields` below, which is what makes the claim
            # true. (#3623)
            description=f.get("description") or f.get("summary") or "",
            poc=poc_text,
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
            # (8A.6) without re-inferring from prose. (#1208) A p7
            # `TriagedFinding` carries the canonical class in `impactCategory`
            # (it has no `classification`), so fall back to it — otherwise the
            # enum is dropped here and the CWE/SWC tags come out blank. (#1780)
            classification=(
                f.get("classification") or f.get("impactCategory") or ""
            ),
            # Carry the cross-tier merge provenance so the report shows one
            # finding backed by the union of static/manual/dynamic evidence and
            # never re-lists the collapsed duplicates. (#1305)
            mergedFrom=list(f.get("mergedFrom") or []),
            # Which of those prose fields are INHERITED rather than authored.
            # `apply_report_writeups` fills only a blank field, so a seeded one
            # was structurally unreachable by the authoring handshake — and
            # `description`, always seeded from p4, was never once filled
            # across 57 findings while the tool reported `skipped: 0`. Marking
            # it lets the authored draft win without letting it overwrite
            # genuine auditor prose. (#3623)
            seededFields=_seeded_fields(f, scenario, poc_text),
            # A RETAINED duplicate: p7 said this is a real finding that is the
            # same bug as another. It has been written since #3534 and nothing
            # in p8 read it, so p8 would re-derive its own grouping via
            # `merge_findings_by_locus` and disagree with p7's severity table —
            # two documents in one deliverable, each internally consistent,
            # giving different finding counts. (#3672)
            duplicateOf=str(f.get("duplicateOf") or ""),
            # The three fields that make #3539's escape hatch reachable. It had
            # a reader and no writer, so the keyword heuristic was permanently
            # in charge and stamped three permissionless findings "the attacker
            # must hold: owner / admin". (#3671)
            requiredPrivilege=str(
                f.get("requiredPrivilege") or f.get("privilege") or ""),
            access=str(
                f.get("access") or f.get("accessLevel")
                or f.get("actorTrustLevel") or ""),
            # `_poc_to_text` flattens the p6 dict to prose, and `verified` is
            # the one part of it a downstream predicate needs as a FLAG.
            #
            # Rejoined from p6 on the same three back-refs as the PoC text and
            # the observed result, because the p7 record CANNOT carry the
            # answer: `TriagedPoCInfo` is `{file, command, expectedOutput}`, so
            # reading the flag off `f` alone made every record false however
            # many PoCs had actually run. The record's own flag still wins when
            # it has one — same precedence as `observedResult` — and p6's
            # verdict only fills the gap that copy leaves. (#3789)
            pocVerified=_poc_is_verified(f.get("poc")) or bool(
                (poc_verified.get(src_ref) if _is_identity(src_ref) else False)
                or poc_verified.get(fid)
                or any(m in poc_verified for m in (f.get("mergedFrom") or []))
            ),
            # The PoC's terminal output, kept OUT of the flattened `poc` text
            # on purpose: `poc` is the reproduce instruction a reader runs, and
            # folding a hundred lines of `forge test` output into it would bury
            # the command. It gets its own section. (#3781)
            observedResult=observed_result,
        ))

    seeded_total = sum(1 for r in results if r.seededFields)
    _log(f"pre-filled {len(results)} finding templates"
         + (f"; {seeded_total} carry inherited prose (seededFields) the "
            f"authoring pass may replace" if seeded_total else ""))
    return results


# ── 8A.4  Platform Template Selection ───────────────────────────────────

# One table, shared with 8C's format selection — they were byte-identical
# copies. (#2195)
_PLATFORM_TEMPLATES = PLATFORM_TEMPLATES
_DEFAULT_TEMPLATE = DEFAULT_TEMPLATE


def select_platform_template(scope: dict) -> str:
    """8A.4 — Select report format template based on platform."""
    platform, template = resolve_template(scope)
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
    report_date: str | None = None,
    manual_findings: dict | None = None,
    signoff: dict | None = None,
    intake: dict | None = None,
    engagement_terms: dict | None = None,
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

    # p6 *discarded* candidates are explicit false positives. They used to be
    # appended here as Informational, so they flowed through assign_finding_ids
    # → prefill_finding_templates → polish_findings and landed in
    # report.findings with a real `I-` report id — a candidate the pipeline
    # explicitly rejected, presented in the numbered finding table and counted
    # in the exec summary's "Identified N finding(s)". 8C then re-collected the
    # same items into report.informationals, so each was listed twice.
    #
    # They are not findings and do not enter the numbered set. Their home is
    # `report.informationals`, with the discard reason attached, which
    # `_extract_informationals` (8C) builds. (#2198)

    # p7's OWN closures needed the same rule and never got it, because they
    # arrive inside `findings` rather than in a separate list. (#3613)
    findings, excluded = partition_reportable(findings)
    if excluded:
        by_reason: dict[str, int] = {}
        for row in excluded:
            by_reason[row.label or row.reason] = (
                by_reason.get(row.label or row.reason, 0) + 1)
        _log(
            f"── status filter: {len(excluded)} closed record(s) excluded from "
            f"the numbered set, {len(findings)} finding(s) remain ("
            + ", ".join(f"{k} x{v}" for k, v in sorted(by_reason.items()))
            + ") ──"
        )

    # Cross-tier dedup/merge — collapse duplicate findings that the static
    # (p3), manual (p4) and dynamic (p5) tiers reported for the same code locus
    # + classification into one finding carrying the union of their evidence,
    # before ids are assigned so counts and H-/M-/L- numbering reflect the true
    # finding set. Different classifications on the same locus stay separate.
    # (#1305)
    pre_merge = len(findings)
    # An input that already carries `mergedFrom` has been deduplicated upstream
    # (p7). Running the pass again over it is pure loss, and loss that reads as
    # success. (#3451)
    already_deduped = any(
        isinstance(f, dict) and f.get("mergedFrom") for f in findings)
    if already_deduped:
        _log(
            "cross-tier dedup skipped: the input already carries mergedFrom, so "
            "it has been deduplicated upstream and a second pass could only "
            "collapse distinct findings"
        )
    else:
        findings = merge_findings_by_locus(findings)
    merge_groups = [
        MergeGroup(
            survivorId=str(f.get("id") or f.get("findingId") or ""),
            mergedFrom=[str(m) for m in (f.get("mergedFrom") or [])],
            severities=[str(f.get("severity") or "")],
        )
        for f in findings
        if isinstance(f, dict) and len(f.get("mergedFrom") or []) > 1
    ]
    if len(findings) != pre_merge:
        _log(
            f"── cross-tier dedup: {pre_merge} findings down to {len(findings)} "
            f"({pre_merge - len(findings)} merged) ──"
        )

    # 8A.1
    _log("── 8A.1 Report Skeleton Generation ──")
    meta = generate_report_skeleton(
        scope, fingerprint, test_results, report_date=report_date,
    )

    # 8A.2
    _log("── 8A.2 Finding ID Assignment ──")
    id_mappings = assign_finding_ids(findings)

    # 8A.3
    _log("── 8A.3 Finding Template Pre-Fill ──")
    # Source locations (file:line) rejoined from p4 findings.json so "Affected
    # Code" points at the real source, not the PoC scaffold path (#1967); real
    # exploit narratives from the validated findings so "Attack Scenario" is
    # code-derived, not a templated threat-model non-sequitur (#1966).
    source_locations = _source_locations(manual_findings)
    attack_scenarios = _attack_scenarios(validated_findings)
    poc_texts = _poc_texts(validated_findings)
    root_causes = _root_causes(validated_findings)
    # The captured `forge test` output of each passing PoC, so the report's
    # "Observed Result" section has something to render. (#3781)
    observed_results = _observed_results(validated_findings)
    # p6's "this PoC ran green" verdict, which the p7 copy of the PoC record
    # does not carry, so nothing downstream could see it. (#3789)
    poc_verified = _poc_verified_flags(validated_findings)
    pre_filled = prefill_finding_templates(
        findings, id_mappings, source_locations, attack_scenarios, poc_texts,
        root_causes, observed_results, poc_verified,
    )

    # 8A.4
    _log("── 8A.4 Platform Template Selection ──")
    platform_template = select_platform_template(scope)

    # 8A.5
    _log("── 8A.5 Submission Order Pre-Sort ──")
    submission_order = presort_submissions(id_mappings, findings)

    # The p0 gates were computed and never consulted again — the intake gate
    # said "FAIL — do not start" and the pipeline produced a client-shaped
    # report anyway. A gate nothing enforces trains its reader to ignore it.
    # (#3322)
    from audit_core.phases.p8_reporting.engagement_gates import (
        engagement_provenance,
    )

    engagement = engagement_provenance(
        findings, signoff=signoff, intake=intake,
        engagement_terms=engagement_terms,
    )
    _log(engagement["readiness"]["note"])

    result = ReportPrep(
        meta=meta,
        findingIds=id_mappings,
        preFilled=pre_filled,
        platformTemplate=platform_template,
        submissionPreSort=submission_order,
        engagement=engagement,
        findingsBeforeMerge=pre_merge,
        mergeGroups=merge_groups,
        excludedRecords=excluded,
    )

    if output_dir:
        save_raw(
            output_dir, "report-prep-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("automated report prep complete")
    return result
