"""
Semi-Automated Remediation Review — automation tier 9B (tool-assisted + auditor judgment)

Tool-assisted review of the fixes verified in 9A, before an auditor signs
off in 9C:
  9B.1 — Fix-Diff Review              (classify each fix, flag suspicious fixes)
  9B.2 — Regression-Risk Scan         (new external calls, storage vars, privileged paths)
  9B.3 — Incomplete-Fix Detection     (same pattern still present elsewhere)
  9B.4 — Fix-Induced Regression Scan  (re-run lightweight scanners on fixed files)
  9B.5 — Fix-vs-Mitigation Classify   (root-cause fix vs compensating control)

Tier/scope reconciliation with the phase index
(``docs/9. remediation/9. remediation.md``): here ``9B`` is the *automation*
tier (tool-assisted + judgment) of the **9.1 Remediation Review**
sub-section, which the index files under tiers 9A·9C. This module does NOT
cover the index's 9B tier-table *functional* scope — deployment-config
review, monitoring setup, operational triage
(``deployment``/``operationalReadiness``); that work runs in Phase 9A
(``automated_remediation.py``, steps 9A.2/9A.3) and Phase 10.

→ writes ``remediation-review.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import FixDiffReview, RemediationReview
from audit_core.runner import log, run, save_raw

PHASE = "9B"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── diff collection ────────────────────────────────────────────────────


def _fix_diff(repo: Path, commit_hash: str, *, skip_tools: bool = False) -> str:
    """Return the unified diff introduced by *commit_hash* (empty on failure)."""
    if skip_tools or not commit_hash or not (repo / ".git").is_dir():
        return ""
    result = run(
        ["git", "show", "--unified=3", "--no-color", commit_hash],
        cwd=repo, timeout=20,
    )
    if result.returncode != 0 or not result.stdout:
        return ""
    return result.stdout


def _added_lines(diff_text: str) -> list[str]:
    return [
        ln[1:] for ln in diff_text.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]


def _removed_lines(diff_text: str) -> list[str]:
    return [
        ln[1:] for ln in diff_text.splitlines()
        if ln.startswith("-") and not ln.startswith("---")
    ]


def _touched_files(diff_text: str) -> list[str]:
    files: list[str] = []
    for m in re.finditer(r"^\+\+\+ b/(.+)$", diff_text, re.MULTILINE):
        f = m.group(1).strip()
        if f and f != "/dev/null" and f not in files:
            files.append(f)
    if not files:
        for m in re.finditer(r"^diff --git a/\S+ b/(\S+)", diff_text, re.MULTILINE):
            f = m.group(1).strip()
            if f and f not in files:
                files.append(f)
    return files


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _added_line_numbers(diff_text: str) -> dict[str, set[int]]:
    """Map each touched file → new-file line numbers of its ``+`` lines."""
    result: dict[str, set[int]] = {}
    current: str | None = None
    lineno = 0
    for line in diff_text.splitlines():
        m = re.match(r"^\+\+\+ b/(.+)$", line)
        if m:
            current = m.group(1).strip()
            if current == "/dev/null":
                current = None
            lineno = 0
            continue
        hunk = _HUNK_RE.match(line)
        if hunk:
            lineno = int(hunk.group(1))
            continue
        if current is None or line.startswith(("+++", "---")):
            continue
        if line.startswith("+"):
            result.setdefault(current, set()).add(lineno)
            lineno += 1
        elif not line.startswith("-"):
            lineno += 1
    return result


def _removed_line_counts(diff_text: str) -> dict[str, int]:
    """Map each touched file → count of its removed (``-``) lines.

    Attributes removals to the file whose ``+++ b/`` header currently applies,
    so "did *this* file lose lines" is answerable per-file (unlike the
    diff-global :func:`_removed_lines`).
    """
    result: dict[str, int] = {}
    current: str | None = None
    for line in diff_text.splitlines():
        m = re.match(r"^\+\+\+ b/(.+)$", line)
        if m:
            current = m.group(1).strip()
            if current == "/dev/null":
                current = None
            continue
        if current is None or line.startswith(("---", "+++")):
            continue
        if line.startswith("-"):
            result[current] = result.get(current, 0) + 1
    return result


# ── 9B.1  Fix-Diff Review ──────────────────────────────────────────────

_ACCESS_RE = re.compile(
    r"onlyOwner|onlyRole|_checkRole|_checkOwner|AccessControl|Ownable"
    r"|require\s*\(\s*msg\.sender|hasRole",
    re.IGNORECASE,
)
_GUARD_RE = re.compile(
    r"\brequire\s*\(|\brevert\b|nonReentrant|ReentrancyGuard|SafeERC20"
    r"|whenNotPaused|assert\s*\(|if\s*\(.*\)\s*revert",
    re.IGNORECASE,
)


def classify_fix(diff_text: str) -> str:
    """9B.1 — classify a fix diff into a coarse remediation category."""
    added = _added_lines(diff_text)
    removed = _removed_lines(diff_text)
    if not added and not removed:
        return "unknown"

    added_text = "\n".join(added)

    # Access tightening wins when new authorisation checks appear.
    if _ACCESS_RE.search(added_text):
        return "access-tightened"

    # Pure removal: substantial deletion with little added code.
    if removed and len(added) <= max(1, len(removed) // 4):
        return "removal"

    # Guard added: new require/revert/reentrancy protection dominates.
    if _GUARD_RE.search(added_text) and len(added) <= len(removed) + 6:
        return "guard-added"

    return "logic-rewrite"


# Match test *directories* (test/ tests/ t/) as whole path segments and Foundry
# test files (Foo.t.sol) — anchored so a production contract whose name merely
# starts with "test" (e.g. src/TestnetGateway.sol) is NOT misread as a test and
# stripped from the 9B production diff (#1770 regression: the old
# ``(test|tests|t/)`` matched "test"/"tests" as a bare prefix).
_TEST_PATH_RE = re.compile(r"(^|/)(tests?|t)/|\.t\.sol$", re.IGNORECASE)


def _production_diff(diff_text: str) -> str:
    """Return *diff_text* with every test-file hunk removed.

    The 9B fix classifiers (:func:`classify_fix`, :func:`scan_regression`,
    :func:`scan_fix_induced`, :func:`classify_fix_vs_mitigation`) must reason
    about the *production* change only. A fix commit routinely bundles the fix
    with its tests, so a ``.call()`` added in a test, or the extra test/doc
    lines skewing the added/removed ratio, would otherwise read as a fix-induced
    regression or mis-categorise the fix (#1770). Test files are matched by
    :data:`_TEST_PATH_RE`. Works on full ``git show`` output (blocks open with
    ``diff --git``) and on bare ``+++ b/<file>`` fragments.
    """
    kept: list[str] = []
    include = True  # header-less preamble (rare) defaults to kept
    for line in diff_text.splitlines():
        gm = re.match(r"^diff --git a/\S+ b/(\S+)", line)
        pm = re.match(r"^\+\+\+ b/(.+)$", line)
        if gm:
            include = not _TEST_PATH_RE.search(gm.group(1).strip())
        elif pm:
            f = pm.group(1).strip()
            if f != "/dev/null":
                include = not _TEST_PATH_RE.search(f)
        if include:
            kept.append(line)
    return "\n".join(kept)


def detect_suspicious(
    diff_text: str, files: list[str], finding: dict,
) -> tuple[bool, list[str]]:
    """9B.1 — flag fixes touching unrelated files or deleting tests."""
    reasons: list[str] = []

    # Deleted tests: a test file that itself has removed lines. (Adding a new
    # test file — additions only — must not trip this.)
    removed_counts = _removed_line_counts(diff_text)
    for f in files:
        if _TEST_PATH_RE.search(f) and removed_counts.get(f, 0) > 0:
            reasons.append(f"fix deletes lines in test file: {f}")
            break

    # Files unrelated to the reported finding location.
    target = (finding.get("file") or finding.get("location") or "").strip()
    if target:
        base = target.split(":")[0]
        code_files = [f for f in files if not _TEST_PATH_RE.search(f)]
        unrelated = [f for f in code_files if base not in f and f not in base]
        if code_files and unrelated == code_files:
            reasons.append(
                f"fix touches files unrelated to finding location {base}: "
                f"{', '.join(unrelated[:3])}"
            )

    return (bool(reasons), reasons)


# ── 9B.2  Regression-Risk Scan ─────────────────────────────────────────

_EXT_CALL_RE = re.compile(
    r"\.\s*(?:call|delegatecall|staticcall|transfer|send)\s*[({]",
)
_STORAGE_DECL_RE = re.compile(
    r"^\s*(?:mapping\s*\(|uint\d*|int\d*|address|bool|bytes\d*|string)\b"
    r"[^;=]*\b(?:public|private|internal)\b[^;]*;",
)
_STORAGE_SIMPLE_RE = re.compile(
    r"^\s*(?:mapping\s*\([^;]*\)|uint\d*|int\d*|address|bool|bytes\d*|string)"
    r"\s+[A-Za-z_]\w*\s*;",
)


def scan_regression(diff_text: str) -> tuple[list[str], list[str], list[str]]:
    """9B.2 — new external calls, new storage vars, new privileged paths."""
    added = _added_lines(diff_text)
    ext_calls: list[str] = []
    storage_vars: list[str] = []
    priv_paths: list[str] = []

    for raw in added:
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if _EXT_CALL_RE.search(line):
            ext_calls.append(line[:160])
        if _STORAGE_DECL_RE.match(raw) or _STORAGE_SIMPLE_RE.match(raw):
            storage_vars.append(line[:160])
        if _ACCESS_RE.search(line):
            priv_paths.append(line[:160])

    return ext_calls, storage_vars, priv_paths


# ── 9B.3  Incomplete-Fix Detection ─────────────────────────────────────


def _entry_category(e: dict) -> str:
    """Category/classification of a finding or triage entry, whatever the shape.

    p4 ``Finding`` has none; ``TriagedFinding`` uses ``impactCategory``;
    p3 ``ConfirmedLead`` / ``SuspiciousItem`` use ``category``.
    """
    return (
        e.get("classification") or e.get("impactCategory")
        or e.get("category") or ""
    ).lower().strip()


def _entry_location(e: dict) -> str:
    """Source location of an entry: file/location, else the PoC file."""
    loc = e.get("file") or e.get("location") or ""
    if not loc:
        poc = e.get("poc")
        if isinstance(poc, dict):
            loc = poc.get("file") or ""
    return (loc or "").strip()


def _triage_entries(triage: dict) -> list[dict]:
    """Flatten every triage bucket shape into a list of dict entries.

    Covers p7 ``triaged-findings.json`` (``findings``) and p3 ``triage.json``
    (real buckets ``confirmedLeads`` / ``suspicious``).
    """
    entries: list[dict] = []
    for key in ("findings", "confirmedLeads", "suspicious"):
        for e in triage.get(key) or []:
            if isinstance(e, dict):
                entries.append(e)
    return entries


def detect_incomplete_fix(
    finding: dict, triage: dict, files_touched: list[str],
) -> list[str]:
    """9B.3 — same pattern still present elsewhere (cross-ref triage)."""
    entries = _triage_entries(triage)

    cls = _entry_category(finding)
    if not cls:
        # In the CLI path *finding* is a p4 Finding with no category; recover
        # it from the triage entry that shares this finding's id.
        fid = (finding.get("id") or finding.get("findingId") or "").strip()
        if fid:
            for e in entries:
                if fid in (
                    e.get("id"), e.get("findingId"), e.get("sourceId"),
                ):
                    cls = _entry_category(e)
                    if cls:
                        break
    if not cls:
        return []

    locations: list[str] = []
    for e in entries:
        if _entry_category(e) != cls:
            continue
        loc = _entry_location(e)
        if not loc:
            continue
        base = loc.split(":")[0]
        if any(base in f or f in base for f in files_touched):
            continue
        if loc not in locations:
            locations.append(loc)

    return locations


# ── 9B.4  Fix-Induced Regression Scan ──────────────────────────────────

_INDUCED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("unchecked-external-call", re.compile(r"\.\s*call\s*\{[^}]*\}\s*\(")),
    ("delegatecall-introduced", re.compile(r"\.\s*delegatecall\s*\(")),
    ("selfdestruct-introduced", re.compile(r"\bselfdestruct\s*\(")),
    ("tx-origin-introduced", re.compile(r"\btx\.origin\b")),
    ("unbounded-loop", re.compile(r"\bfor\s*\([^;]*;[^;]*\.length[^;]*;")),
]


def scan_fix_induced(diff_text: str) -> list[str]:
    """9B.4 — lightweight re-scan of added lines for newly introduced hazards."""
    added_text = "\n".join(_added_lines(diff_text))
    hits: list[str] = []
    for name, pat in _INDUCED_PATTERNS:
        if pat.search(added_text):
            hits.append(name)
    return hits


def diff_scoped_rescan(
    repo: Path, diff_text: str, *, skip_tools: bool = False,
) -> tuple[list[str], str]:
    """9B.6 (#709) — run the real detectors, scoped to the fix diff's added lines.

    Only Solidity files touched by *diff_text* are scanned (using their current
    post-fix content), and findings are kept when they land on a line the diff
    added. Returns ``(hits, degradation_note)``; *degradation_note* is
    non-empty when a detector fault prevented the re-scan, so a crash is
    distinguishable from a genuinely clean scan (a silent ``[]`` would read as
    "nothing new introduced").
    """
    if skip_tools:  # offline-first: no detector subprocesses.
        return [], ""
    # Production .sol only: a fix's own added test files must not surface their
    # detector hits as fix-induced regressions (#1770).
    touched = [
        f for f in _touched_files(diff_text)
        if f.endswith(".sol") and not _TEST_PATH_RE.search(f)
    ]
    if not touched:
        return [], ""

    sources: list[tuple[str, str]] = []
    for rel in touched:
        try:
            sources.append((rel, (repo / rel).read_text(errors="replace")))
        except OSError:
            continue
    if not sources:
        return [], ""

    added = _added_line_numbers(diff_text)
    touched_set = set(touched)

    try:
        from audit_core.phases.p3_automated_triage.scan_all import run_findings
    except ImportError as exc:
        return [], f"diff-scoped rescan unavailable (import failed): {exc}"

    try:
        results = run_findings(sources)
    except Exception as exc:
        return [], f"diff-scoped rescan detector error: {exc}"

    hits: list[str] = []
    for _tool, findings in results:
        for f in findings:
            if f.file not in touched_set:
                continue
            # Keep a finding only when it lands on a line the diff actually
            # ADDED. A touched file with no added lines (pure removal / rename)
            # is absent from *added*, so it maps to the empty set and every
            # finding in it is dropped — matching the "kept when on an added
            # line" contract instead of surfacing pre-existing findings (#1765).
            if f.line not in added.get(f.file, set()):
                continue
            hits.append(
                f"{f.detector} {f.file}:{f.line} {f.description}"[:200]
            )
    return hits, ""


# ── 9B.5  Fix-vs-Mitigation Classification ─────────────────────────────


def classify_fix_vs_mitigation(category: str, diff_text: str) -> str:
    """9B.5 — a root-cause fix vs a compensating control (mitigation)."""
    added_text = "\n".join(_added_lines(diff_text))
    mitigation_markers = re.search(
        r"whenNotPaused|Pausable|pause\s*\(|_pause\s*\(|TimelockController"
        r"|maxCap|rateLimit|cooldown|circuitBreaker",
        added_text, re.IGNORECASE,
    )
    if category in ("logic-rewrite", "removal"):
        return "fix"
    if category == "guard-added" and mitigation_markers:
        return "mitigation"
    if category == "access-tightened":
        return "fix"
    return "fix"


# ── per-fix review ─────────────────────────────────────────────────────


def review_single_fix(
    repo: Path,
    fix: dict,
    finding: dict,
    triage: dict,
    *,
    upgradeable: bool = False,
    skip_tools: bool = False,
) -> FixDiffReview:
    """Assemble a :class:`FixDiffReview` for one verified fix."""
    fid = fix.get("findingId", "")
    review = FixDiffReview(findingId=fid)

    commit = fix.get("commitHash", "")
    diff_text = _fix_diff(repo, commit, skip_tools=skip_tools) if commit else ""
    files = _touched_files(diff_text)
    review.filesTouched = files

    # 9B fix classification / regression heuristics reason about the production
    # change only; test + unrelated-file hunks in the same commit would skew the
    # add/remove ratio and surface test-only external calls as regressions
    # (#1770). detect_suspicious keeps the full diff on purpose — it must still
    # see deleted-test hunks.
    prod_diff = _production_diff(diff_text)

    review.fixCategory = classify_fix(prod_diff)
    review.suspicious, review.suspiciousReasons = detect_suspicious(
        diff_text, files, finding,
    )
    (
        review.newExternalCalls,
        review.newStorageVars,
        review.newPrivilegedPaths,
    ) = scan_regression(prod_diff)

    # Proxies: any new storage var risks breaking the storage layout.
    if upgradeable and review.newStorageVars:
        review.storageLayoutSafe = False

    review.incompleteFixLocations = detect_incomplete_fix(
        finding, triage, files,
    )
    review.incompleteFix = bool(review.incompleteFixLocations)

    review.fixInducedHits = scan_fix_induced(prod_diff)
    review.diffScopedFindings, rescan_note = diff_scoped_rescan(
        repo, diff_text, skip_tools=skip_tools,
    )
    if rescan_note:
        review.notes = (
            f"{review.notes}; {rescan_note}" if review.notes else rescan_note
        )
    review.classification = classify_fix_vs_mitigation(
        review.fixCategory, prod_diff,
    )
    return review


# ── orchestrator ───────────────────────────────────────────────────────


def _finding_map(findings: dict, triage: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for src in (findings, triage):
        for e in src.get("findings") or []:
            if isinstance(e, dict):
                fid = e.get("id") or e.get("findingId") or ""
                if fid and fid not in out:
                    out[fid] = e
    return out


def run_semi_automated_remediation(
    repo: Path,
    remediation: dict,
    *,
    findings: dict | None = None,
    triage: dict | None = None,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> RemediationReview:
    """Phase 9B — review the fixes verified by 9A → RemediationReview."""
    _log("starting semi-automated remediation review")

    findings = findings or {}
    triage = triage or {}
    scope = scope or {}

    # `upgradeModel` is auto-detected by P1 onto the fingerprint (TargetRepo has no
    # such field, so the old `scope.target.upgradeModel` read was dead). When scope
    # doesn't pin it, fall back to the fingerprint's detected value so a proxy's
    # storage-layout check still fires. (#1226)
    fp_model = (fingerprint or {}).get("upgradeModel", "")
    upgradeable = bool(
        (scope.get("upgradeModel") or "").strip()
        or (fp_model.strip().lower() not in ("", "none"))
    )

    fmap = _finding_map(findings, triage)
    fixes = remediation.get("fixes") or []

    result = RemediationReview()
    # Degradation provenance (#1279): a missing/empty remediation.json yields no
    # fixes, so 9B has nothing to review. Flag that as "nothing reviewed /
    # unknown" so an empty RemediationReview is not misread as a "clean review".
    # A remediation with fixes produces populated reviews and stays not-degraded,
    # reading exactly as before.
    result.degraded = not fixes
    if result.degraded:
        _log("no fixes to review — remediation input missing/empty (degraded)")
    for fix in fixes:
        if not isinstance(fix, dict):
            continue
        fid = fix.get("findingId", "")
        finding = fmap.get(fid, {})
        review = review_single_fix(
            repo, fix, finding, triage,
            upgradeable=upgradeable, skip_tools=skip_tools,
        )
        result.reviews.append(review)

        if not review.storageLayoutSafe:
            result.regressionRiskNotes.append(
                f"{fid}: new storage var(s) in an upgradeable contract — "
                f"verify storage layout compatibility"
            )
        for call in review.newExternalCalls:
            result.regressionRiskNotes.append(
                f"{fid}: new external call introduced by fix — {call}"
            )
        for hit in review.fixInducedHits:
            result.regressionRiskNotes.append(
                f"{fid}: fix-induced hazard '{hit}'"
            )
        for hit in review.diffScopedFindings:
            result.regressionRiskNotes.append(
                f"{fid}: fix-diff detector hit — {hit}"
            )
        if review.incompleteFix:
            result.incompleteFixes.append(
                f"{fid}: same pattern still present at "
                f"{', '.join(review.incompleteFixLocations[:3])}"
            )
        if review.notes:
            result.regressionRiskNotes.append(f"{fid}: {review.notes}")

    if output_dir:
        save_raw(
            output_dir, "remediation-review-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log(
        f"reviewed {len(result.reviews)} fixes, "
        f"{len(result.incompleteFixes)} incomplete, "
        f"{len(result.regressionRiskNotes)} regression notes"
    )
    return result
