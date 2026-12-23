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

from audit_core import jev
from audit_core.models import FixDiffReview, FixInducedFinding, RemediationReview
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


# The `diff --git a/OLD b/NEW` header is emitted for EVERY file in a diff and
# names both sides, so it — not `+++ b/` — is the reliable way to know which
# file the following hunks belong to. `+++ /dev/null` is what git emits for a
# **deleted** file, and it matches no `^\+\+\+ b/` pattern: the two walkers
# below used to leave `current` pointing at the *previous* file, so a deleted
# file was invisible to `_touched_files` and its removals were misattributed.
# That defeated the deleted-tests guard — the one check `review_single_fix`
# deliberately feeds the full diff so it can see deleted-test hunks — in both
# directions: a fix that deletes the test which caught the bug was never
# flagged, and a fix that adds to a test file while deleting a source file was
# flagged as deleting test lines. (#2228)
_DIFF_GIT_RE = re.compile(r"^diff --git a/(?P<old>\S+) b/(?P<new>\S+)")
_PLUS_HEADER_RE = re.compile(r"^\+\+\+ (?:b/)?(.+)$")
_MINUS_HEADER_RE = re.compile(r"^--- (?:a/)?(.+)$")


def _diff_file_blocks(diff_text: str):
    """Yield ``(path, block_lines)`` per file in *diff_text*.

    ``path`` is the new path, or — for a deleted file (`+++ /dev/null`) — the
    old path, so a deletion is attributed to the file that was deleted rather
    than to whichever file happened to precede it. (#2228)
    """
    current: str | None = None
    pending_old: str | None = None
    block: list[str] = []

    def _flush():
        if current is not None and block:
            return (current, list(block))
        return None

    for line in diff_text.splitlines():
        gm = _DIFF_GIT_RE.match(line)
        if gm:
            out = _flush()
            if out:
                yield out
            block = []
            pending_old = gm.group("old")
            current = gm.group("new")
            continue
        pm = _PLUS_HEADER_RE.match(line)
        if pm:
            path = pm.group(1).strip()
            if path == "/dev/null":
                # Deleted file: attribute to the old path.
                current = pending_old or current
            else:
                current = path
            continue
        if _MINUS_HEADER_RE.match(line):
            continue
        block.append(line)
    out = _flush()
    if out:
        yield out


def _touched_files(diff_text: str) -> list[str]:
    """Every file the diff touches, **including deleted ones**. (#2228)"""
    files: list[str] = []
    for path, _block in _diff_file_blocks(diff_text):
        if path and path not in files:
            files.append(path)
    if not files:
        for m in re.finditer(r"^diff --git a/\S+ b/(\S+)", diff_text, re.MULTILINE):
            f = m.group(1).strip()
            if f and f not in files:
                files.append(f)
    return files


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# `\ No newline at end of file` is a marker, not a diff line. Counting it as
# context shifted every later added-line number by one, so `diff_scoped_rescan`
# kept or dropped the wrong detector hits — both directions wrong, silently.
# 9A's `_substantive_change_to_file` already skips it; the two walkers in this
# phase disagreed on the same marker. (#2233)
_DIFF_MARKER_PREFIXES = ("\\",)


def _added_line_numbers(diff_text: str) -> dict[str, set[int]]:
    """Map each touched file → new-file line numbers of its ``+`` lines."""
    result: dict[str, set[int]] = {}
    for path, block in _diff_file_blocks(diff_text):
        lineno = 0
        for line in block:
            hunk = _HUNK_RE.match(line)
            if hunk:
                lineno = int(hunk.group(1))
                continue
            if line.startswith(_DIFF_MARKER_PREFIXES):
                continue
            if line.startswith("+"):
                result.setdefault(path, set()).add(lineno)
                lineno += 1
            elif not line.startswith("-"):
                lineno += 1
    return result


def _removed_line_counts(diff_text: str) -> dict[str, int]:
    """Map each touched file → count of its removed (``-``) lines.

    Attributes removals to the file the hunk actually belongs to — including a
    deleted file, whose removals used to land on the previous file. (#2228)
    """
    result: dict[str, int] = {}
    for path, block in _diff_file_blocks(diff_text):
        for line in block:
            if line.startswith(_DIFF_MARKER_PREFIXES):
                continue
            if line.startswith("-"):
                result[path] = result.get(path, 0) + 1
    return result


def _same_path(a: str, b: str) -> bool:
    """Whether two paths refer to the same file, by whole path segments.

    ``base in f or f in base`` treated a finding's filename as related to any
    same-named neighbour, so a fix that touches only ``MockVault.sol`` or
    ``VaultHelper.sol`` counted as touching a ``Vault.sol`` finding's locus and
    was never flagged — the exact path-substring weakness #1221 fixed for
    ``_diff_header_matches`` in the sibling 9A module, never carried across.
    Both failures are false-negative: the checks stay quiet when they should
    speak. (#2234)
    """
    x = (a or "").strip().lstrip("./")
    y = (b or "").strip().lstrip("./")
    if not x or not y:
        return False
    return x == y or x.endswith("/" + y) or y.endswith("/" + x)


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
        unrelated = [f for f in code_files if not _same_path(base, f)]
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
# A hunk section heading that names a function — everything added inside such a
# hunk is function-local, so a bare `uint256 total;` there is a local variable,
# not a new storage slot. (#2229)
_HUNK_FN_CONTEXT_RE = re.compile(
    r"^@@[^@]*@@\s*.*\b(?:function|constructor|modifier|fn)\b",
)

_STORAGE_SIMPLE_RE = re.compile(
    r"^\s*(?:mapping\s*\([^;]*\)|uint\d*|int\d*|address|bool|bytes\d*|string)"
    r"\s+[A-Za-z_]\w*\s*;",
)


_FN_KEYWORD_RE = re.compile(r"\b(?:function|constructor|modifier|receive|fallback)\b")


def _added_lines_scoped(diff_text: str):
    """Yield ``(raw_added_line, is_contract_level)`` for every ``+`` line.

    ``is_contract_level`` is False when the line sits inside a function body, so
    a `uint256 total;` declared as a local is not mistaken for a new storage
    slot. Scope comes from the hunk's ``@@ … @@`` section heading (git names the
    enclosing declaration) plus brace depth tracked across the hunk's context
    and added lines — the diff carries enough context at ``--unified=3``. (#2229)
    """
    for _path, block in _diff_file_blocks(diff_text):
        in_function = False
        depth = 0
        for line in block:
            if _HUNK_RE.match(line):
                in_function = bool(_HUNK_FN_CONTEXT_RE.match(line))
                depth = 0
                continue
            if line.startswith(_DIFF_MARKER_PREFIXES) or line.startswith("-"):
                continue
            body = line[1:] if line.startswith("+") else line
            code = re.sub(r"//.*$", "", body)

            if line.startswith("+"):
                yield line, not in_function

            if _FN_KEYWORD_RE.search(code):
                in_function = True
                depth = 0
            depth += code.count("{") - code.count("}")
            if in_function and depth <= 0 and "}" in code:
                in_function = False


def scan_regression(diff_text: str) -> tuple[list[str], list[str], list[str]]:
    """9B.2 — new external calls, new storage vars, new privileged paths."""
    ext_calls: list[str] = []
    storage_vars: list[str] = []
    priv_paths: list[str] = []

    for raw, contract_level in _added_lines_scoped(diff_text):
        line = raw.strip().lstrip("+").strip() if raw.startswith("+") else raw.strip()
        if not line or line.startswith("//"):
            continue
        if _EXT_CALL_RE.search(line):
            ext_calls.append(line[:160])
        # `_STORAGE_DECL_RE` requires an explicit visibility keyword, which a
        # local cannot carry, so it is safe anywhere. `_STORAGE_SIMPLE_RE` has no
        # such anchor — unscoped, it reported every function-local declaration as
        # a new storage var, which on an upgradeable target flipped
        # storageLayoutSafe to False, produced a `reject` verdict and blocked
        # engagement sign-off for a correct fix. (#2229)
        if _STORAGE_DECL_RE.match(raw[1:] if raw.startswith("+") else raw) or (
            contract_level
            and _STORAGE_SIMPLE_RE.match(raw[1:] if raw.startswith("+") else raw)
        ):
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
        if any(_same_path(base, f) for f in files_touched):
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


def _added_lines_located(diff_text: str):
    """Yield ``(file, new_line_number, text)`` for every ``+`` line."""
    for path, block in _diff_file_blocks(diff_text):
        lineno = 0
        for line in block:
            hunk = _HUNK_RE.match(line)
            if hunk:
                lineno = int(hunk.group(1))
                continue
            if line.startswith(_DIFF_MARKER_PREFIXES):
                continue
            if line.startswith("+"):
                yield path, lineno, line[1:]
                lineno += 1
            elif not line.startswith("-"):
                lineno += 1


def locate_fix_induced(diff_text: str) -> list[FixInducedFinding]:
    """9B.4 as structured rows: each induced-hazard pattern at its added line.

    ``scan_fix_induced`` answers only *whether* a pattern appears, which is all
    a prose note can carry; a status rule needs to know where. (#3906)
    """
    rows: list[FixInducedFinding] = []
    for path, lineno, text in _added_lines_located(diff_text):
        for name, pat in _INDUCED_PATTERNS:
            if pat.search(text):
                rows.append(FixInducedFinding(
                    detector=name, file=path, line=lineno, source="pattern",
                    description=text.strip()[:200],
                ))
    return rows


def diff_scoped_rescan(
    repo: Path, diff_text: str, *, skip_tools: bool = False,
) -> tuple[list[str], str]:
    """9B.6 as the prose lines ``regressionRiskNotes`` carries.

    See :func:`diff_scoped_rescan_findings` for the structured rows.
    """
    rows, note = diff_scoped_rescan_findings(
        repo, diff_text, skip_tools=skip_tools,
    )
    return [
        f"{r.detector} {r.file}:{r.line} {r.description}"[:200] for r in rows
    ], note


def diff_scoped_rescan_findings(
    repo: Path, diff_text: str, *, skip_tools: bool = False,
) -> tuple[list[FixInducedFinding], str]:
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
        # A fixed finding must be re-checked by the detector that raised it.
        results = run_findings(sources, include_demoted=True)
    except Exception as exc:
        return [], f"diff-scoped rescan detector error: {exc}"

    hits: list[FixInducedFinding] = []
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
            hits.append(FixInducedFinding(
                detector=str(f.detector), file=str(f.file), line=int(f.line),
                source="rescan", description=str(f.description),
            ))
    return hits, ""


# ── 9B.5  Fix-vs-Mitigation Classification ─────────────────────────────


_MITIGATION_MARKER_RE = re.compile(
    r"whenNotPaused|Pausable|pause\s*\(|_pause\s*\(|TimelockController"
    r"|maxCap|rateLimit|cooldown|circuitBreaker",
    re.IGNORECASE,
)


def classify_fix_vs_mitigation(category: str, diff_text: str) -> str:
    """9B.5 — a root-cause fix vs a compensating control (mitigation).

    Only ``guard-added`` can yield ``mitigation``: rewriting or removing the
    vulnerable logic, and tightening access to it, all address the root cause
    even when the same diff happens to add a pause/cap marker. Everything else
    is a fix. (#2239 — the marker scan used to run on every call, before an
    early return that could not use it, and a trailing ``access-tightened``
    branch returned the same value as the fallthrough.)
    """
    if category != "guard-added":
        return "fix"
    added_text = "\n".join(_added_lines(diff_text))
    return "mitigation" if _MITIGATION_MARKER_RE.search(added_text) else "fix"


# ── per-fix review ─────────────────────────────────────────────────────


def review_single_fix(
    repo: Path,
    fix: dict,
    finding: dict,
    triage: dict,
    *,
    upgradeable: bool = False,
    skip_tools: bool = False,
    output_dir: Path | None = None,
    layout_diff: dict | None = None,
) -> FixDiffReview:
    """Assemble a :class:`FixDiffReview` for one verified fix.

    *layout_diff* is 9A.7's ``storageLayoutDiff``; where it diffed a contract
    the fix touches, its verdict sets ``storageLayoutSafe`` (#3809).

    With the typed-decision model on, the heuristic verdicts are then asked of
    the code in one request per fix (:func:`_jev_review`, #3766 onwards).
    """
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

    # Proxies: any new storage var risks breaking the storage layout. Left as
    # None ("not assessed") when there was no diff to read -- a `True` default
    # asserted layout safety for every finding on a run with no fix branch at
    # all, and `apply_layout_verdicts` copied it back onto remediation.json.
    # (#3463)
    #
    # The 9A.7 compiler storage-layout diff is a MEASUREMENT of the same
    # question, and it used to lose to the regex: a safe append at the end of
    # an upgradeable contract's layout was "a new storage var" and blocked
    # sign-off (#3463) even when the compiler said nothing moved. Where the
    # compiler diffed a contract this fix touches, its verdict is the answer;
    # the regex (and 9.9's model fallback) only speaks where it did not.
    # (#3809)
    compiler = _compiler_layout_verdict(repo, files, layout_diff) if files else None
    if not files:
        review.storageLayoutSafe = None
    elif compiler is not None:
        review.storageLayoutSafe = compiler
    elif upgradeable and review.newStorageVars:
        review.storageLayoutSafe = False
    else:
        review.storageLayoutSafe = True

    review.incompleteFixLocations = detect_incomplete_fix(
        finding, triage, files,
    )
    review.incompleteFix = bool(review.incompleteFixLocations)

    review.fixInducedHits = scan_fix_induced(prod_diff)
    scoped, rescan_note = diff_scoped_rescan_findings(
        repo, diff_text, skip_tools=skip_tools,
    )
    review.diffScopedFindings = [
        f"{r.detector} {r.file}:{r.line} {r.description}"[:200] for r in scoped
    ]
    review.fixInducedFindings = [*locate_fix_induced(prod_diff), *scoped]
    if rescan_note:
        review.notes = (
            f"{review.notes}; {rescan_note}" if review.notes else rescan_note
        )
    # `fix` is a claim about a change that was read. With no diff there is
    # nothing to classify, and `derive_statuses` consults this field. (#3463)
    if files:
        review.classification = classify_fix_vs_mitigation(
            review.fixCategory, prod_diff,
        )
    else:
        review.classification = "unknown"
        gap = (
            f"no diff was available for {fid} (fix status "
            f"{str(fix.get('status') or 'unknown')!r}, no commit recorded), so "
            f"nothing about this fix was assessed"
        )
        review.notes = f"{review.notes}; {gap}" if review.notes else gap
    if files and jev.enabled():
        # The layout question is a fallback for the compiler, and only worth
        # asking where the heuristic would block on it. (#3809)
        ask_layout = compiler is None and review.storageLayoutSafe is False
        _jev_review(repo, review, finding, diff_text, prod_diff, output_dir,
                    ask_layout=ask_layout)
        if review.newExternalCalls:
            _jev_score_calls(repo, review, prod_diff, output_dir)
        _jev_incomplete_fix(repo, review, finding, triage, files, prod_diff, output_dir)
        if review.fixInducedFindings:
            _jev_induced(repo, review, prod_diff, output_dir)
    return review


# ── typed-decision model: is a fix-induced hit a real new bug (#3812) ──────
#
# #3906 routed every fix-induced and diff-scoped hit into `derive_statuses`, so
# any regex match on a line the fix added now blocks `fixed`, including a
# `.call{value: …}` whose return is checked on the next line. With the model on,
# each hit is asked one Noul over the detector output, the diff and the
# enclosing function. The record lands on the hit (`fixInducedFindings[].jev`):
# a "no" keeps the hit in `regressionRiskNotes` and out of the status ladder; a
# "yes" or an unsure answer leaves it blocking, as it does today.


def _jev_induced(
    repo: Path, review: FixDiffReview, prod_diff: str, output_dir: Path | None,
) -> None:
    from audit_core.jev_state import window_state
    from audit_core.phases.p9_remediation import jev_p9

    rows: list[FixInducedFinding] = []
    requests = []
    for i, row in enumerate(review.fixInducedFindings):
        state = window_state(repo, row.file, row.line, context={
            "hit": {"detector": row.detector, "source": row.source,
                    "description": row.description},
            "diff": prod_diff})
        if "skippedReason" in state:
            continue
        rows.append(row)
        requests.append((state, {"realBug": jev_p9.REAL_NEW_BUG},
                         f"{jev_p9.REVIEW}#reviews[findingId={review.findingId}]"
                         f".fixInducedFindings[{i}]"))
    if not requests:
        return
    for row, r in zip(rows, jev.ask_many(requests, output_dir=output_dir,
                                          phase=jev_p9.PHASE), strict=True):
        a = r.get("realBug")
        if a is not None:
            row.jev["realBug"] = a.record(heuristicValue=True)


# ── typed-decision model: is a candidate site the same bug (#3811) ─────────
#
# 9B.3 marked every same-category hit outside the touched files as an
# incomplete fix, so one unrelated reentrancy lead anywhere made a reentrancy
# fix `partial`, and a second unfixed site in the SAME file was never seen. With
# the model on, every same-category site (touched files included, the
# finding's own site excluded) is asked one Noul over the finding, the fixed
# function, the fix diff and the site's neighbourhood. A site counts only when
# the answer is "yes"; an unanswered site keeps the heuristic. The per-site
# records land under `reviews[].jev.incompleteFix`.


def _site(loc: str) -> tuple[str, int | None]:
    file, _, rest = loc.partition(":")
    digits = re.match(r"\d+", rest.strip())
    return file.strip(), (int(digits.group(0)) if digits else None)


def _jev_incomplete_fix(
    repo: Path, review: FixDiffReview, finding: dict, triage: dict,
    files: list[str], prod_diff: str, output_dir: Path | None,
) -> None:
    from audit_core.jev_state import window_state
    from audit_core.phases.p9_remediation import jev_p9

    heuristic = list(review.incompleteFixLocations)
    # Every same-category site, touched files included: the call with no
    # touched files returns them all, in the heuristic's own order.
    every = detect_incomplete_fix(finding, triage, [])
    fid = review.findingId
    own_ids = {fid} - {""}
    own_locs = {str(finding.get("file") or "")}
    line = finding.get("line")
    if line:
        own_locs.add(f"{finding.get('file')}:{line}")
    for e in _triage_entries(triage):
        if own_ids & {e.get("id"), e.get("findingId"), e.get("sourceId")}:
            own_locs.add(_entry_location(e))
    candidates = [loc for loc in every if loc not in own_locs]
    if not candidates:
        return

    fixed = jev_p9.locus_state(repo, finding).get("function", "")
    targets: list[str] = []
    requests = []
    for loc in candidates:
        file, ln = _site(loc)
        if not file or ln is None:
            continue
        ctx = {"finding": jev_p9.finding_record(finding), "diff": prod_diff}
        if fixed:
            ctx["fixedFunction"] = fixed
        state = window_state(repo, file, ln, context=ctx)
        if "skippedReason" in state:
            continue
        targets.append(loc)
        requests.append((state, {"sameRootCause": jev_p9.SAME_ROOT_CAUSE_UNFIXED},
                         f"{jev_p9.REVIEW}#reviews[findingId={fid}]"
                         f".incompleteFixLocations[{loc}]"))
    if not requests:
        return
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    records: dict[str, dict] = {}
    for loc, r in zip(targets, results, strict=True):
        a = r.get("sameRootCause")
        if a is not None:
            records[loc] = a.record(heuristicValue=loc in heuristic)
    if not records:
        return
    kept = [loc for loc in candidates
            if (jev_p9.recorded_noul(records[loc]) == "yes" if loc in records
                else loc in heuristic)]
    review.jev["incompleteFix"] = records
    review.incompleteFixLocations = kept
    review.incompleteFix = bool(kept)


# ── typed-decision model: how exposed each new external call is (#3805) ────
#
# 9B.2 extracts new external calls by regex and reports them flat, so a call
# inside a nonReentrant function and an unguarded low-level call before a
# state write read the same. With the model on, each extracted call is scored
# on `jev_p9.REENTRANCY_LEVELS` over its enclosing function (modifiers
# included) and contract context, one request per enclosing function. The
# score lands beside the hit under `reviews[].jev.regressionRiskScore` and
# orders the call notes in `regressionRiskNotes`; WHICH calls were extracted
# stays the regex's.


def _locate_calls(prod_diff: str, calls: list[str]) -> list[tuple[str, str, int]]:
    """``(call text, file, line)`` for each extracted call found on an added line."""
    pending = list(calls)
    out: list[tuple[str, str, int]] = []
    for path, lineno, text in _added_lines_located(prod_diff):
        line = text.strip()
        if not line or line.startswith("//") or not _EXT_CALL_RE.search(line):
            continue
        key = line[:160]
        if key in pending:
            pending.remove(key)
            out.append((key, path, lineno))
    return out


def _jev_score_calls(
    repo: Path, review: FixDiffReview, prod_diff: str, output_dir: Path | None,
) -> None:
    from audit_core.jev_state import function_state
    from audit_core.phases.p9_remediation import jev_p9
    from audit_core.source_bodies import function_at_line

    groups: dict[tuple[str, int], list[tuple[str, str, int]]] = {}
    for call, path, line in _locate_calls(prod_diff, review.newExternalCalls):
        try:
            src = (repo / path).read_text(errors="replace")
        except OSError:
            continue
        loc = function_at_line(src, line)
        if loc is None:
            continue
        groups.setdefault((path, loc[1]), []).append((call, path, line))
    requests = []
    members: list[list[tuple[str, str, int]]] = []
    for (path, _decl), rows in groups.items():
        state = function_state(repo, path, rows[0][2], context={"diff": prod_diff})
        if "skippedReason" in state:
            continue
        questions = {f"call_{i}": jev_p9.reentrancy_question(c) for i, (c, _p, _l) in
                     enumerate(rows)}
        members.append(rows)
        requests.append((state, questions,
                         f"{jev_p9.REVIEW}#reviews[findingId={review.findingId}]"
                         f".regressionRiskScore"))
    if not requests:
        return
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    scored: list[dict] = []
    for rows, r in zip(members, results, strict=True):
        for i, (call, path, line) in enumerate(rows):
            a = r.get(f"call_{i}")
            if a is not None:
                scored.append({"call": call, "file": path, "line": line,
                               **a.record(heuristicValue="extracted")})
    if scored:
        review.jev["regressionRiskScore"] = scored


def _calls_by_risk(review: FixDiffReview) -> list[str]:
    """``newExternalCalls`` ordered by the model's score, highest first.

    Unscored calls keep their extraction order after the scored ones; with the
    model off this is the list unchanged. (#3805)
    """
    scores: dict[str, float] = {}
    for row in (review.jev or {}).get("regressionRiskScore") or []:
        if isinstance(row, dict) and isinstance(row.get("answer"), (int, float)):
            scores.setdefault(str(row.get("call")), float(row["answer"]))
    if not scores:
        return list(review.newExternalCalls)
    indexed = list(enumerate(review.newExternalCalls))
    indexed.sort(key=lambda t: (t[1] not in scores, -scores.get(t[1], 0.0), t[0]))
    return [c for _i, c in indexed]


_CONTRACT_NAME_RE = re.compile(r"\b(?:abstract\s+contract|contract)\s+(\w+)")


def _compiler_layout_verdict(
    repo: Path, files: list[str], layout_diff: dict | None,
) -> bool | None:
    """The 9A.7 compiler verdict for the contracts *files* declare, or ``None``.

    ``None`` when the compiler diff did not run, or ran without diffing any
    contract this fix touches: unmeasured, so the heuristic still speaks. A
    breaking change in any touched contract is ``False``, whatever else says
    otherwise. (#3809)
    """
    if not isinstance(layout_diff, dict) or layout_diff.get("status") != "run":
        return None
    diffs = layout_diff.get("diffs")
    if not isinstance(diffs, dict) or not diffs:
        return None
    touched: set[str] = set()
    for rel in files:
        if not rel.endswith(".sol") or _TEST_PATH_RE.search(rel):
            continue
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        touched.update(_CONTRACT_NAME_RE.findall(text))
    rows = [diffs[name] for name in sorted(touched) if isinstance(diffs.get(name), dict)]
    if not rows:
        return None
    return not any(r.get("breakingChanges") or r.get("isBreaking") for r in rows)


# ── typed-decision model: the per-fix review (#3766 onwards) ───────────────
#
# Every 9B verdict above is a regex or a ratio. With the model on, the ones
# that are about the fix as a whole are asked in ONE request per fix, over the
# production diff, the finding record and the function at its locus. Each
# answer lands under `reviews[].jev` beside the heuristic value, and overrides
# it only when the answer clears its threshold (`jev.choice_label` /
# `jev.noul_state`); an unsure answer leaves the heuristic standing.
#
# * 9.6: the fix category and fix-vs-mitigation. The regex picked the first
#   rule that matched, so the category depended on rule order, and any pause
#   marker in a guard-added diff made it a mitigation (#2239).
# * 9.7: whether a fix is suspicious. A fix in a base contract the finding's
#   contract inherits from touched "unrelated files" (#2228, #2234), and
#   suspicious means an automatic reject. The causal-path Noul (shared with
#   9.1) and one Noul per deleted test file may each withdraw the heuristic
#   reason they answer; neither adds a reason the heuristic did not measure.

_UNRELATED_REASON = "fix touches files unrelated to finding location"
_DELETED_TEST_REASON = "fix deletes lines in test file: "
_INHERITS_RE = re.compile(r"\bcontract\s+\w+\s+is\s+([^{]+)\{")
_MAX_BASES = 4
_DELETED_TEST_CAP = 20_000


def _deleted_test_lines(diff_text: str) -> dict[str, str]:
    """``{test file: its removed lines}`` for each test file the diff cuts."""
    out: dict[str, str] = {}
    for path, block in _diff_file_blocks(diff_text):
        if not _TEST_PATH_RE.search(path):
            continue
        removed = [ln[1:] for ln in block
                   if ln.startswith("-") and not ln.startswith(_DIFF_MARKER_PREFIXES)]
        text = "\n".join(removed)
        if removed and len(text) <= _DELETED_TEST_CAP:
            out[path] = text
    return out


def _inheritance(repo: Path, state: dict) -> dict[str, str]:
    """``{base contract: skeleton}`` for the bases of the contract at the locus."""
    from audit_core import jev_questions

    m = _INHERITS_RE.search(str(state.get("contract_context") or ""))
    if not m:
        return {}
    out: dict[str, str] = {}
    for base in m.group(1).split(","):
        name = base.split("(", 1)[0].strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", name) or name in out:
            continue
        skel = jev_questions.contract_skeleton(repo, name)
        if skel:
            out[name] = skel
        if len(out) >= _MAX_BASES:
            break
    return out


def _jev_review(
    repo: Path,
    review: FixDiffReview,
    finding: dict,
    diff_text: str,
    prod_diff: str,
    output_dir: Path | None,
    *,
    ask_layout: bool = False,
) -> None:
    from audit_core.jev import Noul
    from audit_core.phases.p9_remediation import jev_p9

    questions: dict = {"fixCategory": jev_p9.FIX_CATEGORY, "fixKind": jev_p9.FIX_KIND,
                       "causalPath": jev_p9.CAUSAL_PATH}
    ctx: dict = {"diff": prod_diff}
    if ask_layout:
        questions["storageLayout"] = jev_p9.STORAGE_LAYOUT
        ctx["newStorageVars"] = list(review.newStorageVars)
        baseline = jev_p9.storage_baseline(output_dir)
        if baseline:
            ctx["storageLayoutBaseline"] = baseline
    deleted = _deleted_test_lines(diff_text)
    if deleted:
        ctx["deletedTests"] = deleted
    deleted_names = sorted(deleted)
    for i, path in enumerate(deleted_names):
        questions[f"deletedTest_{i}"] = Noul(
            f"The fix deletes the lines shown under deletedTests[{path!r}]. Does "
            f"deleting them weaken the test coverage of this finding's bug, so "
            f"that the bug could come back without a test failing?",
            true="the deleted lines tested this bug, and nothing else does",
            false="the deleted lines are unrelated to this bug, or replaced")
    state = jev_p9.locus_state(repo, finding, ctx)
    bases = _inheritance(repo, state)
    if bases:
        state["inheritance"] = bases
    r = jev.ask(state, questions, output_dir=output_dir, phase=jev_p9.PHASE,
                consumer=f"{jev_p9.REVIEW}#reviews[findingId={review.findingId}]")
    if not r:
        return
    _jev_apply_suspicious(review, r, deleted_names)

    # 9.9: only asked when the compiler diff did not cover this fix and the
    # heuristic said unsafe. A confident safe-append lifts the block; an
    # unsure answer leaves it.
    a = r.get("storageLayout")
    if a is not None:
        label = jev.choice_label(a)
        review.jev["storageLayoutSafe"] = a.record(
            heuristicValue=review.storageLayoutSafe, label=label)
        if label in jev_p9.STORAGE_LAYOUT_SAFE:
            review.storageLayoutSafe = jev_p9.STORAGE_LAYOUT_SAFE[label]

    a = r.get("fixCategory")
    if a is not None:
        label = jev.choice_label(a)
        review.jev["fixCategory"] = a.record(heuristicValue=review.fixCategory, label=label)
        if label != "unknown":
            review.fixCategory = label
    a = r.get("fixKind")
    if a is not None:
        label = jev.choice_label(a)
        review.jev["fixKind"] = a.record(heuristicValue=review.classification, label=label)
        if label in jev_p9.FIX_KIND_CLASSIFICATION:
            review.classification = jev_p9.FIX_KIND_CLASSIFICATION[label]


def _jev_apply_suspicious(review: FixDiffReview, r, deleted_names: list[str]) -> None:
    """9.7: withdraw the heuristic reasons the model answers "no" to."""
    reasons = list(review.suspiciousReasons)
    record: dict = {}
    a = r.get("causalPath")
    if a is not None:
        unrelated = any(x.startswith(_UNRELATED_REASON) for x in reasons)
        record["causalPath"] = a.record(heuristicValue=not unrelated)
        if unrelated and jev.noul_state(a) == "yes":
            reasons = [x for x in reasons if not x.startswith(_UNRELATED_REASON)]
    tests: dict[str, dict] = {}
    for i, path in enumerate(deleted_names):
        a = r.get(f"deletedTest_{i}")
        if a is None:
            continue
        tests[path] = a.record(heuristicValue=True)
        if jev.noul_state(a) == "no":
            reasons = [x for x in reasons if x != f"{_DELETED_TEST_REASON}{path}"]
    if tests:
        record["deletedTests"] = tests
    if not record:
        return
    record["heuristicValue"] = review.suspicious
    if reasons != review.suspiciousReasons:
        record["heuristicReasons"] = list(review.suspiciousReasons)
    review.suspiciousReasons = reasons
    review.suspicious = bool(reasons)
    review.jev["suspicious"] = record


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
        _log("no fixes to review: remediation input missing/empty (degraded)")
    for fix in fixes:
        if not isinstance(fix, dict):
            continue
        fid = fix.get("findingId", "")
        finding = fmap.get(fid, {})
        review = review_single_fix(
            repo, fix, finding, triage,
            upgradeable=upgradeable, skip_tools=skip_tools,
            output_dir=output_dir,
            layout_diff=remediation.get("storageLayoutDiff"),
        )
        result.reviews.append(review)

        # `is False` -- None means the layout was never assessed (no diff), and
        # the note below asserts new storage vars were *found*. (#3463)
        if review.storageLayoutSafe is False:
            result.regressionRiskNotes.append(
                f"{fid}: new storage var(s) in an upgradeable contract. "
                f"Verify storage layout compatibility"
            )
        for call in _calls_by_risk(review):
            result.regressionRiskNotes.append(
                f"{fid}: new external call introduced by fix: {call}"
            )
        for hit in review.fixInducedHits:
            result.regressionRiskNotes.append(
                f"{fid}: fix-induced hazard '{hit}'"
            )
        for hit in review.diffScopedFindings:
            result.regressionRiskNotes.append(
                f"{fid}: fix-diff detector hit: {hit}"
            )
        if review.incompleteFix:
            result.incompleteFixes.append(
                f"{fid}: same pattern still present at "
                f"{', '.join(review.incompleteFixLocations[:3])}"
            )
        if review.notes:
            result.regressionRiskNotes.append(f"{fid}: {review.notes}")

    # A review that ASSESSED nothing is degraded, whether or not it had rows to
    # iterate. `degraded = not fixes` catches only the missing-input case, so a
    # run with 37 fixes and 37 per-finding notes each saying "nothing about this
    # fix was assessed" came back `degraded: false`. A tool that assessed
    # nothing is degraded by definition, and the count of rows is not the
    # measure of that. (#3542)
    assessed = sum(1 for r in result.reviews if r.classification != "unknown")
    if result.reviews and not assessed:
        result.degraded = True
        gap = (
            f"{len(result.reviews)} fix(es) were listed and NONE was assessed: "
            f"no diff was available for any of them, so every classification is "
            f"'unknown'. This is an unreviewed set, not a clean review"
        )
        result.notes = f"{result.notes}; {gap}" if result.notes else gap
        _log(gap)

    if output_dir:
        save_raw(
            output_dir, "remediation-review-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log(
        f"reviewed {len(result.reviews)} fixes ({assessed} actually assessed), "
        f"{len(result.incompleteFixes)} incomplete, "
        f"{len(result.regressionRiskNotes)} regression notes"
    )
    return result
