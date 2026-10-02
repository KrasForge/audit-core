"""
Phase 9A — Automated Remediation Verification

Fully automated checks after fixes are applied:
  9A.1 — Fix Verification          (diff analysis, PoC re-run, regression)
  9A.2 — Deployment Verification   (bytecode match, proxy wiring, params)
  9A.3 — Operational Readiness     (monitoring, emergency, multisig scan)
  9A.4 — Knowledge Capture         (bug patterns, scanner rules, invariants)
  9A.5 — Scanner Health            (aggregate hit rate, FP rate)
  9A.6 — Mitigation Priority       (the p2 cut-set as a coverage-ranked fix order)

→ writes ``remediation.json``
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.models import (
    DeploymentVerification,
    FixVerification,
    KnowledgeCaptured,
    OperationalReadiness,
    Remediation,
    ScannerHealth,
    _strip_empty_jev,
)
from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
    remediation_priority,
)
from audit_core.runner import log, run, save_raw, which
from audit_core.sol_scope import _is_dot_dir, excluded_segment

PHASE = "9A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 9A.1  Fix Verification ─────────────────────────────────────────────


# Finding keys that carry a source locus. Report findings (doc 9.1's delivered
# set) don't carry these, so they're back-filled from the upstream finding of the
# same id to keep the locus-precise fix check working. (#1231/#1221)
_LOCUS_KEYS = ("file", "line", "startLine", "lineStart")


def _locus_index(*sources: dict) -> dict[str, dict]:
    """Map finding id → the upstream finding dict that carries its source locus."""
    out: dict[str, dict] = {}
    for src in sources:
        for e in (src or {}).get("findings") or []:
            if not isinstance(e, dict):
                continue
            fid = e.get("id") or e.get("findingId") or ""
            if fid and fid not in out:
                out[fid] = e
    return out


def resolve_fix_set(
    report: dict | None,
    findings: dict | None,
    triage: dict | None = None,
) -> dict:
    """Return the canonical 9A fix-verification set.

    Doc 9.1 defines the fix input as the *delivered* ``report.json`` ``findings[]``
    (the post-triage set actually reported), not the p4 pre-triage
    ``findings.json``. Verifying over the delivered set means findings dropped or
    merged during triage are no longer "verified", and the verified set is exactly
    the delivered set. (#1231)

    Report findings carry no source locus, so each is back-filled with the
    ``file``/``line`` of the upstream finding of the same id — matched directly,
    then via the report's ``traceability`` ``sourceId`` when the report re-assigned
    ids — preserving the locus-precise fix check (#1221). When no delivered report
    is present the raw upstream set is used unchanged.
    """
    report_findings = (report or {}).get("findings") or []
    if not report_findings:
        return findings or triage or {}

    locus = _locus_index(findings or {}, triage or {})
    # report finding id → upstream source id, from the report's own traceability
    src_of: dict[str, str] = {}
    for link in (report or {}).get("traceability") or []:
        if isinstance(link, dict):
            rid, sid = link.get("findingId", ""), link.get("sourceId", "")
            if rid and sid:
                src_of[rid] = sid

    resolved: list[dict] = []
    for f in report_findings:
        if not isinstance(f, dict):
            continue
        merged = dict(f)
        fid = f.get("id") or f.get("findingId") or ""
        up = locus.get(fid) or locus.get(src_of.get(fid, ""))
        if up:
            for key in _LOCUS_KEYS:
                if key not in merged and key in up:
                    merged[key] = up[key]
        resolved.append(merged)
    return {"findings": resolved}


def verify_fixes(
    repo: Path,
    findings: dict,
    *,
    fix_branch: str = "",
    base_branch: str = "",
    validated_findings: dict | None = None,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> list[FixVerification]:
    """9A.1 — Verify each reported finding has a corresponding fix.

    Cross-references finding IDs against git log commit messages and
    diff hunks to determine fix status. When ``validated_findings`` carries
    proven PoCs, each one is re-executed against the patched code (#708).
    """
    finding_list = findings.get("findings", [])
    if not finding_list:
        _log("no findings to verify")
        return []

    # Collect fix commits
    fix_commits = _collect_fix_commits(repo, fix_branch, base_branch)
    poc_map = _poc_map(validated_findings or {})

    verifications: list[FixVerification] = []
    for f in finding_list:
        if not isinstance(f, dict):
            continue
        fid = f.get("id", f.get("findingId", ""))
        if not fid:
            continue
        v = _verify_single_fix(
            repo, fid, f, fix_commits,
            poc=poc_map.get(fid),
            skip_tools=skip_tools,
            output_dir=output_dir,
        )
        verifications.append(v)

    # One suite run for the whole phase, fanned out — `regressionResult` is a
    # suite-wide signal by construction (`--fail-fast` aborts at the first
    # failure), so every finding must see the same value. (#2232)
    if verifications:
        if jev.enabled():
            regression, suite_output = _run_regression_suite_output(
                repo, skip_tools=skip_tools)
        else:
            regression, suite_output = _run_regression_suite(
                repo, skip_tools=skip_tools), ""
        if regression:
            for v in verifications:
                v.regressionResult = regression
        # The suite result stays on every finding: it is measured, and a red
        # suite is red. The model only says which fix each failure belongs
        # to. (#3763)
        if regression == "fail" and jev.enabled():
            by_id = {str(f.get("id", f.get("findingId", ""))): f
                     for f in finding_list if isinstance(f, dict)}
            _jev_attribute_regression(repo, verifications, by_id, suite_output,
                                      output_dir)

    # "verified 46 fixes" was the log line for a run where all 46 were
    # `no-fix-found`. Terse mode is on by default, so for an agent-driven run
    # the log line IS the result. Report the partition. (#3465)
    _verified = sum(1 for v in verifications if v.status == "fixed")
    _missing = sum(1 for v in verifications if v.status == "no-fix-found")
    _log(
        f"verified {_verified}/{len(verifications)} fixes"
        + (f" ({_missing} no-fix-found)" if _missing else "")
    )
    return verifications


def _apply_storage_layout_safe(
    fixes: list[FixVerification],
    prior_review: dict | None,
) -> None:
    """Set each fix's ``storageLayoutSafe`` from the 9B fix-diff review.

    Doc 9.1 lists "storage layout preserved?" as a fix-verification field, but 9A
    never set it (it stayed default ``True``). The 9B review computes real
    storage-layout safety per fix (``review.reviews[].storageLayoutSafe``); when a
    prior review is present on disk — the idempotent 9A re-run after 9B (#1219) —
    copy its per-finding verdict onto the 9A verification. With no review yet the
    safe default stands. (#1231)
    """
    # `None` on a review means "not assessed" (#3463) and must not be coerced
    # to a `False` verdict here -- `bool(None)` would flip an unmeasured field
    # into a positive layout-unsafe claim, which is the opposite error.
    reviews = (prior_review or {}).get("reviews") or []
    verdict = {
        r["findingId"]: bool(r["storageLayoutSafe"])
        for r in reviews
        if isinstance(r, dict) and r.get("findingId")
        and r.get("storageLayoutSafe") is not None
    }
    for v in fixes:
        if v.findingId in verdict:
            v.storageLayoutSafe = verdict[v.findingId]


def _load_prior_review(
    output_dir: Path | None,
    prior_review: dict | None,
) -> dict | None:
    """Resolve the real 9B fix-diff review to feed ``_apply_storage_layout_safe``.

    In the canonical ``remediation_check → remediation_review →
    remediation_finalize`` flow the 9B review is written to a *standalone*
    ``remediation-review.json`` and is only embedded into ``remediation.json``
    at 9C. The 9A caller passes the still-empty embedded ``review`` block as
    ``prior_review``, so on the 9A run the storage-layout transfer never fired
    and ``fixes[].storageLayoutSafe`` kept its ``True`` default even for a fix
    9B flagged unsafe. (#1764)

    Prefer the on-disk ``remediation-review.json`` (the real 9B verdict): when
    it loads to a dict with a truthy ``reviews``, use it; otherwise fall back to
    the passed ``prior_review``. A missing / unreadable / empty file degrades to
    the fallback so the safe default still stands.
    """
    if output_dir is not None:
        path = Path(output_dir) / "remediation-review.json"
        try:
            loaded = json.loads(path.read_text())
        except (OSError, ValueError):
            loaded = None
        if isinstance(loaded, dict) and loaded.get("reviews"):
            return loaded
    return prior_review


def _poc_map(validated_findings: dict) -> dict[str, dict]:
    """Map findingId → PoCInfo-shaped dict from validated findings."""
    out: dict[str, dict] = {}
    for e in validated_findings.get("findings") or []:
        if not isinstance(e, dict):
            continue
        # Key by sourceId (== the p4 finding id the fix set is keyed by);
        # the validated finding's own ``id`` is a separate CAND- id space, so
        # keying on it makes the PoC re-run join always miss.
        fid = e.get("sourceId") or e.get("id") or e.get("findingId") or ""
        poc = e.get("poc")
        if fid and isinstance(poc, dict):
            out[fid] = poc
    return out


# A non-zero exit means "the PoC did not pass", but that covers both a genuine
# post-fix revert AND a tooling failure (compile error, removed/renamed test,
# missing dependency). These signatures mark the latter, so a build break is
# reported ``not-runnable`` rather than mistaken for a neutralised exploit.
#
# This used to list a bare ``"panic:"``, which also matches how Foundry prints a
# Solidity ``Panic(uint256)`` revert on a failing test line
# (``[FAIL: panic: arithmetic underflow or overflow (0x11)]``). That is the
# usual shape of an arithmetic fix working, and it read as a setup error, so
# the fix was recorded ``not-runnable`` when the evidence said ``neutralised``.
# Only a Rust-side tool crash (``thread 'main' panicked at``, a backtrace) is a
# tooling panic. (#3905)
_POC_SETUP_ERROR_SIGNATURES = (
    "compiler error", "compilation failed", "failed to compile",
    "could not compile", "error: expected", "parsererror",
    "no tests to run", "no tests match", "0 tests", "no test suites",
    "command not found", "unknown command", "no such file",
    "cannot find", "modulenotfounderror", "importerror",
    "traceback (most recent call last)", "failed to resolve",
    "error: failed to", "setup failed", "panicked at", "stack backtrace:",
    "timed out after",
)


def reexecute_poc(
    repo: Path,
    poc: dict,
    *,
    skip_tools: bool = False,
) -> str:
    """#708 — re-execute a validated PoC against the patched code.

    In this pipeline a PoC test PASSES (exit 0) while the exploit still
    works; a correct fix should make it revert. Returns one of
    ``exploit-still-works`` / ``exploit-neutralised`` / ``not-runnable``.

    A non-zero exit is only read as ``exploit-neutralised`` when the test
    actually ran and failed; a compile/setup failure (the test never ran)
    returns ``not-runnable`` so a build break is not mistaken for a fix.
    """
    return reexecute_poc_classified(repo, poc, skip_tools=skip_tools)[0]


#: How a failed PoC run maps onto the ``pocResult`` vocabulary. Only
#: ``neutralised-by-fix`` is evidence the fix works; the other three are not,
#: and the model may never manufacture ``exploit-still-works``, which is a
#: claim only a measured rc 0 makes. (#3761)
_POC_OUTCOME_RESULT = {
    "neutralised-by-fix": "exploit-neutralised",
    "failed-unrelated": "not-runnable",
    "build/setup-error": "not-runnable",
    "still-exploitable-different-assert": "not-runnable",
}

#: The tail of a PoC run sent as state: the failing line and the trace above it.
_POC_OUTPUT_TAIL = 4000
_POC_SOURCE_CAP = 30_000


def reexecute_poc_classified(
    repo: Path,
    poc: dict,
    *,
    skip_tools: bool = False,
    finding: dict | None = None,
    diff_text: str = "",
    output_dir: Path | None = None,
) -> tuple[str, dict]:
    """:func:`reexecute_poc`, plus the typed-model record when one was asked.

    Return codes 0 and 124 are measured and are answered before the model is
    ever consulted. Only the ambiguous branch, a non-zero exit that is not a
    timeout, is classified by a Choice over the PoC output tail, the PoC test
    source and the fix diff; the signature match is kept as ``heuristicValue``
    and an unsure answer leaves it standing. (#3761)
    """
    command = (poc.get("command") or "").strip()
    if skip_tools or not command:
        return "not-runnable", {}
    try:
        parts = shlex.split(command)
    except ValueError:
        return "not-runnable", {}
    if not parts or not which(parts[0]):
        return "not-runnable", {}
    try:
        result = run(parts, cwd=repo, timeout=180)
    except Exception:
        return "not-runnable", {}
    if result.returncode == 0:
        return "exploit-still-works", {}
    # A timeout (runner.run returns rc 124) means the PoC never finished, not
    # that the exploit was neutralised — reading it as a fix would be a false
    # positive. Treat it as inconclusive/not-runnable.
    if result.returncode == 124:
        return "not-runnable", {}
    raw = f"{getattr(result, 'stdout', '') or ''}\n{getattr(result, 'stderr', '') or ''}"
    output = raw.lower()
    if any(sig in output for sig in _POC_SETUP_ERROR_SIGNATURES):
        heuristic = "not-runnable"
    else:
        heuristic = "exploit-neutralised"
    if not jev.enabled():
        return heuristic, {}

    from audit_core.phases.p9_remediation import jev_p9

    state: dict = {"pocOutputTail": raw[-_POC_OUTPUT_TAIL:], "exitCode": result.returncode,
                   "finding": jev_p9.finding_record(finding), "diff": diff_text}
    src_file = str(poc.get("file") or "")
    if src_file:
        try:
            text = (repo / src_file).read_text(errors="replace")
        except OSError:
            text = ""
        if text and len(text) <= _POC_SOURCE_CAP:
            state["pocSource"] = text
    fid = str((finding or {}).get("id") or (finding or {}).get("findingId") or "")
    r = jev.ask(state, {"outcome": jev_p9.POC_OUTCOME}, output_dir=output_dir,
                phase=jev_p9.PHASE,
                consumer=f"{jev_p9.REMEDIATION}#fixes[findingId={fid}].pocResult")
    a = r.get("outcome")
    if a is None:
        return heuristic, {}
    label = jev.choice_label(a)
    verdict = _POC_OUTCOME_RESULT.get(label, heuristic)
    return verdict, a.record(heuristicValue=heuristic, label=label)


def _collect_fix_commits(
    repo: Path, fix_branch: str, base_branch: str,
) -> list[dict]:
    """Get commits between base..fix branches referencing finding IDs."""
    if not (repo / ".git").is_dir():
        return []

    range_spec = ""
    if fix_branch and base_branch:
        range_spec = f"{base_branch}..{fix_branch}"
    elif fix_branch:
        range_spec = fix_branch

    cmd = ["git", "log", "--oneline", "--no-decorate"]
    if range_spec:
        cmd.append(range_spec)
    else:
        cmd.extend(["-50"])  # last 50 commits as fallback

    result = run(cmd, cwd=repo, timeout=15)
    if result.returncode != 0 or not result.stdout:
        return []

    commits: list[dict] = []
    for line in result.stdout.strip().splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) >= 2:
            commits.append({"hash": parts[0], "message": parts[1]})
        elif parts:
            commits.append({"hash": parts[0], "message": ""})
    return commits


# How far (in lines) a substantive diff hunk may sit from the reported finding
# line and still count as touching its locus. A window absorbs the line drift a
# fix commit introduces above the finding without letting an unrelated edit
# elsewhere in the same file masquerade as addressing the root cause.
_LOCUS_MARGIN = 10

# A changed diff line that is blank or a Solidity/JS/shell-style comment carries
# no behaviour; a diff made up entirely of such lines is not evidence of a fix.
_COMMENT_PREFIXES = ("//", "/*", "*/", "*", "#")


def _is_substantive_code(line: str) -> bool:
    """Return ``True`` for a changed diff line that alters behaviour.

    Whitespace-only and comment-only edits (the ``//``/``/* … */``/``#`` cases)
    are treated as non-substantive so that a comment or reformatting commit is
    not mistaken for a fix. (#1221)
    """
    s = line.strip()
    if not s:
        return False
    return not s.startswith(_COMMENT_PREFIXES)


def _diff_header_matches(header: str, target_file: str) -> bool:
    """Whether a ``diff --git a/… b/…`` header refers to *target_file*.

    Matches on a full path-suffix relationship rather than a bare substring, so
    ``Vault.sol`` no longer matches ``MockVault.sol`` and ``src/Vault.sol`` no
    longer matches ``src/VaultHelper.sol``. (#1221)
    """
    m = re.match(r"diff --git a/(.+?) b/(.+)$", header)
    if not m:
        return False
    tf = target_file.strip().lstrip("./")
    if not tf:
        return False
    for p in (m.group(1).strip(), m.group(2).strip()):
        if p == tf or p.endswith("/" + tf) or tf.endswith("/" + p):
            return True
    return False


def _substantive_change_to_file(
    repo: Path,
    commit_hash: str,
    target_file: str,
    target_line: int | None,
) -> tuple[bool, bool]:
    """Inspect *commit_hash*'s diff for a real code change to the finding.

    Returns ``(has_substantive_change, covers_finding_line)`` where:

    * ``has_substantive_change`` — the commit adds or removes at least one
      non-comment, non-whitespace line in *target_file* (or, when *target_file*
      is empty, anywhere in the commit).
    * ``covers_finding_line`` — such a change sits within ``_LOCUS_MARGIN`` lines
      of *target_line* on either the pre- or post-image side. Always ``False``
      when *target_line* is unknown.

    A bare commit-message mention, a comment/whitespace-only edit, or a touch of
    an unrelated same-named file therefore yields ``(False, False)``. (#1221)
    """
    # ``-w`` (ignore all whitespace) means a pure re-indentation of a code line
    # produces no hunk, so a whitespace-only edit cannot register as a change;
    # comment-only edits are filtered separately by ``_is_substantive_code``.
    result = run(
        ["git", "diff-tree", "-p", "-w", "--no-commit-id", "-r", commit_hash],
        cwd=repo,
        timeout=15,
    )
    if result.returncode != 0 or not result.stdout:
        return (False, False)
    return _scan_diff_for_change(result.stdout, target_file, target_line)


def _scan_diff_for_change(
    diff_text: str, target_file: str, target_line: int | None,
) -> tuple[bool, bool]:
    """The pure half of :func:`_substantive_change_to_file`, over a diff text.

    Split out so the typed-model commit match (#3757) measures the same two
    facts about a commit whose message does not name the finding.
    """
    match_all = not target_file.strip()
    in_target = match_all
    old_ln = new_ln = 0
    found = covered = False

    for raw in diff_text.splitlines():
        if raw.startswith("diff --git"):
            in_target = match_all or _diff_header_matches(raw, target_file)
            continue
        if not in_target:
            continue
        if raw.startswith("@@"):
            m = re.search(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
            if m:
                old_ln, new_ln = int(m.group(1)), int(m.group(2))
            continue
        if raw.startswith(("+++", "---", "\\")):
            continue
        marker = raw[:1]
        if marker == "+":
            if _is_substantive_code(raw[1:]):
                found = True
                if target_line is not None and abs(new_ln - target_line) <= _LOCUS_MARGIN:
                    covered = True
            new_ln += 1
        elif marker == "-":
            if _is_substantive_code(raw[1:]):
                found = True
                if target_line is not None and abs(old_ln - target_line) <= _LOCUS_MARGIN:
                    covered = True
            old_ln += 1
        else:  # context line
            old_ln += 1
            new_ln += 1

    return (found, covered)


def _finding_line(finding: dict) -> int | None:
    """Extract a 1-based source line from a finding, if it carries one."""
    for key in ("line", "startLine", "lineStart"):
        val = finding.get(key)
        if isinstance(val, bool):
            continue
        if isinstance(val, int) and val > 0:
            return val
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
    return None


def _verify_single_fix(
    repo: Path,
    finding_id: str,
    finding: dict,
    fix_commits: list[dict],
    *,
    poc: dict | None = None,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> FixVerification:
    """Check if a fix commit exists for the given finding ID.

    A commit whose message merely mentions the finding id is not, on its own,
    evidence of a fix: the commit must also make a substantive (non-comment,
    non-whitespace) code change to the finding's file before the finding is
    marked ``fix-identified``, and that change must land at/near the reported
    line before ``rootCauseAddressed`` is set. A commit that only references the
    id (or touches the file with a comment/whitespace-only edit) is recorded as
    ``fix-referenced`` so downstream 9C leaves it unresolved rather than
    over-claiming a fix. (#1221)
    """
    v = FixVerification(findingId=finding_id)
    target_file = finding.get("file", "")
    target_line = _finding_line(finding)

    # Commits whose message references this finding id — necessary but no
    # longer sufficient on their own.
    fid_lower = finding_id.lower()
    referencing = [
        c for c in fix_commits
        if fid_lower in c.get("message", "").lower()
    ]
    if not referencing:
        v.status = "no-fix-found"
        # The message-id test is a proxy: a correct fix whose message omits
        # the id was never credited. With the model on, every commit in range
        # is asked; off, this is today's early return exactly. (#3757)
        if not (jev.enabled() and fix_commits):
            return v
        _jev_match_commit(repo, v, finding, fix_commits, set(),
                          target_file, target_line, output_dir)
        if v.status == "no-fix-found":
            return v
    else:
        # Require actual code-change evidence at the finding's locus. Prefer a
        # referencing commit whose substantive change also covers the reported
        # line; fall back to any referencing commit with a substantive change
        # to the file.
        fix_commit: dict | None = None
        root_cause_covered = False
        for c in referencing:
            substantive, covers = _substantive_change_to_file(
                repo, c["hash"], target_file, target_line,
            )
            if not substantive:
                continue
            if fix_commit is None:
                fix_commit = c
                root_cause_covered = covers
            if covers:
                fix_commit = c
                root_cause_covered = True
                break

        if fix_commit is not None:
            v.commitHash = fix_commit["hash"]
            v.status = "fix-identified"
            v.rootCauseAddressed = root_cause_covered
        else:
            # A commit names the finding but makes no substantive change to its
            # locus (e.g. a comment- or whitespace-only edit, or a touch of an
            # unrelated same-named file). Record the reference without claiming
            # a fix. (#1221)
            v.commitHash = referencing[0]["hash"]
            v.status = "fix-referenced"
            v.notes = (
                "commit references finding id but no substantive code change to "
                f"{target_file or 'the finding locus'} was found"
            )
        if jev.enabled():
            _jev_match_commit(repo, v, finding, fix_commits,
                              {c["hash"] for c in referencing},
                              target_file, target_line, output_dir)

    # #708 — re-execute the validated PoC against the patched code.
    if poc:
        if jev.enabled():
            from audit_core.phases.p9_remediation import jev_p9

            diff = jev_p9.production_diff(jev_p9.commit_diff(repo, v.commitHash))
            v.pocResult, rec = reexecute_poc_classified(
                repo, poc, skip_tools=skip_tools, finding=finding,
                diff_text=diff, output_dir=output_dir)
            if rec:
                v.jev["pocResult"] = rec
        else:
            v.pocResult = reexecute_poc(repo, poc, skip_tools=skip_tools)

    return v


# ── typed-decision model: which commit fixes the finding (#3757) ───────────
#
# The match above needs the finding id in the commit message and a changed line
# within ten of the reported one (#1221). Both are proxies. With the model on,
# each commit in range (up to a cap) is asked two Nouls over the commit's diff,
# the finding record and the code at its locus: does it address the finding,
# and does it change the causal path. The answers sit beside the heuristic and
# may only CREDIT a fix the proxies missed:
#
# * a commit the model says addresses the finding, and that makes a MEASURED
#   substantive code change (the same `git diff-tree -w` test the heuristic
#   uses), is the fix commit when the heuristic found none or only a bare
#   reference. The model never un-credits a heuristic match.
# * `rootCauseAddressed` is filled from the causal-path answer only where the
#   heuristic left it False: no line to measure against, or a change outside
#   the ten-line window. A heuristic True is never cleared.
#
# PoC return codes and the regression suite are not inputs and not touched.

#: Commits asked per finding. A fix range is short; a 50-commit fallback log is
#: not, and asking 50 questions per finding about unrelated commits is cost
#: without signal.
_JEV_MAX_COMMITS = 20


def _jev_match_commit(
    repo: Path,
    v: FixVerification,
    finding: dict,
    fix_commits: list[dict],
    referencing: set[str],
    target_file: str,
    target_line: int | None,
    output_dir: Path | None,
) -> None:
    from audit_core.phases.p9_remediation import jev_p9

    candidates: list[tuple[dict, bool, bool]] = []
    requests: list[jev.Request] = []
    for c in fix_commits[:_JEV_MAX_COMMITS]:
        res = run(["git", "diff-tree", "-p", "-w", "--no-commit-id", "-r", c["hash"]],
                  cwd=repo, timeout=15)
        tree = res.stdout if res.returncode == 0 and res.stdout else ""
        substantive, _ = _scan_diff_for_change(tree, "", None)
        _, covers = _scan_diff_for_change(tree, target_file, target_line)
        diff = jev_p9.production_diff(jev_p9.commit_diff(repo, c["hash"]))
        if not substantive or not diff.strip():
            continue
        state = jev_p9.locus_state(repo, finding, {
            "commit": {"hash": c["hash"], "message": c.get("message", "")},
            "diff": diff,
        })
        candidates.append((c, substantive, covers))
        requests.append((state, {"addresses": jev_p9.COMMIT_ADDRESSES,
                                 "causalPath": jev_p9.CAUSAL_PATH},
                         f"{jev_p9.REMEDIATION}#fixes[findingId={v.findingId}]"
                         f".commit[{c['hash']}]"))
    if not requests:
        return
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)

    rows: list[dict] = []
    best: tuple[float, dict, bool, jev.Answer | None, jev.Answer] | None = None
    for (c, _sub, covers), r in zip(candidates, results, strict=True):
        addr, causal = r.get("addresses"), r.get("causalPath")
        if addr is None and causal is None:
            continue
        row: dict = {"commit": c["hash"]}
        if addr is not None:
            row["addresses"] = addr.record(heuristicValue=c["hash"] in referencing)
        if causal is not None:
            row["causalPath"] = causal.record(heuristicValue=covers)
        rows.append(row)
        if addr is not None and jev.noul_state(addr) == "yes" and (
                best is None or addr.probability > best[0]):
            best = (addr.probability, c, covers, causal, addr)
    if not rows:
        return
    v.jev["commitMatch"] = rows

    heuristic_status = v.status
    if v.status in ("no-fix-found", "fix-referenced") and best is not None:
        _p, c, covers, causal, addr = best
        v.commitHash = c["hash"]
        v.status = "fix-identified"
        v.rootCauseAddressed = covers or jev.noul_state(causal) == "yes"
        v.notes = ""
        v.jev["matchedBy"] = {"commit": c["hash"], "decisionId": addr.decisionId,
                              "heuristicValue": heuristic_status}
    elif v.status == "fix-identified" and not v.rootCauseAddressed:
        for row in rows:
            if row["commit"] == v.commitHash and \
                    jev_p9.recorded_noul(row.get("causalPath")) == "yes":
                v.rootCauseAddressed = True
                break


#: The suite never ran. A THIRD state, deliberately: a boolean-shaped field with
#: a pessimistic default is indistinguishable from a measured negative, and
#: reading one as the other turned "there is no fix branch" into "the regression
#: suite fails after the fix" on 37 findings. (#3542)
REGRESSION_NOT_RUN = "not-run"


def _run_regression_suite(repo: Path, *, skip_tools: bool = False) -> str:
    """Run the project's test suite once: ``pass`` / ``fail`` / ``not-run``.

    This used to live inside `_verify_single_fix`, i.e. inside the per-finding
    loop — but the command takes no per-finding argument (no `--match-test`, no
    `--match-path`), so it was the same invocation every iteration against the
    same worktree, producing the same value for all N findings. At `timeout=180`
    a 20-finding engagement spent up to an hour recomputing one boolean, and a
    flaky suite could report a self-inconsistent regression state across
    `fixes[]`. Hoisted so it runs once and fans out. (#2232)
    """
    return _run_regression_suite_output(repo, skip_tools=skip_tools)[0]


def _run_regression_suite_output(
    repo: Path, *, skip_tools: bool = False,
) -> tuple[str, str]:
    """:func:`_run_regression_suite`, plus the suite's output for attribution."""
    if skip_tools or not which("forge") or not (repo / "foundry.toml").exists():
        return REGRESSION_NOT_RUN, ""
    result = run(["forge", "test", "--fail-fast"], cwd=repo, timeout=180)
    # An un-run suite is not a failing suite. #3530's gate, on this side of the
    # pipeline: a tree with no collectable tests, or one where `forge test` could
    # not get as far as running any, is NOT-RUN — and a `fail` here fans out to
    # every finding, so a snapshot with no runnable suite printed "Regression |
    # fail" on all 29 rows of a client deliverable. #3542's argument, one layer
    # up from the field it fixed. (#3681)
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
        executed_test_count,
    )

    output = f"{result.stdout or ''}\n{result.stderr or ''}"
    executed = executed_test_count(output)
    if executed == 0:
        return REGRESSION_NOT_RUN, output
    return ("pass" if result.returncode == 0 else "fail"), output


# ── typed-decision model: which fix a regression failure belongs to (#3763) ──
#
# The suite runs once and its one result is copied to every finding (#2232), so
# one failing test marked every fix as regressing and the fix that genuinely
# broke it was indistinguishable from the rest. With the model on and the suite
# red, each fix is asked one Noul per failing test, over the fix diff, the
# finding and the suite output. A "yes" attaches the failure to that fix
# (`fixes[].jev.regressionAttribution`); anything else lands under
# `regressionNotAttributed`. `regressionResult` is not touched.

_FORGE_FAIL_RE = re.compile(r"\[FAIL[^\]]*\]\s+(\w+)\s*\(")
_SUITE_OUTPUT_TAIL = 6000
_ATTRIBUTABLE = frozenset({"fix-identified", "fix-referenced"})


def failing_tests(output: str) -> list[str]:
    """The test names forge reported as failing, in order. Pure."""
    out: list[str] = []
    for m in _FORGE_FAIL_RE.finditer(output or ""):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def _jev_attribute_regression(
    repo: Path,
    verifications: list[FixVerification],
    findings: dict[str, dict],
    suite_output: str,
    output_dir: Path | None,
) -> None:
    from audit_core.jev import Noul
    from audit_core.phases.p9_remediation import jev_p9

    tests = failing_tests(suite_output)
    if not tests:
        return
    questions = {f"caused_{i}": Noul(
        f"The regression suite fails on `{name}` after the fixes were applied. "
        f"Is this failure caused by the fix in the state's diff, rather than by "
        f"another fix or by something that was already broken?",
        true="this fix's change is what makes the test fail",
        false="the failure comes from elsewhere") for i, name in enumerate(tests)}
    tail = suite_output[-_SUITE_OUTPUT_TAIL:]
    targets: list[FixVerification] = []
    requests: list[jev.Request] = []
    for v in verifications:
        if v.status not in _ATTRIBUTABLE or not v.commitHash:
            continue
        diff = jev_p9.production_diff(jev_p9.commit_diff(repo, v.commitHash))
        if not diff.strip():
            continue
        state = jev_p9.locus_state(repo, findings.get(v.findingId), {
            "diff": diff, "failingTests": tests, "suiteOutputTail": tail})
        targets.append(v)
        requests.append((state, questions,
                         f"{jev_p9.REMEDIATION}#fixes[findingId={v.findingId}]"
                         f".regressionAttribution"))
    if not requests:
        return
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    for v, r in zip(targets, results, strict=True):
        caused: dict[str, dict] = {}
        not_caused: dict[str, dict] = {}
        for i, name in enumerate(tests):
            a = r.get(f"caused_{i}")
            if a is None:
                continue
            rec = a.record(heuristicValue=True, test=name)
            (caused if jev.noul_state(a) == "yes" else not_caused)[name] = rec
        if caused:
            v.jev["regressionAttribution"] = caused
        if not_caused:
            v.jev["regressionNotAttributed"] = not_caused


# ── 9A.2  Deployment Verification ──────────────────────────────────────


def verify_deployment(
    repo: Path,
    deployment_info: dict,
    *,
    skip_tools: bool = False,
) -> DeploymentVerification:
    """9A.2 — Verify deployment matches audited code.

    Checks bytecode match, proxy wiring, and parameters from
    deployment metadata.

    Every result field is tri-state: ``True`` verified, ``False`` a real
    measured mismatch, ``None`` NOT CHECKED. A field is only ever assigned a
    bool by the branch that actually measured it, so a target with no
    deployment (or no RPC, or no baseline to compare against) comes back
    all-``None`` with ``status`` saying so, instead of the all-``False`` block
    that used to render as four failed checks. (#3720)
    """
    dv = DeploymentVerification()
    #: What stopped each check from running, in the operator's words. Collected
    #: as we go so ``reason`` can name the missing input rather than say
    #: "unverified" four times.
    blocked: list[str] = []

    # Extract expected commit from deployment info
    expected_commit = deployment_info.get("commitHash", "")
    if not expected_commit:
        blocked.append("no commitHash was supplied, so the deployed commit "
                       "was not compared")
    elif not (repo / ".git").is_dir():
        blocked.append("the target is not a git checkout, so the deployed "
                       "commit was not compared")
    else:
        result = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
        if result.returncode == 0:
            actual = result.stdout.strip()
            dv.commitMatch = actual.lower().startswith(
                expected_commit.lower(),
            )
        else:
            blocked.append("git rev-parse failed, so the deployed commit was "
                           "not compared")

    # Proxy wiring / initializer / parameter status.
    #
    # These were previously copied verbatim from the operator-supplied
    # ``deployment_info`` into the verified-result fields, so an operator (or a
    # mistaken config) writing ``initializerCalled: true`` produced a report
    # asserting the initializer was checked on-chain when nothing was — the
    # classic uninitialized-proxy risk read as green. We now populate a
    # verified-result field only from independent evidence and record every
    # unverified operator claim under ``operatorAsserted`` instead. (#1223)
    asserted: dict[str, object] = {
        key: deployment_info[key]
        for key in ("proxyWiring", "initializerCalled", "parametersCorrect")
        if key in deployment_info
    }

    # initializerCalled: verify on-chain (``cast call initialized()(bool)``,
    # doc 9.2 §2.2) when an RPC and proxy address are available. Only a genuine
    # affirmative on-chain read promotes it out of "operator-asserted"; a
    # genuine on-chain ``false`` is a measured negative (the uninitialized-proxy
    # risk) and stays exactly as loud as it was. Anything else — no RPC, no
    # proxy address, no ``cast``, an RPC error — is NOT CHECKED, which is what
    # the `None` is for. (#3720)
    if skip_tools or not which("cast"):
        blocked.append("cast was not run, so the proxy initializer was not "
                       "read on-chain")
    else:
        dv.initializerCalled = _verify_initializer_called(repo, deployment_info)
        if dv.initializerCalled is None:
            blocked.append("no reachable rpcUrl + proxyAddress, so the proxy "
                           "initializer was not read on-chain")
        elif dv.initializerCalled:
            asserted.pop("initializerCalled", None)

    dv.operatorAsserted = asserted
    dv.verificationLinks = deployment_info.get("verificationLinks", [])

    # Bytecode match check
    addresses = deployment_info.get("addresses", {})
    if skip_tools or not which("cast"):
        blocked.append("cast was not run, so the deployed bytecode was not "
                       "compared")
    elif not addresses:
        blocked.append("no deployed addresses were supplied, so the deployed "
                       "bytecode was not compared")
    else:
        dv.bytecodeMatch = _check_bytecode_match(
            repo, addresses, deployment_info,
        )
        if dv.bytecodeMatch is None:
            blocked.append("no rpcUrl, no local build artefact to compare "
                           "against, or no code at the address, so the "
                           "deployed bytecode was not compared")

    # parametersCorrect has no measurement path in 9A: nothing reads deployed
    # constructor or setter parameters back off-chain. It stays None (NOT
    # CHECKED) rather than False, which was a standing fabricated "Parameters
    # Correct: No" on every run this tool has ever produced. The operator's own
    # claim about it, if any, is quarantined in operatorAsserted above. (#3720)
    blocked.append("9A does not read deployed parameters, so they were not "
                   "compared")

    ran = [
        got for got in (dv.bytecodeMatch, dv.commitMatch, dv.initializerCalled,
                        dv.parametersCorrect)
        if got is not None
    ]
    # "deployment verification complete" was logged for an all-false block on a
    # run where no deployment info was supplied at all. The phrase must never
    # appear for a deployment nobody described. (#3465)
    if not deployment_info:
        dv.status = "notApplicable"
        dv.reason = (
            "no deployment was described (no addresses, no commit, no RPC), so "
            "nothing about the deployed bytecode, proxy wiring, initializer or "
            "parameters was checked. This is 'nothing to check', not 'the "
            "checks failed'. Supply a deployment-info file to check a live "
            "deployment"
        )
        _log(f"deployment verification SKIPPED: {dv.reason}")
    elif not ran:
        dv.status = "skipped"
        dv.reason = (
            "a deployment was described but no check could run: "
            + "; ".join(blocked)
        )
        _log(f"deployment verification SKIPPED: {dv.reason}")
    else:
        dv.status = "run"
        passed = sum(1 for got in ran if got)
        dv.reason = f"{len(ran)} of 4 check(s) ran, {passed} passed"
        if blocked:
            dv.reason += ". Not checked: " + "; ".join(blocked)
        _log(
            f"deployment verification complete: {passed}/{len(ran)} check(s) "
            f"passed, {4 - len(ran)} not checked"
        )
    return dv


def _verify_initializer_called(
    repo: Path, deployment_info: dict,
) -> bool | None:
    """On-chain check that a proxy's initializer has actually run.

    Calls a boolean accessor (default ``initialized()(bool)``, overridable via
    ``deployment_info['initializerSig']``) against ``deployment_info['proxyAddress']``
    with ``cast call`` (doc 9.2 §2.2). Returns ``True`` only when the call
    succeeds and the contract reports itself initialised, and ``False`` only on
    a successful call that reports it is not — the uninitialized-proxy risk,
    which must stay loud. It never echoes the operator's claim (#1223).

    Returns ``None`` when the question could not be asked at all: no RPC, no
    proxy address, an RPC/``cast`` error, or output that is neither ``true`` nor
    ``false``. Those used to return ``False``, which is the same string a real
    uninitialized proxy produces, so "we could not check" was reported as "the
    initializer never ran". (#3720)
    """
    rpc = deployment_info.get("rpcUrl", "")
    addr = deployment_info.get("proxyAddress", "")
    if not (isinstance(rpc, str) and rpc):
        return None
    if not (isinstance(addr, str) and addr.startswith("0x")):
        return None
    sig = deployment_info.get("initializerSig") or "initialized()(bool)"
    result = run(
        ["cast", "call", addr, str(sig), "--rpc-url", rpc],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return None
    answer = result.stdout.strip().lower()
    if answer == "true":
        return True
    if answer == "false":
        return False
    return None


def _expected_bytecode_map(repo: Path, deployment_info: dict) -> dict[str, str]:
    """Build ``label → expected deployed-bytecode hex`` for the deployment.

    Prefers an explicit ``deployment_info['expectedBytecode']`` mapping
    (label → hex); fills any gaps from local Foundry / Hardhat build
    artefacts under ``out/``, keyed by contract name (the artefact filename
    stem). Returns an empty map when no baseline is available.
    """
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        _extract_bytecode_from_artifact,
        _find_foundry_artifacts,
    )

    out: dict[str, str] = {}
    explicit = deployment_info.get("expectedBytecode")
    if isinstance(explicit, dict):
        for k, v in explicit.items():
            if isinstance(v, str) and v:
                out[str(k)] = v

    # Fill gaps from local build artefacts (out/<Name>.sol/<Name>.json).
    seen: dict[str, Path] = {}
    for art in _find_foundry_artifacts(repo):
        seen.setdefault(art.stem, art)
    for name, art in seen.items():
        if name in out:
            continue
        bc = _extract_bytecode_from_artifact(art)
        if bc:
            out[name] = bc
    return out


def _check_bytecode_match(
    repo: Path,
    addresses: dict,
    deployment_info: dict,
) -> bool | None:
    """Compare on-chain runtime bytecode with local compilation artefacts.

    For each address the deployed runtime bytecode is fetched via
    ``cast code`` and its metadata-normalised hash compared against the
    expected bytecode for that label (see :func:`_expected_bytecode_map`).

    Returns ``True`` only when at least one address was actually compared and
    every compared address matched, and ``False`` on a real mismatch — an
    address whose deployed code is not the audited code, which must stay loud.
    Previously this returned ``True`` whenever every address merely had
    non-empty on-chain code, never comparing anything. (#1217)

    Returns ``None`` when no comparison could be made: no RPC, no local baseline
    for a contract, a ``cast``/RPC error, an address with no code, or no
    comparable address at all. Those used to return ``False``, which the
    renderer prints as "Bytecode Match: No" — the same output a genuinely
    mismatched deployment gets, and the reader cannot tell "we never asked" from
    "the deployed bytecode is wrong". (#3720)
    """
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        normalised_bytecode_hash,
    )

    rpc = deployment_info.get("rpcUrl", "")
    if not rpc:
        return None

    expected_map = _expected_bytecode_map(repo, deployment_info)

    compared = 0
    for label, addr in addresses.items():
        if not isinstance(addr, str) or not addr.startswith("0x"):
            continue

        expected = expected_map.get(str(label), "")
        expected_hash = normalised_bytecode_hash(expected) if expected else ""
        if not expected_hash:
            # No local baseline for this contract → the deployment cannot be
            # verified. NOT CHECKED, not "does not match".
            return None

        result = run(
            ["cast", "code", addr, "--rpc-url", rpc],
            cwd=repo,
            timeout=30,
        )
        if result.returncode != 0 or not result.stdout:
            return None
        on_chain = result.stdout.strip()
        if not on_chain or on_chain == "0x":
            # Nothing deployed at that address: there is no bytecode to compare,
            # so this is not a mismatch verdict either.
            return None
        if normalised_bytecode_hash(on_chain) != expected_hash:
            return False
        compared += 1

    return True if compared else None


# ── 9A.3  Operational Readiness ─────────────────────────────────────────


def assess_operational_readiness(
    repo: Path, *, output_dir: Path | None = None,
) -> OperationalReadiness:
    """9A.3 — Scan for operational readiness indicators.

    Takes no ``skip_tools``: the body only globs and regexes source — no
    subprocess, no ``which()`` — so the knob was inert. (Unlike #1275, where
    dropping ``skip_tools`` genuinely defeated the offline-first contract;
    here there is nothing to skip.) (#2239)

    With the typed-decision model on, each in-scope contract is also asked
    whether it has an exercisable emergency stop and meaningful key control
    (:func:`_jev_readiness`, #3764).
    """
    op = OperationalReadiness()

    dirs = ["src", "contracts", "solidity", "protocol", "script", "deploy"]
    source_dirs = [repo / d for d in dirs if (repo / d).is_dir()]

    patterns = {
        "keyManagement": re.compile(
            r"Ownable|AccessControl|TimelockController|Gnosis",
            re.IGNORECASE,
        ),
        "emergencyProcedures": re.compile(
            r"Pausable|pause\s*\(|emergencyWithdraw|circuitBreaker",
            re.IGNORECASE,
        ),
        # (event extraction is done by the inline `emit\s+(\w+)` below, which
        # captures the event name; a separate capture-less pattern here was dead)
    }

    key_mgmt: list[str] = []
    emergency: list[str] = []
    events: set[str] = set()
    excluded = 0
    texts: list[tuple[str, str]] = []

    for d in source_dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                rel_path = sol.relative_to(repo)
            except ValueError:
                rel_path = Path(sol.name)
            # `rglob` with no vendored-tree filter put `contracts/node_modules/`
            # and `contracts/lib/` inside the scan on any target whose project
            # root IS `contracts/`. So a protocol with no pause anywhere -- a
            # reported Medium on this run -- was told "emergency patterns
            # found", citing OpenZeppelin's Pausable.sol, and p10 was handed a
            # monitor set led by ENS resolver events. One exclusion rule, shared
            # with the p1/p3 selector. (#3461)
            if excluded_segment(rel_path) or any(
                    _is_dot_dir(s) for s in rel_path.parts[:-1]):
                excluded += 1
                continue
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            rel = str(rel_path)
            texts.append((rel, text))

            if patterns["keyManagement"].search(text):
                key_mgmt.append(rel)
            if patterns["emergencyProcedures"].search(text):
                emergency.append(rel)
            for m in re.finditer(r"emit\s+(\w+)\s*\(", text):
                events.add(m.group(1))

    scanned = len(key_mgmt) + len(emergency)
    if key_mgmt:
        op.keyManagement = (
            f"Found access control in: {', '.join(key_mgmt[:5])}"
            + (f" (+{len(key_mgmt) - 5} more)" if len(key_mgmt) > 5 else ""))
    if emergency:
        op.emergencyProcedures = (
            f"Found emergency patterns in: {', '.join(emergency[:5])}"
            + (f" (+{len(emergency) - 5} more)" if len(emergency) > 5 else ""))
    elif source_dirs:
        # A protocol with no pause, rescue or sweep is a real operational
        # finding, and saying nothing about it read as "not assessed".
        op.emergencyProcedures = (
            "no pause, rescue or circuit-breaker pattern found in the in-scope "
            "sources: there is no emergency procedure to exercise"
        )
    op.monitoring = sorted(events)[:20]  # cap at 20 event names
    if jev.enabled() and texts:
        _jev_readiness(op, texts, set(key_mgmt), set(emergency), output_dir)

    _log(
        f"operational readiness assessed over the in-scope sources "
        f"({scanned} hit, {excluded} vendored/generated file(s) excluded)"
    )
    return op


# ── typed-decision model: readiness from the code (#3764) ─────────────────
#
# The scan above reads text presence: a `pause` token anywhere is an emergency
# procedure, including one in a comment on a contract no function of which
# checks it (#3461), and `multisigDistribution` was never set. With the model
# on, each in-scope contract is asked two Nouls over its skeleton, its
# fund-moving function bodies and the p1 actor model. The answers land per
# contract under `operationalReadiness.jev` beside the text-presence result,
# and fill `multisigDistribution` only while it is blank. The prose fields and
# the `monitoring` list are left exactly as the scan wrote them.

_CONTRACT_DECL_RE = re.compile(r"^\s*(?:abstract\s+)?contract\s+(\w+)[^{;]*\{", re.MULTILINE)
_FN_DECL_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_MOVES_FUNDS_RE = re.compile(
    r"\.\s*(?:transfer|transferFrom|safeTransfer|safeTransferFrom|send)\s*\("
    r"|\.\s*call\s*\{\s*value\s*:")
_JEV_MAX_CONTRACTS = 40
_JEV_MAX_FUND_FNS = 8


def _actors_summary(output_dir: Path | None) -> list[dict]:
    root = jev.audit_root(output_dir)
    if root is None:
        return []
    try:
        data = json.loads((root / "p1_fingerprinting" / "actors.json").read_text())
    except (OSError, ValueError):
        return []
    rows = data.get("actors") if isinstance(data, dict) else data
    keys = ("name", "role", "type", "trustLevel", "privileges", "functions")
    return [{k: a[k] for k in keys if a.get(k)} for a in (rows or [])[:30]
            if isinstance(a, dict)]


def _contract_slices(text: str) -> list[tuple[str, str]]:
    from audit_core.source_bodies import match_brace

    out: list[tuple[str, str]] = []
    for m in _CONTRACT_DECL_RE.finditer(text):
        close = match_brace(text, m.end() - 1)
        if close > m.start():
            out.append((m.group(1), text[m.start():close + 1]))
    return out


def _fund_moving_bodies(contract_src: str) -> dict[str, str]:
    from audit_core.source_bodies import function_body_span

    out: dict[str, str] = {}
    for m in _FN_DECL_RE.finditer(contract_src):
        name = m.group(1)
        if name in out:
            continue
        span = function_body_span(contract_src, name)
        if span is None:
            continue
        body = contract_src[span[0]:span[2] + 1]
        if _MOVES_FUNDS_RE.search(body):
            out[name] = body
            if len(out) >= _JEV_MAX_FUND_FNS:
                break
    return out


def _jev_readiness(
    op: OperationalReadiness,
    texts: list[tuple[str, str]],
    key_files: set[str],
    emergency_files: set[str],
    output_dir: Path | None,
) -> None:
    from audit_core import jev_questions
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.phases.p9_remediation import jev_p9

    actors = _actors_summary(output_dir)
    targets: list[tuple[str, str]] = []
    requests: list[jev.Request] = []
    for rel, text in texts:
        for name, src in _contract_slices(text):
            if len(targets) >= _JEV_MAX_CONTRACTS:
                break
            state: dict[str, Any] = {"contract": name, "file": rel,
                     "skeleton": skeletonize_solidity(src).strip(),
                     "fundMovingFunctions": _fund_moving_bodies(src)}
            if actors:
                state["actors"] = actors
            targets.append((name, rel))
            requests.append((state, jev_questions.READINESS_QUESTIONS,
                             f"{jev_p9.REMEDIATION}#operationalReadiness.{name}"))
    if not requests:
        return
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    stop: dict[str, dict] = {}
    keys: dict[str, dict] = {}
    for (name, rel), r in zip(targets, results, strict=True):
        a = r.get("emergencyStop")
        if a is not None:
            stop[name] = a.record(heuristicValue=rel in emergency_files)
        a = r.get("keyControl")
        if a is not None:
            keys[name] = a.record(heuristicValue=rel in key_files)
    if stop:
        op.jev["emergencyStop"] = stop
    if keys:
        op.jev["keyControl"] = keys
        held = sorted(c for c, rec in keys.items() if jev_p9.recorded_noul(rec) == "yes")
        single = sorted(c for c, rec in keys.items() if jev_p9.recorded_noul(rec) == "no")
        if not op.multisigDistribution and (held or single):
            parts = []
            if held:
                parts.append("multisig, timelock or delay on the privileged paths of "
                             + ", ".join(held))
            if single:
                parts.append("one key can act at once on the privileged paths of "
                             + ", ".join(single))
            op.multisigDistribution = (
                "; ".join(parts) + " (typed-model answer, a ranking signal: confirm "
                "against the deployment before relying on it)")


# ── 9A.4  Knowledge Capture ────────────────────────────────────────────


def capture_knowledge(
    findings: dict,
    test_results: dict,
    *,
    repo: Path | None = None,
    fixes: list[FixVerification] | None = None,
    output_dir: Path | None = None,
) -> KnowledgeCaptured:
    """9A.4 — Extract reusable patterns from findings and test results.

    With the typed-decision model on, each finding is also given a bug class
    from a closed taxonomy (:func:`_jev_bug_classes`, #3765).
    """
    kc = KnowledgeCaptured()
    if jev.enabled():
        _jev_bug_classes(kc, findings, repo, fixes or [], output_dir)

    # Bug patterns from finding titles/descriptions
    for f in findings.get("findings", []):
        if not isinstance(f, dict):
            continue
        title = f.get("title", "")
        severity = f.get("severity", "")
        if title:
            kc.bugPatterns.append(f"[{severity}] {title}")

    # Invariant templates from proven properties
    for prop in test_results.get("provenProperties", []):
        if isinstance(prop, dict):
            desc = prop.get("description", prop.get("property", ""))
            if desc:
                kc.invariantTemplates.append(desc)
        elif isinstance(prop, str):
            kc.invariantTemplates.append(prop)

    # A verbatim finding title is a record, not a generalisable pattern, and
    # counting titles as "captured patterns" overstated what the phase
    # produced. (#3465)
    _log(f"recorded {len(kc.bugPatterns)} bug pattern(s) from finding titles, "
         f"{len(kc.invariantTemplates)} invariant templates")
    return kc


# The captured pattern is the verbatim title, "a record, not a pattern"
# (#3465): two findings of one class with different titles never fold
# together. With the model on, each finding is asked one Choice over
# `jev_p9.BUG_CLASSES` from its root cause, the fixed function and the fix
# diff. The class lands under `knowledgeCaptured.jev.bugClass`, with a
# low-confidence answer recorded as `unknown`; the titles stay as they are.
def _jev_bug_classes(
    kc: KnowledgeCaptured,
    findings: dict,
    repo: Path | None,
    fixes: list[FixVerification],
    output_dir: Path | None,
) -> None:
    from audit_core.phases.p9_remediation import jev_p9

    commit_of = {f.findingId: f.commitHash for f in fixes if f.commitHash}
    ids: list[str] = []
    requests: list[jev.Request] = []
    for f in findings.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id") or f.get("findingId") or "")
        if not fid or not (f.get("title") or f.get("rootCause") or f.get("description")):
            continue
        ctx: dict = {}
        if repo is not None and commit_of.get(fid):
            diff = jev_p9.production_diff(jev_p9.commit_diff(repo, commit_of[fid]))
            if diff.strip():
                ctx["diff"] = diff
        ids.append(fid)
        requests.append((jev_p9.locus_state(repo, f, ctx), {"bugClass": jev_p9.BUG_CLASS},
                         f"{jev_p9.REMEDIATION}#knowledgeCaptured.bugClass[{fid}]"))
    if not requests:
        return
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    classes = {}
    for fid, r in zip(ids, results, strict=True):
        a = r.get("bugClass")
        if a is not None:
            classes[fid] = a.record(bugClass=jev.choice_label(a))
    if classes:
        kc.jev["bugClass"] = classes


# ── 9A.5  Scanner Health ───────────────────────────────────────────────


def _as_int(value: object) -> int:
    """*value* as a non-negative int, or 0. (#3462)"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return max(0, int(value))


def compute_scanner_health(
    triage_results: dict,
    validated_findings: dict | None = None,
) -> ScannerHealth:
    """9A.5 — Compute scanner hit/FP rate.

    Hits are validated (proven) findings; false positives are discarded
    candidates. ``TriagedFinding`` has no ``status`` field, so counting it
    yields zero — partition validated-findings.json (``findings`` vs
    ``discarded``) instead.
    """
    sh = ScannerHealth()
    vf = validated_findings or {}

    # The DETECTOR precision figure is p3's, and p3 already computes it. Reading
    # it here is what makes `falsePositiveRate` mean what its name says. (#3462)
    p3_rate = triage_results.get("falsePositiveRate")
    if isinstance(p3_rate, (int, float)) and not isinstance(p3_rate, bool):
        total_leads = _as_int(triage_results.get("totalFindings"))
        dismissed = _as_int(triage_results.get("dismissed"))
        confirmed_leads = _as_int(triage_results.get("confirmedLeads"))
        sh.source = "p3 triage"
        sh.totalRules = total_leads or (confirmed_leads + dismissed)
        if sh.totalRules:
            sh.hitRate = (
                f"{confirmed_leads}/{sh.totalRules} "
                f"({100 * confirmed_leads // sh.totalRules}%)")
        sh.falsePositiveRate = f"{p3_rate}%"
        _log(
            f"scanner health (p3 triage): {sh.hitRate or 'n/a'} hit rate, "
            f"{sh.falsePositiveRate} FP rate")
        return sh

    confirmed = sum(
        1 for f in (vf.get("findings") or []) if isinstance(f, dict)
    )
    false_pos = sum(
        1 for d in (vf.get("discarded") or []) if isinstance(d, dict)
    )
    total = confirmed + false_pos
    sh.totalRules = total or len(
        triage_results.get("findings")
        or triage_results.get("confirmedLeads")
        or []
    )
    # The guard used to fire only on `total == 0`. The shape that actually
    # occurs -- p6 recorded confirmations and recorded no rejections -- fell
    # straight through to "100% hit / 0% FP", the most misleading output the
    # function can produce, emitted by default. An empty `discarded` is an
    # absent measurement, not a measured zero. (#3462)
    if total == 0:
        sh.skippedReason = (
            "no p3 triage rate and no validated/discarded partition, so the "
            "detector hit and false-positive rates were not measured. Blank is "
            "not zero"
        )
        return sh
    if false_pos == 0:
        sh.source = "p6 validated-findings (partial)"
        sh.skippedReason = (
            f"validated-findings.json records {confirmed} confirmation(s) and "
            f"no rejections at all, so a false-positive rate cannot be derived "
            f"from it. Run triage-output for the p3 detector precision rather "
            f"than reading 0% here"
        )
        _log(f"scanner health: {sh.skippedReason}")
        return sh

    sh.source = "p6 validated-findings"
    sh.hitRate = f"{confirmed}/{total} ({100*confirmed//total}%)"
    sh.falsePositiveRate = f"{false_pos}/{total} ({100*false_pos//total}%)"

    _log(f"scanner health: {sh.hitRate} hit rate, {sh.falsePositiveRate} FP rate")
    return sh


# ── idempotent re-run: merge over the 9B/9C on-disk fields ────────────────

# Keys written by 9B (review) and 9C (statuses/residualRisks/signoff) that 9A
# does not own and must not clobber when re-run over an existing remediation.json.
_PRESERVE_9BC = ("review", "statuses", "residualRisks", "signoff")


def merge_remediation(existing: dict | None, rebuilt: dict) -> dict:
    """Merge a freshly-rebuilt 9A remediation over an existing remediation.json.

    9A (``remediation-check``) rebuilds the fix-verification / deployment report
    from scratch; a blind overwrite discarded the 9B review and the auditor's 9C
    statuses, residual risks, and sign-off written to the same file. 9A owns the
    whole ``fixes``/``deployment`` set (no per-id merge needed), so this refreshes
    those and preserves the 9B/9C fields (and any extra auditor keys) verbatim.
    Idempotent with no upstream change. (#1219)
    """
    if not existing:
        return rebuilt
    out = dict(rebuilt)
    for k in _PRESERVE_9BC:
        if k in existing:
            out[k] = existing[k]
    for k, v in existing.items():
        if k not in out:
            out[k] = v
    return out


# ── orchestrator ────────────────────────────────────────────────────────


def run_automated_remediation(
    repo: Path,
    findings: dict,
    *,
    report: dict | None = None,
    deployment_info: dict | None = None,
    test_results: dict | None = None,
    triage_results: dict | None = None,
    validated_findings: dict | None = None,
    prior_review: dict | None = None,
    mitigation_cutset: dict | None = None,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
    storage_baseline: dict | None = None,
    fix_branch: str = "",
    base_branch: str = "",
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Remediation:
    """Phase 9A — Automated Remediation → Remediation.

    Runs five automated checks after fixes are applied:
      9A.1 — Fix Verification
      9A.2 — Deployment Verification
      9A.3 — Operational Readiness
      9A.4 — Knowledge Capture
      9A.5 — Scanner Health

    When ``report`` (the delivered ``report.json``) is provided its ``findings[]``
    are the canonical fix set verified (doc 9.1); ``findings``/``triage`` then only
    supply the source locus. ``prior_review`` (an existing 9B review on disk)
    supplies each fix's ``storageLayoutSafe`` verdict. (#1231)

    ``mitigation_cutset`` is the p2 cut-set artefact; it contributes the
    coverage-ranked guard order in 9A.6 and nothing else, so a run without it is
    the prior behaviour exactly. (#3376)

    ``scope`` (p0 scope.json), ``fingerprint`` (p1 fingerprint.json) and
    ``target_profile`` (p0 target-profile.json) gate that guard order: a guard
    hardening a surface the target does not have is dropped rather than ranked.
    All three are optional and an absent one gates nothing, because unmeasured is
    not absent. (#3464)

    ``storage_baseline`` is p1's ``storage-layout-baseline.json``, and 9A.7 diffs
    the fix branch's layout against it. That call used to live in the MCP
    wrapper, so the CLI never produced it and the two entrypoints emitted
    different artefacts from the same inputs. (#3680)
    """
    _log("starting automated remediation verification")

    # doc 9.1: verify over the delivered report finding set when available,
    # else fall back to the raw upstream findings unchanged. (#1231)
    fix_set = resolve_fix_set(report, findings, triage_results)

    rem = Remediation()

    # 9A.1
    rem.fixes = verify_fixes(
        repo, fix_set,
        fix_branch=fix_branch,
        base_branch=base_branch,
        validated_findings=validated_findings,
        skip_tools=skip_tools,
        output_dir=output_dir,
    )
    # storageLayoutSafe from the 9B review when a prior one exists (#1231).
    # Prefer the real 9B verdict on disk (remediation-review.json) over the
    # embedded review the caller passes, which is still empty on the 9A run in
    # the canonical 9A→9B→9C flow. (#1764)
    prior_review = _load_prior_review(output_dir, prior_review)
    _apply_storage_layout_safe(rem.fixes, prior_review)
    if rem.fixes and output_dir:
        # `__dict__` carries the `jev` field even when it is empty; the strip
        # keeps a keyless run's raw dump byte-identical. (#3757)
        save_raw(output_dir, "fix-verification", json.dumps(
            [_strip_empty_jev(f.__dict__) for f in rem.fixes], indent=2,
        ))

    # 9A.2
    rem.deployment = verify_deployment(
        repo, deployment_info or {}, skip_tools=skip_tools,
    )

    # 9A.3
    rem.operationalReadiness = assess_operational_readiness(
        repo, output_dir=output_dir)

    # 9A.4 — capture knowledge from the same delivered finding set
    rem.knowledgeCaptured = capture_knowledge(
        fix_set, test_results or {},
        repo=repo, fixes=rem.fixes, output_dir=output_dir,
    )

    # 9A.5
    rem.scannerHealth = compute_scanner_health(
        triage_results or {}, validated_findings or {}
    )

    # 9A.6 — the fix order. p2 computed "these N guards break M attack paths" and
    # nothing read it, so the operator applying fixes had no coverage-ranked
    # order to work from (#3376). The guards are gated on the target profile and
    # joined to the delivered fix set here, and the order falls back to the
    # findings themselves when no guard survives, because an ungated stock list
    # is a worse answer than no cut set at all. (#3464)
    rem.mitigationPriority, rem.mitigationPriorityNotes = remediation_priority(
        mitigation_cutset,
        findings=fix_set,
        scope=scope,
        fingerprint=fingerprint,
        target_profile=target_profile,
        repo=repo,
        output_dir=output_dir,
    )
    if rem.mitigationPriority:
        sources = {str(r.get("source") or "") for r in rem.mitigationPriority}
        origin = ("the p2 cut-set" if sources == {"cut-set"}
                  else "the finding set" if sources == {"findings"}
                  else "the p2 cut-set and the finding set")
        _log(
            f"9A.6 built a {len(rem.mitigationPriority)}-entry fix order from "
            f"{origin}"
        )
    else:
        _log("9A.6 emitted no fix order: " + (
            rem.mitigationPriorityNotes
            or "no mitigation cut-set and no findings to order"
        ))

    # 9A.7 — upgrade safety, mechanically: diff the fix branch's storage layout
    # against the baseline p1 captured at the audited commit. A storage
    # collision introduced by a remediation is invisible in the source diff and
    # catastrophic on deploy, and this is the only check for it that does not
    # require reading the diff by hand. An immutable target reports
    # notApplicable; an absent baseline, or no head distinct from the baseline,
    # reports skipped -- never a diff that reads as "layout unchanged".
    # (#3312, #3679, #3680)
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        diff_against_baseline,
    )

    rem.storageLayoutDiff = diff_against_baseline(
        repo, storage_baseline,
        skip_tools=skip_tools, fix_branch=fix_branch,
    )
    _log(
        f"9A.7 storage-layout diff: {rem.storageLayoutDiff.get('status')} -- "
        + str(rem.storageLayoutDiff.get("reason") or "")
    )

    _log("done")
    return rem
