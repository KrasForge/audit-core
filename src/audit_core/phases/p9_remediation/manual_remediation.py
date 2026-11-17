"""
Phase 9C — Manual Remediation Finalisation

Finalises ``remediation.json`` from the 9A verification and 9B review:
  9C.1 — Per-finding status         (fixed / partial / mitigated / acknowledged / disputed)
  9C.2 — Fix-review verdict         (accept / reject + note)
  9C.3 — Residual-risk register     (what is knowingly left open)
  9C.4 — Fix-review letter section  (feeds a p8 report addendum)
  9C.5 — Sign-off record            (auditor, date, verified commit range)

→ rewrites ``remediation.json`` with ``statuses``, ``residualRisks``,
  ``review``, and ``signoff`` populated.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    DeploymentVerification,
    FixDiffReview,
    FixVerification,
    KnowledgeCaptured,
    OperationalReadiness,
    Remediation,
    RemediationReview,
    RemediationSignoff,
    RemediationStatus,
    ResidualRisk,
    ScannerHealth,
)
from audit_core.runner import log, save_raw

PHASE = "9C"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── reconstruction ─────────────────────────────────────────────────────


def _remediation_from_dict(d: dict) -> Remediation:
    """Rebuild a :class:`Remediation` from a 9A/9B artefact dict."""
    rem = Remediation()
    rem.fixes = [
        FixVerification(**{
            k: v for k, v in f.items()
            if k in FixVerification.__dataclass_fields__
        })
        for f in (d.get("fixes") or []) if isinstance(f, dict)
    ]
    dep = d.get("deployment") or {}
    if isinstance(dep, dict):
        rem.deployment = DeploymentVerification(**{
            k: v for k, v in dep.items()
            if k in DeploymentVerification.__dataclass_fields__
        })
    op = d.get("operationalReadiness") or {}
    if isinstance(op, dict):
        rem.operationalReadiness = OperationalReadiness(**{
            k: v for k, v in op.items()
            if k in OperationalReadiness.__dataclass_fields__
        })
    kc = d.get("knowledgeCaptured") or {}
    if isinstance(kc, dict):
        rem.knowledgeCaptured = KnowledgeCaptured(**{
            k: v for k, v in kc.items()
            if k in KnowledgeCaptured.__dataclass_fields__
        })
    sh = d.get("scannerHealth") or {}
    if isinstance(sh, dict):
        rem.scannerHealth = ScannerHealth(**{
            k: v for k, v in sh.items()
            if k in ScannerHealth.__dataclass_fields__
        })
    # 9A.6's fix ORDER. 9C rewrites remediation.json wholesale, and this block
    # was not rehydrated — so `mitigationPriority` came back `[]` and its notes
    # empty on every finalize, deleting what the previous phase computed. Same
    # shape as the visualizations clobber (#3504): a later writer zeroing an
    # earlier writer's output because it rebuilds the artefact from a subset of
    # its own fields. (#3542)
    priority = d.get("mitigationPriority")
    if isinstance(priority, list):
        rem.mitigationPriority = [p for p in priority if isinstance(p, dict)]
    notes = d.get("mitigationPriorityNotes")
    if isinstance(notes, str):
        rem.mitigationPriorityNotes = notes
    # The upgrade-safety diff, for the same reason. It had no model field at
    # all, so this round-trip deleted it on every finalize and the phase's only
    # mechanical layout check never reached the deliverable. (#3680)
    layout = d.get("storageLayoutDiff")
    if isinstance(layout, dict):
        rem.storageLayoutDiff = layout
    return rem


def _review_from_dict(d: dict) -> RemediationReview:
    review = RemediationReview(
        regressionRiskNotes=list(d.get("regressionRiskNotes") or []),
        incompleteFixes=list(d.get("incompleteFixes") or []),
        notes=d.get("notes", ""),
        # Carry the 9B degraded flag through, else the embedded review in
        # remediation.json always reads False even when 9B had nothing to
        # review (#1279 / #1769 reconciliation).
        degraded=bool(d.get("degraded", False)),
    )
    review.reviews = [
        FixDiffReview(**{
            k: v for k, v in r.items()
            if k in FixDiffReview.__dataclass_fields__
        })
        for r in (d.get("reviews") or []) if isinstance(r, dict)
    ]
    return review


# ── 9C.1 / 9C.2  status + verdict ──────────────────────────────────────


def _fix_status_map(remediation: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for f in remediation.get("fixes") or []:
        if isinstance(f, dict):
            out[f.get("findingId", "")] = f
    return out


# ── doc↔code enum compatibility (#1230) ────────────────────────────────
#
# doc 9.5 historically documented the fix-verification vocabulary as
# ``verified | incomplete | new-issue-introduced | not-fixed`` (status) and
# ``now-reverts | still-passes | n/a`` (pocResult), but 9A actually emits
# ``fix-identified | fix-referenced | no-fix-found`` and
# ``exploit-neutralised | exploit-still-works | not-runnable``. The doc has been
# reconciled to the code values, but an auditor who hand-edited
# ``remediation.json`` against the older doc must still be honoured — not
# silently demoted to ``acknowledged`` when the documented spelling falls through
# to the ``else`` branch below. Normalise the documented spellings to the code
# vocabulary before deriving the per-finding status. Each status maps to
# ``(code status, rootCauseAddressed)`` so the auditor's intent — ``verified``
# ⇒ a complete, root-caused fix ⇒ ``fixed`` — is preserved regardless of the
# separate ``rootCauseAddressed`` flag.
_LEGACY_FIX_STATUS: dict[str, tuple[str, bool]] = {
    "verified": ("fix-identified", True),
    "incomplete": ("fix-identified", False),
    "new-issue-introduced": ("fix-identified", False),
    "not-fixed": ("no-fix-found", False),
}

def normalise_fix_status(raw: str) -> tuple[str, bool]:
    """A fix's status in the code vocabulary, plus whether it addressed the root
    cause — honouring the documented legacy spellings.

    #1230 established that a ``remediation.json`` hand-edited against the older
    documented vocabulary (``verified`` / ``incomplete`` /
    ``new-issue-introduced``) must still be honoured, not silently demoted.
    Exported so every consumer shares one vocabulary and one normaliser: the
    posture-B prepare step filtered on the code spellings only, so the fixes an
    auditor marked most confidently complete got no root-cause review task at
    all — the inverse of the intent. (#1230, #2237)
    """
    key = (raw or "").strip()
    if key in _LEGACY_FIX_STATUS:
        return _LEGACY_FIX_STATUS[key]
    return key, False


# Documented pocResult spellings → the code vocabulary ``reexecute_poc`` emits,
# so a documented ``still-passes`` is recognised as a refutation rather than
# ignored. (#1230)
_LEGACY_POC_RESULT: dict[str, str] = {
    "now-reverts": "exploit-neutralised",
    "still-passes": "exploit-still-works",
    "n/a": "not-runnable",
}


#: Fix statuses under which NOTHING about the fix was measured, so neither the
#: PoC re-run nor the regression suite nor the layout diff is a result.
_UNVERIFIABLE_STATUSES = frozenset({"no-fix-found"})


def fix_is_unverifiable(fix: object) -> bool:
    """Whether *fix* records no fix, so its signals are not measurements.

    #3542's guard lived as a local inside :func:`derive_statuses`, which
    suppressed the derived status and note and never reached the renderer. So 9C
    wrote "acknowledged, no verdict" in one section of `remediation.md` while
    the fix table three sections above printed `Regression | fail` for the same
    finding, 29 times — a client reading it goes looking for a regression they
    did not introduce. Lifted here so both consumers read one predicate and it
    cannot drift out of one of them again. (#3681, #3542)
    """
    status = ""
    if isinstance(fix, dict):
        status = str(fix.get("status") or "").strip()
    elif fix is not None:
        status = str(getattr(fix, "status", "") or "").strip()
    return status in _UNVERIFIABLE_STATUSES


def _with_rootcause_hint(note: str, rc: object) -> str:
    """*note* plus the adverse root-cause verdict, when there is one. (#3684)

    A hint only: it never changes the derived status or accept/reject, because
    the accountable decision stays with the auditor and their
    ``status_overrides``. Which is exactly why it has to survive beside one.
    """
    if not isinstance(rc, dict) or rc.get("rootCauseVerdict") not in (
        "symptom-only", "new-issue"
    ):
        return note
    hint = f"root-cause review: {rc['rootCauseVerdict']}"
    rationale = str(rc.get("rootCauseRationale", "")).strip()
    if rationale:
        hint += f", {rationale}"
    return f"{note}; {hint}" if note else hint


#: The overlay's verdict vocabulary, and the two that may not derive `fixed`
#: once the verdict is a ladder input (#3813).
_ROOT_CAUSE_VERDICTS = frozenset({"fixed-root-cause", "symptom-only", "new-issue"})
_ADVERSE_ROOT_CAUSE = frozenset({"symptom-only", "new-issue"})


def _verdicts_by_id(overlay: dict | None) -> dict[str, dict]:
    """Index the fix-review overlay (``{"verdicts": [...]}`` or a bare list/map)
    by findingId, so ``derive_statuses`` can look up a verdict per finding."""
    if not overlay:
        return {}
    rows = overlay.get("verdicts") if isinstance(overlay, dict) else overlay
    if isinstance(overlay, dict) and rows is None:
        # already keyed by findingId
        return {str(k): v for k, v in overlay.items() if isinstance(v, dict)}
    out: dict[str, dict] = {}
    for r in rows or []:
        if isinstance(r, dict) and r.get("findingId"):
            out[str(r["findingId"])] = r
    return out


def _fix_induced_rows(rv: FixDiffReview | None) -> list[tuple[str, str, int]]:
    """``(detector, file, line)`` for each hazard the fix diff introduced.

    Tolerates both shapes: the dataclass 9B builds, and the plain dict a review
    re-read from ``remediation-review.json`` carries. (#3906)
    """
    if rv is None:
        return []
    def _field(row: object, key: str) -> object:
        return row.get(key) if isinstance(row, dict) else getattr(row, key, None)

    out: list[tuple[str, str, int]] = []
    for row in getattr(rv, "fixInducedFindings", None) or []:
        # A hit the typed model judged NOT a real bug stays in the notes and
        # out of the ladder; a "yes" or an unsure answer blocks as before.
        # (#3812)
        if _real_bug_state(row) == "no":
            continue
        try:
            line = int(str(_field(row, "line") or 0))
        except (TypeError, ValueError):
            line = 0
        out.append((
            str(_field(row, "detector") or ""), str(_field(row, "file") or ""), line,
        ))
    return out


def _real_bug_record(row: object) -> dict | None:
    rec = (row.get("jev") if isinstance(row, dict) else getattr(row, "jev", None)) or {}
    got = rec.get("realBug") if isinstance(rec, dict) else None
    return got if isinstance(got, dict) else None


def _real_bug_state(row: object) -> str:
    from audit_core.phases.p9_remediation.jev_p9 import recorded_noul

    rec = _real_bug_record(row)
    return "unknown" if rec is None else recorded_noul(rec)


def _confirmed_induced(rv: FixDiffReview | None) -> list[dict]:
    """The model-confirmed fix-induced bugs, as the ladder's ``fixInducedBug`` signal."""
    out: list[dict] = []
    for row in getattr(rv, "fixInducedFindings", None) or []:
        if _real_bug_state(row) == "yes":
            out.append(dict(_real_bug_record(row) or {}))
    return out


def derive_statuses(
    remediation: dict,
    review: RemediationReview,
    overrides: dict | None = None,
    rootcause_verdicts: dict | None = None,
    rootcause_prefill: dict | None = None,
) -> list[RemediationStatus]:
    """9C.1/9C.2 — per-finding status + accept/reject verdict.

    *rootcause_verdicts* (from the Phase-9 posture-B fix-review overlay, keyed by
    findingId) is a *hint only*: a ``symptom-only`` / ``new-issue`` agent verdict
    is appended to the derived status note so the auditor sees it, but it never
    changes the derived status or accept/reject — the accountable decision stays
    with the auditor (and their ``status_overrides``).

    *rootcause_prefill* (``{findingId: record}``, the typed model's pre-filled
    root-cause verdict from the tasks file, #3813) makes the verdict a ladder
    INPUT for the findings it covers: the agent's overlay verdict when there is
    one, else the model's confident label, and an adverse one (``symptom-only``
    / ``new-issue``) cannot derive ``fixed``. It exists only where the model ran,
    so a keyless run derives exactly what it did before; an override still wins.
    """
    overrides = overrides or {}
    verdicts = _verdicts_by_id(rootcause_verdicts)
    prefill = rootcause_prefill or {}
    fixes = _fix_status_map(remediation)
    review_map = {r.findingId: r for r in review.reviews}

    ids: list[str] = []
    # include override-only ids so a manual status for a finding not in the
    # verified fixes / review set is still emitted, not dropped. (#1228)
    for fid in list(fixes) + list(review_map) + list(overrides):
        if fid and fid not in ids:
            ids.append(fid)

    statuses: list[RemediationStatus] = []
    for fid in ids:
        fix = fixes.get(fid, {})
        rv = review_map.get(fid)

        override = overrides.get(fid)
        if isinstance(override, dict):
            statuses.append(RemediationStatus(
                findingId=fid,
                status=override.get("status", ""),
                verdict=override.get("verdict", ""),
                # The overlay applies HERE too. This branch `continue`d before
                # reaching it, so the two 9C overlays were mutually exclusive
                # per finding and an override silently deleted the finding's
                # `symptom-only` / `new-issue` verdict: 16 of them on the
                # reported run, folded back in by hand. `status_overrides` is
                # the phase's only manual lever (#1228) and therefore the NORMAL
                # path, so the overlay was disabled exactly when it was in use --
                # and the verdicts it dropped are the two adverse ones, which are
                # what a reader most needs beside an "accepted" status. It stays
                # non-authoritative: it only appends to `note`. (#3684)
                note=_with_rootcause_hint(
                    override.get("note", ""), verdicts.get(fid)),
            ))
            continue
        if override is not None:
            # Malformed override — a non-dict value (e.g. {"F-1": "fixed"} instead
            # of {"F-1": {"status": "fixed"}}). ``status-overrides.json`` is
            # auditor-authored, so a shape slip must honour the graceful-degradation
            # contract (warn + carry on), not abort the terminal phase with an
            # AttributeError from ``.get`` on a str/list. Ignore the bad override:
            # if the finding is known only via it, drop it; if it also has a real
            # fix/review, fall through to normal derivation. (#1767)
            _log(
                f"ignoring non-dict status override for {fid!r} "
                f"({type(override).__name__})"
            )
            if fid not in fixes and fid not in review_map:
                continue

        # Normalise any legacy documented spellings (doc 9.5, pre-#1230) to the
        # code vocabulary so a remediation.json hand-edited against the old doc
        # is honoured, not demoted. Code values pass through unchanged. (#1230)
        raw_status = (fix.get("status") or "").strip()
        if raw_status in _LEGACY_FIX_STATUS:
            fix_status, root_cause = normalise_fix_status(raw_status)
        else:
            fix_status = raw_status
            root_cause = bool(fix.get("rootCauseAddressed"))

        # PoC re-run / regression signals. They can only hold a fix BACK: a
        # re-run PoC that still lands, or a failing suite, makes it `partial`.
        # A PoC that was not re-run (no `pocResult`, `not-runnable`, suite
        # `not-run`) does not block `fixed` when the fix is identified and the
        # root cause is addressed -- that is a deliberate policy, not a gap:
        # this comment used to cite a "it must now revert" gate the code never
        # enforced, so the docs and the ladder disagreed. A fix commit merely
        # touching the finding's file is still not verification; the root-cause
        # review is.
        poc = (fix.get("pocResult") or "").strip()
        poc = _LEGACY_POC_RESULT.get(poc, poc)
        regression = (fix.get("regressionResult") or "").strip()
        # With NO FIX to verify, neither signal is a measurement. On a target
        # with no fix branch — a completed contest, a snapshot, any pre-fix
        # engagement — `remediation_check` honestly reported `no-fix-found` for
        # all 37 findings and left `regressionResult` at its pessimistic
        # default, and reading that default as a result produced "partial /
        # reject / the regression suite fails after the fix" on every one. That
        # asserts three things at once, all false: that a fix exists, that it
        # was applied, and that it broke the tests. It is also the worst
        # direction to be wrong in, since a client reading it goes looking for a
        # regression they introduced. A pessimistic default in a
        # boolean-shaped field is indistinguishable from a measured negative,
        # which is the whole defect. (#3542)
        unverifiable = fix_is_unverifiable(fix)
        poc_refutes = not unverifiable and poc == "exploit-still-works"
        regression_fails = not unverifiable and regression == "fail"

        # status
        #
        # The PoC/regression gate is tested FIRST. It used to sit below the
        # mitigation branch, so a fix classified `mitigation` — which
        # `classify_fix_vs_mitigation` assigns to any guard-added diff carrying a
        # pause/cap/timelock/cooldown marker, a routine shape — was stamped
        # `mitigated`/`accept` even when the re-run PoC still reproduced the
        # exploit and the suite failed, with an empty note. A compensating
        # control that demonstrably does not stop the exploit is not a
        # mitigation. (#2227, #1220)
        # A hazard the fix diff itself introduced, found by 9B's re-scans. These
        # used to reach only `regressionRiskNotes` as prose, so a fix that added
        # a reentrancy or an unchecked call was still `fixed`/`accept`: a
        # regression the framework detected could not block sign-off. (#3906)
        induced = _fix_induced_rows(rv)

        if poc_refutes or regression_fails:
            # Re-run PoC still lands, or the fix breaks the suite → NOT fixed.
            status = "partial"
        elif induced:
            status = "partial"
        elif rv is not None and rv.classification == "mitigation":
            status = "mitigated"
        elif rv is not None and rv.incompleteFix:
            status = "partial"
        elif fix_status == "no-fix-found":
            status = "acknowledged"
        elif fix_status == "fix-identified" and root_cause:
            status = "fixed"
        elif fix_status == "fix-identified":
            status = "partial"
        else:
            status = "acknowledged"

        # The root-cause verdict as a ladder input, where the model pre-filled
        # one. It may only hold a finding back from `fixed`. (#3813)
        signals: dict = {}
        rc_effective = source = ""
        pre = prefill.get(fid)
        if isinstance(pre, dict):
            agent = str((verdicts.get(fid) or {}).get("rootCauseVerdict") or "")
            model = str(pre.get("label") or "")
            if agent in _ROOT_CAUSE_VERDICTS:
                rc_effective, source = agent, "agent"
            elif model in _ROOT_CAUSE_VERDICTS:
                rc_effective, source = model, "model"
            signals["rootCauseVerdict"] = {**pre, "effective": rc_effective,
                                           "source": source}
            if rc_effective in _ADVERSE_ROOT_CAUSE and status == "fixed":
                status = "partial"

        # verdict + note — derived from status; never auto-accept an unreviewed
        # or unresolved finding.
        note = ""
        if rv is not None and rv.suspicious:
            verdict = "reject"
            note = "; ".join(rv.suspiciousReasons)
        # `is False` and not a truthiness test: since #3463 the field is None
        # when there was no diff to read, and "not assessed" is not "unsafe" --
        # falsy-None rejected every fix on a run with no fix branch.
        elif rv is not None and rv.storageLayoutSafe is False:
            verdict = "reject"
            note = "storage layout may be unsafe for proxy"
        elif status in ("fixed", "mitigated"):
            verdict = "accept"
        elif status == "partial":
            verdict = "reject"
            if poc_refutes:
                note = "re-run PoC still succeeds (exploit-still-works)"
            elif regression_fails:
                note = "regression suite fails after the fix"
            elif induced:
                note = "the fix introduces " + ", ".join(
                    f"{d} at {f}:{ln}" for d, f, ln in induced[:3]
                )
            elif rc_effective in _ADVERSE_ROOT_CAUSE and source == "model":
                note = (f"root-cause review: {rc_effective} (typed-model pre-fill, "
                        f"not yet confirmed by the agent)")
        else:  # acknowledged / unreviewed
            verdict = ""

        # Surface a concerning agent fix-review verdict as a note hint, without
        # changing the derived status/verdict. (posture-B fix-review overlay)
        note = _with_rootcause_hint(note, verdicts.get(fid))

        confirmed = _confirmed_induced(rv)
        if confirmed:
            signals["fixInducedBug"] = confirmed
        statuses.append(RemediationStatus(
            findingId=fid, status=status, verdict=verdict, note=note, jev=signals,
        ))
    return statuses


# ── 9C.3  residual-risk register ───────────────────────────────────────


def derive_residual_risks(
    statuses: list[RemediationStatus],
    findings: dict,
    *,
    owner: str = "",
) -> list[ResidualRisk]:
    """9C.3 — everything not cleanly fixed becomes a tracked residual risk.

    *owner* — the party that owns the accepted risk going forward — comes from
    the engagement metadata (the client), not from the finding (no finding
    model carries an ``owner`` field).
    """
    # Indexed under BOTH keys. A report finding carries `id: "C-02"` and
    # `findingId: "F-001"`, and 9A's statuses are keyed by whichever the fix set
    # it resolved uses -- so a single-key index left the two namespaces with
    # zero overlap and every residual risk with `severity: ""`, which is the
    # field #1229's open-critical gate reads. (#3459)
    finding_meta: dict[str, dict] = {}
    for e in findings.get("findings") or []:
        if not isinstance(e, dict):
            continue
        for key in ("id", "findingId", "sourceId"):
            fid = str(e.get(key) or "").strip()
            if fid:
                finding_meta.setdefault(fid, e)

    residual: list[ResidualRisk] = []
    for st in statuses:
        if st.status == "fixed" and st.verdict == "accept":
            continue
        meta = finding_meta.get(st.findingId, {})
        residual.append(ResidualRisk(
            findingId=st.findingId,
            description=meta.get("title", "") or meta.get("description", ""),
            severity=meta.get("severity", ""),
            owner=owner,
            mitigation=st.note or st.status,
        ))
    return residual


# ── 9C.4  fix-review letter ────────────────────────────────────────────


def build_fix_review_letter(
    statuses: list[RemediationStatus],
    residual: list[ResidualRisk],
) -> str:
    """9C.4 — a short prose section for a p8 report addendum."""
    if not statuses:
        return "No fixes were submitted for review."
    counts: dict[str, int] = {}
    for st in statuses:
        counts[st.status] = counts.get(st.status, 0) + 1
    summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
    lines = [
        f"Fix review covered {len(statuses)} finding(s): {summary}.",
    ]
    rejected = [st.findingId for st in statuses if st.verdict == "reject"]
    if rejected:
        lines.append(
            f"The following fixes were rejected and require rework: "
            f"{', '.join(rejected)}."
        )
    if residual:
        lines.append(
            f"{len(residual)} residual risk(s) remain and are tracked in the "
            f"residual-risk register."
        )
    return " ".join(lines)


# ── orchestrator ───────────────────────────────────────────────────────


def _load_prefill(output_dir: Path | None) -> dict[str, dict]:
    """The typed-model root-cause pre-fill from ``rootcause-verdict-tasks.json``.

    Empty when the tasks were never prepared or were prepared with the model
    off, which is every keyless run. (#3813)
    """
    if output_dir is None:
        return {}
    from audit_core.phases.p9_remediation.fix_verdict_proposals import rootcause_prefill

    try:
        payload = json.loads((Path(output_dir) / "rootcause-verdict-tasks.json").read_text())
    except (OSError, ValueError):
        return {}
    return rootcause_prefill(payload if isinstance(payload, dict) else None)


def run_manual_remediation(
    repo: Path,  # noqa: ARG001 — kept for call-site symmetry with 9A/9B
    remediation: dict,
    remediation_review: dict,
    *,
    findings: dict | None = None,
    scope: dict | None = None,
    auditor: str = "",
    date: str = "",
    verified_commit_range: str = "",
    status_overrides: dict | None = None,
    rootcause_verdicts: dict | None = None,
    output_dir: Path | None = None,
) -> Remediation:
    """Phase 9C — finalise remediation.json from 9A + 9B artefacts."""
    _log("finalising remediation")

    findings = findings or {}
    rem = _remediation_from_dict(remediation)
    review = _review_from_dict(remediation_review)
    rem.review = review

    # Residual-risk owner: the client owns the accepted risk going forward.
    engagement = (scope or {}).get("engagement") or {}
    residual_owner = (engagement.get("client") or "").strip()

    rem.statuses = derive_statuses(
        remediation, review, overrides=status_overrides,
        rootcause_verdicts=rootcause_verdicts,
        rootcause_prefill=_load_prefill(output_dir),
    )
    rem.residualRisks = derive_residual_risks(
        rem.statuses, findings, owner=residual_owner,
    )

    letter = build_fix_review_letter(rem.statuses, rem.residualRisks)
    # Sign-off is not merely "an auditor name was supplied": a rejected fix or an
    # open critical/high residual risk blocks engagement sign-off. (#1229)
    has_reject = any((s.verdict or "").lower() == "reject" for s in rem.statuses)
    # A residual risk whose severity did not resolve is UNRESOLVED, not low.
    # #3682's namespace mismatch blanked all 29 severities on the MCP path, and
    # this gate then read four Highs as harmless. A lookup that failed must
    # refuse to sign, so the next drift is loud instead of silent. (#3682)
    open_high_risk = any(
        (r.severity or "").strip().lower() in ("critical", "high", "")
        for r in rem.residualRisks
    )
    # "46 acknowledged, 0 verified" is not a signable fix review whatever the
    # severities say, and it is exactly what a run against a frozen dataset with
    # no fix branch produces. Without this the only thing standing between that
    # run and `signed: true` was a severity lookup that could silently return
    # "". (#3459)
    # No `and rem.statuses` qualifier: an EMPTY fix set verified even less than
    # 46 acknowledged ones, and "No fixes were submitted for review." was being
    # signed as a completed fix review.
    #
    # It no longer consults `verified_commit_range`. That was a truthiness test
    # on an auditor-authored FREE-TEXT field, so it asked "did the auditor leave
    # the box empty" rather than the question the paragraph above asks. Writing
    # the truthful string "none - no fix branch (historical contest snapshot)"
    # flipped `signed` from false to true; so did "n/a", "TBD", a ticket URL and
    # a branch name that does not exist. The guard fired only for the LEAST
    # informative way of recording the same fact, which is a guard that punishes
    # precision. A run with zero verified fixes is unsignable whatever the range
    # says, and a run with verified fixes does not need the range as
    # corroboration. (#3683)
    nothing_verified = not any(s.status == "fixed" for s in rem.statuses)
    # A breaking storage-layout change is the one mechanical upgrade-safety
    # finding p9 produces, and nothing gated on it. (#3680)
    layout_breaks = int(
        (rem.storageLayoutDiff or {}).get("breakingCount") or 0) > 0
    blockers: list[str] = []
    if not auditor:
        blockers.append("no auditor recorded")
    if has_reject:
        blockers.append("a fix was rejected")
    if open_high_risk:
        blockers.append(
            "an open critical/high residual risk, or one whose severity did "
            "not resolve")
    if nothing_verified:
        blockers.append("no fix reached status 'fixed', so nothing was verified")
    if layout_breaks:
        blockers.append("the fix branch breaks the audited storage layout")
    rem.signoff = RemediationSignoff(
        auditor=auditor,
        date=date,
        verifiedCommitRange=verified_commit_range,
        fixReviewLetter=letter,
        signed=not blockers,
        # Machine-readable, so an operator can tell WHICH condition fired
        # without bisecting the inputs. (#3683)
        blockedBy=blockers,
    )

    if output_dir:
        save_raw(
            output_dir, "remediation-final-summary",
            json.dumps(rem.to_dict(), indent=2),
        )

    _log(
        f"finalised: {len(rem.statuses)} statuses, "
        f"{len(rem.residualRisks)} residual risks, "
        f"signed={rem.signoff.signed}"
    )
    return rem
