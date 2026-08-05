"""Phase 8 — the p0 engagement gates, carried into the report. (#3322)

p0 computes three engagement gates and every one of them is advisory — nothing
downstream reads any of them::

    scope-signoff.json   : signed: true, agreedInScope: 6
    intake.json          : "readiness gate FAIL — do not start the clock"
    engagement-terms.json: roeGate: "fail", signedBeforeTechnicalWork: false

On the reference run the intake gate said **FAIL — do not start** and the RoE
gate said **fail**, and the pipeline proceeded through all eleven phases to a
client-shaped report without either being consulted again. ``scope-signoff.json``
— the record of what the client actually agreed was in scope — was never compared
against what the report covers.

A gate that nothing enforces is a gate that trains its reader to ignore it.

**Deliberately not a veto.** Plenty of legitimate runs — contest retrospectives,
dataset replays, internal exercises — have no signed RoE. The defect is silence,
not permissiveness: the verdict travels *with* the report, it does not block it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ScopeConformance:
    """One finding's position relative to the signed scope."""

    findingId: str = ""
    file: str = ""
    status: str = ""       # in-signed-scope | outside-signed-scope | unknown
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "findingId": self.findingId, "file": self.file,
            "status": self.status, "note": self.note,
        }


def _norm(path: str) -> str:
    return str(path or "").replace("\\", "/").lstrip("./")


def _covers(agreed: str, file: str) -> bool:
    """Whether a signed-scope entry covers a finding's file.

    Prefix match on whole path components, so ``contracts/`` covers
    ``contracts/Vault.sol`` while ``contracts/Vault.sol`` does not accidentally
    cover ``contracts/VaultV2.sol``.
    """
    a, f = _norm(agreed), _norm(file)
    if not a or not f:
        return False
    if a == f:
        return True
    return f.startswith(a.rstrip("/") + "/")


def check_scope_conformance(
    findings: list[dict] | None, signoff: dict | None,
) -> dict:
    """Cross-check reported findings against ``scope-signoff.agreedInScope``.

    Three outcomes per finding, and the middle one is the point: a finding
    outside the signed scope is **flagged for the dispute section**, not silently
    published and not silently dropped. Both of those are ways to lose an
    argument with a client that the record could have settled.
    """
    agreed = [
        str(x) for x in ((signoff or {}).get("agreedInScope") or [])
        if isinstance(x, str) and x
    ]
    rows: list[ScopeConformance] = []
    for finding in (findings or []):
        if not isinstance(finding, dict):
            continue
        file = str(finding.get("file") or "")
        fid = str(finding.get("id") or finding.get("findingId") or "")
        if not agreed:
            rows.append(ScopeConformance(
                findingId=fid, file=file, status="unknown",
                note="no signed scope on record, so conformance is undetermined, "
                     "not confirmed",
            ))
        elif not file:
            rows.append(ScopeConformance(
                findingId=fid, file=file, status="unknown",
                note="the finding names no file, so it cannot be placed against "
                     "the signed scope",
            ))
        elif any(_covers(a, file) for a in agreed):
            rows.append(ScopeConformance(
                findingId=fid, file=file, status="in-signed-scope",
            ))
        else:
            rows.append(ScopeConformance(
                findingId=fid, file=file, status="outside-signed-scope",
                note="reported against a file the client did not sign into "
                     "scope. Route to the dispute section rather than "
                     "publishing it silently",
            ))

    covered = {
        a for a in agreed
        if any(_covers(a, str(f.get("file") or "")) for f in (findings or [])
               if isinstance(f, dict))
    }
    uncovered = sorted(set(agreed) - covered)
    outside = [r for r in rows if r.status == "outside-signed-scope"]
    return {
        "findings": [r.to_dict() for r in rows],
        # A signed-in-scope path with no finding is a stated coverage gap, not a
        # clean bill — the reader is entitled to know which is which.
        "signedButUncovered": uncovered,
        "summary": {
            "agreedInScopeCount": len(agreed),
            "outsideSignedScope": len(outside),
            "uncoveredSignedPaths": len(uncovered),
            "note": (
                "no signed scope on record, so every finding's conformance is "
                "undetermined"
                if not agreed else
                f"{len(outside)} finding(s) fall outside the signed scope; "
                f"{len(uncovered)} signed path(s) produced no finding"
            ),
        },
    }


_FAIL = re.compile(r"\bfail\b", re.IGNORECASE)


def _verdict(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return "absent"
    return "fail" if _FAIL.search(text) else text.lower()


def readiness_provenance(
    intake: dict | None,
    engagement_terms: dict | None,
    signoff: dict | None,
) -> dict:
    """The p0 verdicts, carried into the report's front matter. (#3322)

    A report produced under a failed readiness gate is legitimate — a contest
    retro, an internal run — but the reader is entitled to know. This never
    blocks; it records.
    """
    intake_verdict = _verdict(
        (intake or {}).get("readinessGate") or (intake or {}).get("gate")
        or (intake or {}).get("notes"),
    )
    roe_verdict = _verdict((engagement_terms or {}).get("roeGate"))
    signed = bool((signoff or {}).get("signed"))
    failing = [
        name for name, verdict in
        (("intake readiness", intake_verdict), ("rules of engagement", roe_verdict))
        if verdict == "fail"
    ]
    return {
        "intakeReadiness": intake_verdict,
        "roeGate": roe_verdict,
        "scopeSigned": signed,
        "signedBeforeTechnicalWork": bool(
            (engagement_terms or {}).get("signedBeforeTechnicalWork"),
        ),
        # The sign-off record names client, auditor, commit and assumptions.
        # That belongs in the report header; today it is computed and dropped.
        "signoffRecord": {
            k: (signoff or {}).get(k)
            for k in ("client", "auditor", "commit", "assumptions")
            if (signoff or {}).get(k)
        },
        "blockingGaps": (engagement_terms or {}).get("blockingGaps", 0),
        "note": (
            "this report was produced under a FAILED " + " and ".join(failing)
            + " gate. That is legitimate for a contest retrospective, a dataset "
              "replay or an internal exercise, but the verdict travels with the "
              "report rather than vetoing it, so the reader can judge."
            if failing else
            "engagement gates passed"
            + ("" if signed else "; scope was never signed off")
        ),
    }


def engagement_provenance(
    findings: list[dict] | None,
    *,
    signoff: dict | None = None,
    intake: dict | None = None,
    engagement_terms: dict | None = None,
) -> dict:
    """The whole p8 engagement block: what scope, signed by whom, gates passed."""
    conformance = check_scope_conformance(findings, signoff)
    readiness = readiness_provenance(intake, engagement_terms, signoff)
    return {
        "readiness": readiness,
        "scopeConformance": conformance,
        "summary": {
            **conformance["summary"],
            "intakeReadiness": readiness["intakeReadiness"],
            "roeGate": readiness["roeGate"],
            "scopeSigned": readiness["scopeSigned"],
        },
    }
