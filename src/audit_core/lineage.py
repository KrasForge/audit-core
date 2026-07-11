"""Per-finding lineage / traceability trail (#1292).

A finding is transformed, promoted, chained, re-scored and sometimes silently
dropped as it moves p3→p10, yet historically there was no record of that
journey — and several transitions lose it entirely (candidate-only findings
dropped at 7C #1186, violations that never re-enter the stream #1253/#1257).
Once a canonical :class:`~audit_core.models.FindingIdentity` exists (#1284) the
lineage is almost free to capture.

This module records, per finding, a ``lineage`` list of transition events —
each ``{phase, event, from, to, reason, timestamp}`` — and exposes two lenses
over it:

* **Finding journey** (:func:`finding_journey`) — an ordered, client-facing
  narration of how a finding was found, confirmed and rated, for the report.
* **QA lens** (:func:`lineage_anomalies`) — flags the transitions that must
  never happen silently: a finding *dropped* without a recorded reason, or a
  *severity change* with no justification. This is the audit trail that closes
  the "findings silently disappear across a boundary" class (#1186/#1253/#1257).

The trail lives on the finding dict under ``lineage`` (a list of
:meth:`~audit_core.models.LineageEvent.to_dict` shapes) so it rides alongside
the existing dict artifacts without a schema migration, exactly as the
cross-tier ``mergedFrom`` provenance does (#1305). Events are keyed to the
canonical join id from #1284 (:func:`~audit_core.models.canonical_finding_id`).
"""

from __future__ import annotations

from audit_core.exploit_chaining import severity_rank
from audit_core.models import LineageEvent, canonical_finding_id

# Canonical transition kinds a finding passes through p3→p10 (issue #1292).
LINEAGE_EVENTS: frozenset[str] = frozenset({
    "detected",     # first surfaced by a tier (p3 static / p4 review / p5 dynamic)
    "promoted",     # advanced to exploit prep / PoC (p4→p6)
    "validated",    # confirmed by a PoC / dynamic run (p5/p6)
    "severity-set", # severity assigned or re-scored (p7)
    "chained",      # combined into / merged with another finding (p6/p8)
    "dropped",      # removed from the stream (must carry a reason)
    "reported",     # written into the client report (p8)
    "remediated",   # fix proposed / applied (p9)
    "monitored",    # handed to runtime monitoring (p10)
})

# Transitions that must never happen silently — the QA lens requires a reason.
_REASON_REQUIRED: frozenset[str] = frozenset({"dropped"})


def make_event(
    phase: str,
    event: str,
    *,
    from_state: str = "",
    to_state: str = "",
    reason: str = "",
    timestamp: str = "",
) -> dict:
    """Build one lineage event in the canonical ``{phase, event, from, to, …}``
    JSON shape (#1292).

    ``event`` is coerced to a plain lowercased token; unknown kinds are kept
    verbatim (the trail records what happened even if a new transition kind is
    introduced) but will not match the QA lens's known-event checks.
    """
    return LineageEvent(
        phase=str(phase or "").strip(),
        event=str(event or "").strip().lower(),
        fromState=str(from_state or "").strip(),
        toState=str(to_state or "").strip(),
        reason=str(reason or "").strip(),
        timestamp=str(timestamp or "").strip(),
    ).to_dict()


def finding_lineage(finding: dict) -> list[dict]:
    """Return the finding's recorded lineage trail (empty list when absent)."""
    trail = finding.get("lineage")
    return list(trail) if isinstance(trail, list) else []


def append_event(
    finding: dict,
    phase: str,
    event: str,
    *,
    from_state: str = "",
    to_state: str = "",
    reason: str = "",
    timestamp: str = "",
) -> dict:
    """Append one transition to ``finding``'s lineage trail, in place.

    Creates the ``lineage`` list on first use and returns ``finding`` so calls
    can be chained. The finding is mutated so the trail travels with the record
    across the phase boundary that recorded the event.
    """
    trail = finding.get("lineage")
    if not isinstance(trail, list):
        trail = []
        finding["lineage"] = trail
    trail.append(
        make_event(
            phase,
            event,
            from_state=from_state,
            to_state=to_state,
            reason=reason,
            timestamp=timestamp,
        )
    )
    return finding


def finding_journey(finding: dict) -> list[dict]:
    """Ordered, client-facing narration of a finding's lifecycle (#1292).

    Returns each lineage event enriched with a one-line human ``summary`` — the
    "here's how we found, confirmed and rated this" view the report surfaces.
    Order is the recorded order (the pipeline appends chronologically).
    """
    journey: list[dict] = []
    for ev in finding_lineage(finding):
        journey.append({**ev, "summary": _narrate(ev)})
    return journey


def _narrate(ev: dict) -> str:
    """One-line human summary of a single lineage event."""
    event = str(ev.get("event") or "").strip().lower()
    phase = str(ev.get("phase") or "").strip()
    frm = str(ev.get("from") or "").strip()
    to = str(ev.get("to") or "").strip()
    reason = str(ev.get("reason") or "").strip()
    where = f" in {phase}" if phase else ""
    if event == "detected":
        return f"Detected{where}"
    if event == "promoted":
        return f"Promoted to exploit development{where}"
    if event == "validated":
        return f"Validated by proof-of-concept{where}"
    if event == "severity-set":
        change = f" ({frm} → {to})" if frm and to and frm != to else (f" ({to})" if to else "")
        tail = f" — {reason}" if reason else ""
        return f"Severity assigned{change}{where}{tail}"
    if event == "chained":
        tail = f" with {to}" if to else ""
        return f"Chained{tail}{where}"
    if event == "dropped":
        tail = f" — {reason}" if reason else " — no reason recorded"
        return f"Dropped{where}{tail}"
    if event == "reported":
        tail = f" as {to}" if to else ""
        return f"Reported{tail}{where}"
    if event == "remediated":
        return f"Remediation proposed{where}"
    if event == "monitored":
        return f"Handed to runtime monitoring{where}"
    # Unknown/verbatim transition kind — narrate defensively.
    label = event or "transition"
    return f"{label}{where}".strip()


def lineage_anomalies(findings: list[dict]) -> list[dict]:
    """QA lens over finding lineage — the audit trail's guardrail (#1292).

    Scans every finding's trail and returns one anomaly record per silent
    transition, each ``{findingId, event, kind, detail}``:

    * ``dropped-without-reason`` — a ``dropped`` event with no ``reason``. This
      is the "findings silently disappear across a boundary" class (#1186/#1253).
    * ``severity-changed-without-justification`` — a ``severity-set`` event
      whose ``from`` and ``to`` are *different* severities but that carries no
      ``reason``. A first assignment (no ``from``) is not flagged; only an
      unexplained *re-score* is.

    Findings with no lineage are not flagged here (absence of a trail is a
    coverage question, not a silent-transition one); use :func:`finding_lineage`
    to detect empties. Order follows finding order, then event order.
    """
    anomalies: list[dict] = []
    for finding in findings:
        fid = canonical_finding_id(finding)
        for ev in finding_lineage(finding):
            event = str(ev.get("event") or "").strip().lower()
            reason = str(ev.get("reason") or "").strip()
            if event in _REASON_REQUIRED and not reason:
                anomalies.append({
                    "findingId": fid,
                    "event": event,
                    "kind": f"{event}-without-reason",
                    "detail": f"{event} transition recorded with no reason",
                })
            elif event == "severity-set" and _severity_changed(ev) and not reason:
                frm = str(ev.get("from") or "").strip()
                to = str(ev.get("to") or "").strip()
                anomalies.append({
                    "findingId": fid,
                    "event": event,
                    "kind": "severity-changed-without-justification",
                    "detail": f"severity changed {frm} → {to} with no justification",
                })
    return anomalies


def _severity_changed(ev: dict) -> bool:
    """Whether a ``severity-set`` event is a *re-score* (from ≠ to, both set)."""
    frm = str(ev.get("from") or "").strip()
    to = str(ev.get("to") or "").strip()
    if not frm or not to:
        return False
    return severity_rank(frm) != severity_rank(to)


__all__ = [
    "LINEAGE_EVENTS",
    "make_event",
    "finding_lineage",
    "append_event",
    "finding_journey",
    "lineage_anomalies",
]
