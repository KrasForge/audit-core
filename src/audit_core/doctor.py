"""``audit-core doctor`` — a cross-artifact consistency linter.

Where :mod:`audit_core.validate` checks that each artefact keeps the *shape* of
its golden template, ``doctor`` checks that a run is internally *consistent
across phases*: that producer→consumer contracts hold, that cross-phase
id-joins actually resolve, that produced findings are read downstream, and that
an empty artefact means "clean" rather than "a tool was skipped".

It is the shipped, repeatable form of the cross-phase review: point it at a
run and it answers "is this run internally consistent before I trust the
report?". Problems are grouped by severity — 🔴 (blocking, exits non-zero so it
can gate CI) and 🟡 (advisory) — and reported with the artefact they live on.

The golden schemas under ``json/<phase>/*.json`` are treated as the canonical
contract (same as :mod:`audit_core.validate`); the cross-phase joins encode the
producer→consumer id links the pipeline relies on.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.validate import _load_json, _templates_root

# Severity markers. Only RED problems make ``doctor`` exit non-zero.
RED = "red"
YELLOW = "yellow"

_MARKER = {RED: "🔴", YELLOW: "🟡"}


@dataclass
class DoctorFinding:
    """A single consistency problem found in a run."""

    severity: str   # RED | YELLOW
    check: str      # "contract" | "id-join" | "dead-output" | "degraded"
    artefact: str   # e.g. "p6_exploit_development/validated-findings.json"
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class _Join:
    """A cross-phase id-join: consumer.<ref> should resolve into producer.<id>.

    Each join encodes a real producer→consumer link in the pipeline (a finding
    threaded from manual review through exploitation, triage, reporting and
    remediation). ``doctor`` checks the join actually resolves at runtime.
    """

    name: str
    consumer: str        # "phase/artefact.json"
    # Top-level list field holding the referring items. May be a *nested* path
    # written `outer[].inner`, because the lane briefing keeps its leads two
    # levels down (`laneBriefings[].leads`) and a flat-only reader could not
    # reach them at all. (#3368)
    consumer_list: str
    ref_field: str       # per-item field holding the producer id (str or list)
    producer: str        # "phase/artefact.json"
    producer_list: str   # top-level list field holding the produced items
    id_field: str        # per-item field holding the id
    # Extra per-item fields tried, in order, when ``ref_field`` is absent or
    # blank on an item. Mirrors the dual-key resolution p8 already does
    # (``automated_report_prep``: ``for key in (vf.get("id"), vf.get("sourceId"))``)
    # so an older or partially-written artefact still joins. (#2218)
    ref_fallbacks: tuple[str, ...] = ()
    # Consumer items whose ``sourcePhase`` (case-folded) is listed here are
    # dropped before the join is evaluated: their ref field names an id from a
    # different producer's id-space entirely. (#2377)
    foreign_source_phases: tuple[str, ...] = ()
    # Keep-filter, the inverse of the drop above: only consumer items whose
    # ``select_field`` is one of ``select_values`` take part. The lane briefing
    # pools every feed's leads into one list, so without it a briefing holding
    # only structural leads would be judged a 0%-hit-rate broken join against
    # every upstream producer at once. (#3368)
    select_field: str = ""
    select_values: tuple[str, ...] = ()


# ``sourcePhase`` values marking a p6 record whose ``sourceId`` does *not* live
# in the p4 ``findings.json`` id-space: ``4S`` is a suspicious-site locus
# (``sourceId = file or function``, the #1965 promotion path), ``5.x`` is a p5
# violation's ``findingId``, and ``pack-bridge`` is a non-EVM pack finding's
# source path. Joining those against p4 finding ids compares namespaces that
# never intersect, so a healthy run whose surviving proven findings all came
# from suspicious sites was reported as a 0%-hit-rate RED broken join — which
# exits non-zero and gates CI. They are excluded from the join rather than
# guessed at: an id-space this check cannot resolve yields no signal, not a
# false alarm. (#2377)
# ``2m`` joins them with the same shape: a design-level model-check
# counterexample (#3362) carries the violated temporal property as its
# ``sourceId``, because there is no p4 finding behind it -- the bug was found
# in the protocol model before anybody read the code.
_FOREIGN_TO_P4_FINDINGS: tuple[str, ...] = ("4s", "5.x", "pack-bridge", "2m")


# The finding threaded down the pipeline: manual review → exploitation →
# severity triage → report → remediation. Each hop is an id-join whose failure
# to resolve (0% hit rate) crashed or silently emptied a phase in the review.
_JOINS: tuple[_Join, ...] = (
    _Join(
        "exploitation→findings",
        "p6_exploit_development/validated-findings.json", "findings", "sourceId",
        "p4_manual_review/findings.json", "findings", "id",
        foreign_source_phases=_FOREIGN_TO_P4_FINDINGS,
    ),
    # 7C copies the p6 record's `sourceId` — the *p4* finding id — onto
    # TriagedFinding.sourceId, while `TriagedFinding.id` carries the p6
    # `CAND-###` forward. Joining sourceId against p6 ids therefore compared two
    # namespaces that never intersect and reported a RED broken join on every
    # complete pipeline run, training readers to ignore a check whose whole job
    # is catching real 0%-hit-rate joins. `id` is the p6 carry. (#2218)
    _Join(
        "triage→exploitation",
        "p7_severity_triage/triaged-findings.json", "findings", "id",
        "p6_exploit_development/validated-findings.json", "findings", "id",
        ref_fallbacks=("findingId",),
    ),
    # Same mismatch one hop later: p8 copies the triaged record's `sourceId`
    # (still the p4 id) while `findingId` carries the triaged/candidate id. (#2218)
    _Join(
        "report→triage",
        "p8_reporting/report.json", "findings", "findingId",
        "p7_severity_triage/triaged-findings.json", "findings", "id",
        ref_fallbacks=("id", "sourceId"),
    ),
    _Join(
        "remediation→report",
        "p9_remediation/remediation.json", "fixes", "findingId",
        "p8_reporting/report.json", "findings", "id",
    ),
    # The three p2 optimizers (#3376/#3377/#3378). Each consumer lists EVERY
    # producer item, not only the interesting ones — every enumerated path, every
    # analysed role, every queued locus — so a healthy run resolves 100% and the
    # dead-output check stays quiet. A consumer that listed only its excesses
    # would report the tightly-scoped roles as unread output, training the reader
    # to ignore the one check whose job is catching a real broken join.
    _Join(
        "mitigation→attack-scenarios",
        "p2_threat_modeling/mitigation-cutset.json", "pathCoverage", "scenarioId",
        "p2_threat_modeling/attack-scenarios.json", "scenarios", "id",
    ),
    _Join(
        "privilege→actors",
        "p2_threat_modeling/privilege-minimization.json", "roles", "role",
        "p1_fingerprinting/actors.json", "actors", "name",
    ),
    _Join(
        "review-allocation→review-queue",
        "p2_threat_modeling/review-allocation.json", "allocations", "entryPoint",
        "p2_threat_modeling/threat-model.json", "reviewQueue", "entryPoint",
    ),
    # Not a finding hop: the p5 discharge→harness gate (#3369). `invariant_suite`
    # records one decision per candidate it gated, carrying the discharge verdict
    # id it matched, so this join is what proves the verdicts were actually
    # consumed rather than merely published on the resource map. A verdict no
    # decision names shows up as a dead output, which is the exact shape the
    # un-enforced hand-off took before the gate existed.
    _Join(
        "discharge→harness",
        "p5_dynamic_analysis/invariant-suite.json",
        "dischargeGate.decisions", "verdictId",
        "p5_dynamic_analysis/invariant-discharge.json", "verdicts", "id",
    ),
    # The monitor-lowering track (#3367). The compiler emits a config for every
    # pattern it can rebuild and reports the rest in `unlowered`, so a healthy
    # run resolves 100% and the dead-output check stays quiet; a compile that
    # ran before the lowering shows up as exactly what it is.
    #
    # There is deliberately NO scaffolds→compiled join beside it, even though
    # 10B is the real consumer of compiled-monitors.json. `scaffolds` is a
    # single list holding two id-spaces: `sourceMonitorId` is a 10A monitor id
    # (M-###) on most rows and a compiled-config id (CMON-###) on the derived
    # ones. A run whose 10B pass predates 10.8 would carry only M-### refs, all
    # of which resolve to none of the CMON ids, and that is reported as a RED
    # 0%-hit-rate broken join — a false blocker on a run that is merely in
    # order. The join would need a per-row discriminator the MonitorScaffold
    # shape does not have.
    _Join(
        "compiled→monitor-patterns",
        "p10_monitoring/compiled-monitors.json", "monitors", "patternId",
        "p10_monitoring/monitor-patterns.json", "patterns", "id",
    ),
    # ── producer → lane-briefing (#3368, #3370) ─────────────────────────
    #
    # These artifacts were surfaced in the `audit://` resource map and consumed
    # by nothing, so "did the reviewing lane see this" had no answer a linter
    # could give. Now each routes into `lane-briefing.json` carrying the
    # producer's own ids in `factIds`, which makes the hand-off checkable: a
    # producer whose items reach no lead is dead output, and a briefing whose
    # refs resolve to none of them is a broken join.
    #
    # `select_field` is load-bearing here. All feeds pool their leads into
    # `laneBriefings[].leads`, so each join must look only at the leads carrying
    # its own `factKind`, or a briefing built from one feed would read as a
    # broken join against every other.
    *(
        _Join(
            f"{producer_stem}→briefing",
            "p4_manual_review/lane-briefing.json",
            "laneBriefings[].leads", "factIds",
            producer, producer_list, "id",
            select_field="factKind", select_values=kinds,
        )
        for producer_stem, producer, producer_list, kinds in (
            (
                "message-lifecycle",
                "p2_threat_modeling/message-lifecycle.json", "edgeCases",
                ("message-lifecycle-edge-case",),
            ),
            (
                "oapp-integration-misuse",
                "p2_threat_modeling/oapp-integration-misuse.json", "scenarios",
                ("oapp-integration-misuse",),
            ),
            (
                "config-interactions",
                "p2_threat_modeling/config-interactions.json", "scenarios",
                ("config-interaction",),
            ),
            (
                "lifecycle-review",
                "p4_manual_review/lifecycle-review.json", "items",
                ("lifecycle-state",),
            ),
            (
                "value-flow-completeness",
                "p1_fingerprinting/value-flow-completeness.json", "findings",
                ("missing-mechanism",),
            ),
            (
                "expected-policies",
                "p2_threat_modeling/expected-policies.json", "policies",
                ("expected-policy",),
            ),
        )
    ),
)


# Artefacts that carry a ``degraded`` flag and a primary payload list. When the
# payload is empty and ``degraded`` is false the artefact is indistinguishable
# from a clean pass even though a tool may simply have been skipped (#1279):
# doctor surfaces that ambiguity instead of letting "unknown" read as "clean".
_DEGRADED_ARTEFACTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("p3_automated_triage/static-analysis.json", ("runs",)),
    ("p3_automated_triage/triage.json", ("confirmedLeads", "suspicious", "dismissed")),
    ("p5_dynamic_analysis/test-results.json", ("testRuns",)),
    ("p9_remediation/remediation-review.json", ("reviews",)),
)


def _load_artefact(run_dir: Path, rel: str) -> object | None:
    """Load ``run_dir/<rel>`` as JSON, or ``None`` if absent/unreadable."""
    data, err = _load_json(run_dir / rel)
    return None if err else data


def _check_contracts(run_dir: Path) -> list[DoctorFinding]:
    """Runtime counterpart of the schema test: every present artefact must keep
    to its producer's golden schema.

    A top-level key present in the run artefact but absent from the golden
    template is undeclared output — a consumer that reads it would be reading a
    key no contract covers, so it is flagged 🔴.
    """
    findings: list[DoctorFinding] = []
    templates = _templates_root()
    for phase_dir in sorted(templates.iterdir()):
        if not phase_dir.is_dir():
            continue
        for tmpl in sorted(phase_dir.glob("*.json")):
            rel = f"{phase_dir.name}/{tmpl.name}"
            data = _load_artefact(run_dir, rel)
            if not isinstance(data, dict):
                continue
            tmpl_data, _ = _load_json(tmpl)
            if not isinstance(tmpl_data, dict):
                continue
            for key in data:
                if key not in tmpl_data:
                    findings.append(DoctorFinding(
                        RED, "contract", rel,
                        f"top-level key {key!r} is not in the golden schema "
                        f"(undeclared output: no consumer contract covers it)",
                    ))
    return findings


def _list_at(data: object, list_field: str) -> list[dict]:
    """The dict items at ``list_field``, which may be dotted and/or nested.

    Three shapes, because a join needs to reach whatever list the producer
    naturally writes rather than forcing every artefact to hoist one to the root:

    * ``"findings"`` — flat, and the common case;
    * ``"dischargeGate.decisions"`` — a dotted walk into a summary block. Every
      join used to name a top-level list, which forced an artefact that wanted to
      be join-checked to copy its id list up to the root even when the natural
      shape is a block holding it, and a hoisted duplicate is one more thing that
      can disagree with the block it was copied from (#3369);
    * ``"laneBriefings[].leads"`` — a flatten *across* a list of rows, because the
      lane briefing groups its leads per lane, so the items a join needs live one
      list inside another and no dotted walk can reach them (#3368).
    """
    head, sep, tail = list_field.partition("[].")
    items: object = data
    for part in head.split("."):
        if not isinstance(items, dict):
            return []
        items = items.get(part)
    if not isinstance(items, list):
        return []
    rows = [i for i in items if isinstance(i, dict)]
    if not sep:
        return rows
    return [inner for row in rows for inner in _list_at(row, tail)]


def _collect_ids(data: object, list_field: str, id_field: str,
                 fallbacks: tuple[str, ...] = (),
                 foreign_source_phases: tuple[str, ...] = (),
                 select_field: str = "",
                 select_values: tuple[str, ...] = ()) -> list[str]:
    """Truthy string ids at ``data[list_field][*][id_field]``.

    *fallbacks* are extra per-item fields tried, in order, when ``id_field`` is
    absent or blank on that item — one id per item, never several, *unless* the
    field itself holds a list, in which case every id in it counts (the lane
    briefing's ``factIds``). (#2218, #3368)

    *foreign_source_phases* names ``sourcePhase`` values whose id belongs to
    another producer's id-space; those items contribute no id at all, so they
    can neither resolve nor fail to resolve against this producer. (#2377)

    *select_field* / *select_values* keep only the items belonging to this join,
    for a consumer list that pools several producers' items together. (#3368)
    """
    out: list[str] = []
    for item in _list_at(data, list_field):
        phase = item.get("sourcePhase")
        if isinstance(phase, str) and phase.strip().lower() in foreign_source_phases:
            continue
        if select_field:
            selector = item.get(select_field)
            if not isinstance(selector, str) or selector not in select_values:
                continue
        for key in (id_field, *fallbacks):
            val = item.get(key)
            if isinstance(val, str) and val:
                out.append(val)
                break
            if isinstance(val, list):
                ids = [v for v in val if isinstance(v, str) and v]
                if ids:
                    out.extend(ids)
                    break
    return out


def _check_joins(run_dir: Path) -> list[DoctorFinding]:
    """Cross-phase id-joins: a consumer that references producer ids must
    resolve at least some of them.

    * 0% hit rate on a non-empty consumer → 🔴 broken join (the phase is
      threading ids that resolve to nothing).
    * producer ids referenced by *no* present, non-empty consumer → 🟡 dead
      output (produced but read by no downstream phase).

    Consumer records whose ``sourcePhase`` marks a foreign id-space are dropped
    first; a consumer made up entirely of those carries no reference this join
    can judge, so it is left unreported rather than called broken. (#2377)
    """
    findings: list[DoctorFinding] = []
    for join in _JOINS:
        consumer = _load_artefact(run_dir, join.consumer)
        producer = _load_artefact(run_dir, join.producer)
        if consumer is None or producer is None:
            continue  # a phase that has not run yet is not an inconsistency
        refs = _collect_ids(
            consumer, join.consumer_list, join.ref_field, join.ref_fallbacks,
            join.foreign_source_phases,
            join.select_field, join.select_values,
        )
        producer_ids = _collect_ids(producer, join.producer_list, join.id_field)
        if not producer_ids:
            continue

        if refs:
            resolved = [r for r in refs if r in producer_ids]
            if not resolved:
                findings.append(DoctorFinding(
                    RED, "id-join", join.consumer,
                    f"{join.name}: {len(refs)} reference(s) via {join.ref_field!r} "
                    f"resolve to none of the {len(producer_ids)} "
                    f"{join.producer} id(s) (0% hit rate: broken join)",
                ))
                continue  # a fully-broken join subsumes the dead-output check

            referenced = set(refs)
            dead = [pid for pid in producer_ids if pid not in referenced]
            if dead:
                sample = ", ".join(dead[:5]) + (" …" if len(dead) > 5 else "")
                findings.append(DoctorFinding(
                    YELLOW, "dead-output", join.producer,
                    f"{join.name}: {len(dead)}/{len(producer_ids)} produced id(s) "
                    f"are read by no downstream phase ({sample})",
                ))
    return findings


def _is_empty(data: dict, payload_fields: tuple[str, ...]) -> bool:
    """True when every named payload field is empty/absent."""
    return not any(data.get(field) for field in payload_fields)


def _check_degraded(run_dir: Path) -> list[DoctorFinding]:
    """Degraded-vs-clean: an empty artefact whose ``degraded`` flag is false is
    ambiguous — it reads as a clean pass but may just be a skipped tool (#1279).
    """
    findings: list[DoctorFinding] = []
    for rel, payload_fields in _DEGRADED_ARTEFACTS:
        data = _load_artefact(run_dir, rel)
        if not isinstance(data, dict):
            continue
        if "degraded" not in data:
            continue
        if _is_empty(data, payload_fields) and data.get("degraded") is False:
            findings.append(DoctorFinding(
                YELLOW, "degraded", rel,
                "artefact is empty but degraded=false: cannot tell a clean pass "
                "from a skipped tool. Set degraded=true when a tool did not run",
            ))
    return findings


def run_doctor(run_dir: Path) -> dict:
    """Run every consistency check against ``run_dir``.

    Returns a dict with ``findings`` (list of dicts), ``redCount`` and
    ``yellowCount``.
    """
    findings: list[DoctorFinding] = []
    findings += _check_contracts(run_dir)
    findings += _check_joins(run_dir)
    findings += _check_degraded(run_dir)
    red = sum(1 for f in findings if f.severity == RED)
    yellow = sum(1 for f in findings if f.severity == YELLOW)
    return {
        "findings": [f.to_dict() for f in findings],
        "redCount": red,
        "yellowCount": yellow,
    }


def format_report(result: dict) -> str:
    """Human-readable, severity-grouped report for the CLI."""
    findings = result["findings"]
    if not findings:
        return "No cross-artefact consistency problems found. ✓"

    lines: list[str] = []
    for sev in (RED, YELLOW):
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        lines.append(f"{_MARKER[sev]}  ({len(group)}):")
        for f in group:
            lines.append(f"  [{f['check']}] {f['artefact']}")
            lines.append(f"      {f['message']}")
    lines.append("")
    lines.append(
        f"{result['redCount']} blocking (🔴), "
        f"{result['yellowCount']} advisory (🟡)."
    )
    return "\n".join(lines)
