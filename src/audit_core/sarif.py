"""SARIF 2.1.0 export for audit-core findings.

Emitting findings as SARIF lights them up in GitHub code scanning, VS Code, and
CI annotations. Two finding populations are *merged*: ``static-analysis.json``
(p3 detector output, carrying file + line) and ``triaged-findings.json`` (the
p7 severity-calibrated, human-confirmed findings), deduped by finding identity.
The triaged records used to be a *fallback* gated on "static analysis produced
nothing", so a single informational detector note was enough to drop every
manually-confirmed critical from the CI surface. Triaged findings carry no
location of their own, so ``p4_manual_review/findings.json`` — the only artefact
that keeps a manual finding's ``file``/``line`` — is joined on the ``sourceId``
back-ref to give them real SARIF locations. (#2366)

``report.json`` is read too, but only as an *annotation* source: the 8A.6
CWE/SWC taxonomy tags (``cwe_swc.py``) are joined onto matching results and
emitted as ``properties.tags`` plus a CWE ``taxa`` entry on the rule, which is
what GitHub code scanning surfaces. ``cwe_swc.py`` named this exporter as its
consumer; the exporter shipped reading only the two artefacts above, so the tags
were produced and consumed by nothing. Absent / unreadable report.json changes
nothing. (#2201, #1293)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import effective_severity
from audit_core.redact import RedactedMapping, redact_mapping, write_redacted

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_CWE_TAXONOMY = "CWE"

# SARIF result levels are: error | warning | note | none.
_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "info": "note",
    "gas": "note",
    "optimization": "note",
}

# GitHub code scanning orders/filters by this numeric (0.0–10.0).
_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.0",
    "low": "3.0",
}


def _level_for(severity: str) -> str:
    return _LEVEL.get((severity or "").strip().lower(), "note")


def _result(rule_id: str, rule_index: int, level: str, message: str,
            file: str, line: int) -> dict:
    result: dict = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": message or rule_id},
    }
    if file:
        region = {"startLine": line} if isinstance(line, int) and line > 0 else {}
        location: dict = {
            "physicalLocation": {"artifactLocation": {"uri": file}}
        }
        if region:
            location["physicalLocation"]["region"] = region
        result["locations"] = [location]
    return result


def _taxonomy_tags(report: dict | None) -> dict[str, dict[str, str]]:
    """Map every finding id a report finding answers to → its CWE/SWC tags.

    Indexed under each of ``id`` / ``findingId`` / ``sourceId`` because the
    report finding's report id (H-01), the upstream candidate id (CAND-001) and
    the original source id (F-001) are all legitimate join keys depending on
    which artefact the SARIF result came from — the same dual-key resolution
    8A already does (``automated_report_prep``). (#2201)
    """
    tags: dict[str, dict[str, str]] = {}
    for f in (report or {}).get("findings") or []:
        if not isinstance(f, dict):
            continue
        entry = {k: str(f.get(k) or "") for k in ("cwe", "swc")}
        if not (entry["cwe"] or entry["swc"]):
            continue
        for key in ("id", "findingId", "sourceId"):
            fid = str(f.get(key) or "").strip()
            if fid:
                tags.setdefault(fid, entry)
    return tags


def _finding_ids(finding: dict) -> list[str]:
    """The identity keys a finding can be joined/deduped on, in join order.

    A finding travels the pipeline under up to three ids — the report id
    (H-01), the p6 candidate id (CAND-001) and the original p4 source id
    (F-001) — so identity has to be checked against all three, the same dual-key
    resolution 8A already does (``automated_report_prep``). (#2366)
    """
    ids: list[str] = []
    for key in ("id", "findingId", "sourceId"):
        fid = str(finding.get(key) or "").strip()
        if fid and fid not in ids:
            ids.append(fid)
    return ids


def _manual_locations(manual: dict | None) -> dict[str, tuple[str, int]]:
    """Map each p4 finding id → its ``(file, line)`` source location. (#2366)

    ``p4_manual_review/findings.json`` is the only artefact carrying a manual
    finding's source location; it is dropped at p6 (candidates keep only a
    ``sourceId`` back-ref) and the p7 triaged record inherits that back-ref.
    Without this join a human-confirmed critical reaches GitHub code scanning
    with no location at all, i.e. unanchored to any line of the audited code.
    Indexed under every id key so a triaged record resolves either way.
    """
    out: dict[str, tuple[str, int]] = {}
    for mf in (manual or {}).get("findings") or []:
        if not isinstance(mf, dict):
            continue
        file = str(mf.get("file") or "").strip()
        if not file:
            continue
        try:
            line = int(mf.get("line") or 0)
        except (TypeError, ValueError):
            # A malformed line ("~88", null) degrades to a file-only location
            # rather than raising — an unanchored result still beats no result.
            line = 0
        for fid in _finding_ids(mf):
            out.setdefault(fid, (file, max(line, 0)))
    return out


def findings_to_sarif(static_analysis: dict | None,
                      triaged: dict | None = None,
                      report: dict | None = None,
                      manual: dict | None = None) -> RedactedMapping:
    """Build a SARIF 2.1.0 document from findings artefacts.

    Merges ``static-analysis.json`` findings (with locations) and the p7
    ``triaged-findings.json`` findings, deduped by finding identity so a triaged
    record promoted from a detector hit is emitted once (#2366). *manual* is the
    p4 ``findings.json``, joined on the ``sourceId`` back-ref to give triaged
    findings their source location. *report* is optional and contributes
    CWE/SWC tags only (#2201).
    """
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []
    tag_map = _taxonomy_tags(report)
    taxa: list[dict] = []
    taxa_index: dict[str, int] = {}

    def _tag(result: dict, *ids: object) -> None:
        """Attach CWE/SWC tags to *result* for the first id that resolves."""
        for raw in ids:
            fid = str(raw or "").strip()
            entry = tag_map.get(fid) if fid else None
            if not entry:
                continue
            labels = [v for v in (entry["cwe"], entry["swc"]) if v]
            if not labels:
                return
            props = result.setdefault("properties", {})
            props["tags"] = sorted(set(props.get("tags", [])) | set(labels))
            cwe = entry["cwe"]
            if cwe:
                if cwe not in taxa_index:
                    taxa_index[cwe] = len(taxa)
                    taxa.append({"id": cwe, "name": cwe})
                result.setdefault("taxa", []).append({
                    "id": cwe,
                    "index": taxa_index[cwe],
                    "toolComponent": {"name": _CWE_TAXONOMY},
                })
            return

    def _rule(rule_id: str, severity: str) -> int:
        sec = _SECURITY_SEVERITY.get((severity or "").strip().lower())
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rule: dict = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
            }
            if sec:
                rule["properties"] = {"security-severity": sec}
            rules.append(rule)
        elif sec:
            # A detector can emit findings at several severities. GitHub code
            # scanning ranks a rule by a single, rule-level security-severity, so
            # keep the MAX seen rather than freezing the first sighting —
            # otherwise a critical finding under a rule first seen as low is
            # surfaced at the low score. (A rule first seen at a severity with no
            # numeric mapping gains the property here on its first ranked hit.)
            props = rules[rule_index[rule_id]].setdefault("properties", {})
            prev = props.get("security-severity")
            if prev is None or float(sec) > float(prev):
                props["security-severity"] = sec
        return rule_index[rule_id]

    # Every finding identity already emitted, so the two populations can be
    # merged without double-counting the same bug.
    seen: set[str] = set()

    sa = static_analysis or {}
    for run in sa.get("runs", []) or []:
        for f in run.get("findings", []) or []:
            detector = f.get("detector") or "finding"
            severity = f.get("severity", "")
            idx = _rule(detector, severity)
            result = _result(
                detector, idx, _level_for(severity),
                f.get("description", ""), f.get("file", ""), f.get("line", 0),
            )
            _tag(result, f.get("findingId"), f.get("id"), f.get("sourceId"))
            seen.update(_finding_ids(f))
            results.append(result)

    # Merge, don't fall back. The p7 triaged findings are the human-confirmed,
    # severity-calibrated ones a client acts on; gating them on "static analysis
    # produced nothing" meant one informational naming-convention note was
    # enough to omit every manually-confirmed critical from /sarif — the CI and
    # GitHub code-scanning surface. They are emitted alongside the detector
    # results, skipped only when a static result already carried the same
    # finding id, and located via the p4 join. (#2366)
    locations = _manual_locations(manual)
    for f in (triaged or {}).get("findings") or []:
        if not isinstance(f, dict):
            continue
        ids = _finding_ids(f)
        if any(fid in seen for fid in ids):
            continue
        seen.update(ids)
        rule_id = f.get("impactCategory") or "triaged-finding"
        # `effective_severity`, not `f["severity"]`. p7's apply writes only
        # `finalSeverity` and leaves the pre-calibration `severity` beside it,
        # so a record graded Critical still carried `severity: "undetermined"` --
        # which is off `_LEVEL` and off `_SECURITY_SEVERITY`, so it shipped to
        # code scanning as `note` with no security-severity at all. 31 of 102
        # results carried the wrong level, six of them two Criticals and four
        # Highs exported at the lowest tier. Same precedence p8 already uses.
        # (#3446)
        severity = effective_severity(f) or ""
        idx = _rule(rule_id, severity)
        msg = f.get("title") or f.get("impact") or rule_id
        file, line = next((locations[fid] for fid in ids if fid in locations),
                          ("", 0))
        result = _result(rule_id, idx, _level_for(severity), msg, file, line)
        _tag(result, f.get("id"), f.get("sourceId"))
        results.append(result)

    sarif_run: dict = {
        "tool": {
            "driver": {
                "name": "audit-core",
                "informationUri": "https://github.com/KrasForge/audit-core",
                "rules": rules,
            }
        },
        "results": results,
    }
    if taxa:
        # A proper SARIF taxonomy so GitHub code scanning can relate a result to
        # its CWE, rather than only carrying the tag string. (#2201)
        sarif_run["taxonomies"] = [{
            "name": _CWE_TAXONOMY,
            "informationUri": "https://cwe.mitre.org/",
            "taxa": taxa,
        }]
    doc = {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [sarif_run],
    }
    # SARIF is the most outward-facing artefact we emit: CI uploads it straight
    # to GitHub code scanning (.github/workflows/code-scanning.yml) and the MCP
    # export tool returns the document to the agent. A finding's description can
    # quote the offending source, which may itself be sensitive — a hardcoded
    # private key, a seed phrase, or an RPC URL with an embedded API key. Scrub
    # every string leaf before the document leaves this module, mirroring the
    # redaction guard the render layer already applies to the Markdown/HTML
    # deliverables (see audit_core.render / audit_core.redact). redact_mapping
    # tags the result RedactedMapping so the outward writer (write_sarif) will
    # only accept a document that passed here (#2048).
    return redact_mapping(doc)


def _load(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return None


def build_sarif(output_dir: Path) -> RedactedMapping:
    """Read the findings artefacts from *output_dir* and build the SARIF doc."""
    static_analysis = _load(output_dir / "p3_automated_triage" / "static-analysis.json")
    triaged = _load(output_dir / "p7_severity_triage" / "triaged-findings.json")
    # Annotation-only, and optional: a run that never reached p8 still exports.
    report = _load(output_dir / "p8_reporting" / "report.json")
    # Location source for the triaged findings; absent (no manual review yet)
    # just means those results ship without a physical location. (#2366)
    manual = _load(output_dir / "p4_manual_review" / "findings.json")
    return findings_to_sarif(static_analysis, triaged, report, manual)


def write_sarif(output_dir: Path, baseline: dict | None = None) -> Path:
    """Build the SARIF doc and write it to ``<output_dir>/findings.sarif``.

    When *baseline* is a prior SARIF document, the emitted doc is filtered to
    only the results that are new relative to the baseline (see
    :func:`apply_baseline`). When *baseline* is ``None`` (the default) the full
    document is written, unchanged.
    """
    sarif = build_sarif(output_dir)
    if baseline is not None:
        sarif = apply_baseline(sarif, baseline)
    out_path = output_dir / "findings.sarif"
    # Typed outward sink: write_redacted accepts only a RedactedMapping, so this
    # only compiles because `sarif` came from build_sarif/apply_baseline (#2048).
    write_redacted(out_path, sarif)
    return out_path


# --------------------------------------------------------------------------- #
# Baseline round-trip: ingest a prior SARIF as a known-issue baseline and diff
# a freshly emitted document against it so re-audits surface only NEW findings.
# --------------------------------------------------------------------------- #


def _region_key(region: dict) -> tuple:
    """A stable, order-independent key for a SARIF physicalLocation region.

    Only the positional fields that identify *where* a finding sits are used;
    snippet text and other decorations are ignored so cosmetic changes do not
    perturb the fingerprint.
    """
    return (
        region.get("startLine"),
        region.get("startColumn"),
        region.get("endLine"),
        region.get("endColumn"),
    )


def result_fingerprint(result: dict) -> str:
    """Compute a stable fingerprint for a single SARIF result.

    The fingerprint is derived from the identity-bearing parts of a result:
    ``ruleId`` + the physical location (file URI + region) + the message text.
    It is deliberately independent of ``ruleIndex`` (a per-document array
    offset) and of any presentation-only fields, so the same finding produces
    the same fingerprint across separate audit runs.
    """
    rule_id = result.get("ruleId") or ""
    message = ""
    msg = result.get("message")
    if isinstance(msg, dict):
        message = msg.get("text") or ""

    locations = []
    for loc in result.get("locations", []) or []:
        phys = (loc or {}).get("physicalLocation", {}) or {}
        uri = (phys.get("artifactLocation", {}) or {}).get("uri") or ""
        region = phys.get("region", {}) or {}
        locations.append((uri, _region_key(region)))
    locations.sort(key=repr)

    payload = json.dumps(
        {"ruleId": rule_id, "message": message, "locations": locations},
        sort_keys=True,
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def iter_results(doc: dict | None) -> list[dict]:
    """Flatten every result across every run of a SARIF document."""
    results: list[dict] = []
    for run in (doc or {}).get("runs", []) or []:
        for res in run.get("results", []) or []:
            results.append(res)
    return results


@dataclass(frozen=True)
class SarifDiff:
    """Partition of current-vs-baseline results by fingerprint identity.

    * ``new`` — results present in the current doc but not in the baseline.
    * ``fixed`` — results present in the baseline but absent from the current
      doc (i.e. resolved since the baseline was captured).
    * ``unchanged`` — results present in both (the current doc's copies).
    """

    new: list[dict] = field(default_factory=list)
    fixed: list[dict] = field(default_factory=list)
    unchanged: list[dict] = field(default_factory=list)


def sarif_baseline_diff(current: dict | None, baseline: dict | None) -> SarifDiff:
    """Diff a freshly emitted SARIF doc against a prior baseline document.

    Results are matched by :func:`result_fingerprint`, so the comparison is
    stable across audit runs and independent of result ordering or rule-array
    layout. A missing/empty baseline classifies every current result as new.
    """
    baseline_results = iter_results(baseline)
    baseline_prints = {result_fingerprint(r) for r in baseline_results}
    current_results = iter_results(current)
    current_prints = {result_fingerprint(r) for r in current_results}

    new = [r for r in current_results
           if result_fingerprint(r) not in baseline_prints]
    unchanged = [r for r in current_results
                 if result_fingerprint(r) in baseline_prints]
    fixed = [r for r in baseline_results
             if result_fingerprint(r) not in current_prints]
    return SarifDiff(new=new, fixed=fixed, unchanged=unchanged)


def apply_baseline(current: RedactedMapping, baseline: dict | None) -> RedactedMapping:
    """Return a copy of *current* filtered to results new vs. *baseline*.

    The run/tool/rules structure is preserved verbatim (so ``ruleIndex``
    references stay valid and the document remains code-scanning-valid); only
    the ``results`` arrays are filtered to fingerprints absent from the
    baseline. Each surviving result is annotated with the SARIF-standard
    ``baselineState: "new"`` property. When *baseline* is falsy the document is
    returned unchanged.
    """
    if not baseline:
        return current
    baseline_prints = {result_fingerprint(r) for r in iter_results(baseline)}

    runs = []
    for run in current.get("runs", []) or []:
        filtered = []
        for res in run.get("results", []) or []:
            if result_fingerprint(res) not in baseline_prints:
                annotated = dict(res)
                annotated["baselineState"] = "new"
                filtered.append(annotated)
        new_run = dict(run)
        new_run["results"] = filtered
        runs.append(new_run)

    out = dict(current)
    out["runs"] = runs
    # Filtering a redacted document (dropping/annotating results) introduces no
    # new strings, so the result is still redacted.
    return RedactedMapping(out)
