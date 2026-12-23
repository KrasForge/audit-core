"""Validate audit-output artefacts for schema drift and cross-phase drift.

The shipped ``json/<phase>/*.json`` templates are the canonical *top-level*
shape of each artefact, so we validate a run's output against them: every
present artefact must be valid JSON whose top-level fields keep the template's
JSON *category* (object / array / string / number / bool).

They are deliberately **not** the canonical shape below that level: a template
serialises every record collection as ``[]``, because a seeded example element
makes a freshly scaffolded tree read as a populated one — the inverse of
"empty ≠ clean" (#2984, #2427). The canonical *element* shape therefore lives
in the model dataclasses, and is obtainable mechanically via
``artifact_io.blank_exemplar(Model)``; ``artifact_io.schema_report`` compares an
artefact against it at every depth. (#3214, #3216)

On top of the shape walk we run a curated set
of element-level and cross-phase invariants — the exact shapes whose violation
crashed phases in the past (e.g. ``topBugClasses`` entries must be objects with
a ``bugClass`` key; a finding's ``poc`` must be an object).

The goal is that a data-shape mismatch surfaces here, loudly and early, instead
of crashing three phases downstream.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from importlib import resources
from pathlib import Path

from audit_core.exploit_chaining import (
    OFF_LADDER_LABELS,
    canonical_severity,
)
from audit_core.init import PHASE_DIRS


@dataclass
class ValidationIssue:
    severity: str   # "error" | "warning"
    artefact: str   # e.g. "p2_threat_modeling/threat-model.json"
    path: str       # dotted field path, e.g. "topBugClasses[0].bugClass"
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def _untemplated_artefacts(templates: Path) -> dict[str, set[str]]:
    """Declared output artefacts, by phase, that ship no golden template.

    The artefact registry — not the template directory — is the authoritative
    list of what the pipeline writes. Import failure degrades to "none known"
    rather than breaking validation. (#2881, #2970)
    """
    try:
        from audit_core.mcp_server import _ARTIFACT_MAP
    except Exception:  # pragma: no cover - optional MCP dependency
        return {}
    out: dict[str, set[str]] = {}
    for name, value in _ARTIFACT_MAP.items():
        if isinstance(value, (tuple, list)):
            phase = value[0]
            # A third element is the REAL filename: the key is a `audit://`
            # alias that disambiguates two artefacts sharing a name across
            # phases (`p3-visualizations.json` -> `visualizations.json`).
            # Keying off the alias looked for a template and an output file
            # under a name nothing ever writes, so the artefact was reported
            # untemplated while its real template sat beside it. (#3313)
            filename = value[2] if len(value) > 2 else name
        else:
            phase, filename = value, name
        if not (templates / phase / filename).is_file():
            out.setdefault(phase, set()).add(filename)
    return out


def _templates_root() -> Path:
    return Path(str(resources.files("audit_core") / "json"))


def _load_json(path: Path) -> tuple[object, str]:
    """Return (data, "") on success or (None, error message)."""
    try:
        return json.loads(path.read_text(errors="replace")), ""
    except FileNotFoundError:
        return None, "not found"
    except json.JSONDecodeError as e:
        return None, f"invalid JSON: {e}"
    except OSError as e:  # pragma: no cover - unusual FS errors
        return None, f"unreadable: {e}"


def _category(value: object) -> str:
    """JSON type category (bool checked before int — bool subclasses int)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def _compatible(template_value: object, actual: object) -> bool:
    """True if *actual* keeps the template value's JSON category.

    ``null`` on *either* side is an unfilled placeholder and is always allowed: a
    ``null`` *actual* is a field left unset, and a ``null`` *template* default is
    a typeless placeholder the producer fills with the field's real value (many
    optional summary fields are ``X | None`` defaulting to ``null`` — e.g.
    ``mutationSummary``/``forkSummary`` objects, ``mutationScore`` a float). A
    template default of ``0`` permits any number; empty string permits any
    string; etc.
    """
    if actual is None or template_value is None:
        return True
    tcat = _category(template_value)
    acat = _category(actual)
    if tcat == acat:
        return True
    # A template scalar default is a weak hint; only object<->array<->scalar
    # confusions are worth flagging.
    scalar = {"string", "number", "bool"}
    return tcat in scalar and acat in scalar


def _check_template_shapes(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    """Validate each present artefact's top-level shape against its template.

    Returns (issues, present_count, expected_count).
    """
    issues: list[ValidationIssue] = []
    templates = _templates_root()
    present = 0
    expected = 0

    # Artefacts that are declared output but ship no golden template. Driving
    # the walk off the templates alone made them invisible: they were neither
    # validated nor counted, so a structurally broken one still produced a clean
    # "No schema or cross-phase issues found" report. They get the checks that
    # do not need a schema — parses as JSON, top level is an object — and, just
    # as importantly, they count toward `expected`. (#2881, #2970)
    untemplated = _untemplated_artefacts(templates)

    for phase in PHASE_DIRS:
        for name in sorted(untemplated.get(phase, ())):
            expected += 1
            rel = f"{phase}/{name}"
            out_path = output_dir / phase / name
            if not out_path.exists():
                continue
            present += 1
            data, err = _load_json(out_path)
            if err:
                issues.append(ValidationIssue("error", rel, "", err))
            elif not isinstance(data, dict):
                issues.append(ValidationIssue(
                    "error", rel, "",
                    f"top-level type is {_category(data)}, expected object",
                ))

        tdir = templates / phase
        if not tdir.is_dir():
            continue
        for tmpl in sorted(tdir.glob("*.json")):
            expected += 1
            rel = f"{phase}/{tmpl.name}"
            out_path = output_dir / phase / tmpl.name
            if not out_path.exists():
                continue  # a not-yet-run phase is normal; not an issue
            present += 1

            data, err = _load_json(out_path)
            if err:
                issues.append(ValidationIssue("error", rel, "", err))
                continue

            tmpl_data, _ = _load_json(tmpl)
            if _category(tmpl_data) != _category(data):
                issues.append(ValidationIssue(
                    "error", rel, "",
                    f"top-level type is {_category(data)}, "
                    f"expected {_category(tmpl_data)}",
                ))
                continue

            if isinstance(tmpl_data, dict) and isinstance(data, dict):
                for key, tval in tmpl_data.items():
                    if key not in data:
                        continue  # partial fill is allowed
                    if not _compatible(tval, data[key]):
                        issues.append(ValidationIssue(
                            "error", rel, key,
                            f"field is {_category(data[key])}, "
                            f"expected {_category(tval)}",
                        ))

    return issues, present, expected


def _check_invariants(output_dir: Path) -> list[ValidationIssue]:
    """Element-level and cross-phase invariants that shape checks can't infer
    from an (empty) template."""
    issues: list[ValidationIssue] = []

    templates = _templates_root()

    def art(phase: str, name: str) -> object:
        data, err = _load_json(output_dir / phase / name)
        if err:
            return None
        # An artefact still byte-identical to its golden template has not been
        # produced yet — the template's example rows document the shape, they
        # are not data. Element-level invariants would otherwise fire on every
        # freshly `init`ed tree, which is the "not-yet-run phase is normal" case
        # the shape walk already skips. (#2693)
        tmpl, terr = _load_json(templates / phase / name)
        if not terr and tmpl == data:
            return None
        return data

    # threat-model.topBugClasses[] must be objects with a "bugClass" key.
    tm = art("p2_threat_modeling", "threat-model.json")
    if isinstance(tm, dict):
        for i, bc in enumerate(tm.get("topBugClasses") or []):
            if not isinstance(bc, dict) or "bugClass" not in bc:
                issues.append(ValidationIssue(
                    "error", "p2_threat_modeling/threat-model.json",
                    f"topBugClasses[{i}]",
                    "expected an object with a 'bugClass' key",
                ))

    # scope.chains[].addresses is canonically a {name: address} object.
    scope = art("p0_scoping", "scope.json")
    if isinstance(scope, dict):
        for i, chain in enumerate(scope.get("chains") or []):
            if isinstance(chain, dict) and "addresses" in chain:
                if not isinstance(chain["addresses"], dict):
                    issues.append(ValidationIssue(
                        "warning", "p0_scoping/scope.json",
                        f"chains[{i}].addresses",
                        "expected a {name: address} object",
                    ))

    # fork-delta.forks[] must be objects with a "forkBase"; each changedHunk an
    # object with a "kind"; reviewOrder[] must be string locators.
    fd = art("p1_fingerprinting", "fork-delta.json")
    if isinstance(fd, dict):
        for i, fork in enumerate(fd.get("forks") or []):
            if not isinstance(fork, dict) or "forkBase" not in fork:
                issues.append(ValidationIssue(
                    "error", "p1_fingerprinting/fork-delta.json",
                    f"forks[{i}]",
                    "expected an object with a 'forkBase' key",
                ))
                continue
            for j, hunk in enumerate(fork.get("changedHunks") or []):
                if not isinstance(hunk, dict) or "kind" not in hunk:
                    issues.append(ValidationIssue(
                        "error", "p1_fingerprinting/fork-delta.json",
                        f"forks[{i}].changedHunks[{j}]",
                        "expected an object with a 'kind' key",
                    ))
        for i, loc in enumerate(fd.get("reviewOrder") or []):
            if not isinstance(loc, str):
                issues.append(ValidationIssue(
                    "error", "p1_fingerprinting/fork-delta.json",
                    f"reviewOrder[{i}]",
                    f"expected a string locator, got {_category(loc)}",
                ))

    # checklist.items[] must be objects with a valid "severity"; counts an object.
    cl = art("p2_threat_modeling", "checklist.json")
    if isinstance(cl, dict):
        for i, item in enumerate(cl.get("items") or []):
            if not isinstance(item, dict) or "severity" not in item:
                issues.append(ValidationIssue(
                    "error", "p2_threat_modeling/checklist.json",
                    f"items[{i}]",
                    "expected an object with a 'severity' key",
                ))
                continue
            sev = item.get("severity")
            if sev not in _VALID_SEVERITIES:
                issues.append(ValidationIssue(
                    "error", "p2_threat_modeling/checklist.json",
                    f"items[{i}].severity",
                    f"invalid severity {sev!r}",
                ))
            if item.get("sites") is not None and not isinstance(item["sites"], list):
                issues.append(ValidationIssue(
                    "warning", "p2_threat_modeling/checklist.json",
                    f"items[{i}].sites", "expected an array of sites",
                ))
        counts = cl.get("counts")
        if counts is not None and not isinstance(counts, dict):
            issues.append(ValidationIssue(
                "error", "p2_threat_modeling/checklist.json", "counts",
                "expected an object of severity -> count",
            ))

    # Phase 3 had no element-level rules at all: static-analysis.json and
    # triage.json got only the top-level JSON-category check, so an empty
    # `file`, `line: 0`, an arbitrary severity string, and a string in the
    # `float` `confidence` field all validated clean — and a finding with no
    # file is one an auditor cannot act on. (#2693)
    sa = art("p3_automated_triage", "static-analysis.json")
    if isinstance(sa, dict):
        for r, run in enumerate(sa.get("runs") or []):
            if not isinstance(run, dict):
                continue
            for i, f in enumerate(run.get("findings") or []):
                if not isinstance(f, dict):
                    continue
                where = f"runs[{r}].findings[{i}]"
                # A detector class genuinely has no file: slither's
                # `solc-version` says "solc-0.4.18 is outdated" about the
                # compilation unit and emits `elements: []`. The producer marks
                # those `projectLevel` (#3707); everything else with an empty
                # `file` is still a finding an auditor cannot locate, and still
                # an error. The marker is the ONLY exemption -- an unmarked
                # empty file is not quietly forgiven, because a parser that
                # dropped an anchor looks identical from here.
                project_level = bool(f.get("projectLevel"))
                if not str(f.get("file") or "").strip() and not project_level:
                    issues.append(ValidationIssue(
                        "error", "p3_automated_triage/static-analysis.json",
                        f"{where}.file",
                        "empty file: a finding with no location cannot be "
                        "reviewed",
                    ))
                # A row that declares itself project-level and then names a file
                # is contradicting itself, and one of the two is wrong. Errors,
                # so the marker cannot be used to launder a lost anchor.
                if project_level and str(f.get("file") or "").strip():
                    issues.append(ValidationIssue(
                        "error", "p3_automated_triage/static-analysis.json",
                        f"{where}.projectLevel",
                        "projectLevel is set on a finding that names a file "
                        f"({f.get('file')!r}): a finding is anchored or it is "
                        "not",
                    ))
                line = f.get("line")
                # Kept at >= 1 deliberately. Some detectors are legitimately
                # file-scoped (pragma, function-gas, code-hygiene) and 303 of
                # these fired on one run, but a line-anchored detector that lost
                # its line looks identical from here, and validate cannot tell
                # them apart. Weakening the rule would drop a real check to
                # silence noise; the noise is a *reporting* problem, and grouping
                # collapses these 303 to a single line. (#3282) The one case
                # that IS distinguishable is the project-level row, where the
                # tool itself said there is no source mapping: warning that it
                # is missing a line, having just accepted that it has no file,
                # would be the validator arguing with itself. (#3707)
                if not project_level and (
                    not isinstance(line, int) or isinstance(line, bool) or line < 1
                ):
                    issues.append(ValidationIssue(
                        "warning", "p3_automated_triage/static-analysis.json",
                        f"{where}.line", f"expected a line >= 1, got {line!r}",
                    ))
                sev = str(f.get("severity") or "").strip().lower()
                # The p3 analyzers normalise to their own documented vocabulary
                # (`_CANONICAL_SEVERITIES`: Critical/High/Medium/Low/
                # Informational). Checking them against the four-value detector
                # set rejected every `Informational` row — 431 errors on one run,
                # none of them about the audit — because the validator disagreed
                # with the producer, not because the data was wrong. (#3282)
                if sev and sev not in _ANALYZER_SEVERITIES:
                    issues.append(ValidationIssue(
                        "error", "p3_automated_triage/static-analysis.json",
                        f"{where}.severity", f"invalid severity {f['severity']!r}",
                    ))

    tri = art("p3_automated_triage", "triage.json")
    if isinstance(tri, dict):
        for key in ("confirmedLeads", "suspicious"):
            for i, item in enumerate(tri.get(key) or []):
                if not isinstance(item, dict):
                    continue
                conf = item.get("confidence")
                if conf is not None and (
                        isinstance(conf, bool) or not isinstance(conf, (int, float))):
                    issues.append(ValidationIssue(
                        "error", "p3_automated_triage/triage.json",
                        f"{key}[{i}].confidence",
                        f"expected a number, got {_category(conf)}",
                    ))
                if not str(item.get("file") or "").strip():
                    issues.append(ValidationIssue(
                        "error", "p3_automated_triage/triage.json",
                        f"{key}[{i}].file",
                        "empty file: a lead with no location cannot be reviewed",
                    ))

    # Phase 4 — the three hand-appended ledgers every later phase keys off had
    # no element-level rule at all, so a `findings` array holding strings, nulls
    # or a row with a numeric id and a made-up severity validated clean and the
    # corruption only surfaced when p6/p7/p8 crashed on it. The check existed
    # (`_check_findings_invariants`) but was wired only into the pack subtree
    # path, and `_check_template_shapes` compares these arrays at the JSON
    # *category* level only, so elements were never inspected. (#2470)
    issues += _check_findings_ledger(
        art("p4_manual_review", "findings.json"),
        "p4_manual_review/findings.json", "findings", locator="id",
        blank_severity="error",
        blank_message="empty id: p6/p7/p8 reference a finding by its id",
        check_line=True,
    )
    issues += _check_findings_ledger(
        art("p4_manual_review", "suspicious-sites.json"),
        "p4_manual_review/suspicious-sites.json", "sites", locator="file",
        # A site is allowed to be located by `function`/`reason` alone (that is
        # what `_content_skip_reason` accepts), so a blank `file` is a warning,
        # not an error — withhold the hard signal rather than guess.
        blank_severity="warning",
        blank_message="empty file: a site with no location cannot be tested",
    )
    issues += _check_findings_ledger(
        art("p4_manual_review", "exploit-candidates.json"),
        "p4_manual_review/exploit-candidates.json", "candidates",
        locator="findingId",
        # `promote_to_exploit_candidate` deliberately tolerates an empty
        # findingId (it just can't dedupe), so this stays a warning.
        blank_severity="warning",
        blank_message="empty findingId: the candidate cannot be traced back "
                      "to its finding",
    )
    # The graded ledger. `validate` never opened `p7_severity_triage/` at all,
    # so the artefact p8, the SARIF export, `doctor` and the p9 fix set all
    # consume was the only findings ledger with no element-level check. (#3447)
    issues += _check_findings_ledger(
        art("p7_severity_triage", "triaged-findings.json"),
        "p7_severity_triage/triaged-findings.json", "findings", locator="id",
        blank_severity="error",
        blank_message="empty id: p8, the SARIF export and p9 all reference a "
                      "triaged finding by its id",
        check_final_severity=True,
    )

    # validated-findings.findings[].poc must be an object (PoCInfo), not a str.
    vf = art("p6_exploit_development", "validated-findings.json")
    if isinstance(vf, dict):
        passing = _passing_poc_runs(art("p6_exploit_development",
                                        "exploit-validation.json"))
        for i, finding in enumerate(vf.get("findings") or []):
            if not isinstance(finding, dict):
                continue
            poc = finding.get("poc")
            if poc is not None and not isinstance(poc, dict):
                issues.append(ValidationIssue(
                    "error", "p6_exploit_development/validated-findings.json",
                    f"findings[{i}].poc",
                    f"expected an object, got {_category(poc)}",
                ))
            # "proven" means a PoC ran green. 6C used to write it from a
            # `prove-worthy` heuristic verdict alone, and every consumer that
            # reads `status` took that for a demonstration. (#3913)
            if str(finding.get("status") or "").strip().lower() == "proven":
                verified = isinstance(poc, dict) and poc.get("verified") is True
                fid = str(finding.get("id") or "").strip()
                if not verified and fid not in passing:
                    issues.append(ValidationIssue(
                        "error", "p6_exploit_development/validated-findings.json",
                        f"findings[{i}].status",
                        f"{fid or 'finding'} is 'proven' with no passing PoC run "
                        f"(poc.verified is not true and exploit-validation.json "
                        f"has no passing pocRuns entry for it)",
                    ))

    return issues


def _passing_poc_runs(exploit_validation: object) -> frozenset[str]:
    """Candidate ids with a ``passing`` row in ``exploit-validation.pocRuns``."""
    if not isinstance(exploit_validation, dict):
        return frozenset()
    return frozenset(
        str(r.get("candidateId") or "").strip()
        for r in exploit_validation.get("pocRuns") or []
        if isinstance(r, dict) and str(r.get("status") or "") == "passing"
    )


def _group_issues(issues: list[dict]) -> dict[tuple[str, str], list[dict]]:
    """Bucket issues by (artefact, message kind), preserving order.

    The kind is the message with its element-specific tail stripped, so
    ``expected a line >= 0, got 0`` and ``… got -1`` collapse together while a
    genuinely different problem in the same artefact stays separate.
    """
    out: dict[tuple[str, str], list[dict]] = {}
    for issue in issues:
        kind = str(issue.get("message", "")).split(",")[0].strip()
        out.setdefault((issue.get("artefact", ""), kind), []).append(issue)
    return out


_VALID_SEVERITIES = {"high", "medium", "low", "info"}

# What the p3 static analyzers actually emit. They normalise every wrapped tool
# to `standard_static_analyzers._CANONICAL_SEVERITIES` — Critical / High /
# Medium / Low / Informational — which is a *different* vocabulary from the
# four-value detector set above. Validating one against the other made the
# producer's own canonical output invalid. `info` stays accepted because the
# ecosystem packs emit the short form. (#3282)
_ANALYZER_SEVERITIES = _VALID_SEVERITIES | {"critical", "informational"}

# The ladder the Phase-4 ledger actually speaks. `_VALID_SEVERITIES` is the
# four-value *detector* vocabulary the packs and the p3 analyzers normalise to;
# a manual finding is graded on the p7/p8 reporting ladder, and the
# finding-proposal schema hint offers "Critical | High | Medium | Low | Info".
# Validating p4 against the narrow set would turn every ordinary Critical into a
# validator error, and a false alarm costs an auditor as much as a miss. (#2470)
_REPORT_SEVERITIES = _VALID_SEVERITIES | {"critical", "informational"}

# A label that is legitimate but is not a TIER. The enum above was the only
# place in the codebase that had not been told these exist, so a clean Code4rena
# run failed its own validator 192 times — 180 of them on labels audit-core's
# own producers wrote (`severity_triage` maps sub-Medium to `qa` there by
# construction) and 11 on the `undetermined` the p5 orphan-violation path emits.
# A gate that fails 192 times on a clean run trains its users to stop reading
# it. Sourced from the one declaration, so this cannot drift from the write-side
# gate again. (#3610, #1188)
_LADDER_OR_OFF_LADDER = _REPORT_SEVERITIES | OFF_LADDER_LABELS


def _check_findings_ledger(
    data: object,
    rel: str,
    key: str,
    *,
    locator: str,
    blank_severity: str,
    blank_message: str,
    check_line: bool = False,
    check_final_severity: bool = False,
) -> list[ValidationIssue]:
    """Element-level invariants for one hand-appended findings ledger array.

    The 4C recorders load-and-append *raw* rows and hand-editing these files is
    the norm, so a corrupt element survives every later ``add_*`` and travels on
    into p6/p7/p8. Shared by findings / suspicious-sites / exploit-candidates so
    the three ledgers stay checked identically. An absent or ``null`` array is
    the legitimate "nothing recorded yet" case, not a violation. (#2470)

    Also applied to ``p7_severity_triage/triaged-findings.json``, which was the
    one findings ledger in the pipeline with no element-level check at all --
    `validate` never opened `p7_severity_triage/`. That is where the severity
    ladder is DECIDED, and six consumers read it: p8 report prep, the SARIF
    export, `doctor`'s two joins, the p9 fix set. A `severity: "undetermined"`
    that errors in a p4 row travelled one phase and became invisible.
    ``check_final_severity`` adds the p7-only rule the p4 form cannot have.
    (#3447)
    """
    issues: list[ValidationIssue] = []
    if not isinstance(data, dict):
        return issues

    for i, row in enumerate(data.get(key) or []):
        where = f"{key}[{i}]"
        if not isinstance(row, dict):
            issues.append(ValidationIssue(
                "error", rel, where,
                f"expected an object, got {_category(row)}",
            ))
            continue

        value = row.get(locator)
        if value is not None and not isinstance(value, str):
            issues.append(ValidationIssue(
                "error", rel, f"{where}.{locator}",
                f"expected a string, got {_category(value)}",
            ))
        elif not str(value or "").strip():
            issues.append(ValidationIssue(
                blank_severity, rel, f"{where}.{locator}", blank_message,
            ))

        # An unset severity is the recorder's default — the auditor simply has
        # not graded it yet — so only a *filled* one is held to the ladder.
        raw_sev = str(row.get("severity") or "").strip()
        sev = canonical_severity(raw_sev)
        if sev and sev not in _LADDER_OR_OFF_LADDER:
            issues.append(ValidationIssue(
                "error", rel, f"{where}.severity",
                f"invalid severity {row['severity']!r}",
            ))
        # A label that needed folding is ACCEPTED and reported. The check
        # lowercased before comparing, so mixed case was invisible by
        # construction, and `_REPORT_SEVERITIES` listed `info` and
        # `informational` as two separate valid members — so the validator
        # certified a nine-spelling file rather than catching it, and p7's
        # ladder then rejected one of the two spellings outright. (#3450)
        elif sev and raw_sev != sev:
            issues.append(ValidationIssue(
                "warning", rel, f"{where}.severity",
                f"severity {raw_sev!r} recorded; the canonical spelling of this "
                f"tier is {sev!r}. Two spellings of one tier become two rows "
                f"downstream, and `info` is off the phase-7 ladder entirely",
            ))

        # p7 only: `finalSeverity` is what every downstream consumer resolves
        # to, so an off-ladder value there is as bad as an off-ladder
        # `severity` -- and worse, it is the value that wins. (#3447)
        if check_final_severity:
            raw_final = str(row.get("finalSeverity") or "").strip()
            final = canonical_severity(raw_final)
            if final and final not in _LADDER_OR_OFF_LADDER:
                issues.append(ValidationIssue(
                    "error", rel, f"{where}.finalSeverity",
                    f"invalid finalSeverity {row['finalSeverity']!r}",
                ))
            elif final and sev and final != sev:
                issues.append(ValidationIssue(
                    "warning", rel, f"{where}.finalSeverity",
                    f"finalSeverity {raw_final!r} contradicts severity "
                    f"{raw_sev!r}. Consumers that read `severity` directly get "
                    f"the pre-calibration grade; re-run "
                    f"severity-decisions-apply so the record carries one answer",
                ))

        line = row.get("line")
        if check_line and line is not None and (
                isinstance(line, bool) or not isinstance(line, (int, float))):
            issues.append(ValidationIssue(
                "error", rel, f"{where}.line",
                f"expected a number, got {_category(line)}",
            ))

    return issues


def _check_pack(
    output_dir: Path, dir_name: str, artefacts: tuple[str, ...], troot: Path,
) -> tuple[list[ValidationIssue], int, int]:
    """Validate a seamed pack subtree (``solana/``, ``move/``, ...), if present.

    Returns (issues, present, expected). When the pack subdirectory is absent
    the pack was not run, so nothing is expected and the totals are untouched.
    Shared by every seamed pack so the shape and finding invariants stay
    identical across ecosystems.
    """
    pdir = output_dir / dir_name
    if not pdir.is_dir():
        return [], 0, 0

    issues: list[ValidationIssue] = []
    present = 0
    expected = 0

    for name in artefacts:
        expected += 1
        rel = f"{dir_name}/{name}"
        out_path = pdir / name
        if not out_path.exists():
            continue
        present += 1

        data, err = _load_json(out_path)
        if err:
            issues.append(ValidationIssue("error", rel, "", err))
            continue
        tmpl_data, _ = _load_json(troot / name)
        if _category(tmpl_data) != _category(data):
            issues.append(ValidationIssue(
                "error", rel, "",
                f"top-level type is {_category(data)}, "
                f"expected {_category(tmpl_data)}",
            ))
            continue
        if isinstance(tmpl_data, dict) and isinstance(data, dict):
            for key, tval in tmpl_data.items():
                if key in data and not _compatible(tval, data[key]):
                    issues.append(ValidationIssue(
                        "error", rel, key,
                        f"field is {_category(data[key])}, "
                        f"expected {_category(tval)}",
                    ))

    issues += _check_findings_invariants(pdir / "findings.json", f"{dir_name}/findings.json")
    return issues, present, expected


def _check_findings_invariants(findings_path: Path, rel: str) -> list[ValidationIssue]:
    """Element-level invariants for a pack ``findings.json`` (shared shape)."""
    issues: list[ValidationIssue] = []
    findings, err = _load_json(findings_path)
    if err or not isinstance(findings, dict):
        return issues

    entries = findings.get("findings")
    if entries is not None and isinstance(entries, list):
        for i, f in enumerate(entries):
            if not isinstance(f, dict):
                issues.append(ValidationIssue(
                    "error", rel, f"findings[{i}]", "expected a finding object"))
                continue
            for req in ("detector", "category", "severity"):
                if req not in f:
                    issues.append(ValidationIssue(
                        "error", rel, f"findings[{i}].{req}", "missing required field"))
            sev = f.get("severity")
            if sev is not None and sev not in _VALID_SEVERITIES:
                issues.append(ValidationIssue(
                    "error", rel, f"findings[{i}].severity",
                    f"invalid severity {sev!r} (expected one of "
                    f"{sorted(_VALID_SEVERITIES)})"))

    counts = findings.get("counts")
    if counts is not None and not isinstance(counts, dict):
        issues.append(ValidationIssue(
            "error", rel, "counts", "expected an object of severity -> count"))

    return issues


def _check_packs(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    """Validate every pack subtree in the run, through the pack seam (AUDIT-209).

    A subtree whose pack is not installed is a *warning*: its artefacts are
    there and nothing on this host can check them, which is not the same as
    having checked them.
    """
    from audit_core.pack_api import KNOWN_PACKS, installed_packs, pack_module

    issues: list[ValidationIssue] = []
    present = expected = 0
    packs = installed_packs()
    for name in KNOWN_PACKS:
        desc = packs.get(name)
        if desc is None:
            if (output_dir / name).is_dir():
                issues.append(ValidationIssue(
                    "warning", f"{name}/", "",
                    f"written by the '{name}' pack, which is not installed here, "
                    f"so these artefacts were NOT validated. Install audit-packs"))
            continue
        artefacts = pack_module(name, "artefacts")
        found, p, e = _check_pack(
            output_dir, desc.out_dir, artefacts.ARTEFACTS, artefacts.templates_root())
        issues += found
        present += p
        expected += e
    return issues, present, expected


def _check_validated_admission(output_dir: Path) -> list[ValidationIssue]:
    """Nothing sits in ``validated-findings.json`` without its proof (AUDIT-INV-01).

    The producers already partition on the same predicate. This is the backstop
    for a file edited by hand, or written by a version that did not.
    """
    from audit_core.validation_gate import admission_error

    rel = "p6_exploit_development/validated-findings.json"
    data, err = _load_json(output_dir / rel)
    rows = data.get("findings") if not err and isinstance(data, dict) else None
    out: list[ValidationIssue] = []
    for i, row in enumerate(rows if isinstance(rows, list) else []):
        # The blank template row `init` writes names no finding.
        if not isinstance(row, dict) or not (row.get("id") or row.get("title")):
            continue
        reason = admission_error(row)
        if reason:
            out.append(ValidationIssue(
                "error", rel, f"findings[{i}]",
                f"{row.get('id') or '(no id)'} is not validated: {reason}"))
    return out


def _check_pending_shards(output_dir: Path) -> list[ValidationIssue]:
    """A lane whose records were never merged is a review that looks cleaner than
    it was. (AUDIT-207)"""
    from audit_core.phases.p4_manual_review.finding_shards import pending_records

    pending = pending_records(output_dir / "p4_manual_review")
    return [ValidationIssue(
        "error", "p4_manual_review/lane-shards", "",
        f"{pending} record(s) are in lane shards and in no artifact. Run "
        f"`audit-core merge-lane-shards`",
    )] if pending else []


#: Statuses that mean "this producer reached no conclusion about the target".
_NO_CLAIM_STATUS = frozenset({"not-applicable", "skipped"})


def _declined_to_conclude(data: dict) -> bool:
    """Whether *data* is an artifact that asserts nothing at all. (#3658)

    Both halves are required. The status alone is not enough — a producer can
    report `skipped` and still carry findings from a partial pass — so every
    integer it counts must also be zero, and every list it holds empty. That
    keeps the backstop's teeth: a stamped artifact with content in it is still
    an error.
    """
    if str(data.get("status") or "") not in _NO_CLAIM_STATUS:
        return False
    for key, value in data.items():
        if key in ("status", "skippedReason", "notes", "incomplete"):
            continue
        if isinstance(value, bool):
            continue
        if isinstance(value, int) and value:
            return False
        if isinstance(value, (list, dict)) and value:
            return False
    return True


def _check_incompleteness_stamps(output_dir: Path) -> list[ValidationIssue]:
    """Every surviving ``incomplete`` stamp is an error.

    The degrade half of the phase-precondition gate lets a map-building producer
    run on a partial upstream phase rather than blocking the pipeline — but it
    records that it did, and any consumer that reads the stamped artifact
    inherits the stamp. This is the backstop that makes the arrangement honest:
    a degraded run can be *finished*, but it can never be *reported as clean*.

    Without it the degrade mode would be the silent failure it replaced. (#3301)
    """
    from audit_core.phase_inputs import INCOMPLETE_KEY, PHASE_DIRS

    issues: list[ValidationIssue] = []
    for phase in PHASE_DIRS:
        d = output_dir / phase
        if not d.is_dir():
            continue
        for path in sorted(d.glob("*.json")):
            data, err = _load_json(path)
            if err or not isinstance(data, dict):
                continue
            stamp = data.get(INCOMPLETE_KEY)
            if not stamp:
                continue
            missing = list(stamp.get("missingUpstream") or []) if isinstance(stamp, dict) else []
            inherited = list(stamp.get("inheritedFrom") or []) if isinstance(stamp, dict) else []
            gaps = ", ".join(missing + inherited) or "unspecified upstream"
            # A producer that DECLINED to build anything, and said so, has no
            # absence to be unknown about — there is no claim. The rule above
            # is right for a producer that built a map on partial input; it was
            # applied to a correct `not-applicable` too, so `bridge_contracts`
            # concluding "no cross-chain surface here" was reported as a defect.
            # An operator who sees `validate` flag a correct N/A learns to
            # discount `validate`, which costs more than the check earns.
            #
            # A stamped artifact that DOES assert content stays an error. (#3658)
            if _declined_to_conclude(data):
                issues.append(ValidationIssue(
                    severity="info",
                    artefact=f"{phase}/{path.name}",
                    path=INCOMPLETE_KEY,
                    message=(
                        f"produced on an incomplete upstream phase ({gaps}) and "
                        f"concluded {str(data.get('status'))!r} with nothing "
                        f"counted, so there is no claim whose absences could be "
                        f"unknown"
                    ),
                ))
                continue
            issues.append(ValidationIssue(
                severity="error",
                artefact=f"{phase}/{path.name}",
                path=INCOMPLETE_KEY,
                message=(
                    f"produced on an incomplete upstream phase ({gaps}). Its "
                    f"absences are UNKNOWN, not clean. Re-run the producing "
                    f"phase(s) and regenerate, or state the gap explicitly in "
                    f"the report"
                ),
            ))
    return issues


def _check_tool_defects(output_dir: Path) -> list[ValidationIssue]:
    """A framework fixed mid-run must have been re-run, or the fix is cosmetic.

    `tool-defects.json` records an audit-core defect found and repaired while
    the audit was running. That is a good outcome and it leaves the run with a
    provenance problem: the artifacts came from two versions of the framework.
    The checks are in :func:`audit_core.tool_defects.validation_issues` —
    a fix that was never re-run, a re-run that is still wrong, a re-run done
    through an MCP server that was still holding the pre-fix modules, an
    invalidated artifact nobody regenerated, and a non-defect verdict that
    changed source anyway.

    That last one is the guard that matters most. "The tool was right and I
    edited it until it agreed with me" is the failure mode a self-repairing
    pipeline invites, and it is an error here.
    """
    from audit_core.tool_defects import validation_issues

    return [
        ValidationIssue(
            severity=sev,
            artefact="tool-defects.json",
            path=msg.split(":", 1)[0],
            message=msg.split(": ", 1)[-1],
        )
        for sev, msg in validation_issues(output_dir)
    ]


def _llm_reasoning_ids(obj, path: str = ""):
    """Every ``(field path, decision id)`` an ``llmReasoning`` string names."""
    from audit_core.jev_questions import LLM_REASONING_RE

    if isinstance(obj, dict):
        for k, v in obj.items():
            here = f"{path}.{k}" if path else str(k)
            if k == "llmReasoning" and isinstance(v, str):
                for m in LLM_REASONING_RE.finditer(v):
                    yield here, m.group(1)
            else:
                yield from _llm_reasoning_ids(v, here)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _llm_reasoning_ids(v, f"{path}[{i}]")


def _check_jev_decisions(output_dir: Path) -> list[ValidationIssue]:
    """Every field that claims a typed-model origin must have one on record. (#3874)

    A consumer that writes a typed-model answer writes its decision id under a
    ``jev`` key beside the value, and :mod:`audit_core.jev` writes the record
    to ``jev-decisions.json`` before the consumer sees the answer. An id with no
    record is a model-origin claim nothing backs, which makes the field
    indistinguishable from a heuristic one: an **error**. A record nothing
    consumed, or a key that was set while the model was never asked, is a
    **warning**: either can be intended.
    """
    import json as _json
    import os

    from audit_core.jev import (
        API_KEY_ENV,
        CACHE_DIR,
        DECISIONS_FILE,
        decision_ids_in,
        load_decisions,
    )

    issues: list[ValidationIssue] = []
    root = Path(output_dir)
    data = load_decisions(root)
    records = [r for r in data.get("decisions") or [] if isinstance(r, dict)]
    known = {str(r.get("id")) for r in records}
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root).as_posix()
        if rel == DECISIONS_FILE or rel.startswith(f"{CACHE_DIR}/"):
            continue
        try:
            obj = _json.loads(path.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        for field_path, did in decision_ids_in(obj):
            if did not in known:
                issues.append(ValidationIssue(
                    severity="error", artefact=rel, path=field_path,
                    message=(f"carries Jev decision id {did}, which has no record in "
                             f"{DECISIONS_FILE}. The field claims a model origin that "
                             f"nothing on record backs"),
                ))
        # The p3 triage rows also state their true-positive decision in prose,
        # in `llmReasoning` (row 3.19). A model-origin claim there is held to
        # the same rule as one under a `jev` key. (#3850)
        for field_path, did in _llm_reasoning_ids(obj):
            if did not in known:
                issues.append(ValidationIssue(
                    severity="error", artefact=rel, path=field_path,
                    message=(f"llmReasoning names Jev decision {did}, which has no "
                             f"record in {DECISIONS_FILE}"),
                ))
    for r in records:
        if not r.get("consumer"):
            issues.append(ValidationIssue(
                severity="warning", artefact=DECISIONS_FILE, path=str(r.get("id")),
                message="records a Jev answer that no artifact field consumed",
            ))
    if os.environ.get(API_KEY_ENV) and not records:
        issues.append(ValidationIssue(
            severity="warning", artefact=DECISIONS_FILE, path="",
            message=(f"{API_KEY_ENV} is set but this run recorded no Jev answers. "
                     f"The model was available and not used"),
        ))
    return issues


#: Fields that are measured or proved, so no typed-model answer may be their
#: consumer: a decision record naming one is a model answer written over
#: evidence. ``linkage.verified`` and the transition counts are set only by an
#: executed chain transition (#3696); a pocRun status and ``poc.verified`` only
#: by a PoC run (#3531). (#3860, openwiki/integrations/jev.md §2.5)
_JEV_FORBIDDEN_CONSUMER_RE = re.compile(
    r"(?:\blinkage\.(?:verified|refuted|assumed|unconstrained|transitions)\b"
    r"|\bpoc\.verified\b|\bpocRuns\[[^\]]*\]\.status\b|\bmeasuredDeltas\b)")


def _check_jev_p6(output_dir: Path) -> list[ValidationIssue]:
    """The two Phase 6 typed-model rules ``_check_jev_decisions`` cannot see. (#3718)

    * A red-team check carries its answer as ``answer`` / ``decisionId``
      fields, not under a ``jev`` key (the issue gives the check its own answer
      field). An answer with no decision id, or with an id nothing records, is
      a model-origin claim nothing backs: an **error**. A checklist with no
      answers at all (the model off) is fine. (#3824)
    * No decision record may name a measured field as its consumer. (#3860)
    """
    import json as _json

    from audit_core.jev import DECISIONS_FILE, load_decisions

    issues: list[ValidationIssue] = []
    root = Path(output_dir)
    records = [r for r in load_decisions(root).get("decisions") or []
               if isinstance(r, dict)]
    known = {str(r.get("id")) for r in records}
    for r in records:
        target = str(r.get("consumer") or "")
        if _JEV_FORBIDDEN_CONSUMER_RE.search(target):
            issues.append(ValidationIssue(
                severity="error", artefact=DECISIONS_FILE, path=str(r.get("id")),
                message=(f"names {target} as its consumer. That field is measured "
                         f"or proved (an executed transition, a PoC run), and a "
                         f"typed-model answer is a ranking signal that must never "
                         f"write it"),
            ))
    rel = "p6_exploit_development/exploit-validation.json"
    try:
        ev = _json.loads((root / rel).read_text(errors="replace"))
    except (OSError, ValueError):
        return issues
    for ci, cl in enumerate((ev or {}).get("redTeamChecklists") or []
                            if isinstance(ev, dict) else []):
        if not isinstance(cl, dict):
            continue
        for ki, check in enumerate(cl.get("checks") or []):
            if not isinstance(check, dict) or not check.get("answer"):
                continue
            did = str(check.get("decisionId") or "")
            if not did or did not in known:
                issues.append(ValidationIssue(
                    severity="error", artefact=rel,
                    path=f"redTeamChecklists[{ci}].checks[{ki}]",
                    message=(
                        "carries a red-team answer with no decision id"
                        if not did else
                        f"carries red-team decision id {did}, which has no "
                        f"record in {DECISIONS_FILE}")
                    + ". The answer claims a model origin that nothing on "
                      "record backs",
                ))
    return issues


def _check_phase_fanout(output_dir: Path) -> list[ValidationIssue]:
    """A phase that ran but recorded no specialist participation. (#3697)

    A **warning**, never an error, and deliberately so. Every lead may
    legitimately do a specialist's work itself, and a run driven without
    subagents at all is a supported (if narrower) way to use the pipeline. What
    is not supported is doing it silently: the p5 lead of one real run dispatched
    two of its four specialists, absorbed the other two, closed the phase clean,
    and its own assessment afterwards was that four high-value invariants had
    been budget casualties rather than technical walls.

    The check reports what nobody recorded. It says nothing about a phase whose
    lanes are all accounted for, whichever way they were accounted.
    """
    from audit_core.phase_closure import closure

    issues: list[ValidationIssue] = []
    try:
        reports = closure(output_dir)
    except OSError:
        return issues
    for rep in reports:
        fan = rep.specialists or {}
        unaccounted = [
            n for n in fan.get("unaccounted", ())
            if n not in fan.get("conditionalUnaccounted", ())
        ]
        if not rep.started or not unaccounted:
            continue
        issues.append(ValidationIssue(
            severity="warning",
            artefact="phase-ledger.json",
            path=f"specialists.{rep.phase}",
            message=(
                f"{rep.phase} ran with {len(unaccounted)} of "
                f"{fan.get('expected', 0)} specialist lane(s) unaccounted: "
                + ", ".join(unaccounted)
                + ". Record each with record_specialist (dispatched / lead / "
                "not_applicable). A lane the lead covered itself is a "
                "legitimate call; an unrecorded one is an unmeasured narrowing "
                f"of {rep.phase}"
            ),
        ))
    return issues


def _check_scaffold_poc_paths(output_dir: Path) -> list[ValidationIssue]:
    """A traceability row must not name an unimplemented scaffold as its PoC.

    #3532 established the rule — an unimplemented PoC scaffold is never
    presented as a proof — and enforced it in 8A's ``_poc_to_text``. 8C's
    ``build_traceability`` read ``poc["file"]`` directly, so every path the
    finding body correctly suppressed came back in the traceability table: on
    one run 57 of 57 rows named an ``Exploit_CAND_*.t.sol.scaffold``, and
    ``Exploit_CAND`` appeared 57 times in ``report.md`` while the bodies carried
    no PoC at all. ``validate()`` passed clean over it, because nothing compared
    the traceability PoC column against the scaffold flag.

    That is the prior-audit failure mode this ship-gate exists to catch: a
    report that names a PoC per finding when the PoC does not exist. An error,
    not a warning — it is a false claim of evidence in the deliverable. (#3614)
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        is_scaffold_poc,
    )

    path = output_dir / "p8_reporting" / "report.json"
    if not path.is_file():
        return []
    data, err = _load_json(path)
    if err or not isinstance(data, dict):
        return []
    issues: list[ValidationIssue] = []
    for idx, row in enumerate(data.get("traceability") or []):
        if not isinstance(row, dict):
            continue
        for key in ("pocFile", "pocCommand"):
            value = str(row.get(key) or "")
            if not value or not is_scaffold_poc(value):
                continue
            issues.append(ValidationIssue(
                severity="error",
                artefact="p8_reporting/report.json",
                path=f"traceability[{idx}].{key}",
                message=(
                    f"{row.get('findingId') or '(unnamed)'} names an "
                    f"unimplemented PoC scaffold ({value}) as its proof. A "
                    f"scaffold is a reservation, not evidence. Complete the "
                    f"PoC, or leave the row's pocStatus stating there is none"
                ),
            ))
    return issues


def _check_claim_contradictions(output_dir: Path) -> list[ValidationIssue]:
    """A safety claim and a passing PoC at the same locus cannot both stand.

    Execution evidence outranks prose — the principle Phase 6 exists to enforce,
    and the one place it was not applied. A refutation asserting a path is
    unreachable, filed beside a finding whose PoC reaches it, is an error rather
    than a warning: a wrong refutation deletes a real bug and supplies a reason
    not to look again. The pair is reported, never resolved: which record is
    wrong is not decidable from the artefacts. (#3535)
    """
    from audit_core.claim_polarity import contradictions

    records: list[dict] = []
    # Where each record came from, so a hit can name the artifact an operator
    # should open. Every hit used to be filed against a hardcoded
    # `p7_severity_triage/triaged-findings.json`, so on a run that has not
    # reached p7 the warning pointed at a file that does not exist, about a
    # record that lives in p4. The check itself was right and the attribution
    # made it unactionable: the first thing an operator does is open the named
    # artifact. (#3665)
    source_of: dict[str, str] = {}
    for rel in (
        "p7_severity_triage/triaged-findings.json",
        "p6_exploit_development/validated-findings.json",
        "p4_manual_review/findings.json",
    ):
        data, err = _load_json(output_dir / rel)
        if err or not isinstance(data, dict):
            continue
        rows = [f for f in data.get("findings") or [] if isinstance(f, dict)]
        for row in rows:
            ident = str(row.get("id") or row.get("findingId") or "").strip()
            # First writer wins: the loop runs latest-phase first, and the
            # latest artifact holding a record is the one to open.
            if ident and ident not in source_of:
                source_of[ident] = rel
        records += rows

    verdicts: list[dict] = []
    for rel in (
        "p6_exploit_development/refutations.json",
        "p4_manual_review/refutations.json",
    ):
        data, err = _load_json(output_dir / rel)
        if err or not isinstance(data, dict):
            continue
        verdicts += [
            v for v in data.get("verdicts") or [] if isinstance(v, dict)
        ]

    # The p1 skeleton lists every signature the target declares, which turns
    # the prose function-name extractor from a hand-maintained denylist of
    # English words into an allowlist of real functions. Absent, the extractor
    # falls back to the denylist. (#3675)
    skeleton_path = output_dir / "p1_fingerprinting" / "skeleton.md"
    try:
        skeleton = skeleton_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        skeleton = ""

    # `warning`, not `error`. #3535's own framing is "reports the pair, decides
    # nothing", which is a warning's job — errors are for things that block. It
    # shipped as an error and fired 38 times out of 50 on a clean run, so the
    # one true positive sat 39 lines down a list of noise. The precision fixes
    # in `claim_polarity` (#3618) remove those 38; the severity now matches what
    # the check actually knows. (#3618, #3535)
    return [
        ValidationIssue(
            severity="warning",
            artefact=source_of.get(
                str(hit["claimId"]), "p4_manual_review/findings.json"),
            path=f"contradiction[{hit['claimId']}]",
            message=(
                f"{hit['claimId']} asserts safety at {hit['locus']} "
                f"(\"{hit['claim']}\"), and "
                f"{', '.join(hit['contradictedBy'])} carries a passing PoC at "
                f"the same locus. A demonstration outranks an argument: re-open "
                f"the safety claim, or state why the PoC does not reach the path "
                f"it names"
            ),
        )
        for hit in contradictions(records, verdicts, skeleton=skeleton)
    ]


def _reattribute_unresolvable(
    issues: list[ValidationIssue], output_dir: Path
) -> list[ValidationIssue]:
    """An issue's ``artefact`` is what the operator opens. Do not lie. (#3675)

    #3665 filed every contradiction against a hardcoded
    `p7_severity_triage/triaged-findings.json`, so on a run that never reached
    p7 the check was right and the attribution made it unactionable. That is a
    class, not one bug: any check that names an artefact it did not itself read
    can name one this run has not written.

    The issue is KEPT — dropping it would trade an unactionable true positive
    for a silent one, and the check's conclusion is not what was wrong. The
    unresolvable path moves into the message, where it reads as the diagnostic
    it is, and `artefact` goes empty to mean "the run, not a file".
    """
    out: list[ValidationIssue] = []
    for issue in issues:
        rel = str(issue.artefact or "")
        if not rel or (output_dir / rel).exists():
            out.append(issue)
            continue
        out.append(ValidationIssue(
            severity=issue.severity,
            artefact="",
            path=issue.path,
            message=(
                f"{issue.message} [attribution unresolved: this was filed "
                f"against {rel}, which this run has not produced]"
            ),
        ))
    return out


def validate_audit_output(output_dir: Path) -> dict:
    """Validate an audit-output directory.

    Returns a dict with ``issues`` (list), ``errorCount``, ``warningCount``,
    ``artefactsPresent`` and ``artefactsExpected``.
    """
    shape_issues, present, expected = _check_template_shapes(output_dir)
    issues = (
        shape_issues
        + _check_invariants(output_dir)
        + _check_incompleteness_stamps(output_dir)
        + _check_scaffold_poc_paths(output_dir)
        + _check_phase_fanout(output_dir)
        + _check_tool_defects(output_dir)
        + _check_jev_decisions(output_dir)
        + _check_jev_p6(output_dir)
        + _check_claim_contradictions(output_dir)
        + _check_validated_admission(output_dir)
        + _check_pending_shards(output_dir)
    )
    pack_issues, p_present, p_expected = _check_packs(output_dir)
    issues += pack_issues
    present += p_present
    expected += p_expected
    issues = _reattribute_unresolvable(issues, output_dir)
    errors = sum(1 for i in issues if i.severity == "error")
    warnings = sum(1 for i in issues if i.severity == "warning")
    return {
        "issues": [i.to_dict() for i in issues],
        "errorCount": errors,
        "warningCount": warnings,
        "artefactsPresent": present,
        "artefactsExpected": expected,
    }


def format_report(result: dict) -> str:
    """Human-readable report for the CLI."""
    lines = [
        f"Artefacts present: {result['artefactsPresent']}/"
        f"{result['artefactsExpected']}",
    ]
    if not result["artefactsPresent"]:
        # `validate` defaults to ./audit-output relative to the cwd, so pointing
        # it at the wrong directory reported "0/108" followed by a clean bill of
        # health. Nothing examined is not nothing wrong. (#3282)
        lines.append(
            "No artefacts found, so nothing was validated. Check the output "
            "directory (it defaults to ./audit-output relative to the current "
            "directory, not to the target repo)."
        )
        return "\n".join(lines)
    issues = result["issues"]
    if not issues:
        lines.append("No schema or cross-phase issues found. ✓")
        return "\n".join(lines)

    for sev in ("error", "warning"):
        group = [i for i in issues if i["severity"] == sev]
        if not group:
            continue
        lines.append(f"\n{sev.upper()}S ({len(group)}):")
        # One producer defect repeats once per element, so a single bad field
        # buried everything else: 464 lines on one run, from ten `runs[]`
        # indices, all the same three problems. Collapse identical
        # (artefact, kind) pairs to one line with a count and an example, so a
        # genuine one-off cross-phase failure is visible among them. (#3282)
        for (artefact, kind), members in _group_issues(group).items():
            first = members[0]
            loc = f"{artefact}:{first['path']}" if first["path"] else artefact
            if len(members) == 1:
                lines.append(f"  {loc}: {first['message']}")
            else:
                lines.append(
                    f"  {artefact}: {kind} [x{len(members)}]"
                    f"  e.g. {first['path']}: {first['message']}"
                )

    lines.append(
        f"\n{result['errorCount']} error(s), {result['warningCount']} warning(s)."
    )
    return "\n".join(lines)
