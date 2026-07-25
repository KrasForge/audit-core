"""Validate audit-output artefacts for schema drift and cross-phase drift.

The shipped ``json/<phase>/*.json`` templates are the canonical shape of each
artefact, so we validate a run's output against them: every present artefact
must be valid JSON whose top-level fields keep the template's JSON *category*
(object / array / string / number / bool). On top of that we run a curated set
of element-level and cross-phase invariants — the exact shapes whose violation
crashed phases in the past (e.g. ``topBugClasses`` entries must be objects with
a ``bugClass`` key; a finding's ``poc`` must be an object).

The goal is that a data-shape mismatch surfaces here, loudly and early, instead
of crashing three phases downstream.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from importlib import resources
from pathlib import Path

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
    for filename, value in _ARTIFACT_MAP.items():
        phase = value[0] if isinstance(value, (tuple, list)) else value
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
                if not str(f.get("file") or "").strip():
                    issues.append(ValidationIssue(
                        "error", "p3_automated_triage/static-analysis.json",
                        f"{where}.file",
                        "empty file — a finding with no location cannot be "
                        "reviewed",
                    ))
                line = f.get("line")
                if not isinstance(line, int) or isinstance(line, bool) or line < 1:
                    issues.append(ValidationIssue(
                        "warning", "p3_automated_triage/static-analysis.json",
                        f"{where}.line", f"expected a line >= 1, got {line!r}",
                    ))
                sev = str(f.get("severity") or "").strip().lower()
                if sev and sev not in _VALID_SEVERITIES:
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
                        "empty file — a lead with no location cannot be reviewed",
                    ))

    # validated-findings.findings[].poc must be an object (PoCInfo), not a str.
    vf = art("p6_exploit_development", "validated-findings.json")
    if isinstance(vf, dict):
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

    return issues


_VALID_SEVERITIES = {"high", "medium", "low", "info"}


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


def _check_solana(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.solana.artefacts import ARTEFACTS, SOLANA_DIR, templates_root

    return _check_pack(output_dir, SOLANA_DIR, ARTEFACTS, templates_root())


def _check_move(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.move_lang.artefacts import ARTEFACTS, MOVE_DIR, templates_root

    return _check_pack(output_dir, MOVE_DIR, ARTEFACTS, templates_root())


def _check_cairo(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.cairo.artefacts import ARTEFACTS, CAIRO_DIR, templates_root

    return _check_pack(output_dir, CAIRO_DIR, ARTEFACTS, templates_root())


def _check_ink(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.ink.artefacts import ARTEFACTS, INK_DIR, templates_root

    return _check_pack(output_dir, INK_DIR, ARTEFACTS, templates_root())


def _check_cosmwasm(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.cosmwasm.artefacts import ARTEFACTS, COSMWASM_DIR, templates_root

    return _check_pack(output_dir, COSMWASM_DIR, ARTEFACTS, templates_root())


def _check_soroban(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.soroban.artefacts import ARTEFACTS, SOROBAN_DIR, templates_root

    return _check_pack(output_dir, SOROBAN_DIR, ARTEFACTS, templates_root())


def _check_cardano(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.cardano.artefacts import ARTEFACTS, CARDANO_DIR, templates_root

    return _check_pack(output_dir, CARDANO_DIR, ARTEFACTS, templates_root())


def _check_rust_wasm(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.rust_wasm.artefacts import ARTEFACTS, RUST_WASM_DIR, templates_root

    return _check_pack(output_dir, RUST_WASM_DIR, ARTEFACTS, templates_root())


def _check_stylus(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.stylus.artefacts import ARTEFACTS, STYLUS_DIR, templates_root

    return _check_pack(output_dir, STYLUS_DIR, ARTEFACTS, templates_root())


def _check_sway(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.sway.artefacts import ARTEFACTS, SWAY_DIR, templates_root

    return _check_pack(output_dir, SWAY_DIR, ARTEFACTS, templates_root())


def _check_ton(output_dir: Path) -> tuple[list[ValidationIssue], int, int]:
    from audit_core.ton.artefacts import ARTEFACTS, TON_DIR, templates_root

    return _check_pack(output_dir, TON_DIR, ARTEFACTS, templates_root())


def validate_audit_output(output_dir: Path) -> dict:
    """Validate an audit-output directory.

    Returns a dict with ``issues`` (list), ``errorCount``, ``warningCount``,
    ``artefactsPresent`` and ``artefactsExpected``.
    """
    shape_issues, present, expected = _check_template_shapes(output_dir)
    issues = shape_issues + _check_invariants(output_dir)
    for pack_check in (
        _check_solana, _check_move, _check_cairo, _check_ink, _check_cosmwasm,
        _check_soroban, _check_cardano, _check_rust_wasm, _check_stylus,
        _check_sway, _check_ton,
    ):
        pack_issues, p_present, p_expected = pack_check(output_dir)
        issues += pack_issues
        present += p_present
        expected += p_expected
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
    issues = result["issues"]
    if not issues:
        lines.append("No schema or cross-phase issues found. ✓")
        return "\n".join(lines)

    for sev in ("error", "warning"):
        group = [i for i in issues if i["severity"] == sev]
        if not group:
            continue
        lines.append(f"\n{sev.upper()}S ({len(group)}):")
        for i in group:
            loc = f"{i['artefact']}:{i['path']}" if i["path"] else i["artefact"]
            lines.append(f"  {loc} — {i['message']}")

    lines.append(
        f"\n{result['errorCount']} error(s), {result['warningCount']} warning(s)."
    )
    return "\n".join(lines)
