"""audit-core command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from datetime import UTC
from pathlib import Path
from typing import Any

from audit_core.artifact_io import write_text
from audit_core.artifact_redaction import learn_target
from audit_core.config import CONFIG_NAME, load_config
from audit_core.config import output_dir as _config_output_dir
from audit_core.output_location import (
    _SIBLING_SUFFIX,
    DEFAULT_OUTPUT_DIR,
    default_output_dir,
)
from audit_core.phase_closure import SPECIALIST_STATES as _SPECIALIST_STATES
from audit_core.phase_inputs import INCOMPLETE_KEY, load_phase_artifacts
from audit_core.prerequisites import (
    MissingPrerequisiteArtifactError,
    require_apply_input,
)
from audit_core.render import render as _render_md
from audit_core.tool_defects import RERUN_STATES as _TOOL_DEFECT_RERUNS
from audit_core.tool_defects import VERDICTS as _TOOL_DEFECT_VERDICTS

#: What the help text calls the default location. (#3509)
_SIBLING_HELP = _SIBLING_SUFFIX


#: Said when an explicit artefact path cannot be read. The flag names an
#: artefact FILE; the misreading that produced #3779 was that `--scope` takes a
#: source path to restrict a pass to, so the hint answers that directly rather
#: than only reporting the miss.
_SCOPE_PATH_HINT = (
    "This flag names a scope.json artefact, not a source path to filter on. "
    "To restrict a pass to part of the tree, write a scope.json whose "
    "`inScope` lists those paths and pass that file."
)


def _explicit_load_failure(p: Path, label: str, why: str) -> str:
    hint = f"\n{_SCOPE_PATH_HINT}" if label.startswith("scope") else ""
    return f"error: cannot read the {label} given on the command line: {p} ({why}){hint}"


def _load_json(
    explicit: Path | None,
    primary: Path | None,
    fallback: Path | None,
    label: str,
    *,
    require_explicit: bool = True,
) -> dict:
    """Try explicit path, then primary, then fallback. Return {} on miss.

    The return is annotated ``dict`` but the loader used to hand back whatever
    the file decoded to, and the p5 orchestrators call ``.get()`` on it —
    ``scope.get``, ``(fingerprint or {}).get`` (which only guards *falsy*),
    ``invariant_derivation.get``. A hand-written bare-list ``scope.json``
    (``["src/Vault.sol"]`` — a plausible shorthand) or a JSON string from a
    wrapper tool therefore aborted ``mutation-test``, ``gas-dos-test``,
    ``fork-test`` and others with ``AttributeError: 'list' object has no
    attribute 'get'`` — a hard crash instead of the phase's documented graceful
    degradation. A non-mapping payload now warns and degrades to ``{}``. (#2294)

    An **explicit** path that cannot be read is an error, not a miss. It used to
    fall through to *primary*, so a path the operator named on the command line
    was silently replaced by the phase's default artefact and the run continued
    against a scope nobody asked for. On the reported run,
    ``mutation-test --scope harness/vault/src`` (relative, so it did not exist
    from the invocation directory: no warning at all) and
    ``--scope <abs>/harness/vault/src`` (a directory: one ``warning:`` line on
    stderr, then the same substitution) both produced byte-comparable plans over
    the DEFAULT scope — which reads exactly like a registered flag that does
    nothing. `_cmd_targets` had already reached this conclusion for its own
    multi-scope list in #3040 and enforced it at the call site; the shared
    loader is where it belongs, because every other subcommand's ``--scope`` /
    ``--fingerprint`` / ``--triage`` path had the same hole. *require_explicit*
    is the one opt-out, for a caller that surveys several paths and reports the
    unreadable ones itself. (#3779)

    A non-mapping explicit file is left to degrade to ``{}`` as #2294 specified:
    that path already refuses to substitute a different file, so the operator
    gets the empty result they can see rather than another file's contents.
    """
    for p in (explicit, primary, fallback):
        if p is None:
            continue
        strict = p is explicit and require_explicit
        if not p.exists():
            if strict:
                sys.exit(_explicit_load_failure(p, label, "no such file"))
            continue
        try:
            data = json.loads(p.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            if strict:
                sys.exit(_explicit_load_failure(p, label, str(exc)))
            print(f"warning: failed to read {label}: {exc}", file=sys.stderr)
            continue
        if isinstance(data, dict):
            return data
        print(
            f"warning: {label} is a {type(data).__name__}, not an object, "
            f"ignoring it",
            file=sys.stderr,
        )
        return {}
    return {}


def _engagement_date(scope: dict) -> str:
    """The engagement's start date from scope.json, or ``""``. (#3503)

    Prefers the start over the end: the code under audit is the code as it stood
    when the engagement opened.
    """
    meta = (scope or {}).get("engagement")
    if not isinstance(meta, dict):
        return ""
    for key in ("startDate", "endDate"):
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


#: Families `invariants-consolidated.json` and p2 `invariants.json` keep their
#: entries under. The consolidated artefact uses a flat `invariants` list; p2
#: uses one list per family.
_INVARIANT_BUCKETS = (
    "invariants", "accounting", "authorization", "lifecycle", "economic",
)


def _expression_count(data: dict) -> tuple[int, int]:
    """``(entries, entries carrying a non-empty expression)`` in *data*."""
    total = expressed = 0
    for bucket in _INVARIANT_BUCKETS:
        for entry in data.get(bucket) or []:
            if not isinstance(entry, dict):
                continue
            total += 1
            if str(entry.get("expression") or "").strip():
                expressed += 1
    return total, expressed


def _load_formal_invariants(
    explicit: Path | None, output_dir: Path, tool: str,
) -> dict:
    """The invariant set a formal tool should verify.

    Prefers p5 ``invariants-consolidated.json`` over p2 ``invariants.json``.
    Every formal command read the p2 artefact directly, and p2 has no tool that
    can *write* an ``expression`` — so certora_prep, scribble_arm, formal_verify
    and halmos_check each loaded a set where the field is empty by construction,
    submitted nothing to a solver, and reported success. Meanwhile
    ``consolidate_invariants`` had already merged p2 + p4-untested + p5-derived +
    p6-violated into an artefact carrying real expressions (28 of 84 on the run
    that exposed this), and only ``invariant_suite`` was reading it.

    ``invariants_from_artefacts`` already accepts the consolidated artefact's
    flat ``invariants`` list alongside p2's family buckets, so no parsing changes.

    Falls back to p2 when consolidation has not run, and says which it used and
    how many entries carry an expression — a formal lane fed 0 expressions
    decides nothing, and that has to be visible before the solver reports a
    clean sheet. (#3348)
    """
    consolidated = output_dir / "p5_dynamic_analysis" / "invariants-consolidated.json"
    p2 = output_dir / "p2_threat_modeling" / "invariants.json"
    data = _load_json(explicit, consolidated, p2, "invariants")
    if not data:
        return data

    source = explicit or (consolidated if consolidated.exists() else p2)
    total, expressed = _expression_count(data)
    if expressed:
        print(
            f"[{tool}] {expressed}/{total} invariant(s) carry a machine-checkable "
            f"expression, from {source.name}",
            file=sys.stderr,
        )
    else:
        print(
            f"warning: [{tool}] {source.name} holds {total} invariant(s) and NONE "
            f"carries an expression, so nothing can be submitted to a solver. "
            f"Run `audit-core consolidate-invariants <repo>` first, or author "
            f"`expression` on the entries. A clean result here would mean "
            f"'nothing was checked', not 'nothing is wrong'.",
            file=sys.stderr,
        )
    return data


def _load_fix_set(
    explicit: Path | None, p4_dir: Path, p7_dir: Path,
    p8_dir: Path | None = None,
) -> dict:
    """The Phase-9 fix set: the delivered report, else p4, else p7.

    `_load_json` returns the first path that *exists*, which is the wrong test
    here: `apply_finding_proposals([])` writes a real `findings.json` holding no
    findings, and an empty fix set is not the same thing as an absent one. The
    MCP tools already fell back on emptiness, so the same `audit-output/` gave a
    different remediation verdict depending on the entrypoint. Both now defer to
    the one rule in `p9_remediation.fix_set`; an explicit `--findings` still
    wins outright, since naming a file is naming the fix set. (#2437)
    """
    # 9A resolves its fix set with `resolve_fix_set`, which PREFERS the
    # delivered report -- so `remediation.json.fixes[].findingId` holds report
    # display ids (`C-02`, `H-08`). This loader never looked at report.json, so
    # 9C keyed its finding metadata by `CAND-001`..., the two key spaces had
    # zero overlap, and every residual risk came out with `severity: ""`. That
    # is the field #1229's "an open critical/high blocks sign-off" gate reads,
    # so a run leaving four Criticals entirely unfixed signed itself off. The
    # two phases resolve the same set now, by construction. (#3459)
    #
    # The COMPOSITION moved into `p9_remediation.fix_set.phase9_fix_set`,
    # because #3459 fixed it here and left the MCP 9C path on the pre-fix
    # loader -- the same defect, on the entrypoint an agent-driven audit uses.
    # One implementation, two callers. (#3682)
    from audit_core.phases.p9_remediation.fix_set import phase9_fix_set

    if explicit is not None and explicit.exists():
        return _load_json(explicit, None, None, "findings.json")
    p7_triaged = _load_json(
        None, p7_dir / "triaged-findings.json", None, "triaged-findings.json",
    )
    return phase9_fix_set(
        _load_json(None, p4_dir / "findings.json", None, "findings.json"),
        p7_triaged,
        None if p8_dir is None
        else _load_json(None, p8_dir / "report.json", None, "report.json"),
    )


def _overhead_fraction(raw: str) -> float:
    """A non-review overhead fraction in [0, 1).

    `type=float` accepted unbounded negatives. `run_effort_estimate` clamps and
    records a lever, so behaviour was already safe, but rejecting it here
    surfaces the operator error at the boundary rather than burying it in the
    artefact. (#3037)
    """
    try:
        value = float(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{raw!r} is not a number") from None
    if not 0.0 <= value < 1.0:
        raise argparse.ArgumentTypeError(
            f"overhead must be in [0, 1); got {value}")
    return value


def _parse_json_arg(raw: str | None, label: str) -> object | None:
    """Parse an inline-JSON CLI argument; warn and return None on bad JSON."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"warning: failed to parse --{label} JSON: {exc}", file=sys.stderr)
        return None


def _json_list_arg(raw: str | None, label: str) -> list | None:
    """Parse an inline-JSON CLI argument that must be a list.

    A scalar or malformed value degrades to "not supplied" (the phase keeps its
    default) rather than being iterated character-by-character. (#2844)
    """
    parsed = _parse_json_arg(raw, label)
    if parsed is None:
        return None
    if not isinstance(parsed, list):
        print(f"warning: --{label} must be a JSON list; ignoring", file=sys.stderr)
        return None
    return parsed


def _merged_sa_runs(existing: dict, incoming: dict) -> list[dict]:
    """*existing*'s static-analysis runs with *result*'s folded in BY TOOL. (#3693)

    Three p3 commands — `mythril-analysis`, `bytecode-evm-analysis` and
    `custom-pattern-matching` — folded with a bare list concatenation, so a
    re-run APPENDED a second row for a tool that already had one instead of
    replacing it. `merge_runs` has keyed rows by tool since #3480 and these three
    were never converted; its own docstring describes them ("an artefact written
    before this helper existed can carry several rows for one tool ... the
    append-only fold stacked them").

    Nothing downstream reconciles two rows for one tool, so the stale one is
    permanent and it is the one that lies: on the reported run a mythril re-run
    that completed cleanly (rc 0, 10 of 11 targets) landed BESIDE the previous
    run's 600s timeout, `recompute_degraded_tools` kept reporting mythril as
    degraded off the dead row, `coverageUnknownTools` counted a failure that no
    longer existed, and the phase ledger read a partial-coverage verdict off it.
    A tool's findings are double-counted the same way.

    `merge_runs` also collapses duplicates already on disk, so the first re-run
    through this helper repairs an artefact a previous one corrupted.
    """
    from audit_core.phases.p3_automated_triage._sa_merge import merge_runs

    return merge_runs(existing.get("runs"), incoming.get("runs"))


def _emit(
    path: Path, data: dict, *, markdown: bool = False, quiet: bool = False,
) -> None:
    """Write JSON artifact to *path* and optionally a Markdown sibling.

    *quiet* writes the file without echoing it to stdout, for a command
    that prints its own summary instead. Dumping a whole merged report to
    stdout is a large useless payload to an agent and a screenful of noise
    in a terminal. (#3540)
    """
    # `degradedTools` is derived at the write rather than by any one producer:
    # ~70 of them fold into static-analysis.json and only one ever wrote the
    # summary, over its own runs, before the rest merged theirs in. (#3480)
    if path.name == "static-analysis.json" and isinstance(data, dict):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            drop_out_of_scope_findings,
            recompute_degraded_tools,
            scope_beside,
        )

        # Scope first, then the summary. (#3478, #3479, #3480)
        # The engagement's scope.json is read beside the artefact so an explicit
        # `inScope` entry outranks the directory-name guess. (#3514)
        data = recompute_degraded_tools(
            drop_out_of_scope_findings(dict(data), scope_beside(path)))
    # A diagnostic run's output must never be mistaken for engagement output.
    # Stamped at the write, which is the one place every producer passes
    # through, so skipping the phase gate is not free. (#3505)
    from audit_core.phase_closure import note_artifact_decision, stamp_diagnostic
    from audit_core.phases.p3_automated_triage._sa_merge import scope_beside
    from audit_core.scope_guard import stamp_scope_violations

    data = stamp_diagnostic(data)
    # Whether the producer decided anything, read at the one place every CLI
    # artifact passes through — the recorder never sees a return value, so this
    # is the only way the CLI ledger can carry the same fact as the MCP one.
    # (#3697)
    note_artifact_decision(path.name, data)
    # No artifact may point at a path the engagement excluded. Checked here
    # because three separate modules made that mistake independently. (#3521)
    data = stamp_scope_violations(data, scope_beside(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, json.dumps(data, indent=2))
    if not quiet:
        print(json.dumps(data, indent=2))
    if markdown:
        md = _render_md(path.name, data)
        if md:
            write_text(path.with_suffix(".md"), md + "\n")


def _today_iso() -> str:
    """Today's date, ISO. The disclosure gate's default evaluation date. (#3458)"""
    from datetime import date

    return date.today().isoformat()


def _read_json_or_none(path: Path) -> dict | None:
    """Load an existing JSON artifact, or ``None`` when absent/unreadable.

    The Phase-3.1 scan folders pass the result straight to
    ``fold_into_static_analysis`` as the ``existing`` baseline, where ``None``
    means "no prior static-analysis.json to merge into". A missing file or
    malformed JSON degrades to ``None`` rather than raising.
    """
    if path.is_file():
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return None
    return None


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    """Add standardised flags shared across Phase 2 threat-modelling commands."""
    parser.add_argument(
        "--input", type=Path, default=None, dest="input_file",
        help="Path to a JSON file supplying all inputs (overrides individual args)",
    )
    parser.add_argument(
        "--format", choices=["json", "both"], default="both", dest="output_format",
        help="Output format: json-only or both json+markdown (default: both)",
    )
    parser.add_argument(
        "--framework", default=None,
        help="Protocol framework hint (e.g. foundry, hardhat)",
    )
    parser.add_argument(
        "--strict", action="store_true", default=False,
        help="Exit with error code on validation errors",
    )
    parser.add_argument(
        "--skip-markdown", action="store_true", default=False, dest="skip_markdown",
        help="Skip Markdown generation (equivalent to --format json)",
    )


def _want_markdown(args: argparse.Namespace) -> bool:
    """Compute whether to write a Markdown sibling from common flags."""
    if getattr(args, "skip_markdown", False):
        return False
    return getattr(args, "output_format", "both") == "both"


def _check_strict(args: argparse.Namespace, errors: list[str]) -> None:
    """If --strict and there are validation errors, print and exit."""
    if getattr(args, "strict", False) and errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


def _load_input_file(args: argparse.Namespace) -> dict | None:
    """If --input was given, load and return the JSON dict; else None."""
    path: Path | None = getattr(args, "input_file", None)
    if path is None:
        return None
    if not path.exists():
        print(f"error: input file not found: {path}", file=sys.stderr)
        sys.exit(1)
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        print(f"error: cannot read input file: {exc}", file=sys.stderr)
        sys.exit(1)


def _load_required_json(path: Path, label: str) -> object:
    """Load a **required** input file, exiting on a miss.

    Optional upstream artefacts go through ``_load_json``, which returns ``{}``
    both for a path that does not exist and for any payload that is not an
    object. Routing a *required*, list-shaped input through it made a mistyped
    path and a correctly formed list file decode to the same thing — "nothing to
    do" — so the command printed a zeroed result and exited 0 while the whole
    batch was silently dropped. A required input that cannot be read is an
    operator error, and a list is a legitimate payload here. (#2369)
    """
    if not path.exists():
        sys.exit(f"error: {label} file not found: {path}")
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        sys.exit(f"error: cannot read {label}: {exc}")


def _gate_phase(key: str, output_dir: Path, args: argparse.Namespace) -> None:
    """Enforce *key*'s declared preconditions before the phase does any work.

    ``_load_required_json`` guards one path; this guards a whole *phase
    boundary*. A ``GATE_REFUSE`` phase turns findings into the numbers or prose a
    human acts on, so running it against an upstream phase that never finished
    produces an authoritative-looking wrong answer. Exits 2 with the list of
    gaps and the command that produces each. (#3301)

    ``--allow-incomplete-upstream`` downgrades the refusal to a warning for the
    deliberate partial run; it does not suppress the degrade stamp, so the result
    still cannot be reported as clean.
    """
    from audit_core.phase_inputs import UnmetPreconditions, check_preconditions

    report = check_preconditions(
        key, output_dir, reader=lambda p: _load_json(None, p, None, p.name),
    )
    if report.ok():
        return
    if getattr(args, "allow_incomplete_upstream", False):
        print(report.message(), file=sys.stderr)
        print(
            "warning: --allow-incomplete-upstream given; continuing on an "
            "incomplete upstream phase",
            file=sys.stderr,
        )
        return
    try:
        from audit_core.phase_inputs import enforce_preconditions

        enforce_preconditions(report)
    except UnmetPreconditions as exc:
        sys.exit(f"{exc}\n\n(override: --allow-incomplete-upstream)")


def _gate_output_dir(args: argparse.Namespace) -> Path | None:
    """The audit-output root this invocation will write under, or ``None``.

    Mirrors what every phase handler computes for itself. ``None`` for the
    commands that take no repo (``init``, ``config``) — there is no run to
    sequence, so the phase gate has nothing to say about them.
    """
    out = getattr(args, "output_dir", None)
    if out:
        return Path(out).resolve()
    repo = getattr(args, "repo", None)
    if repo is None:
        return None
    try:
        return default_output_dir(Path(repo).resolve())
    except OSError:
        return None


def _gate_phase_order(args: argparse.Namespace) -> Path | None:
    """Refuse a phase-N command while an earlier phase is still open.

    The coarse sequencing gate (see :mod:`audit_core.phase_closure`), applied
    once at dispatch so it covers every subcommand rather than the eleven that
    happen to declare their inputs. Returns the output root so the caller can
    record the run afterwards.
    """
    from audit_core.phase_closure import check_phase_order

    output_dir = _gate_output_dir(args)
    if output_dir is None:
        return None
    if getattr(args, "allow_open_phases", False):
        return output_dir
    report = check_phase_order(_canonical_command(args), output_dir)
    if report is not None:
        sys.exit(report.message(cli=True))
    return output_dir


def _canonical_command(args: argparse.Namespace) -> str:
    """The canonical subcommand name, whatever spelling the operator typed.

    ``args.command`` is the alias as typed; ``_canonical`` is stamped on every
    subparser by :func:`_stamp_canonical_names`. Both the order gate and the
    recorder read it, so an alias no longer resolves to an unledgered run.
    (#3649)
    """
    canonical = getattr(args, "_canonical", "")
    if isinstance(canonical, str) and canonical:
        return canonical
    return str(getattr(args, "command", "") or "")


def _record_phase_run(
    args: argparse.Namespace, output_dir: Path | None, seconds: float | None = None,
) -> None:
    """Record the completed command in the phase ledger.

    Called only after the handler returns normally: a command that exits
    non-zero records nothing, so a failure can never close a phase.
    """
    from audit_core.phase_closure import (
        canonical_tool,
        record_run,
        status_after_run,
        undecided_reason,
    )
    from audit_core.phase_inputs import PHASE_INPUTS, check_preconditions

    if output_dir is None:
        return
    key = canonical_tool(_canonical_command(args))
    if key is None:
        return
    # A producer that ran on an unmet upstream is recorded as such: it counts as
    # accounted for — the phase moves on — but the ledger says degraded, and its
    # artifact carries the stamp `validate` refuses to call clean.
    #
    # An analyzer whose *own* runs failed is stricter: it does not account for
    # the tool at all, so the phase stays open until it is re-run or waived.
    status = status_after_run(key, output_dir)
    # What the artefacts this command wrote said about whether it decided
    # anything. The MCP recorder reads the same fact off the tool's return; both
    # now reach the ledger, so a run is not graded differently for having been
    # driven from the CLI. (#3697)
    undecided = undecided_reason()
    if status == "ran" and undecided:
        # Same mapping the MCP recorder has always applied to a return carrying
        # `skippedReason`. The CLI recorded a plain `ran`, so the identical
        # no-op closed its phase as a clean run on one entrypoint and as a
        # skip on the other.
        status = "skipped"
    spec = next((s for s in PHASE_INPUTS.values() if s.mcp_tool == key), None)
    if status == "ran" and spec is not None and not check_preconditions(
        spec.key, output_dir, reader=lambda p: _load_json(None, p, None, p.name),
    ).ok():
        status = "degraded"
    try:
        record_run(output_dir, key, via="cli", status=status,
                   undecided=undecided, seconds=seconds)
    except OSError:
        pass


#: Kept literal so building the parser imports nothing; a test pins it to MODES.
_ENGAGEMENT_MODES = ("formal", "bounty", "pr-diff")


def _cmd_engagement_mode(args: argparse.Namespace) -> None:
    from audit_core.phase_closure import engagement_mode, set_engagement_mode

    output_dir = _gate_output_dir(args)
    if output_dir is None:
        sys.exit("error: cannot resolve the audit output directory")
    if not args.mode:
        print(json.dumps(engagement_mode(output_dir), indent=2))
        return
    try:
        result = set_engagement_mode(
            output_dir, args.mode, base=args.base, head=args.head, via="cli")
    except ValueError as exc:
        sys.exit(f"error: {exc}")
    print(json.dumps(result, indent=2))


def _cmd_phase_status(args: argparse.Namespace) -> None:
    from audit_core.phase_closure import closure, engagement_mode, gate_enabled

    output_dir = _gate_output_dir(args)
    if output_dir is None:
        sys.exit("error: cannot resolve the audit output directory")
    reports = [r.to_dict() for r in closure(output_dir)]
    if args.phase:
        reports = [r for r in reports if r["phase"] == args.phase]
        if not reports:
            sys.exit(f"error: unknown phase: {args.phase}")
    print(json.dumps({
        "gateEnabled": gate_enabled(),
        "mode": engagement_mode(output_dir)["name"],
        "ledger": str(output_dir / "phase-ledger.json"),
        "phases": reports,
    }, indent=2))


def _cmd_record_specialist(args: argparse.Namespace) -> None:
    from audit_core.phase_closure import record_specialist

    output_dir = _gate_output_dir(args)
    if output_dir is None:
        sys.exit("error: cannot resolve the audit output directory")
    try:
        result = record_specialist(
            output_dir, args.phase, args.specialist,
            status=args.status, note=args.note, via="cli")
    except ValueError as exc:
        sys.exit(f"error: {exc}")
    print(json.dumps(result, indent=2))


def _cmd_phase_waive(args: argparse.Namespace) -> None:
    from audit_core.phase_closure import record_waiver

    output_dir = _gate_output_dir(args)
    if output_dir is None:
        sys.exit("error: cannot resolve the audit output directory")
    tools = tuple(
        t.strip() for raw in args.tool for t in str(raw).split(",") if t.strip()
    )
    if not tools:
        sys.exit("error: --tool needs at least one tool name")
    try:
        result = record_waiver(
            output_dir, args.phase, tools, args.reason, via="cli",
            kind=getattr(args, "kind", "not_applicable"),
        )
    except ValueError as exc:
        sys.exit(f"error: {exc}")
    print(json.dumps(result, indent=2))


def _cmd_record_tool_defect(args: argparse.Namespace) -> None:
    from audit_core.phase_closure import _now
    from audit_core.tool_defects import (
        ToolDefect,
        framework_rev,
        record_defect,
        rerun_command,
        update_rerun,
        validation_issues,
    )

    output_dir = _gate_output_dir(args)
    if output_dir is None:
        sys.exit("error: cannot resolve the audit output directory")

    def _split(values: list[str]) -> list[str]:
        return [x.strip() for raw in values
                for x in str(raw).split(",") if x.strip()]

    # `--update-index` closes out an EXISTING row's re-run instead of appending.
    # Without it the only way to say "the re-run has now happened" was to record
    # the same defect again, which double-counts the fix. Only the re-run fields
    # move; the evidence is immutable. (#3696)
    if args.update_index is not None:
        try:
            row = update_rerun(
                output_dir, args.update_index,
                rerun=args.rerun, rerun_via=args.rerun_via or "",
                evidence=args.rerun_evidence or "",
            )
        except (IndexError, ValueError) as exc:
            sys.exit(f"error: {exc}")
        print(json.dumps({
            "updated": row,
            "index": args.update_index,
            "issues": [{"severity": s, "message": m}
                       for s, m in validation_issues(output_dir)],
        }, indent=2))
        return

    missing = [f"--{n}" for n in ("tool", "symptom", "diagnosis")
               if not str(getattr(args, n, "") or "").strip()]
    if missing:
        sys.exit(f"error: {', '.join(missing)} are required when recording a new "
                 f"defect (omit them only with --update-index)")

    changed = _split(args.file_changed)
    defect = ToolDefect(
        tool=args.tool,
        phase=args.phase or "",
        symptom=args.symptom,
        diagnosis=args.diagnosis,
        verdict=args.verdict,
        filesChanged=changed,
        regressionTest=args.regression_test or "",
        rerun=args.rerun,
        rerunVia=args.rerun_via or "",
        artifactsInvalidated=_split(args.invalidated),
        revBefore=args.rev_before or framework_rev(),
        revAfter=framework_rev(),
        # The CLI is a fresh interpreter, so THIS process is never stale. A
        # long-lived MCP server elsewhere may well be, and only the caller
        # knows whether one is attached.
        serverRestartRequired=bool(changed) and args.mcp_server_running,
        reportedBy=args.reported_by or "cli",
        at=_now(),
    )
    record_defect(output_dir, defect)
    print(json.dumps({
        "recorded": defect.to_dict(),
        "rerunCommand": " ".join(
            rerun_command(args.tool, str(args.repo), str(output_dir))),
        "issues": [{"severity": s, "message": m}
                   for s, m in validation_issues(output_dir)],
    }, indent=2))


def _stamped(
    key: str,
    output_dir: Path,
    data: dict,
    *,
    overrides: dict[str, Path | None] | None = None,
) -> dict:
    """*data* plus the ``incomplete`` stamp when *key*'s required inputs are unmet.

    The CLI half of the degrade gate. ``_gate_phase`` stops a ``GATE_REFUSE``
    phase outright; a ``GATE_DEGRADE`` phase runs and records that it ran short,
    which is only true if the producer actually writes the stamp — it did not,
    so ``validate`` was checking for a key nothing ever wrote. Wrap the dict at
    the ``_emit`` call site, not around the inputs, so a producer that loads its
    upstream ad hoc is covered without rewiring how it reads. (#3301)
    """
    from audit_core.phase_inputs import degrade_stamp

    return {
        **data,
        **degrade_stamp(
            key, output_dir,
            reader=lambda p: _load_json(None, p, None, p.name),
            overrides=overrides,
        ),
    }


def _cmd_init(args: argparse.Namespace) -> None:
    from audit_core.init import init_output

    out = init_output(args.output, force=args.force)
    print(out)


def _cmd_config(args: argparse.Namespace) -> None:
    cfg = load_config(Path.cwd(), getattr(args, "config_path", None))
    print(json.dumps(cfg, indent=2))


def _cmd_validate(args: argparse.Namespace) -> None:
    from audit_core.validate import format_report, validate_audit_output

    out = args.output.resolve()
    if not out.is_dir():
        sys.exit(f"error: {out} is not a directory (run 'audit-core init' first?)")
    result = validate_audit_output(out)
    print(format_report(result))
    if result["errorCount"]:
        sys.exit(1)


def _cmd_doctor(args: argparse.Namespace) -> None:
    from audit_core.doctor import format_report, run_doctor

    run = (getattr(args, "run_flag", None) or args.run).resolve()
    if not run.is_dir():
        sys.exit(f"error: {run} is not a directory (run 'audit-core init' first?)")
    result = run_doctor(run)
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
    else:
        print(format_report(result))
    if result["redCount"]:
        sys.exit(1)


def _cmd_tools(args: argparse.Namespace) -> None:
    from audit_core.tools_report import format_report, report_dict, target_facts

    # Deep by default: this is the pre-flight an auditor reads to decide how
    # much of a phase will run, and a tool that answers `which` and then dies
    # on startup is the one answer that must not read as ✓.
    deep = not getattr(args, "fast", False)
    # With a repo, the report also answers the *target's* half of the
    # reconciliation: six bytecode tools apply only to a source-less target, and
    # an auditor was hand-answering them as N/A on every contest run. Without a
    # repo the conditional tools report "undetermined" rather than guessing.
    # (#3393)
    repo = getattr(args, "repo", None)
    facts = None
    if repo is not None:
        repo = repo.resolve()
        out = getattr(args, "output_dir", None)
        out = out.resolve() if out else default_output_dir(repo)
        facts = target_facts(
            repo, _read_json_or_none(out / "p0_scoping" / "scope.json"),
        )
    if getattr(args, "json", False):
        print(json.dumps(report_dict(deep=deep, target=facts), indent=2))
    else:
        print(format_report(deep=deep, target=facts))


def _cmd_sarif(args: argparse.Namespace) -> None:
    from audit_core.sarif import build_sarif, sarif_baseline_diff, write_sarif

    out = args.output.resolve()
    if not out.is_dir():
        sys.exit(f"error: {out} is not a directory (run 'audit-core init' first?)")

    baseline: dict | None = None
    baseline_path = getattr(args, "baseline", None)
    if baseline_path is not None:
        bp = baseline_path.resolve()
        if not bp.is_file():
            sys.exit(f"error: baseline {bp} is not a file")
        try:
            baseline = json.loads(bp.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            sys.exit(f"error: failed to read baseline {bp}: {exc}")

    if baseline is not None:
        # Summarise new-vs-baseline before writing the filtered document, so a
        # re-audit only surfaces NEW findings while still reporting fixed ones.
        diff = sarif_baseline_diff(build_sarif(out), baseline)
        print(
            f"baseline diff: {len(diff.new)} new, {len(diff.fixed)} fixed, "
            f"{len(diff.unchanged)} unchanged",
            file=sys.stderr,
        )

    path = write_sarif(out, baseline=baseline)
    print(path)


def _cmd_review_diff(args: argparse.Namespace) -> None:
    from audit_core.review_diff import inline_comments, review_diff, write_review

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    out: Path = (args.output_dir or (default_output_dir(repo))).resolve()
    review = review_diff(
        repo, args.base, args.head,
        include_dependents=not args.no_dependents,
        severity_min=args.severity_min,
    )
    path = write_review(out, review)
    if getattr(args, "comments", False):
        print(json.dumps(inline_comments(review), indent=2))
    elif getattr(args, "json", False):
        print(json.dumps(review, indent=2))
    else:
        c = review["counts"]
        print(str(path), file=sys.stderr)
        print(f"diff-review: {c['total']} finding(s) over {c['changedFiles']} "
              f"changed file(s): {c['onChangedLine']} on changed lines, "
              f"{c['dependent']} in dependents")


def _cmd_run(args: argparse.Namespace) -> None:
    from datetime import datetime

    from audit_core.manifest import build_manifest, write_manifest
    from audit_core.run_pipeline import format_summary, run_pipeline

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    started_at = datetime.now(UTC).replace(microsecond=0).isoformat()
    summary = run_pipeline(
        repo, output_dir,
        frm=args.from_phase, to=args.to_phase, only=args.only_phase,
        skip_tools=args.skip_tools, keep_going=args.keep_going,
        mode=args.mode, base=args.base,
    )
    finished_at = datetime.now(UTC).replace(microsecond=0).isoformat()
    output_dir.mkdir(parents=True, exist_ok=True)
    write_text(output_dir / "run-summary.json", json.dumps(summary, indent=2))
    # Reproducible-run manifest: version, target commit, tool availability,
    # per-phase artefact presence (#1299).
    config = load_config(repo, getattr(args, "config_path", None))
    manifest = build_manifest(
        output_dir, repo,
        config=config, run_summary=summary,
        started_at=started_at, finished_at=finished_at,
    )
    write_manifest(output_dir, manifest)
    print(format_summary(summary))
    if summary["failed"] and not args.keep_going:
        sys.exit(1)


def _cmd_manifest(args: argparse.Namespace) -> None:
    from audit_core.manifest import build_manifest, format_manifest, write_manifest

    out = args.output.resolve()
    if not out.is_dir():
        sys.exit(f"error: {out} is not a directory (run 'audit-core init' first?)")
    repo = args.repo.resolve() if args.repo else None
    # Reuse the recorded run-summary (if present) so a regenerated manifest keeps
    # the original repo / phases / abort status.
    run_summary: dict | None = None
    summary_path = out / "run-summary.json"
    if summary_path.is_file():
        try:
            loaded = json.loads(summary_path.read_text())
            if isinstance(loaded, dict):
                run_summary = loaded
        except (json.JSONDecodeError, OSError):
            run_summary = None
    config = load_config(repo or Path.cwd(), getattr(args, "config_path", None))
    manifest = build_manifest(
        out, repo, config=config, run_summary=run_summary,
    )
    path = write_manifest(out, manifest)
    if getattr(args, "json", False):
        print(json.dumps(manifest.to_dict(), indent=2))
    else:
        print(format_manifest(manifest))
        print(f"\nWrote {path}")


def _write_etherscan_source(data: dict, src_dir: Path) -> list[str]:
    """Write Etherscan-verified source files into *src_dir*.

    Handles plain-string, standard JSON input, and double-braced formats.
    Returns relative paths (relative to src_dir.parent) of files written.
    """
    written: list[str] = []
    source_code = data.get("SourceCode", "")
    contract_name = data.get("ContractName", "Contract")
    if not source_code:
        return written

    stripped = source_code.strip()
    if stripped.startswith("{{") and stripped.endswith("}}"):
        stripped = stripped[1:-1]

    try:
        obj = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        obj = None

    if isinstance(obj, dict):
        sources = obj.get("sources", {})
        if not isinstance(sources, dict):
            sources = {}
        for path_key, file_obj in sources.items():
            content = file_obj.get("content", "") if isinstance(file_obj, dict) else ""
            if not content:
                continue
            dest = src_dir / path_key
            dest.parent.mkdir(parents=True, exist_ok=True)
            write_text(dest, content, encoding="utf-8")
            written.append(str(Path("src") / path_key))
    else:
        safe_name = contract_name.replace("/", "_").strip() or "Contract"
        if not safe_name.endswith(".sol"):
            safe_name += ".sol"
        dest = src_dir / safe_name
        write_text(dest, source_code, encoding="utf-8")
        written.append(str(Path("src") / safe_name))

    return written


def _cmd_init_address(args: argparse.Namespace) -> None:
    """Bootstrap a working directory from an on-chain contract address."""
    import re

    from audit_core.runner import run as _run_proc

    address = args.address.strip()
    chain_id: int = args.chain_id
    platform: str | None = args.platform
    engagement_type: str = args.engagement_type

    # Validate address format
    if not re.match(r"^0x[0-9a-fA-F]{40}$", address):
        sys.exit(f"error: invalid Ethereum address: {address}")

    output_dir: Path = (
        args.output_dir if args.output_dir else Path(f"audit-{address[:8]}")
    ).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    src_dir = output_dir / "src"
    src_dir.mkdir(exist_ok=True)

    print(f"Bootstrapping {address} (chain {chain_id}) into {output_dir}", file=sys.stderr)

    # ── fetch verified source ────────────────────────────────────────────
    sources_written: list[str] = []
    source_from = ""

    # 1. cast etherscan-source (uses ETHERSCAN_API_KEY env var)
    result = _run_proc(
        ["cast", "etherscan-source", "--json", address],
        cwd=output_dir,
        timeout=30,
    )
    if result.returncode == 0 and result.stdout:
        try:
            etherscan_data = json.loads(result.stdout)
            sources_written = _write_etherscan_source(etherscan_data, src_dir)
            if sources_written:
                source_from = "etherscan"
        except (json.JSONDecodeError, OSError):
            pass

    # 2. Sourcify fallback
    if not sources_written:
        result = _run_proc(
            [
                "curl", "-sf",
                f"https://sourcify.dev/server/files/any/{chain_id}/{address}",
            ],
            cwd=output_dir,
            timeout=30,
        )
        if result.returncode == 0 and result.stdout:
            try:
                sourcify_data = json.loads(result.stdout)
                files = (
                    sourcify_data.get("files", [])
                    if isinstance(sourcify_data, dict) else []
                )
                for f in files:
                    name = f.get("name", "")
                    content = f.get("content", "")
                    if name.endswith(".sol") and content:
                        dest = src_dir / name
                        write_text(dest, content, encoding="utf-8")
                        sources_written.append(str(Path("src") / name))
                if sources_written:
                    source_from = "sourcify"
            except (json.JSONDecodeError, OSError):
                pass

    if sources_written:
        print(
            f"Fetched {len(sources_written)} source file(s) from {source_from}.",
            file=sys.stderr,
        )
    else:
        print(
            "WARNING: could not fetch verified source. "
            "Set ETHERSCAN_API_KEY or check the address/chain.",
            file=sys.stderr,
        )

    # ── write scope.json ─────────────────────────────────────────────────
    scope: dict = {
        "target": {"address": address, "chainId": chain_id},
        "chains": [
            {
                "chainId": chain_id,
                "addresses": {"target": address},
            }
        ],
        "inScope": sources_written,
        "outOfScope": [],
        "engagementType": engagement_type,
        "platform": platform,
    }

    audit_out = default_output_dir(output_dir)
    scope_path = audit_out / "p0_scoping" / "scope.json"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    write_text(scope_path, json.dumps(scope, indent=2))

    print(json.dumps(scope, indent=2))


def _cmd_engagement_source(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.engagement_source import (
        run_engagement_source,
    )

    _, p0 = _p0_dir(args)
    scope = _p0_load(args, args.scope, "scope.json", "scope.json")
    try:
        scope = run_engagement_source(
            scope, args.competition_url or "", args.repo_url or "",
            platform=getattr(args, "platform", None) or "",
            output_dir=p0,
        )
    except ValueError as exc:
        sys.exit(f"error: {exc}")
    out_path = p0 / "scope.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, scope, markdown=getattr(args, "markdown", False))


def _cmd_scope_recon(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = run_scope_recon(
        repo,
        output_dir=output_dir / "p0_scoping",
        skip_tools=args.skip_tools,
    )

    since = getattr(args, "since", None)
    if since:
        from audit_core.gitdiff import UnresolvableRef, apply_diff_scope

        # An unresolvable ref used to narrow the scope to nothing and exit 0,
        # so a typo'd `--since` produced a valid-looking scope.json with
        # `inScope: []` — an empty audit that reads as a clean one. (#2904)
        try:
            apply_diff_scope(
                scope, repo, since, getattr(args, "until", None),
                include_dependents=getattr(args, "with_dependents", False),
            )
        except UnresolvableRef as exc:
            sys.exit(f"error: --since {exc}")

    out_path = output_dir / "p0_scoping" / "scope.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, scope.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_provenance_check(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.provenance_check import (
        run_provenance_check,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    # Load scope.json for expected commit hash and framework
    scope: dict = {}
    scope_path = args.scope or output_dir / "p0_scoping" / "scope.json"
    if not scope_path.exists():
        scope_path = repo / "scope.json"
    if scope_path.exists():
        try:
            scope = json.loads(scope_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read scope.json: {exc}", file=sys.stderr)

    prov = run_provenance_check(
        repo,
        scope,
        output_dir=output_dir / "p0_scoping",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p0_scoping" / "provenance.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, prov.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_zk_provenance(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.zk_provenance import (
        run_zk_provenance,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    prov = run_zk_provenance(
        repo,
        circuit=args.circuit,
        verifier=args.verifier,
        zkey=args.zkey,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "zk-provenance.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, prov.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_target_profile(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.target_profile import run_target_profile

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    # Load scope.json for protocol-type detection and selection criteria
    scope: dict = {}
    scope_path = args.scope or output_dir / "p0_scoping" / "scope.json"
    if not scope_path.exists():
        scope_path = repo / "scope.json"
    if scope_path.exists():
        try:
            scope = json.loads(scope_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read scope.json: {exc}", file=sys.stderr)

    profile = run_target_profile(
        repo,
        scope,
        protocol_type=args.protocol_type or "",
        output_dir=output_dir / "p0_scoping",
    )

    out_path = output_dir / "p0_scoping" / "target-profile.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, profile.to_dict(), markdown=getattr(args, "markdown", False))


def _p0_dir(args: argparse.Namespace) -> tuple[Path, Path]:
    """Resolve (repo, p0_scoping output dir) for Phase 0 subcommands."""
    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = args.output_dir or default_output_dir(repo)
    return repo, output_dir.resolve() / "p0_scoping"


#: Phase-0 artefacts the AUDITOR owns. They must never be read from the audited
#: repository, which is untrusted input: the repo-root fallback let a target
#: ship its own `engagement-terms.json` and `scope.json` and thereby flip the
#: intake gate's two blocking items to pass — and the MCP tools have no such
#: fallback, so the CLI and MCP disagreed about the same target. (#2972)
_NO_REPO_FALLBACK = frozenset({"engagement-terms.json", "scope.json"})


def _p0_load(args: argparse.Namespace, explicit: Path | None,
             filename: str, label: str) -> dict:
    """Load a Phase 0 artefact from an explicit path, the p0 dir, or repo root."""
    repo, p0 = _p0_dir(args)
    fallback = None if filename in _NO_REPO_FALLBACK else repo / filename
    return _load_json(explicit, p0 / filename, fallback, label)


def _cmd_effort_estimate(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.effort_estimation import (
        _DEFAULT_OVERHEAD,
        run_effort_estimate,
    )

    repo, p0 = _p0_dir(args)
    scope = _p0_load(args, args.scope, "scope.json", "scope.json")
    fingerprint = _load_json(
        args.fingerprint,
        p0.parent / "p1_fingerprinting" / "fingerprint.json",
        None, "fingerprint.json") or None
    target_profile = _load_json(
        None, p0 / "target-profile.json", None, "target-profile.json") or None
    overhead = getattr(args, "overhead", None)
    est = run_effort_estimate(
        repo, scope, fingerprint,
        auditors=max(1, args.auditors),
        overhead=_DEFAULT_OVERHEAD if overhead is None else overhead,
        target_profile=target_profile,
        output_dir=p0)
    out_path = p0 / "effort-estimate.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, est.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_sbom(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.sbom_ingestion import run_sbom

    repo, p0 = _p0_dir(args)
    scope = _p0_load(args, args.scope, "scope.json", "scope.json")
    provenance = _p0_load(args, args.provenance, "provenance.json",
                          "provenance.json")
    sbom = run_sbom(repo, scope, provenance, output_dir=p0)
    out_path = p0 / "sbom.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, sbom.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_deployment_set(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.deployment_enumeration import (
        run_deployment_set,
    )

    repo, p0 = _p0_dir(args)
    scope = _p0_load(args, args.scope, "scope.json", "scope.json")
    intake = _p0_load(args, None, "intake.json", "intake.json")
    # The keyless public-RPC fallback is opt-in: probing it discloses the
    # target's addresses to those third-party operators. Without the flag the
    # cross-chain probe records that the missing-chain defence did not run,
    # rather than emitting an empty discoveredChains that reads as clean.
    # (#2776)
    dset = run_deployment_set(
        repo, scope, intake, rpc=args.rpc or "", output_dir=p0,
        allow_public_rpc=getattr(args, "public_rpc", False))
    out_path = p0 / "deployment-set.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, dset.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_targets(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.multi_target import build_targets

    repo, p0 = _p0_dir(args)
    scope_paths: list[Path] = list(args.scopes or [])
    if not scope_paths:
        # Default: the single scope.json in the p0 dir (a one-target engagement).
        default = p0 / "scope.json"
        if default.exists():
            scope_paths = [default]
    # A `--scope` path the operator named explicitly and that cannot be read is
    # an error, not an empty target: silently dropping them wrote a targets.json
    # with `targetCount: 0` and exited 0, so a typo'd path read as "this
    # engagement has no targets". (#3040)
    scopes: list[dict] = []
    unreadable: list[str] = []
    for sp in scope_paths:
        # `require_explicit=False`: this loop is the caller that surveys several
        # named paths and reports the unreadable ones itself, below. The shared
        # loader now exits on an unreadable explicit path (#3779); here that
        # would kill a multi-target run over one bad entry, which is the
        # behaviour #3040 deliberately chose against.
        data = _load_json(sp, sp, None, f"scope ({sp})", require_explicit=False)
        if data:
            scopes.append(data)
        else:
            unreadable.append(str(sp))
    if unreadable and not scopes:
        sys.exit(
            "error: no readable --scope file(s): " + ", ".join(unreadable)
        )
    for path in unreadable:
        print(f"warning: --scope {path} is missing or unreadable, skipped",
              file=sys.stderr)

    engagement = None
    if args.engagement:
        # An explicit `--engagement` path that does not exist yielded `{}`, which
        # `build_targets` treats as an authoritative override — silently blanking
        # the engagement metadata that would otherwise be inherited from the
        # first scope. (#2829)
        if not Path(args.engagement).is_file():
            sys.exit(f"error: --engagement {args.engagement} does not exist")
        engagement = _load_json(args.engagement, args.engagement, None, "engagement")
        if not engagement:
            sys.exit(
                f"error: --engagement {args.engagement} is empty or not a JSON "
                "object"
            )
    artefact = build_targets(scopes, engagement=engagement)
    out_path = p0 / "targets.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, artefact.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_engagement_terms(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.rules_of_engagement import (
        run_engagement_terms,
    )

    _, p0 = _p0_dir(args)
    scope = _p0_load(args, args.scope, "scope.json", "scope.json")
    terms_input = _load_json(args.input_file, Path("/nonexistent"), None,
                             "engagement-terms input") if args.input_file else {}
    effort = _p0_load(args, None, "effort-estimate.json", "effort-estimate.json")
    intake = _p0_load(args, None, "intake.json", "intake.json")
    terms = run_engagement_terms(
        scope, terms_input or None, effort or None, intake or None,
        output_dir=p0)
    out_path = p0 / "engagement-terms.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, terms.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_intake(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    repo, p0 = _p0_dir(args)
    scope = _p0_load(args, args.scope, "scope.json", "scope.json")
    terms = _p0_load(args, args.terms, "engagement-terms.json",
                     "engagement-terms.json")
    intake = run_intake(repo, scope, terms or None, output_dir=p0)
    out_path = p0 / "intake.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, intake.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_environment_setup(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        run_environment_setup,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    p0_dir = output_dir / "p0_scoping"

    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    provenance = _load_json(
        args.provenance, p0_dir / "provenance.json",
        repo / "provenance.json", "provenance.json",
    )

    env = run_environment_setup(
        repo,
        scope,
        provenance,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tests=args.skip_tests,
        skip_coverage=args.skip_coverage,
    )

    out_path = output_dir / "p1_fingerprinting" / "environment.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, env.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_skeleton(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    # `run_skeleton` implements inScope/outOfScope prefix filtering, but neither
    # entry point ever passed a scope, so the documented scoping was dead code:
    # the skeleton covered out-of-scope contracts, and CLAUDE.md tells the agent
    # to read the skeleton first and pick review targets from it — so review
    # budget went to code the engagement excluded. (#2982)
    scope = _load_json(
        getattr(args, "scope", None),
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )
    data = run_skeleton(repo, scope=scope or None)
    sk_path = output_dir / "p1_fingerprinting" / "skeleton.json"
    sk_path.parent.mkdir(parents=True, exist_ok=True)
    write_text(sk_path, json.dumps(data, indent=2))
    md = _render_md("skeleton.json", data)
    if md:
        write_text(sk_path.with_suffix(".md"), md + "\n")
    # Print a compact summary (not the full skeleton) + where to read it.
    print(json.dumps(
        {"totals": data["totals"], "skeleton": str(sk_path.with_suffix(".md"))},
        indent=2,
    ))


def _cmd_surface_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    p0_dir = output_dir / "p0_scoping"
    p1_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    environment = _load_json(
        args.environment, p1_dir / "environment.json",
        None, "environment.json",
    )

    fp = run_surface_scan(
        repo,
        scope,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, _merge_fingerprint(out_path, fp.to_dict()),
          markdown=getattr(args, "markdown", False))


#: `Fingerprint.to_dict()` re-emits every key as a populated *empty default* —
#: not a missing key, a positive zero-value — so writing it wholesale zeroed the
#: eight keys the other seven p1 commands merge in. A `test-scan` recording
#: `testCount: 2` followed by a `surface-scan` re-run came back as `testCount: 0`,
#: and p2 `review_planning` / `render` then reported a fully-tested protocol as
#: untested. The documented parallel fan-out makes this a classic lost update.
#: (#2641)
#: `fingerprintCoverage` joined the list late: it is written only by
#: `record_fingerprint_coverage`, i.e. by the same five bytecode-tier producers
#: whose `*Fingerprints` keys are already preserved here, and it is the record of
#: *why* each of those is empty ("no deployed bytecode in scope … Empty is
#: UNKNOWN, not clean"). Leaving it out meant a `surface-scan` re-run kept the
#: five lists and silently dropped the only thing distinguishing "this producer
#: had no input" from "this producer found nothing".
_FINGERPRINT_MERGED_KEYS = (
    "dependencies", "testScan", "metadataFingerprints", "selectorFingerprints",
    "abiFingerprints", "structuralFingerprints", "similarityFingerprints",
    "ercComplianceDiff", "fingerprintCoverage",
)


def _merge_fingerprint(path: Path, fresh: dict) -> dict:
    """Keep the keys other p1 tools own when a producer rewrites the artefact.

    `run_surface_scan` never populates those eight keys — it has no opinion on
    them — so its zeroed defaults must not be written at all. The prior
    on-disk value therefore wins for exactly those keys and every other key
    comes from this run.
    """
    if not path.exists():
        return fresh
    try:
        prior = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return fresh
    if not isinstance(prior, dict):
        return fresh
    merged = {k: v for k, v in fresh.items() if k not in _FINGERPRINT_MERGED_KEYS}
    for key in _FINGERPRINT_MERGED_KEYS:
        if key in prior:
            merged[key] = prior[key]
        elif key in fresh:
            merged[key] = fresh[key]
    return merged


def _cmd_control_plane_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        run_control_plane_scan,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    # Load scope.json
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    # Load fingerprint.json
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    # Load environment.json
    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    actors = run_control_plane_scan(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "actors.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, actors.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_value_flow_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        run_value_flow_scan,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    vf = run_value_flow_scan(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "value-flow.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, vf.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_value_flow_completeness(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
        run_value_flow_completeness,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )
    expected_policies = _load_json(
        args.expected_policies,
        output_dir / "p2_threat_modeling" / "expected-policies.json",
        None, "expected-policies.json",
    )
    p1 = output_dir / "p1_fingerprinting"
    result = run_value_flow_completeness(
        repo,
        scope=scope or None,
        expected_policies=expected_policies or None,
        output_dir=p1,
        skip_tools=getattr(args, "skip_tools", False),
    )
    p1.mkdir(parents=True, exist_ok=True)
    _emit(
        p1 / "value-flow-completeness.json", result,
        markdown=getattr(args, "markdown", False),
    )


def _cmd_fork_delta(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        boost_files_from_artefacts,
        gather_provenance_docs,
        gather_sources,
        run_fork_delta,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    sources = gather_sources(repo)
    boost = boost_files_from_artefacts(output_dir)
    # The engagement date decides whether the registry's curated upstream tag
    # predates or postdates the code being audited. (#3503)
    scope = _load_json(
        getattr(args, "scope", None),
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    ) or {}
    artefact = run_fork_delta(
        sources, boost, engagement_date=_engagement_date(scope),
        docs=gather_provenance_docs(repo),
        output_dir=output_dir / "p1_fingerprinting")

    out_path = output_dir / "p1_fingerprinting" / "fork-delta.json"
    _emit(out_path, artefact, markdown=getattr(args, "markdown", False))


def _load_findings(path: Path) -> list[dict]:
    """Load a findings list from a findings/report JSON file or a directory.

    Accepts either a file whose JSON has a top-level ``findings`` list (the
    ``findings.json`` / ``report.json`` shape) or a bare list, or a directory in
    which the first of ``findings.json`` / ``report.json`` present is read.
    Returns ``[]`` on any error so a missing/garbled baseline degrades to an
    all-new delta rather than crashing.
    """
    candidate = path
    if path.is_dir():
        for name in ("findings.json", "report.json"):
            for sub in (path, path / "p4_manual_review", path / "p8_reporting"):
                p = sub / name
                if p.is_file():
                    candidate = p
                    break
            else:
                continue
            break
    try:
        data = json.loads(candidate.read_text())
    except (OSError, ValueError):
        return []
    if isinstance(data, list):
        return [f for f in data if isinstance(f, dict)]
    if isinstance(data, dict):
        found = data.get("findings")
        if isinstance(found, list):
            return [f for f in found if isinstance(f, dict)]
    return []


def _cmd_reaudit_delta(args: argparse.Namespace) -> None:
    from audit_core.gitdiff import UnresolvableRef, changed_files
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.reaudit_delta import (
        behaviour_delta,
        reaudit_jev_inputs,
        run_reaudit_delta,
        scope_in_scope,
    )
    from audit_core.reaudit_trigger import attach_trigger

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    baseline_findings = _load_findings(Path(args.baseline).resolve())
    current_src = (
        Path(args.current).resolve() if getattr(args, "current", None) else output_dir
    )
    current_findings = _load_findings(current_src)

    changed: list[str] = []
    all_changed: list[str] = []
    sources: dict[str, str] | None = None
    since = getattr(args, "since", None)
    if since:
        # A bad ref is an error, not "nothing changed": the delta would
        # otherwise report a clean re-audit over an empty diff. (#2904)
        try:
            all_changed = changed_files(repo, since, getattr(args, "until", None))
        except UnresolvableRef as exc:
            sys.exit(f"error: --since {exc}")
        changed = [p for p in all_changed if p.endswith(".sol")]
        sources = dict(gather_sources(repo))

    artefact = run_reaudit_delta(
        baseline_findings,
        current_findings,
        baseline_ref=since or str(getattr(args, "baseline", "") or ""),
        changed_files=changed,
        sources=sources,
        # Without the engagement's scope no change is provably a no-op. (#3909)
        in_scope=scope_in_scope(
            _read_json_or_none(output_dir / "p0_scoping" / "scope.json")),
        **reaudit_jev_inputs(repo, output_dir, since, getattr(args, "until", None), changed),
    )
    artefact.update(behaviour_delta(
        repo, since, Path(args.baseline).resolve(), output_dir, sources))
    attach_trigger(artefact, repo, since, getattr(args, "until", None), all_changed)

    out_path = output_dir / "p10_monitoring" / "reaudit-delta.json"
    _emit(out_path, artefact, markdown=getattr(args, "markdown", False))


def _cmd_dependency_scan(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.models import _strip_empty_jev
    from audit_core.phases.p1_fingerprinting.dependency_scan import (
        run_dependency_scan,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    provenance = _load_json(
        args.provenance,
        output_dir / "p0_scoping" / "provenance.json",
        repo / "provenance.json",
        "provenance.json",
    )

    deps = run_dependency_scan(
        repo,
        scope,
        fingerprint,
        provenance,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["dependencies"] = [_strip_empty_jev(asdict(d)) for d in deps]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_test_scan(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.models import _strip_empty_jev
    from audit_core.phases.p1_fingerprinting.test_scan import run_test_scan

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    ts = run_test_scan(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["testScan"] = _strip_empty_jev(asdict(ts))
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_metadata_fingerprint(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
        run_metadata_fingerprint,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    fps = run_metadata_fingerprint(
        repo,
        scope,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["metadataFingerprints"] = [asdict(f) for f in fps]
    record_fingerprint_coverage(
        fp_data, "metadataFingerprints", fps, scope,
    )
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_selector_fingerprint(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        run_selector_fingerprint,
        scan_erc_compliance_diff,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    sfs = run_selector_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["selectorFingerprints"] = [asdict(f) for f in sfs]
    record_fingerprint_coverage(
        fp_data, "selectorFingerprints", sfs, scope,
    )
    fp_data["ercComplianceDiff"] = [
        asdict(d) for d in scan_erc_compliance_diff(repo, fp_data)
    ]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_abi_fingerprint(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
        run_abi_fingerprint,
    )
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    afs = run_abi_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["abiFingerprints"] = [asdict(f) for f in afs]
    record_fingerprint_coverage(
        fp_data, "abiFingerprints", afs, scope,
    )
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_structural_fingerprint(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        run_structural_fingerprint,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = default_output_dir(repo)
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    sfs = run_structural_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["structuralFingerprints"] = [asdict(f) for f in sfs]
    record_fingerprint_coverage(
        fp_data, "structuralFingerprints", sfs, scope,
    )
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_similarity_fingerprint(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        run_similarity_fingerprint,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        repo / "environment.json",
        "environment.json",
    )

    sfs = run_similarity_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["similarityFingerprints"] = [asdict(f) for f in sfs]
    # *repo* so the empty-result reason can say the source-clone and
    # build-artefact buckets ran, rather than claiming the whole producer had no
    # input because no address was declared. (#3690)
    record_fingerprint_coverage(
        fp_data, "similarityFingerprints", sfs, scope, repo,
    )
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(fp_path, fp_data, markdown=getattr(args, "markdown", False))


def _cmd_source_level_arch_viz(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
        run_source_level_arch_viz,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    environment = _load_json(
        args.environment,
        fp_dir / "environment.json",
        None,
        "environment.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )

    result = run_source_level_arch_viz(
        repo,
        scope,
        environment,
        fingerprint,
        existing_viz,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(viz_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_storage_layout_viz(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        capture_layout_baseline,
        run_storage_layout_viz,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    environment = _load_json(
        args.environment,
        fp_dir / "environment.json",
        None,
        "environment.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )

    result = run_storage_layout_viz(
        repo,
        scope,
        environment,
        fingerprint,
        existing_viz,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )
    # The second half of "storage layout extraction and upgrade baseline". The
    # MCP tool has captured the baseline since #3312 and this handler never
    # did, so `storage-layout-baseline.json` was reachable from ONE of the two
    # entry points. That is worse than a plain gap: the mid-run repair protocol
    # requires a fixed tool to be re-run through the CLI, because the MCP
    # server is holding pre-fix modules — so the documented way to regenerate
    # this artefact was the one way that cannot write it. The CLI run exited 0,
    # rewrote visualizations.json and left the stale baseline untouched, which
    # reads as "re-run, unchanged". (#3697)
    capture_layout_baseline(
        repo, scope, fingerprint, output_dir=fp_dir, skip_tools=args.skip_tools,
    )

    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(viz_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_storage_slot_map(args: argparse.Namespace) -> None:
    """Phase 1.7.2 ext — the symbolic storage-slot map. (#3352)"""
    from audit_core.phases.p1_fingerprinting.storage_slot_map import (
        run_storage_slot_map,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )
    result = run_storage_slot_map(repo, scope, existing_viz, output_dir=fp_dir)
    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(viz_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_storage_layout_diff(args: argparse.Namespace) -> None:
    """Phase 1.7.2 ext — diff two storage layouts for upgrade safety. (#2725)"""
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        diff_storage_layouts,
        load_layout_argument,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    # A path or the JSON itself, same as the MCP tool takes. (#3713)
    layouts = []
    for value in (args.base_layout, args.head_layout):
        try:
            layouts.append(load_layout_argument(value))
        except ValueError as exc:
            sys.exit(f"error: {exc}")

    # The symbolic maps, when supplied: solc's storageLayout has no row for an
    # `sstore` to a computed slot, so drift there reads as a clean upgrade on the
    # declared diff alone. (#3352)
    slot_maps: list[dict | None] = []
    for value in (getattr(args, "base_slot_map", None),
                  getattr(args, "head_slot_map", None)):
        if not value:
            slot_maps.append(None)
            continue
        try:
            loaded = load_layout_argument(value, what="slot map")
        except ValueError as exc:
            sys.exit(f"error: {exc}")
        slot_maps.append(loaded if isinstance(loaded, dict) else None)

    result = diff_storage_layouts(
        layouts[0], layouts[1], args.base_commit, args.head_commit,
        base_slot_map=slot_maps[0], head_slot_map=slot_maps[1],
    )
    out_path = output_dir / "p1_fingerprinting" / "storage-layout-diff.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_bytecode_arch_viz(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
        run_bytecode_arch_viz,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )

    result = run_bytecode_arch_viz(
        repo,
        scope,
        fingerprint,
        existing_viz,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(viz_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_graph_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.graph_analysis import run_graph_analysis

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fp = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    actors = _load_json(
        args.actors,
        fp_dir / "actors.json",
        None,
        "actors.json",
    )
    attack_surface = _load_json(
        getattr(args, "attack_surface", None),
        fp_dir / "attack-surface.json",
        None,
        "attack-surface.json",
    )
    value_flow = _load_json(
        getattr(args, "value_flow", None),
        fp_dir / "value-flow.json",
        None,
        "value-flow.json",
    )

    result = run_graph_analysis(
        viz, scope, fp, actors, attack_surface, value_flow,
        repo=repo, output_dir=fp_dir,
    )

    ga_path = fp_dir / "graph-analysis.json"
    ga_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(ga_path, result.to_dict(), markdown=getattr(args, "markdown", False))


# ── composability detectors (standalone) ───────────────────────────────


def _cmd_return_value_assumptions(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_return_value_assumptions,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    result = run_return_value_assumptions(repo, scope, output_dir=fp_dir)

    out_path = fp_dir / "composability-assumptions.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_token_compatibility_matrix(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_token_compatibility_matrix,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    result = run_token_compatibility_matrix(repo, scope, output_dir=fp_dir)

    out_path = fp_dir / "token-compatibility.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_read_only_reentrancy(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_read_only_reentrancy_scan,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    result = run_read_only_reentrancy_scan(repo, scope, output_dir=fp_dir)

    out_path = fp_dir / "read-only-reentrancy.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_permit2_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_permit2_scan,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    result = run_permit2_scan(repo, scope, output_dir=fp_dir)

    out_path = fp_dir / "permit2-usage.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_integration_packs_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        run_integration_packs_scan,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    result = run_integration_packs_scan(repo, scope, output_dir=fp_dir)

    out_path = fp_dir / "integration-hazards.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_composability_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_composability_scan,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        None,
        fp_dir / "fingerprint.json",
        repo / "fingerprint.json",
        "fingerprint.json",
    )

    result = run_composability_scan(
        repo, scope, output_dir=fp_dir, fingerprint=fingerprint,
    )

    out_path = fp_dir / "composability.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_hardhat_coverage(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.hardhat_coverage import (
        run_hardhat_coverage,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface,
        fp_dir / "attack-surface.json",
        None,
        "attack-surface.json",
    )
    actors = _load_json(
        args.actors,
        fp_dir / "actors.json",
        None,
        "actors.json",
    )

    result = run_hardhat_coverage(
        repo,
        scope,
        fingerprint,
        attack_surface,
        actors,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    # Update attack-surface.json with testCoverage. Both coverage producers own
    # this block, so it is RECONCILED rather than assigned: a degraded result
    # never erases a real measurement, and two real ones are intersected. (#3469)
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        merge_test_coverage,
    )

    as_path = fp_dir / "attack-surface.json"
    as_data = {}
    if as_path.exists():
        try:
            as_data = json.loads(as_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    as_data["testCoverage"] = merge_test_coverage(
        as_data.get("testCoverage"), result, "hardhat",
    )
    as_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(as_path, as_data, markdown=getattr(args, "markdown", False))


def _cmd_forge_coverage(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        run_forge_coverage,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface,
        fp_dir / "attack-surface.json",
        None,
        "attack-surface.json",
    )
    actors = _load_json(
        args.actors,
        fp_dir / "actors.json",
        None,
        "actors.json",
    )

    result = run_forge_coverage(
        repo,
        scope,
        fingerprint,
        attack_surface,
        actors,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    # Update attack-surface.json with testCoverage. Both coverage producers own
    # this block, so it is RECONCILED rather than assigned: a degraded result
    # never erases a real measurement, and two real ones are intersected. (#3469)
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        merge_test_coverage,
    )

    as_path = fp_dir / "attack-surface.json"
    as_data = {}
    if as_path.exists():
        try:
            as_data = json.loads(as_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    as_data["testCoverage"] = merge_test_coverage(
        as_data.get("testCoverage"), result, "forge",
    )
    as_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(as_path, as_data, markdown=getattr(args, "markdown", False))


def _cmd_fingerprinting_questions(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        run_fingerprinting_questions,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    actors = _load_json(
        args.actors,
        output_dir / "p1_fingerprinting" / "actors.json",
        None,
        "actors.json",
    )
    value_flow = _load_json(
        args.value_flow,
        output_dir / "p1_fingerprinting" / "value-flow.json",
        None,
        "value-flow.json",
    )

    result = run_fingerprinting_questions(
        repo,
        scope,
        fingerprint,
        actors,
        value_flow,
        output_dir=output_dir / "p1_fingerprinting",
    )

    # Write attack-surface.json
    as_path = output_dir / "p1_fingerprinting" / "attack-surface.json"
    as_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(as_path, result.to_dict(), markdown=getattr(args, "markdown", False))


# ────────────────────────── Phase 2 handlers ──────────────────────────

# threat-model.json is written by seven Phase-2 producers in sequence, but each
# one returns a whole ``ThreatModel``, so ``to_dict()`` re-emits the dataclass
# default for every field that producer does not compute. Blanket-updating the
# accumulated artefact with that dict therefore let a later step erase an
# earlier one's work: ``environment-audit`` (2.1.3) is the only producer that
# fills externalStateDependencies, and the very next canonical step,
# ``threat-tooling`` (2.1.4), reset it to [] — as did ``spec-reconstruction``
# (2.3) and a re-run of ``trust-boundaries`` (2.1.1), whose preserve tuples omit
# the key. The shipped threat model then claimed zero external state
# dependencies, so boundary-analysis and the renderer saw nothing: an empty
# field reading as "clean" rather than "never produced here". (#2505)
_TM_SINGLE_OWNER_KEYS = ("externalStateDependencies",)


def _merge_threat_model(existing_tm: dict, produced: dict) -> dict:
    """Merge a Phase-2 producer's ThreatModel over the accumulated artefact.

    Only for producers that do *not* own the keys in
    ``_TM_SINGLE_OWNER_KEYS``: a value the producer left empty no longer
    overwrites a non-empty value an upstream step already established. The
    owning producer keeps a plain update so it can legitimately clear the
    field. (#2505)
    """
    out = existing_tm.copy()
    out.update(produced)
    for key in _TM_SINGLE_OWNER_KEYS:
        prior = existing_tm.get(key)
        if prior and not produced.get(key):
            out[key] = prior
    return out


def _cmd_trust_boundaries(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.trust_boundaries import (
        run_trust_boundaries,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    environment = _load_json(
        None, fp_dir / "environment.json", None, "environment.json",
    )

    result = run_trust_boundaries(
        repo, actors, fingerprint, attack_surface, existing_tm,
        environment=environment, output_dir=tm_dir,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    # Merge into existing
    out = _merge_threat_model(existing_tm, result.to_dict())
    _emit(tm_path, out, markdown=getattr(args, "markdown", False))


def _cmd_attack_scenarios(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.attack_tree_asp import (
        run_attack_tree_enumeration,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    result = run_attack_tree_enumeration(threat_model or None)
    _emit(tm_dir / "attack-scenarios.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_mitigation_cutset(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
        run_mitigation_cutset,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    scenarios = _load_json(
        args.attack_scenarios, tm_dir / "attack-scenarios.json", None,
        "attack-scenarios.json",
    )
    result = run_mitigation_cutset(scenarios or None)
    _emit(tm_dir / "mitigation-cutset.json",
          _stamped("mitigation_cutset", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_privilege_minimization(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.privilege_minimization import (
        run_privilege_minimization,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    actors = _load_json(args.actors, fp_dir / "actors.json", None, "actors.json")
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    result = run_privilege_minimization(actors or None, threat_model or None)
    _emit(tm_dir / "privilege-minimization.json",
          _stamped("privilege_minimization", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_review_allocation(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        run_review_allocation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    triage = _load_json(
        args.triage, output_dir / "p3_automated_triage" / "triage.json", None,
        "triage.json",
    )
    expected_policies = _load_json(
        None, tm_dir / "expected-policies.json", None, "expected-policies.json",
    )
    fingerprint = _load_json(
        None, output_dir / "p1_fingerprinting" / "fingerprint.json", None,
        "fingerprint.json",
    )
    result = run_review_allocation(
        threat_model or None,
        budget_hours=getattr(args, "budget_hours", 40),
        triage=triage or None,
        expected_policies=expected_policies or None,
        fingerprint=fingerprint or None,
        repo=repo,
        jev_output_dir=output_dir,
    )
    _emit(tm_dir / "review-allocation.json",
          _stamped("review_allocation", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_boundary_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        run_boundary_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    result = run_boundary_analysis(
        repo, existing_tm, actors, value_flow, attack_surface, existing_tm,
        output_dir=tm_dir,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = _merge_threat_model(existing_tm, result.to_dict())
    _emit(tm_path, out, markdown=getattr(args, "markdown", False))


def _cmd_environment_audit(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        run_environment_audit,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    environment = _load_json(
        None, fp_dir / "environment.json", None, "environment.json",
    ) or None

    result = run_environment_audit(
        repo, fingerprint, attack_surface, value_flow, actors, scope, existing_tm,
        environment=environment,
        output_dir=tm_dir,
        skip_tools=args.skip_tools,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    # environment-audit *owns* externalStateDependencies, so it merges plainly:
    # it is the one producer allowed to clear the field. (#2505)
    out = existing_tm.copy()
    out.update(result.to_dict())
    _emit(tm_path, out, markdown=getattr(args, "markdown", False))


def _cmd_threat_tooling(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        run_threat_tooling,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_threat_tooling(
        repo, scope, existing_tm,
        output_dir=tm_dir,
        skip_tools=args.skip_tools,
        fingerprint=fingerprint,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = _merge_threat_model(existing_tm, result.to_dict())
    _emit(tm_path, out, markdown=getattr(args, "markdown", False))


def _cmd_checklist(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p2_threat_modeling.findings_corpus import (
        build_checklist,
        jev_rank_checklist,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    data = build_checklist(fingerprint, gather_sources(repo))
    data = jev_rank_checklist(data, fingerprint, repo, output_dir)
    out_path = output_dir / "p2_threat_modeling" / "checklist.json"
    _emit(out_path, data, markdown=getattr(args, "markdown", False))


def _cmd_review_planning(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.review_planning import (
        run_review_planning,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    scope = _load_json(
        getattr(args, "scope", None), output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )

    result = run_review_planning(
        repo, fingerprint, actors, attack_surface, existing_tm,
        scope=scope,
        output_dir=tm_dir,
        skip_tools=args.skip_tools,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = _merge_threat_model(existing_tm, result.to_dict())
    # The explicit `--<input>` flags are passed to the stamp as overrides too,
    # so a run that supplied an input from a non-default path is not stamped for
    # a file that was never meant to be there.
    _emit(tm_path, _stamped("review_planning", output_dir, out, overrides={
        "fingerprint": args.fingerprint,
        "actors": args.actors,
        "attack_surface": args.attack_surface,
        "existing_tm": args.threat_model,
        "scope": getattr(args, "scope", None),
    }), markdown=getattr(args, "markdown", False))


def _cmd_spec_reconstruction(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        run_spec_reconstruction,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    tm_result, inv_result = run_spec_reconstruction(
        repo, fingerprint, value_flow, actors, attack_surface, existing_tm,
        output_dir=tm_dir,
        skip_tools=args.skip_tools,
    )

    # Write threat-model.json
    tm_path = tm_dir / "threat-model.json"
    out = _merge_threat_model(existing_tm, tm_result.to_dict())
    _emit(tm_path, out, markdown=getattr(args, "markdown", False))

    # Write invariants.json
    inv_path = tm_dir / "invariants.json"
    _emit(inv_path, inv_result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_adversary_hypotheses(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.adversary_hypotheses import (
        run_adversary_hypotheses,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_adversary_hypotheses(
        repo,
        fingerprint=fingerprint or None,
        actors=actors or None,
        value_flow=value_flow or None,
        threat_model=threat_model or None,
        top_k=getattr(args, "top_k", 12),
        output_dir=tm_dir,
    )

    tm_dir.mkdir(parents=True, exist_ok=True)
    _emit(
        tm_dir / "adversary-hypotheses.json", result,
        markdown=getattr(args, "markdown", False),
    )


def _cmd_expected_policies(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.expected_policies import (
        run_expected_policies,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    result = run_expected_policies(
        repo,
        fingerprint=fingerprint or None,
        output_dir=tm_dir,
        skip_tools=getattr(args, "skip_tools", False),
    )
    tm_dir.mkdir(parents=True, exist_ok=True)
    _emit(
        tm_dir / "expected-policies.json", result,
        markdown=getattr(args, "markdown", False),
    )


def _cmd_message_catalog(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.world_model import run_message_catalog

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    fp_dir = output_dir / "p1_fingerprinting"
    code_scan = _load_json(
        args.code_scan, tm_dir / "cross-chain-code-scan.json", None,
        "cross-chain-code-scan.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    graph = _load_json(
        None, fp_dir / "graph-analysis.json", None, "graph-analysis.json",
    )
    result = run_message_catalog(
        repo, code_scan=code_scan or None, fingerprint=fingerprint or None,
        graph_analysis=graph or None, output_dir=tm_dir,
        skip_tools=getattr(args, "skip_tools", False),
    )
    tm_dir.mkdir(parents=True, exist_ok=True)
    _emit(tm_dir / "message-catalog.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_cross_instance_invariants(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.world_model import (
        run_cross_instance_invariants,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    dset = _load_json(
        args.deployment_set, output_dir / "p0_scoping" / "deployment-set.json",
        None, "deployment-set.json",
    )
    mc = _load_json(
        None, tm_dir / "message-catalog.json", None, "message-catalog.json",
    )
    vf = _load_json(
        None, output_dir / "p1_fingerprinting" / "value-flow.json", None,
        "value-flow.json",
    )
    result = run_cross_instance_invariants(
        repo, deployment_set=dset or None, message_catalog=mc or None,
        value_flow=vf or None, output_dir=tm_dir,
    )
    tm_dir.mkdir(parents=True, exist_ok=True)
    _emit(tm_dir / "cross-instance-invariants.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_two_instance_harness(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
        run_two_instance_harness,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    p5_dir = output_dir / "p5_dynamic_analysis"
    xi = _load_json(
        None, tm_dir / "cross-instance-invariants.json", None,
        "cross-instance-invariants.json",
    )
    mc = _load_json(None, tm_dir / "message-catalog.json", None, "message-catalog.json")
    dset = _load_json(
        None, output_dir / "p0_scoping" / "deployment-set.json", None,
        "deployment-set.json",
    )
    fingerprint = _load_json(
        None, output_dir / "p1_fingerprinting" / "fingerprint.json", None,
        "fingerprint.json",
    )
    # The bridge A-G mismatches (#3366): the harness is the only thing that can
    # drive the adversary sequence that would witness one, so it takes them as
    # input rather than leaving them in a sibling artifact nobody acts on.
    bridge = _load_json(
        None, p5_dir / "bridge-interface-contracts.json", None,
        "bridge-interface-contracts.json",
    )
    result = run_two_instance_harness(
        repo, cross_instance_invariants=xi or None, message_catalog=mc or None,
        deployment_set=dset or None, fingerprint=fingerprint or None,
        bridge_contracts=bridge or None,
        output_dir=p5_dir, skip_tools=getattr(args, "skip_tools", False),
    )
    p5_dir.mkdir(parents=True, exist_ok=True)
    _emit(p5_dir / "two-instance-harness.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_threat_outputs(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.threat_outputs import (
        run_threat_outputs,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    # Parity with the MCP: feed state-machine-analysis.json so the FSM
    # hypotheses reach the final threat model.
    state_machine = _load_json(
        getattr(args, "state_machine", None),
        tm_dir / "state-machine-analysis.json", None, "state-machine-analysis.json",
    )

    result = run_threat_outputs(
        repo, actors, existing_tm,
        output_dir=tm_dir,
        value_flow=value_flow,
        state_machine=state_machine,
    )

    # Write final threat-model.json
    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = _merge_threat_model(existing_tm, result.to_dict())
    _emit(tm_path, out, markdown=getattr(args, "markdown", False))


def _dataclass_from_mapping(cls, payload: dict):
    """Build *cls* from *payload*, ignoring keys the dataclass does not declare.

    A hand-written ``--input`` file is operator prose, not a schema-checked
    artefact, so an unknown or misspelled key must degrade to "that field was
    not supplied" rather than raise TypeError and abort the phase.
    """
    from dataclasses import fields as _fields

    fields = {f.name for f in _fields(cls)}
    return cls(**{k: v for k, v in payload.items() if k in fields})


def _cross_chain_scan(repo: Path, output_dir: Path):
    """Scan *repo* for cross-chain patterns, the way the MCP twins do.

    The 2.6/2.7/2.8 CLI handlers built their inputs purely from flags and
    ``--input`` while their MCP twins auto-scanned the repo first, so the same
    target produced a different analysis — and a differently shaped artefact —
    depending on the entrypoint: the CLI missed auto-detected OApp feature
    flags (and with them a critical hostile-OApp scenario), never set
    payloadHashSemantics, and wrote no ``codeScan`` block at all. This is the
    shared scan step both entrypoints now run. (#2538)
    """
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        scan_cross_chain_code,
    )

    graph = _load_json(
        None, output_dir / "p1_fingerprinting" / "graph-analysis.json", None,
        "graph-analysis.json",
    )
    return scan_cross_chain_code(repo, graph_analysis=graph or None)


def _cmd_vm_semantic_diff(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
        build_vm_semantic_diff_from_names,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    jf = _load_input_file(args)
    source_chain: str = jf.get("sourceChain", args.source_chain) if jf else args.source_chain
    dest_chain: str = jf.get("destChain", args.dest_chain) if jf else args.dest_chain

    result = build_vm_semantic_diff_from_names(
        source_chain, dest_chain, output_dir=tm_dir,
    )

    out_path = tm_dir / "vm-semantic-diff.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=_want_markdown(args))


def _cmd_message_lifecycle(args: argparse.Namespace) -> None:
    from audit_core.models import (
        ChannelDescriptor,
        MessageLifecycleInput,
    )
    from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
        analyze_message_lifecycle,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        build_message_input_from_scan,
    )

    jf = _load_input_file(args)
    ch = (jf.get("channel") or {}) if jf else {}
    protocol = (ch.get("protocol") if jf else args.protocol) or ""
    source_chain = (ch.get("sourceChain") if jf else args.source_chain) or ""
    dest_chain = (ch.get("destChain") if jf else args.dest_chain) or ""
    nonce = (jf.get("nonceSemantics") if jf else args.nonce_semantics) or ""
    guid = (jf.get("guidSemantics") if jf else args.guid_semantics) or ""

    # Auto-scan the repo, then let operator-supplied values override the
    # auto-detected ones — the MCP twin's precedence. payloadHashSemantics has
    # no flag, so it only ever comes from the scan; the old CLI left it "" and
    # the encoding-driven replay classes stayed dormant. (#2538)
    scan_report = _cross_chain_scan(repo, output_dir)
    scanned = build_message_input_from_scan(
        scan_report, protocol=protocol, source_chain=source_chain,
        dest_chain=dest_chain,
    )
    inp = MessageLifecycleInput(
        channel=ChannelDescriptor(
            protocol=protocol or scanned.channel.protocol,
            sourceChain=source_chain or scanned.channel.sourceChain,
            destChain=dest_chain or scanned.channel.destChain,
        ),
        nonceSemantics=nonce or scanned.nonceSemantics,
        guidSemantics=guid or scanned.guidSemantics,
        payloadHashSemantics=scanned.payloadHashSemantics,
    )
    result = analyze_message_lifecycle(inp, output_dir=tm_dir)
    out = result.to_dict()
    out["codeScan"] = scan_report.to_dict()

    out_path = tm_dir / "message-lifecycle.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, out, markdown=_want_markdown(args))


def _cmd_config_interaction(args: argparse.Namespace) -> None:
    from audit_core.models import ConfigInteractionInput, ConfigSurface
    from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
        analyze_config_interactions,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    from audit_core.models import ConfigEdge, ConfigNode
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        build_config_input_from_scan,
    )

    jf = _load_input_file(args)
    if jf:
        eras = jf.get("eras") or []
        if isinstance(eras, str):
            eras = [e.strip() for e in eras.split(",") if e.strip()]
        protocol = jf.get("protocol") or ""
        source_chain = jf.get("sourceChain") or ""
        dest_chain = jf.get("destChain") or ""
    else:
        eras = [e.strip() for e in args.eras.split(",") if e.strip()] if args.eras else []
        protocol = args.protocol or ""
        source_chain = args.source_chain or ""
        dest_chain = args.dest_chain or ""

    # The --input branch built `surfaces=[]` unconditionally, so every surface
    # the operator described in the file was discarded and the 2.7 analysis ran
    # on nothing: config-interactions.json shipped empty surfaces, no
    # suspicious transitions and only the generic scenario, with no error and
    # no validationErrors entry — a silently empty artefact reading as "this
    # protocol has no config risk". (#2498)
    surfaces = [
        _dataclass_from_mapping(ConfigSurface, s)
        for s in (jf.get("surfaces") or [] if jf else [])
        if isinstance(s, dict)
    ]
    nodes = [
        _dataclass_from_mapping(ConfigNode, n)
        for n in (jf.get("nodes") or [] if jf else [])
        if isinstance(n, dict)
    ]
    edges = [
        _dataclass_from_mapping(ConfigEdge, e)
        for e in (jf.get("edges") or [] if jf else [])
        if isinstance(e, dict)
    ]
    annotations = (jf.get("annotations") or {}) if jf else {}

    # With no operator-supplied surfaces, fall back to the same repo scan the
    # MCP twin runs rather than analysing an empty input. (#2498/#2538)
    scan_report = _cross_chain_scan(repo, output_dir)
    scanned = build_config_input_from_scan(
        scan_report, protocol=protocol, source_chain=source_chain,
        dest_chain=dest_chain, eras=eras or None,
    )
    inp = ConfigInteractionInput(
        surfaces=surfaces or scanned.surfaces,
        nodes=nodes,
        edges=edges,
        protocol=protocol or scanned.protocol,
        sourceChain=source_chain or scanned.sourceChain,
        destChain=dest_chain or scanned.destChain,
        eras=eras or scanned.eras,
        annotations=annotations if isinstance(annotations, dict) else {},
    )
    result = analyze_config_interactions(inp, output_dir=tm_dir)
    out = result.to_dict()
    out["codeScan"] = scan_report.to_dict()

    out_path = tm_dir / "config-interactions.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, out, markdown=_want_markdown(args))


def _cmd_oapp_integration_misuse(args: argparse.Namespace) -> None:
    from audit_core.models import OAppIntegrationInput
    from audit_core.phases.p2_threat_modeling.oapp_integration_misuse_analysis import (
        analyze_oapp_integration_misuse,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        build_oapp_input_from_scan,
    )

    jf = _load_input_file(args)
    if jf:
        protocol = jf.get("protocol") or ""
        flags = {
            name: bool(jf.get(name, False))
            for name in (
                "hasComposeHook", "hasMessageInspector", "hasOrderedNonce",
                "hasTrustedPeerMapping", "hasDelegateConfig", "hasRefundHandling",
                "hasDecimalConversion", "hasRetryMechanism",
            )
        }
    else:
        protocol = args.protocol or ""
        flags = {
            "hasComposeHook": args.compose_hook,
            "hasMessageInspector": args.message_inspector,
            "hasOrderedNonce": args.ordered_nonce,
            "hasTrustedPeerMapping": args.trusted_peer,
            "hasDelegateConfig": args.delegate_config,
            "hasRefundHandling": args.refund_handling,
            "hasDecimalConversion": args.decimal_conversion,
            "hasRetryMechanism": args.retry_mechanism,
        }

    # Auto-scan for OApp features first; an explicitly set flag still wins
    # (True over an auto-detected False), the MCP twin's precedence. Without
    # the scan the CLI saw every feature as absent, so hostile-OApp scenarios
    # that need an ordered nonce / trusted peer / compose hook were never
    # generated and the run under-reported its risk summary. (#2538)
    scan_report = _cross_chain_scan(repo, output_dir)
    scanned = build_oapp_input_from_scan(scan_report, protocol=protocol)
    # The comprehension's value type is a union, which `**` cannot check
    # against the dataclass's per-field types; the keys are the field names by
    # construction, so widen once here rather than at each field.
    merged: dict[str, Any] = {k: flags[k] or getattr(scanned, k) for k in flags}
    inp = OAppIntegrationInput(protocol=protocol or scanned.protocol, **merged)
    result = analyze_oapp_integration_misuse(inp, output_dir=tm_dir)
    out = result.to_dict()
    out["codeScan"] = scan_report.to_dict()

    out_path = tm_dir / "oapp-integration-misuse.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, out, markdown=_want_markdown(args))


def _cmd_assumption_liveness(args: argparse.Namespace) -> None:
    from audit_core.models import AssumptionLivenessInput
    from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
        analyze_assumption_liveness,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    def _split(val: str | None) -> list[str]:
        if not val:
            return []
        return [s.strip() for s in val.split(";") if s.strip()]

    jf = _load_input_file(args)
    if jf:
        inp = AssumptionLivenessInput(
            manualAssumptions=jf.get("manualAssumptions", []),
            environmentAssumptions=jf.get("environmentAssumptions", []),
            configDependencies=jf.get("configDependencies", []),
            externalActorAssumptions=jf.get("externalActorAssumptions", []),
            timingAssumptions=jf.get("timingAssumptions", []),
            feeAssumptions=jf.get("feeAssumptions", []),
            protocol=jf.get("protocol", ""),
            priorPhaseArtifacts=jf.get("priorPhaseArtifacts", []),
        )
    else:
        inp = AssumptionLivenessInput(
            manualAssumptions=_split(args.manual),
            environmentAssumptions=_split(args.environment),
            configDependencies=_split(args.config),
            externalActorAssumptions=_split(args.external_actor),
            timingAssumptions=_split(args.timing),
            feeAssumptions=_split(args.fee),
            protocol=args.protocol or "",
            # Default to this phase's own artefacts — the importer already reads
            # `environmentAssumptions` and `trustBoundaries[].assumptions`, which
            # is exactly what threat-model.json carries. Nothing supplied the
            # path, so the tool reported "no assumptions in the ledger" against a
            # threat model holding 24 of them. (#3279)
            priorPhaseArtifacts=_split(args.prior_artifacts) or [
                str(p) for p in (tm_dir / "threat-model.json",
                                 tm_dir / "expected-policies.json") if p.is_file()
            ],
        )
    result = analyze_assumption_liveness(inp, output_dir=tm_dir, repo=repo)
    _check_strict(args, result.validationErrors)

    out_path = tm_dir / "assumption-liveness.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=_want_markdown(args))


def _cmd_scenario_harness(args: argparse.Namespace) -> None:
    from audit_core.models import ScenarioHarnessInput
    from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
        generate_scenario_harnesses,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    jf = _load_input_file(args)
    if jf:
        inp = ScenarioHarnessInput(
            protocol=jf.get("protocol", ""),
            framework=jf.get("framework", getattr(args, "framework", "") or ""),
            priorArtifacts=jf.get("priorArtifacts", []),
            focusCategories=jf.get("focusCategories", []),
            notes=jf.get("notes", ""),
        )
    else:
        artifacts: list[str] = []
        if args.prior_artifacts:
            artifacts = [s.strip() for s in args.prior_artifacts.split(";") if s.strip()]
        else:
            # The generators key off the sibling p2 artefacts (state machines,
            # config interactions, message lifecycles); with no paths supplied
            # they had nothing to read and returned 0 scenarios. (#3279)
            artifacts = sorted(
                str(p) for p in tm_dir.glob("*.json")
                if p.name != "scenario-harnesses.json"
            )
        categories: list[str] = []
        if args.categories:
            categories = [s.strip() for s in args.categories.split(",") if s.strip()]
        inp = ScenarioHarnessInput(
            protocol=args.protocol or "",
            framework=getattr(args, "framework", "") or "",
            priorArtifacts=artifacts,
            focusCategories=categories,
        )
    result = generate_scenario_harnesses(inp, output_dir=tm_dir)
    _check_strict(args, result.validationErrors)

    out_path = tm_dir / "scenario-harnesses.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=_want_markdown(args))


def _cmd_state_machine_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
        run_state_machine_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    ga: dict = {}
    ga_path = output_dir / "p1_fingerprinting" / "graph-analysis.json"
    if ga_path.exists():
        try:
            ga = json.loads(ga_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read graph-analysis.json: {exc}", file=sys.stderr)

    result = run_state_machine_analysis(repo, graph_analysis=ga, output_dir=tm_dir)

    out_path = tm_dir / "state-machine-analysis.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path,
          _stamped("state_machine_analysis", output_dir, result.to_dict()),
          markdown=_want_markdown(args))


def _cmd_design_model_check(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.design_model_check import (
        run_design_model_check,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"
    fp_dir = output_dir / "p1_fingerprinting"

    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json")
    invariants = _load_json(
        args.invariants, tm_dir / "invariants.json", None, "invariants.json")
    expected_policies = _load_json(
        args.expected_policies, tm_dir / "expected-policies.json", None,
        "expected-policies.json")
    state_machine = _load_json(
        args.state_machine, tm_dir / "state-machine-analysis.json", None,
        "state-machine-analysis.json")
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None,
        "attack-surface.json")
    fingerprint = _load_json(
        None, fp_dir / "fingerprint.json", None, "fingerprint.json")

    result = run_design_model_check(
        repo, threat_model=threat_model, invariants=invariants,
        expected_policies=expected_policies, state_machine=state_machine,
        attack_surface=attack_surface, fingerprint=fingerprint,
        output_dir=tm_dir, skip_tools=getattr(args, "skip_tools", False),
    )
    _emit(tm_dir / "design-model-check.json",
          _stamped("design_model_check", output_dir, result.to_dict()),
          markdown=_want_markdown(args))


def _cmd_temporal_invariants(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.temporal_invariants import (
        run_temporal_invariants,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    tm_dir = output_dir / "p2_threat_modeling"

    design = _load_json(
        args.design, tm_dir / "design-model-check.json", None,
        "design-model-check.json")
    policies = _load_json(
        args.expected_policies, tm_dir / "expected-policies.json", None,
        "expected-policies.json")

    result = run_temporal_invariants(
        repo, design_model_check=design, expected_policies=policies,
        output_dir=p5_dir,
    )
    _emit(p5_dir / "temporal-invariants.json",
          _stamped("temporal_invariants", output_dir, result.to_dict()),
          markdown=_want_markdown(args))


def _cmd_cross_chain_code_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        scan_cross_chain_code,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    tm_dir = output_dir / "p2_threat_modeling"

    ga: dict = {}
    ga_path = output_dir / "p1_fingerprinting" / "graph-analysis.json"
    if ga_path.exists():
        try:
            ga = json.loads(ga_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read graph-analysis.json: {exc}", file=sys.stderr)

    report = scan_cross_chain_code(repo, graph_analysis=ga)

    out_path = tm_dir / "cross-chain-code-scan.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, report.to_dict(), markdown=_want_markdown(args))


def _cmd_bytecode_evm_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
        run_bytecode_evm_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    triage_dir = output_dir / "p3_automated_triage"

    scope = _load_json(args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json")
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
        DEFAULT_BUDGET_SECONDS,
    )
    result = run_bytecode_evm_analysis(
        repo, scope, fingerprint, attack_surface,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
        budget_seconds=(
            args.budget_seconds if args.budget_seconds is not None
            else DEFAULT_BUDGET_SECONDS
        ),
        include_decompilers=args.decompilers,
    )

    # Merge into existing static-analysis.json if present
    sa_path = triage_dir / "static-analysis.json"
    sa_path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict = {}
    if sa_path.is_file():
        try:
            existing = json.loads(sa_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    merged_runs = _merged_sa_runs(existing, result.to_dict())
    merged = existing.copy()
    merged["runs"] = merged_runs
    if result.notes:
        prev_notes = merged.get("notes", "")
        merged["notes"] = f"{prev_notes}; {result.notes}".strip("; ") if prev_notes else result.notes
    _emit(sa_path, merged, markdown=getattr(args, "markdown", False))


def _cmd_circomspect_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.circomspect_analysis import (
        run_circomspect_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    triage_dir = output_dir / "p3_automated_triage"
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json",
        "scope.json",
    )

    result = run_circomspect_analysis(
        repo, scope,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
        timeout=args.timeout,
    )

    # One run contributed to a shared artifact, merged like every sibling
    # sub-step rather than owning static-analysis.json.
    sa_path = triage_dir / "static-analysis.json"
    sa_path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict = {}
    if sa_path.is_file():
        try:
            existing = json.loads(sa_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    merged = existing.copy()
    merged["runs"] = _merged_sa_runs(existing, result.to_dict())
    _emit(sa_path, merged, markdown=getattr(args, "markdown", False))


def _cmd_mythril_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.mythril_analysis import (
        run_mythril_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    triage_dir = output_dir / "p3_automated_triage"

    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    threat_model = _load_json(
        args.threat_model,
        output_dir / "p2_threat_modeling" / "threat-model.json",
        None,
        "threat-model.json",
    )

    result = run_mythril_analysis(
        repo, scope, fingerprint, attack_surface, threat_model,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
        max_targets=args.max_targets,
        timeout_per_target=args.timeout_per_target,
    )

    # Merge into existing static-analysis.json if present, mirroring the sibling
    # sub-steps: this pass contributes one run, it does not own the artifact.
    sa_path = triage_dir / "static-analysis.json"
    sa_path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict = {}
    if sa_path.is_file():
        try:
            existing = json.loads(sa_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    merged = existing.copy()
    merged["runs"] = _merged_sa_runs(existing, result.to_dict())
    if result.notes:
        prev_notes = merged.get("notes", "")
        merged["notes"] = (
            f"{prev_notes}; {result.notes}".strip("; ") if prev_notes else result.notes
        )
    _emit(sa_path, merged, markdown=getattr(args, "markdown", False))


def _cmd_triage_output(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.triage_output import (
        run_triage_output,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    triage_dir = output_dir / "p3_automated_triage"

    triage = _load_json(
        args.triage, triage_dir / "triage.json", None, "triage.json",
    )

    result = run_triage_output(
        triage,
        # The declarative ruleset's verdicts drive the queue instead of sitting
        # beside it as a parallel opinion. (#3315)
        correlation=_read_json_or_none(triage_dir / "correlation.json"),
        output_dir=triage_dir,
    )

    triage_path = triage_dir / "triage.json"
    triage_path.parent.mkdir(parents=True, exist_ok=True)
    stamp = _stamped("triage_output", output_dir, result.to_dict())
    _emit(triage_path, stamp, markdown=getattr(args, "markdown", False))

    # `triage.json` is written FIRST and the synthesis is best-effort after it:
    # the queue is the artifact p4 cannot proceed without, and a synthesis that
    # raises on an odd upstream must not take it down. (#3482)
    _run_phase3_synthesis(output_dir, result.to_dict(), stamp, repo=repo)


def _run_phase3_synthesis(
    output_dir: Path, triage: dict, stamp: dict, *, repo: Path | None = None,
) -> None:
    """Write ``phase3-synthesis.json`` beside ``triage.json``. (#3482)

    Shared by the CLI handler and the MCP tool so the two cannot drift; the
    parity test checks the declared filenames appear in each handler, not that
    they read them the same way, and this producer has seven of them.

    The gate stamp is carried onto the synthesis as well as onto
    ``triage.json``. That is what keeps this fix from being worse than the bug:
    a synthesis built on absent upstreams would otherwise ship
    ``reviewPriorityQueue: []``, `review_workspace` would stop degrading, and
    `prepare_finding_proposals` would take an empty queue as authoritative
    instead of saying it had none. ``artifact_incompleteness`` propagates the
    stamp, so an incomplete synthesis still reaches p4 as incomplete.
    """
    from audit_core.phases.p3_automated_triage.triage_output import (
        run_phase3_synthesis,
    )

    p1 = output_dir / "p1_fingerprinting"
    p2 = output_dir / "p2_threat_modeling"
    p3 = output_dir / "p3_automated_triage"
    synthesis = run_phase3_synthesis(
        triage,
        _read_json_or_none(p3 / "static-analysis.json") or {},
        _read_json_or_none(p3 / "known-exploit-matches.json") or {},
        _read_json_or_none(p3 / "coverage-analysis.json") or {},
        _read_json_or_none(p2 / "threat-model.json") or {},
        _read_json_or_none(p2 / "invariants.json") or {},
        _read_json_or_none(p1 / "value-flow.json") or {},
        graph_analysis=_read_json_or_none(p1 / "graph-analysis.json"),
        output_dir=p3,
        repo=repo,
    )
    if INCOMPLETE_KEY in stamp:
        synthesis[INCOMPLETE_KEY] = stamp[INCOMPLETE_KEY]
    # `run_phase3_synthesis` already wrote the artifact; re-emit so the stamp
    # lands and so the file goes through the same writer as every other one.
    _emit(p3 / "phase3-synthesis.json", synthesis, markdown=False)


def _cmd_fp_classification(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.fp_classification import (
        run_fp_classification,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    triage_dir = output_dir / "p3_automated_triage"

    triage = _load_json(
        args.triage, triage_dir / "triage.json", None, "triage.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_fp_classification(
        triage, fingerprint, actors,
        threat_model=threat_model,
        output_dir=triage_dir,
        repo=repo,
    )

    triage_path = triage_dir / "triage.json"
    triage_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(triage_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_cross_referencing(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        run_cross_referencing,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    triage_dir = output_dir / "p3_automated_triage"

    triage = _load_json(
        args.triage, triage_dir / "triage.json", None, "triage.json",
    )
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    custom_rules: list[dict] | None = None
    if args.custom_rules and args.custom_rules.exists():
        try:
            custom_rules = json.loads(args.custom_rules.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read custom rules: {exc}", file=sys.stderr)

    recon = _load_json(
        args.recon, fp_dir / "recon.json", None, "recon.json",
    )
    invariants = _load_json(
        args.invariants, tm_dir / "invariants.json", None, "invariants.json",
    )

    result = run_cross_referencing(
        triage, threat_model, attack_surface, fingerprint,
        repo=repo,
        custom_rules=custom_rules,
        recon=recon,
        invariants=invariants,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
    )

    triage_path = triage_dir / "triage.json"
    triage_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(triage_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_triage_workflow(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.triage_workflow import (
        run_triage_workflow,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    triage_dir = output_dir / "p3_automated_triage"

    static_analysis = _load_json(
        args.static_analysis, triage_dir / "static-analysis.json",
        None, "static-analysis.json",
    )
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    # scope.json outranks the test/mock path guess: it dismissed 1732 of 1732
    # findings on a project whose audited contracts live under `test/`. (#3514)
    scope = _load_json(
        getattr(args, "scope", None),
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )
    result = run_triage_workflow(
        static_analysis, threat_model, fingerprint, attack_surface,
        output_dir=triage_dir, scope=scope, repo=repo,
    )

    triage_path = triage_dir / "triage.json"
    triage_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(triage_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_correlate(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.correlation_rules import (
        run_correlation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    triage_dir = output_dir / "p3_automated_triage"
    static_analysis = _load_json(
        args.static_analysis, triage_dir / "static-analysis.json",
        None, "static-analysis.json",
    )
    threat_model = _load_json(
        args.threat_model, output_dir / "p2_threat_modeling" / "threat-model.json",
        None, "threat-model.json",
    )
    # The triage rows carry the true-positive answer (row 3.8) the ruleset
    # reads as a per-finding fact; absent, or with the model off, nothing
    # changes. (#3822)
    triage_rows = _load_json(None, triage_dir / "triage.json", None, "triage.json")
    result = run_correlation(static_analysis or None, threat_model or None,
                             triage=triage_rows or None)
    _emit(triage_dir / "correlation.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_taint_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.taint_datalog import run_taint_scan

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    triage_dir = output_dir / "p3_automated_triage"
    # Sources/sinks were accepted by run_taint_scan from the start but exposed by
    # neither entrypoint, so every real run had nothing to join and could not flag
    # a flow even in principle. (#3301)
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        TaintSpecError,
        normalise_taint_spec,
    )

    spec: object = None
    if getattr(args, "taint_spec", None):
        spec = _load_required_json(args.taint_spec, "taint spec")
    elif getattr(args, "source", None) or getattr(args, "sink", None):
        spec = {"sources": list(args.source or []), "sinks": list(args.sink or [])}
    try:
        sources, sinks = normalise_taint_spec(spec)
    except TaintSpecError as exc:
        sys.exit(f"error: {exc}")
    result = run_taint_scan(
        repo, sources=sources or None, sinks=sinks or None,
        skip_tools=getattr(args, "skip_tools", False),
    )
    _emit(triage_dir / "taint.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_solql_query(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.solql_query import (
        fold_into_static_analysis,
        run_solql_query,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    triage_dir = output_dir / "p3_automated_triage"
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json",
        "scope.json",
    )
    result = run_solql_query(repo, scope=scope or None)
    _emit(triage_dir / "solql.json",
          _stamped("solql_query", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))
    # The declarative rows fold into the shared p3 artefact, so they reach
    # triage and severity by the path every other detector already uses. (#3367)
    sa_path = triage_dir / "static-analysis.json"
    _emit(sa_path, fold_into_static_analysis(
        _read_json_or_none(sa_path), result, repo))


def _cmd_negative_space(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.negative_space_family import (
        fold_into_static_analysis,
        run_negative_space,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    triage_dir = output_dir / "p3_automated_triage"
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json",
        "scope.json",
    )
    completeness = _load_json(
        args.value_flow_completeness,
        output_dir / "p1_fingerprinting" / "value-flow-completeness.json",
        None, "value-flow-completeness.json",
    )
    result = run_negative_space(
        repo, scope=scope or None, value_flow_completeness=completeness or None)
    _emit(triage_dir / "negative-space.json",
          _stamped("negative_space", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))
    sa_path = triage_dir / "static-analysis.json"
    _emit(sa_path, fold_into_static_analysis(
        _read_json_or_none(sa_path), result, repo))


def _cmd_rule_equivalence(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.rule_equivalence import run_rule_equivalence

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    result = run_rule_equivalence()
    # No `_stamped` wrapper: the spec is GATE_NONE because the harness has no
    # upstream artifact to run short of, so there is no degrade stamp to write.
    _emit(output_dir / "p0_scoping" / "rule-equivalence.json",
          result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_viz_arch_extraction(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.viz_arch_extraction import (
        run_viz_arch_extraction,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    triage_dir = output_dir / "p3_automated_triage"

    scope = _load_json(args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json")
    existing_viz = _load_json(
        args.existing_viz, fp_dir / "visualizations.json",
        triage_dir / "visualizations.json", "visualizations.json",
    )

    result = run_viz_arch_extraction(
        repo, scope, existing_viz,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
    )

    viz_path = triage_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(viz_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_standard_static_analyzers(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        run_standard_static_analyzers,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    triage_dir = output_dir / "p3_automated_triage"

    scope = _load_json(args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json")
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    environment = _load_json(
        None, fp_dir / "environment.json", None, "environment.json",
    )

    result = run_standard_static_analyzers(
        repo, scope, fingerprint, attack_surface, threat_model,
        environment=environment,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
    )

    sa_path = triage_dir / "static-analysis.json"
    sa_path.parent.mkdir(parents=True, exist_ok=True)
    # Merge rather than overwrite: the source-level ``*_scan`` detectors fold their
    # rows into this same artefact, and writing ``result.to_dict()`` wholesale threw
    # away all 65 of them whenever the analyzers ran after ``scan_all``. (#3290)
    from audit_core.phases.p3_automated_triage._sa_merge import merge_into

    existing = _load_json(None, sa_path, None, "static-analysis.json") if sa_path.exists() else None
    _emit(
        sa_path,
        merge_into(existing, result.to_dict()),
        markdown=getattr(args, "markdown", False),
    )


def _cmd_custom_pattern_matching(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        run_custom_pattern_matching,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"
    triage_dir = output_dir / "p3_automated_triage"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    threat_model = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    detectors = []
    if args.slither_detectors:
        detectors = [d.strip() for d in args.slither_detectors.split(",") if d.strip()]

    result = run_custom_pattern_matching(
        repo, fingerprint, attack_surface, threat_model,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
        semgrep_rules_dir=args.semgrep_rules_dir,
        custom_slither_detectors=detectors or None,
    )

    # Merge into existing static-analysis.json if present
    sa_path = triage_dir / "static-analysis.json"
    sa_path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict = {}
    if sa_path.is_file():
        try:
            existing = json.loads(sa_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    merged_runs = _merged_sa_runs(existing, result.to_dict())
    merged_rule_sets = existing.get("customRuleSets", []) + result.to_dict().get("customRuleSets", [])
    merged = existing.copy()
    merged["runs"] = merged_runs
    merged["customRuleSets"] = merged_rule_sets
    if result.notes:
        prev_notes = merged.get("notes", "")
        merged["notes"] = f"{prev_notes}; {result.notes}".strip("; ") if prev_notes else result.notes
    _emit(sa_path, merged, markdown=getattr(args, "markdown", False))


def _cmd_rounding_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.rounding_scan import (
        fold_into_static_analysis,
        scan_repo,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    sa_path = output_dir / "p3_automated_triage" / "static-analysis.json"
    existing = _read_json_or_none(sa_path)

    data = fold_into_static_analysis(existing, scan_repo(repo))
    _emit(sa_path, data, markdown=getattr(args, "markdown", False))


def _fold_scan_into_static_analysis(
    args: argparse.Namespace, findings, tool: str, *, limitation: str = "",
) -> None:
    from audit_core.phases.p3_automated_triage._sa_merge import (
        merge_runs,
        stamp_coverage_limitation,
    )
    from audit_core.phases.p3_automated_triage.token_signature_scan import (
        fold_into_static_analysis,
    )

    output_dir = (
        args.output_dir.resolve() if args.output_dir
        else default_output_dir(args.repo.resolve())
    )
    sa_path = output_dir / "p3_automated_triage" / "static-analysis.json"
    existing = _read_json_or_none(sa_path)
    data = fold_into_static_analysis(
        existing, findings, tool, args.repo.resolve())
    # The fold APPENDS, so re-running one detector left the artefact holding
    # both its rows: the analyzer sweep learned to replace by tool in #3290 /
    # #3313, and the uniform `*-scan` path never did. That is not a cosmetic
    # duplicate — a mid-run fix re-run keeps the PRE-fix row beside the new one,
    # with the pre-fix `coverageLimitation` still asserting why the detector was
    # silent, and every consumer that sums a tool's findings counts both.
    # `merge_runs` collapses by tool with the most recent row winning. (#3733)
    data["runs"] = merge_runs(data.get("runs") or [], [])
    data["runs"] = stamp_coverage_limitation(
        data.get("runs") or [], tool, limitation)
    _emit(sa_path, data)


def _cmd_process_defect_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.process_defect_scan import scan_repo

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir
        else default_output_dir(repo)
    )
    # Pull the Phase 0 intake gate (36.1–36.3) and the 4.15 spec-conformance lane
    # (36.4) from the audit output when they have already run; the source-derived
    # rows (36.5 / 36.6) are always available from the repo.
    readiness = None
    intake_path = output_dir / "p0_scoping" / "intake.json"
    if intake_path.is_file():
        try:
            readiness = json.loads(intake_path.read_text()).get(
                "documentationReadiness")
        except (json.JSONDecodeError, OSError):
            readiness = None
    blr = None
    blr_path = output_dir / "p4_manual_review" / "business-logic-review.json"
    if blr_path.is_file():
        try:
            blr = json.loads(blr_path.read_text())
        except (json.JSONDecodeError, OSError):
            blr = None
    _fold_scan_into_static_analysis(
        args,
        # See the MCP twin: without `output_dir` the provenance rows point at
        # `audit-output/p0_scoping/intake.json`, which resolves to nothing under
        # the sibling output default. (#3652)
        scan_repo(repo, readiness=readiness, business_logic_review=blr,
                  output_dir=output_dir),
        "process-defect-scan",
    )


def _cmd_attribution(args: argparse.Namespace) -> None:
    from audit_core.attribution import run_attribution

    roots = [p.expanduser().resolve() for p in args.runs]
    for root in roots:
        if not root.is_dir():
            sys.exit(f"error: {root} is not a directory")
    out = args.output_dir.resolve() if args.output_dir else roots[0]
    _emit(out / "attribution.json", run_attribution(roots),
          markdown=getattr(args, "markdown", False))


def _cmd_scan_all(args: argparse.Namespace) -> None:
    from audit_core.phase_closure import record_pass_seconds
    from audit_core.phases.p3_automated_triage._sa_merge import scope_beside
    from audit_core.phases.p3_automated_triage.scan_all import (
        fold_into_static_analysis,
        scan_repo,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    sa_path = output_dir / "p3_automated_triage" / "static-analysis.json"
    existing = _read_json_or_none(sa_path)
    # The engagement's scope, read beside the artefact this writes. The 64
    # detectors used to be handed the whole `contracts/` tree, so they scanned
    # the contracts scope.json excludes and `_emit`'s post-filter -- the last
    # line of defence -- could not see them either. (#3723)
    seconds: dict[str, float] = {}
    _emit(sa_path, fold_into_static_analysis(
        existing, scan_repo(repo, scope_beside(sa_path), seconds=seconds), repo))
    record_pass_seconds(output_dir, seconds)


def _cmd_detector_benchmark(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.detector_benchmark import (
        format_report,
        run_benchmark,
    )

    result = run_benchmark()
    print(format_report(result))
    if args.output_dir:
        out = args.output_dir.resolve() / "detector-benchmark.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        write_text(out, json.dumps(result.to_dict(), indent=2))
        print(f"\nwrote {out}")


def _cmd_token_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.token_signature_scan import (
        scan_repo_tokens,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    _fold_scan_into_static_analysis(args, scan_repo_tokens(repo), "token-scan")


def _cmd_signature_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.token_signature_scan import (
        scan_repo_signatures,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    _fold_scan_into_static_analysis(args, scan_repo_signatures(repo), "signature-scan")


def _cmd_reentrancy(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.reentrancy_pass import (
        fold_into_static_analysis,
        graph_facts_from_artefact,
        scan_repo,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )

    graph = _load_json(
        args.graph_analysis,
        output_dir / "p1_fingerprinting" / "graph-analysis.json",
        None,
        "graph-analysis.json",
    )
    facts = graph_facts_from_artefact(graph) if graph else None
    # Fall back to the source scan when the graph carries no external-call facts.
    if facts is not None and not facts.external_call_functions:
        facts = None

    sa_path = output_dir / "p3_automated_triage" / "static-analysis.json"
    existing = _read_json_or_none(sa_path)

    data = fold_into_static_analysis(existing, scan_repo(repo, facts))
    _emit(sa_path, data, markdown=getattr(args, "markdown", False))


def _cmd_coverage_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.coverage_analysis import (
        run_coverage_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    triage_dir = output_dir / "p3_automated_triage"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    result = run_coverage_analysis(
        repo, fingerprint, attack_surface,
        output_dir=triage_dir,
        skip_tools=args.skip_tools,
    )

    cov_path = triage_dir / "coverage-analysis.json"
    cov_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(cov_path, result, markdown=getattr(args, "markdown", False))


def _cmd_doc_recon(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.doc_recon import run_doc_recon

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"

    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )

    result = run_doc_recon(
        repo, scope, fingerprint,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    recon_path = fp_dir / "recon.json"
    recon_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(recon_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_test_prep(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.automated_test_prep import (
        run_automated_test_prep,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    p0_dir = output_dir / "p0_scoping"
    p5_dir = output_dir / "p5_dynamic_analysis"

    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    provenance = _load_json(
        args.provenance, p0_dir / "provenance.json", None, "provenance.json",
    )

    # The per-contract ERC list the ERC-4626 scaffold branch needs lives on
    # attack-surface.json, not the fingerprint (#1119/#2281).
    attack_surface = _load_json(
        None, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    result = run_automated_test_prep(
        repo, scope, fingerprint, provenance,
        output_dir=p5_dir,
        skip_tools=args.skip_tools,
        attack_surface=attack_surface,
    )

    tp_path = p5_dir / "test-prep.json"
    tp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(tp_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_test_workspace(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
        run_semi_automated_testing,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    p2_dir = output_dir / "p2_threat_modeling"
    p4_dir = output_dir / "p4_manual_review"
    p5_dir = output_dir / "p5_dynamic_analysis"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    test_prep = _load_json(
        args.test_prep, p5_dir / "test-prep.json", None, "test-prep.json",
    )
    invariants_json = _load_json(
        args.invariants, p2_dir / "invariants.json", None, "invariants.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )
    findings = _load_json(
        args.findings, p4_dir / "findings.json", None, "findings.json",
    )
    # Phase 4 suspicious sites (suspicious-sites.json) — the unconfirmed-but-
    # worth-fuzzing set; fed to 5B.2 as fuzz targets (S4_2 → S5 edge). Degrades
    # to {} when absent. (#1257)
    suspicious_sites = _load_json(
        None, p4_dir / "suspicious-sites.json", None, "suspicious-sites.json",
    )
    # framework lives on environment.json/scope.json; topRiskContracts and
    # asyncBoundaries live on attack-surface.json — not the fingerprint (#1112/#1119/#1127)
    environment = _load_json(
        None, fp_dir / "environment.json", None, "environment.json",
    )
    scope = _load_json(
        None, output_dir / "p0_scoping" / "scope.json", None, "scope.json",
    )
    attack_surface = _load_json(
        None, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    result = run_semi_automated_testing(
        repo, fingerprint, test_prep, invariants_json, threat_model,
        findings=findings,
        output_dir=p5_dir,
        skip_tools=args.skip_tools,
        attack_surface=attack_surface or None,
        environment=environment or None,
        scope=scope or None,
        suspicious_sites=suspicious_sites or None,
        # tokenSurface lives on value-flow.json, not the fingerprint; without it
        # the token/ETH adversarial-mock branch is dead. (#2287)
        value_flow=_load_json(
            None, fp_dir / "value-flow.json", None, "value-flow.json") or None,
    )

    tw_path = p5_dir / "test-workspace.json"
    tw_path.parent.mkdir(parents=True, exist_ok=True)
    # Preserve a prior gen_invariants family-gap verdict: the documented order
    # runs 5B before this, and a wholesale rebuild dropped it. (#3279)
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import merge_workspace

    prior = _load_json(None, tw_path, None, "test-workspace.json") if tw_path.is_file() else None
    _emit(tw_path, merge_workspace(prior, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_monotonicity(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p3_automated_triage.monotonicity_analysis import (
        run_monotonicity,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    result = run_monotonicity(gather_sources(repo))
    _emit(output_dir / "p3_automated_triage" / "monotonicity.json",
          result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_concolic_seeds(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.concolic_seeds import (
        coverage_sources,
        run_concolic_seeds,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    # `--coverage` still points at an explicit file; without it `coverage_sources`
    # walks, in order, p8_reporting/coverage.json (absent in a correctly ordered
    # run, since the dashboard is a phase-8 tool and this is a phase-5 one),
    # p3_automated_triage/coverage-analysis.json and
    # p4_manual_review/review-workspace.json -- the two artefacts the dashboard
    # reduces, which are on disk before p5 opens. (#3432)
    coverage = _load_json(args.coverage, None, None, "coverage.json") \
        if args.coverage else None
    fallback = coverage_sources(
        output_dir, lambda p: _load_json(None, p, None, p.name) or None)
    # None and [] are different: None is "no history was supplied", which the
    # producer reports as `no-history` rather than as a plateau that did not
    # happen. Only an explicit flag produces a list. (#3367, #2112)
    history = None
    if args.coverage_history is not None:
        history = [
            int(x) for x in str(args.coverage_history).split(",")
            if x.strip().lstrip("-").isdigit()
        ]
    result = run_concolic_seeds(
        coverage or None, gather_sources(repo),
        coverage_history=history, fallback_coverage=fallback,
        previous=_load_json(None, p5_dir / "concolic-seeds.json", None,
                            "concolic-seeds.json") or None,
        skip_tools=args.skip_tools,
    )
    _emit(p5_dir / "concolic-seeds.json",
          _stamped("concolic_seeds", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_derive_invariants(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
        run_invariant_derivation,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_samples import (
        derivation_supply,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    fingerprint = _load_json(
        args.fingerprint, output_dir / "p1_fingerprinting" / "fingerprint.json",
        None, "fingerprint.json")
    value_flow = _load_json(
        args.value_flow, output_dir / "p1_fingerprinting" / "value-flow.json",
        None, "value-flow.json")
    scope = _load_json(
        None, output_dir / "p0_scoping" / "scope.json", None, "scope.json")
    visualizations = _load_json(
        None, output_dir / "p1_fingerprinting" / "visualizations.json", None,
        "visualizations.json")
    fork_delta = _load_json(
        None, output_dir / "p1_fingerprinting" / "fork-delta.json", None,
        "fork-delta.json")
    sources = gather_sources(repo)
    supply, writes, seeds, changed = derivation_supply(
        repo, output_dir, sources, scope=scope, visualizations=visualizations,
        fork_delta=fork_delta,
        rpc_url=getattr(args, "rpc_url", "") or "",
        blocks=getattr(args, "block", None) or [],
        tx_hashes=getattr(args, "tx", None) or [],
        skip_tools=getattr(args, "skip_tools", False),
    )
    result = run_invariant_derivation(
        repo, sources, fingerprint, value_flow,
        state_samples=list(supply.samples) or None,
        ordered_samples=supply.ordered,
        seeds=seeds,
        writes_by_function=writes,
        sample_provenance=supply.to_dict(),
        changed_surface=changed,
        output_dir=p5_dir,
    )
    _emit(p5_dir / "invariant-derivation.json",
          _stamped("derive_invariants", output_dir, result.to_dict()),
          markdown=True)


def _cmd_consolidate_invariants(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
        run_consolidate_invariants,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    p2 = output_dir / "p2_threat_modeling"
    sources = {
        "invariants": _load_json(
            args.invariants, p2 / "invariants.json", None, "invariants.json"),
        "expected_policies": _load_json(
            args.expected_policies, p2 / "expected-policies.json", None,
            "expected-policies.json"),
        "assumption_liveness": _load_json(
            None, p2 / "assumption-liveness.json", None,
            "assumption-liveness.json"),
        "composability_assumptions": _load_json(
            None, output_dir / "p1_fingerprinting" / "composability-assumptions.json",
            None, "composability-assumptions.json"),
        "untested_invariants": _load_json(
            args.untested_invariants,
            output_dir / "p4_manual_review" / "untested-invariants.json", None,
            "untested-invariants.json"),
        "invariant_derivation": _load_json(
            None, p5_dir / "invariant-derivation.json", None,
            "invariant-derivation.json"),
        # The design-to-code lowering (#3355): without a reader here it would be
        # another producer with no consumer, the failure the model-checking track
        # spent a whole generation in.
        "temporal_invariants": _load_json(
            None, p5_dir / "temporal-invariants.json", None,
            "temporal-invariants.json"),
        # Empty on a first pass (p6 runs later) and populated on a re-run, which
        # is when the proven-violable set matters — as a regression suite.
        "validated_findings": _load_json(
            args.validated_findings,
            output_dir / "p6_exploit_development" / "validated-findings.json",
            None, "validated-findings.json"),
        # Confirmed findings become properties that carry an expression; the
        # source text is what the structural family is instantiated against.
        "findings": _load_json(
            None, output_dir / "p4_manual_review" / "findings.json", None,
            "findings.json"),
        "source_text": "\n".join(t for _p, t in gather_sources(repo)),
        # Defence in depth for #3506: the apply RECEIPT carries the expressions
        # even when the write-back to invariants.json regressed. Two independent
        # failures had to line up, and each is silent alone. (#3526)
        "invariant_expression_apply": _load_json(
            None,
            output_dir / "p2_threat_modeling" / "invariant-expression-apply.json",
            None, "invariant-expression-apply.json"),
    }
    result = run_consolidate_invariants(repo, sources, output_dir=p5_dir)
    _emit(p5_dir / "invariants-consolidated.json", result.to_dict(), markdown=True)


def _cmd_invariant_discharge(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
        run_invariant_discharge,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    derivation = _load_json(
        args.derivation, p5_dir / "invariant-derivation.json",
        None, "invariant-derivation.json")
    # A second candidate source: the structural families, keyed on what the
    # contract is MADE OF rather than which protocol it resembles. The
    # shape-keyed derivation leaves 79% of real targets with zero candidates, so
    # z3 sat idle on four out of five audits while reporting "available, ran".
    # (#3310)
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    _srcs = gather_sources(repo)
    _primary = max(
        (t for _p, t in _srcs), key=len, default="",
    ) if _srcs else ""
    # The callee guarantees (#3364) that replace the opaque-call fresh real, so
    # a candidate whose truth depends on an external call can be decided under a
    # named trust assumption instead of landing contingent. Absent, the
    # abstraction is exactly the pre-#3365 one. (#3365)
    contracts = _load_json(
        None, p5_dir / "interface-contracts.json", None,
        "interface-contracts.json")
    result = run_invariant_discharge(
        derivation or None, _primary, interface_contracts=contracts or None)
    _emit(p5_dir / "invariant-discharge.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_interface_contracts(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.interface_contracts import (
        run_interface_contracts,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1_dir = output_dir / "p1_fingerprinting"
    p2_dir = output_dir / "p2_threat_modeling"
    p5_dir = output_dir / "p5_dynamic_analysis"
    composability = _load_json(
        args.composability, p1_dir / "composability-assumptions.json", None,
        "composability-assumptions.json")
    value_flow = _load_json(
        None, p1_dir / "value-flow.json", None, "value-flow.json")
    token_compatibility = _load_json(
        None, p1_dir / "token-compatibility.json", None,
        "token-compatibility.json")
    assumption_liveness = _load_json(
        None, p2_dir / "assumption-liveness.json", None,
        "assumption-liveness.json")
    threat_model = _load_json(
        None, p2_dir / "threat-model.json", None, "threat-model.json")
    # Auditor-authored, not phase output: absent is the normal state on a run
    # where nobody declared a callee guarantee.
    overrides = _load_json(
        None, p5_dir / "interface-contract-overrides.json", None,
        "interface-contract-overrides.json")
    result = run_interface_contracts(
        repo,
        composability=composability or None, value_flow=value_flow or None,
        token_compatibility=token_compatibility or None,
        assumption_liveness=assumption_liveness or None,
        threat_model=threat_model or None, overrides=overrides or None,
    )
    _emit(p5_dir / "interface-contracts.json",
          _stamped("interface_contracts", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_bridge_contracts(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.bridge_contracts import (
        run_bridge_contracts,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p2_dir = output_dir / "p2_threat_modeling"
    p5_dir = output_dir / "p5_dynamic_analysis"
    lifecycle = _load_json(
        None, p2_dir / "message-lifecycle.json", None, "message-lifecycle.json")
    code_scan = _load_json(
        None, p2_dir / "cross-chain-code-scan.json", None,
        "cross-chain-code-scan.json")
    oapp = _load_json(
        None, p2_dir / "oapp-integration-misuse.json", None,
        "oapp-integration-misuse.json")
    result = run_bridge_contracts(
        message_lifecycle=lifecycle or None,
        cross_chain_code_scan=code_scan or None,
        oapp_integration=oapp or None,
    )
    _emit(p5_dir / "bridge-interface-contracts.json",
          _stamped("bridge_contracts", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_bugbench(args: argparse.Namespace) -> None:
    from audit_core.bugbench import run_bugbench

    gt: Path = args.ground_truth.resolve()
    if not gt.is_dir():
        sys.exit(f"error: {gt} is not a directory")
    runs_root: Path = args.runs.resolve()
    if not runs_root.is_dir():
        sys.exit(f"error: {runs_root} is not a directory")
    # One subdirectory per corpus target, each an audit-output tree. A target
    # with no directory is reported as *not scored*, never as 0% recall.
    runs = {p.name: p for p in sorted(runs_root.iterdir()) if p.is_dir()}
    if args.targets:
        wanted = {t.strip() for t in args.targets.split(",") if t.strip()}
        runs = {k: v for k, v in runs.items() if k in wanted}
    out_dir = args.output_dir.resolve() if args.output_dir else runs_root
    thresholds = tuple(
        float(t) for t in (args.thresholds or "0.3,0.5,0.7").split(",") if t.strip()
    )
    result = run_bugbench(gt, runs, probability_field=args.probability_field or None,
                          thresholds=thresholds)
    _emit(out_dir / "bugbench.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_runner_doctor(args: argparse.Namespace) -> None:
    from audit_core.runner_doctor import format_report, run_runner_doctor

    result = run_runner_doctor(offline=not args.online)
    print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_report(result))
    if not result["ok"]:
        sys.exit(1)


def _cmd_reviewer_cards(args: argparse.Namespace) -> None:
    from audit_core.reviewer_cards import ARTIFACT, run_reviewer_cards

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    out = args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    try:
        result = run_reviewer_cards(out, engagement=args.engagement or repo.name)
    except (OSError, ValueError) as exc:
        sys.exit(f"error: {exc}")
    _emit(out / ARTIFACT, result, markdown=False)


def _cmd_reviewer_decisions(args: argparse.Namespace) -> None:
    import os

    from audit_core.reviewer_decisions import KEY_VARIABLE, run_reviewer_decisions

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    trusted = args.trusted_key or os.environ.get(KEY_VARIABLE, "")
    if not trusted:
        sys.exit(f"error: name the key that Modulo signs with, by --trusted-key or {KEY_VARIABLE}")
    out = args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    receipts = _load_required_json(args.receipts, "receipts")
    try:
        result = run_reviewer_decisions(out, receipts, trusted=trusted,
                                        engagement=args.engagement or repo.name)
    except (OSError, ValueError) as exc:
        sys.exit(f"error: {exc}")
    print(json.dumps(result, indent=2))


def _cmd_token_usage(args: argparse.Namespace) -> None:
    from audit_core.token_usage import ARTIFACT, run_token_usage

    missing = [str(p) for p in args.transcripts if not p.exists()]
    if missing:
        sys.exit(f"error: no such transcript: {', '.join(missing)}")
    prices = None
    if args.prices:
        prices = _read_json_or_none(args.prices)
        if not isinstance(prices, dict):
            sys.exit(f"error: {args.prices} is not a JSON object of prices per model")
    result = run_token_usage([p.resolve() for p in args.transcripts],
                             since=args.since, until=args.until, prices=prices)
    _emit(args.output_dir.resolve() / ARTIFACT, result, markdown=False)


def _cmd_release_benchmark(args: argparse.Namespace) -> None:
    from audit_core.artifact_io import atomic_write_text
    from audit_core.release_benchmark import (
        format_result,
        load_history,
        record,
        run_release_benchmark,
    )

    for folder in (args.ground_truth, args.runs):
        if not folder.is_dir():
            sys.exit(f"error: {folder} is not a directory")
    try:
        history = load_history(args.history) if args.history else []
    except (OSError, ValueError) as exc:
        sys.exit(f"error: {exc}")
    result = run_release_benchmark(
        args.ground_truth.resolve(),
        {p.name: p for p in sorted(args.runs.resolve().iterdir()) if p.is_dir()},
        release=args.release, surface=args.surface, history=history)
    out_dir = (args.output_dir or args.runs).resolve()
    _emit(out_dir / "release-benchmark.json", result, markdown=False)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as f:
            f.write(format_result(result))
    if result.get("skippedReason"):
        sys.exit(f"error: {result['skippedReason']}")
    if args.record:
        if not args.history:
            sys.exit("error: --record needs --history")
        atomic_write_text(args.history, json.dumps(record(history, result), indent=1) + "\n")
    if args.check and result["comparison"]["status"] in ("regressed", "not-comparable"):
        sys.exit(f"error: benchmark {result['comparison']['status']} against "
                 f"{result['comparison']['against']}")


def _cmd_metamorphic(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _concrete_contracts,
        extract_entry_points,
    )
    from audit_core.phases.p5_dynamic_analysis.metamorphic import (
        run_metamorphic_harness,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    best: tuple[str, str, str] | None = None
    best_count = -1
    for path, text in gather_sources(repo):
        for contract in _concrete_contracts(text):
            if args.target and contract != args.target:
                continue
            eps = extract_entry_points(text, contract)
            n = sum(1 for e in eps if e.mutability not in ("view", "pure"))
            if n > best_count:
                best_count, best = n, (path, contract, text)
    path, contract, text = best or ("", "", "")
    result = run_metamorphic_harness(
        repo, target_contract=contract, import_path=path, source_text=text,
        # replay-idempotence reuses p2's terminal-state transitions as
        # consume-once markers rather than re-deriving lifecycle state. Absent,
        # its own source scan is the fallback. (#3359)
        state_machine=_read_json_or_none(
            output_dir / "p2_threat_modeling" / "state-machine-analysis.json",
        ),
        families=[r.strip() for r in args.relation.split(",") if r.strip()]
        if args.relation else None,
        enabled=args.enable, execute=args.run, skip_tools=args.skip_tools,
    )
    _emit(output_dir / "p5_dynamic_analysis" / "metamorphic.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_differential_harness(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.differential_harness import (
        differential_from_repo,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    p1_dir = output_dir / "p1_fingerprinting"
    # The token-compatibility matrix routes which weird-token dimensions apply;
    # without it every dimension runs blindly (#3302). It lives in the dedicated
    # token-compatibility.json and, identically, inside composability.json —
    # only the aggregate was read, so an auditor who ran the single
    # `token-compatibility-matrix` tool got no routing at all. Hand both to the
    # harness and let `resolve_token_compat` pick. (#3391)
    result = differential_from_repo(
        repo, gather_sources(repo),
        # The point of a differential is running IDENTICAL sequences against
        # different tokens, so the sequences p2 enumerated belong here. (#3320)
        seeds=_read_json_or_none(p5_dir / "scenario-seeds.json"),
        token_compat=_read_json_or_none(p1_dir / "token-compatibility.json"),
        composability=_read_json_or_none(p1_dir / "composability.json"),
        target_name=args.target,
        execute=args.run,
        skip_tools=args.skip_tools,
    )
    # GATE_DEGRADE via the one-of matrix group (#3400): stamped only when
    # NEITHER token-compatibility.json nor composability.json is present.
    _emit(p5_dir / "differential-harness.json",
          _stamped("differential_harness", output_dir, result),
          markdown=getattr(args, "markdown", False))


def _cmd_reference_differential(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.reference_differential import (
        run_reference_differential,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    result = run_reference_differential(
        repo, gather_sources(repo), target_name=args.target,
        execute=args.run, skip_tools=args.skip_tools,
    )
    _emit(output_dir / "p5_dynamic_analysis" / "reference-differential.json",
          result.to_dict(), markdown=True)


def _cmd_scenario_seeds(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.scenario_seeds import (
        seeds_from_repo,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    harnesses = _load_json(
        args.harnesses,
        output_dir / "p2_threat_modeling" / "scenario-harnesses.json",
        None,
        "scenario-harnesses.json",
    )
    result = seeds_from_repo(
        repo, gather_sources(repo), harnesses=harnesses, target_name=args.target,
    )
    _emit(p5_dir / "scenario-seeds.json",
          _stamped("scenario_seeds", output_dir, result),
          markdown=getattr(args, "markdown", False))


def _cmd_invariant_suite(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        run_invariant_suite,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    consolidated = _load_json(
        args.consolidated, p5_dir / "invariants-consolidated.json", None,
        "invariants-consolidated.json")
    # The discharge verdicts are an ENFORCED input, not a resource the agent may
    # remember to read: a candidate z3 proved tautological or vacuous never
    # reaches the suite. Absent (z3-less) discharge leaves the pool as it was.
    # (#3369)
    discharge = _load_json(
        args.discharge, p5_dir / "invariant-discharge.json", None,
        "invariant-discharge.json")
    result = run_invariant_suite(
        repo, consolidated, target_type=args.target_type, pragma=args.pragma,
        output_dir=p5_dir, discharge=discharge or None,
        test_dir=args.test_dir.resolve() if args.test_dir else None)
    _emit(p5_dir / "invariant-suite.json",
          _stamped("invariant_suite", output_dir, result.to_dict()),
          markdown=True)


def _cmd_halmos_check(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.halmos_harness import (
        fold_into_test_results,
        run_halmos,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"

    invariants_data = _load_formal_invariants(
        args.invariants, output_dir, "halmos-check",
    )
    result = run_halmos(
        repo,
        invariants_data=invariants_data or None,
        target_name=args.target,
        respect_primary=not getattr(args, "force", False),
        # Persist the raw halmos output under `raw/`; the skippedReason tells the
        # auditor to inspect it, which was impossible while nothing was saved.
        # (#2340)
        output_dir=p5_dir,
        skip_tools=args.skip_tools,
    )

    tr_path = p5_dir / "test-results.json"
    existing_tr = None
    if tr_path.is_file():
        try:
            existing_tr = json.loads(tr_path.read_text())
        except (json.JSONDecodeError, OSError):
            existing_tr = None
    _emit(tr_path, fold_into_test_results(existing_tr, result))


def _cmd_certora_prep(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.certora_spec import (
        fold_into_test_results,
        run_certora,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"

    invariants_data = _load_formal_invariants(
        args.invariants, output_dir, "certora-prep",
    )
    fingerprint = _load_json(
        getattr(args, "fingerprint", None),
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    # p4 verdicts: a property the manual lane already recorded as NOT holding
    # is not a proof obligation. (#3429)
    p4_dir = output_dir / "p4_manual_review"
    manual_findings = _load_json(
        None, p4_dir / "findings.json", None, "findings.json")
    untested = _load_json(
        None, p4_dir / "untested-invariants.json", None,
        "untested-invariants.json")
    result = run_certora(
        repo,
        invariants_data=invariants_data or None,
        fingerprint=fingerprint or None,
        manual_findings=manual_findings or None,
        untested_invariants=untested or None,
        target_name=args.target,
        # Persist certoraRun's console output (it carries the report URL) under
        # `raw/`; the skippedReason points at it. (#2340)
        output_dir=p5_dir,
        skip_tools=args.skip_tools,
    )

    tr_path = p5_dir / "test-results.json"
    existing_tr = None
    if tr_path.is_file():
        try:
            existing_tr = json.loads(tr_path.read_text())
        except (json.JSONDecodeError, OSError):
            existing_tr = None
    _emit(tr_path, fold_into_test_results(existing_tr, result))


def _cmd_scribble_arm(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.scribble_instrument import (
        fold_into_test_results,
        run_scribble,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"

    invariants_data = _load_formal_invariants(
        args.invariants, output_dir, "scribble-arm",
    )
    # p4 verdicts: a property the manual lane already recorded as NOT holding
    # is not a proof obligation. (#3429)
    p4_dir = output_dir / "p4_manual_review"
    manual_findings = _load_json(
        None, p4_dir / "findings.json", None, "findings.json")
    untested = _load_json(
        None, p4_dir / "untested-invariants.json", None,
        "untested-invariants.json")
    result = run_scribble(
        repo,
        invariants_data=invariants_data or None,
        manual_findings=manual_findings or None,
        untested_invariants=untested or None,
        target_name=args.target,
        skip_tools=args.skip_tools,
    )

    tr_path = p5_dir / "test-results.json"
    existing_tr = None
    if tr_path.is_file():
        try:
            existing_tr = json.loads(tr_path.read_text())
        except (json.JSONDecodeError, OSError):
            existing_tr = None
    _emit(tr_path, fold_into_test_results(existing_tr, result))


def _cmd_smtcheck(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.smtchecker import (
        fold_into_static_analysis,
        run_smtchecker,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p3_dir = output_dir / "p3_automated_triage"

    result = run_smtchecker(
        repo,
        output_dir=p3_dir,
        engine=args.engine,
        timeout=args.timeout,
        skip_tools=args.skip_tools,
        respect_primary=not getattr(args, "force", False),
    )

    sa_path = p3_dir / "static-analysis.json"
    existing = None
    if sa_path.is_file():
        try:
            existing = json.loads(sa_path.read_text())
        except (json.JSONDecodeError, OSError):
            existing = None
    _emit(sa_path, fold_into_static_analysis(existing, result))


def _cmd_formal_verify(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.formal_verify import run_formal_verify

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )

    tools = (
        [t.strip() for t in args.tools.split(",") if t.strip()]
        if args.tools else None
    )
    invariants_data = _load_formal_invariants(
        args.invariants, output_dir, "formal-verify",
    )
    summary = run_formal_verify(
        repo,
        tools=tools,
        invariants_data=invariants_data or None,
        engine=args.engine,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        target_name=getattr(args, "target", None) or "",
    )

    _print_formal_verify_table(summary)
    p5_dir = output_dir / "p5_dynamic_analysis"
    _emit(p5_dir / "formal-verification.json", summary)


def _print_formal_verify_table(summary: dict) -> None:
    """Print a per-tool availability + proven/violation-count table to stderr."""
    rows = summary.get("tools") or []
    header = f"{'tool':<10} {'available':<10} {'ran':<5} {'ok':<4} " \
             f"{'proven':<7} {'violations':<11} reason"
    print(header, file=sys.stderr)
    print("-" * len(header), file=sys.stderr)
    for row in rows:
        print(
            f"{str(row.get('tool', '')):<10} "
            f"{('yes' if row.get('available') else 'no'):<10} "
            f"{('yes' if row.get('ran') else 'no'):<5} "
            f"{('yes' if row.get('ok') else 'no'):<4} "
            f"{int(row.get('provenCount', 0)):<7} "
            f"{int(row.get('violationCount', 0)):<11} "
            f"{str(row.get('skippedReason', ''))}",
            file=sys.stderr,
        )
    counts = summary.get("counts") or {}
    print(
        f"total: {counts.get('proven', 0)} proven, "
        f"{counts.get('violations', 0)} violation(s) across "
        f"{counts.get('toolsRun', 0)} tool(s) run",
        file=sys.stderr,
    )


def _cmd_mutation_test(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
        fold_into_test_results,
        run_mutation_testing,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", None, "scope.json",
    )
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
        DEFAULT_MAX_MUTANTS,
    )
    result = run_mutation_testing(
        repo,
        scope=scope or None,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        max_per_file=args.max_per_file,
        max_mutants=(
            args.max_mutants if args.max_mutants is not None
            else DEFAULT_MAX_MUTANTS
        ),
        run_campaign=args.campaign,
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    p5_dir.mkdir(parents=True, exist_ok=True)
    _emit(
        p5_dir / "mutation-results.json", result,
        markdown=getattr(args, "markdown", False),
    )
    tr_path = p5_dir / "test-results.json"
    existing_tr = _load_json(None, tr_path, None, "test-results.json")
    _emit(tr_path, fold_into_test_results(existing_tr or None, result))


def _cmd_invariant_kill_rate(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
        DEFAULT_MAX_MUTANTS,
        run_invariant_kill_rate,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    # Path overrides go to the stamp too, not only to the loads: a run pointed
    # at a mutation plan somewhere else is not missing that input, and stamping
    # it "incomplete" would make the honest flag mean nothing.
    overrides = {
        "mutation": args.mutation,
        "suite": args.suite,
        "consolidated": args.consolidated,
    }
    result = run_invariant_kill_rate(
        repo,
        mutation=_load_json(
            args.mutation, p5_dir / "mutation-results.json", None,
            "mutation-results.json") or None,
        suite=_load_json(
            args.suite, p5_dir / "invariant-suite.json", None,
            "invariant-suite.json") or None,
        consolidated=_load_json(
            args.consolidated, p5_dir / "invariants-consolidated.json", None,
            "invariants-consolidated.json") or None,
        derivation=_load_json(
            None, p5_dir / "invariant-derivation.json", None,
            "invariant-derivation.json") or None,
        discharge=_load_json(
            None, p5_dir / "invariant-discharge.json", None,
            "invariant-discharge.json") or None,
        max_mutants=(
            args.max_mutants if args.max_mutants is not None
            else DEFAULT_MAX_MUTANTS
        ),
        skip_tools=args.skip_tools,
        output_dir=p5_dir,
    )
    _emit(p5_dir / "invariant-kill-rate.json",
          _stamped("invariant_kill_rate", output_dir, result.to_dict(),
                   overrides=overrides),
          markdown=getattr(args, "markdown", False))


def _cmd_gas_dos_test(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import (
        fold_into_test_results,
        run_gas_dos_testing,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", None, "scope.json",
    )
    result = run_gas_dos_testing(
        repo,
        scope=scope or None,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        block_gas_limit=args.block_gas_limit,
        gas_regression_tolerance_pct=args.gas_regression_tolerance_pct,
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    p5_dir.mkdir(parents=True, exist_ok=True)
    _emit(
        p5_dir / "gas-dos.json", result,
        markdown=getattr(args, "markdown", False),
    )
    tr_path = p5_dir / "test-results.json"
    existing_tr = _load_json(None, tr_path, None, "test-results.json")
    _emit(tr_path, fold_into_test_results(existing_tr or None, result))


def _cmd_incentive_sim(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.incentive_simulation import (
        fold_into_test_results,
        run_incentive_simulation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1 = output_dir / "p1_fingerprinting"
    p2 = output_dir / "p2_threat_modeling"
    fp = _load_json(
        args.fingerprint, p1 / "fingerprint.json", None, "fingerprint.json")
    params = _load_json(args.params, args.params, None, "params.json") if args.params else None
    result = run_incentive_simulation(
        repo,
        fingerprint=fp or None,
        actors=_load_json(None, p1 / "actors.json", None, "actors.json") or None,
        value_flow=_load_json(None, p1 / "value-flow.json", None, "value-flow.json") or None,
        invariants=_load_json(None, p2 / "invariants.json", None, "invariants.json") or None,
        threat_model=_load_json(None, p2 / "threat-model.json", None, "threat-model.json") or None,
        params=params or None,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    p5_dir.mkdir(parents=True, exist_ok=True)
    _emit(
        p5_dir / "incentive-simulation.json", result,
        markdown=getattr(args, "markdown", False),
    )
    tr_path = p5_dir / "test-results.json"
    existing_tr = _load_json(None, tr_path, None, "test-results.json")
    _emit(tr_path, fold_into_test_results(existing_tr or None, result))


def _cmd_fork_test(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.fork_testing import (
        fold_into_test_results,
        run_fork_testing,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0 = output_dir / "p0_scoping"
    p1 = output_dir / "p1_fingerprinting"
    scope = _load_json(args.scope, p0 / "scope.json", repo / "scope.json", "scope.json")
    dset = _load_json(
        args.deployment_set, p0 / "deployment-set.json", None, "deployment-set.json",
    )
    vf = _load_json(args.value_flow, p1 / "value-flow.json", None, "value-flow.json")
    result = run_fork_testing(
        scope or None,
        deployment_set=dset or None,
        value_flow=vf or None,
        output_dir=output_dir,
        repo=repo,
        skip_tools=args.skip_tools,
        rpc_url=args.rpc_url or "",
        block_number=args.fork_block,
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    p5_dir.mkdir(parents=True, exist_ok=True)
    _emit(p5_dir / "fork-testing.json", result, markdown=getattr(args, "markdown", False))
    tr_path = p5_dir / "test-results.json"
    existing_tr = _load_json(None, tr_path, None, "test-results.json")
    _emit(tr_path, fold_into_test_results(existing_tr or None, result))


def _cmd_test_results(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        run_manual_dynamic_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1_dir = output_dir / "p1_fingerprinting"
    p4_dir = output_dir / "p4_manual_review"
    p5_dir = output_dir / "p5_dynamic_analysis"

    test_workspace = _load_json(
        args.test_workspace, p5_dir / "test-workspace.json", None, "test-workspace.json",
    )
    findings = _load_json(
        args.findings, p4_dir / "findings.json", None, "findings.json",
    )
    untested = _load_json(
        args.untested_invariants, p4_dir / "untested-invariants.json",
        None, "untested-invariants.json",
    )
    fingerprint = _load_json(
        getattr(args, "fingerprint", None), p1_dir / "fingerprint.json",
        None, "fingerprint.json",
    )
    # framework lives on environment.json / scope.json, not the fingerprint (#1113)
    env = _load_json(None, p1_dir / "environment.json", None, "environment.json")
    scope = _load_json(None, output_dir / "p0_scoping" / "scope.json", None, "scope.json")

    scan_dirs: list[Path] = []
    if args.scan_dir:
        scan_dirs.extend(p.resolve() for p in args.scan_dir)

    result = run_manual_dynamic_analysis(
        repo, test_workspace,
        findings=findings or None,
        untested_invariants=untested or None,
        fingerprint=fingerprint or None,
        output_dir=p5_dir,
        scan_dirs=scan_dirs or None,
        environment=env or None,
        scope=scope or None,
        skip_tools=getattr(args, "skip_tools", False),
    )

    tr_path = p5_dir / "test-results.json"
    tr_path.parent.mkdir(parents=True, exist_ok=True)
    # A merge, not a reset: gas_dos_test / fork_test / mutation_test fold their
    # own summaries onto this same file, and this tool is the natural last call
    # in the phase, so writing its dict wholesale dropped whatever they had
    # already computed. (#3425)
    from audit_core.dyn_dedupe import same_observation_hints
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        preserve_sibling_summaries,
    )

    # Merge hints go on the document as written, so the indexes they name are
    # the indexes a reader sees. A no-op without TYPESAFE_API_KEY. (#3767)
    _emit(tr_path,
          same_observation_hints(
              preserve_sibling_summaries(_read_json_or_none(tr_path), result.to_dict()),
              output_dir=p5_dir),
          markdown=getattr(args, "markdown", False))


def _cmd_exploit_prep(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    fp_dir = output_dir / "p1_fingerprinting"
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p5_dir = output_dir / "p5_dynamic_analysis"
    p6_dir = output_dir / "p6_exploit_development"

    findings_json = _load_json(
        args.findings, output_dir / "p4_manual_review" / "findings.json",
        output_dir / "findings.json", "findings.json",
    )
    # Phase 4 promotions (exploit-candidates.json) — honor the p4→p6 promotion
    # edge so the reviewer's attackPath/readyForPoc annotations reach PoC
    # construction; degrades to {} (no promotions) when absent. (#1257)
    review_candidates = _load_json(
        None, output_dir / "p4_manual_review" / "exploit-candidates.json",
        None, "exploit-candidates.json",
    )
    # Phase 4 suspicious sites — each gradeable site is promoted to its own
    # candidate so it reaches the report instead of being dropped/absorbed. (#1965)
    suspicious_sites = _load_json(
        None, output_dir / "p4_manual_review" / "suspicious-sites.json",
        None, "suspicious-sites.json",
    )
    test_results = _load_json(
        args.test_results, p5_dir / "test-results.json", None, "test-results.json",
    )
    # Phase 5 two-instance harness — a cross-instance break reaches the candidate
    # stream attributed to the Sigma-invariant it broke, instead of arriving as an
    # anonymous property failure. (#3370)
    two_instance = _load_json(
        None, p5_dir / "two-instance-harness.json", None, "two-instance-harness.json",
    )
    actors_json = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    # p2→p6: a design-level counterexample is the outline of a PoC (#2088, wired
    # by #3362). Empty on every run without a model checker installed.
    design_model_check = _load_json(
        None, p2_dir / "design-model-check.json", None, "design-model-check.json",
    )
    # p5→p6: a reference-implementation differential divergence is a proven
    # arithmetic bug carrying a runnable pocSeed. Empty when the reference was
    # never authored (status scaffolded) or the artifact is absent. (#3371, #3307)
    reference_differential = _load_json(
        None, p5_dir / "reference-differential.json", None, "reference-differential.json",
    )

    result = run_automated_exploit_prep(
        repo, findings_json, test_results, actors_json, threat_model,
        scope, attack_surface,
        output_dir=p6_dir,
        fingerprint=_load_json(
            args.fingerprint if hasattr(args, "fingerprint") and args.fingerprint else None,
            fp_dir / "fingerprint.json", None, "fingerprint.json",
        ),
        review_candidates=review_candidates or None,
        suspicious_sites=suspicious_sites or None,
        design_model_check=design_model_check or None,
        two_instance_harness=two_instance or None,
        reference_differential=reference_differential or None,
    )

    ep_path = p6_dir / "exploit-prep.json"
    ep_path.parent.mkdir(parents=True, exist_ok=True)
    # GATE_DEGRADE anchored on p4 findings.json (#3402): stamped only when p4
    # never ran, never for a single-chain audit that skipped the harness.
    _emit(ep_path, _stamped("exploit_prep", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_exploit_validation(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p4_dir = output_dir / "p4_manual_review"
    p6_dir = output_dir / "p6_exploit_development"

    exploit_prep = _load_json(
        args.exploit_prep, p6_dir / "exploit-prep.json", None, "exploit-prep.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )

    # See the MCP twin: without the live p4 records, 6B reads a frozen
    # snapshot and a PoC bound after 6A ran is invisible to it. (#3662)
    review_candidates = _load_json(
        None, p4_dir / "exploit-candidates.json", None, "exploit-candidates.json",
    )
    result = run_semi_automated_validation(
        repo, exploit_prep, threat_model, scope,
        output_dir=p6_dir,
        skip_tools=args.skip_tools,
        review_candidates=review_candidates,
        actors=_load_json(None, output_dir / "p1_fingerprinting" / "actors.json",
                          None, "actors.json"),
        economics=_load_json(None, p6_dir / "economic-modeling.json",
                             None, "economic-modeling.json"),
    )

    ev_path = p6_dir / "exploit-validation.json"
    ev_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(ev_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_validated_findings(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        run_manual_exploit_development,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    exploit_prep = _load_json(
        args.exploit_prep, p6_dir / "exploit-prep.json", None, "exploit-prep.json",
    )
    exploit_validation = _load_json(
        args.exploit_validation, p6_dir / "exploit-validation.json",
        None, "exploit-validation.json",
    )

    # The p4 findings carry the severity every candidate's `sourceId` points
    # at, and none of it used to reach validated-findings.json, so p7 had
    # nothing to key its ladder off. (#3439)
    manual_findings = _load_json(
        None, output_dir / "p4_manual_review" / "findings.json",
        None, "findings.json",
    )

    # The LIVE candidate records. exploit-prep.json is a frozen copy taken when
    # 6A ran, so without this a `promote_to_exploit_candidate` issued after 6A
    # had no route to the promotion gate. (#3531)
    review_candidates = _load_json(
        None, output_dir / "p4_manual_review" / "exploit-candidates.json",
        None, "exploit-candidates.json",
    )

    result = run_manual_exploit_development(
        repo, exploit_prep, exploit_validation,
        manual_findings=manual_findings or None,
        review_candidates=review_candidates or None,
        output_dir=p6_dir,
    )

    vf_path = p6_dir / "validated-findings.json"
    vf_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(vf_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_exploit_chains(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.chained_exploit import (
        run_chained_exploit,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    validated = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    candidates = _load_json(
        args.exploit_prep, p6_dir / "exploit-prep.json", None, "exploit-prep.json",
    )

    result = run_chained_exploit(
        validated,
        candidates=candidates or None,
        output_dir=output_dir,
        framework=args.framework,
        # The target tree is what makes an edge falsifiable: without it every
        # atom is a word out of auditor prose. (#3693)
        repo=repo,
        scope=_read_json_or_none(output_dir / "p0_scoping" / "scope.json"),
        skip_tools=getattr(args, "skip_tools", False),
    )

    out_path = p6_dir / "exploit-chains.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_optimal_exploit_chains(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.exploit_chain_asp import (
        run_optimal_exploit_chains,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"
    validated = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    candidates = _load_json(
        args.exploit_prep, p6_dir / "exploit-prep.json", None, "exploit-prep.json",
    )
    result = run_optimal_exploit_chains(
        validated or None, candidates=candidates or None, max_steps=args.max_steps,
        # Typed atoms come from the target's own identifiers (#3694, #3697).
        repo=repo, scope=_read_json_or_none(output_dir / "p0_scoping" / "scope.json"),
        # The output dir used to be left out here, so this lane could neither
        # reuse p3's slither capture nor resolve a PoC that lives under it --
        # every hop it tried to execute was blocked on "no readable PoC" while
        # the heuristic lane, given the same tree, could read them. (#3694,
        # #3696)
        output_dir=output_dir,
        skip_tools=getattr(args, "skip_tools", False))
    _emit(p6_dir / "optimal-exploit-chains.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_exploit_frontier(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.exploit_frontier import (
        run_exploit_frontier,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"
    chains = _load_json(
        args.chains, p6_dir / "exploit-chains.json", None, "exploit-chains.json",
    )
    ledger = _load_json(
        args.ledger, p6_dir / "profitability-ledger.json", None,
        "profitability-ledger.json",
    )
    # A PoC-proven single-step finding is on the exploit frontier too. (#3546)
    validated = _load_json(
        None, p6_dir / "validated-findings.json", None,
        "validated-findings.json",
    )
    result = run_exploit_frontier(
        chains or None, ledger or None, validated or None,
        audit_dir=output_dir)
    # p7: #3546 moved the tool to where ranking belongs and its output
    # directory stayed in p6. Its INPUTS stay p6 by design -- p7 ranks what p6
    # measured. (#3548)
    _emit(output_dir / "p7_severity_triage" / "exploit-frontier.json",
          _stamped("exploit_frontier", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_profitability_ledger(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.profitability_ledger import (
        run_profitability_ledger,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    value_flow = _load_json(
        args.value_flow, output_dir / "p1_fingerprinting" / "value-flow.json",
        None, "value-flow.json",
    )
    fingerprint = _load_json(
        args.fingerprint, output_dir / "p1_fingerprinting" / "fingerprint.json",
        None, "fingerprint.json",
    )
    # Economics/params config: an explicit file, else the p0 scope.json.
    config = _load_json(
        args.economics, output_dir / "p0_scoping" / "scope.json",
        None, "economics/scope config",
    )
    # The per-candidate estimator prices one row per validated finding, and
    # `run_profitability_ledger` has taken `validated_findings` since #3489 --
    # but neither wrapper ever loaded the artefact, so the parameter defaulted
    # to {} on every real run and the estimator reported "validated-findings.json
    # was not supplied" with the file sitting in the directory the ledger then
    # wrote itself into. The ledger collapsed to protocol-level rows, which is
    # the input p7 ranks severity likelihood from. (#3689)
    validated = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )

    result = run_profitability_ledger(
        value_flow or None,
        fingerprint or None,
        config or None,
        repo=repo,
        safety_factor=args.safety_factor,
        rpc=args.rpc,
        skip_tools=args.skip_tools,
        validated_findings=validated or None,
    )

    out_path = p6_dir / "profitability-ledger.json"
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_economic_optimum(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.economic_portfolio_asp import (
        run_economic_portfolio,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"
    ledger = _load_json(
        args.ledger, p6_dir / "profitability-ledger.json",
        None, "profitability-ledger.json",
    )
    result = run_economic_portfolio(
        ledger or None, capital_budget_usd=args.capital_usd)
    # p7 with the tool (#3546); reads p6's ledger, which is the point. (#3548)
    _emit(output_dir / "p7_severity_triage" / "economic-optimum.json",
          result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_erc_compliance(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", None, "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, p1_dir / "fingerprint.json", None, "fingerprint.json",
    )
    result = run_erc_compliance(repo, scope or {}, fingerprint or {}, output_dir=p1_dir)
    _emit(p1_dir / "erc-compliance.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_known_exploits(args: argparse.Namespace) -> None:
    from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
        run_known_exploit_matching,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1_dir = output_dir / "p1_fingerprinting"
    p3_dir = output_dir / "p3_automated_triage"

    triage = _load_json(args.triage, p3_dir / "triage.json", None, "triage.json")
    attack_surface = _load_json(
        args.attack_surface, p1_dir / "attack-surface.json", None,
        "attack-surface.json",
    )
    composability = _load_json(
        None, p1_dir / "composability-assumptions.json", None,
        "composability-assumptions.json",
    )
    value_flow = _load_json(
        None, p1_dir / "value-flow.json", None, "value-flow.json",
    )
    graph_analysis = _load_json(
        None, p1_dir / "graph-analysis.json", None, "graph-analysis.json",
    )

    result = run_known_exploit_matching(
        triage or {}, attack_surface or {}, composability=composability or None,
        value_flow=value_flow or None, graph_analysis_data=graph_analysis or None,
        output_dir=p3_dir, repo=repo,
    )
    _emit(p3_dir / "known-exploit-matches.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_economic_modeling(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.economic_modeling import (
        run_economic_modeling,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    exploit_prep = _load_json(
        args.exploit_prep, p6_dir / "exploit-prep.json", None, "exploit-prep.json",
    )
    value_flow = _load_json(
        args.value_flow, output_dir / "p1_fingerprinting" / "value-flow.json",
        None, "value-flow.json",
    )
    fingerprint = _load_json(
        args.fingerprint, output_dir / "p1_fingerprinting" / "fingerprint.json",
        None, "fingerprint.json",
    )
    threat_model = _load_json(
        args.threat_model, output_dir / "p2_threat_modeling" / "threat-model.json",
        None, "threat-model.json",
    )
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", None, "scope.json",
    )

    result = run_economic_modeling(
        repo,
        exploit_prep or {},
        value_flow or {},
        fingerprint or {},
        threat_model or {},
        scope or {},
        output_dir=p6_dir,
        attacker_capital=args.attacker_capital,
    )

    out_path = p6_dir / "economic-modeling.json"
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_chora_sweep(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.chora_sweep import run_chora_sweep

    repo: Path = args.repo.resolve()
    output_dir = args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    p6_dir = output_dir / "p6_exploit_development"
    result = run_chora_sweep(repo, p6_dir, market=args.market, runs=args.runs, skip_tools=args.skip_tools)
    _emit(p6_dir / "chora-sweep.json", result, markdown=getattr(args, "markdown", False))


def _cmd_economic_paths(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.economic_paths import (
        run_economic_paths,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    value_flow = _load_json(
        args.value_flow, output_dir / "p1_fingerprinting" / "value-flow.json",
        None, "value-flow.json",
    )
    fingerprint = _load_json(
        args.fingerprint, output_dir / "p1_fingerprinting" / "fingerprint.json",
        None, "fingerprint.json",
    )
    config = _load_json(
        args.economics, output_dir / "p0_scoping" / "scope.json",
        None, "economics/scope config",
    )
    validated = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    findings = _findings_list(validated)

    # p2 with the tool (#3545): it used to write into p6, so a run that stopped
    # after p2 grew a `p6_exploit_development/` directory holding one file.
    # (#3548)
    p2_dir = output_dir / "p2_threat_modeling"
    result = run_economic_paths(
        value_flow or None,
        fingerprint or None,
        config or None,
        findings or None,
        output_dir=p2_dir,
    )

    out_path = p2_dir / "economic-attack-paths.json"
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _findings_list(loaded: object) -> list:
    """Normalise a loaded validated-findings artefact to a plain findings list.

    Accepts the ``{"findings": [...]}`` container shape or a bare list.
    """
    if isinstance(loaded, dict):
        found = loaded.get("findings")
        return found if isinstance(found, list) else []
    if isinstance(loaded, list):
        return loaded
    return []


def _cmd_author_fields_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.author_proposals import (
        prepare_author_field_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    validated = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    test_results = _load_json(
        args.test_results, output_dir / "p5_dynamic_analysis" / "test-results.json",
        None, "test-results.json",
    )
    result = prepare_author_field_tasks(
        validated or {}, test_results or None, output_dir=p6_dir, repo=repo,
    )
    _emit(p6_dir / "author-field-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_author_fields_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.author_proposals import (
        apply_author_field_proposals,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"

    validated = require_apply_input(
        "apply_author_field_proposals", output_dir, args.validated_findings)
    proposals = _load_required_json(args.proposals, "author-field proposals")
    result = apply_author_field_proposals(
        validated or {}, proposals or [],
        replace=bool(getattr(args, "replace", False)), output_dir=p6_dir,
    )
    _emit(p6_dir / "author-field-proposals.json", result["apply"],
          markdown=getattr(args, "markdown", False))


def _cmd_finding_proposals_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.finding_proposals import (
        prepare_finding_proposal_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"

    review_prep = _load_json(
        args.review_prep, p4_dir / "review-prep.json", None, "review-prep.json",
    )
    review_workspace = _load_json(
        args.review_workspace, p4_dir / "review-workspace.json", None,
        "review-workspace.json",
    )
    # Validate the anchors this step inherits: 40 of 40 tasks once pointed at
    # the tree scope.json excludes. (#3521)
    scope = _load_json(
        getattr(args, "scope", None),
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )
    result = prepare_finding_proposal_tasks(
        review_prep or {}, review_workspace or {},
        max_tasks=args.max_tasks, output_dir=p4_dir, scope=scope,
        # Read only by the typed pre-score, which is off without a key. (#3916)
        repo=repo,
        threat_model=_read_json_or_none(
            output_dir / "p2_threat_modeling" / "threat-model.json"),
    )
    _emit(p4_dir / "finding-proposal-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_finding_proposals_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.finding_proposals import (
        apply_finding_proposals,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"

    # --proposals is required and has no fallback path; the documented payload is
    # a bare list. Both facts were lost by loading it as an optional object
    # artefact. Fail loudly on a missing/unreadable file and hand the decoded
    # payload to the phase's own normaliser, which accepts the list, the
    # {"proposals": [...]} wrapper and a single bare proposal. (#2369)
    require_apply_input("apply_finding_proposals", output_dir)
    proposals = _load_required_json(args.proposals, "finding proposals")
    # *repo* feeds only the typed "same bug?" dedup, off without a key. (#3918)
    result = apply_finding_proposals(proposals, output_dir=p4_dir, repo=repo)
    _emit(p4_dir / "finding-proposals-applied.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_invariant_expressions_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        prepare_invariant_expression_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p2_dir = output_dir / "p2_threat_modeling"
    invariants = _load_json(args.invariants, p2_dir / "invariants.json", None,
                            "invariants.json")
    # `fingerprint.primaryContract` used to pick ONE contract for the whole
    # run and its members went onto every task. The repo goes down instead, so
    # each task resolves its own locus; only an explicit `--target-type` still
    # names a contract, and only for an invariant that records no locus. (#3745)
    result = prepare_invariant_expression_tasks(
        invariants or {}, repo=repo,
        fallback_contract=str(args.target_type or ""),
        output_dir=p2_dir,
    )
    _emit(p2_dir / "invariant-expression-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_invariant_expressions_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        apply_invariant_expressions,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p2_dir = output_dir / "p2_threat_modeling"
    invariants = require_apply_input(
        "apply_invariant_expressions", output_dir, args.invariants)
    _gate_phase("invariant_expressions_apply", output_dir, args)
    proposals = _load_required_json(args.proposals, "invariant expressions")
    result = apply_invariant_expressions(
        invariants or {}, proposals or [],
        replace=bool(getattr(args, "replace", False)), output_dir=p2_dir)
    _emit(p2_dir / "invariant-expression-apply.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_untested_invariant_expressions_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
        TASKS_FILE,
        prepare_untested_invariant_expression_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"
    untested = _load_json(
        args.untested_invariants, p4_dir / "untested-invariants.json", None,
        "untested-invariants.json")
    # Per-task resolution from the lane's own `source`, not one repo-wide
    # contract. Same defect as the p2 half, same fix. (#3745)
    result = prepare_untested_invariant_expression_tasks(
        untested or {}, repo=repo,
        fallback_contract=str(args.target_type or ""),
        output_dir=p4_dir,
    )
    _emit(p4_dir / TASKS_FILE, result,
          markdown=getattr(args, "markdown", False))


def _cmd_untested_invariant_expressions_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
        APPLY_FILE,
        apply_untested_invariant_expressions,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"
    require_apply_input("apply_untested_invariant_expressions", output_dir)
    proposals = _load_required_json(args.proposals, "invariant expressions")
    result = apply_untested_invariant_expressions(
        p4_dir, proposals or [],
        replace=bool(getattr(args, "replace", False)))
    _emit(p4_dir / APPLY_FILE, result,
          markdown=getattr(args, "markdown", False))


def _cmd_invariant_repairs_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
        TASKS_FILE,
        prepare_invariant_repairs,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import public_members

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p5_dir = output_dir / "p5_dynamic_analysis"
    suite = _load_json(None, p5_dir / "invariant-suite.json", None, "invariant-suite.json")
    result = prepare_invariant_repairs(
        p5_dir, public_members=public_members(repo, str(suite.get("targetType") or "")))
    _emit(p5_dir / TASKS_FILE, result, markdown=getattr(args, "markdown", False))


def _cmd_invariant_repairs_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
        APPLY_FILE,
        apply_invariant_repairs,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    require_apply_input("apply_invariant_repairs", output_dir)
    proposals = _load_required_json(args.proposals, "invariant repairs")
    result = apply_invariant_repairs(output_dir, proposals or [])
    _emit(output_dir / "p5_dynamic_analysis" / APPLY_FILE, result,
          markdown=getattr(args, "markdown", False))


def _cmd_severity_decisions_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p7_severity_triage.severity_proposals import (
        prepare_severity_decision_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p7_dir = output_dir / "p7_severity_triage"
    sp = _load_json(args.severity_prep, p7_dir / "severity-prep.json", None,
                    "severity-prep.json")
    sc = _load_json(args.severity_calibration, p7_dir / "severity-calibration.json",
                    None, "severity-calibration.json")
    # `apply` matches against triaged-findings.json, so a record that reached
    # the graded ledger by another route got no task while being fully
    # addressable by hand. Union its ids in. (#3444)
    tf = _load_json(None, p7_dir / "triaged-findings.json", None,
                    "triaged-findings.json")
    scope = _load_json(None, output_dir / "p0_scoping" / "scope.json", None,
                       "scope.json") or {}
    platform = str(
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or "").strip().lower()
    result = prepare_severity_decision_tasks(
        sp or {}, sc or {}, triaged_findings=tf or None, platform=platform,
        output_dir=p7_dir, repo=repo)
    _emit(p7_dir / "severity-decision-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_severity_decisions_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p7_severity_triage.severity_proposals import (
        apply_severity_decisions,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p7_dir = output_dir / "p7_severity_triage"
    triaged = require_apply_input(
        "apply_severity_decisions", output_dir, args.triaged_findings)
    _gate_phase("severity_decisions_apply", output_dir, args)
    proposals = _load_required_json(args.proposals, "severity proposals")
    try:
        result = apply_severity_decisions(
            triaged or {}, proposals or [], output_dir=p7_dir)
    except ValueError as exc:
        # An unrecognised wrapper key used to produce `applied: 0, skipped: 0`
        # and exit 0, which reads exactly like a run with nothing to grade.
        # (#3445)
        sys.exit(f"error: {exc}")
    _emit(p7_dir / "severity-decisions-applied.json", result["apply"],
          markdown=getattr(args, "markdown", False))


def _cmd_refutations_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        prepare_refutation_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"
    p5_dir = output_dir / "p5_dynamic_analysis"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"
    vf = _load_json(args.validated_findings, p6_dir / "validated-findings.json",
                    None, "validated-findings.json")
    tf = _load_json(args.triaged_findings, p7_dir / "triaged-findings.json",
                    None, "triaged-findings.json")
    tr = _load_json(args.test_results, p5_dir / "test-results.json",
                    None, "test-results.json")
    # The p4 half of the same question, and the ONLY source of the
    # `single-lane-high` task kind. The MCP `prepare_refutations` passed it and
    # this subcommand did not, so the mirrored CLI call — the one a mid-run
    # framework fix is REQUIRED to use, because the MCP server holds pre-fix
    # modules — silently rewrote refutation-tasks.json without a single one of
    # them. Regenerating an invalidated artefact deleted it instead. (#3757)
    lc = _load_json(getattr(args, "lane_convergence", None),
                    p4_dir / "lane-convergence.json", None,
                    "lane-convergence.json")
    result = prepare_refutation_tasks(vf or {}, tf or {}, tr or {},
                                      lane_convergence=lc, output_dir=p6_dir,
                                      repo=repo)
    _emit(p6_dir / "refutation-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_refutations_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        apply_refutation_verdicts,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"
    require_apply_input("apply_refutations", output_dir)
    proposals = _load_required_json(args.proposals, "refutation proposals")
    result = apply_refutation_verdicts(proposals or [], output_dir=p6_dir)
    _emit(p6_dir / "refutations.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_bug_reports(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.immunefi_reports import (
        write_immunefi_reports,
    )
    from audit_core.phases.p8_reporting.manual_report_writing import (
        finalize_report_hygiene,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p8_dir = output_dir / "p8_reporting"
    report = _load_json(args.report, p8_dir / "report.json", None, "report.json")
    scope = _load_json(
        None, output_dir / "p0_scoping" / "scope.json", None, "scope.json")
    result = write_immunefi_reports(
        report or {}, p8_dir, repo=repo, scope=scope or None,
        source_root=getattr(args, "source_root", None) or "",
        include_informational=getattr(args, "include_informational", False))
    # `indexPath` is an absolute machine path. `report_write` routes through
    # `finalize_report_hygiene` (#1967) and `apply_report_writeups` was given
    # the same treatment (#2207); this is the third writer in the phase and it
    # had neither, so it shipped `/home/<user>/...` into a directory that
    # travels with any "ship the reporting folder" package. (#3457)
    result = dict(finalize_report_hygiene(result, repo, output_dir))
    _emit(p8_dir / "bug-reports.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_report_writeups_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.report_proposals import (
        prepare_report_writeup_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p8_dir = output_dir / "p8_reporting"
    report_prep = _load_json(args.report_prep, p8_dir / "report-prep.json", None,
                             "report-prep.json")
    result = prepare_report_writeup_tasks(report_prep or {}, output_dir=p8_dir)
    _emit(p8_dir / "report-writeup-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_report_writeups_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.report_proposals import (
        apply_report_writeups,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p8_dir = output_dir / "p8_reporting"
    report = require_apply_input("apply_report_writeups", output_dir, args.report)
    proposals = _load_required_json(args.proposals, "report writeups")
    result = apply_report_writeups(
        report or {}, proposals or [], output_dir=p8_dir, repo=repo,
    )
    out_path = p8_dir / "report-writeups-applied.json"
    apply_block = result["apply"]
    if getattr(args, "json_out", False) or getattr(args, "markdown", False):
        _emit(out_path, apply_block, markdown=getattr(args, "markdown", False))
        return
    # A summary, not the merged artefact. Printing the whole report to stdout is
    # a large useless payload to an agent and a screenful of noise in a
    # terminal, and every other prepare/apply pair emits a summary. `--json`
    # keeps the full dump for anyone who was piping it. (#3540)
    _emit(out_path, apply_block, markdown=False, quiet=True)
    applied = apply_block.get("applied") or []
    skipped = apply_block.get("skipped") or []
    print(f"applied {len(applied)}, skipped {len(skipped)} -> {out_path}")
    for row in skipped[:5]:
        if isinstance(row, dict):
            print(f"  skipped {row.get('id', '')}: {row.get('reason', '')}")
    if len(skipped) > 5:
        print(f"  … and {len(skipped) - 5} more (see {out_path})")


def _cmd_rootcause_verdicts_prepare(args: argparse.Namespace) -> None:
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        prepare_rootcause_verdict_tasks,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p9_dir = output_dir / "p9_remediation"
    remediation = _load_json(args.remediation, p9_dir / "remediation.json", None,
                             "remediation.json")
    triaged = _load_json(
        args.triaged_findings,
        output_dir / "p7_severity_triage" / "triaged-findings.json", None,
        "triaged-findings.json",
    )
    result = prepare_rootcause_verdict_tasks(
        remediation or {}, triaged or {}, repo=repo,
        skip_tools=args.skip_tools, output_dir=p9_dir,
    )
    _emit(p9_dir / "rootcause-verdict-tasks.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_rootcause_verdicts_apply(args: argparse.Namespace) -> None:
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        apply_rootcause_verdicts,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p9_dir = output_dir / "p9_remediation"
    require_apply_input("apply_rootcause_verdicts", output_dir)
    proposals = _load_required_json(args.proposals, "rootcause verdicts")
    result = apply_rootcause_verdicts(proposals or [], output_dir=p9_dir)
    _emit(p9_dir / "rootcause-verdicts.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_pack_bridge(args: argparse.Namespace) -> None:
    """Route a pack's findings.json into p4 findings and p6 candidates."""
    from audit_core.pack_bridge import route_findings

    pack: str = args.pack
    program: Path = args.program.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(program)
    )

    findings_path = output_dir / pack / "findings.json"
    findings_json = _load_json(None, findings_path, None, f"{pack}/findings.json")
    if not findings_json:
        print(
            f"warning: no findings at {findings_path}, writing an empty payload",
            file=sys.stderr,
        )

    payload = route_findings(
        findings_json, pack=pack, output_dir=output_dir, program=program)
    counts = payload["counts"]
    summary = ", ".join(f"{k}={v}" for k, v in counts.items())
    print(f"pack-bridge: {pack}, {payload['candidateCount']} candidate(s), "
          f"{payload['findingCount']} validated [{summary}]")
    print(f"  read:  {findings_path}")
    print(f"  wrote: {output_dir / 'p4_manual_review' / 'findings.json'}")
    print(f"  wrote: {output_dir / 'p6_exploit_development'}/"
          f"{{exploit-candidates,validated-findings}}.json")


def _cmd_pack_verify(args: argparse.Namespace) -> None:
    """Execute one finding's PoC through its pack runner and record a receipt."""
    from audit_core.pack_bridge import finding_by_id, route_findings
    from audit_core.pack_receipt import run_poc

    program: Path = args.program.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(program)
    )
    findings_json = _load_json(
        None, output_dir / args.pack / "findings.json", None,
        f"{args.pack}/findings.json")
    raw = finding_by_id(findings_json, args.pack, args.finding)
    if raw is None:
        sys.exit(f"pack-verify: no finding '{args.finding}' in {args.pack}/findings.json")
    try:
        result = run_poc(
            args.pack, program, raw, finding_id=args.finding, test=args.test,
            poc=args.poc, output_dir=output_dir, kind=args.runner,
            timeout=args.timeout)
    except ImportError as exc:
        sys.exit(f"pack-verify: {exc}")
    route_findings(
        findings_json, pack=args.pack, output_dir=output_dir, program=program)
    if not result["ok"]:
        sys.exit(f"pack-verify: NOT PROVEN: {result['reason']}")
    print(f"pack-verify: {args.finding} proven, receipt {result['receipt']}")


def _cmd_severity_prep(args: argparse.Namespace) -> None:
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p5_dir = output_dir / "p5_dynamic_analysis"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"

    validated_findings = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    test_results = _load_json(
        args.test_results, p5_dir / "test-results.json", None, "test-results.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )

    # Historical findings corpus for duplicate-likelihood scoring (7A.5).
    corpus: list[dict] = []
    try:
        from audit_core.phases.p2_threat_modeling.findings_corpus import load_corpus

        corpus = [
            {
                "id": p.id,
                "title": p.title,
                "classification": p.category,
                "affectedCode": p.pattern,
                # Carry the pattern's severity prior + canonical fix reference so
                # the known-issue annotation can seed remediation (#1295).
                "severityPrior": p.severity_prior,
                "example": p.example,
                "preconditions": list(p.preconditions),
            }
            for p in load_corpus()
        ]
    except Exception:  # corpus is optional — degrade gracefully
        corpus = []

    # Phase-6.8 economic attack paths (optional): a finding a profitable path
    # rests on is chain-corroborated for the 7B escalation.
    # p2 since #3545 moved the tool; the p6 fallback keeps an audit-output
    # written before that readable. (#3548)
    economic_paths = _load_json(
        None, output_dir / "p2_threat_modeling" / "economic-attack-paths.json",
        p6_dir / "economic-attack-paths.json",
        "economic-attack-paths.json",
    )

    # Cross-engagement known-issue matching (#1295). 7A.5 accepted
    # `prior_findings` / `engagement` and threaded them into the known-issue
    # store, but no entry point ever supplied them — so
    # `known_issue_from_prior_finding` was never called from the pipeline,
    # `matchSource == "prior-engagement"` was unreachable and
    # `DuplicateLikelihood.priorEngagementRef` was always "", while the docs
    # described the feature as live. (#2222)
    prior_raw = _load_json(
        getattr(args, "prior_findings", None), None, None,
        "prior-engagement findings",
    )
    prior_findings = _findings_list(prior_raw) if prior_raw else []
    engagement_label = str(
        ((scope or {}).get("engagement") or {}).get("client", "")
        or ((scope or {}).get("engagement") or {}).get("platform", "")
        or getattr(args, "engagement", "") or ""
    ) if isinstance((scope or {}).get("engagement"), dict) else str(
        getattr(args, "engagement", "") or ""
    )

    result = run_automated_severity_prep(
        repo, validated_findings, test_results, scope, threat_model,
        output_dir=p7_dir, corpus=corpus, economic_paths=economic_paths or None,
        prior_findings=prior_findings or None, engagement=engagement_label,
        # See the MCP twin: without p4's findings, 7A and 7B grade only the
        # subset p6 built exploits for. (#3668)
        manual_findings=_load_json(
            None, output_dir / "p4_manual_review" / "findings.json", None,
            "findings.json"),
    )

    sp_path = p7_dir / "severity-prep.json"
    sp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(sp_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_severity_calibration(args: argparse.Namespace) -> None:
    from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
        run_semi_automated_calibration,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"

    severity_prep = _load_json(
        args.severity_prep, p7_dir / "severity-prep.json",
        None, "severity-prep.json",
    )
    validated_findings = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )

    params = (
        _load_json(args.params, args.params, None, "params.json")
        if getattr(args, "params", None) else None
    )

    result = run_semi_automated_calibration(
        repo, severity_prep, validated_findings, threat_model, scope,
        output_dir=p7_dir,
        params=params or None,
    )

    sc_path = p7_dir / "severity-calibration.json"
    sc_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(sc_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_severity_triage(args: argparse.Namespace) -> None:
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        merge_triaged,
        run_manual_severity_judgment,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p4_dir = output_dir / "p4_manual_review"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"

    _gate_phase("severity_triage", output_dir, args)

    severity_prep = _load_json(
        args.severity_prep, p7_dir / "severity-prep.json",
        None, "severity-prep.json",
    )
    severity_calibration = _load_json(
        args.severity_calibration, p7_dir / "severity-calibration.json",
        None, "severity-calibration.json",
    )
    validated_findings = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    # p4 add_finding severities — the auditor's prior for each finding (#1960)
    manual_findings = _load_json(
        getattr(args, "findings", None), p4_dir / "findings.json",
        None, "findings.json",
    )

    params = (
        _load_json(args.params, args.params, None, "params.json")
        if getattr(args, "params", None) else None
    )

    result = run_manual_severity_judgment(
        repo, severity_prep, severity_calibration, validated_findings,
        threat_model, scope,
        output_dir=p7_dir,
        params=params or None,
        manual_findings=manual_findings or None,
    )

    tf_path = p7_dir / "triaged-findings.json"
    tf_path.parent.mkdir(parents=True, exist_ok=True)
    # merge over any existing file so a re-run preserves the auditor's edits (#1187)
    existing_tf = _load_json(None, tf_path, None, "triaged-findings.json")
    merged_tf = merge_triaged(existing_tf or None, result.to_dict())
    _emit(tf_path, merged_tf, markdown=getattr(args, "markdown", False))


def _cmd_report_prep(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.automated_report_prep import (
        run_automated_report_prep,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p1_dir = output_dir / "p1_fingerprinting"
    p2_dir = output_dir / "p2_threat_modeling"
    p4_dir = output_dir / "p4_manual_review"
    p5_dir = output_dir / "p5_dynamic_analysis"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"

    triaged_findings = _load_json(
        args.triaged_findings, p7_dir / "triaged-findings.json",
        None, "triaged-findings.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, p1_dir / "fingerprint.json",
        None, "fingerprint.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )
    test_results = _load_json(
        args.test_results, p5_dir / "test-results.json", None, "test-results.json",
    )
    validated_findings = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    # p4 findings.json carries source file:line for "Affected Code" (#1967)
    manual_findings = _load_json(
        getattr(args, "findings", None), p4_dir / "findings.json",
        None, "findings.json",
    )

    # #1781 threaded `report_date` through so a re-run of the same engagement is
    # byte-stable rather than embedding a fresh wall-clock now() — but no caller
    # could pass one. Prefer the explicit flag, else the date 8.6 already
    # stamped into disclosure.json, so the two p8 artefacts cannot disagree
    # about the report date. (#2205)
    disclosure_plan = _load_json(
        None, p8_dir / "disclosure.json", None, "disclosure.json",
    )
    report_date = getattr(args, "report_date", "") or str(
        (disclosure_plan or {}).get("reportDate", "")
    )

    result = run_automated_report_prep(
        repo, triaged_findings, scope, fingerprint, threat_model,
        test_results, validated_findings, output_dir=p8_dir,
        manual_findings=manual_findings or None,
        report_date=report_date,
        # The p0 engagement gates, carried into the report rather than left
        # advisory in p0. (#3322)
        signoff=_read_json_or_none(output_dir / "p0_scoping" / "scope-signoff.json"),
        intake=_read_json_or_none(output_dir / "p0_scoping" / "intake.json"),
        engagement_terms=_read_json_or_none(
            output_dir / "p0_scoping" / "engagement-terms.json",
        ),
    )

    rp_path = p8_dir / "report-prep.json"
    rp_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(rp_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_coverage(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.coverage_dashboard import (
        build_coverage_dashboard,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p3_dir = output_dir / "p3_automated_triage"
    p4_dir = output_dir / "p4_manual_review"
    p5_dir = output_dir / "p5_dynamic_analysis"
    p8_dir = output_dir / "p8_reporting"
    p10_dir = output_dir / "p10_monitoring"

    # Degrades cleanly: ``_load_json`` returns {} for a missing artefact, so
    # each absent upstream simply leaves its tier unpopulated.
    static_analysis = _load_json(
        args.static_analysis, p3_dir / "static-analysis.json", None,
        "static-analysis.json",
    )
    coverage_analysis = _load_json(
        args.coverage_analysis, p3_dir / "coverage-analysis.json", None,
        "coverage-analysis.json",
    )
    review_workspace = _load_json(
        args.review_workspace, p4_dir / "review-workspace.json", None,
        "review-workspace.json",
    )
    test_results = _load_json(
        args.test_results, p5_dir / "test-results.json", None, "test-results.json",
    )
    mutation_results = _load_json(
        args.mutation_results, p5_dir / "mutation-results.json", None,
        "mutation-results.json",
    )
    monitoring = _load_json(
        args.monitoring, p10_dir / "monitoring.json", None, "monitoring.json",
    )
    # The #1308 machine-checked/descriptive invariant split rides in the p5
    # test-prep artefact.
    invariant_manifest = _load_json(
        args.invariants, p5_dir / "test-prep.json", None, "test-prep.json",
    )

    dashboard = build_coverage_dashboard(
        static_analysis=static_analysis,
        coverage_analysis=coverage_analysis,
        review_workspace=review_workspace,
        test_results=test_results,
        mutation_results=mutation_results,
        monitoring=monitoring,
        invariant_manifest=invariant_manifest,
    )

    cov_path = p8_dir / "coverage.json"
    cov_path.parent.mkdir(parents=True, exist_ok=True)
    # Outward-facing: `coverage.md` ships beside `report.md`. (#3621)
    from audit_core.phases.p8_reporting.manual_report_writing import (
        finalize_report_hygiene,
    )

    clean = finalize_report_hygiene(
        dashboard.to_dict(), repo=repo, output_dir=output_dir)
    _emit(cov_path, dict(clean), markdown=getattr(args, "markdown", False))


def _cmd_report_validation(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        run_semi_automated_report_validation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"

    report_prep = _load_json(
        args.report_prep, p8_dir / "report-prep.json",
        None, "report-prep.json",
    )
    triaged_findings = _load_json(
        args.triaged_findings, p7_dir / "triaged-findings.json",
        None, "triaged-findings.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json",
        None, "threat-model.json",
    )

    # 8B runs after 8C, so validate the authored report when one exists rather
    # than the blank pre-authoring skeleton — see _findings_to_validate. (#3274)
    authored_report = _load_json(
        None, p8_dir / "report.json", None, "report.json",
    )

    result = run_semi_automated_report_validation(
        repo, report_prep, triaged_findings, scope, threat_model,
        output_dir=p8_dir, authored_report=authored_report,
    )

    rv_path = p8_dir / "report-validation.json"
    rv_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(rv_path,
          _stamped("report_validation", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _platform_from_scope(scope: dict | None) -> str:
    """The competition platform p0 detected, from ``scope.source``. (#3541)

    Empty when the engagement is a private one (no competition URL), which is
    exactly when the coordinated-disclosure default is right.
    """
    source = (scope or {}).get("source")
    if not isinstance(source, dict):
        return ""
    return str(source.get("platform") or "").strip().lower()


def _cmd_disclosure(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.disclosure_embargo import (
        run_disclosure_embargo,
    )
    from audit_core.phases.p8_reporting.disclosure_policy import (
        load_disclosure_policy,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"

    triaged = _load_json(
        args.triaged_findings, p7_dir / "triaged-findings.json",
        None, "triaged-findings.json",
    )
    terms = _load_json(
        args.engagement_terms, p0_dir / "engagement-terms.json",
        None, "engagement-terms.json",
    )
    # Configurable disclosure policy (#1294): discover disclosure-policy.{json,
    # toml} at the repo root (or an explicit --disclosure-policy path); --platform
    # is a CLI override. Falls back to built-in defaults when absent.
    # …and when neither is given, the platform p0 already DETECTED. #3541: a
    # Code4rena contest got a 90-day coordinated private embargo with a
    # vendor-acknowledgement window, and following it means missing the judging
    # deadline. `engagement_source` writes the platform into `scope.json`'s
    # `source` block precisely so provenance travels with the audit, and p7
    # already selects its severity rubric from it. The same signal selects the
    # disclosure policy.
    detected = _platform_from_scope(
        _load_json(None, p0_dir / "scope.json", None, "scope.json"))
    chosen = args.platform or detected
    overrides = {"platform": chosen} if chosen else None
    if detected and not args.platform:
        print(f"disclosure: platform '{detected}' read from scope.json "
              f"(engagement_source)", file=sys.stderr)
    policy = load_disclosure_policy(repo, args.disclosure_policy, overrides)
    result = run_disclosure_embargo(
        triaged or None,
        terms or None,
        report_date=args.report_date or "",
        # Today's date is knowable. Leaving it unset produced
        # `readyForPublic: false` with a "missing --today" rationale, which any
        # consumer reading the boolean cannot tell from "the embargo has not
        # elapsed". A safety gate should default closed, not default ambiguous.
        # (#3458)
        today=args.today or _today_iso(),
        vendor_ack_days=args.vendor_ack_days,
        fix_days=args.fix_days,
        policy=policy,
    )

    out_path = p8_dir / "disclosure.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_report_write(args: argparse.Namespace) -> None:
    from audit_core.phases.p8_reporting.disclosure_embargo import (
        merge_embargo_into_report,
    )
    from audit_core.phases.p8_reporting.manual_report_writing import (
        apply_platform_compliance,
        finalize_report_hygiene,
        merge_report,
        run_manual_report_writing,
        write_gas_deliverable,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p1_dir = output_dir / "p1_fingerprinting"
    p2_dir = output_dir / "p2_threat_modeling"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"

    report_prep = _load_json(
        args.report_prep, p8_dir / "report-prep.json",
        None, "report-prep.json",
    )
    report_validation = _load_json(
        args.report_validation, p8_dir / "report-validation.json",
        None, "report-validation.json",
    )
    triaged_findings = _load_json(
        args.triaged_findings, p7_dir / "triaged-findings.json",
        None, "triaged-findings.json",
    )
    validated_findings = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json",
        None, "validated-findings.json",
    )
    # p6.7 chained-exploit construction; folded into report.json's
    # chainedExploits section. Absent → clean no-op. (#1278)
    exploit_chains = _load_json(
        getattr(args, "exploit_chains", None), p6_dir / "exploit-chains.json",
        None, "exploit-chains.json",
    )
    # p1.2.3 value-flow scan's weird-ERC20 / token-compatibility analysis; folded
    # into report.json's tokenCompatibility section. Absent → clean no-op. (#1297)
    value_flow = _load_json(
        getattr(args, "value_flow", None), p1_dir / "value-flow.json",
        None, "value-flow.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint, p1_dir / "fingerprint.json",
        None, "fingerprint.json",
    )
    threat_model = _load_json(
        args.threat_model, p2_dir / "threat-model.json", None, "threat-model.json",
    )
    # p2.12 minimal mitigation cut-set; folded into report.json's
    # mitigationCutSet section. Absent → clean no-op. (#3376)
    mitigation_cutset = _load_json(
        getattr(args, "mitigation_cutset", None),
        p2_dir / "mitigation-cutset.json", None, "mitigation-cutset.json",
    )
    # The assume-guarantee residue (#3364/#3366). An external callee's guarantee
    # and a counterparty chain's emitting handler are undischargeable by
    # definition, so the client report is the only place those assumptions can
    # do any good. Absent → clean no-op. (#3307)
    p5_dir = output_dir / "p5_dynamic_analysis"
    interface_contracts = _load_json(
        None, p5_dir / "interface-contracts.json", None,
        "interface-contracts.json",
    )
    bridge_contracts = _load_json(
        None, p5_dir / "bridge-interface-contracts.json", None,
        "bridge-interface-contracts.json",
    )

    result = run_manual_report_writing(
        repo, report_prep, report_validation, triaged_findings,
        validated_findings, scope, fingerprint, threat_model,
        exploit_chains=exploit_chains,
        value_flow=value_flow,
        mitigation_cutset=mitigation_cutset,
        interface_contracts=interface_contracts,
        bridge_contracts=bridge_contracts,
        output_dir=p8_dir,
    )

    rw_path = p8_dir / "report.json"
    rw_path.parent.mkdir(parents=True, exist_ok=True)
    # merge over any existing report.json so a re-run preserves auditor prose (#1195)
    existing_rw = _load_json(None, rw_path, None, "report.json")
    report_data = merge_report(existing_rw or None, result.to_dict())
    # fold the Phase-8.6 per-finding embargo block into report.json findings (#1786/#1207)
    disclosure_plan = _load_json(
        getattr(args, "disclosure", None), p8_dir / "disclosure.json",
        None, "disclosure.json",
    )
    report_data = merge_embargo_into_report(report_data, disclosure_plan or None)
    # 8C.3 compliance runs HERE, not inside the rebuild: the platform's
    # submission requirements are a property of the merged document the client
    # receives, and the rebuild's `poc` is blank whenever p6 left scaffolds
    # (#3532), which flagged all 13 Highs as missing a PoC each of them had.
    # (#3616)
    report_data = apply_platform_compliance(report_data, scope)
    # relativize machine-local paths + redact secrets before the report ships (#1967)
    report_data = finalize_report_hygiene(report_data, repo, output_dir)
    # The gas pot is a SEPARATE submission on Code4rena / CodeHawks, so it also
    # lands as its own file rather than only as a section of the security
    # report. (#3674)
    write_gas_deliverable(p8_dir, report_data)
    # `report.md` is the deliverable a human reads, and the docs say twice that
    # `report_write` produces it. It only appeared when the caller passed the
    # GLOBAL `--markdown`, which this subcommand's own `--help` does not list --
    # so a run completed, exited 0, wrote a perfectly good report.json, and the
    # operator believed the report was produced. It is written unconditionally.
    # (#3454)
    _emit(rw_path, report_data, markdown=True)
    if getattr(args, "html", False):
        from audit_core.render import render_html

        # Optional client/auditor branding for themeable output (#1306).
        theme: dict = {}
        theme_path = getattr(args, "theme", None)
        if theme_path is not None and theme_path.exists():
            try:
                theme = json.loads(theme_path.read_text())
            except (json.JSONDecodeError, OSError) as exc:
                print(f"warning: failed to read theme.json: {exc}", file=sys.stderr)
        # Which audience-tailored view(s) to emit. "all" writes every view.
        view = getattr(args, "view", "full") or "full"
        views = ["full", "exec", "submission"] if view == "all" else [view]
        for v in views:
            html = render_html("report.json", report_data, theme=theme, view=v)
            if not html:
                continue
            # full → report.html; other views → report.<view>.html
            suffix = ".html" if v == "full" else f".{v}.html"
            write_text(rw_path.with_suffix(suffix), html)


def _cmd_surface_sweep(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.surface_sweep import run_surface_sweep

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", None, "scope.json",
    )
    result = run_surface_sweep(
        repo, scope=scope or None, output_dir=p4_dir,
        skip_tools=getattr(args, "skip_tools", False),
    )
    p4_dir.mkdir(parents=True, exist_ok=True)
    # `--markdown` is honoured again now that surface-sweep.json has a renderer.
    # #2477 removed the flag because the view did not exist and the request was a
    # silent no-op; #2464/#2484 built the view, so the premise is gone. (#2484)
    _emit(p4_dir / "surface-sweep.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_review_prep(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        run_automated_review_prep,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4_dir = output_dir / "p4_manual_review"

    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    ga_path = output_dir / "p1_fingerprinting" / "graph-analysis.json"
    # framework lives on environment.json / scope.json, not the fingerprint (#1077)
    env_path = output_dir / "p1_fingerprinting" / "environment.json"
    scope_path = output_dir / "p0_scoping" / "scope.json"
    # phase3-synthesis feeds the 4A.6 bridge (else synthesisLeads stay empty);
    # fork-delta reviewOrder + threat-model reviewQueue sequence that plan (#1287)
    syn_path = output_dir / "p3_automated_triage" / "phase3-synthesis.json"
    fd_path = output_dir / "p1_fingerprinting" / "fork-delta.json"
    tm_path = output_dir / "p2_threat_modeling" / "threat-model.json"
    # These seven were the only Phase-4 upstreams read with a bare `json.load`,
    # so one truncated or hand-edited artefact aborted review-prep with an
    # uncaught JSONDecodeError while the identical MCP tool degraded to {} and
    # completed. `_load_json` warns and degrades like every sibling handler;
    # `or None` keeps "absent" distinguishable from "empty object" for the
    # orchestrator's own defaulting. (#2423)
    fp = _load_json(None, fp_path, None, "fingerprint.json") or None
    ga = _load_json(None, ga_path, None, "graph-analysis.json") or None
    env = _load_json(None, env_path, None, "environment.json") or None
    scope = _load_json(None, scope_path, None, "scope.json") or None
    syn = _load_json(None, syn_path, None, "phase3-synthesis.json") or None
    fd = _load_json(None, fd_path, None, "fork-delta.json") or None
    tm = _load_json(None, tm_path, None, "threat-model.json") or None

    # The synthesis artefact is the ranking step, not the data: fall back to
    # the triaged findings rather than a generic checklist. (#3524)
    sa = _load_json(
        None, output_dir / "p3_automated_triage" / "static-analysis.json",
        None, "static-analysis.json",
    )
    result = run_automated_review_prep(
        repo, output_dir=p4_dir, skip_tools=args.skip_tools, fingerprint=fp,
        graph_analysis=ga, phase3_synthesis=syn, static_analysis=sa,
        fork_delta=fd, threat_model=tm, environment=env, scope=scope,
    )

    out_path = p4_dir / "review-prep.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_async_composition(args: argparse.Namespace) -> None:
    from audit_core.jev import enabled as jev_enabled
    from audit_core.phases.p4_manual_review.async_composition_review import (
        ask_boundary_questions,
        run_async_composition_review,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1 = output_dir / "p1_fingerprinting"
    p2 = output_dir / "p2_threat_modeling"
    p4 = output_dir / "p4_manual_review"

    atk = _load_json(
        args.attack_surface, p1 / "attack-surface.json", None, "attack-surface.json",
    )
    tm = _load_json(
        args.threat_model, p2 / "threat-model.json", None, "threat-model.json",
    )
    # With the typed model on, each boundary is classified from its handler
    # code; off, this returns {} without reading a file. (#3904)
    answers = ask_boundary_questions(
        atk or None, repo=repo,
        message_catalog=_load_json(
            None, p2 / "message-catalog.json", None, "message-catalog.json"),
        output_dir=p4) if jev_enabled() else {}
    result = run_async_composition_review(
        atk or None, threat_model=tm or None, jev_answers=answers)

    out_path = p4 / "async-composition.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_lifecycle_review(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.lifecycle_review import (
        run_lifecycle_review,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1 = output_dir / "p1_fingerprinting"
    p4 = output_dir / "p4_manual_review"
    atk = _load_json(
        args.attack_surface, p1 / "attack-surface.json", None, "attack-surface.json",
    )
    sm = _read_json_or_none(
        output_dir / "p2_threat_modeling" / "state-machine-analysis.json",
    )
    result = run_lifecycle_review(atk or None, sm, repo=repo, output_dir=p4)
    out_path = p4 / "lifecycle-review.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_business_logic_review(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.business_logic_review import (
        run_business_logic_review,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1 = output_dir / "p1_fingerprinting"
    p2 = output_dir / "p2_threat_modeling"
    p4 = output_dir / "p4_manual_review"
    inv = _load_json(
        args.invariants, p2 / "invariants.json", None, "invariants.json",
    )
    recon = _load_json(args.recon, p1 / "recon.json", None, "recon.json")
    # threat-model.specDriftFindings[] is a documented drift source (#1085)
    tm = _load_json(None, p2 / "threat-model.json", None, "threat-model.json")
    result = run_business_logic_review(
        inv or None, recon=recon or None, threat_model=tm or None, repo=repo,
        output_dir=p4,
    )
    out_path = p4 / "business-logic-review.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result, markdown=getattr(args, "markdown", False))


def _cmd_lane_briefing(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.lane_briefing import run_lane_briefing

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0 = output_dir / "p0_scoping"
    p1 = output_dir / "p1_fingerprinting"
    p2 = output_dir / "p2_threat_modeling"
    p4 = output_dir / "p4_manual_review"
    result = run_lane_briefing(
        repo,
        scope=_load_json(args.scope, p0 / "scope.json", None, "scope.json") or None,
        fingerprint=_load_json(None, p1 / "fingerprint.json", None, "fingerprint.json")
        or None,
        actors=_load_json(None, p1 / "actors.json", None, "actors.json") or None,
        value_flow=_load_json(None, p1 / "value-flow.json", None, "value-flow.json")
        or None,
        policies=_load_json(
            None, p2 / "expected-policies.json", None, "expected-policies.json",
        ) or None,
        recon=_load_json(None, p1 / "recon.json", None, "recon.json") or None,
        # Fourteen producers that computed the right thing and were read by
        # nothing; the briefing is where each becomes a lane lead.
        # (#3316-#3319, #3324, #3368, #3370, #3377, #3378, #3391, #3396)
        surface_sweep=_read_json_or_none(p4 / "surface-sweep.json"),
        async_composition=_read_json_or_none(p4 / "async-composition.json"),
        known_exploits=_read_json_or_none(
            output_dir / "p3_automated_triage" / "known-exploit-matches.json",
        ),
        adversary=_read_json_or_none(p2 / "adversary-hypotheses.json"),
        taint=_read_json_or_none(
            output_dir / "p3_automated_triage" / "taint.json",
        ),
        # The two p2 optimizers: the excess-privilege set becomes an
        # access-control lead, the allocation makes each lane budget-aware.
        # (#3377, #3378)
        privilege=_read_json_or_none(p2 / "privilege-minimization.json"),
        allocation=_read_json_or_none(p2 / "review-allocation.json"),
        read_only_reentrancy=_read_json_or_none(
            p1 / "read-only-reentrancy.json",
        ),
        # Four more that were available in the resource map and enforced
        # nowhere, plus the negative-space one whose entries are already
        # candidate findings. (#3368, #3370)
        message_lifecycle=_read_json_or_none(p2 / "message-lifecycle.json"),
        oapp_misuse=_read_json_or_none(p2 / "oapp-integration-misuse.json"),
        config_interactions=_read_json_or_none(p2 / "config-interactions.json"),
        lifecycle_review=_read_json_or_none(p4 / "lifecycle-review.json"),
        value_flow_completeness=_read_json_or_none(
            p1 / "value-flow-completeness.json",
        ),
        # Three more that were surfaced as resources and routed nowhere: the
        # cross-chain VM diff, the ZK verifier provenance, and the monotonicity
        # expectation-mismatches (whose reviewLeads were built for p4). (#3307)
        vm_semantic_diff=_read_json_or_none(p2 / "vm-semantic-diff.json"),
        zk_provenance=_read_json_or_none(p1 / "zk-provenance.json"),
        monotonicity=_read_json_or_none(
            output_dir / "p3_automated_triage" / "monotonicity.json",
        ),
        output_dir=p4,
    )
    _emit(p4 / "lane-briefing.json",
          _stamped("lane_briefing", output_dir, result),
          markdown=getattr(args, "markdown", False))


def _cmd_lane_convergence(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.lane_convergence import (
        run_lane_convergence,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"
    result = run_lane_convergence(
        p4, repo=repo, lanes_dispatched=getattr(args, "lanes", 0) or 0,
    )
    _emit(p4 / "lane-convergence.json", result,
          markdown=getattr(args, "markdown", False))


def _cmd_merge_lane_shards(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.finding_shards import merge_lane_shards

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"
    result = merge_lane_shards(p4, clear=not getattr(args, "keep_shards", False))
    _emit(p4 / "lane-shard-merge.json", result.to_dict(),
          markdown=getattr(args, "markdown", False))


def _cmd_review_workspace(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        run_semi_automated_review,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"

    # Assemble every upstream input from the shared PHASE_INPUTS spec so the CLI
    # and MCP paths cannot drift (root fix for #1259/#1260/#1261/#1280). The
    # graph-analysis (cross-contract accounting), fingerprint (drives the Soroban
    # review path) and cross-chain code scan are all declared once there; framework
    # lives on environment.json / scope.json, not the fingerprint (#1080), and
    # phase3-synthesis feeds 4B.4/4B.6 else they take the degraded raw-triage
    # path (#1081). Explicit `--<input>` flags still override the default path.
    overrides = {
        "review_prep": args.review_prep,
        "value_flow": args.value_flow,
        "invariants": args.invariants,
        "provenance": args.provenance,
        "target_profile": args.target_profile,
        "threat_model": args.threat_model,
        "attack_surface": args.attack_surface,
        "triage": args.triage,
        "actors": args.actors,
        "coverage_analysis": args.coverage_analysis,
        # Live since #2476 — p_rws now defines all three flags.
        "graph_analysis": args.graph_analysis,
        "fingerprint": args.fingerprint,
        "code_scan": args.code_scan,
    }
    arts = load_phase_artifacts(
        "review_workspace",
        output_dir,
        reader=lambda p: _load_json(None, p, None, p.name),
        overrides=overrides,
    )

    result = run_semi_automated_review(
        repo,
        review_prep=arts["review_prep"],
        value_flow=arts["value_flow"],
        invariants=arts["invariants"],
        provenance=arts["provenance"],
        target_profile=arts["target_profile"],
        threat_model=arts["threat_model"],
        attack_surface=arts["attack_surface"],
        triage=arts["triage"],
        actors=arts["actors"],
        coverage_analysis=arts["coverage_analysis"],
        graph_analysis=arts["graph_analysis"],
        fingerprint=arts["fingerprint"],
        code_scan=arts["code_scan"],
        phase3_synthesis=arts["phase3_synthesis"],
        environment=arts["environment"],
        scope=arts["scope"],
        output_dir=p4,
        skip_tools=args.skip_tools,
    )

    out_path = p4 / "review-workspace.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path,
          _stamped("review_workspace", output_dir, result.to_dict(),
                   overrides=overrides),
          markdown=getattr(args, "markdown", False))


# ── Phase 4C — Manual Findings Collection (Human-in-the-Loop) ───────────


def _emit_persisted(path: Path, fallback: dict, *, markdown: bool = False) -> None:
    """Emit the artifact **as `manual_findings._save` wrote it**.

    The 4C recorders persist a key-preserving merge (atomic temp+fsync+replace),
    then the shell re-serialized the *typed* return value over it — deleting
    every key outside the dataclass field set, including p5's
    `dynamicallyConfirmed`/`tool`/`counterexample`/`method` feedback that p6
    consumes and any top-level key other than findings/notes, and downgrading
    the atomic replace to a truncating write_text. Read back what was actually
    written and render from that. (#2347, #2349)

    Reading it back is not enough on its own: writing the same bytes out again
    still truncated `path` in place, voiding the temp+fsync+`os.replace` that
    `_save` uses precisely because findings.json is the auditor's work product —
    a crash in that window leaves it empty, and an empty findings.json reads as
    "no findings". Let `_save`'s atomic write stand; only print and render on top
    of it. The MCP twin took the same route. (#2373, mirrors #2380)
    """
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        # The recorder left nothing readable behind — write the typed fallback
        # rather than reporting a value that is not on disk.
        _emit(path, fallback, markdown=markdown)
        return
    print(json.dumps(data, indent=2))
    if markdown:
        md = _render_md(path.name, data)
        if md:
            write_text(path.with_suffix(".md"), md + "\n")


def _shard_lane(p4: Path, args: argparse.Namespace) -> str:
    """The lane to shard this record under, decided **once** per invocation.

    Resolved here and handed to the recorder rather than letting the recorder
    decide again, so the shell and the recorder cannot reach opposite
    conclusions about whether the shared artefact was written — which is what
    decides whether `_emit_persisted` is allowed to read it back. (#3330)
    """
    from audit_core.phases.p4_manual_review.manual_findings import shard_route

    return shard_route(p4, getattr(args, "lane_shard", "") or "")


def _emit_recorded(
    path: Path, result: dict, *, lane: str, markdown: bool = False,
) -> None:
    """Print a recorder's result, reading the artefact back only if one was written.

    A sharded record never touched ``path``, so ``_emit_persisted``'s fallback
    would *create* the shared artefact out of shard rows that carry no allocated
    id — and the merge would then record them a second time.

    The shard is printed alongside because the caller needs the **shard-local
    key** of the record it just wrote: that is its only handle for a later
    `promote-candidate`, since the global `F-00N` does not exist until
    `merge-lane-shards` allocates it. (#3330)
    """
    if lane:
        from audit_core.phases.p4_manual_review.finding_shards import (
            read_shard,
            shard_path,
            shard_to_dict,
        )

        p = shard_path(path.parent, lane)
        shard = read_shard(p)
        print(json.dumps({
            "sharded": True,
            "laneShard": lane,
            "shardPath": str(p),
            "mergeWith": "merge-lane-shards",
            "shard": shard_to_dict(shard) if shard is not None else {},
            "record": result,
        }, indent=2))
        return
    _emit_persisted(path, result, markdown=markdown)


def _cmd_add_finding(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.manual_findings import add_finding

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"
    lane_shard = _shard_lane(p4, args)
    result = add_finding(
        p4,
        lane_shard=lane_shard,
        lane=args.lane,
        status=args.status,
        severity=args.severity,
        title=args.title,
        file=args.file,
        line=args.line,
        description=args.description,
        riskCluster=args.risk_cluster,
        attackObjective=args.attack_objective,
        hypothesis=args.hypothesis,
        needsPoc=args.needs_poc,
        needsFuzz=args.needs_fuzz,
        needsFormal=args.needs_formal,
        finding_id=args.finding_id,
    )
    _emit_recorded(p4 / "findings.json", result.to_dict(), lane=lane_shard,
                   markdown=getattr(args, "markdown", False))


def _cmd_add_suspicious_site(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_suspicious_site,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"
    lane_shard = _shard_lane(p4, args)
    result = add_suspicious_site(
        p4,
        lane_shard=lane_shard,
        file=args.file,
        function=args.function,
        reason=args.reason,
        lane=args.lane,
        severity=args.severity,
        hypothesis=args.hypothesis,
        riskCluster=args.risk_cluster,
    )
    _emit_recorded(p4 / "suspicious-sites.json", result.to_dict(), lane=lane_shard,
                   markdown=getattr(args, "markdown", False))


def _cmd_promote_candidate(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.manual_findings import (
        promote_to_exploit_candidate,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"
    lane_shard = _shard_lane(p4, args)
    result = promote_to_exploit_candidate(
        p4,
        lane_shard=lane_shard,
        findingId=args.finding_id,
        lane=args.lane,
        title=args.title,
        severity=args.severity,
        attackPath=args.attack_path,
        readyForPoc=args.ready_for_poc,
        pocPath=getattr(args, "poc_path", None),
        trustedAdmin=args.trusted_admin,
        nonExploit=args.non_exploit,
        bugCondition=args.bug_condition,
    )
    _emit_recorded(p4 / "exploit-candidates.json", result.to_dict(), lane=lane_shard,
                   markdown=getattr(args, "markdown", False))


def _cmd_add_untested_invariant(args: argparse.Namespace) -> None:
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_untested_invariant,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p4 = output_dir / "p4_manual_review"
    lane_shard = _shard_lane(p4, args)
    result = add_untested_invariant(
        p4,
        lane_shard=lane_shard,
        description=args.description,
        category=args.category,
        source=args.source,
        invariant_id=args.invariant_id,
        expression=getattr(args, "expression", None),
        expression_lang=getattr(args, "expression_lang", None),
        notes=getattr(args, "notes", None),
    )
    _emit_recorded(p4 / "untested-invariants.json", result.to_dict(), lane=lane_shard,
                   markdown=getattr(args, "markdown", False))


def _cmd_autofix_patch(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p9_remediation.autofix_patch import run_autofix_patch

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    report = _load_json(
        args.report, output_dir / "p8_reporting" / "report.json", None, "report.json",
    )
    result = run_autofix_patch(
        report or None, gather_sources(repo), skip_tools=args.skip_tools,
        decisions_dir=output_dir / "p9_remediation")
    _emit(output_dir / "p9_remediation" / "autofix-patch.json",
          _stamped("autofix_patch", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_remediation_check(args: argparse.Namespace) -> None:
    from audit_core.phases.p9_remediation.automated_remediation import (
        merge_remediation,
        run_automated_remediation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1_dir = output_dir / "p1_fingerprinting"
    p4_dir = output_dir / "p4_manual_review"
    p5_dir = output_dir / "p5_dynamic_analysis"
    p6_dir = output_dir / "p6_exploit_development"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"
    p9_dir = output_dir / "p9_remediation"

    # doc 9.1: the fix set is the delivered report.json findings[]; the p4/p7
    # findings then only supply the source locus for that set (#1231).
    report = _load_json(
        getattr(args, "report", None), p8_dir / "report.json",
        None, "report.json",
    )
    findings = _load_fix_set(args.findings, p4_dir, p7_dir, p8_dir)
    test_results = _load_json(
        args.test_results, p5_dir / "test-results.json",
        None, "test-results.json",
    )
    triage = _load_json(
        args.triage, p7_dir / "triaged-findings.json",
        None, "triaged-findings.json",
    )
    validated_findings = _load_json(
        getattr(args, "validated_findings", None),
        p6_dir / "validated-findings.json", None, "validated-findings.json",
    )
    # p2.12 minimal mitigation cut-set — 9A.6's coverage-ranked fix order;
    # absent → clean no-op. (#3376)
    mitigation_cutset = _load_json(
        None, output_dir / "p2_threat_modeling" / "mitigation-cutset.json",
        None, "mitigation-cutset.json",
    )
    # The target profile 9A.6 gates those guards against: scope.json's upgrade
    # model, fingerprint.json's ERCs/dependencies, target-profile.json's protocol
    # type. Each is optional and an absent one gates nothing. (#3464)
    scope = _load_json(
        None, output_dir / "p0_scoping" / "scope.json", repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        None, output_dir / "p1_fingerprinting" / "fingerprint.json", None,
        "fingerprint.json",
    )
    target_profile = _load_json(
        None, output_dir / "p0_scoping" / "target-profile.json", None,
        "target-profile.json",
    )
    deployment_info: dict = {}
    if args.deployment_info and args.deployment_info.exists():
        try:
            deployment_info = json.loads(args.deployment_info.read_text())
        except (json.JSONDecodeError, OSError):
            pass

    out_path = p9_dir / "remediation.json"
    # Load any existing remediation up-front: its 9B review supplies the
    # storageLayoutSafe evidence, and it is merged back to preserve 9B/9C
    # fields on re-run. (#1231/#1219)
    existing_rem = _load_json(None, out_path, None, "remediation.json")

    result = run_automated_remediation(
        repo,
        findings,
        report=report,
        deployment_info=deployment_info,
        test_results=test_results,
        triage_results=triage,
        validated_findings=validated_findings,
        prior_review=(existing_rem or {}).get("review"),
        mitigation_cutset=mitigation_cutset or None,
        scope=scope or None,
        fingerprint=fingerprint or None,
        target_profile=target_profile or None,
        # 9A.7's input. The diff used to be computed in the MCP wrapper only,
        # so this entrypoint never produced it and the two emitted different
        # artefacts from the same inputs. (#3680)
        storage_baseline=_load_json(
            None, p1_dir / "storage-layout-baseline.json", None,
            "storage-layout-baseline.json") or None,
        fix_branch=args.fix_branch or "",
        base_branch=args.base_branch or "",
        output_dir=p9_dir,
        skip_tools=args.skip_tools,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    merged_rem = merge_remediation(existing_rem or None, result.to_dict())
    _emit(out_path, _stamped("remediation_check", output_dir, merged_rem),
          markdown=getattr(args, "markdown", False))


def _cmd_monitoring_setup(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.monitoring_setup import (
        run_monitoring_setup,
    )

    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p1_dir = output_dir / "p1_fingerprinting"
    p2_dir = output_dir / "p2_threat_modeling"
    p8_dir = output_dir / "p8_reporting"
    p9_dir = output_dir / "p9_remediation"
    p10_dir = output_dir / "p10_monitoring"

    remediation = _load_json(
        args.remediation, p9_dir / "remediation.json", None, "remediation.json",
    )
    report = _load_json(
        args.report, p8_dir / "report.json", None, "report.json",
    )
    actors = _load_json(None, p1_dir / "actors.json", repo / "actors.json", "actors.json")
    value_flow = _load_json(
        None, p1_dir / "value-flow.json", repo / "value-flow.json", "value-flow.json",
    )
    invariants = _load_json(
        None, p2_dir / "invariants.json", repo / "invariants.json", "invariants.json",
    )
    recon = _load_json(None, p1_dir / "recon.json", repo / "recon.json", "recon.json")
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )
    fingerprint = _load_json(
        None, p1_dir / "fingerprint.json", repo / "fingerprint.json", "fingerprint.json",
    )

    result = run_monitoring_setup(
        repo,
        remediation=remediation,
        report=report,
        actors=actors,
        value_flow=value_flow,
        invariants=invariants,
        recon=recon,
        scope=scope,
        fingerprint=fingerprint,
        output_dir=p10_dir,
    )

    out_path = p10_dir / "monitoring.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, _stamped("monitoring_setup", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_remediation_review(args: argparse.Namespace) -> None:
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p3_dir = output_dir / "p3_automated_triage"
    p4_dir = output_dir / "p4_manual_review"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"
    p9_dir = output_dir / "p9_remediation"

    remediation = _load_json(
        args.remediation, p9_dir / "remediation.json", None, "remediation.json",
    )
    findings = _load_fix_set(args.findings, p4_dir, p7_dir, p8_dir)
    triage = _load_json(
        args.triage, p7_dir / "triaged-findings.json",
        p3_dir / "triage.json", "triage.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    # upgradeModel is auto-detected onto the fingerprint (#1226)
    fingerprint = _load_json(
        None, output_dir / "p1_fingerprinting" / "fingerprint.json",
        repo / "fingerprint.json", "fingerprint.json",
    )

    result = run_semi_automated_remediation(
        repo, remediation,
        findings=findings, triage=triage, scope=scope,
        fingerprint=fingerprint or None,
        output_dir=p9_dir, skip_tools=args.skip_tools,
    )

    out_path = p9_dir / "remediation-review.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, _stamped("remediation_review", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_remediation_finalize(args: argparse.Namespace) -> None:
    from audit_core.phases.p9_remediation.manual_remediation import (
        run_manual_remediation,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p4_dir = output_dir / "p4_manual_review"
    p7_dir = output_dir / "p7_severity_triage"
    p8_dir = output_dir / "p8_reporting"
    p9_dir = output_dir / "p9_remediation"

    remediation = _load_json(
        args.remediation, p9_dir / "remediation.json", None, "remediation.json",
    )
    review = _load_json(
        args.review, p9_dir / "remediation-review.json",
        None, "remediation-review.json",
    )
    findings = _load_fix_set(args.findings, p4_dir, p7_dir, p8_dir)
    scope = _load_json(
        getattr(args, "scope", None), p0_dir / "scope.json",
        repo / "scope.json", "scope.json",
    )
    # optional auditor per-finding status overrides (the manual 9C lever) (#1228)
    overrides = _load_json(
        getattr(args, "status_overrides", None), p9_dir / "status-overrides.json",
        None, "status-overrides.json",
    )
    # optional posture-B fix-review verdicts overlay — a note hint only.
    rootcause_verdicts = _load_json(
        None, p9_dir / "rootcause-verdicts.json", None, "rootcause-verdicts.json",
    )

    result = run_manual_remediation(
        repo, remediation, review,
        findings=findings, scope=scope,
        auditor=args.auditor or "",
        date=args.date or "",
        verified_commit_range=args.commit_range or "",
        status_overrides=overrides or None,
        rootcause_verdicts=rootcause_verdicts or None,
        output_dir=p9_dir,
    )

    out_path = p9_dir / "remediation.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, _stamped("remediation_finalize", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_monitor_scaffold(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
        run_semi_automated_monitoring,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"
    p2_dir = output_dir / "p2_threat_modeling"
    p8_dir = output_dir / "p8_reporting"
    p10_dir = output_dir / "p10_monitoring"

    monitoring = _load_json(
        args.monitoring, p10_dir / "monitoring.json", None, "monitoring.json",
    )
    invariants = _load_json(
        args.invariants, p2_dir / "invariants.json", None, "invariants.json",
    )
    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    report = _load_json(
        getattr(args, "report", None), p8_dir / "report.json", None, "report.json",
    )

    # 10.8's compiled configs become real files here: a Forta manifest or a
    # Sentinel config is only a deployable watcher once it is on disk. Absent
    # (the tool did not run) is a clean no-op. (#3367)
    compiled = _load_json(
        None, p10_dir / "compiled-monitors.json", None, "compiled-monitors.json",
    )
    scaffolds, workflow = run_semi_automated_monitoring(
        repo, monitoring,
        invariants=invariants, scope=scope, report=report,
        compiled_monitors=compiled or None, output_dir=p10_dir,
    )

    # Fold the emitted scaffolds + re-audit workflow back into monitoring.json.
    monitoring = monitoring or {}
    monitoring["scaffolds"] = [s.__dict__ for s in scaffolds]
    ca = monitoring.get("continuousAudit")
    if not isinstance(ca, dict):
        ca = {}
    ca["reAuditWorkflow"] = workflow.__dict__
    monitoring["continuousAudit"] = ca

    out_path = p10_dir / "monitoring.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, monitoring, markdown=getattr(args, "markdown", False))


def _cmd_invariant_monitor(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.monitor_lowering import (
        run_invariant_monitors,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p2_dir = output_dir / "p2_threat_modeling"
    p10_dir = output_dir / "p10_monitoring"
    invariants = _load_json(
        args.invariants, p2_dir / "invariants.json", None, "invariants.json",
    )
    # The artifact is shared with exploit-monitor, so this run must read what is
    # already there and preserve the other origin's rows. (#3367)
    existing = _load_json(
        None, p10_dir / "monitor-patterns.json", None, "monitor-patterns.json",
    )
    result = run_invariant_monitors(
        invariants or None,
        existing=existing or None,
        severity=getattr(args, "severity", "high"),
    )
    _emit(p10_dir / "monitor-patterns.json",
          _stamped("invariant_monitor", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_exploit_monitor(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.monitor_lowering import (
        run_exploit_monitors,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p6_dir = output_dir / "p6_exploit_development"
    p10_dir = output_dir / "p10_monitoring"
    chains = _load_json(
        args.exploit_chains, p6_dir / "exploit-chains.json", None,
        "exploit-chains.json",
    )
    validated = _load_json(
        args.validated_findings, p6_dir / "validated-findings.json", None,
        "validated-findings.json",
    )
    existing = _load_json(
        None, p10_dir / "monitor-patterns.json", None, "monitor-patterns.json",
    )
    result = run_exploit_monitors(
        chains or None, validated or None,
        existing=existing or None,
        severity=getattr(args, "severity", "critical"),
        repo=repo, jev_output_dir=p10_dir,
    )
    _emit(p10_dir / "monitor-patterns.json",
          _stamped("exploit_monitor", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_monitor_compile(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.monitor_lowering import (
        run_monitor_compile,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p10_dir = output_dir / "p10_monitoring"
    patterns = _load_json(
        args.patterns, p10_dir / "monitor-patterns.json", None,
        "monitor-patterns.json",
    )
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json", "scope.json",
    )
    report = _load_json(
        args.report, output_dir / "p8_reporting" / "report.json", None,
        "report.json",
    )
    result = run_monitor_compile(
        patterns or None,
        backends=getattr(args, "backends", None),
        scope=scope or None, report=report or None,
    )
    _emit(p10_dir / "compiled-monitors.json",
          _stamped("monitor_compile", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_monitor_placement(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.monitor_placement import (
        run_monitor_placement,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p10_dir = output_dir / "p10_monitoring"
    value_flow = _load_json(
        args.value_flow, output_dir / "p1_fingerprinting" / "value-flow.json",
        None, "value-flow.json",
    )
    monitoring = _read_json_or_none(p10_dir / "monitoring.json")
    patterns = _read_json_or_none(p10_dir / "monitor-patterns.json")
    result = run_monitor_placement(
        value_flow or None, monitoring, patterns, budget=args.budget,
        repo=repo, jev_output_dir=p10_dir)
    _emit(p10_dir / "monitor-placement.json",
          _stamped("monitor_placement", output_dir, result.to_dict()),
          markdown=getattr(args, "markdown", False))


def _cmd_monitor_finalize(args: argparse.Namespace) -> None:
    from audit_core.phases.p10_monitoring.manual_monitoring import (
        monitor_finalize_jev_inputs,
        run_manual_monitoring,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p8_dir = output_dir / "p8_reporting"
    p10_dir = output_dir / "p10_monitoring"

    monitoring = _load_json(
        args.monitoring, p10_dir / "monitoring.json", None, "monitoring.json",
    )
    report = _load_json(
        args.report, p8_dir / "report.json", None, "report.json",
    )
    # Manual-tier levers: the concrete on-call escalation tree and the re-audit
    # workflow, entered as inline JSON (#1246).
    esc = _parse_json_arg(getattr(args, "escalation", None), "escalation")
    escalation_tree = [str(x) for x in esc] if isinstance(esc, list) else None
    wf = _parse_json_arg(getattr(args, "re_audit_workflow", None), "re-audit-workflow")
    re_audit_workflow = wf if isinstance(wf, dict) else None

    result = run_manual_monitoring(
        repo, monitoring,
        report=report,
        re_audit_workflow=re_audit_workflow,
        owner=args.owner or "",
        on_call=args.on_call or "",
        war_room=args.war_room or "",
        pause_drill_date=args.pause_drill_date or "",
        escalation_tree=escalation_tree,
        runbook_base=args.runbook_base or "",
        re_audit_scope=getattr(args, "re_audit_scope", None) or "",
        last_diff_reviewed=getattr(args, "last_diff_reviewed", None) or "",
        output_dir=p10_dir,
        **monitor_finalize_jev_inputs(output_dir, getattr(args, "submissions", None)),
    )

    out_path = p10_dir / "monitoring.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_scope_conflicts(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.semi_automated_scoping import (
        run_semi_automated_scoping,
    )

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"

    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )

    result = run_semi_automated_scoping(
        repo, scope, output_dir=p0_dir, skip_tools=args.skip_tools,
    )

    out_path = p0_dir / "scope-conflicts.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))


def _cmd_scope_signoff(args: argparse.Namespace) -> None:
    from audit_core.phases.p0_scoping.manual_scoping import run_manual_scoping

    repo: Path = args.repo.resolve()
    # Every sibling handler guards the path; these eleven did not, so a typo'd
    # repo exited 0 after creating `<typo>/audit-output/…` and writing an empty
    # artefact — an auditor reads "the call graph is empty" or "0% coverage"
    # rather than "the path was wrong". (#2915, #2979)
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
    output_dir = (
        args.output_dir.resolve() if args.output_dir else default_output_dir(repo)
    )
    p0_dir = output_dir / "p0_scoping"

    scope = _load_json(
        args.scope, p0_dir / "scope.json", repo / "scope.json", "scope.json",
    )
    conflicts = _load_json(
        args.conflicts, p0_dir / "scope-conflicts.json",
        None, "scope-conflicts.json",
    )

    # The three 0C.2 manual levers were reachable only from Python: the phase
    # has always accepted them, but nothing registered them, so an auditor could
    # not record what the client actually agreed to. (#2844)
    result = run_manual_scoping(
        repo, scope,
        conflicts=conflicts,
        client=args.client or "",
        auditor=args.auditor or "",
        date=args.date or "",
        commit=args.commit or "",
        agreed_in_scope=_json_list_arg(args.agreed_in_scope, "agreed-in-scope"),
        assumptions=_json_list_arg(args.assumptions, "assumptions"),
        out_of_scope_acks=_json_list_arg(
            args.out_of_scope_acks, "out-of-scope-acks"),
        output_dir=p0_dir,
    )

    out_path = p0_dir / "scope-signoff.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))


# ── Uniform Phase-3.1 source scanners (table-driven, #1683) ──────────────
# Each resolves the repo, runs the module's ``scan_repo``, and folds the
# result into static-analysis.json — differing only by module and fold
# label. Registered from this table instead of 38 copy-paste handler +
# subparser pairs. Non-uniform scanners (extra CLI args, extra inputs, or
# prior-phase reads) stay explicit as their own _cmd_* functions.
# spec = (subcommand, aliases, help, scan_module, fold_label)
_SCAN_SPECS: tuple[tuple[str, tuple[str, ...], str, str, str], ...] = (
    ('aa-ext-scan', (), 'Phase 3.1.45: ERC-7710/7715 / ERC-7484 / ERC-7674 smart-account & approval extensions. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.aa_ext_scan', 'aa-ext-scan'),
    ('aa-scan', (), 'Phase 3.1.37: ERC-4337 account-abstraction depth. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.aa_scan', 'aa-scan'),
    ('access-scan', (), 'Phase 3.1.9: access control / privilege. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.access_scan', 'access-scan'),
    ('account-compat-scan', (), 'Phase 3.1.32: smart-account assumptions (unsafe ERC721 transfer, missing EIP-1271). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.account_compat_scan', 'account-compat-scan'),
    ('account-sig-scan', (), 'Phase 3.1.43: ERC-6492 / ERC-7739 smart-account signature validation. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.account_sig_scan', 'account-sig-scan'),
    ('accrual-scan', (), 'Phase 3.1.53: stale reward/interest accumulator: a stake/deposit/withdraw (MasterChef/Synthetix) or borrow/repay/redeem (Compound-fork) path that mutates balances without first syncing the accumulator (no updatePool/updateReward/accrueInterest modifier and no sync call before the mutation), so rewards/debt price against a stale accRewardPerShare/rewardPerToken/borrowIndex. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.accrual_scan', 'accrual-scan'),
    ('arithmetic-scan', (), 'Phase 3.1.8: unsafe downcast / precision. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.arithmetic_scan', 'arithmetic-scan'),
    ('array-length-scan', (), 'Phase 3.1.55: parallel-array length mismatch: a function that iterates two or more co-indexed dynamic-array arguments (a[i], b[i]) in a loop with no length-equality check, so a caller passing arrays of different lengths reverts the batch partway (griefing) or, under unchecked indexing, pairs mismatched elements; generalises the ERC-1155-specific nft-scan check to airdrop/batch-transfer/governance-execute entry points. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.array_length_scan', 'array-length-scan'),
    ('async-vault-scan', (), 'Phase 3.1.38: ERC-7540 async-vault safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.async_vault_scan', 'async-vault-scan'),
    ('attested-settlement-scan', (), 'Phase 3.1.49: off-chain-attested reward settlement / Merkle distributor (root swappable with no timelock, claim payout not bound to the earner, index-only nullifier replayable across root updates, deadline-less unclaimed sweep). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.attested_settlement_scan', 'attested-settlement-scan'),
    ('balance-scan', (), 'Phase 3.1.28: balance assumption / forced ether. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.balance_scan', 'balance-scan'),
    ('blob-scan', (), 'Phase 3.1.63: EIP-4844 blob opcodes: a blobhash(index) return consumed without a zero-check (BLOBHASH yields bytes32(0) for an index past the tx blob count, and for a tx with no blobs, so an absent blob is recorded as a valid versioned hash), and block.blobbasefee priced straight into a value path with no cap. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.blob_scan', 'blob-scan'),
    ('bridge-scan', (), 'Phase 3.1.17: cross-chain / bridge safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.bridge_scan', 'bridge-scan'),
    ('callback-auth-scan', (), 'Phase 3.1.54: receiver-side flash-loan / DEX pool callback authentication: a callback the lender/pool invokes (ERC-3156 onFlashLoan, Aave executeOperation, Balancer/Morpho receiveFlashLoan, Uniswap V2/V3 swap/mint/flash callbacks) that never verifies msg.sender is the lender/pool (no msg.sender check, caller-authority modifier or verifyCallback), so anyone can call it directly with forged arguments; plus onFlashLoan/executeOperation that check the caller but never bind initiator == address(this). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.callback_auth_scan', 'callback-auth-scan'),
    ('checkpoint-scan', (), 'Phase 3.1.46a: governance checkpoint binary-search off-by-one + delegation-not-moved-on-transfer. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.checkpoint_scan', 'checkpoint-scan'),
    ('circom-scan', (), 'Phase 3.1.75: Circom ZK-circuit constraint shapes, no toolchain needed: a <-- assignment no constraint binds, assert() over a signal standing in for a constraint, an entry-template input reaching a LessThan-family comparator with no range check (or a non-strict Num2Bits(>=254)), a division whose divisor is never constrained non-zero, and a public signal no constraint mentions. Reads the target\'s own *.circom (vendored circomlib excluded). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.circom_scan', 'circom-scan'),
    ('code-hygiene-scan', (),'Phase 3.1: code-hygiene class 34: evaluation-order (34.3) + magic-number (34.6) patterns. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.code_hygiene_scan', 'code-hygiene-scan'),
    ('codeless-call-scan', (), 'Phase 3.1.57: call to a codeless address ("phantom function"): a low-level call/staticcall that encodes a function invocation and checks its success bool but never verifies the target has code, so a call to an EOA / not-yet-deployed / post-selfdestruct address returns success=true with empty returndata and the require passes against a silent no-op. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.codeless_call_scan', 'codeless-call-scan'),
    ('context-hazard-scan', (), 'Phase 3.1.34: latent context hazards (immutable in upgradeable, tx.gasprice logic). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.context_hazard_scan', 'context-hazard-scan'),
    ('dos-scan', (), 'Phase 3.1.11: denial-of-service / griefing. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.dos_scan', 'dos-scan'),
    ('eip7702-scan', (), 'Phase 3.1.36: EIP-7702 delegated-EOA safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.eip7702_scan', 'eip7702-scan'),
    ('emergency-scan', (), 'Phase 3.1.21: emergency stop / pausability. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.emergency_scan', 'emergency-scan'),
    ('encoding-scan', (), 'Phase 3.1.25: encoding / assembly safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.encoding_scan', 'encoding-scan'),
    ('erc20-scan', (), 'Phase 3.1.27: ERC20 return-value safety (unchecked transfer/approve). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.erc20_scan', 'erc20-scan'),
    ('erc2771-scan', (), 'Phase 3.1.46b: ERC-2771 trusted-forwarder context spoofing (mixed _msgSender()/msg.sender identity, settable forwarder, unguarded override). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.erc2771_scan', 'erc2771-scan'),
    ('erc3009-scan', (), 'Phase 3.1.46: ERC-3009 transferWithAuthorization safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.erc3009_scan', 'erc3009-scan'),
    ('erc777-scan', (), 'Phase 3.1.64: ERC-777 hook reentrancy: a tokensReceived/tokensToSend hook that acts on its arguments without checking who called it (anyone can call it directly and forge the deposit it credits), a token transfer followed by a state write with no reentrancy guard in a file that already talks to ERC-777 (the transfer runs the counterparty hook before it returns), and a caller-supplied-token transfer-then-state emitted as a low-confidence token-compatibility lead. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.erc777_scan', 'erc777-scan'),
    ('ethvalue-scan', (), 'Phase 3.1.23: ETH value accounting (msg.value in loop, locked ether). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.ethvalue_scan', 'ethvalue-scan'),
    ('fiat-shamir-scan', (), 'Phase 3.1.50: Fiat-Shamir transcript-completeness (taxonomy 16.7, the "Frozen Heart" class): for a PLONK / Halo2 / Nova / Bulletproofs verifier, flag a public input or prover commitment not absorbed into the challenge transcript before it is drawn; a transcript that can\'t be reconstructed emits a review checklist. Groth16 has no Fiat-Shamir, so no finding. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.fiat_shamir_scan', 'fiat-shamir-scan'),
    ('gas-scan', (), 'Phase 3.1.18: gas / griefing depth. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.gas_scan', 'gas-scan'),
    ('gasparam-scan', (), 'Phase 3.1.29: gas parameter / gas dependence (hardcoded call gas, gasleft branch). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.gasparam_scan', 'gasparam-scan'),
    ('governance-scan', (), 'Phase 3.1.16: governance / flash-loan safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.governance_scan', 'governance-scan'),
    ('hook-scan', (), 'Phase 3.1.35: Uniswap V4 / singleton-AMM hook safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.hook_scan', 'hook-scan'),
    ('identifier-scan', (), 'Phase 3.1.33: identifier / name safety (state-var shadowing, homoglyphs). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.identifier_scan', 'identifier-scan'),
    ('intent-scan', (), 'Phase 3.1.40: ERC-7683 cross-chain intent settlement safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.intent_scan', 'intent-scan'),
    ('l2-scan', (), 'Phase 3.1.52: L2 / rollup execution semantics (Arbitrum L1-to-L2 address-alias auth, OP-Stack xDomainMessageSender without a messenger caller guard, unsafe retryable ticket, block.number-as-time on L2). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.l2_scan', 'l2-scan'),
    ('lowlevel-scan', (), 'Phase 3.1.13: low-level call safety (unchecked, arbitrary). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.lowlevel_scan', 'lowlevel-scan'),
    ('mev-scan', (), 'Phase 3.1.12: MEV / ordering (slippage, deadline). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.mev_scan', 'mev-scan'),
    ('modular-account-scan', (), 'Phase 3.1.41: ERC-6900 / ERC-7579 modular smart-account safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.modular_account_scan', 'modular-account-scan'),
    ('nft-scan', (), 'Phase 3.1.20: NFT safety (safe-mint reentrancy, batch length). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.nft_scan', 'nft-scan'),
    ('oracle-guard-scan', (), 'Phase 3.1.31: oracle answer validation (chainlink bounds, sequencer uptime). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.oracle_guard_scan', 'oracle-guard-scan'),
    ('oracle-scan', (), 'Phase 3.1.7: stale oracle / spot-price manipulation. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.oracle_scan', 'oracle-scan'),
    ('pause-coverage-scan', (), 'Phase 3.1.56: pause coverage: a permissionless, value-moving external/public function that omits the pause guard in a contract that pause-gates other functions (whenNotPaused / require(!paused())), so the emergency stop does not halt this drain path during an incident; access-controlled admin paths and unpause/rescue/emergency names are excluded. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.pause_coverage_scan', 'pause-coverage-scan'),
    ('permit-scan', (), 'Phase 3.1.48: Permit2 + EIP-2612 permit safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.permit_scan', 'permit-scan'),
    ('pragma-scan', (), 'Phase 3.1.22: compiler / pragma safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.pragma_scan', 'pragma-scan'),
    ('precompile-crypto-scan', (), 'Phase 3.1.49: crypto-precompile / on-chain-verifier missing guards (BN254 success flag / pairing == 1 / point on-curve, BLS12-381 subgroup, P-256 low-s, WebAuthn challenge binding, ZK nullifier / context binding). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.precompile_crypto_scan', 'precompile-crypto-scan'),
    ('proxy-scan', (), 'Phase 3.1.10: upgradeability / proxy safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.proxy_scan', 'proxy-scan'),
    ('randomness-scan', (), 'Phase 3.1.14: randomness / time dependence. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.randomness_scan', 'randomness-scan'),
    ('restaking-scan', (), 'Phase 3.1.39: restaking / LST-LRT safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.restaking_scan', 'restaking-scan'),
    ('safe-module-scan', (), 'Phase 3.1.46c: Safe module / transaction-guard reachability (unguarded execTransactionFromModule / enableModule, guard delegatecall bypass or unconditional-revert brick). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.safe_module_scan', 'safe-module-scan'),
    ('selfdestruct-scan', (), 'Phase 3.1.51: EIP-6780 SELFDESTRUCT-semantics reliance (post-Dencun SELFDESTRUCT no longer deletes code/storage outside the creation tx): kill-switch / state-reset reliance, CREATE2 destroy-then-redeploy reliance, and deprecated selfdestruct. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.selfdestruct_scan', 'selfdestruct-scan'),
    ('slippage-scan', (), 'Phase 3.1.12a: spoofable slippage bound: a swap whose non-zero minimum-out is computed in-tx from a manipulable spot/preview read (getAmountsOut / slot0 / previewRedeem / convertToAssets) rather than a caller parameter or oracle/TWAP, so a sandwich moves the bound with the pool. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.slippage_scan', 'slippage-scan'),
    ('slot-alias-scan', (), 'Phase 3.1.60: symbolic storage-slot aliasing: two accesses alias iff their symbolic addresses can be equal (proxy/implementation sequential-slot clash, assembly sstore landing inside a declared variable region, non-canonical or colliding ERC-7201 namespace, state declared past __gap). Disjointness is modulo keccak injectivity, and an assembly slot that does not reduce is unknown rather than a finding. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.slot_alias_scan', 'slot-alias-scan'),
    ('spec-conformance-scan', (), 'Phase 3.1.59: spec-conformance seeds: a NatSpec-vs-code access contradiction (doc ascribes control to one authority ("Allows the owner to…") while the code enforces a different one, onlyRole(MANAGER_ROLE)) and developer TODO/FIXME markers stating an unmet requirement. Advisory review seeds for the hardest bug class (intent divergence), NOT in scan_all. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.spec_conformance_scan', 'spec-conformance-scan'),
    ('storage-copy-scan', (), 'Phase 3.1.73: struct copied to memory, mutated, never written back. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.storage_copy_scan', 'storage-copy-scan'),
    ('storage-scan', (), 'Phase 3.1.24: storage / memory safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.storage_scan', 'storage-scan'),
    ('stuck-value-scan', (), 'Phase 3.1.58: value sink with no drain: value-holding storage (accrued reward/fee/escrow mapping) credited (incremented) but with no reachable outflow (no decrement, reset, delete, or transfer that spends it), so recoverable value is permanently locked. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.stuck_value_scan', 'stuck-value-scan'),
    ('tba-scan', (), 'Phase 3.1.42: ERC-6551 token-bound-account safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.tba_scan', 'tba-scan'),
    ('token-standard-scan', (), 'Phase 3.1.48: emerging token-standard safety (ERC-6909 / ERC-2981 / ERC-4907). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.token_standard_scan', 'token-standard-scan'),
    ('transient-scan', (), 'Phase 3.1.48: Transient-storage (EIP-1153) failure modes (lock not cleared on exit, transient approval surviving intra-tx). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.transient_scan', 'transient-scan'),
    ('unicode-scan', (), 'Phase 3.1.30: unicode source safety (Trojan Source, invisible chars). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.unicode_scan', 'unicode-scan'),
    ('validation-scan', (), 'Phase 3.1.19: input validation (zero-address, approvals). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.validation_scan', 'validation-scan'),
    ('vault-scan', (), 'Phase 3.1.15: ERC4626 vault safety (inflation, rounding). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.vault_scan', 'vault-scan'),
    ('vrf-scan', (), 'Phase 3.1.14a: Chainlink VRF integration misuse: a hand-rolled fulfillRandomWords / rawFulfillRandomWords callback that is externally callable, does not inherit VRFConsumerBaseV2/V2Plus, and never checks msg.sender against the coordinator (forgeable randomness), or one that drops its requestId (fulfillment not bound to a tracked request). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.vrf_scan', 'vrf-scan'),
    ('vyper-scan', (), 'Phase 3.1.47: Vyper compiler version-advisory (@nonreentrant miscompilation). Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.vyper_scan', 'vyper-scan'),
    ('interval-scan', (), 'Phase 3.1.60: interval-domain abstract interpretation: proven-violable silent (pre-0.8/unchecked) arithmetic wraparound. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.interval_scan', 'interval-scan'),
    ('conservation-scan', (), 'Phase 3.1.61: asset-conservation: value credited (mint / balance increase) with no matching debit or inflow. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.conservation_scan', 'conservation-scan'),
    ('effect-scan', (), 'Phase 3.1.62: effect ordering (CEI): state written after an external call. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.effect_scan', 'effect-scan'),
    ('xerc20-scan', (), 'Phase 3.1.44: ERC-7281 (xERC20) / ERC-7802 crosschain-token safety. Writes static-analysis.json',
     'audit_core.phases.p3_automated_triage.xerc20_scan', 'xerc20-scan'),
)


def _make_scan_handler(
    module: str, label: str,
) -> Callable[[argparse.Namespace], None]:
    """Build the handler for a uniform Phase-3.1 scanner (see _SCAN_SPECS)."""
    def _handler(args: argparse.Namespace) -> None:
        import importlib
        import inspect

        from audit_core.phases.p3_automated_triage._sa_merge import scope_beside
        mod = importlib.import_module(module)
        repo: Path = args.repo.resolve()
        if not repo.is_dir():
            sys.exit(f"error: {repo} is not a directory")
        # Optional per-detector hook: a detector whose precondition excludes
        # part of the target says so here, and it lands in the run's
        # `coverageLimitation` rather than nowhere. (#3419)
        limitation = ""
        hook = getattr(mod, "coverage_limitation_for", None)
        if callable(hook):
            limitation = str(hook(repo) or "")
        # A detector that can honour the engagement's scope is handed it, the
        # same test the MCP registrar applies, so the two surfaces stay in
        # step. No module in _SCAN_SPECS takes the parameter yet -- `scan_all`,
        # which does, has its own handler. (#3723)
        output_dir = (
            args.output_dir.resolve() if args.output_dir
            else default_output_dir(repo)
        )
        sa_path = output_dir / "p3_automated_triage" / "static-analysis.json"
        findings = (
            mod.scan_repo(repo, scope_beside(sa_path))
            if "scope" in inspect.signature(mod.scan_repo).parameters
            else mod.scan_repo(repo))
        _fold_scan_into_static_analysis(
            args, findings, label, limitation=limitation)
    return _handler


def _register_scan_subcommands(sub: argparse._SubParsersAction) -> None:
    """Register the uniform Phase-3.1 scanners from :data:`_SCAN_SPECS`."""
    for name, aliases, helptext, module, label in _SCAN_SPECS:
        p = sub.add_parser(name, aliases=list(aliases), help=helptext)
        p.add_argument("repo", type=Path, help="Path to the target repository")
        p.add_argument(
            "--output-dir", type=Path, default=None,
            help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
        )
        p.set_defaults(func=_make_scan_handler(module, label))

def build_parser(*, include_packs: bool = True) -> argparse.ArgumentParser:
    """Construct the full ``audit-core`` argument parser (all subcommands).

    Extracted from ``main()`` so the parser can be introspected — e.g. the
    README/AGENTS capability-count guard counts the registered subcommands
    directly rather than counting ``add_parser`` source literals, which lets
    subcommands be registered from a table without the docs understating the
    real command surface (#1683).

    ``include_packs=False`` registers only the core EVM subcommands (skips the
    seamed language packs), so the guard can count the core surface in
    isolation."""
    parser = argparse.ArgumentParser(
        prog="audit-core",
        description="Web3 security automation framework",
    )
    parser.add_argument(
        "--markdown", "--md", action="store_true",
        help="Write a human-readable Markdown summary next to each JSON artifact",
    )
    parser.add_argument(
        "--config", type=Path, default=None, dest="config_path",
        help=f"Config file path (default: ./{CONFIG_NAME} if present)",
    )
    parser.add_argument(
        "--allow-open-phases", action="store_true",
        help=(
            "Run this command even though an earlier phase still has unaccounted "
            "tools (see `audit-core phase-status`). One-shot override of the "
            "phase-order gate; the phase stays open for the next command."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ── init ────────────────────────────────────────────────────────────
    p_init = sub.add_parser(
        "init",
        help="Scaffold audit output directory with blank JSON templates",
    )
    p_init.add_argument(
        "output",
        type=Path,
        nargs="?",
        default=Path(DEFAULT_OUTPUT_DIR),
        help=f"Output directory (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument(
        "--force", action="store_true", help="Overwrite existing files"
    )
    p_init.set_defaults(func=_cmd_init)

    p_val = sub.add_parser(
        "validate",
        aliases=["check"],
        help="Validate audit-output artefacts for schema / cross-phase drift",
    )
    p_val.add_argument(
        "output", type=Path, nargs="?", default=Path(DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    p_val.set_defaults(func=_cmd_validate)

    p_doctor = sub.add_parser(
        "doctor",
        help="Cross-artefact consistency linter: contract, id-join, dead-output "
             "and degraded-vs-clean checks across a run (exits non-zero on 🔴)",
    )
    p_doctor.add_argument(
        "run", type=Path, nargs="?", default=Path(DEFAULT_OUTPUT_DIR),
        help=f"Audit run directory (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    p_doctor.add_argument(
        "--run", type=Path, default=None, dest="run_flag",
        help="Audit run directory (alternative to the positional argument)",
    )
    p_doctor.add_argument(
        "--json", action="store_true", help="Emit JSON instead of a report"
    )
    p_doctor.set_defaults(func=_cmd_doctor)

    p_mode = sub.add_parser(
        "engagement-mode",
        help="Record the kind of engagement: formal, bounty or pr-diff. The last "
             "two waive client ceremony and phase 10. With no --mode, show it",
    )
    p_mode.add_argument("repo", type=Path, help="Path to the target repository")
    p_mode.add_argument("--mode", default="", choices=["", *_ENGAGEMENT_MODES])
    p_mode.add_argument(
        "--base", default="", help="Base revision, required for pr-diff")
    p_mode.add_argument("--head", default="", help="Head revision (pr-diff)")
    p_mode.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mode.set_defaults(func=_cmd_engagement_mode)

    p_pstatus = sub.add_parser(
        "phase-status",
        help="Show what each phase still has open for the phase-order gate "
             "(run / skipped / degraded / waived vs unaccounted)",
    )
    p_pstatus.add_argument("repo", type=Path, help="Path to the target repository")
    p_pstatus.add_argument(
        "--phase", default="", help="Limit the report to one phase (p0..p10)",
    )
    p_pstatus.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pstatus.set_defaults(func=_cmd_phase_status)

    p_pwaive = sub.add_parser(
        "phase-waive",
        help="Record a phase's tool as not applicable to this target, with a "
             "reason, so the phase can close honestly",
    )
    p_pwaive.add_argument("repo", type=Path, help="Path to the target repository")
    p_pwaive.add_argument(
        "--phase", required=True, help="Phase the tool belongs to (p0..p10)",
    )
    p_pwaive.add_argument(
        "--tool", action="append", default=[], required=True, metavar="NAME",
        help='Tool to waive; repeatable, comma-separated, or "*" for everything '
             "still open in the phase",
    )
    p_pwaive.add_argument(
        "--kind", default="not_applicable",
        choices=["not_applicable", "ordering_override"],
        help="Why this is waived: the tool does not apply to this target "
             "(default), or you are overriding phase ordering. The second is "
             "recorded as its own category so a reader can tell them apart",
    )
    p_pwaive.add_argument(
        "--reason", required=True,
        help="Why the tool does not apply to this target (recorded in the ledger)",
    )
    p_pwaive.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pwaive.set_defaults(func=_cmd_phase_waive)

    p_spec = sub.add_parser(
        "record-specialist",
        help="Record how one of a phase's specialist lanes was covered: "
             "dispatched, done by the lead itself, or N/A with a reason",
    )
    p_spec.add_argument("repo", type=Path, help="Path to the target repository")
    p_spec.add_argument(
        "--phase", required=True, help="Phase the specialist belongs to (p0..p10)")
    p_spec.add_argument(
        "--specialist", required=True, metavar="NAME",
        help="Specialist agent name, as listed in the phase lead's roster")
    p_spec.add_argument(
        "--status", default="dispatched",
        choices=list(_SPECIALIST_STATES),
        help="dispatched (a subagent did it), lead (the lead did that "
             "specialist's work itself), or not_applicable (with --note)")
    p_spec.add_argument(
        "--note", default="",
        help="Why, recorded in the ledger. Required for not_applicable")
    p_spec.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_spec.set_defaults(func=_cmd_record_specialist)

    p_tdefect = sub.add_parser(
        "record-tool-defect",
        help="Record an audit-core defect found (and fixed) while an audit ran, "
             "so the run's two framework revisions are on the record",
    )
    p_tdefect.add_argument("repo", type=Path, help="Path to the target repository")
    # Not `required=True`: `--update-index` closes out an existing row and needs
    # none of them. The handler enforces all three on the append path, so the
    # only thing that changed is WHERE the requirement is stated. (#3696)
    p_tdefect.add_argument(
        "--tool", default="", help="The audit-core tool that was defective")
    p_tdefect.add_argument(
        "--symptom", default="",
        help="What was actually observed: the wrong output, verbatim where short")
    p_tdefect.add_argument(
        "--diagnosis", default="",
        help="The root cause in audit-core's own source, named concretely")
    p_tdefect.add_argument(
        "--update-index", type=int, default=None, metavar="N",
        help="Update the re-run outcome of the EXISTING defects[N] (0-based, as "
             "`validate` names it) instead of appending a new record. Only "
             "--rerun / --rerun-via / --rerun-evidence are applied; the "
             "symptom, diagnosis, verdict and files changed are immutable")
    p_tdefect.add_argument(
        "--rerun-evidence", default="",
        help="With --update-index: the command that was run and what it "
             "produced, so the closed-out re-run is checkable")
    p_tdefect.add_argument("--phase", default="", help="Phase it was hit in")
    p_tdefect.add_argument(
        "--verdict", default="framework-defect",
        choices=sorted(_TOOL_DEFECT_VERDICTS),
        help="What the investigation concluded. Only framework-defect may "
             "carry a code change")
    p_tdefect.add_argument(
        "--file-changed", action="append", default=[], metavar="PATH",
        help="Source file the fix touched; repeatable or comma-separated")
    p_tdefect.add_argument(
        "--regression-test", default="",
        help="The test that now pins the corrected behaviour")
    p_tdefect.add_argument(
        "--rerun", default="not-rerun", choices=sorted(_TOOL_DEFECT_RERUNS),
        help="Whether the corrected tool was re-run, and what came back")
    p_tdefect.add_argument(
        "--rerun-via", default="", choices=["", "cli", "mcp"],
        help="How it was re-run. Only `cli` proves the fix was exercised: an "
             "`mcp` re-run inside a server started before the fix re-ran the "
             "defect")
    p_tdefect.add_argument(
        "--invalidated", action="append", default=[], metavar="ARTIFACT",
        help="Artifact written before the fix that is now stale; repeatable")
    p_tdefect.add_argument("--rev-before", default="", help="Framework rev before")
    p_tdefect.add_argument("--reported-by", default="", help="Who reported it")
    p_tdefect.add_argument(
        "--mcp-server-running", action="store_true",
        help="An MCP server was up when the fix landed, so it holds the "
             "pre-fix modules and must be restarted")
    p_tdefect.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tdefect.set_defaults(func=_cmd_record_tool_defect)

    p_tools = sub.add_parser(
        "tools",
        help="Report which optional external tools are installed on PATH",
    )
    p_tools.add_argument(
        "--json", action="store_true", help="Emit JSON instead of a table"
    )
    p_tools.add_argument(
        "--fast", action="store_true",
        help="Probe PATH only. Skips the startup check that catches an "
             "installed-but-broken tool, so a crashing binary reads as present",
    )
    p_tools.add_argument(
        "--repo", type=Path, default=None,
        help="Audit target. Decides target-side applicability, so the bytecode "
             "suite reconciles to N/A automatically on a repo that ships "
             "source. Without it, a conditional tool reports 'undetermined'",
    )
    p_tools.add_argument(
        "--output-dir", type=Path, default=None,
        help="Audit output directory holding p0_scoping/scope.json, used to "
             f"narrow the source scan (default: <repo>{_SIBLING_HELP})",
    )
    p_tools.set_defaults(func=_cmd_tools)

    p_sarif = sub.add_parser(
        "sarif",
        help="Export findings as SARIF 2.1.0 to <output>/findings.sarif",
    )
    p_sarif.add_argument(
        "output", type=Path, nargs="?", default=Path(DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    p_sarif.add_argument(
        "--baseline", type=Path, default=None, metavar="OLD.SARIF",
        help="Prior SARIF document; emit only findings new relative to it "
             "(annotated baselineState=new) and print a new/fixed/unchanged "
             "summary. Default (omitted): emit the full document.",
    )
    p_sarif.set_defaults(func=_cmd_sarif)

    p_review_diff = sub.add_parser(
        "review-diff",
        help="PR-native diff review: run the curated detectors over a diff's "
             "changed Solidity (+ its reverse-import closure) and hunk-anchor "
             "the findings to changed lines",
    )
    p_review_diff.add_argument("repo", type=Path, help="Path to the target repository")
    p_review_diff.add_argument("base", help="Base git ref (the diff is base..head)")
    p_review_diff.add_argument(
        "head", nargs="?", default=None,
        help="Head git ref (default: the working tree)")
    p_review_diff.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_review_diff.add_argument(
        "--no-dependents", action="store_true",
        help="Do not widen the changed set to its reverse-import closure")
    p_review_diff.add_argument(
        "--severity-min", default="low",
        choices=["informational", "low", "medium", "high", "critical"],
        help="Drop findings below this severity (default: low)")
    p_review_diff.add_argument(
        "--comments", action="store_true",
        help="Print GitHub inline-review-comment payloads (changed-line "
             "findings only) as JSON, for a CI bot to post")
    p_review_diff.add_argument(
        "--json", action="store_true", help="Print the full review artefact as JSON")
    p_review_diff.set_defaults(func=_cmd_review_diff)

    p_cfg = sub.add_parser(
        "config",
        aliases=["cfg"],
        help=f"Show the resolved {CONFIG_NAME} config as JSON",
    )
    p_cfg.set_defaults(func=_cmd_config)

    p_run = sub.add_parser(
        "run",
        aliases=["all"],
        help="Run the automated pipeline (phases 0 to 3) end to end",
    )
    p_run.add_argument("repo", type=Path, help="Path to the target repository")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_run.add_argument(
        "--from", type=int, default=0, dest="from_phase", choices=[0, 1, 2, 3],
        help="First phase to run (default: 0)",
    )
    p_run.add_argument(
        "--to", type=int, default=3, dest="to_phase", choices=[0, 1, 2, 3],
        help="Last phase to run (default: 3, the automated sweep stops here)",
    )
    p_run.add_argument(
        "--only", type=int, default=None, dest="only_phase", choices=[0, 1, 2, 3],
        help="Run only this phase (overrides --from/--to)",
    )
    p_run.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tool invocations in each phase",
    )
    p_run.add_argument(
        "--keep-going", action="store_true",
        help="Continue past a failed phase instead of aborting",
    )
    p_run.add_argument(
        "--mode", default="", choices=["", *_ENGAGEMENT_MODES],
        help="Record the engagement mode first (see engagement-mode)",
    )
    p_run.add_argument(
        "--base", default="", help="Base revision, required with --mode pr-diff",
    )
    p_run.set_defaults(func=_cmd_run)

    p_manifest = sub.add_parser(
        "manifest",
        help="(Re)generate run-manifest.json for an audit-output directory",
    )
    p_manifest.add_argument(
        "output", type=Path, nargs="?", default=Path(DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    p_manifest.add_argument(
        "--repo", type=Path, default=None,
        help="Target repository (for commit/branch/submodule capture)",
    )
    p_manifest.add_argument(
        "--json", action="store_true", help="Emit the manifest JSON to stdout"
    )
    p_manifest.set_defaults(func=_cmd_manifest)

    # ── init-address ─────────────────────────────────────────────────────
    p_ia = sub.add_parser(
        "init-address",
        aliases=["ia"],
        help="Bootstrap a working directory from an on-chain contract address",
    )
    p_ia.add_argument(
        "--address", required=True,
        help="Contract address (0x...)",
    )
    p_ia.add_argument(
        "--chain-id", type=int, default=1, dest="chain_id",
        help="EVM chain ID (default: 1 = Ethereum Mainnet)",
    )
    p_ia.add_argument(
        "--output-dir", type=Path, default=None, dest="output_dir",
        help="Working directory to create (default: audit-<address[:8]>)",
    )
    p_ia.add_argument(
        "--platform", default=None,
        help='Bug bounty platform (e.g. "immunefi", "code4rena")',
    )
    p_ia.add_argument(
        "--engagement-type", default="audit", dest="engagement_type",
        help='Engagement type: audit | bug_bounty (default: audit)',
    )
    p_ia.set_defaults(func=_cmd_init_address)

    # ── 0.0 engagement-source ───────────────────────────────────────────
    p_es = sub.add_parser(
        "engagement-source",
        aliases=["es"],
        help="Phase 0.0: record the bounty competition link + resolved "
             "GitHub repo. Writes scope.json",
    )
    p_es.add_argument(
        "repo", type=Path,
        help="Path to the target repository (the clone the scope lives under)",
    )
    p_es.add_argument(
        "--competition-url", default=None, dest="competition_url",
        help="Bounty/contest competition page URL "
             "(Cantina/Code4rena/Sherlock/Immunefi/CodeHawks)",
    )
    p_es.add_argument(
        "--repo-url", default=None, dest="repo_url",
        help="GitHub repository URL (resolved from the competition page, or "
             "supplied directly)",
    )
    p_es.add_argument(
        "--platform", default=None,
        help="Override the platform slug when the competition URL's host is "
             "not recognised (code4rena/c4, cantina, codehawks, sherlock, "
             "immunefi, hackenproof, hats, secure3, private). The slug picks "
             "the p7 severity rubric, so a blank one grades every finding on "
             "the generic ladder",
    )
    p_es.add_argument("--scope", type=Path, default=None)
    p_es.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_es.set_defaults(func=_cmd_engagement_source)

    # ── 0.1 scope-recon ─────────────────────────────────────────────────
    p_sr0 = sub.add_parser(
        "scope-recon",
        aliases=["s0"],
        help="Phase 0.1: auto-populate scope.json from repo. Writes scope.json",
    )
    p_sr0.add_argument("repo", type=Path, help="Path to the target repository")
    p_sr0.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sr0.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools",
    )
    p_sr0.add_argument(
        "--since", default=None,
        help="Diff-aware audit: narrow scope to Solidity files changed since "
             "this git ref (e.g. a base commit/tag/branch)",
    )
    p_sr0.add_argument(
        "--until", default=None,
        help="Optional end ref for the diff range (default: working tree)",
    )
    p_sr0.add_argument(
        "--with-dependents", action="store_true", dest="with_dependents",
        help="Widen the diff scope to the reverse-dependency closure of the "
             "changed files (their in-scope callers), not just the literal diff",
    )
    p_sr0.set_defaults(func=_cmd_scope_recon)

    # ── 0.2 provenance-check ────────────────────────────────────────────
    p_pc = sub.add_parser(
        "provenance-check",
        aliases=["pc"],
        help="Phase 0.2: verify commit, submodules, build. Writes provenance.json",
    )
    p_pc.add_argument("repo", type=Path, help="Path to the target repository")
    p_pc.add_argument("--scope", type=Path, default=None)
    p_pc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pc.add_argument(
        "--skip-tools", action="store_true",
        help="Skip build verification",
    )
    p_pc.set_defaults(func=_cmd_provenance_check)

    # ── 0.3 target-profile ──────────────────────────────────────────────
    p_tp = sub.add_parser(
        "target-profile",
        aliases=["tpr"],
        help="Phase 0.3: detect protocol type, map objectives. Writes target-profile.json",
    )
    p_tp.add_argument("repo", type=Path, help="Path to the target repository")
    p_tp.add_argument("--scope", type=Path, default=None)
    p_tp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    # The vocabulary is stated, not hinted at. It used to be a closed set of
    # eleven keys discoverable only by reading the source, and anything else
    # mapped to zero priority objectives in silence. (#3407)
    from audit_core.phases.p0_scoping.target_profile import PROTOCOL_TYPES

    p_tp.add_argument(
        "--protocol-type", default=None, metavar="TYPE",
        help="Override the auto-detected protocol type. One of: "
             + ", ".join(PROTOCOL_TYPES)
             + ". Common synonyms are accepted (dex, perp, money-market, "
               "index-fund, lst, 4337, …)",
    )
    p_tp.set_defaults(func=_cmd_target_profile)

    # ── 0.5 effort-estimate ─────────────────────────────────────────────
    p_ee = sub.add_parser(
        "effort-estimate",
        aliases=["ee"],
        help="Phase 0.5: nSLOC × complexity staffing model. Writes effort-estimate.json",
    )
    p_ee.add_argument("repo", type=Path, help="Path to the target repository")
    p_ee.add_argument("--scope", type=Path, default=None)
    p_ee.add_argument(
        "--fingerprint", type=Path, default=None,
        help="fingerprint.json (uses its authoritative nSLOC when present)",
    )
    p_ee.add_argument(
        "--auditors", type=int, default=1,
        help="Number of auditors the calendar estimate is divided across",
    )
    p_ee.add_argument(
        "--overhead", type=_overhead_fraction, default=None,
        help="Non-review overhead fraction (docs §5.4, default ≈0.35; raise "
             "toward 0.5 for heavy PoC/report/comms load)",
    )
    p_ee.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ee.set_defaults(func=_cmd_effort_estimate)

    # ── 0.6 deployment-set ──────────────────────────────────────────────
    p_ds = sub.add_parser(
        "deployment-set",
        aliases=["dset"],
        help="Phase 0.6: enumerate proxies/factories/instances. Writes deployment-set.json",
    )
    p_ds.add_argument("repo", type=Path, help="Path to the target repository")
    p_ds.add_argument("--scope", type=Path, default=None)
    p_ds.add_argument(
        "--rpc", default=None,
        help="RPC URL for on-chain probing (cast); offline if omitted",
    )
    p_ds.add_argument(
        "--public-rpc", action="store_true", dest="public_rpc",
        help="Also probe the keyless public RPC endpoints for chains the scope does not declare. Discloses the target's addresses to those operators, so it is opt-in",
    )
    p_ds.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ds.set_defaults(func=_cmd_deployment_set)

    # ── 0M targets (multi-target / monorepo engagement) ─────────────────
    p_tg = sub.add_parser(
        "targets",
        aliases=["multi-target"],
        help="Phase 0M: fold per-target scopes into a multi-target roll-up. Writes targets.json",
    )
    p_tg.add_argument("repo", type=Path, help="Path to the target repository")
    p_tg.add_argument(
        "--scope", dest="scopes", action="append", type=Path, default=None,
        metavar="SCOPE_JSON",
        help="Per-target scope.json (repeat for each target; "
             "defaults to the p0 scope.json)",
    )
    p_tg.add_argument(
        "--engagement", type=Path, default=None,
        help="Optional JSON overriding engagement metadata",
    )
    p_tg.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tg.set_defaults(func=_cmd_targets)

    # ── 0.7 sbom ────────────────────────────────────────────────────────
    p_sb = sub.add_parser(
        "sbom",
        aliases=["sb"],
        help="Phase 0.7: lockfile/remapping ingestion. Writes sbom.json",
    )
    p_sb.add_argument("repo", type=Path, help="Path to the target repository")
    p_sb.add_argument("--scope", type=Path, default=None)
    p_sb.add_argument("--provenance", type=Path, default=None)
    p_sb.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sb.set_defaults(func=_cmd_sbom)

    # ── 0.8 engagement-terms ────────────────────────────────────────────
    p_et = sub.add_parser(
        "engagement-terms",
        aliases=["roe"],
        help="Phase 0.8: rules-of-engagement capture + RoE gate. Writes engagement-terms.json",
    )
    p_et.add_argument("repo", type=Path, help="Path to the target repository")
    p_et.add_argument("--scope", type=Path, default=None)
    p_et.add_argument(
        "--input", type=Path, default=None, dest="input_file",
        help="JSON of captured RoE answers to merge into the scaffold",
    )
    p_et.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_et.set_defaults(func=_cmd_engagement_terms)

    # ── 0.9 intake ──────────────────────────────────────────────────────
    p_in = sub.add_parser(
        "intake",
        aliases=["ik"],
        help="Phase 0.9: kickoff questionnaire + readiness gate. Writes intake.json",
    )
    p_in.add_argument("repo", type=Path, help="Path to the target repository")
    p_in.add_argument("--scope", type=Path, default=None)
    p_in.add_argument(
        "--terms", type=Path, default=None,
        help="engagement-terms.json (readiness gate blocks on unsigned terms)",
    )
    p_in.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_in.set_defaults(func=_cmd_intake)

    # ── 0.10 rule-equivalence (the declarative-engine pre-flight, #2078) ──
    p_re = sub.add_parser(
        "rule-equivalence",
        aliases=["rule-check"],
        help="Phase 0.10: check the packaged Datalog rule units against their "
             "golden models, and against the souffle backend when the binary is "
             "present. Writes rule-equivalence.json",
    )
    p_re.add_argument("repo", type=Path, help="Path to the target repository")
    p_re.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_re.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_re.set_defaults(func=_cmd_rule_equivalence)

    # ── 1.1 environment-setup ───────────────────────────────────────────
    p_env = sub.add_parser(
        "environment-setup",
        aliases=["env"],
        help="Phase 1.1: build, test, coverage. Writes environment.json",
    )
    p_env.add_argument("repo", type=Path, help="Path to the target repository")
    p_env.add_argument("--scope", type=Path, default=None)
    p_env.add_argument("--provenance", type=Path, default=None)
    p_env.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_env.add_argument("--skip-tests", action="store_true")
    p_env.add_argument("--skip-coverage", action="store_true")
    p_env.set_defaults(func=_cmd_environment_setup)

    # ── 1.2.0 skeleton ──────────────────────────────────────────────────
    p_skel = sub.add_parser(
        "skeleton",
        help="Phase 1: signature-level source skeleton (function bodies elided). Writes skeleton.md",
    )
    p_skel.add_argument("repo", type=Path, help="Path to the target repository")
    p_skel.add_argument(
        "--scope", type=Path, default=None,
        help="scope.json: restricts the skeleton to the engagement scope (#2982)",
    )
    p_skel.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_skel.set_defaults(func=_cmd_skeleton)

    # ── 1.2.1 surface-scan ──────────────────────────────────────────────
    p_ss = sub.add_parser(
        "surface-scan",
        aliases=["ss"],
        help="Phase 1.2.1: line counts, ERCs, category. Writes fingerprint.json",
    )
    p_ss.add_argument("repo", type=Path, help="Path to the target repository")
    p_ss.add_argument("--scope", type=Path, default=None)
    p_ss.add_argument("--environment", type=Path, default=None)
    p_ss.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ss.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (tokei, cloc, slither, sol2uml, forge doc)",
    )
    p_ss.set_defaults(func=_cmd_surface_scan)

    # ── 1.2.2 control-plane-scan ────────────────────────────────────────
    p_cp = sub.add_parser(
        "control-plane-scan",
        aliases=["cp"],
        help="Phase 1.2.2: actors, access control. Writes actors.json",
    )
    p_cp.add_argument("repo", type=Path, help="Path to the target repository")
    p_cp.add_argument("--scope", type=Path, default=None)
    p_cp.add_argument("--fingerprint", type=Path, default=None)
    p_cp.add_argument("--environment", type=Path, default=None)
    p_cp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cp.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (slither, surya)",
    )
    p_cp.set_defaults(func=_cmd_control_plane_scan)

    # ── 1.2.3 value-flow-scan ───────────────────────────────────────────
    p_vf = sub.add_parser(
        "value-flow-scan",
        aliases=["vf"],
        help="Phase 1.2.3: value custody, fees, MEV. Writes value-flow.json",
    )
    p_vf.add_argument("repo", type=Path, help="Path to the target repository")
    p_vf.add_argument("--scope", type=Path, default=None)
    p_vf.add_argument("--fingerprint", type=Path, default=None)
    p_vf.add_argument("--environment", type=Path, default=None)
    p_vf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_vf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (slither call-graph)",
    )
    p_vf.set_defaults(func=_cmd_value_flow_scan)

    # ── 1.2.4 value-flow-completeness ───────────────────────────────────
    p_vfc = sub.add_parser(
        "value-flow-completeness",
        aliases=["vfc"],
        help="Phase 1.2.4: negative-space value-flow: sinks with no drain, "
             "locks never cleared, write-only mappings. Writes value-flow-completeness.json",
    )
    p_vfc.add_argument("repo", type=Path, help="Path to the target repository")
    p_vfc.add_argument("--scope", type=Path, default=None)
    p_vfc.add_argument(
        "--expected-policies", type=Path, default=None, dest="expected_policies",
    )
    p_vfc.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_vfc.add_argument("--skip-tools", action="store_true", dest="skip_tools")
    p_vfc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_vfc.set_defaults(func=_cmd_value_flow_completeness)

    # ── 1.3.6 fork-delta ────────────────────────────────────────────────
    p_fd = sub.add_parser(
        "fork-delta",
        aliases=["fd"],
        help="Phase 1: diff forks against canonical upstreams. Writes fork-delta.json",
    )
    p_fd.add_argument("repo", type=Path, help="Path to the target repository")
    p_fd.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fd.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown review queue alongside the JSON",
    )
    p_fd.set_defaults(func=_cmd_fork_delta)

    # ── 1.9 zk-provenance ───────────────────────────────────────────────
    p_zk = sub.add_parser(
        "zk-provenance",
        aliases=["zkp"],
        help="Phase 1.9: diff regenerated VK vs deployed verifier. Writes zk-provenance.json",
    )
    p_zk.add_argument("repo", type=Path, help="Path to the target repository")
    p_zk.add_argument(
        "--circuit", type=Path, default=None,
        help="Path to the circuit source (*.circom); auto-detected if omitted",
    )
    p_zk.add_argument(
        "--verifier", type=Path, default=None,
        help="Path to the deployed verifier contract (*.sol); auto-detected if omitted",
    )
    p_zk.add_argument(
        "--zkey", type=Path, default=None,
        help="Path to the final *.zkey for ceremony verification; auto-detected if omitted",
    )
    p_zk.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_zk.add_argument(
        "--skip-tools", action="store_true",
        help="Skip the circom/snarkjs toolchain (forces the degraded path)",
    )
    p_zk.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown summary alongside the JSON",
    )
    p_zk.set_defaults(func=_cmd_zk_provenance)

    # ── 10.3.3 reaudit-delta ────────────────────────────────────────────
    p_rd = sub.add_parser(
        "reaudit-delta",
        aliases=["rd"],
        help="Phase 10: diff-aware re-audit: bucket findings vs a baseline "
             "(new/changed/still-open/newly-fixed). Writes reaudit-delta.json",
    )
    p_rd.add_argument("repo", type=Path, help="Path to the target repository")
    p_rd.add_argument(
        "--baseline", required=True,
        help="Baseline findings: a findings.json/report.json file or an audit "
             "output directory to compare the current run against",
    )
    p_rd.add_argument(
        "--current", default=None,
        help="Current findings source (default: the audit output directory)",
    )
    p_rd.add_argument(
        "--since", default=None,
        help="Base git ref; when set, records the changed Solidity surface and "
             "its reverse-dependency closure as the re-audit scope",
    )
    p_rd.add_argument(
        "--until", default=None,
        help="Optional end ref for the diff range (default: working tree)",
    )
    p_rd.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rd.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown delta summary alongside the JSON",
    )
    p_rd.set_defaults(func=_cmd_reaudit_delta)

    # ── 1.2.4 dependency-scan ──────────────────────────────────────────
    p_ds = sub.add_parser(
        "dependency-scan",
        aliases=["ds"],
        help="Phase 1.2.4: external deps, bug families. Writes fingerprint.json",
    )
    p_ds.add_argument("repo", type=Path, help="Path to the target repository")
    p_ds.add_argument("--scope", type=Path, default=None)
    p_ds.add_argument("--fingerprint", type=Path, default=None)
    p_ds.add_argument("--provenance", type=Path, default=None)
    p_ds.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ds.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools",
    )
    p_ds.set_defaults(func=_cmd_dependency_scan)

    # ── 1.2.5 test-scan ─────────────────────────────────────────────────
    p_ts = sub.add_parser(
        "test-scan",
        aliases=["ts"],
        help="Phase 1.2.5: test coverage, adversarial. Writes fingerprint.json",
    )
    p_ts.add_argument("repo", type=Path, help="Path to the target repository")
    p_ts.add_argument("--scope", type=Path, default=None)
    p_ts.add_argument("--fingerprint", type=Path, default=None)
    p_ts.add_argument("--environment", type=Path, default=None)
    p_ts.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ts.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge coverage)",
    )
    p_ts.set_defaults(func=_cmd_test_scan)

    # ── 1.3.1 metadata-fingerprint ──────────────────────────────────────
    p_mf = sub.add_parser(
        "metadata-fingerprint",
        aliases=["mf"],
        help="Phase 1.3.1: CBOR metadata, Sourcify, artifacts. Writes fingerprint.json",
    )
    p_mf.add_argument("repo", type=Path, help="Path to the target repository")
    p_mf.add_argument("--scope", type=Path, default=None)
    p_mf.add_argument("--environment", type=Path, default=None)
    p_mf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, curl)",
    )
    p_mf.set_defaults(func=_cmd_metadata_fingerprint)

    # ── 1.3.2 selector-fingerprint ─────────────────────────────────────
    p_sf = sub.add_parser(
        "selector-fingerprint",
        aliases=["sf"],
        help="Phase 1.3.2: selectors, interfaces. Writes fingerprint.json",
    )
    p_sf.add_argument("repo", type=Path, help="Path to the target repository")
    p_sf.add_argument("--scope", type=Path, default=None)
    p_sf.add_argument("--fingerprint", type=Path, default=None)
    p_sf.add_argument("--environment", type=Path, default=None)
    p_sf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, curl)",
    )
    p_sf.set_defaults(func=_cmd_selector_fingerprint)

    # ── 1.3.3 abi-fingerprint ──────────────────────────────────────────
    p_af = sub.add_parser(
        "abi-fingerprint",
        aliases=["af"],
        help="Phase 1.3.3: ABI recovery, mutability, proxy. Writes fingerprint.json",
    )
    p_af.add_argument("repo", type=Path, help="Path to the target repository")
    p_af.add_argument("--scope", type=Path, default=None)
    p_af.add_argument("--fingerprint", type=Path, default=None)
    p_af.add_argument("--environment", type=Path, default=None)
    p_af.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_af.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, evmole, heimdall)",
    )
    p_af.set_defaults(func=_cmd_abi_fingerprint)

    # ── 1.3.4 structural-fingerprint ───────────────────────────────────
    p_rf = sub.add_parser(
        "structural-fingerprint",
        aliases=["rf"],
        help="Phase 1.3.4: CFG, storage, delegatecalls, classification. Writes fingerprint.json",
    )
    p_rf.add_argument("repo", type=Path, help="Path to the target repository")
    p_rf.add_argument("--scope", type=Path, default=None)
    p_rf.add_argument("--fingerprint", type=Path, default=None)
    p_rf.add_argument("--environment", type=Path, default=None)
    p_rf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, heimdall)",
    )
    p_rf.set_defaults(func=_cmd_structural_fingerprint)

    # ── 1.3.5 similarity-fingerprint ───────────────────────────────────
    p_cf = sub.add_parser(
        "similarity-fingerprint",
        aliases=["cf"],
        help="Phase 1.3.5: Similarity & clone detection. Writes fingerprint.json",
    )
    p_cf.add_argument("repo", type=Path, help="Path to the target repository")
    p_cf.add_argument("--scope", type=Path, default=None)
    p_cf.add_argument("--fingerprint", type=Path, default=None)
    p_cf.add_argument("--environment", type=Path, default=None)
    p_cf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, slither-simil, curl)",
    )
    p_cf.set_defaults(func=_cmd_similarity_fingerprint)

    # ── 1.4 fingerprinting-questions ────────────────────────────────────
    p_fq = sub.add_parser(
        "fingerprinting-questions",
        aliases=["fq"],
        help="Phase 1.4: 20 fingerprinting questions. Writes attack-surface.json",
    )
    p_fq.add_argument("repo", type=Path, help="Path to the target repository")
    p_fq.add_argument("--scope", type=Path, default=None)
    p_fq.add_argument("--fingerprint", type=Path, default=None)
    p_fq.add_argument("--actors", type=Path, default=None)
    p_fq.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_fq.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fq.set_defaults(func=_cmd_fingerprinting_questions)

    # ── 1.5.1 forge-coverage ───────────────────────────────────────────
    p_fc = sub.add_parser(
        "forge-coverage",
        aliases=["fc"],
        help="Phase 1.5.1: forge coverage analysis. Writes attack-surface.json",
    )
    p_fc.add_argument("repo", type=Path, help="Path to the target repository")
    p_fc.add_argument("--scope", type=Path, default=None)
    p_fc.add_argument("--fingerprint", type=Path, default=None)
    p_fc.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_fc.add_argument("--actors", type=Path, default=None)
    p_fc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fc.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge)",
    )
    p_fc.set_defaults(func=_cmd_forge_coverage)

    # ── 1.5.2 hardhat-coverage ─────────────────────────────────────────
    p_hc = sub.add_parser(
        "hardhat-coverage",
        aliases=["hc"],
        help="Phase 1.5.2: hardhat coverage analysis. Writes attack-surface.json",
    )
    p_hc.add_argument("repo", type=Path, help="Path to the target repository")
    p_hc.add_argument("--scope", type=Path, default=None)
    p_hc.add_argument("--fingerprint", type=Path, default=None)
    p_hc.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_hc.add_argument("--actors", type=Path, default=None)
    p_hc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_hc.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (npx)",
    )
    p_hc.set_defaults(func=_cmd_hardhat_coverage)

    # ── 1.6 doc-recon ────────────────────────────────────────────────
    p_recon = sub.add_parser(
        "doc-recon",
        aliases=["recon"],
        help="Phase 1.6: documentation & ecosystem recon. Writes recon.json",
    )
    p_recon.add_argument("repo", type=Path, help="Path to the target repository")
    p_recon.add_argument("--scope", type=Path, default=None)
    p_recon.add_argument("--fingerprint", type=Path, default=None)
    p_recon.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_recon.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (git-cliff)",
    )
    p_recon.set_defaults(func=_cmd_doc_recon)

    # ── 1.7.1 source-level-arch-viz ────────────────────────────────────
    p_slv = sub.add_parser(
        "source-level-arch-viz",
        aliases=["slv", "source-level-viz"],
        help="Phase 1.7.1: source-level architecture visualization. Writes visualizations.json",
    )
    p_slv.add_argument("repo", type=Path, help="Path to the target repository")
    p_slv.add_argument("--scope", type=Path, default=None)
    p_slv.add_argument("--environment", type=Path, default=None)
    p_slv.add_argument("--fingerprint", type=Path, default=None)
    p_slv.add_argument("--visualizations", type=Path, default=None)
    p_slv.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_slv.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (sol2uml, surya, slither, sol2seq)",
    )
    p_slv.set_defaults(func=_cmd_source_level_arch_viz)

    # ── 1.7.2 storage-layout-viz ───────────────────────────────────────
    p_stv = sub.add_parser(
        "storage-layout-viz",
        aliases=["stv"],
        help="Phase 1.7.2: storage layout visualization. Writes visualizations.json",
    )
    p_stv.add_argument("repo", type=Path, help="Path to the target repository")
    p_stv.add_argument("--scope", type=Path, default=None)
    p_stv.add_argument("--environment", type=Path, default=None)
    p_stv.add_argument("--fingerprint", type=Path, default=None)
    p_stv.add_argument("--visualizations", type=Path, default=None)
    p_stv.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_stv.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (sol2uml, hardhat, slither, oz-upgrades)",
    )
    p_stv.set_defaults(func=_cmd_storage_layout_viz)

    # ── 1.7.2 ext storage-slot-map ─────────────────────────────────────
    # The SYMBOLIC half of 1.7.2. `storage-layout-viz` renders the sequential
    # layout and goes vacuous on ERC-7201 namespaced storage; this emits every
    # access as the address it writes, including the assembly `sstore` no
    # rendered layout can show. It is also the first consumer #2097's slot
    # engine has ever had. (#3352)
    p_ssm = sub.add_parser(
        "storage-slot-map",
        aliases=["ssm"],
        help="Phase 1.7.2 ext: symbolic storage-slot map (declared + assembly + "
             "ERC-7201). Writes visualizations.json",
    )
    p_ssm.add_argument("repo", type=Path, help="Path to the target repository")
    p_ssm.add_argument("--scope", type=Path, default=None)
    p_ssm.add_argument("--visualizations", type=Path, default=None)
    p_ssm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ssm.set_defaults(func=_cmd_storage_slot_map)

    # ── 1.7.2 ext storage-layout-diff ──────────────────────────────────
    # A real subcommand, not an alias of storage-layout-viz: that command
    # *visualizes* one layout, this one *diffs* two for upgrade safety. The
    # MCP tool shipped without it, so `storage-layout-diff.json` could never be
    # produced by a CLI-driven audit of an upgradeable target. (#2725)
    p_sld = sub.add_parser(
        "storage-layout-diff",
        aliases=["sld"],
        help="Phase 1.7.2 ext: diff two storage layouts for upgrade safety. "
             "Writes storage-layout-diff.json",
    )
    p_sld.add_argument("repo", type=Path, help="Path to the target repository")
    # `str`, not `Path`: the argument is a path to the layout JSON *or* that
    # JSON inline, and the help said "JSON from forge inspect" while the code
    # read a file, so whichever form the caller chose from the help was the one
    # that failed. (#3713)
    p_sld.add_argument(
        "base_layout",
        help="Base revision's storage layout: a path to the JSON from "
             "`forge inspect <Contract> storageLayout`, or that JSON inline",
    )
    p_sld.add_argument(
        "head_layout",
        help="The same, at the head (upgrade candidate) revision",
    )
    p_sld.add_argument("--base-commit", default="", dest="base_commit")
    p_sld.add_argument("--head-commit", default="", dest="head_commit")
    p_sld.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown summary alongside the JSON",
    )
    p_sld.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sld.add_argument(
        "--base-slot-map", default=None, dest="base_slot_map",
        help="Base revision's storageSlotMap (from storage-slot-map), as a path "
             "or inline JSON. Catches assembly-computed slot drift the declared "
             "layout cannot see",
    )
    p_sld.add_argument(
        "--head-slot-map", default=None, dest="head_slot_map",
        help="Head revision's storageSlotMap (from storage-slot-map), as a path "
             "or inline JSON",
    )
    p_sld.set_defaults(func=_cmd_storage_layout_diff)

    # ── 1.7.3 bytecode-arch-viz ────────────────────────────────────────
    p_bav = sub.add_parser(
        "bytecode-arch-viz",
        aliases=["bav"],
        help="Phase 1.7.3: bytecode-side architecture visualization. Writes visualizations.json",
    )
    p_bav.add_argument("repo", type=Path, help="Path to the target repository")
    p_bav.add_argument("--scope", type=Path, default=None)
    p_bav.add_argument("--fingerprint", type=Path, default=None)
    p_bav.add_argument("--visualizations", type=Path, default=None)
    p_bav.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_bav.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (evm-cfg-builder, ethersolve, ghidra-evm, ethersplay)",
    )
    p_bav.set_defaults(func=_cmd_bytecode_arch_viz)

    # ── 1.7.5 graph-analysis ───────────────────────────────────────────
    p_ga = sub.add_parser(
        "graph-analysis",
        aliases=["ga"],
        help="Phase 1.7.5: parse graph artifacts, extract structural facts. Writes graph-analysis.json",
    )
    p_ga.add_argument("repo", type=Path, help="Path to the target repository")
    p_ga.add_argument("--scope", type=Path, default=None)
    p_ga.add_argument("--fingerprint", type=Path, default=None)
    p_ga.add_argument("--actors", type=Path, default=None)
    p_ga.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ga.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ga.add_argument("--visualizations", type=Path, default=None)
    p_ga.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ga.set_defaults(func=_cmd_graph_analysis)

    # ── 1.2.6a return-value-assumptions ────────────────────────────────
    p_rva = sub.add_parser(
        "return-value-assumptions",
        aliases=["rva"],
        help="Phase 1.2.6: external-call return-value handling. Writes composability-assumptions.json",
    )
    p_rva.add_argument("repo", type=Path, help="Path to the target repository")
    p_rva.add_argument("--scope", type=Path, default=None)
    p_rva.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rva.set_defaults(func=_cmd_return_value_assumptions)

    # ── 1.2.6b token-compatibility-matrix ──────────────────────────────
    p_tcm = sub.add_parser(
        "token-compatibility-matrix",
        aliases=["tcm"],
        help="Phase 1.2.6: per-function token weird-behaviour safety. Writes token-compatibility.json",
    )
    p_tcm.add_argument("repo", type=Path, help="Path to the target repository")
    p_tcm.add_argument("--scope", type=Path, default=None)
    p_tcm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tcm.set_defaults(func=_cmd_token_compatibility_matrix)

    # ── 1.7.6 read-only-reentrancy ────────────────────────────────────
    p_ror = sub.add_parser(
        "read-only-reentrancy",
        aliases=["ror"],
        help="Phase 1.7.6: read-only reentrancy surface map. Writes read-only-reentrancy.json",
    )
    p_ror.add_argument("repo", type=Path, help="Path to the target repository")
    p_ror.add_argument("--scope", type=Path, default=None)
    p_ror.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ror.set_defaults(func=_cmd_read_only_reentrancy)

    # ── 1.2.6c permit2-scan ────────────────────────────────────────────
    p_p2 = sub.add_parser(
        "permit2-scan",
        aliases=["permit2"],
        help="Phase 1.2.6: Permit2 allowance/signature-transfer exposure. Writes permit2-usage.json",
    )
    p_p2.add_argument("repo", type=Path, help="Path to the target repository")
    p_p2.add_argument("--scope", type=Path, default=None)
    p_p2.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_p2.set_defaults(func=_cmd_permit2_scan)

    # ── 1.2.6d integration-packs-scan ──────────────────────────────────
    p_ivp = sub.add_parser(
        "integration-packs-scan",
        aliases=["integration-packs"],
        help="Phase 1.2.6: version-specific integration hazards. Writes integration-hazards.json",
    )
    p_ivp.add_argument("repo", type=Path, help="Path to the target repository")
    p_ivp.add_argument("--scope", type=Path, default=None)
    p_ivp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ivp.set_defaults(func=_cmd_integration_packs_scan)

    # ── 1.2.6e composability-scan (aggregate) ──────────────────────────
    p_cba = sub.add_parser(
        "composability-scan",
        aliases=["composability"],
        help="Phase 1.2.6: aggregate all composability detectors. Writes composability.json",
    )
    p_cba.add_argument("repo", type=Path, help="Path to the target repository")
    p_cba.add_argument("--scope", type=Path, default=None)
    p_cba.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cba.set_defaults(func=_cmd_composability_scan)

    # ── 2.1.1 trust-boundaries ─────────────────────────────────────────
    p_tb = sub.add_parser(
        "trust-boundaries",
        aliases=["tb"],
        help="Phase 2.1.1: identify trust boundaries. Writes threat-model.json",
    )
    p_tb.add_argument("repo", type=Path, help="Path to the target repository")
    p_tb.add_argument("--fingerprint", type=Path, default=None)
    p_tb.add_argument("--actors", type=Path, default=None)
    p_tb.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_tb.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_tb.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tb.set_defaults(func=_cmd_trust_boundaries)

    # ── 2.1 attack-scenarios (clingo cut-set enumeration, #2013) ─────────
    p_as = sub.add_parser(
        "attack-scenarios",
        aliases=["ascn"],
        help="Phase 2.1: enumerate minimal attack scenarios per attack tree via "
             "clingo. Writes attack-scenarios.json",
    )
    p_as.add_argument("repo", type=Path, help="Path to the target repository")
    p_as.add_argument("--threat-model", type=Path, default=None, dest="threat_model",
                      help="Path to threat-model.json (default: <output>/p2_threat_modeling)")
    p_as.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_as.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_as.set_defaults(func=_cmd_attack_scenarios)

    # ── 2.12 mitigation-cutset (the remediation dual of the tree, #3376) ──
    p_mc = sub.add_parser(
        "mitigation-cutset",
        aliases=["cutset"],
        help="Phase 2.12: smallest guard set that breaks every enumerated attack "
             "path, ranked by paths severed. Writes mitigation-cutset.json",
    )
    p_mc.add_argument("repo", type=Path, help="Path to the target repository")
    p_mc.add_argument(
        "--attack-scenarios", type=Path, default=None, dest="attack_scenarios",
        help="Path to attack-scenarios.json (default: <output>/p2_threat_modeling)")
    p_mc.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_mc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mc.set_defaults(func=_cmd_mitigation_cutset)

    # ── 2.13 privilege-minimization (least privilege, #3377) ─────────────
    p_pm = sub.add_parser(
        "privilege-minimization",
        aliases=["least-privilege"],
        help="Phase 2.13: capabilities a role holds that no code-enforced path "
             "requires, ranked by blast radius. Writes "
             "privilege-minimization.json",
    )
    p_pm.add_argument("repo", type=Path, help="Path to the target repository")
    p_pm.add_argument(
        "--actors", type=Path, default=None,
        help="Path to actors.json (default: <output>/p1_fingerprinting)")
    p_pm.add_argument(
        "--threat-model", type=Path, default=None, dest="threat_model",
        help="Path to threat-model.json (default: <output>/p2_threat_modeling)")
    p_pm.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_pm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pm.set_defaults(func=_cmd_privilege_minimization)

    # ── 2.14 review-allocation (review budget knapsack, #3378) ───────────
    p_ra = sub.add_parser(
        "review-allocation",
        aliases=["ralloc"],
        help="Phase 2.14: allocate a reviewer-hour budget across the review "
             "queue, maximising risk-weighted coverage. Writes "
             "review-allocation.json",
    )
    p_ra.add_argument("repo", type=Path, help="Path to the target repository")
    p_ra.add_argument(
        "--budget-hours", type=int, default=40, dest="budget_hours",
        help="Reviewer-hours available for the manual pass (default: 40)")
    p_ra.add_argument(
        "--threat-model", type=Path, default=None, dest="threat_model",
        help="Path to threat-model.json (default: <output>/p2_threat_modeling)")
    p_ra.add_argument(
        "--triage", type=Path, default=None,
        help="Path to triage.json (default: <output>/p3_automated_triage); "
             "optional, it only lifts the weight of a locus a lead points at")
    p_ra.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_ra.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ra.set_defaults(func=_cmd_review_allocation)

    # ── 2.1.2 boundary-analysis ────────────────────────────────────────
    p_ba = sub.add_parser(
        "boundary-analysis",
        aliases=["ba"],
        help="Phase 2.1.2: boundary analysis. Writes threat-model.json",
    )
    p_ba.add_argument("repo", type=Path, help="Path to the target repository")
    p_ba.add_argument("--actors", type=Path, default=None)
    p_ba.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ba.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ba.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ba.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ba.set_defaults(func=_cmd_boundary_analysis)

    # ── 2.1.3 environment-audit ────────────────────────────────────────
    p_ea = sub.add_parser(
        "environment-audit",
        aliases=["ea"],
        help="Phase 2.1.3: environment and assumption audit. Writes threat-model.json",
    )
    p_ea.add_argument("repo", type=Path, help="Path to the target repository")
    p_ea.add_argument("--scope", type=Path, default=None)
    p_ea.add_argument("--fingerprint", type=Path, default=None)
    p_ea.add_argument("--actors", type=Path, default=None)
    p_ea.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ea.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ea.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ea.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ea.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (erc20-verifier)",
    )
    p_ea.set_defaults(func=_cmd_environment_audit)

    # ── 2.1.4 threat-tooling ──────────────────────────────────────────
    p_tt = sub.add_parser(
        "threat-tooling",
        aliases=["tt"],
        help="Phase 2.1.4: run threat modeling tools. Writes threat-model.json",
    )
    p_tt.add_argument("repo", type=Path, help="Path to the target repository")
    p_tt.add_argument("--scope", type=Path, default=None)
    p_tt.add_argument("--fingerprint", type=Path, default=None)
    p_tt.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_tt.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tt.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (threagile, pytm, scribble, echidna, certoraRun, forge)",
    )
    p_tt.set_defaults(func=_cmd_threat_tooling)

    # ── 2.2.1 checklist ───────────────────────────────────────────────
    p_cl = sub.add_parser(
        "checklist",
        aliases=["cl"],
        help="Phase 2: historical-findings checklist. Writes checklist.json",
    )
    p_cl.add_argument("repo", type=Path, help="Path to the target repository")
    p_cl.add_argument("--fingerprint", type=Path, default=None)
    p_cl.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cl.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown checklist alongside the JSON",
    )
    p_cl.set_defaults(func=_cmd_checklist)

    # ── 2.2 review-planning ───────────────────────────────────────────
    p_rp = sub.add_parser(
        "review-planning",
        aliases=["rp"],
        help="Phase 2.2: review planning and prioritization. Writes threat-model.json",
    )
    p_rp.add_argument("repo", type=Path, help="Path to the target repository")
    p_rp.add_argument("--fingerprint", type=Path, default=None)
    p_rp.add_argument("--actors", type=Path, default=None)
    p_rp.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_rp.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_rp.add_argument("--scope", type=Path, default=None)
    p_rp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rp.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (solidity-code-metrics)",
    )
    p_rp.set_defaults(func=_cmd_review_planning)

    # ── 2.3 spec-reconstruction ───────────────────────────────────────
    p_sr = sub.add_parser(
        "spec-reconstruction",
        aliases=["sr"],
        help="Phase 2.3: spec reconstruction. Writes threat-model.json + invariants.json",
    )
    p_sr.add_argument("repo", type=Path, help="Path to the target repository")
    p_sr.add_argument("--fingerprint", type=Path, default=None)
    p_sr.add_argument("--actors", type=Path, default=None)
    p_sr.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_sr.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_sr.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_sr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sr.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (scribble, bulloak)",
    )
    p_sr.set_defaults(func=_cmd_spec_reconstruction)

    # ── 2.1.7 adversary-hypotheses ────────────────────────────────────
    p_ah = sub.add_parser(
        "adversary-hypotheses",
        aliases=["adv-hyp"],
        help="Phase 2.1.7: adversary-hypothesis elicitation "
             "(collusion 22.3, sybil 22.6, principal-agent 22.8). "
             "Writes adversary-hypotheses.json",
    )
    p_ah.add_argument("repo", type=Path, help="Path to the target repository")
    p_ah.add_argument("--fingerprint", type=Path, default=None)
    p_ah.add_argument("--actors", type=Path, default=None)
    p_ah.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ah.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ah.add_argument(
        "--top-k", type=int, default=12, dest="top_k",
        help="Emit the top-k hypotheses ranked by plausibility x estProfit (default: 12)",
    )
    p_ah.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ah.set_defaults(func=_cmd_adversary_hypotheses)

    # ── 2.4 expected-policies ─────────────────────────────────────────
    p_ep = sub.add_parser(
        "expected-policies",
        aliases=["exp-pol"],
        help="Phase 2.4: reconstruct intended policy from NatSpec/docs/comments "
             "into checkable expectations. Writes expected-policies.json",
    )
    p_ep.add_argument("repo", type=Path, help="Path to the target repository")
    p_ep.add_argument("--fingerprint", type=Path, default=None)
    p_ep.add_argument("--skip-tools", action="store_true", dest="skip_tools")
    p_ep.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_ep.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ep.set_defaults(func=_cmd_expected_policies)

    # ── 2 message-catalog (cross-chain world model, #1977) ────────────
    p_mc = sub.add_parser(
        "message-catalog",
        aliases=["msgcat"],
        help="Phase 2: typed cross-chain message edges (srcFn to payload to dstHandler) "
             "+ delivery semantics. Writes message-catalog.json",
    )
    p_mc.add_argument("repo", type=Path, help="Path to the target repository")
    p_mc.add_argument("--code-scan", type=Path, default=None, dest="code_scan")
    p_mc.add_argument("--fingerprint", type=Path, default=None)
    p_mc.add_argument("--skip-tools", action="store_true", dest="skip_tools")
    p_mc.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_mc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mc.set_defaults(func=_cmd_message_catalog)

    # ── 2 cross-instance-invariants (#1977) ───────────────────────────
    p_xi = sub.add_parser(
        "cross-instance-invariants",
        aliases=["xinv"],
        help="Phase 2: cross-instance invariant schemas (conservation/valuation/"
             "ordering/round-trip/liveness). Writes cross-instance-invariants.json",
    )
    p_xi.add_argument("repo", type=Path, help="Path to the target repository")
    p_xi.add_argument(
        "--deployment-set", type=Path, default=None, dest="deployment_set",
    )
    p_xi.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_xi.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_xi.set_defaults(func=_cmd_cross_instance_invariants)

    # ── 2.4 threat-outputs ────────────────────────────────────────────
    p_to = sub.add_parser(
        "threat-outputs",
        aliases=["to"],
        help="Phase 2.4: aggregate threat model outputs. Writes threat-model.json",
    )
    p_to.add_argument("repo", type=Path, help="Path to the target repository")
    p_to.add_argument("--actors", type=Path, default=None)
    p_to.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_to.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_to.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_to.set_defaults(func=_cmd_threat_outputs)

    # ── 2.5 vm-diff ───────────────────────────────────────────────────
    p_vmd = sub.add_parser(
        "vm-diff",
        aliases=["vmd", "vm-semantic-diff"],
        help="Phase 2.5: VM semantic diff. Writes vm-semantic-diff.json",
    )
    p_vmd.add_argument("repo", type=Path, help="Path to the target repository")
    p_vmd.add_argument(
        "--source-chain", required=True, dest="source_chain",
        help="Source chain name (e.g. evm, soroban, cosmwasm, solana)",
    )
    p_vmd.add_argument(
        "--dest-chain", required=True, dest="dest_chain",
        help="Destination chain name (e.g. evm, soroban, cosmwasm, solana)",
    )
    p_vmd.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_vmd)
    p_vmd.set_defaults(func=_cmd_vm_semantic_diff)

    # ── 2.6 message-lifecycle ──────────────────────────────────────────
    p_mla = sub.add_parser(
        "message-lifecycle",
        aliases=["mla", "message-lifecycle-analysis"],
        help="Phase 2.6: message lifecycle analysis. Writes message-lifecycle.json",
    )
    p_mla.add_argument("repo", type=Path, help="Path to the target repository")
    p_mla.add_argument(
        "--protocol", default=None,
        help="Protocol name (e.g. layerzero, ibc) for lifecycle registry lookup",
    )
    p_mla.add_argument(
        "--source-chain", default=None, dest="source_chain",
        help="Source chain identifier",
    )
    p_mla.add_argument(
        "--dest-chain", default=None, dest="dest_chain",
        help="Destination chain identifier",
    )
    p_mla.add_argument(
        "--nonce-semantics", default=None, dest="nonce_semantics",
        help="Describe nonce semantics (e.g. 'monotonic per-channel')",
    )
    p_mla.add_argument(
        "--guid-semantics", default=None, dest="guid_semantics",
        help="Describe GUID semantics (e.g. 'keccak256(sender,nonce)')",
    )
    p_mla.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_mla)
    p_mla.set_defaults(func=_cmd_message_lifecycle)

    # ── 2.7 config-interaction ─────────────────────────────────────────
    p_cia = sub.add_parser(
        "config-interaction",
        aliases=["cia", "config-interaction-analysis"],
        help="Phase 2.7: config interaction analysis. Writes config-interactions.json",
    )
    p_cia.add_argument("repo", type=Path, help="Path to the target repository")
    p_cia.add_argument(
        "--protocol", default=None,
        help="Protocol name (e.g. layerzero, ibc)",
    )
    p_cia.add_argument(
        "--source-chain", default=None, dest="source_chain",
        help="Source chain identifier",
    )
    p_cia.add_argument(
        "--dest-chain", default=None, dest="dest_chain",
        help="Destination chain identifier",
    )
    p_cia.add_argument(
        "--eras", default=None,
        help="Comma-separated list of config eras (e.g. 'v1,v2')",
    )
    p_cia.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_cia)
    p_cia.set_defaults(func=_cmd_config_interaction)

    # ── 2.8 oapp-integration-misuse ────────────────────────────────────
    p_oim = sub.add_parser(
        "oapp-integration-misuse",
        aliases=["oim", "oapp-integration-misuse-analysis"],
        help="Phase 2.8: OApp integration misuse analysis. Writes oapp-integration-misuse.json",
    )
    p_oim.add_argument("repo", type=Path, help="Path to the target repository")
    p_oim.add_argument(
        "--protocol", default=None,
        help="Protocol name (e.g. layerzero) for hook registry lookup",
    )
    p_oim.add_argument("--compose-hook", action="store_true", default=False, dest="compose_hook")
    p_oim.add_argument("--message-inspector", action="store_true", default=False, dest="message_inspector")
    p_oim.add_argument("--ordered-nonce", action="store_true", default=False, dest="ordered_nonce")
    p_oim.add_argument("--trusted-peer", action="store_true", default=False, dest="trusted_peer")
    p_oim.add_argument("--delegate-config", action="store_true", default=False, dest="delegate_config")
    p_oim.add_argument("--refund-handling", action="store_true", default=False, dest="refund_handling")
    p_oim.add_argument("--decimal-conversion", action="store_true", default=False, dest="decimal_conversion")
    p_oim.add_argument("--retry-mechanism", action="store_true", default=False, dest="retry_mechanism")
    p_oim.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_oim)
    p_oim.set_defaults(func=_cmd_oapp_integration_misuse)

    # ── 2.9 assumption-liveness ─────────────────────────────────────────
    p_al = sub.add_parser(
        "assumption-liveness",
        aliases=["al", "assumption-liveness-analysis"],
        help="Phase 2.9: assumption liveness analysis. Writes assumption-liveness.json",
    )
    p_al.add_argument("repo", type=Path, help="Path to the target repository")
    p_al.add_argument(
        "--protocol", default=None,
        help="Protocol name for context",
    )
    p_al.add_argument("--manual", default=None, help="Semicolon-separated manual assumptions")
    p_al.add_argument("--environment", default=None, help="Semicolon-separated environment assumptions")
    p_al.add_argument("--config", default=None, help="Semicolon-separated config dependencies")
    p_al.add_argument("--external-actor", default=None, dest="external_actor", help="Semicolon-separated external actor assumptions")
    p_al.add_argument("--timing", default=None, help="Semicolon-separated timing assumptions")
    p_al.add_argument("--fee", default=None, help="Semicolon-separated fee assumptions")
    p_al.add_argument("--prior-artifacts", default=None, dest="prior_artifacts", help="Semicolon-separated paths to prior-phase JSON artifacts")
    p_al.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_al)
    p_al.set_defaults(func=_cmd_assumption_liveness)

    # ── 2.10 scenario-harness ───────────────────────────────────────────
    p_sh = sub.add_parser(
        "scenario-harness",
        aliases=["sh", "scenario-harness-generator"],
        help="Phase 2.10: scenario harness generator. Writes scenario-harnesses.json",
    )
    p_sh.add_argument("repo", type=Path, help="Path to the target repository")
    p_sh.add_argument(
        "--protocol", default=None,
        help="Protocol name for context",
    )
    p_sh.add_argument(
        "--prior-artifacts", default=None, dest="prior_artifacts",
        help="Semicolon-separated paths to prior-phase JSON artifacts",
    )
    p_sh.add_argument(
        "--categories", default=None,
        help="Comma-separated focus categories (e.g. 'low-traffic,config-drift')",
    )
    p_sh.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_sh)
    p_sh.set_defaults(func=_cmd_scenario_harness)

    # ── 2.11 state-machine-analysis ─────────────────────────────────────
    p_sma = sub.add_parser(
        "state-machine-analysis",
        aliases=["sma"],
        help="Phase 2.11: state machine extraction and risk analysis. Writes state-machine-analysis.json",
    )
    p_sma.add_argument("repo", type=Path, help="Path to the target repository")
    p_sma.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sma.set_defaults(func=_cmd_state_machine_analysis)

    # ── 2.13 design-model-check (#3362 — wire the modelcheck track) ──────
    p_dmc = sub.add_parser(
        "design-model-check",
        aliases=["dmc"],
        help="Phase 2.13: design-level model checking (TLA+/Quint model, temporal "
             "properties, AG(EF exit) reachability). Writes design-model-check.json",
    )
    p_dmc.add_argument("repo", type=Path, help="Path to the target repository")
    p_dmc.add_argument(
        "--threat-model", type=Path, default=None, dest="threat_model",
        help="Path to threat-model.json (default: <output>/p2_threat_modeling)",
    )
    p_dmc.add_argument(
        "--invariants", type=Path, default=None,
        help="Path to invariants.json (default: <output>/p2_threat_modeling)",
    )
    p_dmc.add_argument(
        "--expected-policies", type=Path, default=None, dest="expected_policies",
        help="Path to expected-policies.json (default: <output>/p2_threat_modeling)",
    )
    p_dmc.add_argument(
        "--state-machine", type=Path, default=None, dest="state_machine",
        help="Path to state-machine-analysis.json (default: <output>/p2_threat_modeling)",
    )
    p_dmc.add_argument(
        "--attack-surface", type=Path, default=None, dest="attack_surface",
        help="Path to attack-surface.json (default: <output>/p1_fingerprinting)",
    )
    p_dmc.add_argument(
        "--skip-tools", action="store_true", default=False, dest="skip_tools",
        help="Skip the model-checker run (the model and properties still ship)",
    )
    p_dmc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    _add_common_flags(p_dmc)
    p_dmc.set_defaults(func=_cmd_design_model_check)

    # ── 2.x cross-chain-code-scan ───────────────────────────────────────
    p_ccs = sub.add_parser(
        "cross-chain-code-scan",
        aliases=["ccs"],
        help="Phase 2.x: cross-chain code pattern scan. Writes cross-chain-code-scan.json",
    )
    p_ccs.add_argument("repo", type=Path, help="Path to the target repository")
    p_ccs.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ccs.set_defaults(func=_cmd_cross_chain_code_scan)

    # ── 3.1.1 standard-static-analyzers ────────────────────────────────
    p_ssa = sub.add_parser(
        "standard-static-analyzers",
        aliases=["ssa"],
        help="Phase 3.1.1: standard static analyzers. Writes static-analysis.json",
    )
    p_ssa.add_argument("repo", type=Path, help="Path to the target repository")
    p_ssa.add_argument("--scope", type=Path, default=None)
    p_ssa.add_argument("--fingerprint", type=Path, default=None)
    p_ssa.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ssa.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ssa.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ssa.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (slither, aderyn, wake, solhint, mythril, semgrep)",
    )
    p_ssa.set_defaults(func=_cmd_standard_static_analyzers)

    # ── 3.1.3 bytecode-evm-analysis ────────────────────────────────────
    p_bea = sub.add_parser(
        "bytecode-evm-analysis",
        aliases=["bea"],
        help="Phase 3.1.3: bytecode / EVM analysis. Writes static-analysis.json",
    )
    p_bea.add_argument("repo", type=Path, help="Path to the target repository")
    p_bea.add_argument("--scope", type=Path, default=None)
    p_bea.add_argument("--fingerprint", type=Path, default=None)
    p_bea.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_bea.add_argument(
        "--budget-seconds", type=float, default=None, dest="budget_seconds",
        help="Wall-clock ceiling for the whole pass. Tools that do not fit are "
             "recorded as skipped and the completed runs are kept "
             "(default: 900)",
    )
    p_bea.add_argument(
        "--decompilers", dest="decompilers", action="store_true", default=None,
        help="Force the decompilers (heimdall / mythril "
             "/ ethersolve / evm-cfg-builder) to run. They are held back by "
             "default when the audit has Solidity source, where they re-derive a "
             "weaker view of code that is already readable and cost most of this "
             "pass's wall-clock",
    )
    p_bea.add_argument(
        "--no-decompilers", dest="decompilers", action="store_false",
        help="Never run the decompilers, even on a bytecode-only target",
    )
    p_bea.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_bea.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (heimdall, mythril)",
    )
    p_bea.set_defaults(func=_cmd_bytecode_evm_analysis)

    # ── 3.1.74 circomspect-analysis ────────────────────────────────────
    p_cspect = sub.add_parser(
        "circomspect-analysis",
        aliases=["circomspect"],
        help="Phase 3.1.74: circomspect ZK-circuit analysis. Writes static-analysis.json",
    )
    p_cspect.add_argument("repo", type=Path, help="Path to the target repository")
    p_cspect.add_argument("--scope", type=Path, default=None)
    p_cspect.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cspect.add_argument(
        "--skip-tools", action="store_true", help="Skip circomspect",
    )
    p_cspect.add_argument(
        "--timeout", type=int, default=600,
        help="Seconds allowed for the whole circuit corpus (default: 600)",
    )
    p_cspect.set_defaults(func=_cmd_circomspect_analysis)

    # ── 3.1.5 mythril-analysis ─────────────────────────────────────────
    p_myth = sub.add_parser(
        "mythril-analysis",
        aliases=["myth-analysis"],
        help="Phase 3.1.5: mythril symbolic execution. Writes static-analysis.json",
    )
    p_myth.add_argument("repo", type=Path, help="Path to the target repository")
    p_myth.add_argument("--scope", type=Path, default=None)
    p_myth.add_argument("--fingerprint", type=Path, default=None)
    p_myth.add_argument(
        "--attack-surface", type=Path, default=None, dest="attack_surface",
    )
    p_myth.add_argument(
        "--threat-model", type=Path, default=None, dest="threat_model",
    )
    p_myth.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_myth.add_argument(
        "--skip-tools", action="store_true", help="Skip mythril",
    )
    p_myth.add_argument(
        "--max-targets", type=int, default=10, dest="max_targets",
        help="Contracts to analyse before capping (default: 10). Files beyond "
             "the cap are recorded as UNKNOWN, not clean.",
    )
    p_myth.add_argument(
        "--timeout-per-target", type=int, default=600, dest="timeout_per_target",
        help="Seconds allowed per contract (default: 600)",
    )
    p_myth.set_defaults(func=_cmd_mythril_analysis)

    # ── 3.1.4 viz-arch-extraction ──────────────────────────────────────
    p_vae = sub.add_parser(
        "viz-arch-extraction",
        aliases=["vae"],
        help="Phase 3.1.4: visualization & architecture extraction. Writes visualizations.json",
    )
    p_vae.add_argument("repo", type=Path, help="Path to the target repository")
    p_vae.add_argument("--scope", type=Path, default=None)
    p_vae.add_argument(
        "--existing-viz", type=Path, default=None, dest="existing_viz",
    )
    p_vae.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_vae.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (sol2uml, surya, slither)",
    )
    p_vae.set_defaults(func=_cmd_viz_arch_extraction)

    # ── 3.2.1 triage-workflow ──────────────────────────────────────────
    p_tw = sub.add_parser(
        "triage-workflow",
        aliases=["tw"],
        help="Phase 3.2.1: triage workflow. Writes triage.json",
    )
    p_tw.add_argument("repo", type=Path, help="Path to the target repository")
    p_tw.add_argument("--static-analysis", type=Path, default=None, dest="static_analysis")
    p_tw.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_tw.add_argument("--fingerprint", type=Path, default=None)
    p_tw.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_tw.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tw.set_defaults(func=_cmd_triage_workflow)

    # ── 3 correlate (declarative triage promotion, #1987/#2018) ──────────
    p_corr = sub.add_parser(
        "correlate",
        help="Phase 3: correlate static-analysis findings against the threat "
             "model (promote/needs-review/blocked with provenance). Writes correlation.json",
    )
    p_corr.add_argument("repo", type=Path, help="Path to the target repository")
    p_corr.add_argument("--static-analysis", type=Path, default=None,
                        dest="static_analysis",
                        help="Path to static-analysis.json (default: <output>/p3_automated_triage)")
    p_corr.add_argument("--threat-model", type=Path, default=None, dest="threat_model",
                        help="Path to threat-model.json (default: <output>/p2_threat_modeling)")
    p_corr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_corr.set_defaults(func=_cmd_correlate)

    # ── 3 taint-scan (inter-procedural taint, #1988/#2018) ──
    p_taint = sub.add_parser(
        "taint-scan",
        help="Phase 3: inter-procedural taint (source to sink) over data "
             "dependencies. Writes taint.json",
    )
    p_taint.add_argument("repo", type=Path, help="Path to the target repository")
    p_taint.add_argument(
        "--skip-tools", action="store_true", dest="skip_tools",
        help="Skip Slither (no-ops with a skippedReason)",
    )
    p_taint.add_argument(
        "--taint-spec", type=Path, default=None, dest="taint_spec",
        help='JSON file naming the attacker-influenced sources and sensitive '
             'sinks: {"sources": ["amount"], "sinks": [{"variable": "balances", '
             '"label": "state-write"}]}. Without sources/sinks the reachability '
             "join has nothing to join and the pass reports UNDECIDED, not clean",
    )
    p_taint.add_argument(
        "--source", action="append", default=None, metavar="VAR",
        help="an attacker-influenced variable (repeatable; alternative to "
             "--taint-spec for a quick check)",
    )
    p_taint.add_argument(
        "--sink", action="append", default=None, metavar="VAR",
        help="a security-sensitive variable (repeatable). Use --taint-spec to "
             "give a sink a label",
    )
    p_taint.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_taint.set_defaults(func=_cmd_taint_scan)

    # ── 3.2.5 solql (declarative detectors over the fact schema, #2067) ──
    p_solql = sub.add_parser(
        "solql-query",
        aliases=["solql"],
        help="Phase 3.2.5: SolQL-lite declarative detectors (reentrancy, "
             "missing access control, unchecked transfer) over the AST fact "
             "schema, each finding carrying the facts its rule fired on. Writes "
             "solql.json and folds into static-analysis.json",
    )
    p_solql.add_argument("repo", type=Path, help="Path to the target repository")
    p_solql.add_argument(
        "--scope", type=Path, default=None,
        help="Path to scope.json (default: <output>/p0_scoping); bounds the "
             "corpus to the audited tree")
    p_solql.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_solql.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_solql.set_defaults(func=_cmd_solql_query)

    # ── 3.2.6 negative-space (the missing-mechanism family, #2071) ───────
    p_ns = sub.add_parser(
        "negative-space",
        aliases=["missing-checks"],
        help="Phase 3.2.6: the missing-mechanism family (stuck value, "
             "permanent lock, dead write, uninitialized read, unguarded sink, "
             "missing staleness check, unpausable mutation) derived by "
             "negation-as-failure. Writes negative-space.json and folds into "
             "static-analysis.json",
    )
    p_ns.add_argument("repo", type=Path, help="Path to the target repository")
    p_ns.add_argument(
        "--scope", type=Path, default=None,
        help="Path to scope.json (default: <output>/p0_scoping)")
    p_ns.add_argument(
        "--value-flow-completeness", type=Path, default=None,
        dest="value_flow_completeness",
        help="Path to value-flow-completeness.json (default: "
             "<output>/p1_fingerprinting); optional, it supplies the "
             "policy-intent decision that keeps a deliberate burn out of the "
             "stuck-value rows")
    p_ns.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_ns.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ns.set_defaults(func=_cmd_negative_space)

    # ── 3.2.2 cross-referencing ─────────────────────────────────────────
    p_xref = sub.add_parser(
        "cross-referencing",
        aliases=["xref"],
        help="Phase 3.2.2: cross-referencing. Writes enriched triage.json",
    )
    p_xref.add_argument("repo", type=Path, help="Path to the target repository")
    p_xref.add_argument("--triage", type=Path, default=None)
    p_xref.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_xref.add_argument("--fingerprint", type=Path, default=None)
    p_xref.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_xref.add_argument("--custom-rules", type=Path, default=None, dest="custom_rules")
    p_xref.add_argument("--recon", type=Path, default=None)
    p_xref.add_argument("--invariants", type=Path, default=None)
    p_xref.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_xref.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (slither printers)",
    )
    p_xref.set_defaults(func=_cmd_cross_referencing)

    # ── 3.2.3 fp-classification ────────────────────────────────────────
    p_fpc = sub.add_parser(
        "fp-classification",
        aliases=["fpc"],
        help="Phase 3.2.3: false positive classification. Writes enriched triage.json",
    )
    p_fpc.add_argument("repo", type=Path, help="Path to the target repository")
    p_fpc.add_argument("--triage", type=Path, default=None)
    p_fpc.add_argument("--fingerprint", type=Path, default=None)
    p_fpc.add_argument("--actors", type=Path, default=None)
    p_fpc.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_fpc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fpc.set_defaults(func=_cmd_fp_classification)

    # ── 3.2.4 triage-output ──────────────────────────────────────────
    p_to = sub.add_parser(
        "triage-output",
        aliases=["tout"],
        help="Phase 3.2.4: triage output. Writes final triage.json + summary",
    )
    p_to.add_argument("repo", type=Path, help="Path to the target repository")
    p_to.add_argument("--triage", type=Path, default=None)
    p_to.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_to.set_defaults(func=_cmd_triage_output)

    # ── 3.1.2 custom-pattern-matching ────────────────────────────────
    p_cpm = sub.add_parser(
        "custom-pattern-matching",
        aliases=["cpm"],
        help="Phase 3.1.2: custom pattern matching. Writes static-analysis.json",
    )
    p_cpm.add_argument("repo", type=Path, help="Path to the target repository")
    p_cpm.add_argument("--fingerprint", type=Path, default=None)
    p_cpm.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_cpm.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_cpm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cpm.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (semgrep, slither)",
    )
    p_cpm.add_argument(
        "--semgrep-rules-dir", type=str, default=None,
        help="Path to semgrep rules directory (default: ~/semgrep-rules)",
    )
    p_cpm.add_argument(
        "--slither-detectors", type=str, default=None,
        help="Comma-separated list of custom slither detector names",
    )
    p_cpm.set_defaults(func=_cmd_custom_pattern_matching)

    # ── 3.1.3 rounding-scan ──────────────────────────────────────────
    p_rs = sub.add_parser(
        "rounding-scan",
        help="Phase 3.1.3: rounding / precision-direction findings. Writes static-analysis.json",
    )
    p_rs.add_argument("repo", type=Path, help="Path to the target repository")
    p_rs.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rs.set_defaults(func=_cmd_rounding_scan)

    # ── 3.1.4 reentrancy ─────────────────────────────────────────────
    p_re = sub.add_parser(
        "reentrancy",
        help="Phase 3.1.4: read-only / cross-function reentrancy. Writes static-analysis.json",
    )
    p_re.add_argument("repo", type=Path, help="Path to the target repository")
    p_re.add_argument("--graph-analysis", type=Path, default=None, dest="graph_analysis")
    p_re.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_re.set_defaults(func=_cmd_reentrancy)


    # ── 3.1.26 scan-all ──────────────────────────────────────────────
    p_all = sub.add_parser(
        "scan-all",
        help="Phase 3.1.26: run every source-level detector pass. Writes static-analysis.json",
    )
    p_all.add_argument("repo", type=Path, help="Path to the target repository")
    p_all.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_all.set_defaults(func=_cmd_scan_all)


    # ── 3.1.48 process-defect-scan ───────────────────────────────────
    p_pd = sub.add_parser(
        "process-defect-scan",
        help="Phase 3.1.48: process/specification defects (class 36: missing "
             "spec/architecture/threat-model, spec drift, undocumented dangerous "
             "constructs, missing NatSpec). Writes static-analysis.json",
    )
    p_pd.add_argument("repo", type=Path, help="Path to the target repository")
    p_pd.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pd.set_defaults(func=_cmd_process_defect_scan)

    # ── 3.4 detector-benchmark ───────────────────────────────────────
    p_db = sub.add_parser(
        "detector-benchmark",
        help="Phase 3.4: precision / recall of every source-level detector over the labeled corpus",
    )
    p_db.add_argument(
        "--output-dir", type=Path, default=None,
        help="Write detector-benchmark.json to this directory",
    )
    p_db.set_defaults(func=_cmd_detector_benchmark)

    # ── 3.1.5 token-scan ─────────────────────────────────────────────
    p_tk = sub.add_parser(
        "token-scan",
        help="Phase 3.1.5: unsafe token assumptions. Writes static-analysis.json",
    )
    p_tk.add_argument("repo", type=Path, help="Path to the target repository")
    p_tk.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tk.set_defaults(func=_cmd_token_scan)

    # ── 3.1.6 signature-scan ─────────────────────────────────────────
    p_sg = sub.add_parser(
        "signature-scan",
        help="Phase 3.1.6: EIP-712 signature replay. Writes static-analysis.json",
    )
    p_sg.add_argument("repo", type=Path, help="Path to the target repository")
    p_sg.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sg.set_defaults(func=_cmd_signature_scan)

    # ── 3.3 coverage-analysis ────────────────────────────────────────
    p_cov = sub.add_parser(
        "coverage-analysis",
        aliases=["cov"],
        help="Phase 3.3: coverage analysis. Writes coverage-analysis.json",
    )
    p_cov.add_argument("repo", type=Path, help="Path to the target repository")
    p_cov.add_argument("--fingerprint", type=Path, default=None)
    p_cov.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_cov.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cov.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge, npx hardhat)",
    )
    p_cov.set_defaults(func=_cmd_coverage_analysis)

    # ── 5A test-prep ───────────────────────────────────────────────
    p_tp = sub.add_parser(
        "test-prep",
        aliases=["tp"],
        help="Phase 5A: automated test prep. Writes test-prep.json",
    )
    p_tp.add_argument("repo", type=Path, help="Path to the target repository")
    p_tp.add_argument("--scope", type=Path, default=None)
    p_tp.add_argument("--fingerprint", type=Path, default=None)
    p_tp.add_argument("--provenance", type=Path, default=None)
    p_tp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tp.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge, hardhat, ape, trace2inv, …)",
    )
    p_tp.set_defaults(func=_cmd_test_prep)

    # ── 5 derive-invariants (taxonomy → invariant/harness derivation, #1986) ──
    p_di = sub.add_parser(
        "derive-invariants",
        help="Phase 5: derive ranked candidate invariants + harness skeletons "
             "from the taxonomy rules",
    )
    p_di.add_argument("repo", type=Path, help="Path to the target repository")
    p_di.add_argument("--fingerprint", type=Path, default=None,
                      help="Path to fingerprint.json (default: <output>/p1_fingerprinting)")
    p_di.add_argument("--value-flow", type=Path, default=None, dest="value_flow",
                      help="Path to value-flow.json (default: <output>/p1_fingerprinting)")
    p_di.add_argument("--rpc-url", type=str, default="", dest="rpc_url",
                      help="Archival RPC for the on-chain sample suppliers "
                           "(block deltas, fork history)")
    p_di.add_argument("--block", type=int, action="append", default=None,
                      help="Block height to sample storage at (repeatable, #3354)")
    p_di.add_argument("--tx", type=str, action="append", default=None,
                      help="Historical transaction to replay for samples "
                           "(repeatable, #3353)")
    p_di.add_argument("--skip-tools", action="store_true", dest="skip_tools",
                      help="Skip external tools (cast)")
    p_di.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_di.set_defaults(func=_cmd_derive_invariants)

    # ── 5 temporal-invariants (design→code lowering, #3355) ──────────────
    p_ti = sub.add_parser(
        "temporal-invariants",
        aliases=["tinv"],
        help="Phase 5: lower the design-level temporal properties onto the code "
             "(assertion / bounded-horizon aggregate / review). Writes "
             "temporal-invariants.json",
    )
    p_ti.add_argument("repo", type=Path, help="Path to the target repository")
    p_ti.add_argument(
        "--design", type=Path, default=None,
        help="Path to design-model-check.json (default: <output>/p2_threat_modeling)")
    p_ti.add_argument(
        "--expected-policies", type=Path, default=None, dest="expected_policies",
        help="Path to expected-policies.json (default: <output>/p2_threat_modeling)")
    p_ti.add_argument(
        "--format", choices=["json", "both"], default="both", dest="output_format",
        help="Output format: json-only or both json+markdown (default: both)",
    )
    p_ti.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ti.set_defaults(func=_cmd_temporal_invariants)

    # ── 5 consolidate-invariants (merge every phase's invariants, #3312) ──
    p_ci = sub.add_parser(
        "consolidate-invariants",
        help="Phase 5: merge the invariants stated across p1/p2/p4/p6 into one "
             "set ranked by evidence",
    )
    p_ci.add_argument("repo", type=Path, help="Path to the target repository")
    p_ci.add_argument("--invariants", type=Path, default=None,
                      help="Path to invariants.json (default: <output>/p2_threat_modeling)")
    p_ci.add_argument("--expected-policies", type=Path, default=None,
                      dest="expected_policies",
                      help="Path to expected-policies.json (default: <output>/p2_threat_modeling)")
    p_ci.add_argument("--untested-invariants", type=Path, default=None,
                      dest="untested_invariants",
                      help="Path to untested-invariants.json (default: <output>/p4_manual_review)")
    p_ci.add_argument("--validated-findings", type=Path, default=None,
                      dest="validated_findings",
                      help="Path to validated-findings.json (default: <output>/p6_exploit_development)")
    p_ci.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ci.set_defaults(func=_cmd_consolidate_invariants)

    # ── 5 invariant-discharge (z3 CHC/SMT discharge, #2014) ──────────────
    p_id = sub.add_parser(
        "invariant-discharge",
        aliases=["idis"],
        help="Phase 5: statically discharge the derived invariants with z3. "
             "Writes invariant-discharge.json",
    )
    p_id.add_argument("repo", type=Path, help="Path to the target repository")
    p_id.add_argument(
        "--derivation", type=Path, default=None,
        help="Path to invariant-derivation.json (default: <output>/p5_dynamic_analysis)")
    p_id.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_id.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_id.set_defaults(func=_cmd_invariant_discharge)

    # ── 5 interface-contracts (assume-guarantee pairing + discharge, #3364) ──
    p_ic = sub.add_parser(
        "interface-contracts",
        aliases=["ifc"],
        help="Phase 5: pair every recorded assumption with the callee "
             "guarantee that would make it hold, discharge the internal ones "
             "and surface the rest as residual trust assumptions. Writes "
             "interface-contracts.json",
    )
    p_ic.add_argument("repo", type=Path, help="Path to the target repository")
    p_ic.add_argument(
        "--composability", type=Path, default=None,
        help="Path to composability-assumptions.json "
             "(default: <output>/p1_fingerprinting)")
    p_ic.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_ic.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ic.set_defaults(func=_cmd_interface_contracts)

    # ── 5 bridge-contracts (cross-chain assume-guarantee pair, #3366) ────
    p_bc = sub.add_parser(
        "bridge-contracts",
        aliases=["brc"],
        help="Phase 5: frame the cross-chain bridge interface as an "
             "assume-guarantee pair and report each destination assumption the "
             "source never guarantees. Writes bridge-interface-contracts.json",
    )
    p_bc.add_argument("repo", type=Path, help="Path to the target repository")
    p_bc.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_bc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_bc.set_defaults(func=_cmd_bridge_contracts)

    # ── 5B invariant-suite (consolidated invariants → fuzz + FV, #3313) ──
    p_is = sub.add_parser(
        "invariant-suite",
        help="Phase 5B: compile the consolidated invariants into fuzz "
             "(foundry/echidna) and formal (halmos) harnesses",
    )
    p_is.add_argument("repo", type=Path, help="Path to the target repository")
    p_is.add_argument("--consolidated", type=Path, default=None,
                      help="Path to invariants-consolidated.json "
                           "(default: <output>/p5_dynamic_analysis)")
    p_is.add_argument("--discharge", type=Path, default=None,
                      help="Path to invariant-discharge.json "
                           "(default: <output>/p5_dynamic_analysis)")
    p_is.add_argument("--target-type", type=str, default="", dest="target_type",
                      help="Solidity type of the contract under test")
    # Default empty, NOT "^0.8.0": the literal made the CLI override the
    # target's own pragma on every run, so a ^0.6.0 target got five generated
    # files it could not compile. Empty means "read it off the target". (#3728)
    p_is.add_argument("--pragma", type=str, default="",
                      help="pragma for the emitted harnesses "
                           "(default: read from the target's sources)")
    p_is.add_argument("--test-dir", type=Path, default=None, dest="test_dir",
                      help="Where to write harnesses (default: <repo>/test/audit-core)")
    p_is.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_is.set_defaults(func=_cmd_invariant_suite)

    # ── 5B invariant repairs (prepare/apply handshake, AUDIT-211) ──────────
    p_irp = sub.add_parser(
        "invariant-repairs-prepare",
        help="Phase 5B: one task per invariant solc rejected that still has a "
             "repair left (two at most). Writes invariant-repair-tasks.json "
             "(no LLM call)")
    p_irp.add_argument("repo", type=Path, help="Path to the target repository")
    p_irp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_irp.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_irp.set_defaults(func=_cmd_invariant_repairs_prepare)

    p_ira = sub.add_parser(
        "invariant-repairs-apply",
        help="Phase 5B: write corrected invariant expressions back to the "
             "Phase 2 or Phase 4 record they came from. Run invariant-suite "
             "afterwards to compile them")
    p_ira.add_argument("repo", type=Path, help="Path to the target repository")
    p_ira.add_argument("--proposals", type=Path, required=True,
                       help="JSON file of corrections (list of {invariantId, "
                            "expression, notes})")
    p_ira.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_ira.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_ira.set_defaults(func=_cmd_invariant_repairs_apply)

    # ── 5.11 reference-differential (independent-impl cross-check, #3371) ──
    p_rd = sub.add_parser(
        "reference-differential",
        aliases=["refdiff"],
        help="Phase 5.11: cross-check the target's arithmetic against an "
             "independent exact reference implementation",
    )
    p_rd.add_argument("repo", type=Path, help="Path to the target repository")
    p_rd.add_argument("--target", type=str, default="",
                      help="Contract to cross-check (default: the most "
                           "math-heavy in scope)")
    p_rd.add_argument("--run", action="store_true",
                      help="Execute the generated vector capture with forge test")
    p_rd.add_argument("--skip-tools", action="store_true", dest="skip_tools",
                      help="Skip external tools (forge)")
    p_rd.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rd.set_defaults(func=_cmd_reference_differential)
    # ── 5B.8 scenario-seeds (scenarios to fuzz seed sequences, #3320) ─
    p_ss = sub.add_parser(
        "scenario-seeds",
        aliases=["seeds"],
        help="Phase 5B.8: compile the p2 attack scenarios into ordered fuzz "
             "seed sequences and write the deterministic replay suite. A "
             "scenario that cannot be lowered is reported with its reason, "
             "never dropped. Writes scenario-seeds.json",
    )
    p_ss.add_argument("repo", type=Path, help="Path to the target repository")
    p_ss.add_argument("--target", type=str, default=None, help="Target contract name")
    p_ss.add_argument(
        "--harnesses", type=Path, default=None,
        help="Path to scenario-harnesses.json (default: "
             "<output-dir>/p2_threat_modeling/scenario-harnesses.json)",
    )
    p_ss.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_ss.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ss.set_defaults(func=_cmd_scenario_seeds)

    # ── 5B.5 differential-harness (weird-token differential, #3301) ───
    p_dh = sub.add_parser(
        "differential-harness",
        aliases=["diffh"],
        help="Phase 5B.5: generate + run the weird-token differential harness "
             "(same sequence vs a compliant and a non-compliant token). Writes "
             "differential-harness.json",
    )
    p_dh.add_argument("repo", type=Path, help="Path to the target repository")
    p_dh.add_argument("--target", type=str, default=None, help="Target contract name")
    p_dh.add_argument(
        "--run", action="store_true",
        help="Run the suite with forge test and ingest divergences",
    )
    p_dh.add_argument("--skip-tools", action="store_true", help="Do not invoke forge")
    p_dh.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_dh.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_dh.set_defaults(func=_cmd_differential_harness)

    # ── 5B.6 metamorphic (split #3303, order #3358, replay #3359) ─────
    p_mm = sub.add_parser(
        "metamorphic",
        aliases=["meta"],
        help="Phase 5B.6: derive metamorphic relations (split-equivalence: one "
             "op of size N ≡ N ops of size 1; order-independence: independent "
             "ops commute; replay-idempotence: replaying a consumed op is a "
             "no-op). Writes metamorphic.json",
    )
    p_mm.add_argument("repo", type=Path, help="Path to the target repository")
    p_mm.add_argument("--target", type=str, default=None, help="Target contract name")
    p_mm.add_argument(
        "--relation", type=str, default=None,
        help="Comma-separated subset of the relation families to derive "
             "(split-equivalence, order-independence, replay-idempotence, accrual-order). "
             "Default: all.",
    )
    p_mm.add_argument(
        "--enable", action="store_true",
        help="Actually generate and assert the relations. OFF by default: no "
             "relation's false-positive rate has been measured by execution "
             "across the corpus yet, and a relation that fires on correct code "
             "is worse than no relation. Without this the relations are derived "
             "and reported but nothing is asserted.",
    )
    p_mm.add_argument(
        "--run", action="store_true",
        help="Run the generated suite with forge test (implies --enable's suite)",
    )
    p_mm.add_argument("--skip-tools", action="store_true", help="Do not invoke forge")
    p_mm.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_mm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mm.set_defaults(func=_cmd_metamorphic)

    # ── bugbench (real labelled bugs, #3305) ─────────────────────────
    p_bb = sub.add_parser(
        "bugbench",
        help="Score completed runs against a real labelled-bug corpus "
             "(L-class recall, per-tool attribution, FP budget). Writes bugbench.json",
    )
    p_bb.add_argument(
        "ground_truth", type=Path,
        help="Directory of <target>.json ground-truth files "
             "(e.g. ~/audit-targets/web3bugs/ground_truth)",
    )
    p_bb.add_argument(
        "runs", type=Path,
        help="Directory holding one audit-output tree per corpus target, named "
             "after the target",
    )
    p_bb.add_argument(
        "--targets", type=str, default="",
        help="Comma-separated subset of target names to score (default: all "
             "runs present). Targets with no run are reported as NOT SCORED, "
             "never as 0%% recall.",
    )
    p_bb.add_argument(
        "--probability-field", type=str, default="",
        help="Dotted path of a per-finding probability (e.g. jev.probability). "
             "When set, also score the findings a filter at each threshold "
             "would keep (summary.thresholdSweep). Findings without the field "
             "are reported unscored, never dropped.",
    )
    p_bb.add_argument(
        "--thresholds", type=str, default="0.3,0.5,0.7",
        help="Comma-separated thresholds for --probability-field (default 0.3,0.5,0.7)",
    )
    p_bb.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_bb.add_argument(
        "--output-dir", type=Path, default=None,
        help="Where to write bugbench.json (default: the runs directory)",
    )
    p_bb.set_defaults(func=_cmd_bugbench)

    # ── runner-doctor (AUDIT-212) ────────────────────────────────────
    p_rd2 = sub.add_parser(
        "runner-doctor",
        help="Check that this machine can audit offline and contains a hostile "
             "target: runs each shipped tool on a small project. Exits 1 if not",
    )
    p_rd2.add_argument("--online", action="store_true",
                       help="Leave out the check that nothing is reachable")
    p_rd2.add_argument("--json", action="store_true", help="Print the checks as JSON")
    p_rd2.set_defaults(func=_cmd_runner_doctor)

    # ── reviewer-cards (AUDIT-212) ───────────────────────────────────
    p_rc = sub.add_parser(
        "reviewer-cards",
        help="Findings that need a person's sign-off, as cards for Modulo's Reviewer "
             "Inbox. Writes reviewer-cards.json",
    )
    p_rc.add_argument("repo", type=Path, help="Path to the target repository")
    p_rc.add_argument("--engagement", default="",
                      help="Name shown on the cards (default: the repository's folder name)")
    p_rc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rc.set_defaults(func=_cmd_reviewer_cards)

    p_rdec = sub.add_parser(
        "reviewer-decisions",
        help="Apply the signed decisions of Modulo's Reviewer Inbox to the triaged findings. "
             "Writes reviewer-decisions.json",
    )
    p_rdec.add_argument("repo", type=Path, help="Path to the target repository")
    p_rdec.add_argument("--receipts", type=Path, required=True,
                        help="The answer of Modulo's GET /api/inbox/receipts?source=audit-core")
    p_rdec.add_argument("--trusted-key", default="",
                        help="SHA-256 of Modulo's public signing key (default: "
                             "AUDIT_CORE_REVIEWER_KEY)")
    p_rdec.add_argument("--engagement", default="",
                        help="The name the cards were made with (default: the repository's "
                             "folder name)")
    p_rdec.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rdec.set_defaults(func=_cmd_reviewer_decisions)

    # ── token-usage, release-benchmark (AUDIT-212) ───────────────────
    p_tu = sub.add_parser(
        "token-usage",
        help="Sum the tokens an audit spent, from Claude Code transcripts. "
             "Writes token-usage.json",
    )
    p_tu.add_argument("output_dir", type=Path, help="The audit's output directory")
    p_tu.add_argument(
        "transcripts", type=Path, nargs="+",
        help="Session .jsonl files (their subagents are included) or folders",
    )
    p_tu.add_argument("--since", default="", help="Count from this ISO-8601 UTC time on")
    p_tu.add_argument("--until", default="", help="Count up to this ISO-8601 UTC time")
    p_tu.add_argument(
        "--prices", type=Path, default=None,
        help='JSON of {model: {input, cacheWrite, cacheRead, output}} in USD per '
             "million tokens. Without a price for every model used, the cost is unknown",
    )
    p_tu.set_defaults(func=_cmd_token_usage)

    p_rb = sub.add_parser(
        "release-benchmark",
        help="Recall, precision and tokens per verified finding of a release, "
             "compared with the release before. Writes release-benchmark.json",
    )
    p_rb.add_argument("ground_truth", type=Path, help="Directory of <target>.json label files")
    p_rb.add_argument("runs", type=Path, help="Directory of one audit output tree per target")
    p_rb.add_argument("--release", required=True, help="Name of the release being measured")
    p_rb.add_argument(
        "--surface", default="report", choices=["report", "scan"],
        help="report: Phase 7 findings of an audit. scan: detector output",
    )
    p_rb.add_argument("--history", type=Path, default=None, help="File of earlier releases")
    p_rb.add_argument("--record", action="store_true", help="Add this release to --history")
    p_rb.add_argument(
        "--check", action="store_true",
        help="Exit 1 when a metric regressed or nothing can be compared")
    p_rb.add_argument("--summary", type=Path, default=None,
                      help="Append a Markdown summary to this file")
    p_rb.add_argument("--output-dir", type=Path, default=None,
                      help="Where to write release-benchmark.json (default: the runs directory)")
    p_rb.set_defaults(func=_cmd_release_benchmark)

    # ── attribution (AUDIT-208) ──────────────────────────────────────
    p_at = sub.add_parser(
        "attribution",
        help="Trace the findings of completed audits back to the tools and lanes "
             "that pointed at them, against a chance baseline. Writes attribution.json",
    )
    p_at.add_argument(
        "runs", type=Path, nargs="+",
        help="Audit output directories, or folders to search for them",
    )
    p_at.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_at.add_argument(
        "--output-dir", type=Path, default=None,
        help="Where to write attribution.json (default: the first directory given)",
    )
    p_at.set_defaults(func=_cmd_attribution)

    # ── 5 two-instance-harness (cross-chain world model, #1977) ───────
    p_2ih = sub.add_parser(
        "two-instance-harness",
        aliases=["2ih"],
        help="Phase 5: scaffold a two-instance adversarial cross-chain harness "
             "(2 instances + a controllable relayer). Writes two-instance-harness.json",
    )
    p_2ih.add_argument("repo", type=Path, help="Path to the target repository")
    p_2ih.add_argument(
        "--skip-tools", action="store_true", dest="skip_tools",
        help="Do not write the .t.sol scaffold to disk",
    )
    p_2ih.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_2ih.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_2ih.set_defaults(func=_cmd_two_instance_harness)

    # ── 5B halmos-check ──────────────────────────────────────────────
    p_hc = sub.add_parser(
        "halmos-check",
        help="Phase 5B: generate + run Halmos symbolic property tests",
    )
    p_hc.add_argument("repo", type=Path, help="Path to the target repository")
    p_hc.add_argument("--invariants", type=Path, default=None)
    p_hc.add_argument("--target", type=str, default=None, help="Target contract name")
    p_hc.add_argument("--skip-tools", action="store_true", help="Do not invoke halmos")
    p_hc.add_argument(
        "--force", action="store_true",
        help="Run halmos even when Certora already delivered a verdict. Halmos "
             "is the FALLBACK prover: it duplicates much of Certora's coverage "
             "at a much higher wall-clock cost, so it is held back and runs "
             "automatically when Certora degrades",
    )
    p_hc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_hc.set_defaults(func=_cmd_halmos_check)

    # ── 5B certora-prep ──────────────────────────────────────────────
    p_cp = sub.add_parser(
        "certora-prep",
        help="Phase 5B: scaffold + run Certora CVL prover verification",
    )
    p_cp.add_argument("repo", type=Path, help="Path to the target repository")
    p_cp.add_argument("--invariants", type=Path, default=None)
    p_cp.add_argument("--fingerprint", type=Path, default=None)
    p_cp.add_argument("--target", type=str, default=None, help="Target contract name")
    p_cp.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke certoraRun")
    p_cp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cp.set_defaults(func=_cmd_certora_prep)

    # ── 5B scribble-arm ──────────────────────────────────────────────
    p_sa = sub.add_parser(
        "scribble-arm",
        help="Phase 5B: derive Scribble annotations + run scribble --arm",
    )
    p_sa.add_argument("repo", type=Path, help="Path to the target repository")
    p_sa.add_argument("--invariants", type=Path, default=None)
    p_sa.add_argument("--target", type=str, default=None, help="Target contract name")
    p_sa.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke scribble")
    p_sa.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sa.set_defaults(func=_cmd_scribble_arm)

    # ── 3.1.6 smtcheck ───────────────────────────────────────────────
    p_smt = sub.add_parser(
        "smtcheck",
        help="Phase 3.1.6: run solc's built-in SMTChecker (CHC/BMC) over the sources",
    )
    p_smt.add_argument("repo", type=Path, help="Path to the target repository")
    p_smt.add_argument(
        "--engine", choices=["chc", "bmc"], default="chc",
        help="SMTChecker engine (default: chc)")
    p_smt.add_argument(
        "--force", action="store_true", help="Run SMTChecker even when Certora already delivered a verdict. It is a FALLBACK: it reasons about the source under a bounded model rather than about the intended policy, and runs automatically when Certora degrades")
    p_smt.add_argument(
        "--timeout", type=int, default=0,
        help="Per-query model-checker timeout in ms (0 = none)")
    p_smt.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke solc")
    p_smt.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_smt.set_defaults(func=_cmd_smtcheck)

    # ── 5B formal-verify ─────────────────────────────────────────────
    p_fv = sub.add_parser(
        "formal-verify",
        help="Phase 5B: run the available EVM formal tools and merge one verdict",
    )
    p_fv.add_argument("repo", type=Path, help="Path to the target repository")
    p_fv.add_argument(
        "--tools", type=str, default=None,
        help="Comma-separated tool filter (halmos,certora,scribble,smtcheck); "
             "default: all",
    )
    p_fv.add_argument(
        "--target", type=str, default=None,
        help="Contract certora and scribble verify (default: the busiest "
             "in-scope contract, which the artefact then records as chosen)",
    )
    p_fv.add_argument(
        "--engine", choices=["chc", "bmc"], default="chc",
        help="SMTChecker engine (default: chc)")
    p_fv.add_argument("--invariants", type=Path, default=None)
    p_fv.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke any external binary")
    p_fv.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fv.set_defaults(func=_cmd_formal_verify)

    # ── 5.10 mutation-test ───────────────────────────────────────────
    p_mt = sub.add_parser(
        "mutation-test",
        aliases=["mt"],
        help="Phase 5.10: mutation testing (test-suite adequacy). Writes "
             "mutation-results.json",
    )
    p_mt.add_argument("repo", type=Path, help="Path to the target repository")
    p_mt.add_argument(
        "--scope", type=Path, default=None,
        help="scope.json to plan against (default: the p0 artefact). This is a "
             "path to that FILE, not a source directory: to plan mutants over "
             "one tree only, write a scope.json whose `inScope` names it and "
             "pass that file",
    )
    p_mt.add_argument(
        "--max-per-file", type=int, default=None, dest="max_per_file",
        help=("Cap on candidate mutants generated per file. Default: derived "
              "from a total budget of 400, so a single-file target is not the "
              "worst-served case"),
    )
    p_mt.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke a mutation engine; emit the static plan only",
    )
    p_mt.add_argument(
        "--max-mutants", type=int, default=None, dest="max_mutants",
        help="How many mutants to execute against the Foundry suite. Each is a "
             "full `forge test`, so the default samples; 0 runs the whole plan "
             "(default: 100)",
    )
    p_mt.add_argument(
        "--no-campaign", dest="campaign", action="store_false", default=True,
        help="Only plan the mutants. By default the mutants are executed "
             "against the target's Foundry suite, which is what produces a real "
             "mutation score; the pass otherwise only ever plans",
    )
    p_mt.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_mt.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mt.set_defaults(func=_cmd_mutation_test)

    # ── 5.10b invariant-kill-rate ────────────────────────────────────
    p_ikr = sub.add_parser(
        "invariant-kill-rate",
        aliases=["ikr"],
        help="Phase 5.10b: how many seeded mutants the GENERATED invariants "
             "kill (the derivation layer's score, not the suite's). Writes "
             "invariant-kill-rate.json",
    )
    p_ikr.add_argument("repo", type=Path, help="Path to the target repository")
    p_ikr.add_argument("--mutation", type=Path, default=None,
                       help="mutation-results.json (the mutant plan to score against)")
    p_ikr.add_argument("--suite", type=Path, default=None,
                       help="invariant-suite.json (the compiled harness)")
    p_ikr.add_argument("--consolidated", type=Path, default=None,
                       help="invariants-consolidated.json (for method attribution)")
    p_ikr.add_argument(
        "--max-mutants", type=int, default=None, dest="max_mutants",
        help="How many mutants to execute against the invariant harness. Each "
             "is a full `forge test`, so the default samples; 0 runs the whole "
             "plan (default: 60)",
    )
    p_ikr.add_argument(
        "--skip-tools", action="store_true",
        help="Do not run forge; emit the plan and which invariants WOULD run",
    )
    p_ikr.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_ikr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ikr.set_defaults(func=_cmd_invariant_kill_rate)

    # ── 5.11 gas-dos-test ────────────────────────────────────────────
    p_gdt = sub.add_parser(
        "gas-dos-test",
        aliases=["gdt"],
        help="Phase 5.11: dynamic gas & DoS testing. Writes gas-dos.json",
    )
    p_gdt.add_argument("repo", type=Path, help="Path to the target repository")
    p_gdt.add_argument("--scope", type=Path, default=None)
    p_gdt.add_argument(
        "--block-gas-limit", type=int, default=30_000_000, dest="block_gas_limit",
        help="Block gas limit used to project the DoS threshold (default: 30M)",
    )
    p_gdt.add_argument(
        "--gas-regression-tolerance", type=float, default=1.0,
        dest="gas_regression_tolerance_pct",
        help="Allowed %% gas increase vs the committed baseline before flagging "
             "a regression (default: 1)",
    )
    p_gdt.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke forge; emit the static hotspot plan + harness only",
    )
    p_gdt.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_gdt.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_gdt.set_defaults(func=_cmd_gas_dos_test)

    # ── 5D incentive-sim ─────────────────────────────────────────────
    p_is = sub.add_parser(
        "incentive-sim",
        help="Phase 5D: incentive / agent-strategy simulation (bug class 22). Writes incentive-simulation.json",
    )
    p_is.add_argument("repo", type=Path, help="Path to the target repository")
    p_is.add_argument("--fingerprint", type=Path, default=None)
    p_is.add_argument(
        "--params", type=Path, default=None,
        help="JSON file of payoff-signal overrides (backingRatio, "
             "securityBudgetRatio, rewardIntensity, reflexivity, nActors)",
    )
    p_is.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_is.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_is.add_argument(
        "--skip-tools", action="store_true",
        help="Skip the posture-B forge/echidna strategy-validation run",
    )
    p_is.set_defaults(func=_cmd_incentive_sim)

    # ── 5.2 fork-test ────────────────────────────────────────────────
    p_ft = sub.add_parser(
        "fork-test",
        aliases=["ft"],
        help="Phase 5.2: mainnet-fork test harness + scenarios. Writes fork-testing.json",
    )
    p_ft.add_argument("repo", type=Path, help="Path to the target repository")
    p_ft.add_argument("--scope", type=Path, default=None)
    p_ft.add_argument("--deployment-set", type=Path, default=None, dest="deployment_set")
    p_ft.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ft.add_argument(
        "--rpc-url", type=str, default=None, dest="rpc_url",
        help="Fork RPC URL (recorded in the plan; the harness reads FORK_RPC_URL at runtime)",
    )
    p_ft.add_argument(
        "--fork-block", type=int, default=0, dest="fork_block",
        help="Fork block number (0 = latest)",
    )
    p_ft.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke forge; emit the scenario plan + harness only",
    )
    p_ft.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_ft.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ft.set_defaults(func=_cmd_fork_test)

    # ── 5B test-workspace ────────────────────────────────────────────
    p_tw = sub.add_parser(
        "test-workspace",
        aliases=["twk"],
        help="Phase 5B: semi-automated testing. Writes test-workspace.json",
    )
    p_tw.add_argument("repo", type=Path, help="Path to the target repository")
    p_tw.add_argument("--fingerprint", type=Path, default=None)
    p_tw.add_argument("--test-prep", type=Path, default=None, dest="test_prep")
    p_tw.add_argument("--invariants", type=Path, default=None)
    p_tw.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_tw.add_argument("--findings", type=Path, default=None)
    p_tw.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tw.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (echidna, medusa, fuzz-utils, …)",
    )
    p_tw.set_defaults(func=_cmd_test_workspace)

    # ── 5C test-results ──────────────────────────────────────────────
    p_tr = sub.add_parser(
        "test-results",
        aliases=["tr"],
        help="Phase 5C: manual dynamic analysis. Writes test-results.json",
    )
    p_tr.add_argument("repo", type=Path, help="Path to the target repository")
    p_tr.add_argument("--test-workspace", type=Path, default=None, dest="test_workspace")
    p_tr.add_argument("--findings", type=Path, default=None)
    p_tr.add_argument(
        "--untested-invariants", type=Path, default=None, dest="untested_invariants",
    )
    p_tr.add_argument(
        "--scan-dir", type=Path, action="append", default=None,
        help="Extra directories to scan for result files (repeatable)",
    )
    p_tr.add_argument(
        "--skip-tools", action="store_true",
        help="Do not run the baseline Foundry invariant campaign (forge test); "
             "collect only pre-existing result files",
    )
    p_tr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_tr.set_defaults(func=_cmd_test_results)

    # ── 6A exploit-prep ──────────────────────────────────────────────
    p_ep = sub.add_parser(
        "exploit-prep",
        aliases=["ep"],
        help="Phase 6A: automated exploit prep. Writes exploit-prep.json",
    )
    p_ep.add_argument("repo", type=Path, help="Path to the target repository")
    p_ep.add_argument("--findings", type=Path, default=None)
    p_ep.add_argument("--test-results", type=Path, default=None, dest="test_results")
    p_ep.add_argument("--actors", type=Path, default=None)
    p_ep.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ep.add_argument("--scope", type=Path, default=None)
    p_ep.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ep.add_argument("--fingerprint", type=Path, default=None)
    p_ep.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ep.set_defaults(func=_cmd_exploit_prep)

    # ── 6B exploit-validation ────────────────────────────────────────────
    p_ev = sub.add_parser(
        "exploit-validation",
        aliases=["ev"],
        help="Phase 6B: semi-automated validation. Writes exploit-validation.json",
    )
    p_ev.add_argument("repo", type=Path, help="Path to the target repository")
    p_ev.add_argument("--exploit-prep", type=Path, default=None, dest="exploit_prep")
    p_ev.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ev.add_argument("--scope", type=Path, default=None)
    p_ev.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ev.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge)",
    )
    p_ev.set_defaults(func=_cmd_exploit_validation)

    # ── 6C validated-findings ────────────────────────────────────────────
    p_vf = sub.add_parser(
        "validated-findings",
        aliases=["vfi"],
        help="Phase 6C: validated findings. Writes validated-findings.json",
    )
    p_vf.add_argument("repo", type=Path, help="Path to the target repository")
    p_vf.add_argument("--exploit-prep", type=Path, default=None, dest="exploit_prep")
    p_vf.add_argument("--exploit-validation", type=Path, default=None, dest="exploit_validation")
    p_vf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_vf.set_defaults(func=_cmd_validated_findings)

    # ── 6.7 exploit-chains ───────────────────────────────────────────────
    p_xc = sub.add_parser(
        "exploit-chains",
        aliases=["xc"],
        help="Phase 6.7: construct multi-step exploit chains. Writes exploit-chains.json",
    )
    p_xc.add_argument("repo", type=Path, help="Path to the target repository")
    p_xc.add_argument(
        "--validated-findings", type=Path, default=None, dest="validated_findings",
    )
    p_xc.add_argument("--exploit-prep", type=Path, default=None, dest="exploit_prep")
    p_xc.add_argument(
        "--framework", choices=["foundry", "hardhat"], default="foundry",
        help="PoC scaffold framework (default: foundry)",
    )
    p_xc.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_xc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_xc.add_argument(
        "--skip-tools", action="store_true", dest="skip_tools",
        help="Do not run slither or forge: no write-set refinement, and every "
             "transition is recorded as not attempted",
    )
    p_xc.set_defaults(func=_cmd_exploit_chains)

    # ── 6.7 optimal-exploit-chains (clingo ASP, #2011) ───────────────────
    p_oxc = sub.add_parser(
        "optimal-exploit-chains",
        aliases=["oxc"],
        help="Phase 6.7: impact-optimal exploit-chain composition via clingo ASP. "
             "Writes optimal-exploit-chains.json",
    )
    p_oxc.add_argument("repo", type=Path, help="Path to the target repository")
    p_oxc.add_argument(
        "--validated-findings", type=Path, default=None, dest="validated_findings")
    p_oxc.add_argument("--exploit-prep", type=Path, default=None, dest="exploit_prep")
    p_oxc.add_argument(
        "--max-steps", type=int, default=6, dest="max_steps",
        help="Maximum chain length to search (default: 6)")
    p_oxc.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_oxc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_oxc.add_argument(
        "--skip-tools", action="store_true", dest="skip_tools",
        help="Do not run slither or forge: no write-set refinement, and every "
             "transition is recorded as not attempted",
    )
    p_oxc.set_defaults(func=_cmd_optimal_exploit_chains)



    # ── 3.2.7 monotonicity (the transition domain, #3367 / #3101) ────────
    p_mono = sub.add_parser(
        "monotonicity",
        aliases=["mono"],
        help="Phase 3.2.7: per-variable monotonicity over the transition "
             "relation; Houdini candidates, p4 leads, p10 monitor seeds. "
             "Writes monotonicity.json",
    )
    p_mono.add_argument("repo", type=Path, help="Path to the target repository")
    p_mono.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_mono.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mono.set_defaults(func=_cmd_monotonicity)
    # ── 5B.9 concolic-seeds (past the coverage wall, #3367 / #2112) ──────
    p_cs = sub.add_parser(
        "concolic-seeds",
        aliases=["concolic"],
        help="Phase 5B.9: solve for inputs crossing the branches the fuzzer "
             "never reached. Writes concolic-seeds.json",
    )
    p_cs.add_argument("repo", type=Path, help="Path to the target repository")
    p_cs.add_argument(
        "--coverage", type=Path, default=None,
        help="Path to coverage.json (default: <output>/p8_reporting)")
    p_cs.add_argument(
        "--coverage-history", type=str, default=None, dest="coverage_history",
        help="Comma-separated coverage counts, oldest first, from two or more "
             "fuzz rounds. A plateau is a fact about a series and nothing "
             "records one; without this the run reports no-history rather than "
             "guessing")
    p_cs.add_argument(
        "--skip-tools", action="store_true",
        help="Skip halmos and report out-of-fragment branches unsolved")
    p_cs.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_cs.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cs.set_defaults(func=_cmd_concolic_seeds)
    # ── 6.9 exploit-frontier (the trade-off surface, #3367 / #2095) ──────
    p_ef = sub.add_parser(
        "exploit-frontier",
        aliases=["frontier"],
        help="Phase 6.9: Pareto frontier over the exploit set (profit up, "
             "capital down, detectability down). Writes exploit-frontier.json",
    )
    p_ef.add_argument("repo", type=Path, help="Path to the target repository")
    p_ef.add_argument(
        "--chains", type=Path, default=None,
        help="Path to exploit-chains.json (default: <output>/p6_exploit_development)")
    p_ef.add_argument(
        "--ledger", type=Path, default=None,
        help="Path to profitability-ledger.json (default: same directory)")
    p_ef.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_ef.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ef.set_defaults(func=_cmd_exploit_frontier)

    # ── 6.3 profitability-ledger ─────────────────────────────────────────
    p_pl = sub.add_parser(
        "profitability-ledger",
        aliases=["pl"],
        help="Phase 6.3: attack-cost vs attack-profit ledger. Writes profitability-ledger.json",
    )
    p_pl.add_argument("repo", type=Path, help="Path to the target repository")
    p_pl.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_pl.add_argument("--fingerprint", type=Path, default=None)
    p_pl.add_argument(
        "--economics", type=Path, default=None,
        help="JSON file supplying an {\"economics\": {...}} params block "
             "(defaults to p0 scope.json)",
    )
    p_pl.add_argument(
        "--validated-findings", type=Path, default=None,
        dest="validated_findings",
        help="Path to validated-findings.json, which the per-candidate "
             "estimator prices one row from per finding "
             "(default: <output>/p6_exploit_development)",
    )
    p_pl.add_argument(
        "--safety-factor", type=float, default=1.0, dest="safety_factor",
        help="Flag priced rows where attackProfit >= attackCost * factor "
             "(default 1.0). An unpriced row is never flagged",
    )
    p_pl.add_argument(
        "--rpc", type=str, default=None,
        help="RPC URL for optional on-chain custody reads via cast",
    )
    p_pl.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast) and force offline parametric estimates",
    )
    p_pl.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_pl.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pl.set_defaults(func=_cmd_profitability_ledger)

    # ── 6.3 economic-optimum (Logos knapsack, #2012) ────────────────────
    p_eo = sub.add_parser(
        "economic-optimum",
        aliases=["eo"],
        help="Phase 6.3: optimal attack portfolio under a capital budget via "
             "Logos. Writes economic-optimum.json",
    )
    p_eo.add_argument("repo", type=Path, help="Path to the target repository")
    p_eo.add_argument(
        "--ledger", type=Path, default=None,
        help="Path to profitability-ledger.json (default: <output>/p6_exploit_development)")
    p_eo.add_argument(
        "--capital-usd", type=float, default=1_000_000.0, dest="capital_usd",
        help="Attacker capital budget in USD (default 1,000,000); flash-loanable "
             "attacks are exempt")
    p_eo.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_eo.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_eo.set_defaults(func=_cmd_economic_optimum)

    # ── p1 ext erc-compliance / p3.2 ext known-exploits ───────────────────
    # Both were MCP-only, the same dual-surface gap as #2208; surfaced by the
    # global CLI<->MCP parity guard added with it.
    p_ercc = sub.add_parser(
        "erc-compliance-diff",
        # `erc-compliance` is the spelling openwiki/pipeline/phases.md and
        # the MCP tool use; without it `audit-core erc-compliance ./target`
        # died with "invalid choice". (#2725)
        aliases=["ercc", "erc-compliance"],
        help="Phase 1 ext: ERC compliance matrix (4626 rounding, 2612 replay, "
             "4337 validation, 1155 batch). Writes erc-compliance.json",
    )
    p_ercc.add_argument("repo", type=Path, help="Path to the target repository")
    p_ercc.add_argument("--scope", type=Path, default=None)
    p_ercc.add_argument("--fingerprint", type=Path, default=None)
    p_ercc.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_ercc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ercc.set_defaults(func=_cmd_erc_compliance)

    p_kem = sub.add_parser(
        "known-exploits",
        aliases=["kem"],
        help="Phase 3.2 ext: match artifacts against known historical DeFi "
             "exploits (Euler, Curve, Nomad, Wormhole, …). Writes known-exploit-matches.json",
    )
    p_kem.add_argument("repo", type=Path, help="Path to the target repository")
    p_kem.add_argument("--triage", type=Path, default=None)
    p_kem.add_argument(
        "--attack-surface", type=Path, default=None, dest="attack_surface",
    )
    p_kem.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_kem.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_kem.set_defaults(func=_cmd_known_exploits)

    # ── 6D economic-modeling ──────────────────────────────────────────────
    # The only p6 orchestrator that had no CLI subcommand, so a CLI-only
    # consumer (CI, scripted, non-MCP) could not reach Phase 6D at all even
    # though its renderer and model ship in the repo. (#2208)
    p_em = sub.add_parser(
        "economic-modeling",
        aliases=["em"],
        help="Phase 6D: economic modeling: profitability, liquidation cascades, "
             "governance cost, MEV, token emission. Writes economic-modeling.json",
    )
    p_em.add_argument("repo", type=Path, help="Path to the target repository")
    p_em.add_argument(
        "--exploit-prep", type=Path, default=None, dest="exploit_prep",
        help="exploit-prep.json (defaults to the p6 output)",
    )
    p_em.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_em.add_argument(
        "--attacker-capital", type=str, default=None, dest="attacker_capital",
        help="What the attacker is assumed to hold, as raw units or Solidity "
             "literals: '10 ether, 0x<token>=5000e6'. A PoC that deals itself more "
             "is rejected. Kept across re-runs until set again",
    )
    p_em.add_argument("--fingerprint", type=Path, default=None)
    p_em.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_em.add_argument("--scope", type=Path, default=None)
    p_em.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_em.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_em.set_defaults(func=_cmd_economic_modeling)

    p_cs = sub.add_parser(
        "chora-sweep",
        help="Search a lending market for bad debt over many blocks, and reproduce it with Foundry",
    )
    p_cs.add_argument("repo", type=Path)
    p_cs.add_argument("--market", type=Path, default=None, help="chora.market-v1 (defaults to chora-market.json in the p6 output)")
    p_cs.add_argument("--runs", type=int, default=4000)
    p_cs.add_argument("--skip-tools", action="store_true", dest="skip_tools")
    p_cs.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_cs.set_defaults(func=_cmd_chora_sweep)

    # ── 6.8 economic-paths ────────────────────────────────────────────────
    p_ep = sub.add_parser(
        "economic-paths",
        # `economic-attack-paths` mirrors the MCP tool name (`economic_attack_paths`)
        # and the artefact (`economic-attack-paths.json`). Without it the two
        # surfaces disagreed, and the CLI answered a reasonable guess with an
        # `invalid choice` dump of every subcommand — easy to misread as the
        # tool having failed rather than having been misnamed.
        aliases=["eap", "economic-attack-paths"],
        help="Phase 6.8: search profitable multi-step economic attack paths "
             "(sized). Writes economic-attack-paths.json",
    )
    p_ep.add_argument("repo", type=Path, help="Path to the target repository")
    p_ep.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ep.add_argument("--fingerprint", type=Path, default=None)
    p_ep.add_argument(
        "--validated-findings", type=Path, default=None, dest="validated_findings",
        help="validated-findings.json supplying finding classifications "
             "(defaults to the p6 output)",
    )
    p_ep.add_argument(
        "--economics", type=Path, default=None,
        help="JSON file supplying an {\"economics\": {...}} params block "
             "(pool depth, sink capacity, flash-loan fee; defaults to p0 scope.json)",
    )
    p_ep.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_ep.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ep.set_defaults(func=_cmd_economic_paths)

    # ── 6C author-field proposals (MCP prepare/apply handshake) ────────────
    p_afp = sub.add_parser(
        "author-fields-prepare",
        aliases=["afp"],
        help="Phase 6C: prepare author-field drafting tasks for an agent. "
             "Writes author-field-tasks.json (no LLM call)",
    )
    p_afp.add_argument("repo", type=Path, help="Path to the target repository")
    p_afp.add_argument(
        "--validated-findings", type=Path, default=None, dest="validated_findings",
    )
    p_afp.add_argument(
        "--test-results", type=Path, default=None, dest="test_results",
    )
    p_afp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_afp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_afp.set_defaults(func=_cmd_author_fields_prepare)

    p_afa = sub.add_parser(
        "author-fields-apply",
        aliases=["afa"],
        help="Phase 6C: apply agent-drafted author fields into "
             "validated-findings.json (fill-empty-only unless --replace)",
    )
    p_afa.add_argument("repo", type=Path, help="Path to the target repository")
    p_afa.add_argument(
        "--proposals", type=Path, required=True,
        help="JSON file of author-field proposals (list of {findingId, <fields>})",
    )
    p_afa.add_argument(
        "--validated-findings", type=Path, default=None, dest="validated_findings",
    )
    p_afa.add_argument(
        "--replace", action="store_true", dest="replace",
        help="overwrite an author field already filled (the prior value is kept "
             "in the receipt); off by default, since the authored value is the "
             "accountable version")
    p_afa.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_afa.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_afa.set_defaults(func=_cmd_author_fields_apply)

    # ── 4C finding proposals (MCP prepare/apply handshake) ─────────────────
    p_fpp = sub.add_parser(
        "finding-proposals-prepare",
        aliases=["fpp"],
        help="Phase 4C: prepare finding-proposal tasks from the review "
             "work-queue. Writes finding-proposal-tasks.json (no LLM call)",
    )
    p_fpp.add_argument("repo", type=Path, help="Path to the target repository")
    p_fpp.add_argument(
        "--review-prep", type=Path, default=None, dest="review_prep",
    )
    p_fpp.add_argument(
        "--review-workspace", type=Path, default=None, dest="review_workspace",
    )
    p_fpp.add_argument(
        "--max-tasks", type=int, default=40, dest="max_tasks",
        help="Cap the number of prepared tasks (default 40)",
    )
    p_fpp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_fpp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fpp.set_defaults(func=_cmd_finding_proposals_prepare)

    p_fpa = sub.add_parser(
        "finding-proposals-apply",
        aliases=["fpa"],
        help="Phase 4C: apply agent-proposed findings into findings.json "
             "as status=proposed (never clobbers confirmed findings)",
    )
    p_fpa.add_argument("repo", type=Path, help="Path to the target repository")
    p_fpa.add_argument(
        "--proposals", type=Path, required=True,
        help="JSON file of finding proposals (list of {title, file, line, ...})",
    )
    p_fpa.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_fpa.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_fpa.set_defaults(func=_cmd_finding_proposals_apply)

    # ── 2E invariant expressions (MCP prepare/apply handshake) ────────────
    p_iep = sub.add_parser(
        "invariant-expressions-prepare", aliases=["iep"],
        help="Phase 2E: prepare invariant-expression tasks for the invariants "
             "that carry only prose. Writes invariant-expression-tasks.json "
             "(no LLM call)",
    )
    p_iep.add_argument("repo", type=Path, help="Path to the target repository")
    p_iep.add_argument("--invariants", type=Path, default=None)
    p_iep.add_argument("--target-type", type=str, default="", dest="target_type",
                       help="Contract to resolve members from for an invariant "
                            "that records no locus. Every other task resolves "
                            "the contract its own locus names")
    p_iep.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_iep.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_iep.set_defaults(func=_cmd_invariant_expressions_prepare)

    p_iea = sub.add_parser(
        "invariant-expressions-apply", aliases=["iea"],
        help="Phase 2E: apply proposed expressions into invariants.json "
             "(records new auditor-derived ones; never clobbers an existing "
             "expression unless --replace)",
    )
    p_iea.add_argument("repo", type=Path, help="Path to the target repository")
    p_iea.add_argument("--proposals", type=Path, required=True,
                       help="JSON file of expressions (list of {invariantId, expression}); "
                            "add `statement` to record an invariant "
                            "spec-reconstruction never emitted")
    p_iea.add_argument("--invariants", type=Path, default=None)
    p_iea.add_argument(
        "--replace", action="store_true", dest="replace",
        help="overwrite an expression already present (the prior one is kept "
             "in the receipt); off by default, since the auditor's is the "
             "accountable version")
    p_iea.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_iea.add_argument(
        "--allow-incomplete-upstream", action="store_true",
        dest="allow_incomplete_upstream",
        help="downgrade the phase-precondition refusal to a warning and run against an incomplete upstream phase (the result stays marked incomplete)",
    )
    p_iea.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_iea.set_defaults(func=_cmd_invariant_expressions_apply)

    # ── 4C untested-invariant expressions (prepare/apply handshake) ────────
    # Phase 2 has this cycle and reached 70 of 72; Phase 4 had none and reached
    # 0 of 20, on the phase that states the highest-value properties. (#3705)
    p_uip = sub.add_parser(
        "untested-invariant-expressions-prepare", aliases=["uiep"],
        help="Phase 4C: prepare expression tasks for the invariants a review "
             "lane recorded as untested. Writes "
             "untested-invariant-expression-tasks.json (no LLM call)",
    )
    p_uip.add_argument("repo", type=Path, help="Path to the target repository")
    p_uip.add_argument("--untested-invariants", type=Path, default=None,
                       dest="untested_invariants")
    p_uip.add_argument("--target-type", type=str, default="", dest="target_type",
                       help="Contract to resolve members from for an invariant "
                            "that records no source. Every other task resolves "
                            "the contract its own source names")
    p_uip.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_uip.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_uip.set_defaults(func=_cmd_untested_invariant_expressions_prepare)

    p_uia = sub.add_parser(
        "untested-invariant-expressions-apply", aliases=["uiea"],
        help="Phase 4C: apply proposed expressions onto "
             "untested-invariants.json, so Phase 5 can fuzz the properties a "
             "review lane recorded instead of listing them",
    )
    p_uia.add_argument("repo", type=Path, help="Path to the target repository")
    p_uia.add_argument("--proposals", type=Path, required=True,
                       help="JSON file of expressions (list of {invariantId, "
                            "expression}); add `statement` to record an "
                            "invariant no lane wrote down")
    p_uia.add_argument(
        "--replace", action="store_true", dest="replace",
        help="overwrite an expression already present (the prior one is kept "
             "in the receipt); off by default, since the reviewer's is the "
             "accountable version")
    p_uia.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_uia.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_uia.set_defaults(func=_cmd_untested_invariant_expressions_apply)

    # ── 7C severity-decision proposals (MCP prepare/apply handshake) ───────
    p_sdp = sub.add_parser(
        "severity-decisions-prepare", aliases=["sdp"],
        help="Phase 7C: prepare severity-decision tasks (7A/7B signals). "
             "Writes severity-decision-tasks.json (no LLM call)",
    )
    p_sdp.add_argument("repo", type=Path, help="Path to the target repository")
    p_sdp.add_argument("--severity-prep", type=Path, default=None, dest="severity_prep")
    p_sdp.add_argument("--severity-calibration", type=Path, default=None,
                       dest="severity_calibration")
    p_sdp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_sdp.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_sdp.set_defaults(func=_cmd_severity_decisions_prepare)

    p_sda = sub.add_parser(
        "severity-decisions-apply", aliases=["sda"],
        help="Phase 7C: apply proposed finalSeverity/justification into "
             "triaged-findings.json (never clobbers an auditor grade)",
    )
    p_sda.add_argument("repo", type=Path, help="Path to the target repository")
    p_sda.add_argument("--proposals", type=Path, required=True,
                       help="JSON file of severity proposals: an object keyed "
                            "by findingId, or a list of {findingId, "
                            "finalSeverity, ...}; either may be wrapped under a "
                            "\"proposals\" key. Both are accepted, and the "
                            "task artifact's instructions say the same (#3445)")
    p_sda.add_argument("--triaged-findings", type=Path, default=None,
                       dest="triaged_findings")
    p_sda.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_sda.add_argument(
        "--allow-incomplete-upstream", action="store_true",
        dest="allow_incomplete_upstream",
        help="downgrade the phase-precondition refusal to a warning and run against an incomplete upstream phase (the result stays marked incomplete)",
    )
    p_sda.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_sda.set_defaults(func=_cmd_severity_decisions_apply)

    # ── 6 self-refutation proposals (MCP prepare/apply handshake) ──────────
    p_refp = sub.add_parser(
        "refutations-prepare", aliases=["refp"],
        help="Phase 6: prepare self-refutation tasks (safe/benign conclusions to "
             "falsify). Writes refutation-tasks.json (no LLM call)",
    )
    p_refp.add_argument("repo", type=Path, help="Path to the target repository")
    p_refp.add_argument("--validated-findings", type=Path, default=None,
                        dest="validated_findings")
    p_refp.add_argument("--triaged-findings", type=Path, default=None,
                        dest="triaged_findings")
    p_refp.add_argument("--test-results", type=Path, default=None,
                        dest="test_results")
    p_refp.add_argument("--lane-convergence", type=Path, default=None,
                        dest="lane_convergence",
                        help="p4 lane-convergence.json (default: the one in "
                             "the run's p4_manual_review/)")
    p_refp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_refp.add_argument("--output-dir", type=Path, default=None,
                        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_refp.set_defaults(func=_cmd_refutations_prepare)

    p_refa = sub.add_parser(
        "refutations-apply", aliases=["refa"],
        help="Phase 6: apply refutation verdicts (which safe/benign conclusions "
             "were falsified, so they re-open) into refutations.json",
    )
    p_refa.add_argument("repo", type=Path, help="Path to the target repository")
    p_refa.add_argument("--proposals", type=Path, required=True,
                        help="JSON file of refutation verdicts (list of "
                             "{conclusionId, refuted, rationale, ...})")
    p_refa.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_refa.add_argument("--output-dir", type=Path, default=None,
                        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_refa.set_defaults(func=_cmd_refutations_apply)

    # ── 8C report-writeup proposals (MCP prepare/apply handshake) ──────────
    p_rwp = sub.add_parser(
        "report-writeups-prepare", aliases=["rwup"],
        help="Phase 8C: prepare report-writeup tasks (per-finding prose + "
             "summary). Writes report-writeup-tasks.json (no LLM call)",
    )
    p_rwp.add_argument("repo", type=Path, help="Path to the target repository")
    p_rwp.add_argument("--report-prep", type=Path, default=None, dest="report_prep")
    p_rwp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_rwp.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_rwp.set_defaults(func=_cmd_report_writeups_prepare)

    p_rwa = sub.add_parser(
        "report-writeups-apply", aliases=["rwa"],
        help="Phase 8C: apply drafted report prose into report.json "
             "(fill-blank-only; run report-write first)",
    )
    p_rwa.add_argument("repo", type=Path, help="Path to the target repository")
    p_rwa.add_argument("--proposals", type=Path, required=True,
                       help="JSON file of report writeups (list keyed by finding id / 'summary')")
    p_rwa.add_argument("--report", type=Path, default=None)
    p_rwa.add_argument(
        "--json", dest="json_out", action="store_true",
        help="Print the whole merged artifact instead of an applied/skipped "
             "summary (#3540)")
    p_rwa.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_rwa.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_rwa.set_defaults(func=_cmd_report_writeups_apply)

    # ── 9 root-cause fix-verdict proposals (MCP prepare/apply handshake) ───
    p_rvp = sub.add_parser(
        "rootcause-verdicts-prepare", aliases=["rvp"],
        help="Phase 9: prepare fix-review tasks (diff + rootCause + PoC "
             "result). Writes rootcause-verdict-tasks.json (no LLM call)",
    )
    p_rvp.add_argument("repo", type=Path, help="Path to the target repository")
    p_rvp.add_argument("--remediation", type=Path, default=None)
    p_rvp.add_argument("--triaged-findings", type=Path, default=None,
                       dest="triaged_findings")
    p_rvp.add_argument("--skip-tools", action="store_true",
                       help="Skip git (offline) and omit fix diffs")
    p_rvp.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_rvp.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_rvp.set_defaults(func=_cmd_rootcause_verdicts_prepare)

    p_rva = sub.add_parser(
        "rootcause-verdicts-apply", aliases=["rcva"],
        help="Phase 9: apply fix-review verdicts into the durable "
             "rootcause-verdicts.json overlay (never clobbers a verdict)",
    )
    p_rva.add_argument("repo", type=Path, help="Path to the target repository")
    p_rva.add_argument("--proposals", type=Path, required=True,
                       help="JSON file of fix verdicts (list of {findingId, rootCauseVerdict, ...})")
    p_rva.add_argument("--markdown", dest="markdown_local", action="store_true")
    p_rva.add_argument("--output-dir", type=Path, default=None,
                       help=f"Audit output directory (default: <repo>{_SIBLING_HELP})")
    p_rva.set_defaults(func=_cmd_rootcause_verdicts_apply)

    # ── pack-bridge (findings bridge) ────────────────────────────────
    p_pb = sub.add_parser(
        "pack-bridge",
        aliases=["pb"],
        help="Bridge a pack's findings.json into validated-findings.json for p7",
    )
    p_pb.add_argument("pack", help="Pack name (e.g. solana) whose findings.json to bridge")
    p_pb.add_argument(
        "--program", type=Path, required=True,
        help="Path to the analysed program/repository directory",
    )
    p_pb.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{DEFAULT_OUTPUT_DIR})",
    )
    p_pb.set_defaults(func=_cmd_pack_bridge)

    p_pv = sub.add_parser(
        "pack-verify",
        help="Run one pack finding's PoC through <pack>-dynamic / <pack>-prove and "
             "record the execution receipt that admits it to validated-findings.json",
    )
    p_pv.add_argument("pack", help="Pack name (e.g. solana)")
    p_pv.add_argument("--program", type=Path, required=True, help="Target program root")
    p_pv.add_argument("--finding", required=True, help="Bridged finding id")
    p_pv.add_argument("--poc", type=Path, required=True, help="PoC source file, inside the program tree")
    p_pv.add_argument("--test", required=True, help="Exact name of the PoC test")
    p_pv.add_argument("--runner", choices=("dynamic", "prove"), default="dynamic")
    p_pv.add_argument("--timeout", type=int, default=900)
    p_pv.add_argument("--output-dir", type=Path, default=None)
    p_pv.set_defaults(func=_cmd_pack_verify)

    # ── 7A severity-prep ─────────────────────────────────────────────
    p_sp = sub.add_parser(
        "severity-prep",
        aliases=["sp"],
        help="Phase 7A: automated severity prep. Writes severity-prep.json",
    )
    p_sp.add_argument("repo", type=Path, help="Path to the target repository")
    p_sp.add_argument("--validated-findings", type=Path, default=None, dest="validated_findings")
    p_sp.add_argument("--test-results", type=Path, default=None, dest="test_results")
    p_sp.add_argument("--scope", type=Path, default=None)
    p_sp.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_sp.add_argument(
        "--prior-findings", type=Path, default=None, dest="prior_findings",
        help="A past engagement's triaged-findings.json / report.json, for "
             "cross-engagement known-issue matching (#1295): a finding that "
             "recurs at the same locus is flagged prior-engagement and seeds a "
             "suggested remediation.",
    )
    p_sp.add_argument(
        "--engagement", type=str, default="", dest="engagement",
        help="Label for the prior engagement (defaults to scope.engagement's "
             "client/platform), recorded as priorEngagementRef.",
    )
    p_sp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sp.set_defaults(func=_cmd_severity_prep)

    # ── 7B severity-calibration ──────────────────────────────────────
    p_sc = sub.add_parser(
        "severity-calibration",
        aliases=["sc"],
        help="Phase 7B: semi-automated calibration. Writes severity-calibration.json",
    )
    p_sc.add_argument("repo", type=Path, help="Path to the target repository")
    p_sc.add_argument("--severity-prep", type=Path, default=None, dest="severity_prep")
    p_sc.add_argument("--validated-findings", type=Path, default=None, dest="validated_findings")
    p_sc.add_argument("--scope", type=Path, default=None)
    p_sc.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_sc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sc.add_argument(
        "--params", type=Path, default=None,
        help="Optional params.json overriding p7 thresholds (e.g. immunefi payout bands)",
    )
    p_sc.set_defaults(func=_cmd_severity_calibration)

    # ── 7C severity-triage ───────────────────────────────────────────
    p_st = sub.add_parser(
        "severity-triage",
        aliases=["st"],
        help="Phase 7C: manual severity judgment. Writes triaged-findings.json",
    )
    p_st.add_argument("repo", type=Path, help="Path to the target repository")
    p_st.add_argument("--severity-prep", type=Path, default=None, dest="severity_prep")
    p_st.add_argument("--severity-calibration", type=Path, default=None, dest="severity_calibration")
    p_st.add_argument("--validated-findings", type=Path, default=None, dest="validated_findings")
    p_st.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_st.add_argument("--scope", type=Path, default=None)
    p_st.add_argument("--findings", type=Path, default=None, dest="findings")
    p_st.add_argument(
        "--allow-incomplete-upstream", action="store_true",
        dest="allow_incomplete_upstream",
        help="downgrade the phase-precondition refusal to a warning and run against an incomplete upstream phase (the result stays marked incomplete)",
    )
    p_st.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_st.add_argument(
        "--params", type=Path, default=None,
        help="Optional params.json overriding p7 thresholds (e.g. sherlock loss floor)",
    )
    p_st.set_defaults(func=_cmd_severity_triage)

    # ── 8A report-prep ───────────────────────────────────────────────
    p_rep = sub.add_parser(
        "report-prep",
        aliases=["rep"],
        help="Phase 8A: automated report prep. Writes report-prep.json",
    )
    p_rep.add_argument("repo", type=Path, help="Path to the target repository")
    p_rep.add_argument("--triaged-findings", type=Path, default=None, dest="triaged_findings")
    p_rep.add_argument("--scope", type=Path, default=None)
    p_rep.add_argument("--fingerprint", type=Path, default=None)
    p_rep.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_rep.add_argument("--test-results", type=Path, default=None, dest="test_results")
    p_rep.add_argument("--validated-findings", type=Path, default=None, dest="validated_findings")
    p_rep.add_argument("--findings", type=Path, default=None, dest="findings")
    p_rep.add_argument(
        "--report-date", type=str, default="", dest="report_date",
        help="Report date (YYYY-MM-DD) stamped into report-prep.json. Makes a "
             "re-run byte-stable; defaults to disclosure.json's reportDate, "
             "then today.",
    )
    p_rep.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_rep.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rep.set_defaults(func=_cmd_report_prep)

    # ── 8 coverage dashboard (#1296) ─────────────────────────────────
    p_covd = sub.add_parser(
        "coverage-dashboard",
        aliases=["covdash"],
        help="Phase 8: unified coverage dashboard (contract × tier). Writes coverage.json",
    )
    p_covd.add_argument("repo", type=Path, help="Path to the target repository")
    p_covd.add_argument("--static-analysis", type=Path, default=None, dest="static_analysis")
    p_covd.add_argument("--coverage-analysis", type=Path, default=None, dest="coverage_analysis")
    p_covd.add_argument("--review-workspace", type=Path, default=None, dest="review_workspace")
    p_covd.add_argument("--test-results", type=Path, default=None, dest="test_results")
    p_covd.add_argument("--mutation-results", type=Path, default=None, dest="mutation_results")
    p_covd.add_argument("--monitoring", type=Path, default=None)
    p_covd.add_argument("--invariants", type=Path, default=None)
    p_covd.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_covd.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a coverage.md sibling rendering the matrix",
    )
    p_covd.set_defaults(func=_cmd_coverage)

    # ── 8B report-validation ─────────────────────────────────────────
    p_rv = sub.add_parser(
        "report-validation",
        aliases=["rv"],
        help="Phase 8B: semi-automated report validation. Writes report-validation.json",
    )
    p_rv.add_argument("repo", type=Path, help="Path to the target repository")
    p_rv.add_argument("--report-prep", type=Path, default=None, dest="report_prep")
    p_rv.add_argument("--triaged-findings", type=Path, default=None, dest="triaged_findings")
    p_rv.add_argument("--scope", type=Path, default=None)
    p_rv.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_rv.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rv.set_defaults(func=_cmd_report_validation)

    # ── 8C report-write ──────────────────────────────────────────────
    p_rw = sub.add_parser(
        "report-write",
        aliases=["rw"],
        help="Phase 8C: manual report writing. Writes report.json and "
             "report.md (--html adds report.html)",
    )
    p_bugs = sub.add_parser(
        "bug-reports",
        aliases=["bugs"],
        help="Phase 8D: one Immunefi-structured submission per PoC-backed "
             "finding. Writes p8_reporting/immunefi/",
    )
    p_bugs.add_argument("repo", type=Path, help="Path to the target repository")
    p_bugs.add_argument("--report", type=Path, default=None)
    p_bugs.add_argument(
        "--source-root", default=None, dest="source_root",
        help="Project root the findings' file paths are relative to, when that "
             "is not the repo root (a nested <repo>/contracts/ layout). Without "
             "it the conventional nestings are tried in turn",
    )
    p_bugs.add_argument(
        "--include-informational", action="store_true",
        dest="include_informational",
        help="also consider informational findings",
    )
    p_bugs.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_bugs.set_defaults(func=_cmd_bug_reports)
    p_rw.add_argument("repo", type=Path, help="Path to the target repository")
    p_rw.add_argument("--report-prep", type=Path, default=None, dest="report_prep")
    p_rw.add_argument("--report-validation", type=Path, default=None, dest="report_validation")
    p_rw.add_argument("--triaged-findings", type=Path, default=None, dest="triaged_findings")
    p_rw.add_argument("--validated-findings", type=Path, default=None, dest="validated_findings")
    p_rw.add_argument("--scope", type=Path, default=None)
    p_rw.add_argument("--fingerprint", type=Path, default=None)
    p_rw.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_rw.add_argument(
        "--mitigation-cutset", type=Path, default=None, dest="mitigation_cutset",
        help="Path to mitigation-cutset.json (default: "
             "<output>/p2_threat_modeling); folded in as the cut-set section")
    p_rw.add_argument(
        "--html", action="store_true",
        help="Also write a self-contained report.html next to report.json",
    )
    p_rw.add_argument(
        "--view", choices=["full", "exec", "submission", "all"], default="full",
        help="Audience-tailored HTML view(s) to emit with --html: full technical "
             "(default), exec summary, per-platform submission, or all",
    )
    p_rw.add_argument(
        "--theme", type=Path, default=None,
        help="Path to a theme.json (clientName/auditorName/primaryColor/logo) for "
             "branded --html output",
    )
    p_rw.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rw.set_defaults(func=_cmd_report_write)

    # ── 8.6 disclosure ───────────────────────────────────────────────
    p_disc = sub.add_parser(
        "disclosure",
        aliases=["disc"],
        help="Phase 8.6: disclosure & embargo plan. Writes disclosure.json",
    )
    p_disc.add_argument("repo", type=Path, help="Path to the target repository")
    p_disc.add_argument("--triaged-findings", type=Path, default=None, dest="triaged_findings")
    p_disc.add_argument("--engagement-terms", type=Path, default=None, dest="engagement_terms")
    p_disc.add_argument(
        "--disclosure-policy", type=Path, default=None, dest="disclosure_policy",
        help="Path to a disclosure-policy.{json,toml} (default: <repo>/disclosure-policy.*)",
    )
    p_disc.add_argument(
        "--platform", type=str, default=None,
        help="Platform preset: immunefi | sherlock | code4rena | cantina",
    )
    p_disc.add_argument(
        "--report-date", type=str, default=None, dest="report_date",
        help="ISO date the report is delivered (day 0); enables absolute dates",
    )
    p_disc.add_argument(
        "--today", type=str, default=None,
        help="ISO date to evaluate the public-release gate against "
             "(default: today)",
    )
    p_disc.add_argument(
        "--vendor-ack-days", type=int, default=3, dest="vendor_ack_days",
        help="Days from delivery to vendor acknowledgement (default: 3)",
    )
    p_disc.add_argument(
        "--fix-days", type=int, default=30, dest="fix_days",
        help="Days from delivery to fix deployment (default: 30)",
    )
    p_disc.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_disc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_disc.set_defaults(func=_cmd_disclosure)

    # ── 4A review-prep ───────────────────────────────────────────────
    p_rwp = sub.add_parser(
        "review-prep",
        aliases=["rwp"],
        help="Phase 4A: automated review prep. Writes review-prep.json",
    )
    p_rwp.add_argument("repo", type=Path, help="Path to the target repository")
    p_rwp.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tool invocations",
    )
    # review-prep.json has a registered renderer, but only the pre-command global
    # `--markdown` reached it — the handler's `getattr(args, "markdown", False)`
    # had no local flag to read, so `review-prep . --markdown` was an argparse
    # error and review-prep.md was unreachable from this position. (#2425)
    p_rwp.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_rwp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rwp.set_defaults(func=_cmd_review_prep)

    # ── 4 surface-sweep (enumerate-them-all, #1968) ──────────────────
    p_ssw = sub.add_parser(
        "surface-sweep",
        aliases=["ssw"],
        help="Phase 4: enumerate every downstream consequence per "
             "attacker-controlled/privileged entrypoint. Writes surface-sweep.json",
    )
    p_ssw.add_argument("repo", type=Path, help="Path to the target repository")
    p_ssw.add_argument("--scope", type=Path, default=None)
    p_ssw.add_argument("--skip-tools", action="store_true", dest="skip_tools")
    # Restored: #2477 removed this because surface-sweep.json had no renderer, so
    # the flag silently succeeded without writing a sibling — indistinguishable
    # from "the .md was written". The view now exists. (#2484)
    p_ssw.add_argument(
        "--markdown", action="store_true", dest="markdown_local",
        help="Also write a rendered .md sibling",
    )
    p_ssw.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ssw.set_defaults(func=_cmd_surface_sweep)

    # ── 4B review-workspace ──────────────────────────────────────────
    p_rws = sub.add_parser(
        "review-workspace",
        aliases=["rws"],
        help="Phase 4B: semi-automated review. Writes review-workspace.json",
    )
    p_rws.add_argument("repo", type=Path, help="Path to the target repository")
    p_rws.add_argument("--review-prep", type=Path, default=None, dest="review_prep")
    p_rws.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_rws.add_argument("--invariants", type=Path, default=None)
    p_rws.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_rws.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_rws.add_argument("--triage", type=Path, default=None)
    p_rws.add_argument("--actors", type=Path, default=None)
    p_rws.add_argument("--provenance", type=Path, default=None)
    p_rws.add_argument("--target-profile", type=Path, default=None, dest="target_profile")
    p_rws.add_argument("--coverage-analysis", type=Path, default=None, dest="coverage_analysis")
    # The handler has always read these three override slots, but the parser
    # never defined them, so they were permanently None — dead wiring, and only
    # the MCP twin could override the fingerprint (which drives the Soroban
    # review path), the graph analysis or the cross-chain code scan. (#2476)
    p_rws.add_argument("--fingerprint", type=Path, default=None)
    p_rws.add_argument("--graph-analysis", type=Path, default=None, dest="graph_analysis")
    p_rws.add_argument("--code-scan", type=Path, default=None, dest="code_scan")
    p_rws.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tool invocations",
    )
    # review-workspace.json has a registered renderer that only the pre-command
    # global `--markdown` could reach. (#2425)
    p_rws.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_rws.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rws.set_defaults(func=_cmd_review_workspace)

    # ── 4.8 async-composition ────────────────────────────────────────
    p_ac = sub.add_parser(
        "async-composition",
        aliases=["ac"],
        help="Phase 4.8: async-composition review lane. Writes async-composition.json",
    )
    p_ac.add_argument("repo", type=Path, help="Path to the target repository")
    p_ac.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ac.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ac.add_argument(
        "--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling",
    )
    p_ac.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ac.set_defaults(func=_cmd_async_composition)

    # ── 4.6 lifecycle-review ─────────────────────────────────────────
    p_lcr = sub.add_parser(
        "lifecycle-review",
        aliases=["lcr"],
        help="Phase 4.6: lifecycle-state review lane. Writes lifecycle-review.json",
    )
    p_lcr.add_argument("repo", type=Path, help="Path to the target repository")
    p_lcr.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_lcr.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_lcr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_lcr.set_defaults(func=_cmd_lifecycle_review)

    # ── 4.15 business-logic-review ───────────────────────────────────
    p_blr = sub.add_parser(
        "business-logic-review",
        aliases=["blr"],
        help="Phase 4.15: business-logic / spec-conformance review. Writes "
             "business-logic-review.json",
    )
    p_blr.add_argument("repo", type=Path, help="Path to the target repository")
    p_blr.add_argument("--invariants", type=Path, default=None)
    p_blr.add_argument("--recon", type=Path, default=None)
    p_blr.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_blr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_blr.set_defaults(func=_cmd_business_logic_review)

    # ── 4.17 lane-briefing ───────────────────────────────────────────
    p_lb = sub.add_parser(
        "lane-briefing",
        aliases=["lbrief"],
        help="Phase 4.17: derive the per-lane review briefing (protocol model "
             "+ structural leads). Writes lane-briefing.json",
    )
    p_lb.add_argument("repo", type=Path, help="Path to the target repository")
    p_lb.add_argument("--scope", type=Path, default=None)
    p_lb.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_lb.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_lb.set_defaults(func=_cmd_lane_briefing)

    # ── 4.16 lane-convergence ────────────────────────────────────────
    p_lc = sub.add_parser(
        "lane-convergence",
        aliases=["lconv"],
        help="Phase 4.16: rank findings by independent-lane convergence. Writes "
             "lane-convergence.json",
    )
    p_lc.add_argument("repo", type=Path, help="Path to the target repository")
    p_lc.add_argument(
        "--lanes", type=int, default=0,
        help="How many review lanes were dispatched (the denominator of "
             "'5 of 7'); defaults to the number of distinct lanes seen",
    )
    p_lc.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_lc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_lc.set_defaults(func=_cmd_lane_convergence)

    # ── 4.18 merge-lane-shards ───────────────────────────────────────
    p_mls = sub.add_parser(
        "merge-lane-shards",
        aliases=["mshards"],
        help="Phase 4.18: fold every per-lane shard into the shared p4 "
             "artefacts as the single writer. Writes lane-shard-merge.json",
    )
    p_mls.add_argument("repo", type=Path, help="Path to the target repository")
    p_mls.add_argument(
        "--keep-shards", dest="keep_shards", action="store_true",
        help="Do not delete a shard after merging it (default: delete, so a "
             "second merge is a no-op rather than a double-record)",
    )
    p_mls.add_argument("--markdown", dest="markdown_local", action="store_true", help="Also write a Markdown sibling")
    p_mls.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mls.set_defaults(func=_cmd_merge_lane_shards)

    # ── 4C add-finding ───────────────────────────────────────────────
    p_af = sub.add_parser(
        "add-finding",
        aliases=["adf"],
        help="Phase 4C: record a manual review finding. Writes findings.json",
    )
    p_af.add_argument("repo", type=Path, help="Path to the target repository")
    p_af.add_argument("--title", type=str, required=True)
    p_af.add_argument("--severity", type=str, required=True)
    p_af.add_argument("--description", type=str, required=True)
    # Optional 4C fields default to None = "not supplied", so a re-touch of an
    # existing record overlays only what the user actually passed instead of
    # resetting the rest to argparse defaults. (#2351)
    p_af.add_argument("--file", type=str, default=None)
    p_af.add_argument("--line", type=int, default=None)
    p_af.add_argument("--lane", type=str, default=None)
    p_af.add_argument("--status", type=str, default=None)
    p_af.add_argument("--risk-cluster", type=str, default=None, dest="risk_cluster")
    # The int is intentional (models.Finding.attackObjective, and the
    # finding-proposals schema: "int — the attack-checklist objective"), but the
    # bare flag meant you learned that by triggering `invalid int value` on a
    # descriptive string. (#3282)
    p_af.add_argument(
        "--attack-objective", type=int, default=None, dest="attack_objective",
        metavar="N",
        help="attack-checklist objective NUMBER (an int index, not a "
             "description). See the objectives in p0 target-profile.json",
    )
    p_af.add_argument("--hypothesis", type=str, default=None)
    p_af.add_argument("--needs-poc", action="store_true", default=None, dest="needs_poc")
    p_af.add_argument("--needs-fuzz", action="store_true", default=None, dest="needs_fuzz")
    p_af.add_argument("--needs-formal", action="store_true", default=None, dest="needs_formal")
    p_af.add_argument("--finding-id", type=str, default="", dest="finding_id")
    # The four 4C collectors all have registered renderers but neither a local
    # flag nor a markdown= kwarg, so findings.md / suspicious-sites.md /
    # exploit-candidates.md / untested-invariants.md were unreachable from the
    # CLI by either spelling, while the MCP twins rendered unconditionally. (#2425)
    p_af.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_af.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_af.add_argument(
        "--lane-shard", type=str, default="", dest="lane_shard",
        help="Record into this LANE's own shard instead of the shared "
             "artefact, then fold every shard in once with "
             "`merge-lane-shards`. Use when the review lanes run in "
             "separate containers: the artefact lock is per-host, so it "
             "does not serialise them and records would be lost silently",
    )
    p_af.set_defaults(func=_cmd_add_finding)

    # ── 4C add-suspicious-site ───────────────────────────────────────
    p_ss = sub.add_parser(
        "add-suspicious-site",
        aliases=["ass"],
        help="Phase 4C: record a suspicious code site. Writes suspicious-sites.json",
    )
    p_ss.add_argument("repo", type=Path, help="Path to the target repository")
    p_ss.add_argument("--file", type=str, required=True)
    p_ss.add_argument("--function", type=str, required=True)
    p_ss.add_argument("--reason", type=str, required=True)
    p_ss.add_argument("--lane", type=str, default=None)
    p_ss.add_argument("--severity", type=str, default=None)
    p_ss.add_argument("--hypothesis", type=str, default=None)
    p_ss.add_argument("--risk-cluster", type=str, default=None, dest="risk_cluster")
    p_ss.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_ss.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ss.add_argument(
        "--lane-shard", type=str, default="", dest="lane_shard",
        help="Record into this LANE's own shard instead of the shared "
             "artefact, then fold every shard in once with "
             "`merge-lane-shards`. Use when the review lanes run in "
             "separate containers: the artefact lock is per-host, so it "
             "does not serialise them and records would be lost silently",
    )
    p_ss.set_defaults(func=_cmd_add_suspicious_site)

    # ── 4C promote-candidate ─────────────────────────────────────────
    p_pc = sub.add_parser(
        "promote-candidate",
        aliases=["prc"],
        help="Phase 4C: promote finding to exploit candidate. Writes exploit-candidates.json",
    )
    p_pc.add_argument("repo", type=Path, help="Path to the target repository")
    p_pc.add_argument("--finding-id", type=str, required=True, dest="finding_id")
    p_pc.add_argument("--title", type=str, required=True)
    p_pc.add_argument("--severity", type=str, required=True)
    p_pc.add_argument("--attack-path", type=str, required=True, dest="attack_path")
    p_pc.add_argument("--lane", type=str, default=None)
    p_pc.add_argument("--ready-for-poc", action="store_true", default=None, dest="ready_for_poc")
    p_pc.add_argument(
        "--poc-path", type=str, default=None, dest="poc_path",
        help="A PoC you wrote yourself, anywhere in the target's test tree. It "
             "wins over the generated scaffold wherever a PoC path is read, "
             "and is the only route by which a hand-authored suite reaches "
             "poc.verified",
    )
    p_pc.add_argument(
        "--trusted-admin", action="store_true", default=None, dest="trusted_admin",
        help="Declare that the finding is about what a trusted role can do, so "
             "its PoC may prank one",
    )
    p_pc.add_argument(
        "--non-exploit", type=json.loads, default=None, dest="non_exploit",
        help='JSON carve-out for a finding with no exploit to run: '
             '{"category": "informational|qa_gas|trusted_admin_design", '
             '"reason": "...", "demonstration": "..."}',
    )
    p_pc.add_argument(
        "--bug-condition", type=json.loads, default=None, dest="bug_condition",
        help='JSON that exploit-prep uses to search for a triggering input: '
             '{"contract": "Vault", "function": "withdraw", '
             '"condition": "target.debt() > target.assets()"}; optional: '
             '"deploy", "setup", "imports"',
    )
    p_pc.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_pc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_pc.add_argument(
        "--lane-shard", type=str, default="", dest="lane_shard",
        help="Record into this LANE's own shard instead of the shared "
             "artefact, then fold every shard in once with "
             "`merge-lane-shards`. Use when the review lanes run in "
             "separate containers: the artefact lock is per-host, so it "
             "does not serialise them and records would be lost silently",
    )
    p_pc.set_defaults(func=_cmd_promote_candidate)

    # ── 4C add-untested-invariant ────────────────────────────────────
    p_ui = sub.add_parser(
        "add-untested-invariant",
        aliases=["aui"],
        help="Phase 4C: record untested invariant. Writes untested-invariants.json",
    )
    p_ui.add_argument("repo", type=Path, help="Path to the target repository")
    p_ui.add_argument("--description", type=str, required=True)
    p_ui.add_argument("--category", type=str, default=None)
    p_ui.add_argument("--source", type=str, default=None)
    p_ui.add_argument("--invariant-id", type=str, default="", dest="invariant_id")
    # The one thing Phase 5 can actually compile. Optional on purpose: a
    # property needing an event-log oracle is honestly untestable, and --notes
    # is how that is recorded rather than left silent. (#3705)
    p_ui.add_argument("--expression", type=str, default=None,
                      help="Machine-checkable Solidity form, e.g. "
                           "'target.totalAssets() >= target.totalSupply()'")
    p_ui.add_argument("--expression-lang", type=str, default=None,
                      dest="expression_lang")
    p_ui.add_argument("--notes", type=str, default=None,
                      help="Why there is no expression, when there is none")
    p_ui.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_ui.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ui.add_argument(
        "--lane-shard", type=str, default="", dest="lane_shard",
        help="Record into this LANE's own shard instead of the shared "
             "artefact, then fold every shard in once with "
             "`merge-lane-shards`. Use when the review lanes run in "
             "separate containers: the artefact lock is per-host, so it "
             "does not serialise them and records would be lost silently",
    )
    p_ui.set_defaults(func=_cmd_add_untested_invariant)

    # ── 9A remediation-check ─────────────────────────────────────────

    # ── 9.6 autofix-patch (mechanical fixes as diffs, #3367 / #2098) ─────
    p_af = sub.add_parser(
        "autofix-patch",
        aliases=["autofix"],
        help="Phase 9.6: mechanical remediations as unified diffs, emitted for "
             "review and NOT applied. Writes autofix-patch.json",
    )
    p_af.add_argument("repo", type=Path, help="Path to the target repository")
    p_af.add_argument(
        "--report", type=Path, default=None,
        help="Path to report.json (default: <output>/p8_reporting). A rule "
             "fires only where a finding for that file names its class")
    p_af.add_argument(
        "--skip-tools", action="store_true",
        help="Skip comby / ast-grep and use the pure-Python applier")
    p_af.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_af.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_af.set_defaults(func=_cmd_autofix_patch)
    p_rc = sub.add_parser(
        "remediation-check",
        aliases=["rc"],
        help="Phase 9A: automated remediation verification. Writes remediation.json",
    )
    p_rc.add_argument("repo", type=Path, help="Path to the target repository")
    p_rc.add_argument(
        "--report", type=Path, default=None,
        help="Delivered report.json (doc 9.1 fix set; default: p8_reporting/report.json)",
    )
    p_rc.add_argument("--findings", type=Path, default=None)
    p_rc.add_argument("--test-results", type=Path, default=None, dest="test_results")
    p_rc.add_argument("--triage", type=Path, default=None)
    p_rc.add_argument(
        "--validated-findings", type=Path, default=None, dest="validated_findings",
    )
    p_rc.add_argument("--deployment-info", type=Path, default=None, dest="deployment_info")
    p_rc.add_argument("--fix-branch", type=str, default=None, dest="fix_branch")
    p_rc.add_argument("--base-branch", type=str, default=None, dest="base_branch")
    p_rc.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tool invocations",
    )
    # The handler passes markdown=getattr(args, "markdown", False), but the
    # flag was never declared, so `_render_remediation` — a full, registered
    # renderer — was unreachable from the CLI and the documented .md sibling
    # could never be produced. (#2235)
    p_rc.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_rc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rc.set_defaults(func=_cmd_remediation_check)

    # ── 10 monitoring-setup ──────────────────────────────────────────
    p_mon = sub.add_parser(
        "monitoring-setup",
        aliases=["monitoring", "ms"],
        help="Phase 10: derive post-deployment monitoring plan. Writes monitoring.json",
    )
    p_mon.add_argument("repo", type=Path, help="Path to the target repository")
    p_mon.add_argument("--remediation", type=Path, default=None)
    p_mon.add_argument("--report", type=Path, default=None)
    p_mon.add_argument("--scope", type=Path, default=None)
    p_mon.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mon.set_defaults(func=_cmd_monitoring_setup)

    # ── 10A monitor-derive (alias of monitoring-setup) ───────────────────
    p_md = sub.add_parser(
        "monitor-derive",
        aliases=["md-mon"],
        help="Phase 10A: derive abstract monitors. Writes monitoring.json",
    )
    p_md.add_argument("repo", type=Path, help="Path to the target repository")
    p_md.add_argument("--remediation", type=Path, default=None)
    p_md.add_argument("--report", type=Path, default=None)
    p_md.add_argument("--scope", type=Path, default=None)
    p_md.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_md.set_defaults(func=_cmd_monitoring_setup)

    # ── 10B monitor-scaffold ─────────────────────────────────────────────
    p_msc = sub.add_parser(
        "monitor-scaffold",
        aliases=["mscaf"],
        help="Phase 10B: emit runnable monitoring scaffolds. Writes scaffolds/",
    )
    p_msc.add_argument("repo", type=Path, help="Path to the target repository")
    p_msc.add_argument("--monitoring", type=Path, default=None)
    p_msc.add_argument("--invariants", type=Path, default=None)
    p_msc.add_argument("--scope", type=Path, default=None)
    p_msc.add_argument("--report", type=Path, default=None)
    p_msc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_msc.set_defaults(func=_cmd_monitor_scaffold)

    # ── 10.6 invariant-monitor (p2 invariant → runtime monitor, #3367) ───
    p_ivm = sub.add_parser(
        "invariant-monitor",
        aliases=["inv-monitor"],
        help="Phase 10.6: lower each p2 invariant to a per-block runtime "
             "monitor firing on its violation. Writes monitor-patterns.json",
    )
    p_ivm.add_argument("repo", type=Path, help="Path to the target repository")
    p_ivm.add_argument(
        "--invariants", type=Path, default=None,
        help="Path to invariants.json (default: <output>/p2_threat_modeling)")
    p_ivm.add_argument(
        "--severity", type=str, default="high",
        help="Severity stamped on the emitted monitors (default: high)")
    p_ivm.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_ivm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_ivm.set_defaults(func=_cmd_invariant_monitor)

    # ── 10.7 exploit-monitor (p6 exploit → detection pattern, #3367) ─────
    p_exm = sub.add_parser(
        "exploit-monitor",
        aliases=["exp-monitor"],
        help="Phase 10.7: lower each demonstrated p6 exploit to a correlated "
             "on-chain detection pattern. Writes monitor-patterns.json",
    )
    p_exm.add_argument("repo", type=Path, help="Path to the target repository")
    p_exm.add_argument(
        "--exploit-chains", type=Path, default=None, dest="exploit_chains",
        help="Path to exploit-chains.json (default: "
             "<output>/p6_exploit_development)")
    p_exm.add_argument(
        "--validated-findings", type=Path, default=None,
        dest="validated_findings",
        help="Path to validated-findings.json (default: "
             "<output>/p6_exploit_development)")
    p_exm.add_argument(
        "--severity", type=str, default="critical",
        help="Severity for a scenario that names none (default: critical)")
    p_exm.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_exm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_exm.set_defaults(func=_cmd_exploit_monitor)

    # ── 10.8 monitor-compile (pattern → backend config, #3367) ───────────
    p_mcp = sub.add_parser(
        "monitor-compile",
        aliases=["mcompile"],
        help="Phase 10.8: compile the monitor patterns to Forta / Defender / "
             "Tenderly configs. Writes compiled-monitors.json",
    )
    p_mcp.add_argument("repo", type=Path, help="Path to the target repository")
    p_mcp.add_argument(
        "--patterns", type=Path, default=None,
        help="Path to monitor-patterns.json (default: <output>/p10_monitoring)")
    p_mcp.add_argument(
        "--backends", type=str, default="forta,defender,tenderly",
        help="Comma-separated backends to compile for "
             "(default: forta,defender,tenderly)")
    p_mcp.add_argument(
        "--scope", type=Path, default=None,
        help="Path to scope.json; supplies the chain ids and watched addresses")
    p_mcp.add_argument(
        "--report", type=Path, default=None,
        help="Path to report.json; supplies the deployed addresses")
    p_mcp.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_mcp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mcp.set_defaults(func=_cmd_monitor_compile)

    # ── 10C monitor-finalize ─────────────────────────────────────────────

    # ── 10.9 monitor-placement (budgeted coverage, #3367 / #2092) ────────
    p_mp = sub.add_parser(
        "monitor-placement",
        aliases=["mplace"],
        help="Phase 10.9: choose the monitor set covering the most value flow "
             "within a cost budget. Writes monitor-placement.json",
    )
    p_mp.add_argument("repo", type=Path, help="Path to the target repository")
    p_mp.add_argument(
        "--value-flow", type=Path, default=None, dest="value_flow",
        help="Path to value-flow.json (default: <output>/p1_fingerprinting)")
    p_mp.add_argument(
        "--budget", type=int, default=10,
        help="Monitor budget in relative cost units, where an event watcher is "
             "1 and a per-block invariant read is 5 (default 10)")
    p_mp.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling")
    p_mp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mp.set_defaults(func=_cmd_monitor_placement)
    p_mfi = sub.add_parser(
        "monitor-finalize",
        aliases=["mfin"],
        help="Phase 10C: populate ownership, IR, bounty, thresholds. Writes monitoring.json",
    )
    p_mfi.add_argument("repo", type=Path, help="Path to the target repository")
    p_mfi.add_argument("--monitoring", type=Path, default=None)
    p_mfi.add_argument("--report", type=Path, default=None)
    p_mfi.add_argument("--owner", type=str, default=None)
    p_mfi.add_argument("--on-call", type=str, default=None, dest="on_call")
    p_mfi.add_argument("--war-room", type=str, default=None, dest="war_room")
    p_mfi.add_argument("--pause-drill-date", type=str, default=None, dest="pause_drill_date")
    p_mfi.add_argument("--runbook-base", type=str, default=None, dest="runbook_base")
    p_mfi.add_argument(
        "--escalation", type=str, default=None,
        help="Concrete escalation tree as an inline JSON array of names/handles",
    )
    p_mfi.add_argument(
        "--re-audit-workflow", type=str, default=None, dest="re_audit_workflow",
        help="Re-audit workflow as an inline JSON object",
    )
    p_mfi.add_argument(
        "--re-audit-scope", type=str, default=None, dest="re_audit_scope",
        help="Diff/scope to re-audit; setting it flips status to re-audit-triggered",
    )
    p_mfi.add_argument(
        "--last-diff-reviewed", type=str, default=None, dest="last_diff_reviewed",
        help="Commit/diff ref confirming the last reviewed change",
    )
    p_mfi.add_argument(
        "--submissions", type=Path, default=None,
        help="Bounty submissions (JSON list, or {\"submissions\": [...]}) to rank "
             "against the report's findings for duplicates; needs TYPESAFE_API_KEY",
    )
    p_mfi.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_mfi.set_defaults(func=_cmd_monitor_finalize)

    # ── 9B remediation-review ────────────────────────────────────────────
    p_rr = sub.add_parser(
        "remediation-review",
        aliases=["rr"],
        help="Phase 9B: semi-automated fix-diff review. Writes remediation-review.json",
    )
    p_rr.add_argument("repo", type=Path, help="Path to the target repository")
    p_rr.add_argument("--remediation", type=Path, default=None)
    p_rr.add_argument("--findings", type=Path, default=None)
    p_rr.add_argument("--triage", type=Path, default=None)
    p_rr.add_argument("--scope", type=Path, default=None)
    p_rr.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tool invocations",
    )
    # The handler passes markdown=getattr(args, "markdown", False), but the
    # flag was never declared, so `_render_remediation` — a full, registered
    # renderer — was unreachable from the CLI and the documented .md sibling
    # could never be produced. (#2235)
    p_rr.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_rr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rr.set_defaults(func=_cmd_remediation_review)

    # ── 9C remediation-finalize ──────────────────────────────────────────
    p_rf = sub.add_parser(
        "remediation-finalize",
        aliases=["rfin"],
        help="Phase 9C: finalise per-finding status, residual risk, sign-off. Writes remediation.json",
    )
    p_rf.add_argument("repo", type=Path, help="Path to the target repository")
    p_rf.add_argument("--remediation", type=Path, default=None)
    p_rf.add_argument("--review", type=Path, default=None)
    p_rf.add_argument("--findings", type=Path, default=None)
    p_rf.add_argument("--auditor", type=str, default=None)
    p_rf.add_argument("--date", type=str, default=None)
    p_rf.add_argument("--commit-range", type=str, default=None, dest="commit_range")
    p_rf.add_argument(
        "--status-overrides", type=Path, default=None, dest="status_overrides",
        help="Path to a JSON file of {findingId: {status, verdict, note}} "
             "auditor overrides. Defaults to "
             "<output-dir>/p9_remediation/status-overrides.json when present.",
    )
    # The handler passes markdown=getattr(args, "markdown", False), but the flag
    # was never declared, so `_render_remediation` — a full, registered renderer
    # — was unreachable from the CLI and the documented .md sibling could never
    # be produced. (#2235)
    p_rf.add_argument(
        "--markdown", dest="markdown_local", action="store_true",
        help="Also write a Markdown sibling",
    )
    p_rf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_rf.set_defaults(func=_cmd_remediation_finalize)

    # ── 0B scope-conflicts ───────────────────────────────────────────────
    p_scf = sub.add_parser(
        "scope-conflicts",
        aliases=["scc"],
        help="Phase 0B: semi-automated scope reconciliation. Writes scope-conflicts.json",
    )
    p_scf.add_argument("repo", type=Path, help="Path to the target repository")
    p_scf.add_argument("--scope", type=Path, default=None)
    p_scf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tool invocations",
    )
    p_scf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_scf.set_defaults(func=_cmd_scope_conflicts)

    # ── 0C scope-signoff ─────────────────────────────────────────────────
    p_sso = sub.add_parser(
        "scope-signoff",
        aliases=["sso"],
        help="Phase 0C: client scope sign-off record. Writes scope-signoff.json",
    )
    p_sso.add_argument("repo", type=Path, help="Path to the target repository")
    p_sso.add_argument("--scope", type=Path, default=None)
    p_sso.add_argument("--conflicts", type=Path, default=None)
    p_sso.add_argument("--client", type=str, default=None)
    p_sso.add_argument("--auditor", type=str, default=None)
    p_sso.add_argument("--date", type=str, default=None)
    p_sso.add_argument("--commit", type=str, default=None)
    # The 0C.2 manual levers — what the client actually agreed to, as inline
    # JSON. Without these the sign-off could only ever record the auto-derived
    # scope, so a negotiated carve-out never reached the record. (#2844)
    p_sso.add_argument(
        "--agreed-in-scope", type=str, default=None,
        help='JSON list of the agreed in-scope paths (e.g. \'["src/Vault.sol"]\'); '
             "defaults to the auto-derived scope",
    )
    p_sso.add_argument(
        "--assumptions", type=str, default=None,
        help="JSON list of the assumptions the sign-off rests on",
    )
    p_sso.add_argument(
        "--out-of-scope-acks", type=str, default=None,
        help="JSON list of out-of-scope acknowledgements "
             '(e.g. \'[{"item": "oracle", "reason": "third-party"}]\')',
    )
    p_sso.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>{_SIBLING_HELP})",
    )
    p_sso.set_defaults(func=_cmd_scope_signoff)

    _register_scan_subcommands(sub)

    if include_packs:
        _register_language_packs(sub)

    _stamp_canonical_names(sub)
    return parser


def _stamp_canonical_names(sub: argparse._SubParsersAction) -> None:
    """Record each subparser's canonical name so an alias can resolve. (#3649)

    ``argparse`` sets ``dest="command"`` to **the alias the operator typed**,
    and ``CLI_TO_TOOL`` is built from the ``TOOLS`` table's single canonical
    spelling per tool. So `canonical_tool("ssa")` returned ``None``,
    `_record_phase_run` returned before `record_run`, and running a phase tool
    through its own documented alias completed the tool, wrote its artefact and
    recorded **nothing**. 164 of the 174 aliases registered here were affected.

    The operator's exits were both bad: re-run under the canonical name (and
    for `standard_static_analyzers` that is the phase's most expensive tool), or
    `phase_waive` it, which writes a false N/A for a tool that ran successfully.
    Several of the aliases are not even obviously aliases — `least-privilege`,
    `missing-checks`, `economic-attack-paths` and `vm-semantic-diff` are the MCP
    tool's own name hyphenated, which is exactly what an operator translating
    from `openwiki/architecture/tool-surfaces.md` types.

    Stamped from the parser rather than from a second hand-kept table: the
    canonical name and the alias list are read from the same object, so the two
    cannot drift as subcommands are added.
    """
    seen: dict[int, str] = {}
    for name, parser in sub._name_parser_map.items():
        # `add_parser(name, aliases=[...])` builds `prog` from *name*, so the
        # canonical spelling is the last word of every alias's own prog.
        canonical = str(getattr(parser, "prog", "") or "").split()[-1:]
        seen[id(parser)] = canonical[0] if canonical else name
    for name, parser in sub._name_parser_map.items():
        parser.set_defaults(_canonical=seen.get(id(parser), name))


def _register_language_packs(sub: argparse._SubParsersAction) -> None:
    """Register the seamed non-EVM language packs' subcommands.

    Split out of :func:`build_parser` so the core-subcommand count can be
    introspected on its own (``build_parser(include_packs=False)``); no EVM
    phase handler is touched."""
    from audit_core.pack_api import installed_packs, pack_module

    for name in installed_packs():
        pack_module(name, "cli").register(sub)


def _subparser_action(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    """The single subparsers group registered in :func:`build_parser`."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    raise RuntimeError("no subparsers configured on the audit-core parser")


def main() -> None:
    parser = build_parser()
    sub = _subparser_action(parser)

    # Apply .audit-core.toml defaults across subcommands. Precedence is
    # CLI flag > config file > built-in default: argparse only falls back to a
    # default when the flag is absent, so overriding the default here lets an
    # explicit CLI value still win. The config path is pre-scanned from argv
    # because it is a parent-parser flag consumed before the subcommand.
    config_path: Path | None = None
    argv = sys.argv[1:]
    if "--config" in argv:
        idx = argv.index("--config")
        if idx + 1 < len(argv):
            config_path = Path(argv[idx + 1])
    config = load_config(Path.cwd(), config_path)
    cfg_output = _config_output_dir(config)
    if cfg_output:
        for subparser in sub.choices.values():
            for action in subparser._actions:
                if action.dest in ("output_dir", "output"):
                    action.default = Path(cfg_output)

    args = parser.parse_args()
    # Reconcile the global `--markdown` with the subcommand-local one. The
    # subparsers that redeclare the flag used to share its dest, and argparse's
    # `_SubParsersAction` parses the subcommand into a fresh namespace and
    # copies every attribute back — so the subparser's `store_true` default
    # (False) silently overwrote a True set before the subcommand. On exactly
    # those commands `audit-core --markdown fork-delta ./t` wrote no .md while
    # `audit-core --markdown surface-scan ./t` did, making the global flag's
    # help text false. Either spelling now enables it. (#2981)
    if getattr(args, "markdown_local", False):
        args.markdown = True
    # Sequencing gate before the work, ledger entry after it: a command that
    # raises or exits non-zero never records, so a failed run leaves its phase
    # open. (#3301)
    from audit_core.phase_closure import reset_decisions

    # Before the first artefact is written, so the target's own keys are known
    # to the writer that has to mask them. (AUDIT-202)
    for name in ("repo", "program", "contract", "package", "circuit"):
        target = getattr(args, name, None)
        if isinstance(target, Path) and target.is_dir():
            learn_target(target)

    gate_output = _gate_phase_order(args)
    # One command per process here, but the reset keeps the recorder honest when
    # `main()` is driven in-process (tests, `run_pipeline`). (#3697)
    reset_decisions()
    started = time.monotonic()
    try:
        args.func(args)
    except MissingPrerequisiteArtifactError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    _record_phase_run(args, gate_output, time.monotonic() - started)


if __name__ == "__main__":
    main()
