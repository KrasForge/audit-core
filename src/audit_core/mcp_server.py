"""
audit-core MCP Server

Exposes the audit pipeline as an MCP server, allowing LLM agents
to orchestrate smart contract audits via tools and read artifacts
as resources.

Tools  — one per CLI subcommand, calling the same orchestrator functions.
Resources — each JSON artifact in the output directory.

Run:  python -m audit_core.mcp_server
       or via the ``audit-core-mcp`` console script.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from collections.abc import Callable, Iterator
from dataclasses import asdict
from pathlib import Path

from mcp.server.mcpserver import Context, MCPServer

from audit_core import __version__, mcp_phases
from audit_core.mcp_worker import ToolThread, on_server_loop
from audit_core.phase_inputs import INCOMPLETE_KEY, load_phase_artifacts

logger = logging.getLogger("audit_core.mcp")

mcp = MCPServer(
    "audit-core",
    version=__version__,
    instructions=(
        "Smart-contract audit automation framework. "
        "Use tools to run pipeline phases and resources to read artifacts."
    ),
)

from audit_core.artifact_io import atomic_write_text, write_text  # noqa: E402
from audit_core.artifact_redaction import learn_target  # noqa: E402
from audit_core.output_location import (  # noqa: E402
    DEFAULT_OUTPUT_DIR,
    default_output_dir,
)
from audit_core.prerequisites import require_apply_input  # noqa: E402

# ── helpers ─────────────────────────────────────────────────────────────


class RepoNotFound(ValueError):
    """The ``repo`` argument does not name a directory.

    Unlike 20 of the 29 p1 CLI handlers, `_resolve` only called `Path.resolve()`,
    so a mistyped or hallucinated repo path created
    ``<typo>/audit-output/p1_fingerprinting/`` and returned a normal success
    payload — `ercsDetected: 0`, `dependencies: 0`, `contracts: 0`. The agent
    reads that as "the target has no ERCs and no dependencies" and carries an
    empty fingerprint into p2/p3: a silent clean security verdict on a target
    that was never read. (#2729)
    """


def _resolve(repo: str, output_dir: str | None) -> tuple[Path, Path]:
    r = Path(repo).resolve()
    if not r.is_dir():
        raise RepoNotFound(f"repo is not a directory: {r}")
    learn_target(r)
    o = (
        Path(output_dir).resolve() if output_dir
        else _default_output_root(r)
    )
    return r, o


def _default_output_root(repo: Path) -> Path:
    """Where this repo's artifacts go when the caller named no directory.

    A configured ``output-dir`` is the operator's own decision and stays
    repo-relative; only the built-in default moves outside the repo, so no
    producer that walks the target can reach audit-core's own output. (#3509)
    """
    configured = _configured_output_dir(repo)
    if configured != DEFAULT_OUTPUT_DIR:
        return (repo / configured).resolve()
    return default_output_dir(repo).resolve()


def _configured_output_dir(repo: Path) -> str:
    """The repo's `.audit-core.toml` ``output-dir``, or the built-in default.

    `cli.main()` applies the config file's `output-dir` as the argparse default
    for every subcommand; the MCP server hardcoded `audit-output`, so a project
    with `output-dir = "reports"` had its artifacts split across two trees
    depending on which surface produced them — and MCP `_upstream()` then read
    the wrong, empty one and ran silently degraded. (#2987)
    """
    from audit_core.config import load_config
    from audit_core.config import output_dir as _config_output_dir

    try:
        configured = _config_output_dir(load_config(repo, None))
    except (OSError, ValueError):
        return DEFAULT_OUTPUT_DIR
    return configured or DEFAULT_OUTPUT_DIR


def _load_json_file(path: Path) -> dict:
    """Load an upstream artefact, degrading to ``{}`` on anything unusable.

    A non-mapping payload (a hand-written bare-list scope.json, a JSON string
    from a wrapper tool) used to be handed straight to callers that do
    ``.get()`` on it, crashing the tool with an AttributeError instead of
    degrading. (#2294)
    """
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return {}
        if isinstance(data, dict):
            return data
    return {}


def _json_list_param(raw: str | list | None) -> list | None:
    """Parse a list-valued tool parameter, given as a JSON string OR a real list.

    An agent hands structured levers across the MCP boundary as JSON strings.
    Malformed JSON — or a scalar where a list is required — degrades to "not
    supplied" (the phase then keeps its default) rather than raising out of the
    tool or being iterated character-by-character. (#2844)

    A caller building structured arguments naturally passes an actual array, and
    the parameter being typed `str` meant pydantic rejected it before the tool
    ran, with a raw type dump for an error:

        Input should be a valid string [type=string_type, input_value=[...],
        input_type=list]

    Nothing about that says "JSON-encode it". Accept both. (#3282)
    """
    if raw is None or raw == "":
        return None
    if isinstance(raw, list):
        return raw
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, list) else None


def _upstream(output_dir: Path, phase_dir: str, name: str) -> dict:
    return _load_json_file(output_dir / phase_dir / name)


def _formal_invariants(output_dir: Path) -> dict:
    """The invariant set a formal tool should verify.

    Prefers p5 ``invariants-consolidated.json`` over p2 ``invariants.json``. The
    MCP counterpart of the CLI's ``_load_formal_invariants``, and the same fix:
    every formal tool read the p2 artefact, where ``expression`` is empty by
    construction because no p2 tool can write one — so halmos_check,
    certora_prep, scribble_arm and formal_verify each submitted nothing to a
    solver and reported success, while the consolidated artefact next door
    carried real expressions. (#3348)
    """
    consolidated = _upstream(
        output_dir, "p5_dynamic_analysis", "invariants-consolidated.json")
    if consolidated:
        return consolidated
    return _upstream(output_dir, "p2_threat_modeling", "invariants.json")


def _gate_phase(key: str, output_dir: Path) -> dict | None:
    """Enforce *key*'s declared phase preconditions; return an error dict or None.

    The MCP counterpart of the CLI's ``_gate_phase``. Gating only one entrypoint
    would recreate exactly the correctness-by-entrypoint drift that
    ``phase_inputs`` exists to prevent, so both resolve the same spec and produce
    the same verdict — the CLI exits, the tool returns the report as a dict the
    agent can act on. (#3301)
    """
    from audit_core.phase_inputs import GATE_REFUSE, check_preconditions

    report = check_preconditions(key, output_dir, reader=_load_json_file)
    if report.ok() or report.gate != GATE_REFUSE:
        return None
    return {
        "error": f"unmet preconditions for {key}",
        "phase": key,
        "missingUpstream": [p.path() for p in report.missing()],
        "incompleteUpstream": [p.path() for p in report.inherited()],
        "producedBy": {
            p.path(): f"audit-core {p.produced_by}"
            for p in report.unmet if p.produced_by
        },
        "hint": (
            "run the producing command(s) above, then retry; this phase turns "
            "findings into results a human acts on, so it will not run against "
            "an upstream phase that never finished"
        ),
    }


def _load_findings_with_fallback(output_dir: Path) -> dict:
    """The Phase-9 fix set: p4 findings.json, else p7 triaged-findings.json.

    The fallback is **content-based** — a findings.json that exists but holds no
    findings is not a fix set, it is an empty one, and
    ``apply_finding_proposals([])`` writes exactly that shape. Falling back only
    on *absence* (a first-existing-path rule) makes the same audit-output
    produce a different remediation verdict depending on the entrypoint, so the
    rule itself lives in ``p9_remediation.fix_set`` and both entrypoints call
    it; this wrapper only supplies the MCP server's output-dir loading. (#2437)

    It now also prefers the DELIVERED report, which is the half #3459 fixed on
    the CLI and not here: 9A keys `remediation.json.fixes[]` by report display
    id (`H-01`), so a p4-else-p7 loader hands 9C an `F-*` key space with zero
    overlap and every residual risk comes back blank — disabling the #1229
    sign-off gate on the agent-driven entrypoint. (#3682)
    """
    from audit_core.phases.p9_remediation.fix_set import phase9_fix_set

    return phase9_fix_set(
        _upstream(output_dir, "p4_manual_review", "findings.json"),
        _upstream(output_dir, "p7_severity_triage", "triaged-findings.json"),
        _upstream(output_dir, "p8_reporting", "report.json"),
    )


def _load_findings(path: Path) -> list[dict]:
    """Load a findings list from a findings/report JSON file or a directory.

    Accepts either a file whose JSON has a top-level ``findings`` list (the
    ``findings.json`` / ``report.json`` shape) or a bare list, or a directory in
    which the first of ``findings.json`` / ``report.json`` present is read.
    Returns ``[]`` on any error so a missing/garbled baseline degrades to an
    all-new delta rather than crashing (mirrors the CLI helper).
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


# ── Response verbosity (token efficiency) ───────────────────────────────────
#
# Every tool writes its artifact to disk AND (by default) returns the full JSON,
# so an agent driving many phases accumulates the whole of each artifact —
# static-analysis.json is re-returned in full by every scan. In *terse* mode a
# tool returns a compact digest + the ``audit://`` resource URI instead; the
# agent reads the full artifact via that resource only when it needs detail.
# Opt-in (default full, unchanged behaviour); toggle with ``set_verbosity`` or
# ``--terse`` / AUDIT_CORE_MCP_TERSE at startup.
_terse: bool = False


#: The repo's four names for "this is not a measurement". A nested dict that
#: carries one is summarised WITH it rather than collapsed to a key count.
#:
#: #3468 gave `CoverageAnalysis` a `degraded` string because an empty
#: `zeroCoverage` was being read as "clean", and #3469 added `reconciliation` so
#: two producers merging into one artifact could say how. Both landed on disk.
#: Neither reached the caller: `forge_coverage` and `hardhat_coverage` both
#: merge into `attack-surface.json` and hand the whole merged dict to the
#: writer, so the only key either one moves is the nested `testCoverage` — which
#: collapsed to a constant `{"keys": 8}`. The two tools returned byte-identical
#: digests on every repo in every state, including "forge measured nothing and
#: hardhat measured everything". Terse mode is the DEFAULT in this repo, so the
#: digest is what actually gets read, and the trap both issues closed was open
#: again one layer up. (#3562)
#: ``source`` joins them: it is not a degradation, but it is the one field that
#: distinguishes WHICH producer wrote the block, and dropping it is what let two
#: tools return the same bytes. (#3469, #3562)
_DEGRADATION_KEYS: tuple[str, ...] = (
    "degraded", "skippedReason", "coverageLimitation", "error", "reconciliation",
    "source", "verdict",
)

#: Booleans that carry a verdict when FALSE. `ran: false` / `executed: false`
#: mean "this was never measured", and they were one level too deep to survive
#: the digest: `differential_harness` returned `divergences: 0` from a harness
#: that never compiled, with `campaign.skippedReason` and `summary.verdict` both
#: saying exactly the right thing and neither reaching the caller. Terse returns
#: are the default here, so the digest is what gets read. (#3594, #3562)
_FALSE_IS_A_VERDICT: tuple[str, ...] = ("ran", "executed", "compiled", "ok")


def _nested_digest(value: dict) -> dict:
    """Summarise a nested dict: its key count, plus any degradation string it
    carries. Pure. (#3562)"""
    out: dict = {"keys": len(value)}
    for k in _DEGRADATION_KEYS:
        v = value.get(k)
        if isinstance(v, str) and v:
            out[k] = v if len(v) <= 200 else v[:197] + "..."
        elif v is True:
            out[k] = True
    for k in _FALSE_IS_A_VERDICT:
        if value.get(k) is False:
            out[k] = False
    return out


#: Row fields that carry an OUTCOME rather than a label. Checked in order, so a
#: row with both `verdict` and `status` is summarised by its verdict.
_OUTCOME_KEYS = ("verdict", "status", "result")


def _verdict_distribution(rows: list) -> dict[str, int]:
    """``{outcome: count}`` for a list of verdict-bearing rows, else ``{}``.

    Only when EVERY row is a dict carrying the same outcome field: a partial
    match would report a distribution over a subset and read as one over the
    whole list, which is the mistake this exists to fix. (#3605)
    """
    if not rows or not all(isinstance(r, dict) for r in rows):
        return {}
    for key in _OUTCOME_KEYS:
        if not all(isinstance(r.get(key), str) and r.get(key) for r in rows):
            continue
        counts: dict[str, int] = {}
        for r in rows:
            value = str(r[key])
            counts[value] = counts.get(value, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
    return {}


def _digest(data: object) -> object:
    """A compact summary of an artifact: scalars kept, lists → counts, nested
    dicts → key count. Adds a ``_findingsTotal`` roll-up for the
    static-analysis.json shape (findings live under ``runs[].findings``).

    A nested dict additionally keeps any non-empty degradation string, so a
    digest can never read the same for "measured everything" and "measured
    nothing". (#3562)"""
    if isinstance(data, list):
        return {"count": len(data)}
    if not isinstance(data, dict):
        return data
    out: dict = {}
    for k, v in data.items():
        if isinstance(v, list):
            out[k] = len(v)
            # A row count is not an outcome. `validatedCandidates: 131` reads as
            # "131 validated" when the content is `investigate 131, discard 0`,
            # and `pocRuns: 131` reads as 131 tests run when every row is
            # `not-implemented, testsExecuted: 0`. Both are list lengths. (#3605)
            dist = _verdict_distribution(v)
            if dist:
                out[f"{k}ByOutcome"] = dist
        elif isinstance(v, dict):
            out[k] = _nested_digest(v)
        elif isinstance(v, str):
            out[k] = v if len(v) <= 200 else v[:197] + "..."
        else:
            out[k] = v
    runs = data.get("runs")
    if isinstance(runs, list):
        out["_findingsTotal"] = sum(
            len(r.get("findings", [])) for r in runs if isinstance(r, dict)
        )
    return out


def _terse_result(data: object, *, resource: str | None = None,
                  artifact: str | None = None) -> dict:
    """Wrap *data* as ``{summary, resource, artifact}`` for terse mode."""
    env: dict = {"summary": _digest(data)}
    if resource:
        env["resource"] = resource
    if artifact:
        env["artifact"] = artifact
    return env


async def _return_persisted(path: Path, data: dict, ctx: Context | None) -> dict:
    """Render, notify and shape the return value for an artifact **already on disk**.

    Everything ``_write_and_return`` does *except* writing the JSON, so a caller
    whose phase function already persisted the artifact (atomically) does not
    have to truncate and re-write it just to get the ``.md`` sibling, the
    resource notification and the terse digest. (#2380)
    """
    from audit_core.render import render as _render_md

    md = _render_md(path.name, data)
    if md:
        write_text(path.with_suffix(".md"), md + "\n")
    # Notify subscribed clients that this artifact changed.
    if ctx is not None:
        try:
            uri = f"audit://{path.name}"
            session = ctx.session
            await on_server_loop(lambda: session.send_resource_updated(uri))
            # The same for a client on protocol 2026-07-28, where the line above is
            # dropped and a change reaches only the stream that asked for it.
            await on_server_loop(lambda: ctx.notify_resource_updated(uri))
        except Exception:
            pass  # no active subscription — safe to ignore
    # Remember where this artifact actually landed. `read_artifact` used to
    # resolve `audit://` under a resource root fixed at server start from the
    # *relative* `--output-dir` in .mcp.json, while every tool defaults its
    # output to `<repo>/audit-output` — so for any target other than the server's
    # own cwd (the normal case) the URI a terse return handed back 404'd, and
    # the documented "read the full artifact via that resource" workflow was
    # broken for every tool. (#2642, #2738)
    _ARTIFACT_PATHS[path.name] = path
    global _last_output_root
    _last_output_root = path.parent.parent
    if _terse:
        # The `artifact` hint is the *absolute* path, matching the other terse
        # call sites (export_sarif, review_diff). It used to be a rootless
        # `<phase-dir>/<name>` fragment, which an agent auditing a repo outside
        # the server's cwd cannot open and cannot reconstruct. (#2378)
        return _terse_result(
            data, resource=f"audit://{path.name}", artifact=str(path),
        )
    return data


def _own_lane_view(merged: dict, tool: str) -> dict:
    """*merged*, with another lane's "decided nothing" verdict removed. (#3597)

    Eleven p5 producers fold into one `test-results.json`, and every one of them
    used to RETURN that merged document. So a certora skip was copied forward
    and returned verbatim as `incentive_sim`'s, `fork_test`'s and
    `gas_dos_test`'s own `skippedReason` — none of which invokes Certora — and
    beside `violations: 0, provenProperties: 0` each read as a clean pass for a
    tool that decided nothing, blaming a binary it never ran.

    The FILE keeps every lane's verdict; only the RETURN is scoped. Same shape
    as #3562 at the p1 coverage pair: a per-tool result must be derived from the
    tool's own outcome, not from a shared artefact.
    """
    lanes = merged.get("undecidedLanes")
    if not isinstance(lanes, list):
        return merged
    mine = [
        x for x in lanes
        if isinstance(x, dict) and str(x.get("tool") or "") == tool
    ]
    if len(mine) == len(lanes):
        return merged
    out = dict(merged)
    out["undecidedLanes"] = mine
    out["skippedReason"] = "; ".join(
        f"{x.get('tool')}: {x.get('reason')}" for x in mine)
    others = sorted({
        str(x.get("tool") or "") for x in lanes
        if isinstance(x, dict) and str(x.get("tool") or "") != tool
    })
    if others:
        out["otherLanesUndecided"] = others
    return out


async def _write_and_return(
    path: Path, data: dict, ctx: Context | None = None, *, own_tool: str = "",
) -> dict:
    from audit_core.phase_closure import note_artifact_decision, stamp_diagnostic
    from audit_core.phases.p3_automated_triage._sa_merge import scope_beside
    from audit_core.scope_guard import stamp_scope_violations

    data = _finalise_static_analysis(path, data)
    # A diagnostic run's output must never be mistaken for engagement output.
    # Stamped at the write, which is the one place every producer passes
    # through, so skipping the phase gate is not free. (#3505)
    data = stamp_diagnostic(data)
    # No artifact may point at a path the engagement excluded. (#3521)
    data = stamp_scope_violations(data, scope_beside(path))
    # Whole or not at all: `audit://` is served while a tool writes.
    atomic_write_text(path, json.dumps(data, indent=2) + "\n")
    # The FILE keeps every lane's verdict; the RETURN is scoped to the caller's
    # own, so no tool reports a skip it never earned. (#3597)
    view = _own_lane_view(data, own_tool) if own_tool else data
    # From the OWN-LANE view, never the shared file: on `static-analysis.json`
    # the file carries every folded producer's verdict, and reading it flat
    # would attribute another detector's undecidedness to this one. (#3697)
    note_artifact_decision(path.name, view)
    return await _return_persisted(path, view, ctx)


def _finalise_static_analysis(path: Path, data: dict) -> dict:
    """Re-derive ``degradedTools`` whenever static-analysis.json is written.

    Every one of the ~70 producers that folds into this artefact carries its own
    `fold_into_static_analysis`, and only `standard_static_analyzers` ever wrote
    the summary field -- over its own runs, before the others merged theirs in.
    So the field named 1 of the 3 tools that errored, and a reader who trusted
    it treated two crashed analyzers' zeros as coverage. Derived at the write,
    which is the one place every producer passes through. (#3480)
    """
    if path.name != "static-analysis.json" or not isinstance(data, dict):
        return data
    from audit_core.phases.p3_automated_triage._sa_merge import (
        drop_out_of_scope_findings,
        recompute_degraded_tools,
        scope_beside,
    )

    # Scope first, then the summary: a tool whose findings were ALL out of scope
    # must not still look like it contributed. (#3478, #3479, #3480)
    # The engagement's scope.json is read beside the artefact so an explicit
    # `inScope` entry outranks the directory-name guess. (#3514)
    return recompute_degraded_tools(
        drop_out_of_scope_findings(dict(data), scope_beside(path)))


def _csv(value: str | None) -> list[str] | None:
    """A comma-separated MCP string argument as a list, or ``None`` when unset.

    MCP tool arguments are scalars, so a "pick a subset" flag has to arrive as
    text. ``None`` and ``""`` both mean "the callee's default", which is not the
    same as an explicitly empty selection.
    """
    if value is None:
        return None
    items = [part.strip() for part in value.split(",") if part.strip()]
    return items or None


def _stamped(key: str, output_dir: Path, data: dict) -> dict:
    """*data* plus the ``incomplete`` stamp when *key*'s required inputs are unmet.

    The MCP counterpart of the CLI's ``_stamped``. ``_gate_phase`` above covers
    ``GATE_REFUSE``; this is the ``GATE_DEGRADE`` half, which was declared and
    never wired — no producer wrote the key, so ``validate``'s backstop could
    not fire and a producer that ran on an entirely absent upstream still
    validated clean. (#3301)
    """
    from audit_core.phase_inputs import degrade_stamp

    return {**data, **degrade_stamp(key, output_dir, reader=_load_json_file)}


#: artifact filename → the path the tool that produced it wrote to, this session.
_ARTIFACT_PATHS: dict[str, Path] = {}

#: output root (``<repo>/audit-output``) the most recent tool wrote under. Used
#: to resolve `audit://` URIs for artifacts *no tool wrote this session* — the
#: ones `run_pipeline` or the CLI produced — which the per-filename cache above
#: cannot cover. (#2378)
_last_output_root: Path | None = None


# ── Utility Tools ──────────────────────────────────────────────────────


@mcp.tool()
def validate(output_dir: str) -> dict:
    """Validate audit-output artefacts for schema and cross-phase drift.

    Checks every present artefact against its canonical template shape plus a
    set of element-level / cross-phase invariants (the shapes whose violation
    has crashed phases before). Returns ``issues`` with ``errorCount`` /
    ``warningCount`` and artefact-presence counts.
    """
    from audit_core.validate import validate_audit_output

    return validate_audit_output(Path(output_dir).resolve())


@mcp.tool()
def export_sarif(output_dir: str) -> dict:
    """Export findings as SARIF 2.1.0 and return the document.

    Reads ``static-analysis.json`` (and ``triaged-findings.json`` as a
    location-less fallback) from *output_dir*, writes
    ``<output_dir>/findings.sarif``, and returns the SARIF document — ready for
    GitHub code scanning, VS Code, or CI annotations.
    """
    from audit_core.sarif import build_sarif, write_sarif

    out = Path(output_dir).resolve()
    write_sarif(out)
    doc = build_sarif(out)
    if _terse:
        return _terse_result(doc, artifact=str(out / "findings.sarif"))
    return doc


@mcp.tool()
def review_diff(
    repo: str,
    base: str,
    head: str | None = None,
    output_dir: str | None = None,
    include_dependents: bool = True,
    severity_min: str = "low",
) -> dict:
    """PR-native diff review: run the curated detectors over a diff and anchor
    the findings to changed lines.

    Scans only the ``.sol`` files changed between *base* and *head* (default:
    the working tree), optionally widened to their reverse-import closure (a
    change can break its callers). Each finding is tagged ``onChangedLine``
    (inside an added hunk — the ones a CI bot can post as inline review
    comments) and ``dependent`` (in a caller, not an edited file), filtered to
    *severity_min* and above, and redacted. Writes ``<output_dir>/
    review-diff.json`` and returns the artefact (with a projected
    ``inlineComments`` list of ``{path, line, body}`` payloads).
    """
    from audit_core.review_diff import (
        inline_comments,
        write_review,
    )
    from audit_core.review_diff import (
        review_diff as _review,
    )

    r, out = _resolve(repo, output_dir)
    review = _review(
        r, base, head,
        include_dependents=include_dependents, severity_min=severity_min)
    path = write_review(out, review)
    review["inlineComments"] = inline_comments(review)
    if _terse:
        return _terse_result(review, artifact=str(path))
    return review


@mcp.tool()
def load_config(repo: str, config_path: str | None = None) -> dict:
    """Load the ``.audit-core.toml`` project config for *repo*.

    Returns the parsed config dict (empty if there is no file), so an agent can
    honour per-project defaults (output dir, coverage thresholds, tool
    allow/deny lists). Precedence when applied is CLI flag > config > default.
    """
    from audit_core.config import load_config as _load

    return _load(Path(repo), Path(config_path) if config_path else None)


@mcp.tool()
def run_pipeline(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    keep_going: bool = False,
    from_phase: int = 0,
    to_phase: int = 3,
    only: int | None = None,
) -> dict:
    """Run the automated pipeline (phases 0→3) end to end and return a summary.

    Executes each phase's orchestrator in dependency order, threading artefacts
    through ``audit-output/`` and validating between phase groups. Phases 4–9
    are manual/semi-automated and excluded. Returns per-step ok/failed status,
    validation results, and phase coverage.

    Defaults match the ``audit-core run`` subcommand. They used to be
    ``skip_tools=True, keep_going=True``, silently suppressing scope-recon's git
    metadata, provenance-check's build verification and the whole
    Slither/Aderyn/Mythril pass — a materially thinner audit than the CLI's,
    with nothing in the docstring saying so — and never setting ``aborted`` when
    a Phase-0 step failed. *only* runs a single phase, mirroring ``--only``.
    (#2923)
    """
    from audit_core.run_pipeline import run_pipeline as _run

    r, o = _resolve(repo, output_dir)
    return _run(
        r, o, frm=from_phase, to=to_phase, only=only,
        skip_tools=skip_tools, keep_going=keep_going,
    )


# ── Phase 0 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def engagement_source(
    repo: str,
    competition_url: str = "",
    repo_url: str = "",
    platform: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.0 — Record the bounty competition link + GitHub repo → scope.json.

    The entry point of an audit. Supply the bug-bounty / contest competition
    page URL (Cantina / Code4rena / Sherlock / Immunefi / CodeHawks), the GitHub
    repository URL, or both — at least one is required. Detects the platform from
    the competition URL and merges a ``source`` block into scope.json (creating a
    minimal scope.json when none exists yet), so the provenance of *how* the
    target was found travels with the rest of the pipeline. Run this first,
    before ``scope_recon``.

    `platform` overrides host detection for a competition page whose host is
    not recognised. The slug is not cosmetic: it picks the p7 severity rubric,
    so a blank one grades every finding on the generic ladder and the
    platform's own tier set never applies. (#3441)
    """
    from audit_core.phases.p0_scoping.engagement_source import (
        run_engagement_source,
    )

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_engagement_source(
        scope, competition_url, repo_url, platform=platform, output_dir=p0)
    return await _write_and_return(p0 / "scope.json", result, ctx)


@mcp.tool()
async def scope_recon(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    since: str = "",
    until: str = "",
    with_dependents: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.1 — Auto-populate scope.json from a repository.

    *since* (with optional *until*) narrows ``inScope`` to the Solidity changed
    between those git refs and records the narrowing in ``scope.diffScope`` —
    diff-aware scoping for a re-audit or a PR-scoped engagement. *with_dependents*
    additionally pulls in each changed file's reverse-dependency closure, because
    a change can break its callers and not just the file that moved.

    Detects framework, Solidity files, dependencies, upgrade model, git metadata.
    """
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    result = run_scope_recon(r, output_dir=p0, skip_tools=skip_tools)
    # `apply_diff_scope` was referenced only from the CLI, so the whole
    # diff-aware scoping capability was unreachable from the MCP surface — the
    # documented primary interface. (#2697)
    if since:
        from audit_core.gitdiff import UnresolvableRef, apply_diff_scope

        try:
            apply_diff_scope(
                result, r, since, until or None,
                include_dependents=with_dependents,
            )
        except UnresolvableRef as exc:
            return {"error": f"since: {exc}"}
    return await _write_and_return(p0 / "scope.json", result.to_dict(), ctx)


@mcp.tool()
async def provenance_check(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.2 — Verify commit, submodules, vendored deps, build reproducibility."""
    from audit_core.phases.p0_scoping.provenance_check import run_provenance_check

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_provenance_check(r, scope, output_dir=p0, skip_tools=skip_tools)
    return await _write_and_return(p0 / "provenance.json", result.to_dict(), ctx)


@mcp.tool()
async def target_profile(
    repo: str,
    output_dir: str | None = None,
    protocol_type: str = "",
    ctx: Context | None = None,
) -> dict:
    """Phase 0.3 — Build target-profile.json from repo analysis and scope.json.

    Auto-detects protocol type, maps to priority attacker objectives,
    and pre-fills selection criteria.

    *protocol_type* overrides the auto-detection. The taxonomy is: vault,
    asset-management, yield-aggregator, yield-tokenization, lending, stablecoin,
    amm, orderbook-dex, aggregator-router, intents-solver, perpetuals,
    options-derivatives, prediction-market, staking, liquid-staking, restaking,
    bridge, governance, dao-treasury, wallet-multisig, account-abstraction,
    upgradeable, hooks-plugins, launchpad, airdrop-distribution,
    payments-streaming, escrow, token, nft, nft-marketplace, rwa, gaming,
    oracle, insurance, zk, new-deployment. Common synonyms resolve too (dex,
    perp, money-market, index-fund, lst, 4337, …). A type outside the taxonomy
    maps to no attacker objectives and says so in ``coverageLimitation``,
    rather than returning an empty list that reads as "no objectives". (#3407)
    """
    from audit_core.phases.p0_scoping.target_profile import run_target_profile

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_target_profile(
        r, scope, protocol_type=protocol_type, output_dir=p0,
    )
    return await _write_and_return(p0 / "target-profile.json", result.to_dict(), ctx)


@mcp.tool()
async def effort_estimate(
    repo: str,
    output_dir: str | None = None,
    auditors: int = 1,
    overhead: float | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.5 — nSLOC × complexity staffing model → effort-estimate.json.

    Segments in-scope code, scores each for complexity, and gates the estimate
    against the engagement window. Uses fingerprint.json nSLOC when available.

    ``overhead`` is the non-review overhead fraction (docs §5.4, default ≈0.35;
    raise toward 0.5 for heavy PoC/report/comms load).
    """
    from audit_core.phases.p0_scoping.effort_estimation import (
        _DEFAULT_OVERHEAD,
        run_effort_estimate,
    )

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fingerprint = _upstream(o, "p1_fingerprinting", "fingerprint.json") or None
    target_profile = _upstream(o, "p0_scoping", "target-profile.json") or None
    result = run_effort_estimate(
        r, scope, fingerprint, auditors=max(1, auditors),
        overhead=_DEFAULT_OVERHEAD if overhead is None else overhead,
        target_profile=target_profile, output_dir=p0,
    )
    return await _write_and_return(p0 / "effort-estimate.json", result.to_dict(), ctx)


@mcp.tool()
async def deployment_set(
    repo: str,
    output_dir: str | None = None,
    rpc: str = "",
    public_rpc: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.6 — Enumerate proxies, factories, and instances → deployment-set.json.

    Offline: parses broadcast/deploy artifacts and source proxy/factory shapes.
    On-chain probing (proxy→impl resolution) runs only when ``rpc`` is supplied.

    *public_rpc* additionally probes the keyless public endpoints for chains the
    scope does not declare — which discloses the target's addresses to those
    third-party operators, so it is off by default and the phase instead records
    that the missing-chain defence did not run. (#2776)
    """
    from audit_core.phases.p0_scoping.deployment_enumeration import (
        run_deployment_set,
    )

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    intake = _upstream(o, "p0_scoping", "intake.json") or None
    result = run_deployment_set(
        r, scope, intake, rpc=rpc, output_dir=p0, allow_public_rpc=public_rpc)
    return await _write_and_return(p0 / "deployment-set.json", result.to_dict(), ctx)


@mcp.tool()
async def sbom(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.7 — Lockfile & remapping ingestion → sbom.json.

    Resolves what the compiler actually pulls in, records pinned versions, and
    flags unpinned dependencies and known-buggy compiler pins.
    """
    from audit_core.phases.p0_scoping.sbom_ingestion import run_sbom

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    provenance = _upstream(o, "p0_scoping", "provenance.json") or None
    result = run_sbom(r, scope, provenance, output_dir=p0)
    return await _write_and_return(p0 / "sbom.json", result.to_dict(), ctx)


@mcp.tool()
async def engagement_terms(
    repo: str,
    terms_input: dict | None = None,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.8 — Rules-of-engagement capture + RoE gate → engagement-terms.json.

    Builds the structured RoE scaffold seeded from scope and computes the gate
    that blocks live/privileged access until terms are signed. *terms_input* is
    the captured RoE (the CLI's ``--input roe.json``): without it every field
    stayed at its default, so the gate always returned "fail" and intake's
    blocking "signed terms" item could never pass in a pure-MCP run, whatever
    the real engagement said. (#2853)
    """
    from audit_core.phases.p0_scoping.rules_of_engagement import (
        run_engagement_terms,
    )

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    effort = _upstream(o, "p0_scoping", "effort-estimate.json") or None
    intake = _upstream(o, "p0_scoping", "intake.json") or None
    result = run_engagement_terms(
        scope, terms_input or None, effort, intake, output_dir=p0)
    return await _write_and_return(
        p0 / "engagement-terms.json", result.to_dict(), ctx)


@mcp.tool()
async def build_targets(
    repo: str,
    scopes: list[str] | None = None,
    engagement: dict | None = None,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0M — Fold per-target scope.json files into one roll-up → targets.json.

    *scopes* lists each target's ``scope.json`` path (absolute, or relative to
    *repo*); it defaults to the single ``scope.json`` in the p0 output dir — a
    one-target engagement. *engagement* optionally overrides the engagement
    metadata, which is otherwise inherited from the first target's block.
    """
    # Registered as a CLI subcommand (`targets` / `multi-target`) but with no
    # MCP tool, so `targets.json` was unreachable from the agent-facing surface —
    # a violation of the CLI<->MCP parity invariant with nothing exempting it.
    # (#2616)
    from audit_core.phases.p0_scoping.multi_target import build_targets as _build

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    paths = [Path(s) if Path(s).is_absolute() else r / s for s in (scopes or [])]
    if not paths:
        paths = [p0 / "scope.json"]
    loaded = [d for d in (_load_json_file(p) for p in paths) if d]
    result = _build(loaded, engagement=engagement or None)
    return await _write_and_return(p0 / "targets.json", result.to_dict(), ctx)


@mcp.tool()
async def intake(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.9 — Kickoff questionnaire + documentation-readiness gate → intake.json.

    Seeds the questionnaire from scope and scores repo readiness (spec, tests,
    locked commit, signed terms) to decide whether the engagement may start.
    """
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    terms = _upstream(o, "p0_scoping", "engagement-terms.json") or None
    result = run_intake(r, scope, terms, output_dir=p0)
    return await _write_and_return(p0 / "intake.json", result.to_dict(), ctx)


@mcp.tool()
async def rule_equivalence(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.10 — Check the packaged Datalog rule units against their goldens.

    The declarative layer that p1's negative-space templates, p2's review lanes,
    p3's correlation, taint, SolQL and missing-check family all run on is one
    engine and a set of packaged ``.dl`` rulesets. If either regressed, every one
    of those producers degrades to "derived nothing", which reads exactly like a
    clean target. This is the pre-flight that tells the two apart: each rule pack
    is evaluated and diffed against the tuples it is pinned to, one firing and
    one suppressed case per rule. Each shipped ruleset is also checked for
    mistakes the engine accepts, such as a misspelled predicate. Soufflé is the optional accelerator, so when
    the binary is absent each pack records ``python-only`` plus the reason and
    the golden arm still runs. A tooling check, not a target check: it takes no
    upstream artefact. Writes p0_scoping/rule-equivalence.json. (#3367, #2078)
    """
    from audit_core.phases.p0_scoping.rule_equivalence import run_rule_equivalence

    _, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    result = run_rule_equivalence()
    # No `_stamped` wrapper: the spec is GATE_NONE because the harness has no
    # upstream artefact to run short of, so there is no degrade stamp to write.
    return await _write_and_return(
        p0 / "rule-equivalence.json", result.to_dict(), ctx)


# ── Phase 1 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def environment_setup(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    skip_tests: bool | None = None,
    skip_coverage: bool | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.1 — Detect compiler, build system, test framework, run build + tests.

    *skip_tests* and *skip_coverage* are independent, mirroring the CLI's
    ``--skip-tests`` / ``--skip-coverage``; each defaults to *skip_tools*. They
    used to be bound to that single flag, so "run the tests but skip the slow
    coverage pass" — the CLI's `--skip-coverage` — was unrepresentable: the
    agent either lost the test results or paid the multi-minute coverage
    cost. (#2990)"""
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        run_environment_setup,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    provenance = _upstream(o, "p0_scoping", "provenance.json")
    result = run_environment_setup(
        r, scope, provenance, output_dir=p1,
        skip_tests=skip_tools if skip_tests is None else skip_tests,
        skip_coverage=skip_tools if skip_coverage is None else skip_coverage,
    )
    return await _write_and_return(p1 / "environment.json", result.to_dict(), ctx)


@mcp.tool()
async def skeleton(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1 — Signature-level source skeleton: every contract/interface/module with
    its declarations and function/modifier **signatures + doc comments**, but with the
    bodies elided to ``{ /* N lines */ }``.

    Reads this — via the ``audit://skeleton.json`` resource or the rendered
    ``skeleton.md`` — **instead of** the raw contracts to grasp the whole
    codebase's interface and control surface at a fraction of the tokens; pull the
    full body of a specific function from source only when you review it. Covers
    Solidity plus the brace-based packs (Rust, Cairo, Move, Sway, Aiken, TON
    FunC + Tact)."""
    from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton

    r, o = _resolve(repo, output_dir)
    # Honour the engagement scope: `run_skeleton`'s inScope/outOfScope filtering
    # was dead code because neither entry point passed a scope, so the agent —
    # which CLAUDE.md tells to read the skeleton first and pick review targets
    # from it — was handed out-of-scope contracts to spend budget on. (#2982)
    scope = _load_json_file(o / "p0_scoping" / "scope.json") or _load_json_file(
        r / "scope.json")
    data = run_skeleton(r, scope=scope or None)
    return await _write_and_return(o / "p1_fingerprinting" / "skeleton.json", data, ctx)


@mcp.tool()
async def surface_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.1 — Protocol category, scope, ERCs, nSLOC, inheritance."""
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_surface_scan(r, scope, env, output_dir=p1, skip_tools=skip_tools)
    # Same lost-update guard as the CLI: `to_dict()` re-emits the keys other p1
    # tools merge in as populated empty defaults, so a re-run (or the documented
    # parallel fan-out) zeroed a recorded testScan / dependency set. (#2641)
    from audit_core.cli import _merge_fingerprint
    fp_path = p1 / "fingerprint.json"
    return await _write_and_return(
        fp_path, _merge_fingerprint(fp_path, result.to_dict()), ctx)


@mcp.tool()
async def control_plane_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.2 — Privileged roles, auth model, access control patterns."""
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        run_control_plane_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_control_plane_scan(
        r, scope, fp, env, output_dir=p1, skip_tools=skip_tools,
    )
    return await _write_and_return(p1 / "actors.json", result.to_dict(), ctx)


@mcp.tool()
async def value_flow_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.3 — Token surface, custody, fees, MEV exposure."""
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        run_value_flow_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_value_flow_scan(
        r, scope, fp, env, output_dir=p1, skip_tools=skip_tools,
    )
    return await _write_and_return(p1 / "value-flow.json", result.to_dict(), ctx)


@mcp.tool()
async def value_flow_completeness(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.4 — Negative-space value-flow analysis: what should move but can't.

    Code-reading and detectors find what is *present*; this finds what should be
    present but isn't — the missing-mechanism class that leaves no trace (LEND
    H-2, a `protocolReward` credited with no withdrawal). Builds a value-flow
    graph over value-holding storage across the whole in-scope source, enumerates
    each node's inflows vs outflows, and flags: a sink credited with no reachable
    drain anywhere (cross-contract), a toggle lock set but never cleared, and a
    private value mapping written but never read (mis-keyed dead write). Consumes
    expected-policies.json (#1979) to suppress deliberate sinks (burn/donation).
    A map/artifact, not a static-analysis finding (the p3 stuck_value_scan owns the
    line-level finding), so no double-report. Writes
    p1_fingerprinting/value-flow-completeness.json. (#1980)
    """
    from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
        run_value_flow_completeness,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    expected_policies = _upstream(o, "p2_threat_modeling", "expected-policies.json")
    result = run_value_flow_completeness(
        r,
        scope=scope or None,
        expected_policies=expected_policies or None,
        output_dir=p1,
        skip_tools=skip_tools,
    )
    return await _write_and_return(
        p1 / "value-flow-completeness.json", result, ctx,
    )


@mcp.tool()
async def fork_delta(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1 — Identify forks of canonical upstreams and diff the delta.

    Emits a prioritised review queue of the modified hunks, since most findings
    in a fork live in the modifications rather than the audited-to-death base.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        boost_files_from_artefacts,
        gather_provenance_docs,
        gather_sources,
        run_fork_delta,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    # The engagement date decides whether the registry's curated upstream tag
    # predates or postdates the code being audited. (#3503)
    scope = _upstream(o, "p0_scoping", "scope.json")
    artefact = run_fork_delta(
        gather_sources(r), boost_files_from_artefacts(o),
        engagement_date=_engagement_date(scope),
        docs=gather_provenance_docs(r),
        output_dir=p1,
    )
    return await _write_and_return(p1 / "fork-delta.json", artefact, ctx)


def _engagement_date(scope: dict) -> str:
    """The engagement's start date from scope.json, or ``""``. (#3503)"""
    meta = (scope or {}).get("engagement")
    if not isinstance(meta, dict):
        return ""
    for key in ("startDate", "endDate"):
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


@mcp.tool()
async def zk_provenance(
    repo: str,
    output_dir: str | None = None,
    circuit: str | None = None,
    verifier: str | None = None,
    zkey: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.9 — ZK verifier-key / ceremony provenance (taxonomy 16.6).

    Recompiles the circuit and regenerates the verifying key, then diffs it
    against the VK constants embedded in the deployed verifier contract, and
    verifies the setup ceremony. Gated on the circom/snarkjs toolchain: degrades
    to "unknown" (never "clean") when the toolchain or circuit sources are absent.
    """
    from audit_core.phases.p1_fingerprinting.zk_provenance import (
        run_zk_provenance,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    result = run_zk_provenance(
        r,
        circuit=Path(circuit) if circuit else None,
        verifier=Path(verifier) if verifier else None,
        zkey=Path(zkey) if zkey else None,
        output_dir=p1,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p1 / "zk-provenance.json", result.to_dict(), ctx)


@mcp.tool()
async def dependency_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.4 — External dependencies, lifecycle risks, coverage gaps."""
    from audit_core.models import _strip_empty_jev
    from audit_core.phases.p1_fingerprinting.dependency_scan import (
        run_dependency_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    prov = _upstream(o, "p0_scoping", "provenance.json")
    result = run_dependency_scan(
        r, scope, fp, prov, output_dir=p1, skip_tools=skip_tools,
    )
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["dependencies"] = [_strip_empty_jev(asdict(d)) for d in result]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def test_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.5 — Existing test suite analysis, coverage baseline."""
    from audit_core.models import _strip_empty_jev
    from audit_core.phases.p1_fingerprinting.test_scan import run_test_scan

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_test_scan(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["testScan"] = _strip_empty_jev(asdict(result))
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def doc_recon(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.6 — Previous audits, related exploits, spec-drift, git history."""
    from audit_core.phases.p1_fingerprinting.doc_recon import run_doc_recon

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_doc_recon(r, scope, fp, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "recon.json", result.to_dict(), ctx)


@mcp.tool()
async def metadata_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.1 — Compiler metadata fingerprinting per contract."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
        run_metadata_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_metadata_fingerprint(r, scope, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["metadataFingerprints"] = [asdict(f) for f in result]
    record_fingerprint_coverage(
        existing_fp, "metadataFingerprints", result, scope,
    )
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def selector_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.2 — Function selector collision & shadow detection."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        run_selector_fingerprint,
        scan_erc_compliance_diff,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_selector_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["selectorFingerprints"] = [asdict(f) for f in result]
    record_fingerprint_coverage(
        existing_fp, "selectorFingerprints", result, scope,
    )
    existing_fp["ercComplianceDiff"] = [
        asdict(d) for d in scan_erc_compliance_diff(r, existing_fp)
    ]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def abi_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.3 — ABI-level fingerprinting for known vulnerability patterns."""
    from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
        run_abi_fingerprint,
    )
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_abi_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["abiFingerprints"] = [asdict(f) for f in result]
    record_fingerprint_coverage(
        existing_fp, "abiFingerprints", result, scope,
    )
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def structural_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.4 — AST structural fingerprinting for code similarity."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        run_structural_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_structural_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["structuralFingerprints"] = [asdict(f) for f in result]
    record_fingerprint_coverage(
        existing_fp, "structuralFingerprints", result, scope,
    )
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def similarity_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.5 — Cross-contract similarity detection."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        run_similarity_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_similarity_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["similarityFingerprints"] = [asdict(f) for f in result]
    # *repo* so the empty-result reason can say the source-clone and
    # build-artefact buckets ran, rather than claiming the whole producer had no
    # input because no address was declared. (#3690)
    record_fingerprint_coverage(
        existing_fp, "similarityFingerprints", result, scope, r,
    )
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def fingerprinting_questions(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.4 — Attack surface questions: lifecycle, timing, encoding, invariants."""
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        run_fingerprinting_questions,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    result = run_fingerprinting_questions(r, scope, fp, actors, vf, output_dir=p1)
    return await _write_and_return(p1 / "attack-surface.json", result.to_dict(), ctx)


@mcp.tool()
async def forge_coverage(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.5.1 — Forge test coverage analysis."""
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        run_forge_coverage,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    result = run_forge_coverage(r, scope, fp, atk, actors, output_dir=p1, skip_tools=skip_tools)
    # Both coverage producers own this block, so it is RECONCILED rather than
    # assigned: a degraded result never erases a real measurement, and two real
    # ones are intersected. Same rule on the CLI path. (#3469)
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        merge_test_coverage,
    )

    existing_atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    existing_atk["testCoverage"] = merge_test_coverage(
        existing_atk.get("testCoverage"), result, "forge",
    )
    return await _write_and_return(p1 / "attack-surface.json", existing_atk, ctx)


@mcp.tool()
async def hardhat_coverage(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.5.2 — Hardhat test coverage analysis."""
    from audit_core.phases.p1_fingerprinting.hardhat_coverage import (
        run_hardhat_coverage,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    result = run_hardhat_coverage(r, scope, fp, atk, actors, output_dir=p1, skip_tools=skip_tools)
    # Both coverage producers own this block, so it is RECONCILED rather than
    # assigned: a degraded result never erases a real measurement, and two real
    # ones are intersected. Same rule on the CLI path. (#3469)
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        merge_test_coverage,
    )

    existing_atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    existing_atk["testCoverage"] = merge_test_coverage(
        existing_atk.get("testCoverage"), result, "hardhat",
    )
    return await _write_and_return(p1 / "attack-surface.json", existing_atk, ctx)


@mcp.tool()
async def source_level_arch_viz(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.1 — Call graphs, inheritance graphs, sequence diagrams."""
    from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
        run_source_level_arch_viz,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_source_level_arch_viz(r, scope, env, fp, viz, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def storage_layout_viz(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.2 — Storage layout extraction and upgrade baseline."""
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        run_storage_layout_viz,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_storage_layout_viz(r, scope, env, fp, viz, output_dir=p1, skip_tools=skip_tools)
    # Capture the audited commit's layout as the UPGRADE BASELINE. This module is
    # documented as "storage layout extraction and upgrade baseline" and never
    # wrote the second half, so `storage_layout_diff` had nothing to compare
    # against and was permanently N/A — taking the one mechanical upgrade-safety
    # check p9 can make with it. (#3312)
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        capture_layout_baseline,
    )

    capture_layout_baseline(
        r, scope, fp, output_dir=p1, skip_tools=skip_tools,
    )
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def storage_slot_map(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.2 extension — Symbolic storage-slot map (declared + assembly).

    Emits every storage access as the symbolic address it writes: a constant
    slot for a value type (packing-aware), ``keccak256(key . base)`` for a
    mapping element, ``keccak256(base) + i`` for array data, the ERC-7201 base
    for a namespaced struct, and the parsed expression for an assembly
    ``sstore`` (opaque when it does not reduce). This is the fact
    ``slot_alias_scan`` reasons over, and it is non-vacuous on a fully
    namespaced contract where the rendered layout draws nothing.
    """
    from audit_core.phases.p1_fingerprinting.storage_slot_map import (
        run_storage_slot_map,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_storage_slot_map(r, scope, viz, output_dir=p1)
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def storage_layout_diff(
    repo: str,
    base_layout_json: str,
    head_layout_json: str,
    base_commit: str = "",
    head_commit: str = "",
    base_slot_map_json: str = "",
    head_slot_map_json: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.2 extension — Diff two storage layout JSONs for upgrade safety.

    Each layout argument is the output of ``forge inspect <Contract>
    storageLayout`` (or solc ``--storage-layout``) for one revision, given
    EITHER as a path to the file holding it OR as the JSON itself. A real layout
    runs to several KB, so the path is usually what you want. (#3713)

    Optionally pass the two revisions' ``storageSlotMap`` blocks (from
    ``storage_slot_map``) as well, in either form: the declared layout cannot
    represent an assembly ``sstore`` to a computed slot, so drift there is
    invisible to this diff without them.
    """
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        diff_storage_layouts,
        load_layout_argument,
    )

    base = load_layout_argument(base_layout_json)
    head = load_layout_argument(head_layout_json)
    base_map = (
        load_layout_argument(base_slot_map_json, what="slot map")
        if base_slot_map_json else None
    )
    head_map = (
        load_layout_argument(head_slot_map_json, what="slot map")
        if head_slot_map_json else None
    )
    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    # The symbolic maps, when the caller has them: an `sstore` to a computed slot
    # is not in solc's storageLayout at all, so a drift there reads as a clean
    # upgrade on the declared diff alone. (#3352)
    result = diff_storage_layouts(
        base, head, base_commit, head_commit,
        base_slot_map=base_map if isinstance(base_map, dict) else None,
        head_slot_map=head_map if isinstance(head_map, dict) else None,
    )
    return await _write_and_return(
        p1 / "storage-layout-diff.json", result.to_dict(), ctx,
    )


@mcp.tool()
async def erc_compliance(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1 extension — ERC compliance matrix.

    Scans Solidity sources for known ERC standard compliance issues
    (ERC-4626 rounding, ERC-2612 replay, ERC-4337 validation, ERC-1155 batch).
    """
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_erc_compliance(r, scope, fp, output_dir=p1)
    return await _write_and_return(p1 / "erc-compliance.json", result.to_dict(), ctx)


@mcp.tool()
async def bytecode_arch_viz(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.3 — Bytecode-level CFGs and decompilation."""
    from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
        run_bytecode_arch_viz,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_bytecode_arch_viz(r, scope, fp, viz, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def graph_analysis(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.5 — Parse visualization graphs, extract structural facts, cross-reference."""
    from audit_core.phases.p1_fingerprinting.graph_analysis import run_graph_analysis

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    attack_surface = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    value_flow = _upstream(o, "p1_fingerprinting", "value-flow.json")
    result = run_graph_analysis(
        viz, scope, fp, actors, attack_surface, value_flow,
        repo=r, output_dir=p1,
    )
    return await _write_and_return(p1 / "graph-analysis.json", result.to_dict(), ctx)


# ── Composability Detector Tools ───────────────────────────────────────


@mcp.tool()
async def return_value_assumptions(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.6 — Detect unchecked/mishandled external-call return values.

    Flags discarded ERC-20 returns, manipulation-sensitive oracle values used
    in arithmetic, and control-flow decisions based on external state.
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_return_value_assumptions,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_return_value_assumptions(r, scope, output_dir=p1)
    return await _write_and_return(
        p1 / "composability-assumptions.json", result, ctx,
    )


@mcp.tool()
async def token_compatibility_matrix(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.6 — Per-function token weird-behaviour compatibility matrix.

    Checks each value-moving function (deposit, withdraw, swap, …) against
    7 token properties: fee-on-transfer, rebasing, ERC-777 callback,
    zero-decimals, no-return transfer, pausable, blocklist.
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_token_compatibility_matrix,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_token_compatibility_matrix(r, scope, output_dir=p1)
    return await _write_and_return(p1 / "token-compatibility.json", result, ctx)


@mcp.tool()
async def read_only_reentrancy(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.6 — Read-only reentrancy surface map.

    Identifies view/pure functions returning stale state during a callback
    window — the pattern behind Curve, Balancer, and Euler exploits.
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_read_only_reentrancy_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_read_only_reentrancy_scan(r, scope, output_dir=p1)
    return await _write_and_return(
        p1 / "read-only-reentrancy.json", result, ctx,
    )


@mcp.tool()
async def permit2_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.6 — Permit2 allowance / signature-transfer exposure.

    Flags unbounded or non-expiring Permit2 allowances (especially to
    upgradeable spenders) and SignatureTransfer sites lacking a visible
    deadline/nonce check (replay risk).
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_permit2_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_permit2_scan(r, scope, output_dir=p1)
    return await _write_and_return(
        p1 / "permit2-usage.json", result, ctx,
    )


@mcp.tool()
async def integration_packs_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.6 — Version-specific integration hazards.

    Detects the external protocols/versions the target composes with
    (Uniswap v2/v3/v4, Aave v2/v3, Balancer v2, Morpho, Compound v2) and
    flags version-specific known-dangerous integration patterns.
    """
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        run_integration_packs_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_integration_packs_scan(r, scope, output_dir=p1)
    return await _write_and_return(
        p1 / "integration-hazards.json", result, ctx,
    )


@mcp.tool()
async def composability_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.6 — Aggregate composability scan.

    Runs every composability detector in one shot (return-value assumptions,
    token-compatibility matrix, read-only reentrancy, Permit2 usage, integration
    version packs, ERC-compliance diff, reentrancy-lock-scope) and writes a
    consolidated ``composability.json`` with a rolled-up summary.
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_composability_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fingerprint = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_composability_scan(
        r, scope, output_dir=p1, fingerprint=fingerprint,
    )
    return await _write_and_return(
        p1 / "composability.json", result, ctx,
    )


# ── Phase 2 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def trust_boundaries(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.1 — Trust boundaries: external calls, privilege, oracles, assembly."""
    from audit_core.phases.p2_threat_modeling.trust_boundaries import (
        run_trust_boundaries,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_trust_boundaries(
        r, actors, fp, atk, tm, environment=env, output_dir=p2,
    )
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def design_model_check(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.13 — Design-level model checking: extract a protocol model and check it.

    The whole modelcheck track (#2081 to #2108) was built, tested and reachable
    from nothing — no MCP tool, no CLI subcommand, no phase — so an LTL property
    library, an automatic TLA+/Alloy extractor with an adversary baked into Next,
    a Quint scaffolder and the counterexample-to-PoC hand-off were dead output.
    This is its entrypoint: it builds the transition system from the p2/p1
    artifacts, writes the TLA+ and Quint specs, checks the state machines with
    Logos, and routes the results — counterexamples become p6
    PoC seeds, held invariants become p5 seeds tagged model-verified. Also emits
    the fairness-independent AG(EF exit) reachability verdict (#3363), which needs
    no binary, so a permanent-lock lead still lands on a machine with no checker
    installed. Writes p2_threat_modeling/design-model-check.json. (#3362)
    """
    from audit_core.phases.p2_threat_modeling.design_model_check import (
        run_design_model_check,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")
    pol = _upstream(o, "p2_threat_modeling", "expected-policies.json")
    sm = _upstream(o, "p2_threat_modeling", "state-machine-analysis.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_design_model_check(
        r, threat_model=tm, invariants=inv, expected_policies=pol,
        state_machine=sm, attack_surface=atk, fingerprint=fp,
        output_dir=p2, skip_tools=skip_tools,
    )
    return await _write_and_return(
        p2 / "design-model-check.json",
        _stamped("design_model_check", o, result.to_dict()), ctx)


@mcp.tool()
async def attack_scenarios(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1 — Enumerate minimal attack scenarios per attack tree via clingo.

    The attack trees in threat-model.json decompose each attacker goal into AND/OR
    sub-goals and leaf preconditions. This enumerates the minimal leaf-precondition
    combinations (cut sets) that achieve each root — the concrete attack scenarios
    — ranked by plausibility (weakest leaf's feasibility) then size, with mitigated
    leaves excluded. No-ops with a skippedReason when clingo is absent. Writes
    p2_threat_modeling/attack-scenarios.json. (#2013)
    """
    from audit_core.phases.p2_threat_modeling.attack_tree_asp import (
        run_attack_tree_enumeration,
    )

    _, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_attack_tree_enumeration(tm or None)
    return await _write_and_return(p2 / "attack-scenarios.json", result.to_dict(), ctx)


@mcp.tool()
async def mitigation_cutset(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.12 — Minimal mitigation cut-set over the enumerated attack paths.

    attack-scenarios.json says which minimal leaf-sets achieve each attacker
    goal. This answers the dual: the smallest set of guards that breaks every one
    of those paths, with each guard ranked by how many paths it severs, so a fix
    that closes four paths outranks one that closes a single leaf. Its output
    feeds p9 fix prioritisation and the p8 report. No optional solver is
    involved: the hitting-set search is pure Python, exact for a real attack
    tree's candidate set and greedy beyond that. Skips with a reason when there
    is no enumeration to reason over. Writes
    p2_threat_modeling/mitigation-cutset.json. (#3376, #2090)
    """
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
        run_mitigation_cutset,
    )

    _, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    scenarios = _upstream(o, "p2_threat_modeling", "attack-scenarios.json")
    result = run_mitigation_cutset(scenarios or None)
    return await _write_and_return(
        p2 / "mitigation-cutset.json",
        _stamped("mitigation_cutset", o, result.to_dict()), ctx)


@mcp.tool()
async def privilege_minimization(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.13 — Least-privilege minimization over the role/capability model.

    Joins p1's control-plane scan (which power each role holds, and the modifier
    or role check that ties it there) to p2's privilege matrix (what each power
    reaches) and reports the capabilities a role holds that no code-enforced path
    requires, ranked by blast radius: reaching value or an upgrade outranks
    freeze or brick. A role whose every power is merely declared is reported as
    unverified rather than wholly excessive, because that is a gap in the scan
    and not a finding. Writes p2_threat_modeling/privilege-minimization.json.
    (#3377, #2091)
    """
    from audit_core.phases.p2_threat_modeling.privilege_minimization import (
        run_privilege_minimization,
    )

    _, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_privilege_minimization(actors or None, tm or None)
    return await _write_and_return(
        p2 / "privilege-minimization.json",
        _stamped("privilege_minimization", o, result.to_dict()), ctx)


@mcp.tool()
async def review_allocation(
    repo: str,
    output_dir: str | None = None,
    budget_hours: int = 40,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.14 — Allocate a finite review budget across the review queue.

    The review plan says what Phase 4 should look at; this decides how much of
    budget_hours each locus gets, by maximising risk-weighted coverage (an exact
    0/1 knapsack). Risk comes from the queue's own priority tier plus the hazard
    signals the entry carries, and from a p3 triage lead where one already points
    at the locus. Every weight ships with the reasons that produced it. Halving
    the budget concentrates the funded set on the highest risk-density loci.
    Writes p2_threat_modeling/review-allocation.json. (#3378, #2094)
    """
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        run_review_allocation,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    triage = _upstream(o, "p3_automated_triage", "triage.json")
    expected_policies = _upstream(
        o, "p2_threat_modeling", "expected-policies.json")
    fingerprint = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_review_allocation(
        tm or None, budget_hours=budget_hours, triage=triage or None,
        expected_policies=expected_policies or None,
        fingerprint=fingerprint or None, repo=r, jev_output_dir=o)
    return await _write_and_return(
        p2 / "review-allocation.json",
        _stamped("review_allocation", o, result.to_dict()), ctx)


@mcp.tool()
async def threat_tooling(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.4 — Threat tooling: risk clusters, hypotheses, attack trees.

    """
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        run_threat_tooling,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_threat_tooling(r, scope, tm, output_dir=p2, skip_tools=skip_tools, fingerprint=fp)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def spec_reconstruction(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.3 — Spec reconstruction: invariants, flow specs from code + docs.

    """
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        run_spec_reconstruction,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    tm_result, inv_result = run_spec_reconstruction(
        r, fp, vf, actors, atk, tm, output_dir=p2, skip_tools=skip_tools,
    )
    # Write threat-model.json
    out = tm.copy()
    out.update(tm_result.to_dict())
    await _write_and_return(p2 / "threat-model.json", out, ctx)
    # Write and return invariants.json
    return await _write_and_return(p2 / "invariants.json", inv_result.to_dict(), ctx)


@mcp.tool()
async def adversary_hypotheses(
    repo: str,
    output_dir: str | None = None,
    top_k: int = 12,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.7 — Adversary-hypothesis elicitation (class 22.3 / 22.6 / 22.8).

    Decision-support / hypothesis-generation, not a verdict. Off the Phase-2.1.7
    adversary taxonomy: given the extracted actors, roles and payoffs, enumerate
    candidate deviation strategies for the collusion/cartel (22.3), sybil (22.6)
    and principal-agent (22.8) lenses, rank by plausibility x estimated profit,
    and emit the top-k as structured hypotheses that route into manual review
    (and, where quantifiable, hand off to the profitability ledger / incentive
    simulation). Auction / mechanism gaming (22.9) is owned by the equilibrium
    solver and is not covered here. Emits a deterministic taxonomy skeleton.
    Writes p2_threat_modeling/adversary-hypotheses.json.
    """
    from audit_core.phases.p2_threat_modeling.adversary_hypotheses import (
        run_adversary_hypotheses,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    result = run_adversary_hypotheses(
        r,
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json") or None,
        actors=_upstream(o, "p1_fingerprinting", "actors.json") or None,
        value_flow=_upstream(o, "p1_fingerprinting", "value-flow.json") or None,
        threat_model=_upstream(o, "p2_threat_modeling", "threat-model.json") or None,
        top_k=top_k,
        output_dir=p2,
    )
    return await _write_and_return(p2 / "adversary-hypotheses.json", result, ctx)


@mcp.tool()
async def expected_policies(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.4 — Reconstruct the intended policy from NatSpec + docs into checkable expectations.

    The hardest bug class is code that is internally consistent but wrong relative
    to *intent* — reward distributed on the wrong basis, loss allocated to the
    wrong party, fee routed to the wrong sink (LEND H-12/H-17, Karak F-002). No
    detector smell to trip on; the only handle is the intent the developers wrote
    down. This reconstructs a structured, function-keyed catalog of *expected
    policies* from NatSpec, README/docs prose, and requirement comments —
    value-affecting ones (reward basis, loss allocation, fee routing, access
    intent) first — so the p4 spec-conformance lane can locate each policy's
    implementation and diff it. Deterministic extraction; the conformance
    judgement is the review lane's. Writes p2_threat_modeling/expected-policies.json. (#1979)
    """
    from audit_core.phases.p2_threat_modeling.expected_policies import (
        run_expected_policies,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    result = run_expected_policies(
        r,
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json") or None,
        output_dir=p2,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p2 / "expected-policies.json", result, ctx)


@mcp.tool()
async def message_catalog(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2 — Typed cross-chain message catalog (srcFn → payload → dstHandler) with delivery semantics.

    Every cross-chain message as a typed edge plus the delivery semantics that
    decide which attacks are in scope — ordered vs unordered, replay/nonce
    protection, peer authentication, failability. A wrong delivery-semantics
    assumption is load-bearing: it turns a real replay/reorder bug into a miss or
    a false positive, so each edge states its semantics explicitly from the
    detected patterns. Consumes cross-chain-code-scan.json (or runs the scan).
    Writes p2_threat_modeling/message-catalog.json. (#1977)
    """
    from audit_core.phases.p2_threat_modeling.world_model import run_message_catalog

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    result = run_message_catalog(
        r,
        code_scan=_upstream(o, "p2_threat_modeling", "cross-chain-code-scan.json") or None,
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json") or None,
        graph_analysis=_upstream(o, "p1_fingerprinting", "graph-analysis.json") or None,
        output_dir=p2,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p2 / "message-catalog.json", result, ctx)


@mcp.tool()
async def cross_instance_invariants(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2 — Cross-instance invariant schemas for a multi-instance (cross-chain) target.

    The ~5 global invariant families that only exist *across* instances and so
    are invisible to a single-instance analysis: conservation (Σ across chains),
    valuation coherence (right chain's rate/token/decimals), ordering/atomicity
    (lock-before-act under reorder), round-trip mirror consistency, and message
    liveness (no stuck channel). Emitted as machine-checkable templates the p5
    two-instance harness compiles into asserts; empty for a single-instance
    target. Reads deployment-set.json + message-catalog.json + value-flow.json.
    Writes p2_threat_modeling/cross-instance-invariants.json. (#1977)
    """
    from audit_core.phases.p2_threat_modeling.world_model import (
        run_cross_instance_invariants,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    result = run_cross_instance_invariants(
        r,
        deployment_set=_upstream(o, "p0_scoping", "deployment-set.json") or None,
        message_catalog=_upstream(o, "p2_threat_modeling", "message-catalog.json") or None,
        value_flow=_upstream(o, "p1_fingerprinting", "value-flow.json") or None,
        output_dir=p2,
        skip_tools=skip_tools,
    )
    return await _write_and_return(
        p2 / "cross-instance-invariants.json", result, ctx,
    )


@mcp.tool()
async def review_planning(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.2 — Review planning: lane assignments, sub-phase ordering."""
    from audit_core.phases.p2_threat_modeling.review_planning import (
        run_review_planning,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_review_planning(
        r, fp, actors, atk, tm, scope=scope, output_dir=p2, skip_tools=skip_tools,
    )
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(
        p2 / "threat-model.json", _stamped("review_planning", o, out), ctx)


@mcp.tool()
async def checklist(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2 — Historical-findings checklist localised to the code.

    Matches the offline findings corpus against the fingerprint and greps each
    pattern's smell, producing a severity-ranked checklist of the specific sites
    to inspect so nothing well-known is missed.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p2_threat_modeling.findings_corpus import (
        build_checklist,
        jev_rank_checklist,
    )

    r, o = _resolve(repo, output_dir)
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    data = jev_rank_checklist(build_checklist(fp, gather_sources(r)), fp, r, o)
    return await _write_and_return(
        o / "p2_threat_modeling" / "checklist.json", data, ctx)


@mcp.tool()
async def boundary_analysis(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.2 — Boundary analysis: cross-boundary trust paths and risk surfaces."""
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        run_boundary_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_boundary_analysis(r, tm, actors, vf, atk, tm, output_dir=p2)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def environment_audit(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.3 — Environment audit: deployment config, compiler, and infra risks."""
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        run_environment_audit,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    environment = _upstream(o, "p1_fingerprinting", "environment.json") or None
    result = run_environment_audit(
        r, fp, atk, vf, actors, scope, tm,
        environment=environment,
        output_dir=p2, skip_tools=skip_tools,
    )
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def threat_outputs(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.4 — Threat outputs: final threat-model consolidation."""
    from audit_core.phases.p2_threat_modeling.threat_outputs import (
        run_threat_outputs,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    sm = _upstream(o, "p2_threat_modeling", "state-machine-analysis.json")
    result = run_threat_outputs(r, actors, tm, output_dir=p2, value_flow=vf, state_machine=sm)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def vm_semantic_diff(
    repo: str,
    source_chain: str,
    dest_chain: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.5 — VM semantic diff: detect boundary-condition mismatches between chains."""
    from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
        build_vm_semantic_diff_from_names,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    result = build_vm_semantic_diff_from_names(
        source_chain, dest_chain, output_dir=p2,
    )
    return await _write_and_return(p2 / "vm-semantic-diff.json", result.to_dict(), ctx)


@mcp.tool()
async def state_machine_analysis(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.11 — State machine analysis: extract state enums, transitions, guards, and detect lifecycle risks."""
    from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
        run_state_machine_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    result = run_state_machine_analysis(r, graph_analysis=ga, output_dir=p2)
    return await _write_and_return(
        p2 / "state-machine-analysis.json",
        _stamped("state_machine_analysis", o, result.to_dict()), ctx,
    )


@mcp.tool()
async def message_lifecycle_analysis(
    repo: str,
    protocol: str = "",
    source_chain: str = "",
    dest_chain: str = "",
    nonce_semantics: str = "",
    guid_semantics: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.6 — Message lifecycle analysis: replay, ordering, and duplication edge cases."""
    from audit_core.models import ChannelDescriptor, MessageLifecycleInput
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        build_message_input_from_scan,
        scan_cross_chain_code,
    )
    from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
        analyze_message_lifecycle,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"

    # Auto-scan the repo for cross-chain patterns
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    scan_report = scan_cross_chain_code(r, graph_analysis=ga)
    scanned_inp = build_message_input_from_scan(
        scan_report,
        protocol=protocol,
        source_chain=source_chain,
        dest_chain=dest_chain,
    )
    # User-provided values override auto-detected ones
    inp = MessageLifecycleInput(
        channel=ChannelDescriptor(
            protocol=protocol or scanned_inp.channel.protocol,
            sourceChain=source_chain or scanned_inp.channel.sourceChain,
            destChain=dest_chain or scanned_inp.channel.destChain,
        ),
        nonceSemantics=nonce_semantics or scanned_inp.nonceSemantics,
        guidSemantics=guid_semantics or scanned_inp.guidSemantics,
        payloadHashSemantics=scanned_inp.payloadHashSemantics,
    )
    result = analyze_message_lifecycle(inp, output_dir=p2)
    out = result.to_dict()
    out["codeScan"] = scan_report.to_dict()
    return await _write_and_return(p2 / "message-lifecycle.json", out, ctx)


@mcp.tool()
async def config_interaction_analysis(
    repo: str,
    protocol: str = "",
    source_chain: str = "",
    dest_chain: str = "",
    eras: str | list[str] = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.7 — Config interaction analysis: config surfaces, precedence, era transitions, in-flight safety."""
    from audit_core.models import ConfigInteractionInput
    from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
        analyze_config_interactions,
    )
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        build_config_input_from_scan,
        scan_cross_chain_code,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    # A list passes through untouched. Splitting on "," mangled every era label
    # that contains one ("v2, post-migration" became two eras), and an era name
    # is free text the caller chooses. (#3313)
    if isinstance(eras, list):
        era_list = [str(e).strip() for e in eras if str(e).strip()]
    else:
        era_list = [e.strip() for e in eras.split(",") if e.strip()] if eras else []

    # Auto-scan the repo for config surfaces
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    scan_report = scan_cross_chain_code(r, graph_analysis=ga)
    scanned_inp = build_config_input_from_scan(
        scan_report,
        protocol=protocol,
        source_chain=source_chain,
        dest_chain=dest_chain,
        eras=era_list or None,
    )
    # Merge: user-provided surfaces + auto-detected
    inp = ConfigInteractionInput(
        surfaces=scanned_inp.surfaces,
        protocol=protocol or scanned_inp.protocol,
        sourceChain=source_chain or scanned_inp.sourceChain,
        destChain=dest_chain or scanned_inp.destChain,
        eras=era_list or scanned_inp.eras,
    )
    result = analyze_config_interactions(inp, output_dir=p2)
    out = result.to_dict()
    out["codeScan"] = scan_report.to_dict()
    return await _write_and_return(p2 / "config-interactions.json", out, ctx)


@mcp.tool()
async def oapp_integration_misuse_analysis(
    repo: str,
    protocol: str = "",
    compose_hook: bool = False,
    message_inspector: bool = False,
    ordered_nonce: bool = False,
    trusted_peer: bool = False,
    delegate_config: bool = False,
    refund_handling: bool = False,
    decimal_conversion: bool = False,
    retry_mechanism: bool = False,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.8 — OApp integration misuse: hostile OApp scenarios, assumption checks, harness ideas."""
    from audit_core.models import OAppIntegrationInput
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        build_oapp_input_from_scan,
        scan_cross_chain_code,
    )
    from audit_core.phases.p2_threat_modeling.oapp_integration_misuse_analysis import (
        analyze_oapp_integration_misuse,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"

    # Auto-scan the repo for OApp feature flags
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    scan_report = scan_cross_chain_code(r, graph_analysis=ga)
    scanned_inp = build_oapp_input_from_scan(scan_report, protocol=protocol)
    # User-provided flags override (True wins over auto-detected False)
    inp = OAppIntegrationInput(
        protocol=protocol or scanned_inp.protocol,
        hasComposeHook=compose_hook or scanned_inp.hasComposeHook,
        hasMessageInspector=message_inspector or scanned_inp.hasMessageInspector,
        hasOrderedNonce=ordered_nonce or scanned_inp.hasOrderedNonce,
        hasTrustedPeerMapping=trusted_peer or scanned_inp.hasTrustedPeerMapping,
        hasDelegateConfig=delegate_config or scanned_inp.hasDelegateConfig,
        hasRefundHandling=refund_handling or scanned_inp.hasRefundHandling,
        hasDecimalConversion=decimal_conversion or scanned_inp.hasDecimalConversion,
        hasRetryMechanism=retry_mechanism or scanned_inp.hasRetryMechanism,
    )
    result = analyze_oapp_integration_misuse(inp, output_dir=p2)
    out = result.to_dict()
    out["codeScan"] = scan_report.to_dict()
    return await _write_and_return(p2 / "oapp-integration-misuse.json", out, ctx)


@mcp.tool()
async def cross_chain_code_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.x — Cross-chain code scan: patterns, config surfaces, OApp features, and bug candidates."""
    from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
        scan_cross_chain_code,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    report = scan_cross_chain_code(r, graph_analysis=ga)
    return await _write_and_return(p2 / "cross-chain-code-scan.json", report.to_dict(), ctx)


@mcp.tool()
async def assumption_liveness_analysis(
    repo: str,
    protocol: str = "",
    manual_assumptions: str = "",
    environment_assumptions: str = "",
    config_dependencies: str = "",
    external_actor_assumptions: str = "",
    timing_assumptions: str = "",
    fee_assumptions: str = "",
    prior_artifacts: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.9 — Assumption liveness: weird-condition scenarios, operational failures, recovery friction."""
    from audit_core.models import AssumptionLivenessInput
    from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
        analyze_assumption_liveness,
    )

    def _split(val: str) -> list[str]:
        if not val:
            return []
        return [s.strip() for s in val.split(";") if s.strip()]

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    # Default to this phase's own artefacts. The importer already reads
    # `environmentAssumptions` and `trustBoundaries[].assumptions`, which is
    # exactly what threat-model.json carries — but nothing supplied the path, so
    # on a normal /audit sequence the tool reported "no assumptions in the
    # ledger; nothing was analysed" against a threat model holding 24 of them.
    # An explicit `prior_artifacts` still wins. (#3279)
    artefacts = _split(prior_artifacts) or [
        str(p) for p in (p2 / "threat-model.json", p2 / "expected-policies.json")
        if p.is_file()
    ]
    inp = AssumptionLivenessInput(
        protocol=protocol,
        manualAssumptions=_split(manual_assumptions),
        environmentAssumptions=_split(environment_assumptions),
        configDependencies=_split(config_dependencies),
        externalActorAssumptions=_split(external_actor_assumptions),
        timingAssumptions=_split(timing_assumptions),
        feeAssumptions=_split(fee_assumptions),
        priorPhaseArtifacts=artefacts,
    )
    result = analyze_assumption_liveness(inp, output_dir=p2, repo=r)
    return await _write_and_return(p2 / "assumption-liveness.json", result.to_dict(), ctx)


@mcp.tool()
async def scenario_harness_generator(
    repo: str,
    protocol: str = "",
    framework: str = "",
    prior_artifacts: str = "",
    focus_categories: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.10 — Scenario harness generator: create test harnesses from prior threat-modeling artifacts."""
    from audit_core.models import ScenarioHarnessInput
    from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
        generate_scenario_harnesses,
    )

    def _split(val: str) -> list[str]:
        if not val:
            return []
        return [s.strip() for s in val.split(";") if s.strip()]

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    cats = [c.strip() for c in focus_categories.split(",") if c.strip()] if focus_categories else []
    # Default to every p2 artefact this phase has already written. The generators
    # key off state machines, config interactions, message lifecycles and the
    # rest — all of which live in sibling artefacts — but nothing supplied the
    # paths, so on a normal /audit sequence the tool returned 0 scenarios from a
    # populated threat model. An explicit `prior_artifacts` still wins. (#3279)
    artefacts = _split(prior_artifacts) or sorted(
        str(p) for p in p2.glob("*.json")
        if p.name != "scenario-harnesses.json"
    )
    inp = ScenarioHarnessInput(
        protocol=protocol,
        framework=framework,
        priorArtifacts=artefacts,
        focusCategories=cats,
    )
    result = generate_scenario_harnesses(inp, output_dir=p2)
    return await _write_and_return(p2 / "scenario-harnesses.json", result.to_dict(), ctx)


# ── Phase 3 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def standard_static_analyzers(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1 — Static analysis: standard analyzers + custom patterns + bytecode + visualization.

    """
    from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
        run_bytecode_evm_analysis,
    )
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        run_custom_pattern_matching,
    )
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        run_standard_static_analyzers,
    )
    from audit_core.phases.p3_automated_triage.viz_arch_extraction import (
        run_viz_arch_extraction,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")

    # These are the longest-running tools in the pipeline — tens of minutes on a
    # real target — and calling them synchronously inside an async handler blocks
    # the whole event loop, so the server can service NOTHING else meanwhile. On
    # one engagement this pass exceeded the client's 1800s no-progress limit and
    # was aborted; `set_phase` and `list_tool_groups` then hung ~20 minutes
    # before returning correct results, because they had been queued behind it
    # the entire time. Offloading keeps the loop responsive, so a long analyzer
    # no longer looks like a dead server. (#3282)
    #
    # `mcp_worker` has since moved every tool off the server's loop. What this
    # still adds is that another tool can run while these two do.
    # 3.1.1 — Standard analyzers (Slither, Aderyn, Wake, …)
    result = await asyncio.to_thread(
        run_standard_static_analyzers,
        r, scope, fp, atk, tm, environment=env,
        output_dir=p3, skip_tools=skip_tools,
    )

    # 3.1.2 — Custom pattern matching (Semgrep categories, CodeQL, custom Slither)
    cpm = await asyncio.to_thread(
        run_custom_pattern_matching,
        r, fp, atk, tm, output_dir=p3, skip_tools=skip_tools,
    )
    result.runs.extend(cpm.runs)
    result.customRuleSets.extend(cpm.customRuleSets)
    if cpm.notes:
        result.notes = f"{result.notes}; {cpm.notes}".strip("; ") if result.notes else cpm.notes

    # 3.1.3 — Bytecode / EVM analysis (Heimdall, Mythril bytecode)
    bca = run_bytecode_evm_analysis(
        r, scope, fp, atk, output_dir=p3, skip_tools=skip_tools,
    )
    result.runs.extend(bca.runs)
    if bca.notes:
        result.notes = f"{result.notes}; {bca.notes}".strip("; ") if result.notes else bca.notes

    # 3.1.4 — Visualization & architecture extraction
    existing_viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    viz = run_viz_arch_extraction(
        r, scope, existing_viz, output_dir=p3, skip_tools=skip_tools,
    )
    await _write_and_return(p3 / "visualizations.json", viz.to_dict(), ctx)

    # Merge rather than overwrite. #3290 made exactly this fix on the CLI
    # handler and stopped there, so the MCP path -- the one CLAUDE.md tells you
    # to drive an audit with -- still threw away every foreign row: run
    # `scan_all` (65 detector rows) or `smtcheck` first and this wrote them out
    # of existence, leaving an artefact that looks like a clean analyzer sweep.
    # `merge_runs` keys by tool, so this producer's own rows still replace their
    # previous versions. (#3313)
    from audit_core.phases.p3_automated_triage._sa_merge import merge_into

    existing_sa = _upstream(o, "p3_automated_triage", "static-analysis.json")
    merged = merge_into(existing_sa or None, result.to_dict())
    return await _write_and_return(p3 / "static-analysis.json", merged, ctx)


# ── individually-addressable Phase-3 sub-steps ──────────────────────────────
#
# `standard_static_analyzers` runs 3.1.1–3.1.4 as one composite and
# `triage_workflow` runs 3.2.x, which is the right default. But each sub-step is
# a CLI subcommand in its own right, and the parity guard only ever checked
# MCP → CLI, so these six were reachable from the CLI and invisible to the
# agent — no way to re-run just the bytecode pass, or just the FP
# classification, after fixing its input. (#2616)


def _merge_static_analysis(existing: dict, fresh: dict) -> dict:
    """Fold a producer's runs/notes into an existing static-analysis.json."""
    merged = dict(existing) if isinstance(existing, dict) else {}
    merged["runs"] = (merged.get("runs") or []) + (fresh.get("runs") or [])
    note = fresh.get("notes") or ""
    if note:
        prev = merged.get("notes") or ""
        merged["notes"] = f"{prev}; {note}".strip("; ") if prev else note
    return merged


@mcp.tool()
async def custom_pattern_matching(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.2 — Custom pattern matching (Semgrep categories, CodeQL, custom
    Slither detectors) folded into static-analysis.json."""
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        run_custom_pattern_matching,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = run_custom_pattern_matching(
        r,
        _upstream(o, "p1_fingerprinting", "fingerprint.json"),
        _upstream(o, "p1_fingerprinting", "attack-surface.json"),
        _upstream(o, "p2_threat_modeling", "threat-model.json"),
        output_dir=p3, skip_tools=skip_tools,
    )
    sa = p3 / "static-analysis.json"
    return await _write_and_return(
        sa, _merge_static_analysis(_load_json_file(sa), result.to_dict()), ctx)


@mcp.tool()
async def bytecode_evm_analysis(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    budget_seconds: float = 900,
    decompilers: bool | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.3 — Bytecode / EVM analysis (Heimdall, Mythril bytecode)
    folded into static-analysis.json.

    ``budget_seconds`` bounds the whole pass; tools that do not fit are recorded
    as skipped and the completed runs are kept. ``decompilers`` forces the
    expensive decompiler set on or off — by default they are held back when the
    audit has Solidity source, where they re-derive a weaker view of code that is
    already readable and cost most of this pass's wall-clock. (#3348)"""
    from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
        run_bytecode_evm_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = run_bytecode_evm_analysis(
        r,
        _upstream(o, "p0_scoping", "scope.json"),
        _upstream(o, "p1_fingerprinting", "fingerprint.json"),
        _upstream(o, "p1_fingerprinting", "attack-surface.json"),
        output_dir=p3, skip_tools=skip_tools,
        budget_seconds=budget_seconds,
        include_decompilers=decompilers,
    )
    sa = p3 / "static-analysis.json"
    return await _write_and_return(
        sa, _merge_static_analysis(_load_json_file(sa), result.to_dict()), ctx)


@mcp.tool()
async def circomspect_analysis(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    timeout: int = 600,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.74 — circomspect over the target's ZK circuits, folded into static-analysis.json.

    Trail of Bits' Circom linter: unconstrained and under-constrained signals,
    non-strict ``Num2Bits`` (field aliasing), unconstrained ``LessThan`` and
    division. With ``circom_scan`` (its toolchain-free floor) it is one of the
    two passes that read circuit CONSTRAINTS — ``precompile_crypto_scan`` and
    ``fiat_shamir_scan`` read the Solidity verifier, and ``zk_provenance``
    compiles the circuit only to diff its verifying key. Degrades to a recorded ``skipped`` run when the binary is
    absent or the target ships no ``*.circom``, never to a silent zero. (#3704)
    """
    from audit_core.phases.p3_automated_triage.circomspect_analysis import (
        run_circomspect_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = await asyncio.to_thread(
        run_circomspect_analysis,
        r,
        _upstream(o, "p0_scoping", "scope.json"),
        output_dir=p3,
        skip_tools=skip_tools,
        timeout=timeout,
    )
    sa = p3 / "static-analysis.json"
    return await _write_and_return(
        sa, _merge_static_analysis(_load_json_file(sa), result.to_dict()), ctx)


@mcp.tool()
async def mythril_analysis(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    max_targets: int = 10,
    timeout_per_target: int = 600,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.5 — Mythril symbolic execution folded into static-analysis.json.

    Split out of ``standard_static_analyzers`` because it is minutes-per-contract
    symbolic execution against seconds for every other analyzer there, so it set
    that pass's wall-clock on its own and pushed it past the 120s foreground
    limit — delaying the cheap, high-signal analyzers triage keys off. Run it
    deliberately, and expect it to take a while: it is offloaded to a thread so
    the server stays responsive meanwhile (#3282), and it self-caps at
    *max_targets* files, recording the ones it did not reach as UNKNOWN rather
    than clean. (#3334)
    """
    from audit_core.phases.p3_automated_triage.mythril_analysis import (
        run_mythril_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = await asyncio.to_thread(
        run_mythril_analysis,
        r,
        _upstream(o, "p0_scoping", "scope.json"),
        _upstream(o, "p1_fingerprinting", "fingerprint.json"),
        _upstream(o, "p1_fingerprinting", "attack-surface.json"),
        _upstream(o, "p2_threat_modeling", "threat-model.json"),
        output_dir=p3,
        skip_tools=skip_tools,
        max_targets=max_targets,
        timeout_per_target=timeout_per_target,
    )
    sa = p3 / "static-analysis.json"
    return await _write_and_return(
        sa, _merge_static_analysis(_load_json_file(sa), result.to_dict()), ctx)


@mcp.tool()
async def viz_arch_extraction(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.4 — Visualization & architecture extraction → visualizations.json."""
    from audit_core.phases.p3_automated_triage.viz_arch_extraction import (
        run_viz_arch_extraction,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    existing = (_upstream(o, "p1_fingerprinting", "visualizations.json")
                or _upstream(o, "p3_automated_triage", "visualizations.json"))
    result = run_viz_arch_extraction(
        r, _upstream(o, "p0_scoping", "scope.json"), existing,
        output_dir=p3, skip_tools=skip_tools,
    )
    return await _write_and_return(
        p3 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def cross_referencing(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2.2 — Cross-reference triaged findings against the threat model →
    enriched triage.json."""
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        run_cross_referencing,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = run_cross_referencing(
        _upstream(o, "p3_automated_triage", "triage.json"),
        _upstream(o, "p2_threat_modeling", "threat-model.json"),
        _upstream(o, "p1_fingerprinting", "attack-surface.json"),
        _upstream(o, "p1_fingerprinting", "fingerprint.json"),
        repo=r,
        recon=_upstream(o, "p1_fingerprinting", "recon.json"),
        invariants=_upstream(o, "p2_threat_modeling", "invariants.json"),
        output_dir=p3, skip_tools=skip_tools,
    )
    return await _write_and_return(p3 / "triage.json", result.to_dict(), ctx)


@mcp.tool()
async def fp_classification(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2.3 — False-positive classification → enriched triage.json."""
    from audit_core.phases.p3_automated_triage.fp_classification import (
        run_fp_classification,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = run_fp_classification(
        _upstream(o, "p3_automated_triage", "triage.json"),
        _upstream(o, "p1_fingerprinting", "fingerprint.json"),
        _upstream(o, "p1_fingerprinting", "actors.json"),
        threat_model=_upstream(o, "p2_threat_modeling", "threat-model.json"),
        output_dir=p3,
        repo=r,
    )
    return await _write_and_return(p3 / "triage.json", result.to_dict(), ctx)


@mcp.tool()
async def triage_output(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2.4 — Final triage output: the risk-ordered manual-review queue."""
    from audit_core.phases.p3_automated_triage.triage_output import (
        run_phase3_synthesis,
        run_triage_output,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = run_triage_output(
        _upstream(o, "p3_automated_triage", "triage.json"),
        # The declarative ruleset's verdicts drive the queue instead of sitting
        # beside it as a parallel opinion. (#3315)
        correlation=_upstream(o, "p3_automated_triage", "correlation.json"),
        output_dir=p3)
    stamp = _stamped("triage_output", o, result.to_dict())
    written = await _write_and_return(p3 / "triage.json", stamp, ctx)

    # `phase3-synthesis.json` had no producer at all: `run_phase3_synthesis`
    # was written, tested, fixed once (#2596) and called from nowhere, so p4's
    # `review_workspace` recorded "upstream artifact absent: phase3_synthesis"
    # on every run and p4C's proposal path was dead. `triage.json` is written
    # first and this is best-effort after it, so a synthesis that raises cannot
    # take down the artifact p4 actually cannot proceed without. (#3482)
    synthesis = run_phase3_synthesis(
        result.to_dict(),
        _upstream(o, "p3_automated_triage", "static-analysis.json"),
        _upstream(o, "p3_automated_triage", "known-exploit-matches.json"),
        _upstream(o, "p3_automated_triage", "coverage-analysis.json"),
        _upstream(o, "p2_threat_modeling", "threat-model.json"),
        _upstream(o, "p2_threat_modeling", "invariants.json"),
        _upstream(o, "p1_fingerprinting", "value-flow.json"),
        graph_analysis=_upstream(o, "p1_fingerprinting", "graph-analysis.json"),
        output_dir=p3, repo=r)
    # The gate stamp is carried onto the synthesis too, which is what keeps
    # this fix from being worse than the bug it closes: an unstamped synthesis
    # built on absent upstreams ships `reviewPriorityQueue: []`,
    # `review_workspace` stops degrading, and `prepare_finding_proposals` takes
    # an empty queue as authoritative rather than saying it has none.
    # `artifact_incompleteness` propagates the stamp into p4.
    if INCOMPLETE_KEY in stamp:
        synthesis[INCOMPLETE_KEY] = stamp[INCOMPLETE_KEY]
    # `run_phase3_synthesis` persisted it already; re-write so the stamp lands,
    # then run it through `_return_persisted` for the `.md` sibling and the
    # `audit://` path registration. The digest returned to the caller stays
    # `triage.json`'s -- that is this tool's declared output.
    write_text(p3 / "phase3-synthesis.json", json.dumps(synthesis, indent=2) + "\n")
    await _return_persisted(p3 / "phase3-synthesis.json", synthesis, ctx)
    return written


# ── uniform Phase-3.1 scan producers (table-driven) ─────────────────────────
#
# Every producer below shares one body: import the pass's ``scan_repo`` /
# ``fold_into_static_analysis``, fold the new findings into
# ``static-analysis.json`` and return the merged artefact. Rather than repeat
# that ~10-line ``@mcp.tool()`` block 50+ times, they are generated from a table
# so a new uniform scan is a single row. This mirrors the CLI's ``_SCAN_SPECS``
# factory (the CLI↔MCP scan-parity test guards that both stay in lockstep).
# Non-uniform producers (e.g. ``reentrancy``'s graph-facts wiring) keep their
# own explicit ``@mcp.tool()`` definitions.
_SCAN_TOOL_SPECS: tuple[tuple[str, str, str], ...] = (
    ('storage_copy_scan', 'audit_core.phases.p3_automated_triage.storage_copy_scan',
     'Phase 3.1.73 - Storage copy: a struct copied into memory, mutated, and '
     'never written back, so the state change the author wrote is discarded.'),
    ('conservation_scan', 'audit_core.phases.p3_automated_triage.conservation_scan',
     'Phase 3.1.61. Asset conservation: value credited (mint / balance increase) with no matching debit or inflow, i.e. duplicated off the conservation law.'),
    ('effect_scan', 'audit_core.phases.p3_automated_triage.effect_scan',
     'Phase 3.1.62. Effect ordering (CEI): state written after an external call.'),
    ('rounding_scan', 'audit_core.phases.p3_automated_triage.rounding_scan',
     'Phase 3.1.3: Rounding / precision-direction findings.\n\n    Flags caller-favourable rounding and known-bad precision shapes, folding them\n    into static-analysis.json so they run through the triage and severity flow.\n    '),
    ('oracle_scan', 'audit_core.phases.p3_automated_triage.oracle_scan',
     'Phase 3.1.7: Oracle safety (stale Chainlink answer, spot-price manipulation).'),
    ('proxy_scan', 'audit_core.phases.p3_automated_triage.proxy_scan',
     'Phase 3.1.10: Proxy safety (disable-initializers, arbitrary delegatecall, storage gap).'),
    ('dos_scan', 'audit_core.phases.p3_automated_triage.dos_scan',
     'Phase 3.1.11: Denial of service (unbounded state-array loops, calls in loops).'),
    ('mev_scan', 'audit_core.phases.p3_automated_triage.mev_scan',
     'Phase 3.1.12: MEV / ordering (zero minimum-out swaps, block.timestamp deadlines).'),
    ('slippage_scan', 'audit_core.phases.p3_automated_triage.slippage_scan',
     'Phase 3.1.12a: spoofable slippage bound (non-zero minimum-out computed in-tx '
     'from a manipulable spot/preview read such as getAmountsOut / slot0 / '
     'previewRedeem / convertToAssets, instead of a caller parameter or oracle/TWAP).'),
    ('slot_alias_scan', 'audit_core.phases.p3_automated_triage.slot_alias_scan',
     'Phase 3.1.60: symbolic storage-slot aliasing. Two accesses alias iff their '
     'symbolic addresses can be equal: proxy/implementation sequential-slot clash, '
     'an assembly sstore landing inside a declared variable region, a non-canonical '
     'or colliding ERC-7201 namespace, and state declared past __gap. Disjointness '
     'is modulo keccak injectivity, which every result carries; an assembly slot '
     'that does not reduce is reported unknown rather than as a finding.'),
    ('lowlevel_scan', 'audit_core.phases.p3_automated_triage.lowlevel_scan',
     'Phase 3.1.13: Low-level call safety (unchecked returns, caller-controlled targets).'),
    ('randomness_scan', 'audit_core.phases.p3_automated_triage.randomness_scan',
     'Phase 3.1.14: Randomness / time dependence (block-derived entropy, block.number clock).'),
    ('vrf_scan', 'audit_core.phases.p3_automated_triage.vrf_scan',
     'Phase 3.1.14a: Chainlink VRF integration misuse (unauthenticated '
     'fulfillRandomWords callback not gated to the coordinator / not inheriting '
     'VRFConsumerBaseV2; requestId not bound to a tracked request).'),
    ('vault_scan', 'audit_core.phases.p3_automated_triage.vault_scan',
     'Phase 3.1.15: ERC4626 vault safety (inflation attack, preview rounding).'),
    ('governance_scan', 'audit_core.phases.p3_automated_triage.governance_scan',
     'Phase 3.1.16: Governance / flash-loan (live-balance voting, double execution).'),
    ('bridge_scan', 'audit_core.phases.p3_automated_triage.bridge_scan',
     'Phase 3.1.17: Cross-chain / bridge safety (untrusted remote, blocking receive).'),
    ('gas_scan', 'audit_core.phases.p3_automated_triage.gas_scan',
     'Phase 3.1.18: Gas / griefing depth (fixed-gas stipend sends, unbounded returndata).'),
    ('validation_scan', 'audit_core.phases.p3_automated_triage.validation_scan',
     'Phase 3.1.19: Input validation (missing zero-address checks, unbounded approvals).'),
    ('nft_scan', 'audit_core.phases.p3_automated_triage.nft_scan',
     'Phase 3.1.20: NFT safety (safe-mint reentrancy, ERC1155 batch length mismatch).'),
    ('emergency_scan', 'audit_core.phases.p3_automated_triage.emergency_scan',
     'Phase 3.1.21: Emergency stop / pausability (pause without unpause, unprotected pause).'),
    ('pragma_scan', 'audit_core.phases.p3_automated_triage.pragma_scan',
     'Phase 3.1.22: Compiler / pragma safety (floating pragma, pre-0.8 pragma).'),
    ('ethvalue_scan', 'audit_core.phases.p3_automated_triage.ethvalue_scan',
     'Phase 3.1.23: ETH value accounting (msg.value in loop, locked ether).'),
    ('storage_scan', 'audit_core.phases.p3_automated_triage.storage_scan',
     'Phase 3.1.24: Storage / memory safety (delete-mapping no-op, uninitialized pointer).'),
    ('stuck_value_scan', 'audit_core.phases.p3_automated_triage.stuck_value_scan',
     'Phase 3.1.58. Value sink with no drain: value-holding storage credited but with no reachable outflow (no decrement/reset/delete/transfer), so recoverable value is permanently locked. Negative-space bug: the defect is the ABSENT withdrawal. Emitted low-confidence (confirm recoverability vs intentional burn).'),
    ('spec_conformance_scan', 'audit_core.phases.p3_automated_triage.spec_conformance_scan',
     'Phase 3.1.59. Spec-conformance seeds: NatSpec-vs-code access contradictions (doc says "owner" but the code enforces a different role, the intent-divergence bug class) and TODO/FIXME markers stating an unmet requirement. Advisory review seeds (not in scan_all); each is a locus to verify against the intended policy.'),
    ('encoding_scan', 'audit_core.phases.p3_automated_triage.encoding_scan',
     'Phase 3.1.25: Encoding / assembly safety (encodePacked collision, code-size EOA gate).'),
    ('context_hazard_scan', 'audit_core.phases.p3_automated_triage.context_hazard_scan',
     'Phase 3.1.34: Latent context hazards (immutable in upgradeable, tx.gasprice-dependent logic).'),
    ('hook_scan', 'audit_core.phases.p3_automated_triage.hook_scan',
     'Phase 3.1.35: Uniswap V4 / singleton-AMM hook safety (callback auth, unsettled deltas, permission mismatch).'),
    ('eip7702_scan', 'audit_core.phases.p3_automated_triage.eip7702_scan',
     'Phase 3.1.36: EIP-7702 delegated-EOA safety (broken is-EOA checks, storage collisions, unprotected init).'),
    ('aa_scan', 'audit_core.phases.p3_automated_triage.aa_scan',
     'Phase 3.1.37: ERC-4337 account-abstraction depth (paymaster drain, EntryPoint checks, validation rules).'),
    ('async_vault_scan', 'audit_core.phases.p3_automated_triage.async_vault_scan',
     'Phase 3.1.38: ERC-7540 async-vault safety (double-claim, controller auth, request-vs-claim pricing).'),
    ('restaking_scan', 'audit_core.phases.p3_automated_triage.restaking_scan',
     'Phase 3.1.39: restaking / LST-LRT safety (withdrawal-queue accounting, exchange-rate donation, slashing rounding, delegation share math, collateral depeg).'),
    ('intent_scan', 'audit_core.phases.p3_automated_triage.intent_scan',
     'Phase 3.1.40: ERC-7683 cross-chain intent settlement safety (unvalidated filler data, unbound settlement oracle, missing deadline enforcement, filler-controlled repayment).'),
    ('modular_account_scan', 'audit_core.phases.p3_automated_triage.modular_account_scan',
     'Phase 3.1.41: ERC-6900 / ERC-7579 modular smart-account safety (unguarded module install, missing module-type check, validator selector bypass, unnamespaced module storage).'),
    ('tba_scan', 'audit_core.phases.p3_automated_triage.tba_scan',
     'Phase 3.1.42: ERC-6551 token-bound-account safety (unauthorized execute, cached owner not following the NFT, signer validation without an owner check).'),
    ('account_sig_scan', 'audit_core.phases.p3_automated_triage.account_sig_scan',
     'Phase 3.1.43: ERC-6492 / ERC-7739 smart-account signature validation (cross-account replay from missing account-domain binding, no ERC-6492 support for counterfactual signers).'),
    ('xerc20_scan', 'audit_core.phases.p3_automated_triage.xerc20_scan',
     'Phase 3.1.44: ERC-7281 (xERC20) / ERC-7802 crosschain-token safety (mint/burn with no per-bridge rate limit, crosschainMint/Burn with no caller authorisation).'),
    ('aa_ext_scan', 'audit_core.phases.p3_automated_triage.aa_ext_scan',
     'Phase 3.1.45: ERC-7710/7715 / ERC-7484 / ERC-7674 smart-account & approval extensions (delegation with no caveat enforcement, module install with no registry attestation, transient approval live across an external call).'),
    ('erc3009_scan', 'audit_core.phases.p3_automated_triage.erc3009_scan',
     'Phase 3.1.46: ERC-3009 transferWithAuthorization safety (front-runnable integrator submit, authorization nonce not consumed, validity window not enforced).'),
    ('erc2771_scan', 'audit_core.phases.p3_automated_triage.erc2771_scan',
     'Phase 3.1.46b: ERC-2771 trusted-forwarder context spoofing (inconsistent _msgSender()/raw msg.sender identity, settable/over-trusted forwarder, _msgSender()/_msgData() override with no minimum-calldata-length guard).'),
    ('safe_module_scan', 'audit_core.phases.p3_automated_triage.safe_module_scan',
     'Phase 3.1.46c: Safe module / transaction-guard reachability (unguarded value-moving execTransactionFromModule, enableModule reachable from a non-owner/non-self path, checkTransaction guard that ignores the delegatecall operation, or a guard that can revert unconditionally and brick the Safe).'),
    ('permit_scan', 'audit_core.phases.p3_automated_triage.permit_scan',
     'Phase 3.1.48: Permit2 + EIP-2612 permit safety (SignatureTransfer nonce not consumed, witness unbound, AllowanceTransfer expiration ignored, EIP-2612 permit-then-act front-run DoS).'),
    ('token_standard_scan', 'audit_core.phases.p3_automated_triage.token_standard_scan',
     'Phase 3.1.48: emerging token-standard safety (ERC-6909 operator/allowance model, ERC-2981 royalty not enforced/unbounded, ERC-4907 rental expiry & setUser gate).'),
    ('checkpoint_scan', 'audit_core.phases.p3_automated_triage.checkpoint_scan',
     'Phase 3.1.46a: governance checkpoint accounting (hand-rolled checkpoint binary-search off-by-one vs OZ Checkpoints; ERC20Votes transfer hook that never moves delegated voting power).'),
    ('transient_scan', 'audit_core.phases.p3_automated_triage.transient_scan',
     'Phase 3.1.48: Transient-storage (EIP-1153) failure modes (TSTORE lock/flag not cleared on every exit path so it persists within the tx, transient approval/auth surviving intra-tx).'),
    ('blob_scan', 'audit_core.phases.p3_automated_triage.blob_scan',
     'Phase 3.1.63: EIP-4844 blob-opcode semantics, the source-level sibling of '
     'transient_scan. blobhash-result-unchecked: a blobhash(index) return used '
     'without ever being tested for zero. BLOBHASH does not revert, it yields '
     'bytes32(0) for any index at or past the transaction blob count and for a '
     'transaction with no blobs, so an absent blob is stored and later trusted '
     'as a valid versioned hash (the hardcoded-blob-count loop is the same '
     'defect). blobbasefee-unbounded-value: block.blobbasefee priced straight '
     'into an outflow with no cap, so a blob-market spike scales the payout. '
     'Gated to files that touch a blob opcode; a guarded use stays silent.'),
    ('erc777_scan', 'audit_core.phases.p3_automated_triage.erc777_scan',
     'Phase 3.1.64: ERC-777 hook reentrancy (the imBTC / Lendf.me vector), '
     'where a line that reads like a benign ERC-20 transfer runs the '
     'counterparty tokensReceived / tokensToSend hook before it returns. '
     'erc777-hook-unauthenticated: a hook implementation that acts on its '
     'arguments with no caller check, so anyone can call it directly and book '
     'the credit for a deposit that never arrived. erc777-transfer-then-state: '
     'a token transfer followed by a state write with no reentrancy guard, in a '
     'file that already shows an ERC-777 surface. erc777-untrusted-token-lead: '
     'the same shape on a caller-supplied token, emitted low/low as a '
     'token-compatibility suspicion to confirm, not as a finding.'),
    ('attested_settlement_scan', 'audit_core.phases.p3_automated_triage.attested_settlement_scan',
     'Phase 3.1.49: off-chain-attested reward settlement / Merkle-distributor safety (live root swappable with no timelock/delay, which allows retroactive dilution/redirect, claim payout to msg.sender/arbitrary `to` instead of the proof-committed earner, index-only nullifier replayable across root updates, deadline-less unclaimed-funds sweep seizing valid claims).'),
    ('code_hygiene_scan', 'audit_core.phases.p3_automated_triage.code_hygiene_scan',
     'Phase 3.1: code-hygiene class 34 dedicated pattern-matches: evaluation-order-dependent statements (34.3) and hardcoded constants / magic numbers (34.6). Low severity. The wrapped-tool rows (34.1/34.2/34.4/34.5/34.7/34.8) are normalized inside standard_static_analyzers.'),
    ('vyper_scan', 'audit_core.phases.p3_automated_triage.vyper_scan',
     'Phase 3.1.47: Vyper compiler version-advisory (known-bad @nonreentrant range 0.2.15-0.3.0, floating version pragma).'),
    ('interval_scan', 'audit_core.phases.p3_automated_triage.interval_scan',
     'Phase 3.1.60: interval-domain abstract interpretation over arithmetic sites: reports the proven-violable silent (pre-0.8 / unchecked) wraparound sites. Opt-in standalone, deliberately kept out of scan_all so its "unknown" residue never reads as a confirmed vuln in the curated aggregate.'),
    ('precompile_crypto_scan', 'audit_core.phases.p3_automated_triage.precompile_crypto_scan',
     'Phase 3.1.49: crypto-precompile / on-chain-verifier missing guards (BN254 0x06/0x07/0x08 unchecked success flag / pairing not required == 1 / point not on-curve, BLS12-381 EIP-2537 subgroup check missing, P-256 RIP-7212 low-s / pubkey not validated, WebAuthn challenge not bound, ZK proof with no nullifier / public input not context-bound). The soundness half (correct pairing equation / Fiat-Shamir / trusted setup) stays 4.19 review.'),
    ('fiat_shamir_scan', 'audit_core.phases.p3_automated_triage.fiat_shamir_scan',
     'Phase 3.1.50: Fiat-Shamir transcript-completeness (taxonomy 16.7, the "Frozen Heart" class). For a PLONK / Halo2 / Nova / Bulletproofs verifier, enumerate the values the challenge transcript should absorb (all public inputs + every prover commitment / round message) and flag any not absorbed before its challenge is drawn (fiat-shamir-incomplete-transcript). When the transcript can\'t be statically reconstructed, emit a fiat-shamir-review-checklist (absorbed-vs-expected) for 4.19 / 5.12 expert review rather than a false pass. Groth16 has no Fiat-Shamir transform, so there is no finding. Maps to zk-proof-forgery.'),
    ('circom_scan', 'audit_core.phases.p3_automated_triage.circom_scan',
     'Phase 3.1.75: Circom ZK-circuit constraint shapes, toolchain-free (the floor under circomspect_analysis, which needs a Rust toolchain). Reads the target\'s own *.circom (vendored / test / mock circuits excluded) and flags: circom-unconstrained-assignment (a <-- target no ===/<== in its template mentions), circom-assert-not-constraint (assert() over a signal binds the witness generator, not the proof), circom-missing-range-check (an entry-template input wired into LessThan/GreaterThan with no Num2Bits bound, or Num2Bits(>=254) without AliasCheck), circom-unconstrained-division (a constrained quotient whose divisor nothing proves non-zero), circom-public-signal-unconstrained (a component-main public signal no constraint mentions). The circomlib primitives produce no finding. A target with no circuit records a skipped run, not a clean one.'),
    ('selfdestruct_scan', 'audit_core.phases.p3_automated_triage.selfdestruct_scan',
     'Phase 3.1.51: EIP-6780 SELFDESTRUCT semantics. After Dencun, SELFDESTRUCT only deletes code/storage when it runs in the same transaction as contract creation; otherwise it just forwards the ETH balance. Flags a source-level selfdestruct/suicide reachable outside a constructor and tiers it: selfdestruct-removal-reliance (kill-switch / state-reset that no longer disables the contract or wipes storage), selfdestruct-redeploy-reliance (CREATE2 destroy-then-redeploy-different-code, now broken), and deprecated-selfdestruct (still forwards balance but no longer removes the contract). Constructor-time self-destruction is EIP-6780-safe and not flagged. Source-level companion to the bytecode metamorphic detector.'),
    ('l2_scan', 'audit_core.phases.p3_automated_triage.l2_scan',
     'Phase 3.1.52: L2 / rollup execution semantics that generic bridge/oracle passes miss. Each detector is gated on an L2-specific token so ordinary L1 code is untouched: l2-alias-check-missing (Arbitrum L1-to-L2 message arrives with msg.sender = L1 address + alias offset; authenticating an l1*/counterpart address against raw msg.sender without applyL1ToL2Alias/AddressAliasHelper is broken or spoofable), l2-xdomain-sender-unvalidated (OP-Stack contract reads xDomainMessageSender() but never requires msg.sender == the L2 CrossDomainMessenger, so the cross-domain sender is spoofable by a direct caller), l2-retryable-unsafe (unsafeCreateRetryableTicket does not check the value covers submission+redemption cost, so a ticket can be silently lost), and l2-block-number-timing (block.number as a duration/deadline is rollup-specific, and on Arbitrum it is the L1 block number. Flagged only inside an L2-aware file).'),
    ('accrual_scan', 'audit_core.phases.p3_automated_triage.accrual_scan',
     'Phase 3.1.53: Stale reward/interest accumulator ("sync before mutate"). '
     'Fingerprint-gated to files that define both an accumulator and a sync '
     'routine: flags a stake/deposit/withdraw/unstake (MasterChef accRewardPerShare '
     '/ Synthetix rewardPerTokenStored) or borrow/repay/redeem/liquidate '
     '(Compound-fork borrowIndex / exchangeRateStored) path that mutates balances '
     'without an updatePool/updateReward/accrueInterest modifier or a sync call '
     'before the mutation, so rewards/debt price against a stale accumulator. '
     'emergencyWithdraw and sync-first paths are silent.'),
    ('callback_auth_scan', 'audit_core.phases.p3_automated_triage.callback_auth_scan',
     'Phase 3.1.54: Receiver-side flash-loan / DEX pool callback authentication. '
     'Fingerprint-gated to files that define one of the distinctive callback '
     'functions by name (ERC-3156 onFlashLoan, Aave executeOperation, '
     'Balancer/Morpho receiveFlashLoan/onMorphoFlashLoan, Uniswap V2/V3 '
     'swap/mint/flash callbacks): flags a callback that never verifies msg.sender '
     'is the lender/pool (no msg.sender comparison, caller-authority modifier or '
     'CallbackValidation.verifyCallback), so anyone can call it directly with '
     'forged arguments (unauthenticated-callback); and an onFlashLoan/'
     'executeOperation that authenticates the caller but never binds initiator == '
     'address(this), so the loan is attacker-initiatable '
     '(unverified-flashloan-initiator). Receiver-side twin of hook_scan\'s V4 '
     'unlockCallback check.'),
    ('identifier_scan', 'audit_core.phases.p3_automated_triage.identifier_scan',
     'Phase 3.1.33: Identifier / name safety (state-variable shadowing, confusable homoglyphs).'),
    ('account_compat_scan', 'audit_core.phases.p3_automated_triage.account_compat_scan',
     'Phase 3.1.32: Smart-account assumptions (unsafe ERC721 transferFrom, ecrecover-only auth).'),
    ('oracle_guard_scan', 'audit_core.phases.p3_automated_triage.oracle_guard_scan',
     'Phase 3.1.31: Oracle answer validation (chainlink min/max bounds, L2 sequencer uptime).'),
    ('unicode_scan', 'audit_core.phases.p3_automated_triage.unicode_scan',
     'Phase 3.1.30: Unicode source safety (Trojan Source bidi controls, invisible characters).'),
    ('gasparam_scan', 'audit_core.phases.p3_automated_triage.gasparam_scan',
     'Phase 3.1.29: Gas parameter / gas dependence (hardcoded call gas, gasleft branch).'),
    ('balance_scan', 'audit_core.phases.p3_automated_triage.balance_scan',
     'Phase 3.1.28: Balance assumption / forced ether (self-balance accounting, strict balance equality).'),
    ('erc20_scan', 'audit_core.phases.p3_automated_triage.erc20_scan',
     'Phase 3.1.27: ERC20 return-value safety (unchecked transfer / transferFrom / approve).'),
    ('scan_all', 'audit_core.phases.p3_automated_triage.scan_all',
     'Phase 3.1.26: Run every source-level detector pass and merge into static-analysis.json.'),
    ('access_scan', 'audit_core.phases.p3_automated_triage.access_scan',
     'Phase 3.1.9: Access control (unprotected init, tx.origin auth, unguarded setters).'),
    ('arithmetic_scan', 'audit_core.phases.p3_automated_triage.arithmetic_scan',
     'Phase 3.1.8: Arithmetic safety (unsafe downcast / truncation).'),
    ('array_length_scan', 'audit_core.phases.p3_automated_triage.array_length_scan',
     'Phase 3.1.55: Parallel-array length mismatch. Flags a function that '
     'iterates two or more co-indexed dynamic-array arguments (a[i], b[i]) in a '
     'loop with no length-equality check, so a caller passing arrays of '
     'different lengths reverts the batch partway (griefing) or, under unchecked '
     'indexing, pairs mismatched elements. Generalises nft_scan\'s '
     'ERC-1155-specific check to airdrop / batch-transfer / governance-execute '
     'entry points; the ERC-1155 *batch* ids/amounts case is left to nft_scan.'),
    ('pause_coverage_scan', 'audit_core.phases.p3_automated_triage.pause_coverage_scan',
     'Phase 3.1.56: Pause coverage. In a contract that pause-gates at least one '
     'function, flags a permissionless, value-moving external/public function '
     'that omits the pause guard (no whenNotPaused / require(!paused())), so the '
     'emergency stop does not halt this drain path during an incident. '
     'Access-controlled admin paths and unpause/rescue/recover/emergency names '
     'are excluded. Per-function complement to emergency_scan.'),
    ('codeless_call_scan', 'audit_core.phases.p3_automated_triage.codeless_call_scan',
     'Phase 3.1.57: Call to a codeless address ("phantom function"). Flags a '
     'low-level call/staticcall that encodes a function invocation and checks '
     'its success bool but never verifies the target has code; a call to an EOA '
     '/ not-yet-deployed / post-selfdestruct address returns success=true with '
     'empty returndata, so the require passes against a silent no-op. Distinct '
     'from lowlevel_scan (which flags unchecked returns); targets that are '
     'address(this) / immutable / newly-constructed, or guarded by a '
     'code.length / isContract / Address helper check, are excluded.'),
)


def _register_scan_tool(name: str, module: str, doc: str) -> None:
    """Build and register one uniform Phase-3.1 scan producer (see _SCAN_TOOL_SPECS).

    The generated coroutine keeps the exact name / docstring / signature the
    hand-written tools had, so the registered MCP surface — and the historical
    ``from audit_core.mcp_server import <name>`` import path used by the tests —
    is unchanged.
    """
    async def _scan_tool(
        repo: str,
        output_dir: str | None = None,
        ctx: Context | None = None,
    ) -> dict:
        import importlib
        import inspect

        from audit_core.phase_closure import record_pass_seconds
        from audit_core.phases.p3_automated_triage._sa_merge import (
            annotate_changed_runs,
            merge_runs,
            scope_beside,
            stamp_coverage_limitation,
        )

        mod = importlib.import_module(module)
        r, o = _resolve(repo, output_dir)
        sa_path = o / "p3_automated_triage" / "static-analysis.json"
        existing = json.loads(sa_path.read_text()) if sa_path.is_file() else None
        before = list((existing or {}).get("runs") or [])
        # A detector that can honour the engagement's scope is handed it. Only
        # `scan_all` takes the parameter today; it used to be called bare, so
        # the aggregate scanned every contract under `contracts/` including the
        # ones scope.json excludes. Tested for rather than special-cased, so
        # the next detector to gain the parameter is threaded here and in the
        # CLI's `_make_scan_handler` without a second edit here. (#3723)
        takes_scope = "scope" in inspect.signature(mod.scan_repo).parameters
        seconds: dict[str, float] = {}
        findings = (
            mod.scan_repo(r, scope_beside(sa_path), seconds=seconds) if takes_scope
            else mod.scan_repo(r))
        record_pass_seconds(o, seconds)
        data = mod.fold_into_static_analysis(existing, findings)
        # Stamp analysedTargets on this producer's rows so a zero-source pass is
        # recorded as UNDECIDED rather than rendering as a clean run. (#3341)
        data["runs"] = annotate_changed_runs(before, data.get("runs") or [], r)
        # Every detector's `fold_into_static_analysis` APPENDS, so re-running one
        # left the artefact holding both its rows — the pre-fix row beside the
        # post-fix one, each with its own `coverageLimitation` saying a different
        # thing about the same tool, and both counted by anything that sums a
        # tool's findings. The analyzer sweep learned to replace by tool in
        # #3290 / #3313; the uniform `*-scan` path on both entrypoints never
        # did. Collapse by tool, most recent row winning. (#3733)
        data["runs"] = merge_runs(data.get("runs") or [], [])
        # …and why the detector's own precondition excluded part of the target,
        # when it did. The CLI registrar calls the same hook. (#3419)
        hook = getattr(mod, "coverage_limitation_for", None)
        if callable(hook):
            data["runs"] = stamp_coverage_limitation(
                data["runs"], name.replace("_", "-"), str(hook(r) or ""))
        return await _write_and_return(sa_path, data, ctx)

    _scan_tool.__name__ = name
    _scan_tool.__qualname__ = name
    _scan_tool.__doc__ = doc
    globals()[name] = mcp.tool()(_scan_tool)


for _scan_name, _scan_module, _scan_doc in _SCAN_TOOL_SPECS:
    _register_scan_tool(_scan_name, _scan_module, _scan_doc)


@mcp.tool()
async def reentrancy(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.4 — Read-only and cross-function reentrancy.

    Flags view getters exposing state dirtied mid-callback and unguarded
    cross-function shared-state writes, folding findings into static-analysis.json.
    Consumes graph-analysis.json call-graph facts when present.
    """
    from audit_core.phases.p3_automated_triage.reentrancy_pass import (
        fold_into_static_analysis,
        graph_facts_from_artefact,
        scan_repo,
    )

    r, o = _resolve(repo, output_dir)
    graph = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    facts = graph_facts_from_artefact(graph) if graph else None
    if facts is not None and not facts.external_call_functions:
        facts = None
    sa_path = o / "p3_automated_triage" / "static-analysis.json"
    existing = json.loads(sa_path.read_text()) if sa_path.is_file() else None
    data = fold_into_static_analysis(existing, scan_repo(r, facts))
    return await _write_and_return(sa_path, data, ctx)


@mcp.tool()
async def detector_benchmark(
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.4 — Precision / recall of every source-level detector over the built-in labeled corpus."""
    from audit_core.phases.p3_automated_triage.detector_benchmark import (
        run_benchmark,
    )

    result = run_benchmark().to_dict()
    artifact = None
    if output_dir is not None:
        out = Path(output_dir).expanduser().resolve() / "detector-benchmark.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        write_text(out, json.dumps(result, indent=2))
        artifact = str(out)
    if _terse:
        return _terse_result(result, artifact=artifact)
    return result


async def _token_signature_scan(
    repo: str, output_dir: str | None, tool: str, ctx: Context | None,
) -> dict:
    from audit_core.phases.p3_automated_triage.token_signature_scan import (
        fold_into_static_analysis,
        scan_repo_signatures,
        scan_repo_tokens,
    )

    r, o = _resolve(repo, output_dir)
    findings = (scan_repo_tokens(r) if tool == "token-scan"
                else scan_repo_signatures(r))
    sa_path = o / "p3_automated_triage" / "static-analysis.json"
    existing = json.loads(sa_path.read_text()) if sa_path.is_file() else None
    data = fold_into_static_analysis(existing, findings, tool)
    return await _write_and_return(sa_path, data, ctx)


@mcp.tool()
async def token_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.5 — Unsafe token assumptions (unchecked transfer, fee-on-transfer)."""
    return await _token_signature_scan(repo, output_dir, "token-scan", ctx)


@mcp.tool()
async def signature_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.6 — EIP-712 signature replay (missing chainId, nonce, deadline)."""
    return await _token_signature_scan(repo, output_dir, "signature-scan", ctx)


@mcp.tool()
async def process_defect_scan(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1 — Process-defect class 36 folded into static-analysis.json.

    Pulls the Phase 0 intake gate (``documentationReadiness``, rows 36.1–36.3)
    and the 4.15 business-logic review (36.4) from the output dir when present;
    the source-derived rows (36.5 / 36.6) always come from the repo.
    """
    from audit_core.phases.p3_automated_triage.process_defect_scan import (
        fold_into_static_analysis,
        scan_repo,
    )

    r, o = _resolve(repo, output_dir)
    readiness = _upstream(o, "p0_scoping", "intake.json").get(
        "documentationReadiness")
    blr = _upstream(o, "p4_manual_review", "business-logic-review.json") or None
    sa_path = o / "p3_automated_triage" / "static-analysis.json"
    existing = json.loads(sa_path.read_text()) if sa_path.is_file() else None
    data = fold_into_static_analysis(
        existing,
        # `output_dir` anchors the provenance rows at the run's REAL output dir.
        # #3586 added `provenance_path` for exactly this and neither caller
        # passed it, so the `audit-output/p0_scoping/intake.json` fallback was
        # the only branch any run took — and with the sibling default (#3509)
        # that path resolves to nothing from either root. (#3652)
        scan_repo(r, readiness=readiness, business_logic_review=blr,
                  output_dir=o),
    )
    return await _write_and_return(sa_path, data, ctx)


@mcp.tool()
async def triage_workflow(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    custom_rules_path: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2 — Full triage pipeline: workflow → cross-ref → FP classification → output.

    Set skip_tools=True to suppress cross-ref tooling; pass custom_rules_path to a
    JSON rule pack to apply custom cross-referencing rules (CLI --custom-rules parity).
    """
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        run_cross_referencing,
    )
    from audit_core.phases.p3_automated_triage.fp_classification import (
        run_fp_classification,
    )
    from audit_core.phases.p3_automated_triage.triage_output import (
        run_triage_output,
    )
    from audit_core.phases.p3_automated_triage.triage_workflow import (
        run_triage_workflow,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    sa = _upstream(o, "p3_automated_triage", "static-analysis.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    act = _upstream(o, "p1_fingerprinting", "actors.json")
    recon = _upstream(o, "p1_fingerprinting", "recon.json")
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")

    # Custom cross-referencing rule pack (CLI --custom-rules parity).
    custom_rules: list[dict] | None = None
    if custom_rules_path:
        try:
            custom_rules = json.loads(Path(custom_rules_path).read_text())
        except (OSError, json.JSONDecodeError):
            custom_rules = None

    # 3.2.1 — Triage workflow (sort, dedup, classify)
    # scope.json outranks the test/mock path guess. (#3514)
    triage_result = run_triage_workflow(
        sa, tm, fp, atk, output_dir=p3,
        scope=_upstream(o, "p0_scoping", "scope.json"), repo=r,
    )
    triage_dict = triage_result.to_dict()

    # 3.2.2 — Cross-referencing (enrich with Slither printers, hypotheses)
    triage_result = run_cross_referencing(
        triage_dict, tm, atk, fp, repo=r, recon=recon, invariants=inv,
        custom_rules=custom_rules, skip_tools=skip_tools, output_dir=p3,
    )
    triage_dict = triage_result.to_dict()

    # 3.2.3 — FP classification (context-aware dismissals)
    triage_result = run_fp_classification(
        triage_dict, fp, act, threat_model=tm, output_dir=p3, repo=r,
    )
    triage_dict = triage_result.to_dict()

    # 3.2.4 — Triage output (validate, stats, summary report)
    triage_result = run_triage_output(
        triage_dict,
        correlation=_upstream(o, "p3_automated_triage", "correlation.json"),
        output_dir=p3,
    )

    return await _write_and_return(p3 / "triage.json", triage_result.to_dict(), ctx)


@mcp.tool()
async def correlate(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3 — Correlate static-analysis findings against the threat model, declaratively.

    Runs the logic/rules/correlation.dl ruleset over the p3 findings + the p2
    threat model to decide promote / needs-review / blocked for each finding —
    each decision carrying the ground facts that drove it (why-provenance).
    Reuses the same high-signal / never-promote detector sets as the imperative
    cross-referencing path, so the two stay in lock-step. Writes correlation.json.
    (#1987/#2018)
    """
    from audit_core.phases.p3_automated_triage.correlation_rules import (
        run_correlation,
    )

    _, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    sa = _upstream(o, "p3_automated_triage", "static-analysis.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_correlation(sa or None, tm or None,
                             triage=_upstream(o, "p3_automated_triage", "triage.json") or None)
    return await _write_and_return(p3 / "correlation.json", result.to_dict(), ctx)


@mcp.tool()
async def taint_scan(
    repo: str,
    sources: list | None = None,
    sinks: list | None = None,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3 — Inter-procedural taint (source→sink) over data dependencies.

    Reads them from the source, and from Slither's ``--print data-dependency``
    output when Slither is installed, and
    runs the logic/rules/taint.dl reachability rules across call boundaries. Each
    flagged flow carries the facts along its path (why-provenance). Writes
    taint.json. (#1988/#2018)

    Without *sources* and *sinks* the parameters of external functions and the
    state that holds value are used. When there are none, the result is reported as
    UNDECIDED rather than as a clean empty scan. (#3301, #3324)

    *sources* is a list of attacker-influenced variable names. *sinks* accepts a
    name, ``[name, label]``, or ``{"variable": ..., "label": ...}``; an unlabelled
    sink is reported under a default label. Deriving these from the p1 artefacts is
    deliberately not attempted — see ``run_taint_scan`` (#3280).
    """
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        TaintSpecError,
        normalise_taint_spec,
        run_taint_scan,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    try:
        src_facts, sink_facts = normalise_taint_spec(
            {"sources": sources or [], "sinks": sinks or []}
        )
    except TaintSpecError as exc:
        return {"error": str(exc), "sources": sources, "sinks": sinks}
    result = run_taint_scan(
        r, sources=src_facts or None, sinks=sink_facts or None,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p3 / "taint.json", result.to_dict(), ctx)


def _fold_run_into_static_analysis(output_dir: Path, folded: dict) -> None:
    """Write a producer's merged ``static-analysis.json`` payload back to disk.

    The two declarative producers below write two artefacts: their own view, and
    their rows merged into the shared p3 artefact so triage and severity see them
    by the path every other detector already uses. ``_write_and_return`` covers
    the first; this covers the second. (#3367)
    """
    sa_path = output_dir / "p3_automated_triage" / "static-analysis.json"
    sa_path.parent.mkdir(parents=True, exist_ok=True)
    write_text(sa_path, json.dumps(folded, indent=2) + "\n")


@mcp.tool()
async def solql_query(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2.5 — SolQL-lite declarative detectors over the AST fact schema.

    Runs the ``logic/rules/solql_stdlib.dl`` predicate std-library over
    structural facts extracted from the shape AST, so reentrancy, missing access
    control and unchecked low-level transfers are declarative *queries* over
    semantics rather than regex proximity, and every hit carries the ground facts
    its rule fired on. The rows also fold into static-analysis.json, so they
    reach triage and severity like any other detector. No optional binary: the
    engine is the mandatory pure-Python Datalog one. An empty corpus is recorded
    as skipped with the reason, because a query over zero facts derives zero rows
    and that is not the same as a clean target. Writes
    p3_automated_triage/solql.json. (#3367, #2067)
    """
    from audit_core.phases.p3_automated_triage.solql_query import (
        fold_into_static_analysis,
        run_solql_query,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_solql_query(r, scope=scope or None)
    existing = _upstream(o, "p3_automated_triage", "static-analysis.json")
    _fold_run_into_static_analysis(
        o, fold_into_static_analysis(existing or None, result, r))
    return await _write_and_return(
        p3 / "solql.json", _stamped("solql_query", o, result.to_dict()), ctx)


@mcp.tool()
async def negative_space(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2.6 — The missing-mechanism family, by negation-as-failure.

    Absence is a bug class of its own: a value node with no drain, a lock never
    cleared, a mapping written and never read, a mapping read and never written,
    a sensitive sink with no dominating guard, an oracle read with no staleness
    check, a state-mutating entry with no pause gate. Facts are extracted from
    the source and the seven rules of ``logic/rules/negative_space.dl`` decide,
    each defect carrying the facts its rule fired on. The rows also fold into
    static-analysis.json. Four of the seven rules had no fact producer anywhere in
    the pipeline, so they derived nothing and were surfaced nowhere. Supply
    value-flow-completeness.json first for p1's policy-intent decision, or a
    deliberate burn is reported here as a stuck value; the artefact records that
    limitation either way. An empty corpus is recorded as skipped with the
    reason. Writes p3_automated_triage/negative-space.json. (#3367, #2071)
    """
    from audit_core.phases.p3_automated_triage.negative_space_family import (
        fold_into_static_analysis,
        run_negative_space,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    scope = _upstream(o, "p0_scoping", "scope.json")
    completeness = _upstream(
        o, "p1_fingerprinting", "value-flow-completeness.json")
    result = run_negative_space(
        r, scope=scope or None, value_flow_completeness=completeness or None)
    existing = _upstream(o, "p3_automated_triage", "static-analysis.json")
    _fold_run_into_static_analysis(
        o, fold_into_static_analysis(existing or None, result, r))
    return await _write_and_return(
        p3 / "negative-space.json",
        _stamped("negative_space", o, result.to_dict()), ctx)


@mcp.tool()
async def known_exploit_matching(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2 extension — Match pipeline artifacts against known historical DeFi exploits.

    Cross-references attack surface, triage, composability, and value-flow
    artifacts against a curated database of exploit patterns (Euler, Curve,
    Nomad, Wormhole, etc.).
    """
    from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
        run_known_exploit_matching,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    triage = _upstream(o, "p3_automated_triage", "triage.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    comp = _upstream(o, "p1_fingerprinting", "composability-assumptions.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    result = run_known_exploit_matching(
        triage, atk, composability=comp, value_flow=vf,
        graph_analysis_data=ga, output_dir=p3, repo=r,
    )
    return await _write_and_return(
        p3 / "known-exploit-matches.json", result.to_dict(), ctx,
    )


@mcp.tool()
async def coverage_analysis(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.3 — Coverage analysis: line/branch/function coverage gaps."""
    from audit_core.phases.p3_automated_triage.coverage_analysis import (
        run_coverage_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    result = run_coverage_analysis(r, fp, atk, output_dir=p3, skip_tools=skip_tools)
    return await _write_and_return(p3 / "coverage-analysis.json", result, ctx)


# ── Phase 4A Tool ──────────────────────────────────────────────────────


@mcp.tool()
async def review_prep(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4A — Automated review prep: transfer sites, auth surface, CVEs, upgrade checks, gas patterns."""
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        run_automated_review_prep,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    fp = fingerprint or _upstream(o, "p1_fingerprinting", "fingerprint.json")
    ga = _upstream(o, "p1_fingerprinting", "graph-analysis.json")
    # framework lives on environment.json / scope.json, not the fingerprint (#1077)
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    # phase3-synthesis feeds the 4A.6 bridge (else synthesisLeads stay empty);
    # fork-delta reviewOrder + threat-model reviewQueue sequence that plan (#1287)
    syn = _upstream(o, "p3_automated_triage", "phase3-synthesis.json")
    fd = _upstream(o, "p1_fingerprinting", "fork-delta.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_automated_review_prep(
        r, output_dir=p4, skip_tools=skip_tools, fingerprint=fp,
        graph_analysis=ga, phase3_synthesis=syn,
        # The synthesis artefact is the ranking step, not the data. (#3524)
        static_analysis=_upstream(o, "p3_automated_triage", "static-analysis.json"),
        fork_delta=fd, threat_model=tm, environment=env, scope=scope,
    )
    return await _write_and_return(p4 / "review-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def surface_sweep(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 4 — Enumerate every downstream consequence of each attacker-controlled / privileged entrypoint.

    Depth ≫ breadth is the weak axis: the pipeline finds ONE flagship
    consequence of an attacker-controlled input / privileged entrypoint and
    stops, leaving a *second* consequence of the *same* input unenumerated (Karak
    F-002 reported one consequence of attacker-controlled extraData; H-02 is
    another consequence of the same input). This lists *every* security-relevant
    sink each external/public entrypoint reaches — external calls, value
    transfers, mint/burn, delegatecall/selfdestruct, critical state writes, access
    checks — and flags the multi-consequence entrypoints so a reviewer works the
    whole surface, not just the first strong finding. A review-completeness map,
    not findings. Writes p4_manual_review/surface-sweep.json. (#1968)
    """
    from audit_core.phases.p4_manual_review.surface_sweep import run_surface_sweep

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = run_surface_sweep(
        r,
        scope=_upstream(o, "p0_scoping", "scope.json") or None,
        output_dir=p4,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p4 / "surface-sweep.json", result, ctx)


@mcp.tool()
async def review_workspace(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4B — Semi-automated review: accounting equations, diff targets, MEV surface, fuzz scaffolds, cross-contract accounting."""
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        run_semi_automated_review,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    # Assemble every upstream input from the shared PHASE_INPUTS spec so the CLI
    # and MCP paths cannot drift (root fix for #1259/#1260/#1261/#1280). The
    # framework lives on environment.json / scope.json, not the fingerprint
    # (#1080); phase3-synthesis feeds 4B.4/4B.6 else they take the raw-triage
    # fallback (#1081) — all declared once in phase_inputs.PHASE_INPUTS.
    arts = load_phase_artifacts("review_workspace", o, reader=_load_json_file)
    # The `fingerprint` tool argument, when supplied, overrides the on-disk
    # fingerprint.json (drives the Soroban review path, #1259).
    fp = fingerprint or arts["fingerprint"]
    result = run_semi_automated_review(
        r,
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
        output_dir=p4,
        skip_tools=skip_tools,
        fingerprint=fp,
        code_scan=arts["code_scan"],
        phase3_synthesis=arts["phase3_synthesis"],
        environment=arts["environment"],
        scope=arts["scope"],
    )
    return await _write_and_return(
        p4 / "review-workspace.json",
        _stamped("review_workspace", o, result.to_dict()), ctx)


@mcp.tool()
async def async_composition(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4.8 — Async-composition review lane.

    Turns the upstream async signals (attack-surface.json async boundaries +
    lifecycle) into a ranked manual-review lane: each async / cross-message
    boundary gets its lifecycle phase, the composition hazard it invites
    (reentrancy / ordering / stale-read / double-claim), the invariant that must
    hold across the async gap, and a reviewer prompt. Writes
    p4_manual_review/async-composition.json.
    """
    from audit_core.jev import enabled as jev_enabled
    from audit_core.phases.p4_manual_review.async_composition_review import (
        ask_boundary_questions,
        run_async_composition_review,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    # Typed per-boundary classification; {} with the model off. (#3904)
    answers = ask_boundary_questions(
        atk or None, repo=r,
        message_catalog=_upstream(o, "p2_threat_modeling", "message-catalog.json"),
        output_dir=p4) if jev_enabled() else {}
    result = run_async_composition_review(
        atk or None, threat_model=tm or None, jev_answers=answers)
    return await _write_and_return(p4 / "async-composition.json", result, ctx)


@mcp.tool()
async def lifecycle_review(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4.6 — Lifecycle-state review lane.

    Turns the fingerprinted lifecycle states (attack-surface.json lifecycle[])
    into a ranked review lane: each state's entry/exit functions, its hazard
    (no-exit / stuck, unreachable-state, transition-guard), the invariant that
    must hold, and a reviewer prompt. Writes p4_manual_review/lifecycle-review.json.
    """
    from audit_core.phases.p4_manual_review.lifecycle_review import (
        run_lifecycle_review,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    # Non-enum lifecycles never reach attack-surface.lifecycle, so without this
    # the lane reports "nothing to review" on a contract that has one. (#3309)
    sm = _upstream(o, "p2_threat_modeling", "state-machine-analysis.json")
    result = run_lifecycle_review(atk or None, sm or None, repo=r, output_dir=p4)
    return await _write_and_return(p4 / "lifecycle-review.json", result, ctx)


@mcp.tool()
async def business_logic_review(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4.15 — Business-logic / spec-conformance review lane.

    Maps every documented invariant (invariants.json) and spec-vs-code drift
    signal (recon.json specDrift[]) to the review action that confirms the code
    upholds it, surfacing spec claims with no enforcement. Writes
    p4_manual_review/business-logic-review.json.
    """
    from audit_core.phases.p4_manual_review.business_logic_review import (
        run_business_logic_review,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")
    recon = _upstream(o, "p1_fingerprinting", "recon.json")
    # threat-model.specDriftFindings[] is a documented drift source (#1085)
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_business_logic_review(
        inv or None, recon=recon or None, threat_model=tm or None, repo=r,
        output_dir=p4,
    )
    return await _write_and_return(p4 / "business-logic-review.json", result, ctx)


@mcp.tool()
async def lane_briefing(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4.17 — Derive the briefing every review lane receives.

    Assembles the protocol model from the existing p1/p2 artifacts and reads the
    structural facts out of the source — value ledgers, caller-growable
    collections, asset-id pairs reaching one transfer helper,
    attacker-controlled external-call targets, allowances granted around an
    external call, try/catch blocks that pay out on more than one path — then
    routes a per-lane lead from each fact, carrying the file:line and source
    fragment that produced it.

    Run it BEFORE dispatching the lanes; hand each specialist its slice
    (`briefing_for_lane`). A lane with no fact gets no lead rather than hedged
    prose about state the target lacks. Writes
    p4_manual_review/lane-briefing.json.
    """
    from audit_core.phases.p4_manual_review.lane_briefing import run_lane_briefing

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = run_lane_briefing(
        r,
        scope=_upstream(o, "p0_scoping", "scope.json") or None,
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json") or None,
        actors=_upstream(o, "p1_fingerprinting", "actors.json") or None,
        value_flow=_upstream(o, "p1_fingerprinting", "value-flow.json") or None,
        policies=_upstream(o, "p2_threat_modeling", "expected-policies.json") or None,
        recon=_upstream(o, "p1_fingerprinting", "recon.json") or None,
        # Fourteen producers that computed the right thing and were read by
        # nothing; the briefing is where each becomes a lane lead.
        # (#3316-#3319, #3324, #3368, #3370, #3377, #3378, #3391, #3396)
        surface_sweep=_upstream(o, "p4_manual_review", "surface-sweep.json") or None,
        async_composition=_upstream(
            o, "p4_manual_review", "async-composition.json",
        ) or None,
        known_exploits=_upstream(
            o, "p3_automated_triage", "known-exploit-matches.json",
        ) or None,
        adversary=_upstream(
            o, "p2_threat_modeling", "adversary-hypotheses.json",
        ) or None,
        taint=_upstream(o, "p3_automated_triage", "taint.json") or None,
        # The two p2 optimizers: the excess-privilege set becomes an
        # access-control lead, the allocation makes each lane budget-aware.
        # (#3377, #3378)
        privilege=_upstream(
            o, "p2_threat_modeling", "privilege-minimization.json",
        ) or None,
        allocation=_upstream(
            o, "p2_threat_modeling", "review-allocation.json",
        ) or None,
        read_only_reentrancy=_upstream(
            o, "p1_fingerprinting", "read-only-reentrancy.json",
        ) or None,
        # Four more that were available in the resource map and enforced
        # nowhere, plus the negative-space one whose entries are already
        # candidate findings. (#3368, #3370)
        message_lifecycle=_upstream(
            o, "p2_threat_modeling", "message-lifecycle.json",
        ) or None,
        oapp_misuse=_upstream(
            o, "p2_threat_modeling", "oapp-integration-misuse.json",
        ) or None,
        config_interactions=_upstream(
            o, "p2_threat_modeling", "config-interactions.json",
        ) or None,
        lifecycle_review=_upstream(
            o, "p4_manual_review", "lifecycle-review.json",
        ) or None,
        value_flow_completeness=_upstream(
            o, "p1_fingerprinting", "value-flow-completeness.json",
        ) or None,
        # Three more that were surfaced as resources and routed nowhere: the
        # cross-chain VM diff, the ZK verifier provenance, and the monotonicity
        # expectation-mismatches (whose reviewLeads were built for p4). (#3307)
        vm_semantic_diff=_upstream(
            o, "p2_threat_modeling", "vm-semantic-diff.json",
        ) or None,
        zk_provenance=_upstream(
            o, "p1_fingerprinting", "zk-provenance.json",
        ) or None,
        monotonicity=_upstream(
            o, "p3_automated_triage", "monotonicity.json",
        ) or None,
        output_dir=p4,
    )
    return await _write_and_return(
        p4 / "lane-briefing.json", _stamped("lane_briefing", o, result), ctx)


@mcp.tool()
async def lane_convergence(
    repo: str,
    output_dir: str | None = None,
    lanes_dispatched: int = 0,
    ctx: Context | None = None,
) -> dict:
    """Phase 4.16 — Rank findings by independent-lane convergence.

    Clusters the recorded findings by locus (file + resolved function + line
    neighbourhood) *and* mechanism, then scores each cluster by how many
    **distinct** review lanes reached it independently. Convergence ranks the
    promotion queue ahead of any single lane's severity guess; a Critical/High
    found by exactly one lane while the others walked past the same code is
    routed to the refutation lane instead of straight to PoC work. Back-annotates
    findings.json with convergence/foundByLanes and writes
    p4_manual_review/lane-convergence.json.

    Run it after the lanes finish. ``lanes_dispatched`` is the denominator of
    "5 of 7"; leave it 0 to use the number of distinct lanes that recorded.
    """
    from audit_core.phases.p4_manual_review.lane_convergence import (
        run_lane_convergence,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = run_lane_convergence(p4, repo=r, lanes_dispatched=lanes_dispatched)
    return await _write_and_return(p4 / "lane-convergence.json", result, ctx)


# ── Phase 4C Tools (Human-in-the-Loop Findings Collection) ────────────


def _shard_lane(p4: Path, lane_shard: str) -> str:
    """The lane to shard this record under, decided **once** per call.

    Resolved here and passed down rather than letting the recorder decide
    again, so the tool and the recorder cannot disagree about whether the
    shared artefact was written — which is what decides whether
    `_notify_persisted` may read it back. (#3330)
    """
    from audit_core.phases.p4_manual_review.manual_findings import shard_route

    return shard_route(p4, lane_shard or "")


async def _recorded(
    path: Path, result: dict, lane_shard: str, ctx: Context | None,
) -> dict:
    """Return a recorder's result, reading the artefact back only if one exists.

    A sharded record never touched *path*, so `_notify_persisted`'s fallback
    would **create** the shared artefact out of shard rows that carry no
    allocated id, and `merge_lane_shards` would then record them a second time.
    The shard answer names the lane and the merge step instead.

    The shard itself rides along because the caller needs the **shard-local
    key** (`localId`) of the record it just wrote: that is the only handle it
    has for a later `promote_to_exploit_candidate`, since the global `F-00N`
    does not exist until the merge allocates it. Returning the typed collection
    alone would have left a lane with no way to refer to its own finding. (#3330)
    """
    if not lane_shard:
        return await _notify_persisted(path, result, ctx)
    from audit_core.phases.p4_manual_review.finding_shards import (
        read_shard,
        shard_path,
        shard_to_dict,
    )

    p = shard_path(path.parent, lane_shard)
    shard = read_shard(p)
    return {
        "sharded": True,
        "laneShard": lane_shard,
        "shardPath": str(p),
        "mergeWith": "merge_lane_shards",
        # The record you just wrote is the last entry; its `localId` is what a
        # promotion in this lane must reference.
        "shard": shard_to_dict(shard) if shard is not None else {},
        "record": result,
    }


async def _notify_persisted(path: Path, fallback: dict, ctx: Context | None) -> dict:
    """Return + notify with the artifact **as `manual_findings._save` wrote it**.

    The 4C recorders persist a key-preserving merge; re-serializing the typed
    model over it deleted every non-dataclass key — the Phase-5 feedback fields
    (`dynamicallyConfirmed`, `tool`, `counterexample`, `method`) that p6
    consumes, and, for untested-invariants, it blanked p5-written rows to empty
    records. Read back what was actually written. (#2349, #2347)

    Reading it back is not enough on its own: writing the same bytes out again
    still truncated `path` in place, voiding the temp+fsync+`os.replace` that
    `manual_findings._save` uses precisely because findings.json is the
    auditor's work product — a crash in that window leaves it empty, and an
    empty findings.json reads as "no findings". Let `_save`'s atomic write
    stand and only render/notify on top of it. (#2380)
    """
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        # The recorder did not leave a readable artifact behind — write the
        # typed fallback rather than returning a value with nothing on disk.
        return await _write_and_return(path, fallback, ctx)
    return await _return_persisted(path, data, ctx)


@mcp.tool()
async def add_finding(
    repo: str,
    title: str,
    severity: str,
    description: str,
    file: str | None = None,
    line: int | None = None,
    lane: str | None = None,
    status: str | None = None,
    riskCluster: str | None = None,
    attackObjective: int | None = None,
    hypothesis: str | None = None,
    needsPoc: bool | None = None,
    needsFuzz: bool | None = None,
    needsFormal: bool | None = None,
    finding_id: str = "",
    lane_shard: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Record a manual review finding → findings.json.

    Call this whenever you identify a vulnerability during manual review.
    Auto-generates an ID (F-001, F-002, …) unless finding_id is provided.

    Re-calling it for the same finding updates in place and overlays **only the
    fields you pass** — omit a field and its stored value survives, rather than
    being reset to a default. (#2351)

    `lane_shard` records into that lane's own shard instead of the shared
    artefact, for lanes running in separate containers: the artefact lock is a
    per-host primitive, so it does not serialise them and appends would be lost
    silently. Fold every shard in afterwards with `merge_lane_shards`, which is
    where the ids are allocated. (#3330)
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_finding as _add_finding,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    lane_shard = _shard_lane(p4, lane_shard)
    result = _add_finding(
        p4,
        lane_shard=lane_shard,
        lane=lane,
        status=status,
        severity=severity,
        title=title,
        file=file,
        line=line,
        description=description,
        riskCluster=riskCluster,
        attackObjective=attackObjective,
        hypothesis=hypothesis,
        needsPoc=needsPoc,
        needsFuzz=needsFuzz,
        needsFormal=needsFormal,
        finding_id=finding_id,
    )
    return await _recorded(
        p4 / "findings.json", result.to_dict(), lane_shard, ctx)


@mcp.tool()
async def add_suspicious_site(
    repo: str,
    file: str,
    function: str,
    reason: str,
    lane: str | None = None,
    severity: str | None = None,
    hypothesis: str | None = None,
    riskCluster: str | None = None,
    lane_shard: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Record a suspicious code site → suspicious-sites.json.

    Use when a code location is flagged but not yet a confirmed finding.
    These feed into Phase 5 fuzz and formal-verification targets.

    `lane_shard` records into that lane's own shard for a distributed fan-out;
    see `add_finding`. (#3330)
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_suspicious_site as _add_suspicious_site,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    lane_shard = _shard_lane(p4, lane_shard)
    result = _add_suspicious_site(
        p4,
        lane_shard=lane_shard,
        file=file,
        function=function,
        reason=reason,
        lane=lane,
        severity=severity,
        hypothesis=hypothesis,
        riskCluster=riskCluster,
    )
    return await _recorded(
        p4 / "suspicious-sites.json", result.to_dict(), lane_shard, ctx)


@mcp.tool()
async def promote_to_exploit_candidate(
    repo: str,
    findingId: str,
    title: str,
    severity: str,
    attackPath: str,
    lane: str | None = None,
    readyForPoc: bool | None = None,
    pocPath: str | None = None,
    trustedAdmin: bool | None = None,
    nonExploit: dict | None = None,
    bugCondition: dict | None = None,
    lane_shard: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Promote a finding to exploit candidate → exploit-candidates.json.

    Marks a finding as ready for Phase 6 PoC construction.

    pocPath binds a PoC you wrote yourself — anywhere in the target's test tree
    — to this finding. It wins over the generated scaffold everywhere a PoC path
    is read, which is the only route by which a hand-authored suite can reach
    `poc.verified`.

    trustedAdmin declares that the finding is about what a trusted role can do, so
    its PoC may prank one. nonExploit is the carve-out for a finding with no exploit
    to run: {"category": "informational" | "qa_gas" | "trusted_admin_design",
    "reason": ..., "demonstration": ...}. Without a passing PoC or a valid carve-out
    a finding stays in `unproven`.

    bugCondition lets exploit_prep search for the triggering input with Halmos:
    {"contract": "Vault", "function": "withdraw", "condition": a Solidity expression
    over `target` that is true once the bug has happened}. Optional: "deploy", the
    expression that creates the target; "setup", statements to run after it; "imports",
    lines they need. The search covers one call by `attacker`, an address with no role,
    which the condition and the setup can name.

    Under `lane_shard`, `findingId` may be the shard-local key (`L-002`) of a
    finding the same lane recorded: the global id does not exist until
    `merge_lane_shards` allocates it, so promoting by a guessed `F-00N` would
    point the candidate at whichever bug landed on that number. (#3330)
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        promote_to_exploit_candidate as _promote,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    lane_shard = _shard_lane(p4, lane_shard)
    result = _promote(
        p4,
        lane_shard=lane_shard,
        findingId=findingId,
        lane=lane,
        title=title,
        severity=severity,
        attackPath=attackPath,
        readyForPoc=readyForPoc,
        pocPath=pocPath,
        trustedAdmin=trustedAdmin,
        nonExploit=nonExploit,
        bugCondition=bugCondition,
    )
    return await _recorded(
        p4 / "exploit-candidates.json", result.to_dict(), lane_shard, ctx)


@mcp.tool()
async def add_untested_invariant(
    repo: str,
    description: str,
    category: str | None = None,
    source: str | None = None,
    invariant_id: str = "",
    expression: str | None = None,
    expression_lang: str | None = None,
    notes: str | None = None,
    lane_shard: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Record an untested invariant → untested-invariants.json.

    Invariants identified during review that were never tested.
    Hands off to Phase 5 for invariant discovery and fuzzing.

    **Write `expression` if you can.** It is the machine-checkable Solidity form
    (`target.totalAssets() >= target.totalSupply()`, or a `;`-separated scenario
    ending in an assert) and it is the ONLY thing Phase 5 can compile. Without
    it the property is listed, not fuzzed: on one engagement all 20 recorded
    invariants reached the harness generator as prose and were skipped,
    including four that were the encodable forms of confirmed findings. Leave it
    empty and say why in `notes` when the property genuinely needs an event-log
    oracle or a quantifier no fixture can enumerate; that is an honest untested.
    `untested_invariant_expressions_prepare` re-asks for whatever is still
    empty. (#3705)

    `lane_shard` records into that lane's own shard for a distributed fan-out;
    see `add_finding`. (#3330)
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_untested_invariant as _add_untested,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    lane_shard = _shard_lane(p4, lane_shard)
    result = _add_untested(
        p4,
        lane_shard=lane_shard,
        description=description,
        category=category,
        source=source,
        invariant_id=invariant_id,
        expression=expression,
        expression_lang=expression_lang,
        notes=notes,
    )
    return await _recorded(
        p4 / "untested-invariants.json", result.to_dict(), lane_shard, ctx)


@mcp.tool()
async def merge_lane_shards(
    repo: str,
    keep_shards: bool = False,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4.18 — Fold every per-lane shard into the shared p4 artefacts.

    Run this **once, after the review lanes join**. It is the single writer: it
    replays every shard through the ordinary recorders, so ids are allocated
    here and only here, and a promotion that referenced a shard-local key is
    rewritten to the id its finding actually got.

    Needed because the artefact lock is a per-host primitive. Lanes in separate
    containers are not serialised by it, and their read-modify-write appends
    would drop findings silently, in the exact phase that produces them. (#3330)
    """
    from audit_core.phases.p4_manual_review.finding_shards import (
        merge_lane_shards as _merge,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = _merge(p4, clear=not keep_shards)
    return await _write_and_return(
        p4 / "lane-shard-merge.json", result.to_dict(), ctx)


# ── Phase 5 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def test_prep(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5A — Test prep: existing suite analysis, invariant discovery, differential scaffolds."""
    from audit_core.phases.p5_dynamic_analysis.automated_test_prep import (
        run_automated_test_prep,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    prov = _upstream(o, "p0_scoping", "provenance.json")
    # attack-surface.json carries the per-contract ERC list the ERC-4626
    # scaffold branch needs; the fingerprint does not (#1119/#2281).
    surface = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    result = run_automated_test_prep(
        r, scope, fp, prov, output_dir=p5, skip_tools=skip_tools,
        attack_surface=surface,
    )
    return await _write_and_return(p5 / "test-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def test_workspace(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Test workspace: handler scaffolds, fuzz campaigns, adversarial mocks."""
    from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
        run_semi_automated_testing,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tp = _upstream(o, "p5_dynamic_analysis", "test-prep.json")
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    findings = _upstream(o, "p4_manual_review", "findings.json")
    # framework lives on environment.json/scope.json; topRiskContracts and
    # asyncBoundaries live on attack-surface.json — not the fingerprint (#1112/#1119/#1127)
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    # The p4 suspicious sites are the S4_2 → S5 edge: an unconfirmed site that
    # manual review could not settle is exactly what 5B.2 should fuzz. Only the
    # CLI loaded them, so over MCP every such site was dropped and the campaign
    # ran with an empty target list — a clean-looking fuzz run over nothing.
    # (#1257, #2382)
    ss = _upstream(o, "p4_manual_review", "suspicious-sites.json")
    result = run_semi_automated_testing(
        r, fp, tp, inv, tm, findings=findings,
        output_dir=p5, skip_tools=skip_tools,
        attack_surface=atk or None,
        environment=env or None,
        scope=scope or None,
        suspicious_sites=ss or None,
        # tokenSurface lives on value-flow.json, not the fingerprint. (#2287)
        value_flow=_upstream(o, "p1_fingerprinting", "value-flow.json") or None,
    )
    # Preserve a prior gen_invariants family-gap verdict: the skill runs 5B
    # before this, and a wholesale rebuild dropped it. (#3279)
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import merge_workspace

    merged = merge_workspace(
        _upstream(o, "p5_dynamic_analysis", "test-workspace.json"), result.to_dict())
    return await _write_and_return(p5 / "test-workspace.json", merged, ctx)


@mcp.tool()
async def invariant_suite(
    repo: str,
    output_dir: str | None = None,
    target_type: str = "",
    pragma: str = "",
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Compile the consolidated invariants into fuzz + formal harnesses.

    Replaces gen_invariants, which emitted one unimplemented stub per derived
    property and encoded 0 of 2705 across ten engagements. Reads
    invariants-consolidated.json and writes a harness function ONLY for entries
    carrying a machine-checkable expression, across foundry + echidna (fuzzing)
    and halmos (formal). Properties a PoC already proved violable are emitted
    separately as a fix-branch regression gate. When nothing is encodable it
    writes no Solidity at all and says so, because a suite of unimplemented
    bodies reads as coverage while asserting nothing. (#3313)

    invariant-discharge.json is an ENFORCED input: a candidate z3 classified
    tautological (checks nothing) or vacuous is dropped before it is encoded, and
    a contingent one is encoded first. With z3 absent the discharge no-ops and
    the pool is unfiltered, exactly as before. (#3369)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        run_invariant_suite,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    consolidated = _upstream(o, "p5_dynamic_analysis", "invariants-consolidated.json")
    discharge = _upstream(o, "p5_dynamic_analysis", "invariant-discharge.json")
    result = run_invariant_suite(
        r, consolidated, target_type=target_type, pragma=pragma, output_dir=p5,
        discharge=discharge or None)
    return await _write_and_return(
        p5 / "invariant-suite.json",
        _stamped("invariant_suite", o, result.to_dict()), ctx)


@mcp.tool()
async def prepare_invariant_repairs(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — prepare repair tasks for the invariants solc rejected (prepare step).

    invariant_suite leaves out every expression that does not compile. This emits
    one task per left-out property that still has a repair, with the expression,
    solc's error, what was already tried and the target's public members. Each
    property gets two repairs before it is dropped. The framework makes NO LLM
    call: **you correct the Solidity** and call `apply_invariant_repairs`. Writes
    invariant-repair-tasks.json. Reads invariant-suite.json.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
        TASKS_FILE,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
        prepare_invariant_repairs as _prepare,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import public_members

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    suite = _upstream(o, "p5_dynamic_analysis", "invariant-suite.json")
    result = _prepare(
        p5, public_members=public_members(r, str(suite.get("targetType") or "")))
    return await _write_and_return(p5 / TASKS_FILE, result, ctx)


@mcp.tool()
async def apply_invariant_repairs(
    repo: str,
    proposals: list,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — write your corrected invariant expressions back (apply step).

    *proposals* is a list of `{"invariantId": "INV-004", "expression": "..."}`.
    Each correction replaces the expression in the invariants.json or
    untested-invariants.json record it came from. Run invariant_suite afterwards
    to compile it. An empty expression with `notes` drops the property with your
    reason. A correction equal to one solc already rejected is refused and does
    not use up a repair.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
        APPLY_FILE,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_repairs import (
        apply_invariant_repairs as _apply,
    )

    _, o = _resolve(repo, output_dir)
    require_apply_input("apply_invariant_repairs", o)
    result = _apply(o, proposals)
    return await _write_and_return(o / "p5_dynamic_analysis" / APPLY_FILE, result, ctx)


@mcp.tool()
async def attribution(
    runs: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Which tools and lanes earned their place, over completed audits.

    Traces every rated finding of a completed audit back to the review lanes that
    recorded it and the scanners that had flagged within 5 lines, and compares each
    scanner with chance: `lift` near 1 means its hits say nothing about where the
    findings are. `zeroYield` and `belowChance` are the candidates for leaving the
    default sweep; `silent` tools never fired and are not candidates.

    `detectors` weighs each detector by the same comparison. Set the environment
    variable AUDIT_CORE_HISTORY to the written file and triage orders the hits of one
    severity by it, if `heldOut.usable` says that this was better on held-out audits.

    `runs` is one or more comma-separated audit-output directories, or folders to
    search for them.
    """
    from audit_core.attribution import run_attribution

    roots = [Path(p.strip()).expanduser().resolve() for p in runs.split(",") if p.strip()]
    missing = [str(p) for p in roots if not p.is_dir()]
    if missing or not roots:
        raise ValueError(f"not a directory: {', '.join(missing) or '(none given)'}")
    out = Path(output_dir).expanduser().resolve() if output_dir else roots[0]
    return await _write_and_return(out / "attribution.json", run_attribution(roots), ctx)


@mcp.tool()
async def bugbench(
    ground_truth: str,
    runs: str,
    targets: str = "",
    output_dir: str | None = None,
    probability_field: str = "",
    thresholds: str = "0.3,0.5,0.7",
    ctx: Context | None = None,
) -> dict:
    """Score completed runs against a corpus of REAL labelled bugs.

    The only measurement of detection quality that is not a tautology.
    `detector_benchmark` scores against 51 synthetic snippets written to match
    the detectors and returns a perfect score; this scores against labelled bugs
    from real contests.

    Reports **L-class recall** (the honest denominator for the automated surface
    — S-class bugs need a semantic spec and are out of its reach by
    construction), **per-tool attribution** (which tool surfaced each hit, i.e.
    whether a tool earns its runtime), and the **false-positive budget** (emitted
    findings matching no labelled bug).

    Recall is reported as a RANGE: only locus/symbol matches are scored, and
    weak mechanism-only matches go to an adjudication queue rather than being
    counted. A corpus target with no run is reported as *not scored*, never as
    0% recall.

    `ground_truth` is a directory of <target>.json files; `runs` is a directory
    holding one audit-output tree per target, named after the target.

    `probability_field` (a dotted path such as `jev.probability`) adds a
    threshold sweep: the same scores for the findings a filter at each of
    `thresholds` would keep, so a probability is measured before it is
    trusted. Findings without the field are unscored, never dropped.
    """
    from audit_core.bugbench import run_bugbench

    gt = Path(ground_truth).expanduser().resolve()
    runs_root = Path(runs).expanduser().resolve()
    run_map = {p.name: p for p in sorted(runs_root.iterdir()) if p.is_dir()}
    if targets:
        wanted = {t.strip() for t in targets.split(",") if t.strip()}
        run_map = {k: v for k, v in run_map.items() if k in wanted}
    out = Path(output_dir).expanduser().resolve() if output_dir else runs_root
    taus = tuple(float(t) for t in (thresholds or "").split(",") if t.strip())
    result = run_bugbench(gt, run_map, probability_field=probability_field or None,
                          thresholds=taus or (0.3, 0.5, 0.7))
    return await _write_and_return(out / "bugbench.json", result, ctx)


@mcp.tool()
async def runner_doctor(online: bool = False, ctx: Context | None = None) -> dict:
    """Check that this server can audit offline and contains a hostile target.

    Unlike `tools_report`, which asks whether binaries start, this compiles,
    analyses and proves a small project, and tries to break out of the sandbox.
    `online` leaves out the check that nothing is reachable, for a server that
    is not the pod.
    """
    from audit_core.runner_doctor import run_runner_doctor

    return await asyncio.to_thread(run_runner_doctor, offline=not online)


@mcp.tool()
async def reviewer_cards(
    repo: str,
    output_dir: str | None = None,
    engagement: str = "",
    ctx: Context | None = None,
) -> dict:
    """Findings that need a person's sign-off, as cards for Modulo's Reviewer Inbox.

    One card per triaged finding rated Medium or above, or undetermined: the
    proposed severity, whether its proof passed the gate, what is still open, and
    a digest of the records it was made from. Call again before a decision is
    accepted: a changed `artifact.sha256` means the reviewer saw something else.
    Writes reviewer-cards.json.
    """
    from audit_core.reviewer_cards import ARTIFACT, run_reviewer_cards

    r, o = _resolve(repo, output_dir)
    try:
        result = run_reviewer_cards(o, engagement=engagement or r.name)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}
    return await _write_and_return(o / ARTIFACT, result, ctx)


@mcp.tool()
async def reviewer_decisions(
    repo: str,
    receipts: str,
    output_dir: str | None = None,
    engagement: str = "",
) -> dict:
    """Apply the signed decisions of Modulo's Reviewer Inbox to the triaged findings.

    `receipts` is a file with the answer of Modulo's
    `GET /api/inbox/receipts?source=audit-core`. Each receipt needs a valid
    signature of the key in AUDIT_CORE_REVIEWER_KEY, which only the operator of
    this server can set, and a finding that has not changed since the reviewer
    saw its card. Writes reviewer-decisions.json.
    """
    import os

    from audit_core.reviewer_decisions import KEY_VARIABLE, run_reviewer_decisions

    r, o = _resolve(repo, output_dir)
    trusted = os.environ.get(KEY_VARIABLE, "")
    if not trusted:
        return {"error": f"the operator of this server has not set {KEY_VARIABLE}"}
    try:
        data = json.loads(Path(receipts).read_text(encoding="utf-8"))
        return run_reviewer_decisions(o, data, trusted=trusted, engagement=engagement or r.name)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}


@mcp.tool()
async def token_usage(
    output_dir: str,
    transcripts: str,
    since: str = "",
    until: str = "",
    ctx: Context | None = None,
) -> dict:
    """Sum the tokens an audit spent, from Claude Code transcripts.

    `transcripts` is a comma-separated list of session .jsonl files (their
    subagents are included) or folders. `since` and `until` are ISO-8601 UTC
    times, for a session that did more than the audit. Only counts are read, no
    message text. Writes token-usage.json, which `release_benchmark` uses for
    the tokens per verified finding.
    """
    from audit_core.token_usage import ARTIFACT, run_token_usage

    paths = [Path(t.strip()).expanduser().resolve()
             for t in transcripts.split(",") if t.strip()]
    missing = [str(p) for p in paths if not p.exists()]
    if missing or not paths:
        return {"error": f"no such transcript: {', '.join(missing) or '(none given)'}"}
    out = Path(output_dir).expanduser().resolve()
    return await _write_and_return(
        out / ARTIFACT, run_token_usage(paths, since=since, until=until), ctx)


@mcp.tool()
async def release_benchmark(
    ground_truth: str,
    runs: str,
    release: str,
    surface: str = "report",
    history: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Recall, precision and tokens per verified finding of a release.

    Scores completed runs against labelled bugs and compares with the last
    release in `history`, on the targets both ran. `surface` is `report` (the
    triaged findings of an audit) or `scan` (detector output, no model). Numbers
    that were not measured are null, never 0. Recording a release is left to the
    CLI (`release-benchmark --record`). Writes release-benchmark.json.
    """
    from audit_core.release_benchmark import load_history, run_release_benchmark

    gt, root = (Path(p).expanduser().resolve() for p in (ground_truth, runs))
    if not gt.is_dir() or not root.is_dir():
        return {"error": f"not a directory: {gt if not gt.is_dir() else root}"}
    try:
        held = load_history(Path(history).expanduser().resolve()) if history else []
        result = run_release_benchmark(
            gt, {p.name: p for p in sorted(root.iterdir()) if p.is_dir()},
            release=release, surface=surface, history=held)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}
    out = Path(output_dir).expanduser().resolve() if output_dir else root
    return await _write_and_return(out / "release-benchmark.json", result, ctx)


@mcp.tool()
async def metamorphic(
    repo: str,
    output_dir: str | None = None,
    target: str | None = None,
    relations: str | None = None,
    enable: bool = False,
    run_forge: bool = False,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B.6 — Metamorphic relations (split / order / replay / accrual).

    A second oracle that needs no property stated in advance: transform the input
    sequence in a way that should not change the outcome, and assert it doesn't.
    Four relations, each with its own enforced structural precondition:

    * **split-equivalence** — one op of size N must credit the same as N ops of
      size 1. Catches rounding that favours one path, per-call fee math, and
      precision loss. Refused where a minimum or a tiered fee makes splitting
      legitimately non-equivalent.
    * **order-independence** — two calls by two distinct actors into a
      msg.sender-keyed ledger must commute. Catches ordering-dependent
      accounting. Refused on price-moving swaps, rate/index updates, first-caller
      bootstrap branches and capacity caps, which are order-dependent by design.
      Directional (a one-unit value-extraction bound) where the credit path
      divides, because bitwise equality would fire on correct truncating code.
    * **replay-idempotence** — replaying an op the source marks consume-once
      (a used/claimed flag, a nonce bump, a terminal lifecycle state from
      state-machine-analysis.json) must leave the ledger where one call left it.
      Catches double-claim / double-spend / a message id processed twice.
      Refused on toggles, admin-gated ops, and sites with no readable ledger.
    * **accrual-order** — an accrual anyone may call (`accrue()`, `updatePool()`)
      must leave every account the same whether it runs just before an op or just
      after it. Catches an op that changes a balance or a total before the accrual
      computed from it. Refused on an admin-gated accrual.

    `relations` is an optional comma-separated subset (default: all).

    **`enable` defaults to False.** No relation's false-positive rate has been
    measured by execution across the corpus, and a relation that fires on correct
    code is worse than no relation. With it off the relations are still derived
    and reported so you can read what would be asserted. Writes
    p5_dynamic_analysis/metamorphic.json.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _concrete_contracts,
        extract_entry_points,
    )
    from audit_core.phases.p5_dynamic_analysis.metamorphic import (
        run_metamorphic_harness,
    )

    r, o = _resolve(repo, output_dir)
    best: tuple[str, str, str] = ("", "", "")
    best_count = -1
    for path, text in gather_sources(r):
        for contract in _concrete_contracts(text):
            if target and contract != target:
                continue
            eps = extract_entry_points(text, contract)
            n = sum(1 for e in eps if e.mutability not in ("view", "pure"))
            if n > best_count:
                best_count, best = n, (path, contract, text)
    path, contract, text = best
    result = run_metamorphic_harness(
        r, target_contract=contract, import_path=path, source_text=text,
        # replay-idempotence reuses p2's terminal-state transitions as
        # consume-once markers rather than re-deriving lifecycle state. Absent,
        # its own source scan is the fallback. (#3359)
        state_machine=_upstream(
            o, "p2_threat_modeling", "state-machine-analysis.json",
        ),
        families=_csv(relations),
        enabled=enable, execute=run_forge, skip_tools=skip_tools,
    )
    return await _write_and_return(
        o / "p5_dynamic_analysis" / "metamorphic.json", result, ctx,
    )


@mcp.tool()
async def differential_harness(
    repo: str,
    output_dir: str | None = None,
    target: str | None = None,
    run_forge: bool = True,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B.5 — Weird-token DIFFERENTIAL harness (the comparison oracle).

    Runs the same call sequence against a compliant ERC20 and a non-compliant one
    (USDT-style no-return, fee-on-transfer, 0-decimals, …) and reports any
    divergence. This reaches a bug class structural invariants provably cannot —
    the contract is not violating a property, it is behaving *differently* — and
    needs no property stated in advance.

    Mocks are written into the Foundry test tree (test/audit-core/mocks/) so they
    are compiled and executed, not inert artifacts. Which dimensions run is routed
    from the token-compatibility matrix — token-compatibility.json, or the copy
    embedded in composability.json; a dimension with no
    sound generic oracle (blocklist / pausable / rebasing, whose divergence IS the
    token's designed behaviour) gets a mock for hand-written tests but is not
    auto-asserted, and says so. A suite that did not execute is reported as
    "not run", never as "no divergence".

    When `scenario_seeds` has run, the p2 attack sequences are replayed against
    each token pair before the injected call, so the differential reaches the
    state a scenario describes rather than only the first call. Those tests are
    named testDifferentialSeeded_*, so a seeded run is distinguishable from an
    unseeded one in the results. Writes
    p5_dynamic_analysis/differential-harness.json.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.differential_harness import (
        differential_from_repo,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    # Both homes of the matrix, resolved inside the harness: only the aggregate
    # was read here, so a run of the dedicated `token_compatibility_matrix` tool
    # routed nothing and every mock ran blindly. (#3391)
    result = differential_from_repo(
        r, gather_sources(r),
        # The point of a differential is running IDENTICAL sequences against
        # different tokens, so the sequences p2 enumerated belong here. (#3320)
        seeds=_upstream(o, "p5_dynamic_analysis", "scenario-seeds.json"),
        token_compat=_upstream(
            o, "p1_fingerprinting", "token-compatibility.json",
        ) or None,
        composability=_upstream(
            o, "p1_fingerprinting", "composability.json",
        ) or None,
        target_name=target, execute=run_forge, skip_tools=skip_tools,
    )
    # GATE_DEGRADE via the one-of matrix group (#3400): stamped only when
    # NEITHER token-compatibility.json nor composability.json is present.
    return await _write_and_return(
        p5 / "differential-harness.json",
        _stamped("differential_harness", o, result), ctx)


@mcp.tool()
async def reference_differential(
    repo: str,
    output_dir: str | None = None,
    target: str = "",
    run_forge: bool = True,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5.11 — Cross-check the target's arithmetic against an exact reference.

    The dominant technique for math-heavy targets, and the one the invariant
    stack structurally cannot reach: Karr, the zone and the octagon are all
    linear, so `x * y = k` and `mulDiv` rounding escape every derived invariant.
    Here the oracle is the OTHER implementation, so no invariant is needed at all.

    Selects the side-effect-free numeric functions worth cross-checking (a
    state-changing or externally-calling function is reported out-of-fragment
    with the reason, not silently dropped), emits a Foundry suite that fuzzes an
    input vector per function and records each on-chain result, and emits a
    Python reference stub for YOU to author from the spec — Python `int` is
    arbitrary-precision and `fractions.Fraction` is exact, so the reference does
    not reproduce the target's rounding, and the divergence is the finding.

    Diffing reports the diverging input, the rounding direction, and who it
    favours (through rounding_scan's own caller-favourable rule); each diverging
    input is emitted as a p6 PoC seed. Until the reference is authored the lane
    reports `scaffolded`, which means NOTHING was compared — not "no divergence".

    Math libraries need no reference from you. An `internal` `sqrt`, `mulDiv` or
    `log2`, and the operations of a decimal float type, are run on fixed inputs
    against exact arithmetic; read `libraries[].problems`.
    Writes p5_dynamic_analysis/reference-differential.json. (#3371)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.reference_differential import (
        run_reference_differential,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    result = run_reference_differential(
        r, gather_sources(r), target_name=target, execute=run_forge,
        skip_tools=skip_tools,
    )
    return await _write_and_return(
        p5 / "reference-differential.json", result.to_dict(), ctx)


@mcp.tool()
async def scenario_seeds(
    repo: str,
    output_dir: str | None = None,
    target: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B.8 — Compile p2 attack scenarios into fuzz SEED SEQUENCES.

    `scenario_harness_generator` distils the threat-modelling artifacts into test
    scenarios (44 from 15 artifacts on the reference run) and nothing compiled
    them, while the p5 fuzzer explored blind. This lowers each scenario to an
    ordered call sequence against the generated handler, so the campaign starts
    from the attack shapes phase 2 enumerated instead of from a random walk. The
    hand-authored solvency invariant found that run's Critical in a three-call
    sequence; a seeded run reaches that deterministically.

    A scenario that cannot be lowered is REPORTED with its reason, never silently
    dropped — that is the failure mode that made the generated invariant suite
    vacuous. Each step carries the driven function's ABI signature so
    `differential_harness` can replay the identical sequences against its token
    mocks. Writes p5_dynamic_analysis/scenario-seeds.json and, when a target is
    resolvable, the deterministic replay suite into the Foundry test tree.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.scenario_seeds import (
        seeds_from_repo,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    result = seeds_from_repo(
        r, gather_sources(r),
        harnesses=_upstream(o, "p2_threat_modeling", "scenario-harnesses.json"),
        target_name=target,
    )
    return await _write_and_return(
        p5 / "scenario-seeds.json", _stamped("scenario_seeds", o, result), ctx,
    )


def _int_series(value: str | list | None) -> list[int] | None:
    """A coverage series from a CSV string or a list, or None when unsupplied.

    None and [] are different answers here: None is "nobody said", [] is "an
    empty series", and the concolic producer reports them differently because a
    plateau nobody measured is not a plateau that did not happen. (#3367, #2112)
    """
    if value is None:
        return None
    items = value.split(",") if isinstance(value, str) else list(value)
    out: list[int] = []
    for item in items:
        try:
            out.append(int(str(item).strip()))
        except (TypeError, ValueError):
            continue
    return out


@mcp.tool()
async def monotonicity(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2.7 — Decide per-variable monotonicity over the transition relation.

    A reward index that only grows, a lastUpdateTime that never rewinds, a nonce
    that only increments: the expected direction is frequently exactly what a
    bug breaks. The dynamic miner catches a rewindable index only if the fuzzer
    happened to produce the decreasing sequence; this decides it statically, by
    abstracting the transition relation per storage variable and joining across
    every entry point.

    Three outputs, three consumers: `candidates` join the Houdini pool,
    `reviewLeads` are p4 questions about a variable whose NAME promises a
    direction the code does not hold, and `monitorSeeds` lower to p10 per-block
    monitors. A variable the domain cannot speak about (assembly, delegatecall,
    an unchecked block) is withheld with its reason rather than approximated,
    and a pre-0.8 pragma skips the contract because a direction that holds only
    until an overflow is not a direction. Writes
    p3_automated_triage/monotonicity.json. (#3367, #3101)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p3_automated_triage.monotonicity_analysis import (
        run_monotonicity,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = run_monotonicity(gather_sources(r))
    return await _write_and_return(
        p3 / "monotonicity.json", result.to_dict(), ctx)


@mcp.tool()
async def concolic_seeds(
    repo: str,
    output_dir: str | None = None,
    coverage_history: str | list | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B.9 — Solve for inputs that cross the branches the fuzzer never reached.

    The invariant fuzzer stalls at a guard it will not stumble onto (a magic
    value, a tight bound), the code behind it stays unexercised, and the
    campaign still reports "no violations" from in front of the wall. This reads
    the functions the pipeline marks unreached, extracts each guard that
    compares one parameter against a literal, and solves it, so the next round
    starts from an input that crosses.

    The unreached set comes from the p8 coverage dashboard when a re-run has
    one, else from the p3 coverage analysis and the p4 review workspace that the
    dashboard reduces, which are the artefacts that actually exist during phase
    5; `coverageSource` records which answered. A plateau is a fact about a
    SERIES, so each run appends an observation to `coverageObservations` and a
    plateau is only called once the series holds enough DISTINCT measurements
    (re-reading a file nobody regenerated is not a round). Until then the run
    reports `no-history`, which is deliberately not the same as "coverage is
    still growing"; pass coverage_history to skip the wait. An empty interval is
    reported as a dead branch (unreachable code, a finding about the contract)
    and a guard outside the interval fragment is reported for halmos / hevm
    rather than dropped. Writes p5_dynamic_analysis/concolic-seeds.json.
    (#3367, #2112, #3432)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.concolic_seeds import (
        coverage_sources,
        run_concolic_seeds,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    history = _int_series(coverage_history)
    # `coverage_sources` walks, in order, p8_reporting/coverage.json (absent in a
    # correctly ordered run), p3_automated_triage/coverage-analysis.json and
    # p4_manual_review/review-workspace.json -- the two artefacts the phase-8
    # dashboard reduces, which are on disk before p5 opens. (#3432)
    result = run_concolic_seeds(
        None,
        gather_sources(r),
        coverage_history=history,
        fallback_coverage=coverage_sources(o, lambda p: _load_json_file(p) or None),
        previous=_load_json_file(p5 / "concolic-seeds.json") or None,
        skip_tools=skip_tools,
    )
    return await _write_and_return(
        p5 / "concolic-seeds.json",
        _stamped("concolic_seeds", o, result.to_dict()), ctx)


@mcp.tool()
async def derive_invariants(
    repo: str,
    output_dir: str | None = None,
    rpc_url: str = "",
    blocks: str | list | None = None,
    tx_hashes: str | list | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Derive ranked candidate invariants + harness skeletons from the taxonomy.

    Extracts contract-feature facts from the source and the p1 artefacts
    (fingerprint.json, value-flow.json), runs the declarative
    logic/rules/invariant_derivation.dl ruleset over them, and writes a ranked
    invariant-derivation.json — each candidate carrying its taxonomy family, a
    severity weight, the preconditions that fired (why-provenance), and a compiling
    Solidity expression where the invariant_library binds one. The machine-checkable
    candidates feed consolidate_invariants, and from there invariant_suite, so a
    declaratively-derived invariant becomes a runnable assertion. (#1986, #3313)

    Also drives the DYNAMIC half, which had no supplier at all: observed states
    (Foundry fuzz logs, plus block-delta and replayed fork-history sampling when
    an archival `rpc_url` with `blocks` / `tx_hashes` is given) go to the miner,
    the taint layer's state-write model gives Houdini its transitions, and the
    taint-derived preconditions enter as seeds. Every mined seed stays
    `verified: False` and is filtered by Houdini/discharge before it can become
    an assertion; predicates over `fork-delta.json`'s changed surface are listed
    as the priority fuzz targets. (#3353, #3354, #3361)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
        run_invariant_derivation,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_samples import (
        derivation_supply,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    fingerprint = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    value_flow = _upstream(o, "p1_fingerprinting", "value-flow.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    visualizations = _upstream(o, "p1_fingerprinting", "visualizations.json")
    fork_delta = _upstream(o, "p1_fingerprinting", "fork-delta.json")
    sources = gather_sources(r)
    supply, writes, seeds, changed = derivation_supply(
        r, o, sources, scope=scope, visualizations=visualizations,
        fork_delta=fork_delta, rpc_url=rpc_url,
        blocks=[int(b) for b in (_json_list_param(blocks) or [])],
        tx_hashes=[str(t) for t in (_json_list_param(tx_hashes) or [])],
        skip_tools=skip_tools,
    )
    result = run_invariant_derivation(
        r, sources, fingerprint, value_flow,
        state_samples=list(supply.samples) or None,
        ordered_samples=supply.ordered,
        seeds=seeds,
        writes_by_function=writes,
        sample_provenance=supply.to_dict(),
        changed_surface=changed,
        output_dir=p5,
    )
    return await _write_and_return(
        p5 / "invariant-derivation.json",
        _stamped("derive_invariants", o, result.to_dict()), ctx)


@mcp.tool()
async def temporal_invariants(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Lower the design-level temporal properties onto the code.

    The model-checking track verifies temporal properties on the ABSTRACT model;
    nothing asked whether the implementation satisfies the same properties, and a
    property that holds in the model and fails on the code is exactly the
    high-value finding. This closes that gap by reusing the modelcheck property
    vocabulary rather than inventing a second temporal language: a safety
    predicate that binds entirely to public accessors becomes a ground Solidity
    assertion, a liveness/reachability/deadlock property becomes a
    handler-maintained aggregate checked to a bounded horizon, and a prose policy
    is carried for review rather than given a fabricated expression. Nothing is
    marked verified — the design verdict travels on designStatus and the code-level
    answer comes from the harness. Feeds consolidate_invariants. Writes
    p5_dynamic_analysis/temporal-invariants.json. (#3355)
    """
    from audit_core.phases.p5_dynamic_analysis.temporal_invariants import (
        run_temporal_invariants,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    design = _upstream(o, "p2_threat_modeling", "design-model-check.json")
    policies = _upstream(o, "p2_threat_modeling", "expected-policies.json")
    result = run_temporal_invariants(
        r, design_model_check=design, expected_policies=policies, output_dir=p5)
    return await _write_and_return(
        p5 / "temporal-invariants.json",
        _stamped("temporal_invariants", o, result.to_dict()), ctx)


@mcp.tool()
async def consolidate_invariants(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Merge every invariant the earlier phases stated into one ranked set.

    The pipeline states the protocol's invariants in four artefacts across three
    phases and nothing merged them: gen_invariants read p2 invariants.json alone
    and ignored the two best-evidenced sources — the properties a review lane
    recorded by hand as untested (p4 untested-invariants.json) and the ones a
    passing PoC already proved violable (invariantViolated on the p6 validated
    findings). Writes invariants-consolidated.json, ranked by how each property
    is known (proven-violable > hand-recorded > source-derived > policy), each
    entry carrying its provenance, and reports how many are machine-checkable —
    which is what says whether the fuzz lane can assert anything at all. (#3312)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
        run_consolidate_invariants,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    sources = {
        "invariants": _upstream(o, "p2_threat_modeling", "invariants.json"),
        "expected_policies": _upstream(
            o, "p2_threat_modeling", "expected-policies.json"),
        "assumption_liveness": _upstream(
            o, "p2_threat_modeling", "assumption-liveness.json"),
        "composability_assumptions": _upstream(
            o, "p1_fingerprinting", "composability-assumptions.json"),
        "untested_invariants": _upstream(
            o, "p4_manual_review", "untested-invariants.json"),
        "invariant_derivation": _upstream(
            o, "p5_dynamic_analysis", "invariant-derivation.json"),
        # The design-to-code lowering (#3355): without a reader here it would be
        # another producer with no consumer, the failure the model-checking track
        # spent a whole generation in.
        "temporal_invariants": _upstream(
            o, "p5_dynamic_analysis", "temporal-invariants.json"),
        # p6 runs after p5, so this is empty on a first pass and populated on a
        # re-run — which is exactly when the proven-violable set is wanted, as a
        # regression suite for the fix.
        "validated_findings": _upstream(
            o, "p6_exploit_development", "validated-findings.json"),
        # Confirmed findings become properties that carry an expression; the
        # source text is what the structural family is instantiated against.
        "findings": _upstream(o, "p4_manual_review", "findings.json"),
        "source_text": "\n".join(t for _p, t in gather_sources(r)),
        # Defence in depth for #3506: the apply RECEIPT carries the expressions
        # even when the write-back to invariants.json regressed. (#3526)
        "invariant_expression_apply": _upstream(
            o, "p2_threat_modeling", "invariant-expression-apply.json"),
    }
    result = run_consolidate_invariants(r, sources, output_dir=p5)
    return await _write_and_return(
        p5 / "invariants-consolidated.json", result.to_dict(), ctx)


@mcp.tool()
async def invariant_discharge(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Statically discharge the #1986-derived invariants with z3.

    Takes the machine-checkable candidates from invariant-derivation.json and,
    abstracting each opaque call term as a fresh non-negative real, proves or
    refutes the decidable fragment: a tautology candidate checks nothing (a
    false-green), a contradiction is vacuous, and a contingent one is a genuine
    property handed to the fuzz/formal lane (with a z3 Fixedpoint/CHC preservation
    lemma for the monotone-bound family). No-ops with a skippedReason when z3 is
    absent. Writes p5_dynamic_analysis/invariant-discharge.json. (#2014)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
        run_invariant_discharge,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    derivation = _upstream(o, "p5_dynamic_analysis", "invariant-derivation.json")
    # A second candidate source: the structural families, keyed on what the
    # contract is MADE OF rather than which protocol it resembles. The
    # shape-keyed derivation leaves 79% of real targets with zero candidates, so
    # z3 sat idle on four out of five audits while reporting "available, ran".
    # (#3310)
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    _srcs = gather_sources(r)
    _primary = max(
        (t for _p, t in _srcs), key=len, default="",
    ) if _srcs else ""
    # The callee guarantees (#3364) that replace the opaque-call fresh real, so
    # a candidate whose truth depends on an external call is decided under a
    # named trust assumption instead of landing contingent. Absent, the
    # abstraction is exactly the pre-#3365 one. (#3365)
    contracts = _upstream(o, "p5_dynamic_analysis", "interface-contracts.json")
    result = run_invariant_discharge(
        derivation or None, _primary, interface_contracts=contracts or None)
    return await _write_and_return(
        p5 / "invariant-discharge.json", result.to_dict(), ctx)


@mcp.tool()
async def interface_contracts(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Pair every recorded assumption with the callee guarantee it needs.

    audit-core collected assumptions from four producers (return-value
    assumptions, the assumption-liveness ledger, per-boundary assumptions, the
    token-compatibility matrix) and never paired one with a guarantee or
    discharged it. This turns them into (component, assume, guarantee) triples
    without re-detecting anything, then splits them two ways: an internal callee
    is checked against its own body, so one that does not establish a caller's
    assumption becomes a finding; an external callee's guarantee is
    undischargeable by definition and becomes a residual trust assumption bound
    for the p8 report. Anything undecided is surfaced, never silently
    discharged. The machine-readable guarantees double as the cross-call
    transition model invariant_discharge and Houdini consume in place of the
    opaque-call abstraction. Writes
    p5_dynamic_analysis/interface-contracts.json. (#3364)
    """
    from audit_core.phases.p5_dynamic_analysis.interface_contracts import (
        run_interface_contracts,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    composability = _upstream(
        o, "p1_fingerprinting", "composability-assumptions.json")
    value_flow = _upstream(o, "p1_fingerprinting", "value-flow.json")
    token_compatibility = _upstream(
        o, "p1_fingerprinting", "token-compatibility.json")
    assumption_liveness = _upstream(
        o, "p2_threat_modeling", "assumption-liveness.json")
    threat_model = _upstream(o, "p2_threat_modeling", "threat-model.json")
    # Auditor-authored, not phase output: absent is the normal state on a run
    # where nobody declared a callee guarantee.
    overrides = _upstream(
        o, "p5_dynamic_analysis", "interface-contract-overrides.json")
    result = run_interface_contracts(
        r,
        composability=composability or None, value_flow=value_flow or None,
        token_compatibility=token_compatibility or None,
        assumption_liveness=assumption_liveness or None,
        threat_model=threat_model or None, overrides=overrides or None,
    )
    return await _write_and_return(
        p5 / "interface-contracts.json",
        _stamped("interface_contracts", o, result.to_dict()), ctx)


@mcp.tool()
async def bridge_contracts(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Frame the cross-chain bridge interface as an assume-guarantee pair.

    The replay and ordering harnesses check two instances against each other and
    never state the interface itself as a contract, yet that is where the
    expensive cross-chain bug lives: the destination assumes more than the
    source guarantees. This pairs each packet field's destination assumption
    (what the relayer relies on without re-checking) against its source
    guarantee (what the emitting handler validates), from message-lifecycle.json
    and cross-chain-code-scan.json. A field that is neither re-checked nor
    validated is reported, and handed to the two-instance harness as the
    adversary sequence that would witness it. When the emitting handler is not
    in the audited tree the same gap becomes a residual cross-chain trust
    assumption instead of a finding. Writes
    p5_dynamic_analysis/bridge-interface-contracts.json. (#3366)
    """
    from audit_core.phases.p5_dynamic_analysis.bridge_contracts import (
        run_bridge_contracts,
    )

    _r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    lifecycle = _upstream(o, "p2_threat_modeling", "message-lifecycle.json")
    code_scan = _upstream(o, "p2_threat_modeling", "cross-chain-code-scan.json")
    oapp = _upstream(o, "p2_threat_modeling", "oapp-integration-misuse.json")
    result = run_bridge_contracts(
        message_lifecycle=lifecycle or None,
        cross_chain_code_scan=code_scan or None,
        oapp_integration=oapp or None,
    )
    return await _write_and_return(
        p5 / "bridge-interface-contracts.json",
        _stamped("bridge_contracts", o, result.to_dict()), ctx)


@mcp.tool()
async def two_instance_harness(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5 — Scaffold the two-instance adversarial cross-chain harness.

    The reorder/replay cross-chain Highs can only be checked with ≥2 instances +
    an adversarial relayer (delay/reorder/drop/duplicate/replay); a single-instance
    Foundry suite structurally cannot express them. This writes that scaffold to
    disk — a Foundry .t.sol under test/audit-core/ modelling two independent
    instances + a controllable MockRelayer and asserting the cross-instance
    invariants — with the protocol-specific deploy/codec wiring left as marked
    TODOs (scaffolded != verified). Reads cross-instance-invariants.json +
    message-catalog.json + deployment-set.json; emits a not-applicable manifest
    for a single-instance target. Writes p5_dynamic_analysis/two-instance-harness.json. (#1977)
    """
    from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
        run_two_instance_harness,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    result = run_two_instance_harness(
        r,
        cross_instance_invariants=_upstream(
            o, "p2_threat_modeling", "cross-instance-invariants.json") or None,
        message_catalog=_upstream(o, "p2_threat_modeling", "message-catalog.json") or None,
        deployment_set=_upstream(o, "p0_scoping", "deployment-set.json") or None,
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json") or None,
        # The bridge A-G mismatches (#3366): this harness is the only thing that
        # can drive the adversary sequence that would witness one, so it takes
        # them as input rather than leaving them in a sibling artifact.
        bridge_contracts=_upstream(
            o, "p5_dynamic_analysis", "bridge-interface-contracts.json") or None,
        output_dir=p5,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p5 / "two-instance-harness.json", result, ctx)


@mcp.tool()
async def halmos_check(
    repo: str,
    output_dir: str | None = None,
    target: str | None = None,
    skip_tools: bool = False,
    force: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Generate and run Halmos symbolic property tests for the protocol.

    Writes HalmosChecks.t.sol (check_* functions asserting each invariant under
    symbolic input) under test/audit-core/, runs halmos, and folds any
    counterexamples into violations and proved functions into provenProperties in
    test-results.json. Degrades gracefully when halmos is absent.

    Halmos is the FALLBACK prover. It duplicates much of Certora's coverage at a
    much higher wall-clock cost, so it is held back until Certora fails to
    deliver a verdict, and `formal_verify` escalates to it automatically when
    that happens. Calling this directly while Certora has already delivered
    returns a recorded skip rather than burning the campaign; pass force=True to
    override. (#3348)
    """
    from audit_core.phases.p5_dynamic_analysis.halmos_harness import (
        fold_into_test_results,
        run_halmos,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    inv = _formal_invariants(o)
    result = run_halmos(
        r, invariants_data=inv or None, target_name=target,
        # Raw halmos output under `raw/`, so "inspect the halmos output" is
        # actionable. (#2340)
        output_dir=p5, skip_tools=skip_tools,
        respect_primary=not force,
    )
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="halmos")


@mcp.tool()
async def certora_prep(
    repo: str,
    output_dir: str | None = None,
    target: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Scaffold a Certora CVL spec + conf and run the prover.

    Writes <Contract>.spec (rule/invariant blocks derived from the discovered
    invariants) and <Contract>.conf under certora/, then runs certoraRun and
    folds violated rules into violations and proven rules into provenProperties
    in test-results.json. Degrades gracefully (available: false) when certoraRun
    is absent or no CERTORAKEY is set; the scaffold is still written.
    """
    from audit_core.phases.p5_dynamic_analysis.certora_spec import (
        fold_into_test_results,
        run_certora,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    inv = _formal_invariants(o)
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    # p4 verdicts: a property the manual lane already recorded as NOT
    # holding is not a proof obligation. (#3429)
    mf = _upstream(o, "p4_manual_review", "findings.json")
    ui = _upstream(o, "p4_manual_review", "untested-invariants.json")
    result = run_certora(
        r, invariants_data=inv or None,
        manual_findings=mf or None,
        untested_invariants=ui or None, fingerprint=fp or None,
        # certoraRun's console output (report URL + rule verdicts) under `raw/`,
        # so the skippedReason's "inspect the Certora report" is actionable.
        # (#2340)
        target_name=target, output_dir=p5, skip_tools=skip_tools,
    )
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="certora")


@mcp.tool()
async def scribble_arm(
    repo: str,
    output_dir: str | None = None,
    target: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Derive Scribble annotations and run scribble --arm.

    Derives contract-level #invariant, #if_succeeds and #if_updated annotations
    from the discovered invariants, writes an annotated copy of the busiest
    in-scope contract under scribble/, then runs scribble --arm to produce the
    instrumented contract the existing Foundry/Echidna harness can run against.
    Folds the arm's testRun and an instrumentation note into test-results.json.
    Degrades gracefully (available: false) when scribble is absent or skip_tools
    is set; the annotated source is still written.
    """
    from audit_core.phases.p5_dynamic_analysis.scribble_instrument import (
        fold_into_test_results,
        run_scribble,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    inv = _formal_invariants(o)
    # p4 verdicts: a property the manual lane already recorded as
    # NOT holding is not a proof obligation. (#3429)
    mf = _upstream(o, "p4_manual_review", "findings.json")
    ui = _upstream(o, "p4_manual_review", "untested-invariants.json")
    result = run_scribble(
        r, invariants_data=inv or None,
        manual_findings=mf or None,
        untested_invariants=ui or None, target_name=target, skip_tools=skip_tools,
    )
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="scribble")


@mcp.tool()
async def smtcheck(
    repo: str,
    output_dir: str | None = None,
    engine: str = "chc",
    timeout: int = 0,
    skip_tools: bool = False,
    force: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1.6: Run solc's built-in SMTChecker (CHC/BMC) over the sources.

    Gathers the in-scope Solidity sources, feeds them to solc via Standard-JSON
    with the model checker enabled for the chosen engine (chc or bmc) over the
    built-in safety targets (assert, overflow, underflow, divByZero, outOfBounds,
    ...), then folds each warning into a static-analysis finding in
    p3_automated_triage/static-analysis.json. No external dependency is needed
    beyond solc itself. Degrades gracefully (available: false) when no installed
    solc satisfies the target pragma and the model checker's own 0.8.4 minimum,
    when solc was built without an SMT solver (no z3), or when skip_tools is set.

    It sits in triage rather than dynamic analysis because what it produces is
    triage: per-line overflow / underflow / divByZero / out-of-bounds /
    unreachable-assert diagnostics over the source, the same shape the other p3
    detectors emit, and useful for prioritising manual review rather than two
    phases after it. (#3313)
    """
    from audit_core.phases.p5_dynamic_analysis.smtchecker import (
        fold_into_static_analysis,
        run_smtchecker,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    result = await asyncio.to_thread(
        run_smtchecker,
        r, output_dir=p3, engine=engine, timeout=timeout, skip_tools=skip_tools,
        respect_primary=not force,
    )
    existing = _upstream(o, "p3_automated_triage", "static-analysis.json")
    sa = fold_into_static_analysis(existing or None, result)
    return await _write_and_return(p3 / "static-analysis.json", sa, ctx)


@mcp.tool()
async def formal_verify(
    repo: str,
    output_dir: str | None = None,
    tools: str | None = None,
    target: str | None = None,
    engine: str = "chc",
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Run the available EVM formal tools and merge one verdict.

    Runs whichever of the four EVM formal tools are available — Halmos, the
    Certora Prover, Scribble and solc's SMTChecker — over the protocol, loading
    the shared invariants once. tools is an optional comma-separated name filter
    (halmos,certora,scribble,smtcheck); target names the contract certora and
    scribble verify, matching certora_prep and scribble_arm (left unset, each
    picks the busiest in-scope contract and records that it did so); engine picks
    the SMTChecker engine (chc or bmc). Each tool's result is folded into
    test-results.json and a merged
    formal-verification.json summary (deduped provenProperties + violations,
    per-tool availability and proven/violation counts) is written under
    p5_dynamic_analysis/. A tool that raises or is absent degrades gracefully;
    one broken engine never fails the run.
    """
    from audit_core.phases.p5_dynamic_analysis.formal_verify import run_formal_verify

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    inv = _formal_invariants(o)
    tool_list = (
        [t.strip() for t in tools.split(",") if t.strip()] if tools else None
    )
    summary = run_formal_verify(
        r,
        tools=tool_list,
        invariants_data=inv or None,
        engine=engine,
        output_dir=o,
        skip_tools=skip_tools,
        target_name=target or "",
    )
    return await _write_and_return(p5 / "formal-verification.json", summary, ctx)


@mcp.tool()
async def mutation_test(
    repo: str,
    output_dir: str | None = None,
    max_per_file: int | None = None,
    skip_tools: bool = False,
    max_mutants: int = 100,
    campaign: bool = True,
    ctx: Context | None = None,
) -> dict:
    """Phase 5.10 — Mutation testing: measure test-suite adequacy.

    Seeds mutants across the in-scope Solidity — arithmetic/relational/logical
    operator swaps, require/assert guard removal, and boolean-literal flips — and
    reports the mutation plan (where the suite must have assertions). When a
    mutation engine (vertigo / gambit / universalmutator) is on PATH and
    skip_tools is false, it runs the engine and folds any per-mutant verdicts
    (from a mutation-verdicts.json interchange file) into a mutation score;
    surviving mutants are concrete test-adequacy gaps. Degrades gracefully with
    no engine (status "planned"). Writes p5_dynamic_analysis/mutation-results.json.

    On a Foundry target ``campaign`` (default on) executes the mutants against
    the target's own suite — patch a line, `forge test`, read the verdict off
    the exit code, restore — which is what produces a real mutation score. It
    gates on the unmutated suite being green first, because against a red suite
    every mutant reads as killed. ``max_mutants`` caps it (0 = the full plan);
    each mutant is a full test run, so the default samples. (#3348)
    """
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
        fold_into_test_results,
        run_mutation_testing,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_mutation_testing(
        r,
        scope=scope or None,
        output_dir=o,
        skip_tools=skip_tools,
        max_per_file=max_per_file,
        max_mutants=max_mutants,
        run_campaign=campaign,
    )
    await _write_and_return(p5 / "mutation-results.json", result, ctx)
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="mutation")


@mcp.tool()
async def invariant_kill_rate(
    repo: str,
    output_dir: str | None = None,
    max_mutants: int = 60,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5.10b — Mutation kill-rate of the GENERATED invariants.

    `mutation_test` scores the **target's test suite**. This scores
    **audit-core's own derived invariants**: it drives the same mutant plan
    against the compiled invariant harness and reports which invariants kill
    each mutant, an aggregate kill-rate, and a per-derivation-method breakdown.

    Unlike corpus recall (#3305) it needs no labelled ground truth, so it is
    measurable on any target at all. A mutant no invariant kills is a coverage
    gap in the **derivation** — a lead to add a family or a manual invariant —
    not a gap in the target's tests.

    Cross-checks `invariant_discharge`: a candidate discharge calls a tautology
    must kill zero mutants, and a divergence in either direction is flagged as a
    bug in one of the two passes. `gate` names which derivation methods carry a
    measured kill-rate, mirroring the #3304 false-positive-rate rule.

    Offline-first: with no forge, no compiled harness or no mutants, the plan
    and the invariants that WOULD run are still emitted and the score stays null
    (unmeasured, never zero). Writes p5_dynamic_analysis/invariant-kill-rate.json.
    (#3372)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
        run_invariant_kill_rate,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    result = run_invariant_kill_rate(
        r,
        mutation=_upstream(o, "p5_dynamic_analysis", "mutation-results.json") or None,
        suite=_upstream(o, "p5_dynamic_analysis", "invariant-suite.json") or None,
        consolidated=_upstream(
            o, "p5_dynamic_analysis", "invariants-consolidated.json") or None,
        derivation=_upstream(
            o, "p5_dynamic_analysis", "invariant-derivation.json") or None,
        discharge=_upstream(
            o, "p5_dynamic_analysis", "invariant-discharge.json") or None,
        max_mutants=max_mutants,
        skip_tools=skip_tools,
        output_dir=p5,
    )
    return await _write_and_return(
        p5 / "invariant-kill-rate.json",
        _stamped("invariant_kill_rate", o, result.to_dict()), ctx)


@mcp.tool()
async def gas_dos_test(
    repo: str,
    output_dir: str | None = None,
    block_gas_limit: int = 30_000_000,
    max_hotspots: int = 200,
    gas_regression_tolerance_pct: float = 1.0,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5.11 — Dynamic gas & DoS testing.

    Statically finds gas-scaling / DoS hotspots in the in-scope Solidity —
    unbounded loops over caller-growable collections, external calls inside loops
    (push-payment DoS), per-iteration storage writes, and uncapped array growth —
    classified by growth class and ranked. Scaffolds a Foundry gas-scaling
    harness, and when a gas-curves.json interchange file is present folds the
    measured curves into a projected DoS threshold (input size at which gas
    crosses a fraction of the block limit). Degrades gracefully with no forge.
    Writes p5_dynamic_analysis/gas-dos.json.
    """
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import (
        fold_into_test_results,
        run_gas_dos_testing,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_gas_dos_testing(
        r,
        scope=scope or None,
        output_dir=o,
        skip_tools=skip_tools,
        block_gas_limit=block_gas_limit,
        # The CLI exposes both knobs; without them here an agent-driven run was
        # silently pinned to the 1.0% default, so a request for a stricter gate
        # was unrepresentable and a 0.8% growth reported `regressions=0`. (#2332)
        max_hotspots=max_hotspots,
        gas_regression_tolerance_pct=gas_regression_tolerance_pct,
    )
    await _write_and_return(p5 / "gas-dos.json", result, ctx)
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="gas-dos")


@mcp.tool()
async def incentive_sim(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5D — incentive / agent-strategy simulation (bug class 22).

    The offline analogue of the 4.5 economic tooling, and the only Phase-5 tier
    that reaches class 22 (where the violation is a profit, not an assertion).
    Searches the templated class-22 strategies (first-mover exit, reflexive
    collateral, cost-of-corruption, reward gaming, unsustainable tokenomics)
    against the target's fingerprint and threat model, and surfaces any where an
    actor's best response beats the honest baseline. Surfaces candidates for the
    4.5 review lane; does not prove severity. Writes
    p5_dynamic_analysis/incentive-simulation.json and folds candidates into
    test-results.json.
    """
    from audit_core.phases.p5_dynamic_analysis.incentive_simulation import (
        fold_into_test_results,
        run_incentive_simulation,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    result = run_incentive_simulation(
        r,
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json") or None,
        actors=_upstream(o, "p1_fingerprinting", "actors.json") or None,
        value_flow=_upstream(o, "p1_fingerprinting", "value-flow.json") or None,
        invariants=_upstream(o, "p2_threat_modeling", "invariants.json") or None,
        threat_model=_upstream(o, "p2_threat_modeling", "threat-model.json") or None,
        output_dir=o,
        skip_tools=skip_tools,
    )
    await _write_and_return(p5 / "incentive-simulation.json", result, ctx)
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="incentive-sim")


@mcp.tool()
async def fork_test(
    repo: str,
    output_dir: str | None = None,
    rpc_url: str = "",
    fork_block: int = 0,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5.2 — Fork testing.

    Scaffolds a mainnet-fork test harness seeded from the engagement's on-chain
    context (scope addresses, deployment set, value-flow integrations) and
    enumerates fork scenarios (oracle-staleness, liquidation-at-real-price,
    proxy-upgrade, integration-drift). Deterministic — RPC URL and block are
    inputs; no live calls. Writes p5_dynamic_analysis/fork-testing.json.
    """
    from audit_core.phases.p5_dynamic_analysis.fork_testing import (
        fold_into_test_results,
        run_fork_testing,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    scope = _upstream(o, "p0_scoping", "scope.json")
    dset = _upstream(o, "p0_scoping", "deployment-set.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    result = run_fork_testing(
        scope or None, deployment_set=dset or None, value_flow=vf or None,
        output_dir=o, repo=r, skip_tools=skip_tools,
        rpc_url=rpc_url, block_number=fork_block,
    )
    await _write_and_return(p5 / "fork-testing.json", result, ctx)
    existing_tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    tr = fold_into_test_results(existing_tr or None, result)
    return await _write_and_return(
        p5 / "test-results.json", tr, ctx,
        own_tool="fork-test")


@mcp.tool()
async def test_results(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5C — Manual dynamic analysis: collect and aggregate test results from all lanes.

    When the target is a Foundry project and ``forge`` is on PATH, this also runs
    the generated ``test/audit-core`` invariant suite under Foundry's built-in
    stateful invariant fuzzer as the baseline property-fuzzing campaign — no
    Echidna/Medusa/Halmos required. Pass ``skip_tools`` to collect only
    pre-existing result files without running that campaign.
    """
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        preserve_sibling_summaries,
        run_manual_dynamic_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    tw = _upstream(o, "p5_dynamic_analysis", "test-workspace.json")
    prior_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    findings = _upstream(o, "p4_manual_review", "findings.json")
    untested = _upstream(o, "p4_manual_review", "untested-invariants.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    # framework lives on environment.json / scope.json, not the fingerprint (#1113)
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_manual_dynamic_analysis(
        r, tw,
        findings=findings or None,
        untested_invariants=untested or None,
        fingerprint=fp or None,
        output_dir=p5,
        environment=env or None,
        scope=scope or None,
        skip_tools=skip_tools,
    )
    from audit_core.dyn_dedupe import same_observation_hints

    # Merge hints go on the document as written (#3767); a no-op without the key.
    return await _write_and_return(
        p5 / "test-results.json",
        same_observation_hints(
            preserve_sibling_summaries(prior_results, result.to_dict()), output_dir=p5),
        ctx)


# ── Phase 6 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def exploit_prep(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6A — Exploit prep: candidates with economics templates.

    """
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    findings = _upstream(o, "p4_manual_review", "findings.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    # p4→p6 promotion edges: the auditor's promoted candidates (#1257) and the
    # gradeable suspicious sites (#1965) both become exploit candidates so neither
    # is dropped before the report.
    rc = _upstream(o, "p4_manual_review", "exploit-candidates.json")
    ss = _upstream(o, "p4_manual_review", "suspicious-sites.json")
    # p2→p6: a design-level counterexample is the outline of a PoC (#2088, wired
    # by #3362). Empty on every run without a model checker installed.
    dmc = _upstream(o, "p2_threat_modeling", "design-model-check.json")
    # p5→p6: a two-instance cross-chain break reaches the candidate stream
    # attributed to the Sigma-invariant it broke, not as an anonymous property
    # failure. (#3370)
    tih = _upstream(o, "p5_dynamic_analysis", "two-instance-harness.json")
    # p5→p6: a reference-implementation differential divergence is a proven
    # arithmetic bug carrying a runnable pocSeed. Empty when scaffolded/absent.
    # (#3371, #3307)
    refd = _upstream(o, "p5_dynamic_analysis", "reference-differential.json")
    result = run_automated_exploit_prep(
        r, findings, test_results, actors, tm, scope, atk,
        output_dir=p6, fingerprint=fp,
        review_candidates=rc or None, suspicious_sites=ss or None,
        design_model_check=dmc or None,
        two_instance_harness=tih or None,
        reference_differential=refd or None,
    )
    # GATE_DEGRADE anchored on p4 findings.json (#3402): stamped only when p4
    # never ran, never for a single-chain audit that skipped the harness.
    return await _write_and_return(
        p6 / "exploit-prep.json",
        _stamped("exploit_prep", o, result.to_dict()), ctx)


@mcp.tool()
async def exploit_validation(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6B — Exploit validation: red team checklists, compilation, incentive screens."""
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    ep = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    # p4's LIVE candidate records. `exploit-prep.json` is a frozen copy taken
    # when 6A ran, so a `promote_to_exploit_candidate --poc-path` issued after
    # it could never reach the validator. (#3662, the 6B half of #3531)
    rc = _upstream(o, "p4_manual_review", "exploit-candidates.json")
    result = run_semi_automated_validation(
        r, ep, tm, scope, output_dir=p6, skip_tools=skip_tools,
        review_candidates=rc,
        actors=_upstream(o, "p1_fingerprinting", "actors.json"),
        economics=_upstream(o, "p6_exploit_development", "economic-modeling.json"),
    )
    return await _write_and_return(p6 / "exploit-validation.json", result.to_dict(), ctx)


@mcp.tool()
async def validated_findings(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6C — Validated findings: promote candidates, assemble validated-findings.json."""
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        run_manual_exploit_development,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    ep = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    ev = _upstream(o, "p6_exploit_development", "exploit-validation.json")
    # p4 findings.json carries the severity every candidate's `sourceId` points
    # at, and none of it used to reach the artefact. (#3439)
    mf = _upstream(o, "p4_manual_review", "findings.json")
    # The LIVE candidate records: exploit-prep.json is a frozen copy taken when
    # 6A ran, so a `promote_to_exploit_candidate` issued afterwards had no route
    # to the promotion gate. (#3531)
    rc = _upstream(o, "p4_manual_review", "exploit-candidates.json")
    result = run_manual_exploit_development(
        r, ep, ev, manual_findings=mf or None, review_candidates=rc or None,
        output_dir=p6)
    return await _write_and_return(p6 / "validated-findings.json", result.to_dict(), ctx)


@mcp.tool()
async def economic_modeling(
    repo: str,
    attacker_capital: str | None = None,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6D — Economic modeling: profitability, liquidation cascades, governance cost, MEV, token emission.

    Runs five quantitative economic analysis modules plus two tool integrations:
      6D.1 Attack Profitability Calculator — per-candidate cost/profit vs TVL
      6D.2 Liquidation Cascade Modeling   — oracle-driven cascade scenarios
      6D.3 Governance Attack Cost         — quorum acquisition cost vectors
      6D.4 MEV Extraction Profitability   — sandwich/frontrun/liquidation sizing
      6D.5 Token Emission Impact          — inflation/dilution/sustainability
      6D.6 crytic/properties Detection    — ERC-20/721/4626 invariant harnesses
      6D.7 radCAD Simulation Scaffold     — parameter sweep simulation script

    Writes economic-modeling.json and scaffolds ERC harnesses and radCAD script.
    Requires exploit-prep.json, value-flow.json, fingerprint.json, threat-model.json, scope.json.

    attacker_capital declares what the attacker is assumed to hold, as raw units
    or Solidity literals: "10 ether, 0x<token>=5000e6". exploit_validation rejects
    a PoC that deals itself more. It is kept across re-runs until set again.
    """
    from audit_core.phases.p6_exploit_development.economic_modeling import (
        run_economic_modeling,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    ep = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_economic_modeling(
        r, ep, vf, fp, tm, scope, output_dir=p6, attacker_capital=attacker_capital)
    return await _write_and_return(p6 / "economic-modeling.json", result.to_dict(), ctx)


@mcp.tool()
async def chora_sweep(
    repo: str,
    market: str | None = None,
    runs: int = 4000,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6D — Chora sweep: bad debt over many blocks from oracle lag, auctions and waiting liquidators.

    Applies when the target has a price oracle together with collateral factors
    or liquidations, or a bonding curve. Needs chora-market.json with values read
    from the target; without it, writes chora-market.template.json and lists what
    is missing. Simulates thousands of seeds and writes the first failing run as
    a Foundry test in the target's test/ folder.

    status ``reproduced``: the test passed on the target's contracts (a
    ``candidate``). ``model_result``: only the model shows it (a ``lead``, no
    finding). ``none``, ``needs-market``, ``not-applicable``, ``failed``.

    Writes chora-sweep.json.
    """
    from audit_core.phases.p6_exploit_development.chora_sweep import run_chora_sweep

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    result = await asyncio.to_thread(
        run_chora_sweep, r, p6, market=Path(market) if market else None, runs=runs, skip_tools=skip_tools)
    return await _write_and_return(p6 / "chora-sweep.json", result, ctx)


@mcp.tool()
async def profitability_ledger(
    repo: str,
    output_dir: str | None = None,
    safety_factor: float = 1.0,
    rpc: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6.3 — Profitability ledger: attack-cost vs attack-profit per trust assumption.

    Converts economic gaps that are undecidable *as prose* into checkable
    inequalities. For each declared trust assumption / attack a pluggable
    estimator computes ``(attack_cost, attack_profit, margin)`` from upstream
    artefacts (value-flow, fingerprint, scope config) and, when available,
    on-chain values via ``cast`` (offline → parametric defaults at lower
    confidence). A row is flagged when it was priced at all and
    ``attack_profit >= attack_cost * safety_factor``; a row whose inputs were
    never quantified is counted in ``undeterminedCount`` and never flagged.

    Writes profitability-ledger.json. Reads value-flow.json, fingerprint.json,
    and scope.json (for an optional ``economics`` params block).
    """
    from audit_core.phases.p6_exploit_development.profitability_ledger import (
        run_profitability_ledger,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    config = _upstream(o, "p0_scoping", "scope.json")
    # See the CLI counterpart: the per-candidate estimator was fed {} on every
    # run because no wrapper loaded this artefact. (#3689)
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    result = run_profitability_ledger(
        vf or None, fp or None, config or None,
        repo=r, safety_factor=safety_factor, rpc=rpc, skip_tools=skip_tools,
        validated_findings=validated or None,
    )
    return await _write_and_return(p6 / "profitability-ledger.json", result, ctx)


@mcp.tool()
async def exploit_frontier(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7E — Pareto frontier over the exploit set (profit, capital, detectability).

    **Ranking, so it runs in p7**, beside `economic_optimum` (#3546). The
    clearest case for co-location is a griefing finding: deciding that "net
    profit" is the wrong frame for it, and that it should be scored on value
    DENIED instead, is a severity judgement. Made in p6 it is a ranking artefact
    nobody reads; made in p7 it is the justification line that ships.

    `optimal_exploit_chains` and `economic_optimum` scalarize to net profit and
    return one winner. This returns the whole non-dominated set, so the reader
    sees the trade-off surface instead of one arbitrary point on it: the biggest
    payout, the one that needs the least capital, and the quietest, all at once.

    Profit and capital are measured, from the profitability ledger.
    Detectability is NOT measured anywhere in the pipeline, so it is a structural
    proxy over the chain's own steps and every row carries the basis for its
    score. A chain with no ledger row is reported as unranked, never priced at
    zero, because a free attack dominates every real one -- and so is one whose
    ledger row is UNDETERMINED, whose two figures are unset defaults rather
    than measurements; `unpricedCount` says how many were excluded that way.
    (#3706) Writes
    p7_severity_triage/exploit-frontier.json -- #3546 moved the tool to p7,
    where ranking belongs, and its OUTPUT DIRECTORY stayed in p6. A p7 tool
    writing into p6's directory means a run that stopped at p6 has a p7
    artefact, and one that reached p7 has its ranking filed under the phase
    that produced the evidence rather than the phase that ranked it. Its
    inputs stay p6 by design: p7 ranks what p6 measured. (#3548)
    """
    from audit_core.phases.p6_exploit_development.exploit_frontier import (
        run_exploit_frontier,
    )

    _, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    chains = _upstream(o, "p6_exploit_development", "exploit-chains.json")
    ledger = _upstream(o, "p6_exploit_development", "profitability-ledger.json")
    # A PoC-proven single-step finding is on the exploit frontier too. (#3546)
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    result = run_exploit_frontier(
        chains or None, ledger or None, validated or None, audit_dir=o)
    return await _write_and_return(
        p7 / "exploit-frontier.json",
        _stamped("exploit_frontier", o, result.to_dict()), ctx)


@mcp.tool()
async def economic_optimum(
    repo: str,
    output_dir: str | None = None,
    capital_budget_usd: float = 1_000_000.0,
    ctx: Context | None = None,
) -> dict:
    """Phase 7D — Optimal attack portfolio under a capital budget, via Logos.

    **Ranking, so it runs in p7.** Severity is impact × likelihood, and
    profitability IS likelihood for a rational attacker, so a portfolio ranking
    is one of the two axes p7 already scores on rather than a separate output.
    In p6 it sat one phase away from its only consumer, which split ranking
    across two phases so neither had the whole picture. `economic_modeling` and
    `profitability_ledger` stay in p6: net profitability needs attacker capital,
    gas profile and flash-loan availability, none concrete until the PoC exists.
    Model the economics where the PoC is; rank on them where severity is.
    (#3546)

    Where profitability-ledger.json scores each attack independently, this solves
    the knapsack: pick the subset of positive-margin attacks that maximises total
    net profit subject to the attacker's capital budget — flash-loanable attacks
    exempt from the constraint (their principal is borrowed within the tx). Reads
    profitability-ledger.json. No-ops with a skippedReason when Logos is absent.
    Writes p7_severity_triage/economic-optimum.json -- the output directory
    followed the tool when #3546 moved it to p7. Reads p6's ledger, which is
    the point: rank in p7 on what p6 measured. (#3548, #2012)
    """
    from audit_core.phases.p6_exploit_development.economic_portfolio_asp import (
        run_economic_portfolio,
    )

    _, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    ledger = _upstream(o, "p6_exploit_development", "profitability-ledger.json")
    result = run_economic_portfolio(
        ledger or None, capital_budget_usd=capital_budget_usd)
    return await _write_and_return(
        p7 / "economic-optimum.json", result.to_dict(), ctx)


@mcp.tool()
async def economic_attack_paths(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.15 — Economic attack-path search (sized multi-step paths).

    **Hypothesis generation, so it runs in p2** beside `adversary_hypotheses`
    and `attack_scenarios`. It enumerates WHICH economic attack shapes apply to
    a target, and that is an input to deciding which findings get a PoC — in p6
    it arrived after the decision it should inform and could only confirm
    choices already made. On one target the two Criticals were mint-from-nothing
    and post-maturity mint-then-redeem, neither a price-manipulation shape, and
    that character of the protocol was discovered by building the PoCs rather
    than recorded before p5 and p6 were planned. (#3545)

    `validated_findings` is therefore **optional and phase-dependent**: absent in
    the p2 run, where the enumeration comes from value-flow and fingerprint
    alone. A later re-run, after p6 has produced PoCs, additionally ingests
    their measured balance deltas as a value sink (#3533) — the same
    enumerate-then-drive shape p2's invariants have with p5's fuzz campaign. The
    artefact lands under p2_threat_modeling/ with the tool: it used to stay in
    p6, so a run that stopped after p2 grew a `p6_exploit_development/`
    directory holding one file, which `validate` counts as p6 having partly
    run. Its p7 consumer (`severity_prep`) reads the new location and falls
    back to the old, so an existing run still resolves. (#3548)

    Extracts economic capabilities (flash-loan surface, manipulable price,
    reentrancy re-entry, mint lever, drainable value sink) from the upstream
    artefacts, then evaluates attack-pattern templates (e.g. flash-loan → move a
    price → extract) — sizing the manipulation to *maximise net profit*:
    ``net(x) = gross(x) − flash_fee(x) − gas − slippage(x)``, solved by a
    deterministic golden-section search. Emits ranked profitable paths with a
    profit breakdown, a severity (Critical for theft/drain/insolvency), a
    confidence, cross-refs to source findings, and a fail-by-default PoC scaffold
    per path.

    Offline-first: with no economics params it degrades to documented default
    pool depths / capacities at low confidence. Writes
    p2_threat_modeling/economic-attack-paths.json (+ economic-paths/ PoC
    scaffolds). Reads value-flow.json, fingerprint.json, validated-findings.json,
    and scope.json (for an optional ``economics`` params block).
    """
    from audit_core.phases.p6_exploit_development.economic_paths import (
        run_economic_paths,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    config = _upstream(o, "p0_scoping", "scope.json")
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    findings = validated.get("findings") if isinstance(validated, dict) else None
    result = run_economic_paths(
        vf or None, fp or None, config or None,
        findings if isinstance(findings, list) else None,
        output_dir=p2,
    )
    return await _write_and_return(p2 / "economic-attack-paths.json", result, ctx)


@mcp.tool()
async def prepare_author_fields(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6C — prepare the author-field drafting tasks (MCP prepare step).

    The six ValidatedFinding author fields (rootCause, impact, preconditions,
    callSequence, invariantViolated, redTeamReason) are the ones the auditor
    hand-fills. This tool assembles one drafting *task* per finding that still
    has an empty author field — its metadata, PoC scaffold, economics, access
    signals, the matched p5 violation, and source pointers — plus the target
    schema and instructions. The framework does NOT call an LLM: **you (the
    connected agent) reason over each task**, read the referenced source in the
    repo, and then call ``apply_author_field_proposals`` with your drafts.

    Deterministic and offline-safe. Writes author-field-tasks.json. Reads
    validated-findings.json and test-results.json.
    """
    from audit_core.phases.p6_exploit_development.author_proposals import (
        prepare_author_field_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    result = prepare_author_field_tasks(
        validated, test_results, output_dir=p6, repo=r)
    return await _write_and_return(p6 / "author-field-tasks.json", result, ctx)


@mcp.tool()
async def apply_author_field_proposals(
    repo: str,
    proposals: list,
    replace: bool = False,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6C — apply your drafted author fields (MCP apply step).

    Merges the author-field proposals you produced (from prepare_author_fields)
    into validated-findings.json — filling only empty fields and never clobbering
    a value the auditor already authored — and records what was applied/skipped
    for the audit trail. *proposals* is a list of objects, each
    ``{"findingId": "...", "rootCause": "...", "impact": "...", "preconditions":
    [...], "callSequence": [...], "invariantViolated": "...", "redTeamReason":
    "..."}`` (include only the fields you drafted).

    *replace* allows correcting a field already filled; off by default, and the
    prior value is kept in the receipt so the correction stays reviewable.
    Use it when a value is known to be WRONG — a framework-transposed body, a
    write-up filed against the wrong finding — not to redraft on preference.

    Writes the merged validated-findings.json and author-field-proposals.json.
    """
    from audit_core.phases.p6_exploit_development.author_proposals import (
        apply_author_field_proposals as _apply,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    validated = require_apply_input("apply_author_field_proposals", o)
    result = _apply(validated, proposals, replace=replace, output_dir=p6)
    return await _write_and_return(
        p6 / "author-field-proposals.json", result["apply"], ctx
    )


@mcp.tool()
async def prepare_finding_proposals(
    repo: str,
    output_dir: str | None = None,
    max_tasks: int = 40,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — prepare finding-proposal tasks from the review work-queue (MCP
    prepare step).

    Manual review is 40-60% of an audit; 4A/4B build a risk-ordered work-queue
    (review-prep.synthesisLeads) and a 12-objective attack checklist
    (review-workspace.attackChecklist) but leave every finding cell empty. This
    tool turns the highest-priority leads and the relevant checklist cells into
    ordered *tasks* (a code target + objective + the 4A/4B context) plus the
    Finding schema and instructions. The framework does NOT call an LLM: **you
    (the connected agent) read the source for each task**, then call
    ``apply_finding_proposals`` with your proposed findings.

    Deterministic and offline-safe. Writes finding-proposal-tasks.json. Reads
    review-prep.json and review-workspace.json.
    """
    from audit_core.phases.p4_manual_review.finding_proposals import (
        prepare_finding_proposal_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    prep = _upstream(o, "p4_manual_review", "review-prep.json")
    workspace = _upstream(o, "p4_manual_review", "review-workspace.json")
    result = prepare_finding_proposal_tasks(
        prep, workspace, max_tasks=max_tasks, output_dir=p4,
        # Validate the anchors this step inherits. (#3521)
        scope=_upstream(o, "p0_scoping", "scope.json"),
        # Read only by the typed pre-score, which is off without a key. (#3916)
        repo=r,
        threat_model=_upstream(o, "p2_threat_modeling", "threat-model.json"),
    )
    return await _write_and_return(p4 / "finding-proposal-tasks.json", result, ctx)


@mcp.tool()
async def apply_finding_proposals(
    repo: str,
    proposals: list | dict,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — apply your proposed findings into findings.json (MCP apply step).

    Writes each proposal (from prepare_finding_proposals) into findings.json with
    ``status="proposed"`` — idempotently, and **never overwriting a finding the
    auditor has already confirmed** at the same (file, line, title). A proposal
    with ``kind="suspicious-site"`` routes to suspicious-sites.json instead.
    *proposals* is a list of objects, each ``{"title": "...", "file": "...",
    "line": N, "description": "...", "hypothesis": "...", "severity": "...",
    "riskCluster": "...", "needsPoc": bool, ...}``. A single bare proposal
    object, or a ``{"proposals": [...]}`` wrapper, is accepted too — the
    parameter was typed ``list``, so pydantic rejected both shapes with a
    ToolError before ``_normalise_proposals`` (which handles all three, and its
    "nothing found" sentinel) ever ran, leaving that tolerance reachable only
    from the CLI. (#1924, #2433)

    Writes the merged findings.json (+ suspicious-sites.json) and
    finding-proposals-applied.json (audit trail).
    """
    from audit_core.phases.p4_manual_review.finding_proposals import (
        apply_finding_proposals as _apply_fp,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    require_apply_input("apply_finding_proposals", o)
    # *repo* feeds only the typed "same bug?" dedup, off without a key. (#3918)
    result = _apply_fp(proposals, output_dir=p4, repo=r)
    return await _write_and_return(
        p4 / "finding-proposals-applied.json", result, ctx
    )


@mcp.tool()
async def prepare_invariant_expressions(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2E — prepare invariant-expression tasks (MCP prepare step).

    Phase 5 can only compile an invariant that carries a machine-checkable
    ``expression``, and Phase 2 writes prose. Nothing in the pipeline ever asked
    for that field, so measured across ten engagements 983 invariants carried 2
    expressions and the fuzz campaigns decided nothing. This emits one task per
    invariant that has no expression, with its description, category, locus and
    the target's public members. The framework does NOT call an LLM: **you (the
    connected agent) write the Solidity** and call
    ``apply_invariant_expressions``. Writes invariant-expression-tasks.json.
    Reads invariants.json.
    """
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        prepare_invariant_expression_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    invariants = _upstream(o, "p2_threat_modeling", "invariants.json")
    # Each task resolves the members of the contract ITS OWN locus names.
    # `fingerprint.primaryContract` used to decide that for the whole run, so
    # on an eleven-root monorepo all 36 tasks carried one package's members
    # and named nothing that exists on the other ten. (#3745)
    result = prepare_invariant_expression_tasks(
        invariants, repo=r, output_dir=p2,
    )
    return await _write_and_return(
        p2 / "invariant-expression-tasks.json", result, ctx
    )


@mcp.tool()
async def apply_invariant_expressions(
    repo: str,
    proposals: list,
    output_dir: str | None = None,
    replace: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2E — apply your proposed invariant expressions (MCP apply step).

    Writes ``expression`` onto the matching invariants.json records. *proposals*
    is a list of ``{"invariantId": "...", "expression": "...",
    "expressionLang": "solidity"}``. An empty expression is skipped, not
    written, so having nothing to say cannot erase a real one. Phase 5 compiles
    each and drops what does not build.

    An id ``spec_reconstruction`` never emitted is RECORDED as a new invariant
    when the proposal also carries a ``statement`` (and optionally ``category``
    and ``related``), marked ``source: auditor-derived``. Without that the
    recordable invariant set was capped at whatever the automated extractor
    found, which is the weaker of the two. (#3472)

    *replace* allows correcting an expression already present; off by default,
    because the one the auditor wrote is the accountable version. The prior
    expression is recorded in the receipt rather than dropped.
    """
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        apply_invariant_expressions as _apply_ie,
    )

    r, o = _resolve(repo, output_dir)
    invariants = require_apply_input("apply_invariant_expressions", o)
    if (gated := _gate_phase("invariant_expressions_apply", o)) is not None:
        return gated
    p2 = o / "p2_threat_modeling"
    result = _apply_ie(invariants, proposals, replace=replace, output_dir=p2)
    return await _write_and_return(
        p2 / "invariant-expression-apply.json", result, ctx
    )


@mcp.tool()
async def prepare_untested_invariant_expressions(
    repo: str,
    target_type: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — prepare expression tasks for the p4 invariants (prepare step).

    The Phase-4 twin of `prepare_invariant_expressions`. A review lane records
    an invariant only after understanding the code well enough to know what
    would break it, so these are the highest-value properties in the pipeline —
    and every one of them reached Phase 5 as prose, because nothing ever asked
    for the Solidity. Phase 2 has this cycle and reached 70 of 72; Phase 4 had
    none and reached 0 of 20.

    Emits one task per recorded invariant with no `expression`, carrying its
    description, category, locus and the target's public members. The framework
    makes NO LLM call: **you write the Solidity** and call
    `apply_untested_invariant_expressions`. Writes
    untested-invariant-expression-tasks.json. Reads untested-invariants.json.
    (#3705)
    """
    from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
        TASKS_FILE,
        prepare_untested_invariant_expression_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    untested = _upstream(o, "p4_manual_review", "untested-invariants.json")
    # Per-task resolution from the lane's own `source`; *target_type* now only
    # covers an invariant that records no source at all. (#3745)
    result = prepare_untested_invariant_expression_tasks(
        untested, repo=r, fallback_contract=str(target_type or ""),
        output_dir=p4,
    )
    return await _write_and_return(p4 / TASKS_FILE, result, ctx)


@mcp.tool()
async def apply_untested_invariant_expressions(
    repo: str,
    proposals: list,
    output_dir: str | None = None,
    replace: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — apply your proposed expressions onto the p4 invariants.

    *proposals* is a list of `{"invariantId": "UI-001", "expression": "..."}`.
    An empty expression is skipped, not written, so having nothing to say cannot
    erase a real one; add `notes` to record WHY a property cannot be stated in
    code, which is an honest untested rather than a silent one. An id no lane
    recorded is inserted as a new invariant when the proposal also carries a
    `statement`.

    *replace* allows correcting an expression already present; off by default,
    because the reviewer's is the accountable version. The prior expression is
    kept in the receipt. (#3705)
    """
    from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
        APPLY_FILE,
    )
    from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
        apply_untested_invariant_expressions as _apply_uie,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    require_apply_input("apply_untested_invariant_expressions", o)
    result = _apply_uie(p4, proposals, replace=replace)
    return await _write_and_return(p4 / APPLY_FILE, result, ctx)


@mcp.tool()
async def prepare_severity_decisions(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7C — prepare severity-decision tasks (MCP prepare step).

    Assembles one task per finding carrying the 7A prep signals (rubric, typical
    severity, calibrated confidence, triage pre-fills) and the 7B calibration
    signals (severity suggestion, chain detection + rationale, condition
    annotation, design-vs-impl, warnings). The framework does NOT call an LLM: **you (the
    connected agent) weigh the signals** and call ``apply_severity_decisions``
    with a proposed finalSeverity + justification per findingId. Writes
    severity-decision-tasks.json. Reads severity-prep.json, severity-calibration.json.
    """
    from audit_core.phases.p7_severity_triage.severity_proposals import (
        prepare_severity_decision_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    sp = _upstream(o, "p7_severity_triage", "severity-prep.json")
    sc = _upstream(o, "p7_severity_triage", "severity-calibration.json")
    # `apply` matches against triaged-findings.json, so a record that reached
    # the graded ledger by another route got no task. Union its ids in. (#3444)
    tf = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    # The schema hint's `finalSeverity` list comes from the ENGAGEMENT's rubric.
    # Hardcoded, it offered a Low tier Code4rena does not have and omitted the
    # QA label the framework itself writes there. (#3610)
    scope = _upstream(o, "p0_scoping", "scope.json")
    platform = str(
        ((scope or {}).get("engagement") or {}).get("platform")
        or (scope or {}).get("platform") or "").strip().lower()
    result = prepare_severity_decision_tasks(
        sp, sc, triaged_findings=tf or None, platform=platform, output_dir=p7,
        repo=r)
    return await _write_and_return(p7 / "severity-decision-tasks.json", result, ctx)


@mcp.tool()
async def apply_severity_decisions(
    repo: str,
    proposals: list,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7C — apply your proposed final severities (MCP apply step).

    Writes finalSeverity / justification / overrides onto the matching
    triaged-findings.json records (free-form keys the 7C merge preserves), never
    overwriting a finalSeverity the auditor already set. *proposals* is a list of
    ``{"findingId": "...", "finalSeverity": "...", "justification": "...",
    "overrides": [...]}``, or an object keyed by findingId; either may be
    wrapped under a "proposals" key. A payload no shape can read is an ERROR,
    not an empty apply: an unrecognised wrapper used to return
    `applied: 0, skipped: 0` with no diagnostic. (#3445)
    """
    from audit_core.phases.p7_severity_triage.severity_proposals import (
        apply_severity_decisions as _apply_sd,
    )

    r, o = _resolve(repo, output_dir)
    triaged = require_apply_input("apply_severity_decisions", o)
    if (gated := _gate_phase("severity_decisions_apply", o)) is not None:
        return gated
    p7 = o / "p7_severity_triage"
    try:
        result = _apply_sd(triaged, proposals, output_dir=p7)
    except ValueError as exc:
        return {"error": str(exc), "applied": [], "appliedCount": 0}
    return await _write_and_return(
        p7 / "severity-decisions-applied.json", result["apply"], ctx
    )


@mcp.tool()
async def prepare_report_writeups(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8C — prepare report-writeup tasks (MCP prepare step).

    Assembles one task per report finding (its severity, classification,
    affected code, root cause, PoC) plus a ``summary`` task (report meta +
    severity mix) with the target prose fields (title/impact/description/
    attackScenario/recommendation, executiveSummary/systemOverview). The
    framework does NOT call an LLM: **you (the connected agent) draft the prose**
    and call ``apply_report_writeups``. Writes report-writeup-tasks.json. Reads
    report-prep.json.
    """
    from audit_core.phases.p8_reporting.report_proposals import (
        prepare_report_writeup_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    report_prep = _upstream(o, "p8_reporting", "report-prep.json")
    result = prepare_report_writeup_tasks(report_prep, output_dir=p8)
    return await _write_and_return(p8 / "report-writeup-tasks.json", result, ctx)


@mcp.tool()
async def apply_report_writeups(
    repo: str,
    proposals: list | None = None,
    proposals_path: str | None = None,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8C — apply your drafted report prose (MCP apply step).

    Fills only *blank* prose fields on the matching report.json findings (and the
    executive summary / overview), never overwriting prose the auditor wrote.
    Requires an existing report.json (run report_write first). *proposals* is a
    list keyed by report finding id (and ``{"id": "summary", ...}`` for the
    executive summary).

    **Pass `proposals_path` for a real payload.** Write-ups are the longest text
    the pipeline produces — impact, root cause, PoC narrative and remediation per
    finding — so a 38-proposal set is ~58 KB, which is normal size rather than an
    outlier. Inlining that in one turn made this tool unusable for its own
    primary use case; a path never crosses the turn boundary. When both are
    given, the file wins. (#3540)
    """
    import json as _json

    from audit_core.phases.p8_reporting.report_proposals import (
        apply_report_writeups as _apply_rw,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    if proposals_path:
        path = Path(proposals_path)
        if not path.is_absolute():
            path = r / path
        try:
            proposals = _json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return {"error": f"could not read proposals_path {path}: {exc}"}
    if proposals is None:
        return {"error": "pass proposals (inline) or proposals_path (a file)"}
    report = require_apply_input("apply_report_writeups", o)
    result = _apply_rw(report, proposals, output_dir=p8, repo=r)
    return await _write_and_return(
        p8 / "report-writeups-applied.json", result["apply"], ctx
    )


@mcp.tool()
async def prepare_rootcause_verdicts(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 9 — prepare fix-review tasks (MCP prepare step).

    Assembles one task per fixed finding carrying the fix diff (git show of the
    fix commit), the finding's rootCause (from triaged-findings), and the PoC
    re-run result. The framework does NOT call an LLM: **you (the connected
    agent) judge whether each fix addresses the root cause or only the symptom**
    and call ``apply_rootcause_verdicts``. Writes rootcause-verdict-tasks.json.
    Reads remediation.json and triaged-findings.json.
    """
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        prepare_rootcause_verdict_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    remediation = _upstream(o, "p9_remediation", "remediation.json")
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    result = prepare_rootcause_verdict_tasks(
        remediation, triaged, repo=r, skip_tools=skip_tools, output_dir=p9,
    )
    return await _write_and_return(p9 / "rootcause-verdict-tasks.json", result, ctx)


@mcp.tool()
async def apply_rootcause_verdicts(
    repo: str,
    proposals: list,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 9 — apply your fix-review verdicts (MCP apply step).

    Records ``{rootCauseVerdict, rootCauseRationale}`` per finding in a durable
    rootcause-verdicts.json overlay, never overwriting an existing verdict. This
    is corroborating evidence for the auditor's remediation statuses; it does not
    change the derived accept/reject. *proposals* is a list of
    ``{"findingId": "...", "rootCauseVerdict": "fixed-root-cause|symptom-only|
    new-issue", "rootCauseRationale": "..."}``.
    """
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        apply_rootcause_verdicts as _apply_rcv,
    )

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    require_apply_input("apply_rootcause_verdicts", o)
    result = _apply_rcv(proposals, output_dir=p9)
    return await _write_and_return(p9 / "rootcause-verdicts.json", result, ctx)


@mcp.tool()
async def prepare_refutations(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6 — prepare self-refutation tasks (MCP prepare step).

    Assembles one task per "safe/benign" conclusion the pipeline committed —
    discarded candidates, findings downgraded to Low/Info or design-issue, prose
    that argued a finding benign/griefing/not-profitable, and 0-violation
    "verified-safe" fuzz runs — each carrying the claim and asking you to
    **falsify it**: construct the concrete attack / precondition / unencoded
    invariant that makes it NOT safe. The framework does NOT call an LLM: **you
    (the connected agent) attempt the refutation** and call ``apply_refutations``
    with ``{conclusionId, refuted, rationale, attackPath?, proposedSeverity?}``.
    Also reads p4's ``lane-convergence.refutationQueue`` — a High/Critical
    exactly one lane reached, which is the same question pointed the other way
    (#3420). Writes refutation-tasks.json. Reads validated-findings.json,
    triaged-findings.json, test-results.json, lane-convergence.json. (#1976)
    """
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        prepare_refutation_tasks,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    tf = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    lc = _upstream(o, "p4_manual_review", "lane-convergence.json")
    result = prepare_refutation_tasks(
        vf, tf, tr, lane_convergence=lc, output_dir=p6, repo=r)
    return await _write_and_return(p6 / "refutation-tasks.json", result, ctx)


@mcp.tool()
async def apply_refutations(
    repo: str,
    proposals: list,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6 — apply your refutation verdicts (MCP apply step).

    Records ``{refuted, rationale, attackPath, proposedSeverity}`` per conclusion
    in a durable refutations.json overlay, never overwriting an existing verdict.
    A ``refuted: true`` is surfaced as a re-open signal — corroborating evidence
    the auditor uses to reinstate a wrongly dismissed finding; it does not
    silently mutate the finding set. *proposals* is a list of
    ``{"conclusionId": "...", "refuted": true|false, "rationale": "...",
    "attackPath": "...", "proposedSeverity": "..."}``. (#1976)
    """
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        apply_refutation_verdicts,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    require_apply_input("apply_refutations", o)
    result = apply_refutation_verdicts(proposals, output_dir=p6)
    return await _write_and_return(p6 / "refutations.json", result, ctx)


@mcp.tool()
async def exploit_chains(
    repo: str,
    output_dir: str | None = None,
    framework: str = "foundry",
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6.7 — Chained / multi-step exploit construction.

    Constructs ranked multi-step attack chains from validated-findings.json:
    findings become nodes, edges are shared code tokens or known
    capability→impact pairs (e.g. access-control → theft). Each impact
    (extractor) anchors one chain built from the findings that reach it, ordered
    enabler → pivot → extractor, with a combined severity (Critical when it
    reaches theft/insolvency) and a multi-step, fail-by-default PoC scaffold per
    chain in the requested framework (foundry or hardhat).

    An edge is CO-LOCATION, not composition. This used to read "independent
    findings never chain", which claims more than a shared-token relation can
    deliver: on a target that is one engine copied into three token contracts,
    every finding names the same state variables and the graph is close to
    complete (`locus_tokens`, #3709). Read each chain's `linkage` counter and
    `severityBasis` before treating one as an attack path -- a chain with
    unconstrained transitions is an ORDERING of co-located findings, and it is
    reported without escalation for exactly that reason (#3490, #3762). Run
    after the 6C author pass, or no chain can be checked at all.

    Writes p6_exploit_development/exploit-chains.json (+ chain-poc-scaffolds/).
    """
    from audit_core.phases.p6_exploit_development.chained_exploit import (
        run_chained_exploit,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    candidates = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    result = run_chained_exploit(
        validated, candidates=candidates or None, output_dir=o, framework=framework,
        # The target tree is what makes an edge falsifiable: without it every
        # atom is a word out of auditor prose. (#3693)
        repo=r, scope=_upstream(o, "p0_scoping", "scope.json"),
        skip_tools=skip_tools,
    )
    return await _write_and_return(p6 / "exploit-chains.json", result, ctx)


@mcp.tool()
async def optimal_exploit_chains(
    repo: str,
    output_dir: str | None = None,
    max_steps: int = 6,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6.7 — Impact-optimal exploit-chain composition via clingo ASP.

    Models each validated finding as a capability-transforming action
    (requires/provides extracted with the same state-token machinery as the
    heuristic chainer) and lets clingo find the impact-maximal, capability-valid
    chain under an explicit objective — every step after the first must consume a
    capability an earlier step produced, so unrelated low-signal findings are
    pruned rather than padded in (#1976). No-ops with a skippedReason when clingo
    is absent. Writes p6_exploit_development/optimal-exploit-chains.json. (#2011)
    """
    from audit_core.phases.p6_exploit_development.exploit_chain_asp import (
        run_optimal_exploit_chains,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    candidates = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    result = run_optimal_exploit_chains(
        validated or None, candidates=candidates or None, max_steps=max_steps,
        # Typed atoms come from the target's own identifiers (#3694, #3697).
        repo=r, scope=_upstream(o, "p0_scoping", "scope.json"),
        # Passed so this lane can reuse p3's slither capture and resolve the
        # PoCs it executes; it was left out, unlike the heuristic lane. (#3696)
        output_dir=o, skip_tools=skip_tools)
    return await _write_and_return(
        p6 / "optimal-exploit-chains.json", result.to_dict(), ctx)


# ── Phase 7 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def pack_bridge(
    pack: str,
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Findings bridge: route a non-EVM pack's findings.json into the engine.

    Static hits become p4 findings and p6 **candidates**, never validated
    findings. One reaches validated-findings.json only with a verified execution
    receipt (`pack_verify`) or a schema-checked `nonExploit` carve-out
    (`informational` | `qa_gas` | `trusted_admin_design`). Preserves pack and
    detector provenance and the pack's own severity.
    """
    from audit_core.pack_bridge import route_findings

    r, o = _resolve(repo, output_dir)
    return route_findings(
        _upstream(o, pack, "findings.json"), pack=pack, output_dir=o, program=r)


@mcp.tool()
async def pack_verify(
    pack: str,
    repo: str,
    finding_id: str,
    poc: str,
    test: str,
    runner: str = "dynamic",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Run one pack finding's PoC and record its execution receipt.

    *poc* is the PoC source inside the program tree, *test* its exact test name
    and *runner* `dynamic` (`<pack>-dynamic`) or `prove` (`<pack>-prove`). A
    passing run writes a receipt binding the finding, the PoC source and the
    captured output by hash, then re-bridges, which is what promotes the finding
    to validated-findings.json. A failing run writes no receipt.
    """
    from audit_core.pack_bridge import finding_by_id, route_findings
    from audit_core.pack_receipt import run_poc

    r, o = _resolve(repo, output_dir)
    findings = _upstream(o, pack, "findings.json")
    raw = finding_by_id(findings, pack, finding_id)
    if raw is None:
        return {"error": f"no finding '{finding_id}' in {pack}/findings.json"}
    path = Path(poc) if Path(poc).is_absolute() else r / poc
    try:
        result = run_poc(pack, r, raw, finding_id=finding_id, test=test, poc=path,
                         output_dir=o, kind=runner)
    except ImportError as exc:
        return {"ok": False, "skippedReason": str(exc)}
    route_findings(findings, pack=pack, output_dir=o, program=r)
    return result


def _finding_dicts(artefact: dict | None) -> list[dict]:
    """The ``findings`` list of an artefact dict, or ``[]``. (#2222)"""
    items = (artefact or {}).get("findings")
    return [f for f in items if isinstance(f, dict)] if isinstance(items, list) else []


def _params(o: Path, repo: Path, explicit: dict | None = None) -> dict | None:
    """Operator-tunable platform thresholds for the p7 orchestrators. (#2226)

    Resolution, low → high: a conventional ``params.json`` (audit-output root,
    then repo root) → an explicit ``params`` object passed by the caller. Both
    absent → ``None``, i.e. the documented defaults.

    Without this the MCP path silently pinned the Immunefi payout bands and the
    Sherlock loss floors to their defaults — and the Sherlock floors *invalidate*
    findings, so a contest running non-default thresholds had findings
    downgraded to ``invalid`` against the wrong bar on the interface CLAUDE.md
    designates as primary.
    """
    for candidate in (o / "params.json", Path(repo) / "params.json"):
        try:
            if candidate.is_file():
                data = json.loads(candidate.read_text())
                if isinstance(data, dict):
                    return {**data, **(explicit or {})} if explicit else data
        except (OSError, ValueError):
            continue
    return explicit or None


@mcp.tool()
async def severity_prep(
    repo: str,
    output_dir: str | None = None,
    prior_findings: list | None = None,
    engagement: str = "",
    ctx: Context | None = None,
) -> dict:
    """Phase 7A — Severity prep: impact pre-fill, confidence scoring, platform rubrics.

    ``prior_findings`` is a past engagement's finding list for cross-engagement
    known-issue matching (#1295): a finding recurring at the same locus is
    flagged ``prior-engagement`` and seeds a suggested remediation. When not
    passed inline it is resolved from ``<output-dir>/prior/triaged-findings.json``
    (or ``report.json``) and degrades to none. ``engagement`` labels the prior
    engagement in ``priorEngagementRef``; it defaults to scope.engagement's
    client/platform. (#2222)
    """
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    r, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")

    # Historical findings corpus for 7A.5 duplicate-likelihood scoring — parity
    # with the CLI, which otherwise leaves MCP runs scoring against an empty set.
    corpus: list[dict] = []
    try:
        from audit_core.phases.p2_threat_modeling.findings_corpus import load_corpus
        corpus = [
            {"id": p.id, "title": p.title, "classification": p.category,
             "affectedCode": p.pattern,
             # Seed the known-issue annotation's remediation reference (#1295).
             "severityPrior": p.severity_prior, "example": p.example,
             "preconditions": list(p.preconditions)}
            for p in load_corpus()
        ]
    except Exception:  # corpus is optional — degrade gracefully
        corpus = []

    # p2 since #3545 moved the tool; the p6 fallback keeps an audit-output
    # written before that readable. (#3548)
    econ_paths = (
        _upstream(o, "p2_threat_modeling", "economic-attack-paths.json")
        or _upstream(o, "p6_exploit_development", "economic-attack-paths.json"))
    # Cross-engagement known-issue matching (#1295): resolve a prior
    # engagement's findings from a conventional location, degrading to None when
    # absent — the same optional-upstream pattern the phase already uses. Before
    # this, neither entry point supplied prior_findings/engagement, so
    # matchSource == "prior-engagement" was unreachable from the shipped
    # pipeline while the docs described it as active. (#2222)
    prior = prior_findings or _finding_dicts(
        _upstream(o, "prior", "triaged-findings.json")
        or _upstream(o, "prior", "report.json")
    )
    label = engagement or str(
        ((scope or {}).get("engagement") or {}).get("client", "")
        or ((scope or {}).get("engagement") or {}).get("platform", "")
        if isinstance((scope or {}).get("engagement"), dict) else ""
    )
    result = run_automated_severity_prep(
        r, vf, test_results, scope, tm, output_dir=p7, corpus=corpus,
        economic_paths=econ_paths or None,
        prior_findings=prior or None, engagement=label,
        # 7C's third record source, so 7A and 7B cover the same set it grades.
        # (#3290, #3668)
        manual_findings=_upstream(o, "p4_manual_review", "findings.json"),
    )
    return await _write_and_return(p7 / "severity-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def severity_calibration(
    repo: str,
    output_dir: str | None = None,
    params: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7B — Severity calibration: chain detection, condition annotation, design vs impl."""
    from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
        run_semi_automated_calibration,
    )

    r, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    sp = _upstream(o, "p7_severity_triage", "severity-prep.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_semi_automated_calibration(
        r, sp, vf, tm, scope, output_dir=p7, params=_params(o, r, params),
    )
    return await _write_and_return(p7 / "severity-calibration.json", result.to_dict(), ctx)


@mcp.tool()
async def severity_triage(
    repo: str,
    output_dir: str | None = None,
    params: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7C — Severity triage: final severity judgment → triaged-findings.json.

    ``params`` overrides the platform defaults — ``params["sherlock"]`` carries
    the loss floors (medRel/medAbs/highRel/highAbs) that decide whether a
    Medium/High drops to ``invalid``. Resolved from a conventional params.json
    when not passed inline. (#2226, #1189)
    """
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        merge_triaged,
        run_manual_severity_judgment,
    )

    r, o = _resolve(repo, output_dir)
    if (gated := _gate_phase("severity_triage", o)) is not None:
        return gated
    p7 = o / "p7_severity_triage"
    sp = _upstream(o, "p7_severity_triage", "severity-prep.json")
    sc = _upstream(o, "p7_severity_triage", "severity-calibration.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    # p4 add_finding severities are the auditor's prior — seed each finding's
    # severity from them so the 7A/7B heuristic informs rather than overwrites the
    # auditor grade. (#1960)
    mf = _upstream(o, "p4_manual_review", "findings.json")
    result = run_manual_severity_judgment(
        r, sp, sc, vf, tm, scope, output_dir=p7, manual_findings=mf or None,
        params=_params(o, r, params),
    )
    # merge over any existing file so a re-run preserves the auditor's edits (#1187)
    existing_tf = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    merged_tf = merge_triaged(existing_tf or None, result.to_dict())
    return await _write_and_return(p7 / "triaged-findings.json", merged_tf, ctx)


# ── Phase 8 Tool ───────────────────────────────────────────────────────


@mcp.tool()
async def report_prep(
    repo: str,
    output_dir: str | None = None,
    report_date: str = "",
    ctx: Context | None = None,
) -> dict:
    """Phase 8A — Report prep: finding IDs, pre-filled write-ups, platform template.

    ``report_date`` (YYYY-MM-DD) stamps the report deterministically instead of
    embedding a fresh wall-clock ``now()``, so a re-run of the same engagement is
    byte-stable. It defaults to the disclosure plan's report date when one has
    been written, so report-prep.json and disclosure.json cannot disagree about
    the report date. (#2205, #1781)
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        run_automated_report_prep,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    # p4 findings.json carries the source file:line for "Affected Code" (#1967)
    mf = _upstream(o, "p4_manual_review", "findings.json")
    # Single engagement-level report date: prefer the explicit argument, else
    # the one 8.6 already stamped into disclosure.json. (#2205)
    stamped = report_date or str(
        (_upstream(o, "p8_reporting", "disclosure.json") or {}).get("reportDate", "")
    )
    result = run_automated_report_prep(
        r, triaged, scope, fp, tm, tr, vf, output_dir=p8, manual_findings=mf or None,
        report_date=stamped,
        # The p0 engagement gates, carried into the report rather than left
        # advisory in p0. (#3322)
        signoff=_upstream(o, "p0_scoping", "scope-signoff.json"),
        intake=_upstream(o, "p0_scoping", "intake.json"),
        engagement_terms=_upstream(o, "p0_scoping", "engagement-terms.json"),
    )
    return await _write_and_return(p8 / "report-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def report_validation(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8B — Report validation: hardening checks, completeness, packaging, compliance, disputes."""
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        run_semi_automated_report_validation,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    rp = _upstream(o, "p8_reporting", "report-prep.json")
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    # 8B runs after 8C, so validate the authored report when one exists rather
    # than the blank pre-authoring skeleton — see _findings_to_validate. (#3274)
    # The CLI has always passed this; omitting it here made the MCP path fall
    # back to report-prep's empty preFilled and report EVERY finding as missing
    # root cause / attack scenario / impact / recommendation no matter how
    # complete the authored report was — an alarm that always fires, and so one
    # that can never flag a real gap. (Observed: 168 flags on a fully authored
    # 73-finding report, 73 of them "Root cause is empty".)
    authored_report = _upstream(o, "p8_reporting", "report.json")
    result = run_semi_automated_report_validation(
        r, rp, triaged, scope, tm, output_dir=p8,
        authored_report=authored_report,
    )
    return await _write_and_return(
        p8 / "report-validation.json",
        _stamped("report_validation", o, result.to_dict()), ctx)


@mcp.tool()
async def bug_reports(
    repo: str,
    output_dir: str | None = None,
    include_informational: bool = False,
    source_root: str = "",
    ctx: Context | None = None,
) -> dict:
    """Phase 8D — one Immunefi-structured submission per PoC-backed finding.

    The consolidated report.md is an audit deliverable; a bounty submission is
    one report per bug in the platform's own structure (Title / Bug Description
    with Brief+Details / Impact / Risk Breakdown / Recommendation / References /
    Proof of Concept, with the exploit source inlined). Writes
    p8_reporting/immunefi/<ID>-<slug>.md plus an index.

    `source_root` names the project root when the findings' paths are relative
    to a nested project rather than the repo root (`<repo>/contracts/` holding
    the Hardhat project). Without it the conventional nestings are tried in
    turn: resolving against the outer root alone produced 46 reports carrying a
    "could not be read" placeholder instead of the code, 33 of them still marked
    ready to submit. (#3455)

    A finding with no RUNNABLE PoC, or one out of scope, gets no report at all.
    One whose attacker must hold a privileged role, or which rests on an
    unverified precondition, is written but marked needs-argument — never
    "ready" — because a triager would otherwise close it as admin abuse.
    """
    from audit_core.phases.p8_reporting.immunefi_reports import (
        write_immunefi_reports,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    report = _upstream(o, "p8_reporting", "report.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = write_immunefi_reports(
        report or {}, p8, repo=r, scope=scope or None,
        source_root=source_root, include_informational=include_informational)
    # `indexPath` is an absolute machine path, and this was the one p8 writer
    # that never routed through the hygiene pass. (#3457)
    from audit_core.phases.p8_reporting.manual_report_writing import (
        finalize_report_hygiene,
    )

    result = dict(finalize_report_hygiene(result, r, o))
    return await _write_and_return(p8 / "bug-reports.json", result, ctx)


@mcp.tool()
async def report_write(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8C — Report writing: exec summary, polished findings, platform format, disputes."""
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

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    rp = _upstream(o, "p8_reporting", "report-prep.json")
    rv = _upstream(o, "p8_reporting", "report-validation.json")
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    # p6.7 chained exploits — folded into report.json; absent → clean no-op (#1278)
    ec = _upstream(o, "p6_exploit_development", "exploit-chains.json")
    # p1 value-flow weird-ERC20 / token-compatibility analysis — folded into
    # report.json's tokenCompatibility section; absent → clean no-op (#1297)
    value_flow = _upstream(o, "p1_fingerprinting", "value-flow.json")
    # p2.12 mitigation cut-set — the "these N guards break M paths" section;
    # absent → clean no-op (#3376)
    cutset = _upstream(o, "p2_threat_modeling", "mitigation-cutset.json")
    # The assume-guarantee residue (#3364/#3366). An external callee's guarantee
    # and a counterparty chain's emitting handler are undischargeable by
    # definition, so the client report is the only place those assumptions can
    # do any good. Absent → clean no-op. (#3307)
    ifc = _upstream(o, "p5_dynamic_analysis", "interface-contracts.json")
    brc = _upstream(o, "p5_dynamic_analysis", "bridge-interface-contracts.json")
    result = run_manual_report_writing(
        r, rp, rv, triaged, vf, scope, fp, tm,
        exploit_chains=ec, value_flow=value_flow,
        mitigation_cutset=cutset,
        interface_contracts=ifc, bridge_contracts=brc, output_dir=p8,
    )
    # merge over any existing report.json so a re-run preserves auditor prose (#1195)
    existing_rw = _upstream(o, "p8_reporting", "report.json")
    merged_rw = merge_report(existing_rw or None, result.to_dict())
    # fold the Phase-8.6 per-finding embargo block into report.json findings (#1786/#1207)
    merged_rw = merge_embargo_into_report(
        merged_rw, _upstream(o, "p8_reporting", "disclosure.json") or None
    )
    # 8C.3 compliance runs HERE, not inside the rebuild: the platform's
    # submission requirements are a property of the merged document the client
    # receives, and the rebuild's `poc` is blank whenever p6 left scaffolds
    # (#3532), which flagged all 13 Highs as missing a PoC each of them had.
    # (#3616)
    merged_rw = apply_platform_compliance(merged_rw, scope)
    # relativize machine-local paths + redact secrets before the report ships (#1967)
    merged_rw = finalize_report_hygiene(merged_rw, r, o)
    # The gas pot is a SEPARATE submission on Code4rena / CodeHawks, so it also
    # lands as its own file rather than only as a section of the security
    # report — a section inside report.md is not separately submittable, which
    # is why the gas report was hand-built outside the pipeline. (#3674)
    write_gas_deliverable(p8, merged_rw)
    return await _write_and_return(p8 / "report.json", merged_rw, ctx)


@mcp.tool()
async def disclosure(
    repo: str,
    output_dir: str | None = None,
    report_date: str = "",
    today: str = "",
    vendor_ack_days: int = 3,
    fix_days: int = 30,
    platform: str = "",
    disclosure_policy: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8.6 — Disclosure & embargo plan.

    Builds a responsible-disclosure plan from triaged-findings.json and the
    engagement's disclosure terms: per-finding embargo windows (scaled by
    severity, or from the engagement's embargoDays), a coordinated-disclosure
    timeline (report → vendor-ack → fix-deployed → public-release), the parties
    to notify, and a public-release gate that stays CLOSED until the embargo
    elapses. Dates are inputs (report_date, today), so the plan is deterministic.

    The repo's ``disclosure-policy.{json,toml}`` is discovered and applied, the
    same way the CLI does (#1294) — it carries the platform, the per-severity
    embargo windows, the safe-harbor template and the #1246 escalation chain.
    ``platform`` / ``disclosure_policy`` mirror the CLI's ``--platform`` /
    ``--disclosure-policy`` overrides. Writes p8_reporting/disclosure.json.
    """
    from audit_core.phases.p8_reporting.disclosure_embargo import (
        run_disclosure_embargo,
    )
    from audit_core.phases.p8_reporting.disclosure_policy import (
        load_disclosure_policy,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    terms = _upstream(o, "p0_scoping", "engagement-terms.json")
    # Without this the MCP path silently fell back to default_policy(): a 30-day
    # embargo where the repo's policy said 7, no escalation chain and no
    # safe-harbor template — on the interface CLAUDE.md designates as primary.
    # (#2196, #1294, #1246)
    # …and when no override is given, the platform p0 DETECTED from the
    # competition URL. A Code4rena contest was getting the coordinated private
    # 90-day default, and following that means missing the judging deadline —
    # the only deadline a contest has. (#3541)
    scope = _upstream(o, "p0_scoping", "scope.json")
    detected = str(
        ((scope or {}).get("source") or {}).get("platform") or "").strip().lower()
    chosen = platform or detected
    overrides = {"platform": chosen} if chosen else None
    policy = load_disclosure_policy(
        r, Path(disclosure_policy) if disclosure_policy else None, overrides,
    )
    result = run_disclosure_embargo(
        triaged or None, terms or None,
        report_date=report_date, today=today,
        vendor_ack_days=vendor_ack_days, fix_days=fix_days,
        policy=policy,
    )
    return await _write_and_return(p8 / "disclosure.json", result, ctx)


# ── Phase 9 Tool ───────────────────────────────────────────────────────


@mcp.tool()
async def autofix_patch(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 9.6 — Mechanical remediations as unified diffs, emitted not applied.

    For the mechanical subset of a recommendation (swap tx.origin for
    msg.sender, check a low-level send, route a transfer through SafeERC20) the
    fix is a structural rewrite a machine can apply exactly, and it has always
    shipped as prose a human retypes.

    A rule fires ONLY where a reported finding for that file names the class, so
    a clean file is never rewritten for containing a matching string. Nothing is
    applied: a text pattern cannot tell a real tx.origin check from one in a
    comment, and a fix the audit applied is a fix the audit cannot then verify
    independently. Review each diff, apply it yourself, re-run
    remediation-check. Comby / ast-grep make the rewrite AST-precise where
    installed; absent, the pure-Python applier still produces the patch and the
    artefact says which ran. Writes p9_remediation/autofix-patch.json.
    (#3367, #2098)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p9_remediation.autofix_patch import run_autofix_patch

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    report = _upstream(o, "p8_reporting", "report.json")
    result = run_autofix_patch(
        report or None, gather_sources(r), skip_tools=skip_tools, decisions_dir=p9)
    return await _write_and_return(
        p9 / "autofix-patch.json",
        _stamped("autofix_patch", o, result.to_dict()), ctx)


@mcp.tool()
async def remediation_check(
    repo: str,
    output_dir: str | None = None,
    deployment_info: str | None = None,
    fix_branch: str = "",
    base_branch: str = "",
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 9A — Remediation verification: fix verification, deployment, operational readiness."""
    from audit_core.phases.p9_remediation.automated_remediation import (
        merge_remediation,
        run_automated_remediation,
    )

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    findings = _load_findings_with_fallback(o)
    # doc 9.1: the delivered report.json findings[] are the canonical fix set;
    # the p4/p7 findings above only supply the source locus for it. (#1231)
    report = _upstream(o, "p8_reporting", "report.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    triage = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    # Parity with the CLI: validated-findings.json carries the PoCs that
    # verify_fixes re-executes; without it the MCP path skips PoC re-run.
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    # p2.12 minimal mitigation cut-set — 9A.6's coverage-ranked fix order;
    # absent → clean no-op. (#3376)
    cutset = _upstream(o, "p2_threat_modeling", "mitigation-cutset.json")
    # The target profile 9A.6 gates those guards against: scope.json's upgrade
    # model, fingerprint.json's ERCs/dependencies, target-profile.json's protocol
    # type. Each is optional and an absent one gates nothing. (#3464)
    p9_scope = _upstream(o, "p0_scoping", "scope.json")
    p9_fingerprint = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    p9_profile = _upstream(o, "p0_scoping", "target-profile.json")
    # Degrade like the CLI does: `deployment_info` is optional by construction
    # (`verify_deployment({})` returns an all-unverified block by design,
    # #1223), so a missing or malformed file must not abort the whole phase.
    # The MCP path used to call `json.loads` bare, so a non-existent path raised
    # FileNotFoundError and a hand-edited file with a trailing comma raised
    # JSONDecodeError — losing 9A entirely to an optional input. Keep "not
    # supplied" and "supplied but unreadable" distinguishable. (#2231, #1279)
    dep_info: dict | None = None
    dep_info_note = ""
    if deployment_info:
        try:
            dep_info = json.loads(Path(deployment_info).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            dep_info = None
            dep_info_note = (
                f"deployment-info at {deployment_info} was supplied but could "
                f"not be read ({type(exc).__name__}); deployment left unverified"
            )
    # Load any existing remediation up-front: its 9B review supplies the
    # storageLayoutSafe evidence, and is merged back to preserve 9B/9C. (#1231/#1219)
    existing_rem = _upstream(o, "p9_remediation", "remediation.json")
    result = run_automated_remediation(
        r, findings,
        report=report,
        deployment_info=dep_info,
        test_results=test_results,
        triage_results=triage,
        validated_findings=validated,
        prior_review=(existing_rem or {}).get("review"),
        mitigation_cutset=cutset or None,
        scope=p9_scope or None,
        fingerprint=p9_fingerprint or None,
        target_profile=p9_profile or None,
        # The upgrade-safety diff used to be computed HERE, in the wrapper, so
        # the CLI never produced it at all and the two entrypoints emitted
        # different artefacts from the same inputs. It is in the orchestrator
        # now; this passes it the p1 baseline. (#3680)
        storage_baseline=_upstream(
            o, "p1_fingerprinting", "storage-layout-baseline.json") or None,
        fix_branch=fix_branch,
        base_branch=base_branch,
        output_dir=p9,
        skip_tools=skip_tools,
    )
    # merge over any existing file so re-running 9A preserves 9B/9C fields (#1219)
    merged_rem = merge_remediation(existing_rem or None, result.to_dict())
    if dep_info_note:
        # "unreadable" must not read as "not supplied". (#2231, #1279)
        notes = str(merged_rem.get("notes") or "").strip()
        merged_rem["notes"] = f"{notes}; {dep_info_note}".lstrip("; ")
    return await _write_and_return(
        p9 / "remediation.json",
        _stamped("remediation_check", o, merged_rem), ctx)


# ── Phase 10 Tool ──────────────────────────────────────────────────────


@mcp.tool()
async def monitoring_setup(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 10 — Post-deployment monitoring, incident response & continuous audit.

    Derives an initial auditor-owned monitoring plan (alert monitors, IR
    skeleton, continuous/re-audit loop, bug-bounty record) from the terminal
    remediation artifact and upstream context.
    """
    from audit_core.phases.p10_monitoring.monitoring_setup import (
        run_monitoring_setup,
    )

    r, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    result = run_monitoring_setup(
        r,
        remediation=_upstream(o, "p9_remediation", "remediation.json"),
        report=_upstream(o, "p8_reporting", "report.json"),
        actors=_upstream(o, "p1_fingerprinting", "actors.json"),
        value_flow=_upstream(o, "p1_fingerprinting", "value-flow.json"),
        invariants=_upstream(o, "p2_threat_modeling", "invariants.json"),
        recon=_upstream(o, "p1_fingerprinting", "recon.json"),
        scope=_upstream(o, "p0_scoping", "scope.json"),
        fingerprint=_upstream(o, "p1_fingerprinting", "fingerprint.json"),
        output_dir=p10,
    )
    return await _write_and_return(
        p10 / "monitoring.json",
        _stamped("monitoring_setup", o, result.to_dict()), ctx)


@mcp.tool()
async def remediation_review(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 9B — Semi-automated fix-diff review: classify fixes, regression risk, incomplete fixes."""
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
    )

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    remediation = _upstream(o, "p9_remediation", "remediation.json")
    findings = _load_findings_with_fallback(o)
    triage = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    if not triage:
        # `detect_incomplete_fix` has dedicated handling — and dedicated tests
        # (#1218) — for the p3 `confirmedLeads`/`suspicious` bucket shapes, and
        # only the CLI supplied them. Via MCP those code paths were unreachable,
        # so incomplete-fix detection went dark whenever p7 was absent. (#2230)
        triage = _upstream(o, "p3_automated_triage", "triage.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    if not scope:
        # The CLI also falls back to a repo-root scope.json; without it
        # `upgradeable` is misdetected on the MCP path. (#2230)
        try:
            root_scope = r / "scope.json"
            if root_scope.is_file():
                scope = json.loads(root_scope.read_text())
        except (OSError, ValueError):
            scope = {}
    fingerprint = _upstream(o, "p1_fingerprinting", "fingerprint.json")  # #1226
    result = run_semi_automated_remediation(
        r, remediation,
        findings=findings, triage=triage, scope=scope,
        fingerprint=fingerprint or None,
        output_dir=p9, skip_tools=skip_tools,
    )
    return await _write_and_return(
        p9 / "remediation-review.json",
        _stamped("remediation_review", o, result.to_dict()), ctx,
    )


@mcp.tool()
async def remediation_finalize(
    repo: str,
    output_dir: str | None = None,
    auditor: str = "",
    date: str = "",
    commit_range: str = "",
    status_overrides: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 9C — Finalise remediation: per-finding status, residual risk, sign-off → remediation.json.

    status_overrides: optional {findingId: {status, verdict, note}} auditor overrides.
    """
    from audit_core.phases.p9_remediation.manual_remediation import (
        run_manual_remediation,
    )

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    remediation = _upstream(o, "p9_remediation", "remediation.json")
    review = _upstream(o, "p9_remediation", "remediation-review.json")
    findings = _load_findings_with_fallback(o)
    scope = _upstream(o, "p0_scoping", "scope.json")
    rootcause_verdicts = _upstream(o, "p9_remediation", "rootcause-verdicts.json")
    # `status_overrides` is the sole manual lever of the manual tier, and the
    # CLI reads it from p9_remediation/status-overrides.json. The MCP tool took
    # an inline param only and never consulted the file, so an auditor who wrote
    # their accept/reject decisions there and then drove `/remediate` (which
    # runs these tools) had them silently discarded. Inline wins; the file is no
    # longer invisible. (#2230, #1228)
    overrides = status_overrides or _upstream(
        o, "p9_remediation", "status-overrides.json",
    ) or None
    result = run_manual_remediation(
        r, remediation, review,
        findings=findings, scope=scope,
        auditor=auditor, date=date, verified_commit_range=commit_range,
        status_overrides=overrides,
        rootcause_verdicts=rootcause_verdicts or None,
        output_dir=p9,
    )
    return await _write_and_return(
        p9 / "remediation.json",
        _stamped("remediation_finalize", o, result.to_dict()), ctx)


@mcp.tool()
async def monitor_scaffold(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 10B — Emit runnable monitoring scaffolds (Forta / Defender / Tenderly / CI) under scaffolds/."""
    from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
        run_semi_automated_monitoring,
    )

    r, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    monitoring = _upstream(o, "p10_monitoring", "monitoring.json")
    invariants = _upstream(o, "p2_threat_modeling", "invariants.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    # Thread the p8 report so _sentinel_targets can source on-chain addresses
    # from report.deployment.addresses, mirroring the CLI (#1740): without it the
    # MCP path silently produces weaker Sentinel configs than the CLI.
    report = _upstream(o, "p8_reporting", "report.json")
    # 10.8's compiled configs become real files here: a Forta manifest or a
    # Sentinel config is only a deployable watcher once it is on disk. Absent
    # (the tool did not run) is a clean no-op. (#3367)
    compiled = _upstream(o, "p10_monitoring", "compiled-monitors.json")
    scaffolds, workflow = run_semi_automated_monitoring(
        r, monitoring, invariants=invariants, scope=scope,
        report=report, compiled_monitors=compiled or None, output_dir=p10,
    )
    monitoring = monitoring or {}
    monitoring["scaffolds"] = [asdict(s) for s in scaffolds]
    ca = monitoring.get("continuousAudit")
    if not isinstance(ca, dict):
        ca = {}
    ca["reAuditWorkflow"] = asdict(workflow)
    monitoring["continuousAudit"] = ca
    return await _write_and_return(p10 / "monitoring.json", monitoring, ctx)


@mcp.tool()
async def invariant_monitor(
    repo: str,
    output_dir: str | None = None,
    severity: str = "high",
    ctx: Context | None = None,
) -> dict:
    """Phase 10.6 — Lower each p2 invariant to a runtime monitor pattern.

    An invariant P holds in every reachable state, so its violation is exactly
    the shape a monitor watches for: this emits one per-block check per
    comparison the invariant makes, firing when the audited property breaks.
    Every pattern cites the invariant it enforces, so the production check
    cannot drift from what the audit assumed. Only an invariant carrying a
    machine-checkable expression lowers; a prose-only one is reported with that
    reason rather than dropped, because an unwatchable property is a coverage
    gap. Shares monitor-patterns.json with exploit-monitor and preserves its
    rows. Writes p10_monitoring/monitor-patterns.json. (#3367, #2115)
    """
    from audit_core.phases.p10_monitoring.monitor_lowering import (
        run_invariant_monitors,
    )

    _, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    invariants = _upstream(o, "p2_threat_modeling", "invariants.json")
    existing = _upstream(o, "p10_monitoring", "monitor-patterns.json")
    result = run_invariant_monitors(
        invariants or None, existing=existing or None, severity=severity,
    )
    return await _write_and_return(
        p10 / "monitor-patterns.json",
        _stamped("invariant_monitor", o, result.to_dict()), ctx)


@mcp.tool()
async def exploit_monitor(
    repo: str,
    output_dir: str | None = None,
    severity: str = "critical",
    ctx: Context | None = None,
) -> dict:
    """Phase 10.7 — Lower each demonstrated p6 exploit to a detection pattern.

    A proven exploit is a detection pattern: its call sequence becomes an
    ordered event sequence within a block window, correlated on the shared
    victim so an unrelated interleaving does not alert. Reads the exploit chains
    and the validated findings, so the highest-signal p10 detectors come from
    what the audit actually demonstrated instead of being hand-written. A record
    naming no call is reported with that reason, never silently skipped. Shares
    monitor-patterns.json with invariant-monitor and preserves its rows. Writes
    p10_monitoring/monitor-patterns.json. (#3367, #2116)
    """
    from audit_core.phases.p10_monitoring.monitor_lowering import (
        run_exploit_monitors,
    )

    r, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    chains = _upstream(o, "p6_exploit_development", "exploit-chains.json")
    validated = _upstream(o, "p6_exploit_development", "validated-findings.json")
    existing = _upstream(o, "p10_monitoring", "monitor-patterns.json")
    result = run_exploit_monitors(
        chains or None, validated or None,
        existing=existing or None, severity=severity,
        repo=r, jev_output_dir=p10,
    )
    return await _write_and_return(
        p10 / "monitor-patterns.json",
        _stamped("exploit_monitor", o, result.to_dict()), ctx)


@mcp.tool()
async def monitor_compile(
    repo: str,
    output_dir: str | None = None,
    backends: str = "forta,defender,tenderly",
    ctx: Context | None = None,
) -> dict:
    """Phase 10.8 — Compile the monitor patterns to Forta / Defender / Tenderly.

    Turns each lowered pattern into the backend's own configuration: a Forta
    detection-bot manifest, an OpenZeppelin Defender Sentinel, or a Tenderly
    Web3 Action. A multi-event pattern is not expressible in any of the three
    declarative triggers, so it also gets a stateful-handler skeleton. Chain ids
    and watched addresses come from scope.json and the report's deployment
    block, so the emitted config names real contracts. Generating never needs
    credentials; whether each backend can be *deployed* to from this
    environment is recorded per backend with the env var to set. Writes
    p10_monitoring/compiled-monitors.json. (#3367, #2114)
    """
    from audit_core.phases.p10_monitoring.monitor_lowering import (
        run_monitor_compile,
    )

    _, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    patterns = _upstream(o, "p10_monitoring", "monitor-patterns.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    report = _upstream(o, "p8_reporting", "report.json")
    result = run_monitor_compile(
        patterns or None, backends=backends,
        scope=scope or None, report=report or None,
    )
    return await _write_and_return(
        p10 / "compiled-monitors.json",
        _stamped("monitor_compile", o, result.to_dict()), ctx)


@mcp.tool()
async def monitor_placement(
    repo: str,
    output_dir: str | None = None,
    budget: int = 10,
    ctx: Context | None = None,
) -> dict:
    """Phase 10.9 — Choose the monitor set that covers the most value under a budget.

    Which monitors to run has always been picked by hand. Under a finite budget
    of on-chain reads and alert volume it is a budgeted maximum-coverage
    problem: each candidate covers a set of value flows at a cost, and the
    answer is the set that covers the most within budget.

    The value flows come from value-flow.json and are measured. The cost is NOT
    measured anywhere; it is a proxy from the monitor's type, and every row
    carries the basis. A flow no monitor names is reported UNCOVERED rather than
    assumed watched, and the artefact distinguishes "no monitor covers this"
    from "a monitor covers it but the budget did not reach it" because those
    call for opposite actions. Writes p10_monitoring/monitor-placement.json.
    (#3367, #2092)
    """
    from audit_core.phases.p10_monitoring.monitor_placement import (
        run_monitor_placement,
    )

    r, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    monitoring = _upstream(o, "p10_monitoring", "monitoring.json")
    patterns = _upstream(o, "p10_monitoring", "monitor-patterns.json")
    result = run_monitor_placement(
        vf or None, monitoring or None, patterns or None, budget=budget,
        repo=r, jev_output_dir=p10)
    return await _write_and_return(
        p10 / "monitor-placement.json",
        _stamped("monitor_placement", o, result.to_dict()), ctx)


@mcp.tool()
async def monitor_finalize(
    repo: str,
    output_dir: str | None = None,
    owner: str = "",
    on_call: str = "",
    war_room: str = "",
    pause_drill_date: str = "",
    escalation: list[str] | None = None,
    re_audit_workflow: dict | None = None,
    re_audit_scope: str = "",
    last_diff_reviewed: str = "",
    submissions: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 10C — Populate ownership, incident response, bug bounty, thresholds → monitoring.json.

    ``submissions`` is a JSON file of bounty submissions to rank against the
    report's findings for duplicates (needs TYPESAFE_API_KEY).
    """
    from audit_core.phases.p10_monitoring.manual_monitoring import (
        monitor_finalize_jev_inputs,
        run_manual_monitoring,
    )

    r, o = _resolve(repo, output_dir)
    p10 = o / "p10_monitoring"
    monitoring = _upstream(o, "p10_monitoring", "monitoring.json")
    report = _upstream(o, "p8_reporting", "report.json")
    result = run_manual_monitoring(
        r, monitoring,
        report=report,
        re_audit_workflow=re_audit_workflow,
        owner=owner, on_call=on_call, war_room=war_room,
        pause_drill_date=pause_drill_date,
        escalation_tree=escalation,
        re_audit_scope=re_audit_scope,
        last_diff_reviewed=last_diff_reviewed,
        output_dir=p10,
        **monitor_finalize_jev_inputs(o, submissions),
    )
    return await _write_and_return(p10 / "monitoring.json", result.to_dict(), ctx)


@mcp.tool()
async def coverage_dashboard(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8 — Coverage dashboard (#1296): merge the siloed static / coverage / manual / fuzz / mutation / monitor / invariant signals into one per-contract matrix → coverage.json.

    Reads the 7 upstream artefacts from the output dir; each absent artefact
    degrades to ``{}`` and simply leaves its tier unpopulated.
    """
    from audit_core.phases.p8_reporting.coverage_dashboard import (
        build_coverage_dashboard,
    )

    r, o = _resolve(repo, output_dir)
    dashboard = build_coverage_dashboard(
        static_analysis=_upstream(o, "p3_automated_triage", "static-analysis.json"),
        coverage_analysis=_upstream(
            o, "p3_automated_triage", "coverage-analysis.json"),
        review_workspace=_upstream(o, "p4_manual_review", "review-workspace.json"),
        test_results=_upstream(o, "p5_dynamic_analysis", "test-results.json"),
        mutation_results=_upstream(o, "p5_dynamic_analysis", "mutation-results.json"),
        monitoring=_upstream(o, "p10_monitoring", "monitoring.json"),
        invariant_manifest=_upstream(o, "p5_dynamic_analysis", "test-prep.json"),
    )
    cov_path = o / "p8_reporting" / "coverage.json"
    # `coverage.md` is handed to the client beside `report.md`, so it is
    # outward-facing and gets the same hygiene `report.json` does. It had none:
    # 60 semgrep detector ids carrying the operator's home directory and
    # username shipped in the published dashboard. (#3621)
    from audit_core.phases.p8_reporting.manual_report_writing import (
        finalize_report_hygiene,
    )

    clean = finalize_report_hygiene(dashboard.to_dict(), repo=r, output_dir=o)
    return await _write_and_return(cov_path, dict(clean), ctx)


@mcp.tool()
async def reaudit_delta(
    repo: str,
    baseline: str,
    output_dir: str | None = None,
    since: str | None = None,
    until: str | None = None,
    current: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 10 — Incremental re-audit delta: diff a *baseline* findings set against the current findings, scoped to the git diff (``since``..``until``) and its reverse-dependency closure → reaudit-delta.json.

    ``baseline`` is a findings/report JSON file or a directory; ``current``
    defaults to the output dir. When ``since`` is given, the changed ``.sol``
    files (and their caller closure) record what the incremental run covered, and
    ``flows`` lists attacker-chosen values that newly reach state. With an earlier
    audit directory as ``baseline``, ``invariants`` lists the properties that held
    then and fail now.
    ``trigger.commands`` is what to run next: nothing, a `/review-diff` and
    `/audit --mode pr-diff` over pinned commits, or a full `/audit`.
    """
    from audit_core.gitdiff import UnresolvableRef, changed_files
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.reaudit_delta import (
        behaviour_delta,
        reaudit_jev_inputs,
        run_reaudit_delta,
        scope_in_scope,
    )
    from audit_core.reaudit_trigger import attach_trigger

    r, o = _resolve(repo, output_dir)
    baseline_findings = _load_findings(Path(baseline).resolve())
    current_src = Path(current).resolve() if current else o
    current_findings = _load_findings(current_src)

    changed: list[str] = []
    all_changed: list[str] = []
    sources: dict[str, str] | None = None
    if since:
        # A bad ref is an error, not "nothing changed". (#2904)
        try:
            all_changed = changed_files(r, since, until)
        except UnresolvableRef as exc:
            return {"error": f"since: {exc}"}
        changed = [p for p in all_changed if p.endswith(".sol")]
        sources = dict(gather_sources(r))

    artefact = run_reaudit_delta(
        baseline_findings,
        current_findings,
        baseline_ref=since or str(baseline or ""),
        changed_files=changed,
        sources=sources,
        # Without the engagement's scope no change is provably a no-op. (#3909)
        in_scope=scope_in_scope(_load_json_file(o / "p0_scoping" / "scope.json")),
        **reaudit_jev_inputs(r, o, since, until, changed),
    )
    artefact.update(behaviour_delta(r, since, Path(baseline).resolve(), o, sources))
    attach_trigger(artefact, r, since, until, all_changed)
    out_path = o / "p10_monitoring" / "reaudit-delta.json"
    return await _write_and_return(out_path, artefact, ctx)


@mcp.tool()
async def scope_conflicts(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 0B — Semi-automated scope reconciliation: out-of-scope conflicts, dependency scope."""
    from audit_core.phases.p0_scoping.semi_automated_scoping import (
        run_semi_automated_scoping,
    )

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_semi_automated_scoping(
        r, scope, output_dir=p0, skip_tools=skip_tools,
    )
    return await _write_and_return(p0 / "scope-conflicts.json", result.to_dict(), ctx)


@mcp.tool()
async def scope_signoff(
    repo: str,
    output_dir: str | None = None,
    client: str = "",
    auditor: str = "",
    date: str = "",
    commit: str = "",
    agreed_in_scope: str | list | None = None,
    assumptions: str | list | None = None,
    out_of_scope_acks: str | list | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 0C — Client scope sign-off record: agreed in-scope set, out-of-scope acknowledgements.

    ``agreed_in_scope`` / ``assumptions`` / ``out_of_scope_acks`` are JSON
    strings mirroring the CLI's ``--agreed-in-scope`` / ``--assumptions`` /
    ``--out-of-scope-acks``. The phase has always accepted them but neither
    interface registered them, so a negotiated carve-out could not reach the
    record. (#2844)
    """
    from audit_core.phases.p0_scoping.manual_scoping import run_manual_scoping

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    conflicts = _upstream(o, "p0_scoping", "scope-conflicts.json")
    result = run_manual_scoping(
        r, scope,
        conflicts=conflicts,
        client=client, auditor=auditor, date=date, commit=commit,
        agreed_in_scope=_json_list_param(agreed_in_scope),
        assumptions=_json_list_param(assumptions),
        out_of_scope_acks=_json_list_param(out_of_scope_acks),
        output_dir=p0,
    )
    return await _write_and_return(p0 / "scope-signoff.json", result.to_dict(), ctx)


# ── Discoverability ────────────────────────────────────────────────────


@mcp.tool()
def list_artifacts() -> dict:
    """List all pipeline artifacts with their phase, description, URI, and existence status."""
    root = _get_resource_root()
    artifacts = []
    for name, info in _ARTIFACT_MAP.items():
        phase_dir = info[0]
        description = info[1]
        filename = info[2] if len(info) > 2 else name
        path = root / phase_dir / filename
        artifacts.append({
            "artifact": name,
            "uri": f"audit://{name}",
            "phase": phase_dir,
            "description": description,
            "exists": path.is_file(),
        })
    return {"artifacts": artifacts}


# ── Resources ──────────────────────────────────────────────────────────

_ARTIFACT_MAP: dict[str, tuple[str, ...]] = {
    # Twenty-six artifacts the tools write were absent, so in terse mode — the
    # repo default — their `audit://` URI resolved to
    # `{"error": "unknown artifact: …"}` and the finding-level detail was
    # unreachable over MCP; `list_artifacts` never listed them either. (#2638, #2733)
    "targets.json": ("p0_scoping", "Multi-target engagement roll-up"),
    "effort-estimate.json": ("p0_scoping", "Effort estimate: review-days, coverage gate"),
    "deployment-set.json": ("p0_scoping", "Deployment set: chains, proxies, factories"),
    "sbom.json": ("p0_scoping", "Software bill of materials for the dependency tree"),
    "engagement-terms.json": ("p0_scoping", "Rules of engagement + RoE gate"),
    "intake.json": ("p0_scoping", "Client intake questionnaire + readiness gate"),
    "rule-equivalence.json": ("p0_scoping", "Datalog rule packs checked against their goldens, and against souffle when present (#2078)"),
    "composability.json": ("p1_fingerprinting", "Composability / integration surface"),
    "composability-assumptions.json": ("p1_fingerprinting", "External-call return-value assumptions"),
    "token-compatibility.json": ("p1_fingerprinting", "Weird-ERC20 compatibility matrix"),
    "read-only-reentrancy.json": ("p1_fingerprinting", "Read-only reentrancy surface map"),
    "permit2-usage.json": ("p1_fingerprinting", "Permit2 / permit approval surface"),
    "integration-hazards.json": ("p1_fingerprinting", "Version-specific integration hazards"),
    "erc-compliance.json": ("p1_fingerprinting", "ERC compliance matrix"),
    "storage-layout-diff.json": ("p1_fingerprinting", "Storage-layout diff for upgrade safety"),
    "fork-delta.json": ("p1_fingerprinting", "Fork lineage: the modified code, ranked"),
    "zk-provenance.json": ("p1_fingerprinting", "ZK circuit / verifier provenance"),
    # p3, matching the producer. A registry row is what `audit://<name>` and
    # `list_artifacts` resolve against, so a wrong phase here reports a file
    # that exists as `exists: false` and makes the resource unreadable. (#3483)
    "known-exploit-matches.json": ("p3_automated_triage", "Matches against historical DeFi exploits"),
    "attack-scenarios.json": ("p2_threat_modeling", "Concrete attacker scenarios"),
    "mitigation-cutset.json": ("p2_threat_modeling", "Minimal mitigation cut-set: the smallest guard set that breaks every enumerated attack path, ranked by paths severed (#3376)"),
    "privilege-minimization.json": ("p2_threat_modeling", "Least privilege: capabilities a role holds that no code-enforced path requires, ranked by blast radius (#3377)"),
    "review-allocation.json": ("p2_threat_modeling", "Review-effort allocation: risk-weighted budget per lane/locus under a reviewer-hour budget (#3378)"),
    "checklist.json": ("p2_threat_modeling", "Protocol-specific review checklist"),
    # Same break as `known-exploit-matches.json`, found by the sweep that issue
    # prompted rather than reported: `correlate` writes p3 and every consumer
    # reads p3, so only the registry disagreed. That confines the damage to the
    # `audit://` resource and `list_artifacts`, which is why it went unnoticed --
    # no consumer degraded, the file was simply unreachable by URI. (#3483)
    "correlation.json": ("p3_automated_triage", "Findings correlated against the threat model"),
    "formal-verification.json": ("p5_dynamic_analysis", "Formal-verification plan / results"),
    "taint.json": ("p3_automated_triage", "Inter-procedural taint (source to sink)"),
    # Unregistered because it had no producer to register (#3482): the whole
    # end-of-phase-3 consolidation -- the risk-ordered `reviewPriorityQueue`
    # p4C takes its work-queue from -- was unreachable by URI as well as absent
    # from disk.
    "phase3-synthesis.json": ("p3_automated_triage", "End-of-phase-3 consolidation: the risk-ordered manual-review queue plus every cross-artifact correlation"),
    "solql.json": ("p3_automated_triage", "SolQL-lite declarative detector results over the AST fact schema, with why-provenance (#2067)"),
    "negative-space.json": ("p3_automated_triage", "The missing-mechanism family: a required mechanism is absent, derived by negation-as-failure (#2071)"),
    "invariant-derivation.json": ("p5_dynamic_analysis", "Derived checkable invariants"),
    "invariants-consolidated.json": ("p5_dynamic_analysis", "Every invariant the earlier phases stated, merged and ranked by evidence"),
    "temporal-invariants.json": ("p5_dynamic_analysis", "The design-level temporal properties lowered onto the code: ground assertions, handler-maintained aggregates, and what stays a review item"),
    "invariant-suite.json": ("p5_dynamic_analysis", "What the consolidated invariants compiled into: fuzz + formal harnesses, verified"),
    "concolic-seeds.json": (
        "p5_dynamic_analysis",
        "Concolic seeds: inputs solved for the branches a fuzz campaign never reached",
    ),
    "invariant-discharge.json": ("p5_dynamic_analysis", "Which invariants were discharged, and how"),
    "reference-differential.json": ("p5_dynamic_analysis", "Reference-implementation differential: the target's math re-implemented independently in exact arithmetic and diffed, so the oracle is the other implementation and no invariant is needed"),
    "optimal-exploit-chains.json": ("p6_exploit_development", "Highest-impact exploit chains"),
    "economic-optimum.json": ("p7_severity_triage", "Profit-maximising attack parameters"),
    "scope.json": ("p0_scoping", "Scope: target, in-scope files, dependencies, upgrade model"),
    "provenance.json": ("p0_scoping", "Provenance: commit verification, submodules, build"),
    "environment.json": ("p1_fingerprinting", "Environment: compiler, framework, build, tests"),
    "fingerprint.json": ("p1_fingerprinting", "Fingerprint: protocol category, ERCs, nSLOC, scope"),
    "skeleton.json": ("p1_fingerprinting", "Signature-level source skeleton (function bodies elided)"),
    "actors.json": ("p1_fingerprinting", "Actors: privileged roles, auth model"),
    "value-flow.json": ("p1_fingerprinting", "Value flow: token surface, custody, fees, MEV"),
    "value-flow-completeness.json": ("p1_fingerprinting", "Value-flow completeness (negative-space): sinks with no drain, locks never cleared, write-only mappings. The missing-mechanism class (#1980)"),
    "attack-surface.json": ("p1_fingerprinting", "Attack surface: dependencies, lifecycle, coverage"),
    "recon.json": ("p1_fingerprinting", "Recon: past audits, exploits, spec-drift, git history"),
    "threat-model.json": ("p2_threat_modeling", "Threat model: trust boundaries, risk clusters, hypotheses"),
    "invariants.json": ("p2_threat_modeling", "Invariants: accounting, auth, lifecycle, economic"),
    "adversary-hypotheses.json": ("p2_threat_modeling", "Adversary hypotheses (class 22.3/22.6/22.8): collusion, sybil, principal-agent candidate strategies"),
    "expected-policies.json": ("p2_threat_modeling", "Expected policies: intended behaviours reconstructed from NatSpec/docs/comments, value-affecting first, for the p4 spec-conformance diff (#1979)"),
    "message-catalog.json": ("p2_threat_modeling", "Message catalog: typed cross-chain edges srcFn to payload to dstHandler + delivery semantics (ordered/replay/peer/failable) (#1977)"),
    "cross-instance-invariants.json": ("p2_threat_modeling", "Cross-instance invariant schemas: conservation/valuation/ordering/round-trip/liveness for a multi-instance target (#1977)"),
    "vm-semantic-diff.json": ("p2_threat_modeling", "VM semantic diff: cross-chain mismatch analysis"),
    "message-lifecycle.json": ("p2_threat_modeling", "Message lifecycle: state machine, replay classes, edge cases"),
    "config-interactions.json": ("p2_threat_modeling", "Config interactions: surfaces, scenarios, suspicious transitions"),
    "oapp-integration-misuse.json": ("p2_threat_modeling", "OApp integration misuse: hostile profiles, hook misuse"),
    "cross-chain-code-scan.json": ("p2_threat_modeling", "Cross-chain code scan: message patterns, bug candidates"),
    "assumption-liveness.json": ("p2_threat_modeling", "Assumption liveness: ledger, scenarios, status tracking"),
    "scenario-harnesses.json": ("p2_threat_modeling", "Scenario harnesses: generated test scenarios from threat model"),
    "state-machine-analysis.json": ("p2_threat_modeling", "State machine analysis: enum-based FSMs, transitions, risks"),
    "design-model-check.json": ("p2_threat_modeling", "Design-level model check: extracted transition system, temporal properties + checker verdicts, AG(EF exit) reachability and permanent-lock leads, PoC seeds for p6, model-verified seeds for p5"),
    "static-analysis.json": ("p3_automated_triage", "Static analysis: tool runs and findings"),
    "monotonicity.json": (
        "p3_automated_triage",
        "Monotonicity domain: per-variable direction verdicts, Houdini candidates, p4 leads and p10 monitor seeds",
    ),
    "triage.json": ("p3_automated_triage", "Triage: confirmed, suspicious, dismissed"),
    "coverage-analysis.json": ("p3_automated_triage", "Coverage: line/branch/function gaps"),
    "visualizations.json": ("p1_fingerprinting", "Visualizations: call graphs, inheritance, control flow, decompilations"),
    "graph-analysis.json": ("p1_fingerprinting", "Graph analysis: call graph, inheritance, dependency metrics"),
    "p3-visualizations.json": ("p3_automated_triage", "Visualizations: CFGs, storage maps, decompilations (Phase 3)", "visualizations.json"),
    "review-prep.json": ("p4_manual_review", "Review prep: transfer sites, auth, CVEs, gas patterns"),
    "surface-sweep.json": ("p4_manual_review", "Surface sweep: every downstream consequence per attacker-controlled/privileged entrypoint. The enumerate-them-all completeness map (#1968)"),
    "review-workspace.json": ("p4_manual_review", "Review workspace: accounting, diff targets, MEV, fuzz scaffolds"),
    "async-composition.json": ("p4_manual_review", "Async-composition review lane: boundaries, hazards, invariants"),
    "lifecycle-review.json": ("p4_manual_review", "Lifecycle-state review lane: states, hazards, invariants"),
    "business-logic-review.json": ("p4_manual_review", "Business-logic / spec-conformance review lane"),
    "findings.json": ("p4_manual_review", "Findings: all findings from 14 manual review lanes"),
    "suspicious-sites.json": ("p4_manual_review", "Suspicious sites: not yet confirmed, manual triage"),
    "exploit-candidates.json": ("p4_manual_review", "Exploit candidates: ready for Phase 6 PoC construction"),
    "untested-invariants.json": ("p4_manual_review", "Untested invariants: need dynamic testing in Phase 5"),
    "lane-shard-merge.json": ("p4_manual_review", "What the single-writer merge folded back in from the per-lane shards, and any shard it could NOT read (#3330)"),
    "test-prep.json": ("p5_dynamic_analysis", "Test prep: suite results, invariants, scaffolds"),
    "test-workspace.json": ("p5_dynamic_analysis", "Test workspace: fuzz campaigns, mocks"),
    "two-instance-harness.json": ("p5_dynamic_analysis", "Two-instance adversarial cross-chain harness scaffold: 2 instances + a controllable relayer asserting the Σ cross-instance invariants (#1977)"),
    "interface-contracts.json": ("p5_dynamic_analysis", "Interface contracts: the assumption inventory as (component, assume, guarantee) triples, discharged on internal callees and surfaced as residual trust assumptions on external ones (#3364)"),
    "bridge-interface-contracts.json": ("p5_dynamic_analysis", "Bridge interface as an assume-guarantee pair: each destination assumption paired with the source guarantee that should cover it, and the mismatches handed to the two-instance harness (#3366)"),
    "test-results.json": ("p5_dynamic_analysis", "Test results: run outcomes, violations, coverage"),
    "mutation-results.json": ("p5_dynamic_analysis", "Mutation testing: plan, survivors, score"),
    "invariant-kill-rate.json": ("p5_dynamic_analysis", "Mutation kill-rate of the GENERATED invariants: the derivation layer's score, not the suite's (#3372)"),
    "gas-dos.json": ("p5_dynamic_analysis", "Gas/DoS testing: hotspots, gas curves, thresholds"),
    "incentive-simulation.json": ("p5_dynamic_analysis", "Incentive / agent-strategy simulation (class 22): surfaced strategies"),
    "fork-testing.json": ("p5_dynamic_analysis", "Fork testing: bound addresses, scenarios, harness"),
    "exploit-prep.json": ("p6_exploit_development", "Exploit prep: candidates with economics"),
    "exploit-chains.json": ("p6_exploit_development", "Chained exploits: ranked multi-step attack chains"),
    "exploit-validation.json": ("p6_exploit_development", "Exploit validation: checklists, incentives"),
    "validated-findings.json": ("p6_exploit_development", "Validated findings: proven/discarded with PoCs and economics"),
    "economic-modeling.json": ("p6_exploit_development", "Economic modeling: profitability, cascade, governance cost, MEV, emission, ERC properties, radCAD"),
    "profitability-ledger.json": ("p6_exploit_development", "Profitability ledger: attack-cost vs attack-profit margin per trust assumption"),
    "exploit-frontier.json": (
        "p7_severity_triage",
        "Pareto frontier over the exploit set (profit, capital, detectability)",
    ),
    "economic-attack-paths.json": ("p2_threat_modeling", "Economic attack-path search: ranked sized multi-step flash-loan/oracle/reentrancy paths with net-profit"),
    "author-field-tasks.json": ("p6_exploit_development", "6C author-field drafting tasks for a connected agent (MCP prepare step)"),
    "author-field-proposals.json": ("p6_exploit_development", "6C author-field proposals applied to validated-findings (MCP apply step, audit trail)"),
    "refutation-tasks.json": ("p6_exploit_development", "Self-refutation tasks: safe/benign conclusions for a connected agent to falsify (MCP prepare step)"),
    "refutations-applied.json": ("p6_exploit_development", "6D refutation verdicts applied, with this run's raw input proposals (audit trail)"),
    "refutations.json": ("p6_exploit_development", "Refutation verdicts: which safe/benign conclusions were falsified, then re-opened (MCP apply step, durable overlay)"),
    "finding-proposal-tasks.json": ("p4_manual_review", "4C finding-proposal tasks from the review work-queue for a connected agent (MCP prepare step)"),
    "finding-proposals-applied.json": ("p4_manual_review", "4C finding proposals applied to findings.json as status=proposed (MCP apply step, audit trail)"),
    "severity-decision-tasks.json": ("p7_severity_triage", "7C severity-decision tasks (7A/7B signals) for a connected agent (MCP prepare step)"),
    "severity-decisions-applied.json": ("p7_severity_triage", "7C finalSeverity/justification proposals applied to triaged-findings (MCP apply step, audit trail)"),
    "report-writeup-tasks.json": ("p8_reporting", "8C report-writeup tasks (per-finding prose + summary) for a connected agent (MCP prepare step)"),
    "report-writeups-applied.json": ("p8_reporting", "8C report prose applied to report.json, fill-blank-only (MCP apply step, audit trail)"),
    "rootcause-verdict-tasks.json": ("p9_remediation", "9 fix-review tasks (diff + rootCause + PoC result) for a connected agent (MCP prepare step)"),
    "rootcause-verdicts-applied.json": ("p9_remediation", "9C root-cause verdicts applied, with this run's raw input proposals (audit trail)"),
    "rootcause-verdicts.json": ("p9_remediation", "9 root-cause fix verdicts overlay (fixed-root-cause/symptom-only/new-issue) from the connected agent (MCP apply step)"),
    "severity-prep.json": ("p7_severity_triage", "Severity prep: impact, confidence, rubrics"),
    "severity-calibration.json": ("p7_severity_triage", "Severity calibration: chains, conditions"),
    "triaged-findings.json": ("p7_severity_triage", "Triaged findings: final severity, impact, economics"),
    "report-prep.json": ("p8_reporting", "Report prep: finding IDs, write-ups, template"),
    "report-validation.json": ("p8_reporting", "Report validation: hardening, completeness, compliance, disputes"),
    "report.json": ("p8_reporting", "Report: final audit report with executive summary and findings"),
    "gas-optimizations.json": ("p8_reporting", "Gas optimizations: the separately-awarded Code4rena / CodeHawks gas submission, as an instance table with estimated savings (#3674)"),
    "coverage.json": ("p8_reporting", "Coverage dashboard: per-contract matrix over static/manual/fuzz/invariant/mutation/monitor tiers with gaps"),
    "disclosure.json": ("p8_reporting", "Disclosure & embargo: timeline, per-finding embargo, public-release gate"),
    "remediation.json": ("p9_remediation", "Remediation: fixes, deployment, readiness, knowledge, statuses, sign-off"),
    "autofix-patch.json": (
        "p9_remediation",
        "Mechanical remediation patches as unified diffs, emitted for review not applied",
    ),
    "remediation-review.json": ("p9_remediation", "Remediation review: fix-diff classification, regression risk, incomplete fixes"),
    "monitoring.json": ("p10_monitoring", "Monitoring: alert monitors, incident response, continuous re-audit, bug bounty, scaffolds"),
    "monitor-placement.json": (
        "p10_monitoring",
        "Budgeted monitor placement: chosen set, cost, and the flows left unwatched",
    ),
    "monitor-patterns.json": ("p10_monitoring", "Runtime monitor patterns lowered from the p2 invariants and the p6 proven exploits, with what could not be lowered and why (#3367)"),
    "compiled-monitors.json": ("p10_monitoring", "The monitor patterns compiled to Forta / Defender / Tenderly configurations, with per-backend deployability (#3367)"),
    "target-profile.json": ("p0_scoping", "Target profile: protocol type, objectives, competitive edge"),
    "scope-conflicts.json": ("p0_scoping", "Scope conflicts: out-of-scope references, dependency reconciliation, boundary suggestions"),
    "scope-signoff.json": ("p0_scoping", "Scope sign-off: agreed in-scope set, out-of-scope acknowledgements, assumptions"),
}


# Global to hold the output directory for resource resolution.
# Set by the ``--output-dir`` CLI argument when the server starts.
_resource_root: Path | None = None


def _get_resource_root() -> Path:
    return _resource_root or Path(DEFAULT_OUTPUT_DIR)


#: Per-artifact read counter. `#3307`'s empirical half: 24 of 25 terminal
#: artifacts were written, exposed as `audit://`, and consumed by nothing — but
#: several *were* opened by an agent during a real audit, so "unconsumed by code"
#: and "never opened" are different claims and only one of them was measurable.
#: Every resource read routes through `read_artifact`, so counting here yields
#: per-artifact "was this ever opened, by code or agent, in a real run" data.
#: It complements #3305's per-tool attribution: that says which tool found a
#: bug, this says which artifact anyone actually looked at.
_ARTIFACT_READS: dict[str, int] = {}


def artifact_read_log() -> dict[str, int]:
    """How many times each artifact was read this session, by name. (#3307)"""
    return dict(sorted(_ARTIFACT_READS.items()))


@mcp.resource("audit://{artifact}")
def read_artifact(artifact: str) -> str:
    """Read an audit artifact JSON file by name (e.g. 'fingerprint.json').

    Prefers the path the producing tool actually wrote this session, so the URI
    a terse return handed back always resolves to that file rather than to
    whatever sits under the server's start-up resource root. (#2642, #2738)

    That per-filename cache only covers artifacts a *tool* wrote, so anything
    `run_pipeline` or the CLI produced still resolved under the start-up root —
    `audit-output` relative to the server's own cwd under the shipped
    `.mcp.json` — and 404'd for every target outside it. Fall back to the output
    root the session is actually writing under before giving up. (#2378)
    """
    _ARTIFACT_READS[artifact] = _ARTIFACT_READS.get(artifact, 0) + 1
    written = _ARTIFACT_PATHS.get(artifact)
    if written is not None and written.exists():
        return written.read_text()

    entry = _ARTIFACT_MAP.get(artifact)
    if entry is None:
        return json.dumps({"error": f"unknown artifact: {artifact}"})
    phase_dir = entry[0]
    filename = entry[2] if len(entry) > 2 else artifact
    path = _get_resource_root() / phase_dir / filename
    if not path.exists() and _last_output_root is not None:
        alt = _last_output_root / phase_dir / filename
        if alt.exists():
            return alt.read_text()
    if not path.exists():
        return json.dumps({"error": f"artifact not found: {path}"})
    return path.read_text()


# ── External MCP Servers ────────────────────────────────────────────────

#: Keyed external APIs audit-core calls from its own code, not MCP servers, so
#: they are not in ``list_external_servers`` (which lists servers to connect).
#: ``check_external_server_env`` reads them so ``/doctor`` can say whether the
#: key is set. The typed-decision model sends target source to TypeSafe and is
#: off until its key is set. (#3865)
_EXTERNAL_KEYED_APIS: list[dict] = [
    {
        "name": "jev",
        "envVars": ["TYPESAFE_API_KEY"],
        "description": "TypeSafe Jev typed-decision model (audit_core.jev).",
    },
]

_EXTERNAL_SERVERS: list[dict] = [
    # Tier 1
    {
        "name": "github",
        "tier": 1,
        "package": "@modelcontextprotocol/server-github",
        "install": "npx -y @modelcontextprotocol/server-github",
        "envVars": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
        "phases": ["0.2 provenance", "1.6.4 git-history", "9.1 remediation"],
        "feeds": ["provenance.json", "recon.json"],
        "description": "GitHub API: PR diffs, commit history, CI status, file contents.",
        "rateLimit": {"requests": 5000, "window": "hour"},
        "fallbacks": ["gitlab"],
    },
    {
        "name": "etherscan",
        "tier": 1,
        "package": "mcp-etherscan",
        "install": "npx -y mcp-etherscan",
        "envVars": ["ETHERSCAN_API_KEY"],
        "phases": ["0.2 provenance", "1.3.1 metadata", "1.3.2 selectors", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "provenance.json"],
        "description": "Etherscan API: verified source, ABI, deployment tx, compiler settings.",
        "rateLimit": {"requests": 5, "window": "second"},
        "fallbacks": ["sourcify", "blockscout"],
    },
    {
        "name": "fetch",
        "tier": 1,
        "package": "@modelcontextprotocol/server-fetch",
        "install": "npx -y @modelcontextprotocol/server-fetch",
        "envVars": [],
        "phases": ["1.6.3 spec-drift", "2.3 spec-reconstruction"],
        "feeds": ["recon.json", "threat-model.json", "invariants.json"],
        "description": "Web page fetch: audit reports, whitepapers, docs, governance posts.",
        "rateLimit": None,
        "fallbacks": [],
    },
    # Tier 2
    {
        "name": "evm",
        "tier": 2,
        "package": "mcp-evm",
        "install": "npx -y mcp-evm",
        "envVars": ["EVM_RPC_URL"],
        "phases": ["1.3.4 structural", "1.2.3 value-flow", "6A exploit-prep", "9.2 deployment"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Direct EVM RPC: eth_getCode, eth_getStorageAt, debug_traceTransaction.",
        "rateLimit": None,
        "fallbacks": ["alchemy"],
    },
    {
        "name": "ddg",
        "tier": 2,
        "package": "@anthropic/mcp-ddg",
        "install": "npx -y @anthropic/mcp-ddg",
        "envVars": [],
        "phases": ["1.6.2 ecosystem-recon", "3.2.2 cross-referencing"],
        "feeds": ["recon.json", "threat-model.json"],
        "description": "DuckDuckGo web search: exploit history, CVE lookup, protocol intelligence. Free, no API key.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "alchemy",
        "tier": 2,
        "package": "@anthropic/mcp-alchemy",
        "install": "npx -y @anthropic/mcp-alchemy",
        "envVars": ["ALCHEMY_API_KEY"],
        "phases": ["1.2.3 value-flow", "6A exploit-prep"],
        "feeds": ["value-flow.json", "exploit-prep.json"],
        "description": "Alchemy enhanced RPC: token balances, NFT metadata, trace_call, TVL.",
        "rateLimit": {"requests": 330, "window": "second"},
        "fallbacks": ["evm"],
    },
    {
        "name": "tenderly",
        "tier": 2,
        "package": "mcp-tenderly",
        "install": "npx -y mcp-tenderly",
        "envVars": ["TENDERLY_ACCESS_KEY"],
        "phases": [
            "4.1 value-flow", "4.2 accounting", "4.3 authorization",
            "4.4 external-deps", "4.5 economic-review", "4.12 mev-review",
            "5.2 fork-testing", "9.2 deployment", "9.3 operational-readiness",
        ],
        "feeds": ["attack-surface.json", "findings.json", "remediation.json"],
        "description": "Tenderly: simulation, debugger, state overrides, Virtual TestNets, alerts. Full-stack tx analysis.",
        "rateLimit": {"requests": 1500, "window": "minute"},
        "fallbacks": ["phalcon"],
    },
    # Tier 3
    {
        "name": "dune",
        "tier": 3,
        "package": "mcp-dune",
        "install": "npx -y mcp-dune",
        "envVars": ["DUNE_API_KEY"],
        "phases": ["6A exploit economics"],
        "feeds": ["exploit-prep.json", "exploit-validation.json"],
        "description": "Dune Analytics SQL: TVL time series, gas stats, flash loan pool sizes.",
        "rateLimit": {"requests": 1, "window": "second"},
        "fallbacks": [],
    },
    {
        "name": "sqlite-kb",
        "tier": 3,
        "package": "@modelcontextprotocol/server-sqlite",
        "install": "npx -y @modelcontextprotocol/server-sqlite <db-path>",
        "envVars": [],
        "phases": ["3.2.2 cross-referencing", "7.3 severity-calibration", "9.4 knowledge-capture"],
        "feeds": ["triage.json", "severity-calibration.json"],
        "description": "Local SQLite knowledge base: past findings, exploit patterns, TP/FP rates.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "context7",
        "tier": 3,
        "package": "@upstash/context7-mcp",
        "install": "npx -y @upstash/context7-mcp",
        "envVars": [],
        "phases": ["2.3 spec-reconstruction", "4.4 external-deps", "4.7 upgradeability", "4.8 async-composition"],
        "feeds": ["recon.json", "threat-model.json"],
        "description": "Context7: up-to-date library/framework/SDK docs retrieval. OpenZeppelin, Solmate, LayerZero, Chainlink, etc.",
        "rateLimit": None,
        "fallbacks": ["fetch", "ddg"],
    },
    # Tier 4 — Extended Coverage
    {
        "name": "sourcify",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["0.2 provenance", "1.3.1 metadata", "1.3.5 similarity"],
        "feeds": ["fingerprint.json", "provenance.json"],
        "description": "Sourcify verification via mcp-fetch: exact/partial match, metadata decode, similarity search. 100+ chains. Plain REST GET, no key.",
        "rateLimit": None,
        "fallbacks": ["etherscan", "blockscout"],
        "fetchEndpoints": [
            "https://sourcify.dev/server/check-all-by-addresses?addresses={address}&chainIds={chainId}",
            "https://sourcify.dev/server/files/any/{chainId}/{address}",
            "https://sourcify.dev/server/files/tree/any/{chainId}/{address}",
        ],
    },
    {
        "name": "blockscout",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["0.2 provenance", "1.3.1 metadata", "1.3.5 similarity", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "environment.json"],
        "description": "Blockscout explorer via mcp-fetch: near-match verification, bytecode DB similarity, L2/alt-L1 coverage. REST API v2 GET, no key ({instance} = eth.blockscout.com / optimism.blockscout.com / …).",
        "rateLimit": None,
        "fallbacks": ["etherscan", "sourcify"],
        "fetchEndpoints": [
            "https://{instance}/api/v2/smart-contracts/{address}",
            "https://{instance}/api/v2/addresses/{address}",
            "https://{instance}/api/v2/tokens/{address}",
        ],
    },
    {
        "name": "openchain",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["1.3.2 selectors", "1.3.3 abi", "3.1.3 bytecode-evm"],
        "feeds": ["fingerprint.json"],
        "description": "OpenChain signature DB via mcp-fetch: resolve 4-byte selectors and event topics. No install needed.",
        "rateLimit": None,
        "fallbacks": ["etherscan"],
        "fetchEndpoints": [
            "https://api.openchain.xyz/signature-database/v1/lookup?function={selector}",
            "https://api.openchain.xyz/signature-database/v1/lookup?event={topic}",
            "https://api.openchain.xyz/signature-database/v1/lookup?function={selector}&event={topic}",
        ],
    },
    {
        "name": "defillama",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["0.1 scoping", "1.6.2 ecosystem-recon", "6A exploit-prep", "7 severity-triage"],
        "feeds": ["recon.json", "exploit-prep.json", "severity-calibration.json"],
        "description": "DefiLlama via mcp-fetch: TVL, protocol metadata, chain deployments, yield data. No install needed.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://api.llama.fi/protocol/{slug}",
            "https://api.llama.fi/tvl/{slug}",
            "https://api.llama.fi/protocols",
            "https://yields.llama.fi/pools",
            "https://api.llama.fi/v2/chains",
            "https://stablecoins.llama.fi/stablecoins",
        ],
    },
    {
        "name": "forta",
        "tier": 4,
        "package": "mcp-forta",
        "install": "npx -y mcp-forta",
        "envVars": ["FORTA_API_KEY"],
        "phases": ["3.2.2 cross-referencing", "4.3 authorization", "9.3 operational-readiness"],
        "feeds": ["triage.json", "static-analysis.json", "recon.json"],
        "description": "Forta network: historical security alerts, detection bot data, anomaly feeds. GraphQL API.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "gitlab",
        "tier": 4,
        "package": "mcp-gitlab",
        "install": "npx -y mcp-gitlab",
        "envVars": ["GITLAB_PERSONAL_ACCESS_TOKEN"],
        "phases": ["0.2 provenance", "9.1 remediation"],
        "feeds": ["provenance.json", "scope.json", "remediation.json"],
        "description": "GitLab API: repo contents, commit history, MR diffs, CI status. For GitLab-hosted clients.",
        "rateLimit": {"requests": 2000, "window": "minute"},
        "fallbacks": ["github"],
    },
    {
        "name": "thegraph",
        "tier": 4,
        "package": "mcp-thegraph",
        "install": "npx -y mcp-thegraph",
        "envVars": ["THEGRAPH_API_KEY"],
        "phases": ["4.1 value-flow", "4.2 accounting", "4.5 economic-review", "6A exploit-prep"],
        "feeds": ["recon.json", "attack-surface.json", "exploit-prep.json"],
        "description": "The Graph: subgraph queries for protocol-indexed data. Historical state, events, entity relationships. GraphQL.",
        "rateLimit": {"requests": 1000, "window": "minute"},
        "fallbacks": ["alchemy", "evm"],
    },
    {
        "name": "coingecko",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["7 severity-triage", "6A exploit-prep", "0.1 scoping"],
        "feeds": ["severity-calibration.json", "exploit-prep.json", "recon.json"],
        "description": "CoinGecko via mcp-fetch: token pricing, market cap, volume for severity $ calculations. No install needed.",
        "rateLimit": {"requests": 30, "window": "minute"},
        "fallbacks": ["defillama"],
        "fetchEndpoints": [
            "https://api.coingecko.com/api/v3/simple/price?ids={id}&vs_currencies=usd",
            "https://api.coingecko.com/api/v3/coins/{id}",
            "https://api.coingecko.com/api/v3/coins/{id}/market_chart?vs_currency=usd&days={days}",
            "https://api.coingecko.com/api/v3/coins/list",
        ],
    },
    {
        "name": "goplus",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["1.2.3 value-flow", "4.4 external-deps", "10 monitoring"],
        "feeds": ["value-flow.json", "attack-surface.json", "monitoring.json"],
        "description": "GoPlus Security via mcp-fetch: token security (honeypot / transfer-tax / mintable / blacklist / hidden-owner), malicious-address and approval risk, NFT/dapp safety. The 'is this token or counterparty hostile?' layer. Public REST GET, no key (an app-key goplus-mcp package for higher rate limits is wired in .vscode/mcp.json for those who want it).",
        "rateLimit": {"requests": 30, "window": "minute"},
        "fallbacks": ["revokecash"],
        "fetchEndpoints": [
            "https://api.gopluslabs.io/api/v1/token_security/{chainId}?contract_addresses={address}",
            "https://api.gopluslabs.io/api/v1/address_security/{address}?chain_id={chainId}",
            "https://api.gopluslabs.io/api/v1/approval_security/{chainId}?contract_addresses={address}",
            "https://api.gopluslabs.io/api/v1/nft_security/{chainId}?contract_addresses={address}",
        ],
    },
    {
        "name": "depsdev",
        "tier": 4,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["0.2 provenance", "1.4 dependencies", "4.4 external-deps"],
        "feeds": ["provenance.json", "sbom.json", "fingerprint.json"],
        "description": "deps.dev (Open Source Insights) via mcp-fetch: per-version security advisories, OpenSSF Scorecard, and the resolved dependency graph for each pinned dependency. Supply-chain risk over the SBOM. Free, no key.",
        "rateLimit": None,
        "fallbacks": ["github"],
        "fetchEndpoints": [
            "https://api.deps.dev/v3/systems/{system}/packages/{package}/versions/{version}",
            "https://api.deps.dev/v3/systems/{system}/packages/{package}",
            "https://api.deps.dev/v3/systems/{system}/packages/{package}/versions/{version}:dependencies",
            "https://api.deps.dev/v3/advisories/{advisoryId}",
        ],
    },
    # Tier 5 — Domain-Specific Enrichment
    {
        "name": "solodit",
        "tier": 5,
        # `mcp-solodit` has never existed on npm — `npx -y mcp-solodit` 404s. The
        # real package is @marchev/claudit, and it refuses to start without
        # SOLODIT_API_KEY, so the empty envVars list also reported this server as
        # ready-to-use on a machine that could never start it.
        "package": "@marchev/claudit",
        "install": "npx -y @marchev/claudit",
        "envVars": ["SOLODIT_API_KEY"],
        "phases": ["1.6.1 previous-audits", "3.2.2 cross-referencing", "7.3 severity-calibration"],
        "feeds": ["recon.json", "threat-model.json", "triage.json", "severity-calibration.json"],
        "description": "Solodit: search past audit findings by protocol, category, ERC, severity. Pagination + faceted search.",
        "rateLimit": None,
        "fallbacks": ["rekt"],
    },
    {
        "name": "safe",
        "tier": 5,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["4.3 authorization", "4.4 external-deps", "4.7 upgradeability", "9.2 deployment"],
        "feeds": ["fingerprint.json", "recon.json", "remediation.json"],
        "description": "Safe Transaction Service via mcp-fetch: multisig config, pending txs, execution history, delegates. Plain REST GET, no key ({network} = ethereum / arbitrum / optimism / …).",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://safe-transaction-{network}.safe.global/api/v1/safes/{address}/",
            "https://safe-transaction-{network}.safe.global/api/v1/safes/{address}/multisig-transactions/",
            "https://safe-transaction-{network}.safe.global/api/v1/safes/{address}/all-transactions/",
        ],
    },
    {
        "name": "mev",
        "tier": 5,
        "package": "mcp-mev",
        "install": "npx -y mcp-mev",
        "envVars": [],
        "phases": ["4.5 economic-review", "4.12 mev-review", "6A exploit-prep"],
        "feeds": ["attack-surface.json", "recon.json", "severity-calibration.json"],
        "description": "MEV analytics (EigenPhi + Zeromev): sandwich/arb history, user harm, unified data model.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "defender",
        "tier": 5,
        "package": "mcp-defender",
        "install": "npx -y mcp-defender",
        "envVars": ["DEFENDER_API_KEY", "DEFENDER_API_SECRET"],
        "phases": ["4.3 authorization", "4.7 upgradeability", "9.2 deployment", "9.3 operational-readiness"],
        "feeds": ["fingerprint.json", "recon.json", "remediation.json"],
        "description": "OZ Defender: monitors, deploys, relayers, actions. JWT auth (key+secret).",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "phalcon",
        "tier": 5,
        "package": "mcp-phalcon",
        "install": "npx -y mcp-phalcon",
        "envVars": ["BLOCKSEC_API_KEY"],
        "phases": ["4.1 value-flow", "4.2 accounting", "5.2 fork-testing", "6A exploit-prep"],
        "feeds": ["value-flow.json", "attack-surface.json", "exploit-prep.json"],
        "description": "BlockSec Phalcon: invocation flow, fund flow, balance changes, position-specific simulation.",
        "rateLimit": None,
        "fallbacks": ["tenderly"],
    },
    {
        "name": "dedaub",
        "tier": 5,
        # No `mcp-dedaub` package exists on npm or PyPI — `npx -y mcp-dedaub`
        # 404s — so this entry advertised a server that could never be installed.
        # There is no verified replacement: Dedaub is a REST service, but its
        # endpoint set is not published anywhere this registry can cite, so it is
        # deliberately *not* marked `routing: "fetch"` — that would require
        # `fetchEndpoints`, and guessing those URLs is how this entry went wrong
        # in the first place. Left as a documented, routeless capability: the key
        # is real and the host is live, so a user who has Dedaub's endpoint list
        # can add `routing: "fetch"` + `fetchEndpoints` here.
        "package": None,
        "install": None,
        "envVars": ["DEDAUB_API_KEY"],
        "phases": ["1.3.1 metadata", "1.3.4 structural", "1.3.5 similarity", "4.3 authorization"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Dedaub: hosted decompiler, contract classification, static analysis. For unverified contracts.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "immunefi",
        "tier": 5,
        "package": "mcp-immunefi",
        "install": "npx -y mcp-immunefi",
        "envVars": [],
        "phases": ["0.3 bounty-selection", "7.3 severity-calibration", "8A report-prep"],
        "feeds": ["severity-calibration.json", "report-prep.json", "scope.json"],
        "description": "Immunefi: bug bounty scope, severity rubrics, payout context. Structured program data extraction.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "rekt",
        "tier": 5,
        "package": "mcp-rekt",
        "install": "npx -y mcp-rekt",
        "envVars": [],
        "phases": ["1.6.2 ecosystem-recon", "2.1 threat-modeling", "6A exploit-prep"],
        "feeds": ["recon.json", "threat-model.json"],
        "description": "rekt.news: exploit post-mortems, incident history, attack pattern research. Indexed + cached.",
        "rateLimit": None,
        "fallbacks": ["solodit", "ddg"],
    },
    {
        "name": "chainlink",
        "tier": 5,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["4.4 external-deps", "4.8 async-composition", "9.3 operational-readiness"],
        "feeds": ["recon.json", "remediation.json", "fingerprint.json"],
        "description": "Chainlink via mcp-fetch + mcp-evm: Automation health, data feed checks, VRF/CCIP status. No install needed.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://reference-data-directory.vercel.app/feeds-mainnet.json",
            "https://reference-data-directory.vercel.app/feeds-ethereum-testnet-sepolia.json",
            "https://reference-data-directory.vercel.app/feeds-matic-mainnet.json",
            "https://reference-data-directory.vercel.app/feeds-bsc-mainnet.json",
            "https://reference-data-directory.vercel.app/feeds-avalanche-mainnet.json",
            "https://reference-data-directory.vercel.app/feeds-arbitrum-mainnet.json",
            "https://reference-data-directory.vercel.app/feeds-optimism-mainnet.json",
        ],
    },
    {
        "name": "stellar",
        "tier": 5,
        "package": "mcp-stellar",
        "install": "npx -y mcp-stellar",
        "envVars": [],
        "phases": [
            "1.3.1 metadata", "1.3.4 structural", "4.1 value-flow",
            "4.3 authorization", "6A exploit-prep",
        ],
        "feeds": ["fingerprint.json", "attack-surface.json", "recon.json"],
        "description": "Stellar Horizon + Soroban RPC: account/ledger data, contract state, events, invocations. For Soroban audits.",
        "rateLimit": None,
        "fallbacks": [],
    },
    # Tier 6 — Niche / Conditional
    # Liquidity & Market Microstructure
    {
        "name": "dexscreener",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["6A exploit-prep", "7 severity-triage"],
        "feeds": ["exploit-prep.json", "severity-calibration.json"],
        "description": "DexScreener via mcp-fetch: DEX pair liquidity depth, price impact, volume per pool. No install needed.",
        "rateLimit": {"requests": 300, "window": "minute"},
        "fallbacks": ["geckoterminal"],
        "fetchEndpoints": [
            "https://api.dexscreener.com/latest/dex/pairs/{chainId}/{pairAddress}",
            "https://api.dexscreener.com/latest/dex/tokens/{tokenAddress}",
            "https://api.dexscreener.com/latest/dex/search?q={query}",
        ],
    },
    {
        "name": "geckoterminal",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["6A exploit-prep", "7 severity-triage"],
        "feeds": ["exploit-prep.json", "severity-calibration.json"],
        "description": "GeckoTerminal via mcp-fetch: on-chain DEX analytics, OHLCV per pool, liquidity timeseries. No install needed.",
        "rateLimit": {"requests": 30, "window": "minute"},
        "fallbacks": ["dexscreener"],
        "fetchEndpoints": [
            "https://api.geckoterminal.com/api/v2/networks/{network}/pools/{pool_address}",
            "https://api.geckoterminal.com/api/v2/networks/{network}/tokens/{token_address}",
            "https://api.geckoterminal.com/api/v2/networks/{network}/pools/{pool_address}/ohlcv/day",
        ],
    },
    # Routing
    {
        "name": "1inch",
        "tier": 6,
        "package": "mcp-1inch",
        "install": "npx -y mcp-1inch",
        "envVars": ["ONEINCH_API_KEY"],
        "phases": ["6A exploit-prep", "7 severity-triage"],
        "feeds": ["exploit-prep.json", "severity-calibration.json"],
        "description": "1inch Routing API: optimal swap routing, slippage estimation for any token/amount. Exploit exit feasibility.",
        "rateLimit": {"requests": 10, "window": "second"},
        "fallbacks": [],
    },
    # Approvals
    {
        "name": "revokecash",
        "tier": 6,
        "package": "mcp-revokecash",
        "install": "npx -y mcp-revokecash",
        "envVars": [],
        "phases": ["4.3 authorization", "7 severity-triage"],
        "feeds": ["attack-surface.json", "severity-calibration.json"],
        "description": "Revoke.cash: outstanding token approvals per address, spender contracts, approval amounts. Approval attack surface.",
        "rateLimit": None,
        "fallbacks": ["evm"],
    },
    # MEV & Block Building
    {
        "name": "flashbots",
        "tier": 6,
        "package": "mcp-flashbots",
        "install": "npx -y mcp-flashbots",
        "envVars": ["FLASHBOTS_AUTH_KEY"],
        "phases": ["4.12 mev-review", "6A exploit-prep"],
        "feeds": ["attack-surface.json", "exploit-prep.json"],
        "description": "Flashbots Relay + Protect: bundle inclusion, builder market share, MEV-Share orderflow, private tx submission.",
        "rateLimit": None,
        "fallbacks": ["mev"],
    },
    # Cross-Chain Scanners
    {
        "name": "layerzeroscan",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["4.8 async-composition", "4.4 external-deps", "9.3 operational-readiness"],
        "feeds": ["recon.json", "attack-surface.json"],
        "description": "LayerZero Scan via mcp-fetch: cross-chain message status, DVN confirmations, pathway health. No install needed.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://scan.layerzero-api.com/v1/messages/tx/{txHash}",
            "https://scan.layerzero-api.com/v1/messages?srcEid={srcEid}&dstEid={dstEid}",
        ],
    },
    {
        "name": "wormholescan",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["4.8 async-composition", "4.4 external-deps"],
        "feeds": ["recon.json", "attack-surface.json"],
        "description": "Wormhole Scan via mcp-fetch: VAA status, guardian signatures, cross-chain transfer tracking. No install needed.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://api.wormholescan.io/api/v1/vaas/{emitterChain}/{emitterAddress}/{sequence}",
            "https://api.wormholescan.io/api/v1/transactions/{txHash}",
        ],
    },
    {
        "name": "axelarscan",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["4.8 async-composition", "4.4 external-deps"],
        "feeds": ["recon.json", "attack-surface.json"],
        "description": "Axelar Scan via mcp-fetch: GMP message tracking, relayer status, chain connectivity. No install needed.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://api.axelarscan.io/gmp/{txHash}",
            "https://api.axelarscan.io/gmp/searchGMP?txHash={txHash}",
        ],
    },
    # Governance
    {
        "name": "tally",
        "tier": 6,
        "package": "mcp-tally",
        "install": "npx -y mcp-tally",
        "envVars": ["TALLY_API_KEY"],
        "phases": ["4.3 authorization", "4.7 upgradeability"],
        "feeds": ["attack-surface.json", "recon.json"],
        "description": "Tally: on-chain governance proposals, voting power distribution, delegation patterns. GraphQL. Centralization risk.",
        "rateLimit": {"requests": 100, "window": "minute"},
        "fallbacks": [],
    },
    # Oracles (alternatives to Chainlink)
    {
        "name": "pyth",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["4.4 external-deps", "4.8 async-composition"],
        "feeds": ["recon.json", "fingerprint.json"],
        "description": "Pyth Network via mcp-fetch: price feed data, confidence intervals, publish times. For Pyth-dependent protocols.",
        "rateLimit": None,
        "fallbacks": ["chainlink"],
        "fetchEndpoints": [
            "https://hermes.pyth.network/api/latest_price_feeds?ids[]={feed_id}",
            "https://hermes.pyth.network/v2/updates/price/latest?ids[]={feed_id}",
        ],
    },
    {
        "name": "chronicle",
        "tier": 6,
        "package": "mcp-chronicle",
        "install": "npx -y mcp-chronicle",
        "envVars": [],
        "phases": ["4.4 external-deps"],
        "feeds": ["recon.json", "fingerprint.json"],
        "description": "Chronicle: MakerDAO oracle system, median feeds, Scribe oracle. For MakerDAO/Chronicle-dependent protocols.",
        "rateLimit": None,
        "fallbacks": ["chainlink"],
    },
    {
        "name": "redstone",
        "tier": 6,
        "package": "mcp-redstone",
        "install": "npx -y mcp-redstone",
        "envVars": [],
        "phases": ["4.4 external-deps", "4.8 async-composition"],
        "feeds": ["recon.json", "fingerprint.json"],
        "description": "RedStone: modular oracle, EVM calldata-based delivery, pull model. For RedStone-dependent protocols.",
        "rateLimit": None,
        "fallbacks": ["chainlink"],
    },
    # L2 Risk
    {
        "name": "l2beat",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["0.1 scoping", "4.4 external-deps", "7 severity-triage"],
        "feeds": ["recon.json", "severity-calibration.json"],
        "description": "L2Beat via mcp-fetch: L2 risk assessments, TVL per rollup, technology classification, upgrade delays. No install needed.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://l2beat.com/api/scaling/summary",
            "https://l2beat.com/api/scaling/tvl/{project}",
            "https://l2beat.com/api/scaling/activity/{project}",
        ],
    },
    # Chain-Specific RPCs
    {
        "name": "starknet",
        "tier": 6,
        "package": "mcp-starknet",
        "install": "npx -y mcp-starknet",
        "envVars": ["STARKNET_RPC_URL"],
        "phases": ["1.3.1 metadata", "1.3.4 structural", "4.1 value-flow", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Starknet RPC: Sierra contract state, Cairo execution traces, storage proofs. For Starknet audits.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "sui",
        "tier": 6,
        "package": "mcp-sui",
        "install": "npx -y mcp-sui",
        "envVars": [],
        "phases": ["1.3.1 metadata", "1.3.4 structural", "4.1 value-flow", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Sui RPC: Move object/package state, dynamic fields, transaction effects. For Move/Sui audits.",
        "rateLimit": None,
        "fallbacks": [],
    },
    {
        "name": "aptos",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["1.3.1 metadata", "1.3.4 structural", "4.1 value-flow", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Aptos fullnode REST via mcp-fetch: Move module state, resources, events, table items. Plain REST GET, no key ({network} = mainnet / testnet).",
        "rateLimit": None,
        "fallbacks": ["sui"],
        "fetchEndpoints": [
            "https://fullnode.{network}.aptoslabs.com/v1/accounts/{address}/modules",
            "https://fullnode.{network}.aptoslabs.com/v1/accounts/{address}/resources",
            "https://fullnode.{network}.aptoslabs.com/v1/accounts/{address}/events/{eventHandle}/{field}",
        ],
    },
    {
        "name": "cosmos",
        "tier": 6,
        "routing": "fetch",
        "package": None,
        "install": None,
        "envVars": [],
        "phases": ["1.3.1 metadata", "4.4 external-deps", "4.8 async-composition"],
        "feeds": ["fingerprint.json", "recon.json", "attack-surface.json"],
        "description": "Cosmos LCD via mcp-fetch: IBC channel state, validator sets, governance params. Plain REST GET over the public cosmos.directory proxy, no key ({chain} = cosmoshub / osmosis / …); point at a private LCD by swapping the host.",
        "rateLimit": None,
        "fallbacks": [],
        "fetchEndpoints": [
            "https://rest.cosmos.directory/{chain}/ibc/core/channel/v1/channels",
            "https://rest.cosmos.directory/{chain}/cosmos/staking/v1beta1/validators",
            "https://rest.cosmos.directory/{chain}/cosmos/gov/v1beta1/proposals",
        ],
    },
    {
        "name": "solana",
        "tier": 6,
        "package": "mcp-solana",
        "install": "npx -y mcp-solana",
        "envVars": ["SOLANA_RPC_URL"],
        "phases": ["1.3.1 metadata", "1.3.4 structural", "4.1 value-flow", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Solana RPC: account data, program logs, transaction simulation. For Anchor/native Solana audits.",
        "rateLimit": None,
        "fallbacks": [],
    },
    # Compliance & Risk
    {
        "name": "chainalysis",
        "tier": 6,
        "package": "mcp-chainalysis",
        "install": "npx -y mcp-chainalysis",
        "envVars": ["CHAINALYSIS_API_KEY"],
        "phases": ["7 severity-triage", "9.3 operational-readiness"],
        "feeds": ["severity-calibration.json", "remediation.json"],
        "description": "Chainalysis/TRM: address sanctions screening, risk scoring. Operational/compliance risk assessment.",
        "rateLimit": {"requests": 100, "window": "minute"},
        "fallbacks": [],
    },
]


@mcp.tool()
def list_external_servers(
    tier: int | None = None,
    engagement_type: str | None = None,
    phase: str | None = None,
) -> list[dict]:
    """List external MCP servers that complement audit-core.

    These servers provide on-chain data, web search, and knowledge base
    capabilities that audit-core tools can reference during an audit.
    Filter by tier (1=essential, 2=high-value, 3=nice-to-have,
    4=extended-coverage, 5=domain-specific, 6=niche-conditional).

    **Phase-gated like the internal tools.** Each server declares the phases it
    serves; this narrows the list to the servers relevant to the phase you are in
    the same way ``set_phase`` narrows the internal tool surface. By default it
    follows the active ``set_phase`` selection (so after ``set_phase("p3")`` you
    see only the p3-relevant servers); pass an explicit *phase* (``"p0"``..``"p10"``,
    comma/space-separated, or ``"all"`` to ungate) to override. Cross-cutting
    servers (no specific phase) are always shown, mirroring the always-on ``core``
    group.

    Pass ``engagement_type="bug_bounty"`` to elevate the immunefi server
    to Tier 1 and move it to the top of the list automatically.

    Servers with ``"routing": "fetch"`` don't need a separate install —
    use mcp-fetch to hit their endpoints directly.
    """
    servers = _EXTERNAL_SERVERS

    # For bug-bounty engagements, elevate immunefi to Tier 1 and surface it first
    if engagement_type in ("bug_bounty", "immunefi"):
        immunefi_elevated = None
        rest: list[dict] = []
        for s in servers:
            if s["name"] == "immunefi":
                immunefi_elevated = {**s, "tier": 1}
            else:
                rest.append(s)
        if immunefi_elevated:
            servers = [immunefi_elevated] + rest

    # Phase gating: an explicit `phase` overrides; otherwise follow the active
    # set_phase selection. None (ungated) → every server, unchanged behaviour.
    active = (
        mcp_phases.parse_phase_selector(phase) if phase is not None
        else _active_groups
    )
    if active is not None:
        wanted = active | set(mcp_phases.ALWAYS_ON_GROUPS)
        servers = [
            s for s in servers
            if mcp_phases.external_server_groups(s.get("phases", [])) & wanted
        ]

    if tier is not None:
        return [s for s in servers if s["tier"] == tier]
    return servers


@mcp.tool()
def check_external_server_env(
    name: str | None = None,
    repo: str | None = None,
    output_dir: str | None = None,
) -> dict:
    """Check which external MCP servers have their required env vars set.

    Returns readiness status for each server. Pass a server name to check
    only that server, or omit to check all. Also covers the keyed external
    APIs audit-core calls itself (``jev``), which are not MCP servers.

    *repo* / *output_dir* name the run this pre-flight belongs to. The probe
    itself reads only this process's environment and ignores both — they exist
    because the dispatch-layer recorder derives the ledger path from the call's
    OWN arguments, and this was the one phase-tagged tool of 249 whose schema
    could not carry either. #3555 put it in the p0 denominator (a pre-flight
    invisible to closure is one a run can skip while reporting the phase closed)
    without giving it a numerator, so on any run with a non-default output dir it
    ran, returned a correct answer, and stayed `open` in `phase_status` forever —
    closable only by a waiver, which claims the tool did not APPLY and is the
    wrong record for a tool that ran. Kept MCP-only deliberately: it reports the
    MCP server process's env, and a CLI invocation would answer for a different
    shell. (#3698)
    """
    import os

    results: dict[str, dict] = {}
    known = _EXTERNAL_SERVERS + _EXTERNAL_KEYED_APIS
    servers = known
    if name:
        servers = [s for s in known if s["name"] == name]
        if not servers:
            return {"error": f"unknown server: {name}",
                    "available": [s["name"] for s in known]}

    for srv in servers:
        env_vars = srv["envVars"]
        if not env_vars:
            results[srv["name"]] = {"ready": True, "missing": []}
        else:
            missing = [v for v in env_vars if not os.environ.get(v)]
            results[srv["name"]] = {
                "ready": len(missing) == 0,
                "missing": missing,
            }
    return results


@mcp.tool()
def tools_report(
    deep: bool = False,
    repo: str | None = None,
    output_dir: str | None = None,
) -> dict:
    """Report which optional external tools are installed on PATH.

    The framework orchestrates ~40 optional analysis tools that degrade
    gracefully when missing; this reports availability grouped by pipeline
    phase and category, so an agent knows how much of each phase will run.
    Distinct from ``check_external_server_env`` (which checks MCP-server env).

    With *deep*, each present binary is additionally run once to check it can
    start, so an installed-but-crashing tool reports missing with an ``error``
    instead of ✓. Costs one subprocess per tool.

    Pass *repo* to also answer the TARGET's half of the phase reconciliation:
    the p1 bytecode suite (Heimdall / EVMole / evm-cfg-builder / Ethersolve)
    applies only to a source-less target, so on a repo that ships Solidity those
    entries come back `applicability: not-applicable` with the reason recorded,
    instead of the auditor hand-answering them on every run. Without *repo* a
    conditional tool reports `undetermined` — never applicable, never N/A.
    """
    from audit_core.tools_report import report_dict, target_facts

    facts = None
    if repo:
        r, o = _resolve(repo, output_dir)
        facts = target_facts(r, _upstream(o, "p0_scoping", "scope.json") or None)
    # `deep` additionally runs each present binary once to check it can start,
    # which catches a tool that answers PATH and then crashes. It costs a
    # subprocess per tool, so it is opt-in here to stay inside the MCP call
    # budget; the CLI (`audit-core tools`) runs it by default.
    return report_dict(deep=deep, target=facts)


# ── Phase-based tool gating (see audit_core.mcp_phases) ─────────────────────
#
# Registered LAST so the snapshot below captures every tool (including the two
# control tools). Gating is opt-in: _active_groups is None → the full set is
# exposed (unchanged behaviour). ``set_phase`` narrows the live set to a phase
# and notifies the client; ``--phase`` / AUDIT_CORE_MCP_PHASES do it at startup.


@mcp.tool(name="engagement_mode")
def set_mode(
    repo: str, mode: str = "", base: str = "", head: str = "",
    output_dir: str | None = None,
) -> dict:
    """Record what kind of engagement this is: ``formal``, ``bounty`` or ``pr-diff``.

    Call it once, before the first tool. ``bounty`` (a contest target) waives
    engagement_terms, intake, sbom, effort_estimate, disclosure and all of p10.
    ``pr-diff`` waives the same and scope_signoff, and needs *base*, the revision
    the diff is against. ``formal`` waives nothing and is the default. With no
    *mode*, returns the recorded one. The waivers show as AUTO_NA in
    ``phase_status``, so do not record them by hand.
    """
    from audit_core.phase_closure import engagement_mode, set_engagement_mode

    _r, o = _resolve(repo, output_dir)
    if not mode:
        return engagement_mode(o)
    try:
        return set_engagement_mode(o, mode, base=base, head=head, via="mcp")
    except ValueError as exc:
        return {"error": str(exc)}


@mcp.tool()
def phase_status(repo: str, output_dir: str | None = None, phase: str = "") -> dict:
    """What each pipeline phase still has open before the next one may run.

    The phase-order gate refuses a tool while an earlier phase has unaccounted
    tools; this is how you see what those are. Each entry reports the phase's
    expected tool count, how many are accounted for (ran / skipped / degraded /
    waived), and the names still open. Read it when a call is refused, and at
    the end of a phase to reconcile the surface before moving on.

    ``decidedNothing`` / ``undecided`` are the other half of the reconciliation:
    tools that ran, wrote an artefact and decided nothing (an empty fact base, a
    campaign whose tests aborted before comparing). They are accounted for and
    do not block, but a phase closing with a high count did less than its tool
    tally suggests. ``states`` is the whole reconciliation, computed here so that
    nobody has to write it: RAN, AUTO_NA (the engagement mode or an existing
    artifact rules the tool out, reason in ``autoNa``), SKIPPED_MISSING_BINARY,
    WAIVED and OPEN. Act on OPEN only. ``specialists`` reports the same question for the phase's
    fan-out: which of its specialist lanes were dispatched, which the lead ran
    itself, and which are unaccounted.
    """
    from audit_core.phase_closure import (
        closure,
        engagement_mode,
        gate_enabled,
        ledger_path,
    )

    _r, o = _resolve(repo, output_dir)
    reports = [r.to_dict() for r in closure(o)]
    if phase:
        reports = [r for r in reports if r["phase"] == phase]
        if not reports:
            return {"error": f"unknown phase: {phase}"}
    return {
        "gateEnabled": gate_enabled(),
        "mode": engagement_mode(o)["name"],
        "ledger": str(ledger_path(o)),
        "phases": reports,
    }


@mcp.tool()
def phase_waive(
    repo: str,
    phase: str,
    tool: str,
    reason: str,
    output_dir: str | None = None,
    kind: str = "not_applicable",
) -> dict:
    """Record a tool as not applicable to this target, so its phase can close.

    The completeness contract says an unrun tool must be a decision, not an
    oversight — this is where the decision is recorded. *tool* is a name, a
    comma-separated list, or ``"*"`` for everything still open in *phase*.
    *reason* is required and is kept in the ledger beside the waiver.

    Use it for a tool the target genuinely has no surface for. A tool you simply
    have not run yet is not a waiver; run it.

    **Phases run IN ORDER.** A waiver is never the way past a phase that has not
    finished. If an earlier phase is still running in another session, wait for
    it: waiving its open tools closes out that agent's in-flight work, and it is
    not told. When you are overriding phase ordering anyway, say so with
    ``kind="ordering_override"`` — that is a visible category rather than a row
    shaped exactly like a considered N/A call, and ``"*"`` is refused for it.
    (#3590)
    """
    from audit_core.phase_closure import record_waiver

    _r, o = _resolve(repo, output_dir)
    names = tuple(t.strip() for t in tool.split(",") if t.strip())
    if not names:
        return {"error": "tool needs at least one name"}
    try:
        return record_waiver(o, phase, names, reason, via="mcp", kind=kind)
    except ValueError as exc:
        return {"error": str(exc)}


@mcp.tool()
def record_specialist(
    repo: str,
    phase: str,
    specialist: str,
    status: str = "dispatched",
    note: str = "",
    output_dir: str | None = None,
) -> dict:
    """Record how one of a phase's specialist lanes was covered.

    A phase lead fans out to the specialists named in its own ``## Specialists``
    section, and until this existed nothing recorded whether it did. On a real
    run the p5 lead spawned two of its four, absorbed the other two's work, and
    the phase closed clean — the narrowing surfaced only because a human asked,
    and the lead's own assessment afterwards was that four high-value invariants
    had been budget casualties rather than technical walls. The p4 manual-review
    phase could always answer this (every finding carries a ``lane``); this is
    the same fact for every other phase.

    *status* is one of:

    ``dispatched``      you spawned the specialist and it did the work.
    ``lead``            **you did that specialist's work yourself.** A legitimate
                        call. Record it — the point is that it is visible, not
                        that it is forbidden.
    ``not_applicable``  the target has no surface for the lane; *note* is
                        required and says why.

    Recording never blocks: an unaccounted lane shows in ``phase_status`` as
    ``specialists.unaccounted`` and does not hold the phase-order gate. Call it
    once per lane, as you go — a lead that batches the calls to the end loses
    them all to an interrupt.
    """
    from audit_core.phase_closure import record_specialist as _record

    _r, o = _resolve(repo, output_dir)
    try:
        return _record(o, phase, specialist, status=status, note=note, via="mcp")
    except ValueError as exc:
        return {"error": str(exc)}


@mcp.tool()
def record_tool_defect(
    repo: str,
    tool: str,
    symptom: str,
    diagnosis: str,
    output_dir: str | None = None,
    phase: str = "",
    verdict: str = "framework-defect",
    files_changed: str = "",
    regression_test: str = "",
    rerun: str = "not-rerun",
    rerun_via: str = "",
    artifacts_invalidated: str = "",
    reported_by: str = "",
    update_index: int | None = None,
    rerun_evidence: str = "",
) -> dict:
    """Record an audit-core defect found — and fixed — while this audit ran.

    A core utility, not a phase tool: any phase can hit one. Written by the
    `tool-debugger` agent after it reproduces a defect, patches the framework
    and re-runs the corrected tool.

    The record exists because a mid-run fix makes the run's provenance
    non-trivial: afterwards the artifacts on disk came from two versions of
    audit-core, and nothing else says which came from which. `validate` reads
    this and refuses to call the run clean while a fixed tool has not been
    re-run, or an artifact it invalidated has not been regenerated.

    **Re-run through the CLI, not through this server.** This process imported
    `audit_core` at startup, so a patch on disk has not changed the code it
    executes: calling the MCP tool again re-runs the DEFECT and returns an
    artifact that looks corrected only because the source is. The returned
    `rerunCommand` is the argv that runs the fix in a fresh interpreter, and
    `serverRestartRequired` says whether this server is now stale for every
    other tool too.

    *verdict* is the honest half. Only `framework-defect` may carry a code
    change; a report that turns out to describe the TARGET is
    `target-property`, with no edit. Loosening a zero-false-positive detector
    until an agent's expected finding appears is the failure mode this
    vocabulary exists to make visible.

    *update_index* closes out an EXISTING row's re-run rather than appending:
    the record is written before the re-run (this call is what hands back
    `rerunCommand`), so `rerun` starts at `not-rerun` and something has to be
    able to move it. Without that, the only ways to say "it has been re-run"
    were a duplicate row or a hand-edit. Only the re-run fields move — the
    symptom, diagnosis, verdict and files changed stay immutable. Note that an
    update from a STALE server is still a write of the agent's own claim rather
    than a re-run, so it is safe here; the *re-run itself* still goes through
    the CLI. (#3696)
    """
    from audit_core.phase_closure import _now
    from audit_core.tool_defects import (
        ToolDefect,
        framework_rev,
        record_defect,
        rerun_command,
        server_is_stale,
        update_rerun,
        validation_issues,
    )

    _r, o = _resolve(repo, output_dir)

    def _split(raw: str) -> list[str]:
        return [x.strip() for x in str(raw or "").split(",") if x.strip()]

    if update_index is not None:
        try:
            row = update_rerun(
                o, int(update_index), rerun=rerun, rerun_via=rerun_via,
                evidence=rerun_evidence,
            )
        except (IndexError, ValueError) as exc:
            return {"error": str(exc)}
        return {
            "updated": row,
            "index": int(update_index),
            "defectCount": len(load_tool_defects(o).get("defects") or []),
            "issues": [{"severity": s, "message": m}
                       for s, m in validation_issues(o)],
        }

    missing = [n for n, v in (("tool", tool), ("symptom", symptom),
                              ("diagnosis", diagnosis)) if not str(v or "").strip()]
    if missing:
        return {"error": f"{', '.join(missing)} are required when recording a new "
                         f"defect (omit them only with update_index)"}

    stale = server_is_stale() or bool(_split(files_changed))
    defect = ToolDefect(
        tool=tool,
        phase=phase or (mcp_phases.group_for(tool, "") or ""),
        symptom=symptom,
        diagnosis=diagnosis,
        verdict=verdict,
        filesChanged=_split(files_changed),
        regressionTest=regression_test,
        rerun=rerun,
        rerunVia=rerun_via,
        artifactsInvalidated=_split(artifacts_invalidated),
        revBefore=framework_rev(),
        revAfter=framework_rev(),
        serverRestartRequired=stale,
        reportedBy=reported_by,
        at=_now(),
    )
    record_defect(o, defect)
    issues = validation_issues(o)
    out: dict = {
        "recorded": defect.to_dict(),
        "defectCount": len(load_tool_defects(o).get("defects") or []),
        "rerunCommand": " ".join(rerun_command(tool, repo, output_dir)),
        "serverRestartRequired": stale,
        "issues": [{"severity": s, "message": m} for s, m in issues],
    }
    if stale:
        out["note"] = (
            "This MCP server is running the PRE-FIX modules and will keep "
            "doing so until it is restarted; a source edit cannot reach an "
            "already-imported module. Re-run the corrected tool with "
            "`rerunCommand` (a fresh interpreter), and restart/reconnect the "
            "server before making further MCP calls that touch the changed "
            "code."
        )
    return out


def load_tool_defects(output_dir: Path) -> dict:
    from audit_core.tool_defects import load_defects

    return load_defects(output_dir)


@mcp.tool()
def list_tool_groups(ctx: Context | None = None) -> dict:
    """List the MCP tool groups (audit phases + p3 scanner sub-groups) and which
    are active.

    Tools are grouped by audit phase (``p0``..``p10``), plus ``core`` utilities;
    phase 3's ~54 source-level scanners are split into ``p3-scan:*`` sub-groups.
    Use ``set_phase`` to narrow the visible tool set to the phase you are working
    in (``scan_all`` in ``p3`` still runs every scanner).

    ``activeGroups`` is **this session's** phase — what its calls are judged
    against. It used to report the shared ``tools/list`` state instead, so an
    operator debugging a phase problem was shown whichever phase another session
    had selected last and had no way to see their own. ``advertisedGroups`` is
    that shared listing, reported separately and only when the two disagree.
    (#3348)"""
    summ = mcp_phases.groups_summary(_GROUP_MAP)
    mine = _groups_for_session(_session_key(ctx))
    out: dict[str, object] = {
        "activeGroups": sorted(mine) if mine else "all",
        "alwaysOn": sorted(mcp_phases.ALWAYS_ON_GROUPS),
        "groups": {g: {"count": len(names), "tools": names} for g, names in sorted(summ.items())},
    }
    if sorted(mine or ()) != sorted(_active_groups or ()):
        out["advertisedGroups"] = (
            sorted(_active_groups) if _active_groups else "all"
        )
        out["note"] = (
            "tools/list is served from one shared registry, so it advertises "
            "the UNION of every session's phase (#3473). Your calls are judged "
            "against activeGroups, so a tool in the listing that is outside "
            "your phase is refused; nothing in your phase is ever missing"
        )
    return out


def _open_phases_before(output_dir: str | None, requested: set[str] | None) -> list:
    """Phases before the requested one that the ledger still shows open. (#3590)

    Returns ``[]`` when no output dir is in hand or the ledger cannot be read —
    an absent warning is honest, an invented one is not.
    """
    if not output_dir or not requested:
        return []
    phases = sorted(
        head for head in (g.split("-", 1)[0] for g in requested)
        if head.startswith("p") and head[1:].isdigit())
    if not phases:
        return []
    try:
        from audit_core.phase_closure import open_before

        return open_before(Path(output_dir), phases[0])
    except Exception:  # noqa: BLE001 — a warning must never break the switch
        return []



@mcp.tool()
async def set_phase(
    phase: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Narrow the visible MCP tools to an audit phase (or restore the full set).

    *phase* is a comma/space-separated selector: a phase (``p0``..``p10``), a
    phase-3 scanner sub-group (``p3-scan:erc`` / ``:aa`` / ``:crypto`` / ``:core``,
    or ``p3-scan`` for all of them), ``core``, or ``all`` to ungate. The always-on
    ``core`` utilities and these control tools stay visible in every phase. No
    capability is removed — switching phases re-exposes the others. The client is
    notified of the change (tools/list_changed).

    An unknown selector is **rejected**, leaving the active groups untouched: it
    used to be accepted verbatim, and since only matching groups survive gating,
    a typo or a plausible-but-wrong id (``P4``, ``p4-review``, ``4``) silently
    collapsed the surface to the always-on core tools while reporting success —
    the agent then reads "this phase has no tools" and skips it. (#2440)"""
    global _active_groups
    requested, unknown = _resolve_phase_selector(phase)
    if unknown:
        return {
            "error": f"unknown phase group(s): {', '.join(unknown)}",
            "unknownGroups": unknown,
            "knownGroups": sorted(_known_groups()),
            "activeGroups": sorted(_active_groups) if _active_groups else "all",
            "visibleToolCount": len(mcp._tool_manager._tools),
        }
    key = _session_key(ctx)
    prev_groups = _groups_for_session(key)
    previous = sorted(prev_groups) if prev_groups else None
    _active_groups_by_session[key] = requested
    # The listing becomes the UNION of every session's phase, not this caller's.
    # `tools/list` is served from a single registry MCPServer does not partition
    # per session, and assigning `requested` here made it last-writer-wins: a
    # concurrent phase lead's advertised surface was replaced out from under it.
    # Enforcement stays per-session, so over-advertising costs nothing while
    # under-advertising makes an agent skip a phase it was told is empty. (#3473)
    #
    # What must NOT move is the startup default `_default_groups`: it is what a
    # session that never called `set_phase` is enforced against, and moving it
    # here is what let one shell's phase refuse another shell's calls.
    # Enforcement reads `_groups_for_session`, never this. (#3301, #3348)
    _active_groups = _advertised_groups()
    _apply_gating()
    if ctx is not None:
        try:
            await ctx.session.send_tool_list_changed()
            await ctx.notify_tools_changed()
        except Exception:  # noqa: BLE001 — best-effort; static gating still applied
            pass
    result: dict[str, object] = {
        # THIS session's phase, which is what its calls are judged against --
        # not the shared listing, which is now a union over every session and
        # would overstate what this session may call. (#3348, #3473)
        "activeGroups": sorted(requested) if requested else "all",
        "visibleToolCount": len(mcp._tool_manager._tools),
    }
    if previous is not None and sorted(requested or ()) != previous:
        # This session's OWN previous phase. It used to be able to name another
        # session's, because the shared state it read was last-writer-wins.
        result["replacedActiveGroups"] = previous
    if sorted(_active_groups or ()) != sorted(requested or ()):
        result["advertisedGroups"] = (
            sorted(_active_groups) if _active_groups else "all"
        )
    # Enforcement is per-session, and since #3473 the listing no longer belongs
    # to one session either -- it is the union. A concurrent session's surface
    # is therefore never narrowed by this call, only widened, so say that
    # rather than warning about a displacement that no longer happens. (#3301)
    others = {
        k: sorted(g) if g else "all"
        for k, g in _active_groups_by_session.items()
        if k != key and sorted(g or ()) != sorted(requested or ())
    }
    # The gate lives at TOOL-INVOCATION time, so `set_phase("p6")` succeeded
    # while p5 had 24 tools open and the agent found out only after reading the
    # source, planning the PoCs and reaching for its first p6 tool. Late gating
    # is much weaker than refusing the switch: by then the agent has burned its
    # context and is motivated to waive rather than stall. The ledger is right
    # here on disk; read it. (#3590)
    open_earlier = _open_phases_before(output_dir, requested)
    if open_earlier:
        result["openEarlierPhases"] = [c.to_dict() for c in open_earlier]
        result["orderingWarning"] = (
            "phases run IN ORDER, and "
            + ", ".join(
                f"{c.phase} is open ({c.accounted}/{c.expected} accounted for, "
                f"{len(c.open_tools)} open)" for c in open_earlier)
            + ". Finish it before working here. If another session is running "
            "it right now, wait for that session: waiving its open tools "
            "closes out in-flight work and it is not told. A waiver is for a "
            "tool that does not apply to this target, never for a phase that "
            "has not finished"
        )
    if others:
        result["otherSessionPhases"] = others
        result["note"] = (
            f"{len(others)} other session(s) are on a different phase "
            f"{list(others.values())}. tools/list is served from one shared "
            f"registry, so it advertises the union of every session's phase; "
            f"their calls stay judged against their own phase, and this call "
            f"cannot narrow what they are advertised"
        )
    return result


@mcp.tool()
def set_verbosity(mode: str) -> dict:
    """Set how much each tool returns — ``full`` or ``terse``.

    In ``terse`` mode a tool returns a compact digest (counts + the ``audit://``
    resource URI) instead of the full artifact JSON, which it still writes to
    disk. Read the full artifact via its ``audit://<name>`` resource only when
    you need finding-level detail. ``full`` (default) returns the whole artifact
    inline. Saves large amounts of context over a multi-phase audit — the same
    ``static-analysis.json`` is otherwise re-returned in full by every scan."""
    global _terse
    _terse = str(mode).strip().lower() in ("terse", "digest", "summary", "1", "true", "on")
    return {"mode": "terse" if _terse else "full"}


# Snapshot the full registry once, at import time, after every tool (including
# the control tools above) is registered. All gating filters from this snapshot.
_ALL_TOOLS: dict = dict(mcp._tool_manager._tools)
_GROUP_MAP: dict[str, str] = mcp_phases.build_group_map(_ALL_TOOLS)
#: What ``tools/list`` currently advertises. MCPServer serves the listing from one
#: ``mcp._tool_manager._tools`` dict it does not partition per session, so this
#: is unavoidably last-writer-wins. It is a **listing** state and nothing else:
#: enforcement must never read it (see :func:`_groups_for_session`).
_active_groups: set[str] | None = None

#: The phase a session that has never called ``set_phase`` is held to. Set once
#: at startup from ``--phase`` / ``AUDIT_CORE_MCP_PHASES`` and never moved
#: afterwards.
#:
#: This used to be ``_active_groups`` itself, which ``set_phase`` overwrites on
#: every call — so "the process default" silently became "whatever phase the
#: last session selected". A fresh session inherited it and had its calls
#: enforced against a *foreign* phase: with one shell's audit finishing at p9,
#: another shell working in p3 had every p3 call refused, and the operator's
#: only way forward was to abandon the MCP surface for the CLI mid-audit. The
#: #3301 note below claimed cross-session interference could no longer make a
#: permitted call fail; that held only for a session that had itself called
#: ``set_phase``. (#3348)
_default_groups: set[str] | None = None

# Per-session phase state (#3301).
#
# ``_active_groups`` alone is one phase for the whole process, shared by the main
# agent and every subagent granted this server — so a lead calling ``set_phase``
# changed what its parent could see, and the symptom was a tool that read as
# non-existent.
#
# **What is and is not fixed.** ``tools/list`` is served from a single
# ``mcp._tool_manager._tools`` dict that MCPServer does not partition per session,
# so the *advertised* surface still reflects whichever session called
# ``set_phase`` last. What is now per-session is **enforcement**: a call is
# checked against the *calling session's* phase, and a tool that session is
# entitled to is dispatched from the ``_ALL_TOOLS`` snapshot even when another
# session has narrowed the shared registry. So cross-session interference can no
# longer make a permitted call fail — only the listing is shared.
_active_groups_by_session: dict[str, set[str] | None] = {}


def _session_key(context: object | None) -> str:
    """What stays the same over the calls of one client, or ``"default"``.

    Not the session object: the SDK builds one per request. Over stdio the process
    serves one client, so there is nothing to tell apart, as for a caller in this
    process. Over HTTP it is the session the server opened for this client. Protocol
    2026-07-28 has no sessions, so there the client is all there is, and two agents
    that share a token share their phase. The client comes from the token and never
    from a header, so no client can name another one's session.
    """
    try:
        request = context.request_context.request  # type: ignore[union-attr,attr-defined]
        client = request.scope[mcp_phases.CLIENT_KEY]
    except Exception:  # noqa: BLE001 — no HTTP request behind this call
        return "default"
    return f"{client}/{request.headers.get('mcp-session-id', '')}"


def _groups_for_session(key: str) -> set[str] | None:
    """The phase groups *key* is enforced against.

    Falls back to the **startup** default, never to ``_active_groups`` — that is
    the shared listing state, which every ``set_phase`` overwrites, so falling
    back to it made a fresh session inherit another session's phase and refused
    calls it was entitled to make. Narrowing is opt-in per session: a session
    that has not chosen a phase is held only to what the operator configured at
    startup, which is usually nothing. (#3348)
    """
    if key in _active_groups_by_session:
        return _active_groups_by_session[key]
    return _default_groups


def _advertised_groups() -> set[str] | None:
    """The groups the shared ``tools/list`` should advertise. (#3473)

    The **union** of every session's phase, not the last writer's. MCPServer does
    not partition ``tools/list`` per session, so `set_phase` used to assign the
    caller's phase to the shared registry outright: a `triage-analyst` subagent
    mid-p3 had its advertised surface replaced by the main session's p2, and the
    only trace was a ``replacedActiveGroups`` field only the caller ever sees.
    Under ``/audit``, which fans out to concurrent phase leads by design, that is
    the normal case rather than an edge case.

    Union because the two directions of error are not symmetric. Over-advertising
    is recoverable: enforcement is per-session and still refuses a call outside
    the caller's own phase, so the worst case is a tool listed that this session
    may not use. Under-advertising is not: a client that re-reads ``tools/list``
    after a ``tools/list_changed`` it did not cause sees another phase's tools,
    reads "this phase exposes no tools", and skips real work while reporting the
    phase complete -- the exact end state #2440 fixed for typo'd selectors,
    reached through a different door.

    ``None`` (advertise everything) when any session is ungated, since that is
    the union too.
    """
    seen = list(_active_groups_by_session.values())
    if not seen:
        return _default_groups
    if any(g is None or not g for g in seen):
        return None
    union: set[str] = set()
    for groups in seen:
        union |= groups or set()
    return union or None


def _known_groups() -> set[str]:
    """Every group id a selector may name, including the ``p3-scan`` umbrella.

    Derived from the live registry rather than a hand-kept list, so a new tool
    (or a new p3 scanner sub-group) is selectable the moment it registers. (#2440)
    """
    groups = set(_GROUP_MAP.values()) | set(mcp_phases.ALWAYS_ON_GROUPS)
    if any(g.startswith("p3-scan:") for g in groups):
        # `active_tool_names` treats a bare "p3-scan" as every sub-group.
        groups.add("p3-scan")
    return groups


def _resolve_phase_selector(raw: str | None) -> tuple[set[str] | None, list[str]]:
    """Parse *raw* into ``(groups, unknown_tokens)``.

    ``groups`` is ``None`` for the ungated full surface. Tokens are matched
    case-insensitively, so ``P4`` selects ``p4`` instead of silently matching
    nothing; anything that resolves to no group is returned in
    ``unknown_tokens`` for the caller to reject or warn about. (#2440)
    """
    tokens = mcp_phases.parse_phase_selector(raw)
    if tokens is None:
        return None, []
    by_lower = {g.lower(): g for g in _known_groups()}
    resolved: set[str] = set()
    unknown: list[str] = []
    for token in sorted(tokens):
        group = by_lower.get(token.lower())
        if group is None:
            unknown.append(token)
        else:
            resolved.add(group)
    return resolved, unknown


def _apply_gating() -> None:
    """Set the live tool registry to the active groups' tools (or all)."""
    if _active_groups is None:
        mcp._tool_manager._tools = dict(_ALL_TOOLS)
        return
    keep = mcp_phases.active_tool_names(_GROUP_MAP, _active_groups)
    mcp._tool_manager._tools = {n: t for n, t in _ALL_TOOLS.items() if n in keep}


def _groups_exposing(name: str) -> list[str]:
    """The phase selectors that would make *name* callable again."""
    group = _GROUP_MAP.get(name)
    if not group:
        return ["all"]
    out = [group]
    if group.startswith("p3-scan:"):
        # A bare "p3-scan" selects every sub-group, and is usually what the
        # caller actually wants for a targeted detector re-run.
        out.append("p3-scan")
    return [*out, "all"]


def _gate_output_root(
    arguments: dict, *, allow_output_only: bool = False,
) -> Path | None:
    """The audit-output root a tool call will write under, or ``None``.

    Resolved from the call's own arguments with the same rule the tools use, so
    the gate reads the ledger the tool is about to write to. A call with no
    resolvable repo is left alone — it will fail on its own terms, and a
    bookkeeping check must not be the thing that reports it.

    *allow_output_only* falls back to a bare ``output_dir``. That reasoning
    above is right for the ORDER gate, which must not block a call it cannot
    place; it is wrong for the RECORDER, which is bookkeeping about a call that
    already succeeded. `detector_benchmark` scores every detector against the
    built-in labeled corpus, so it correctly has no ``repo`` — and was
    therefore the one phase-gated MCP tool that could never be recorded, while
    the same tool recorded normally through the CLI. `phase_status` showed a p3
    tool open after it ran, the gate held p4, and the operator's exits were a
    re-run or a false N/A. (#3651)
    """
    repo = arguments.get("repo")
    if not isinstance(repo, str) or not repo:
        out = arguments.get("output_dir")
        if allow_output_only and isinstance(out, str) and out:
            try:
                return Path(out).expanduser().resolve()
            except (OSError, ValueError):
                return None
        return None
    try:
        return _resolve(repo, arguments.get("output_dir"))[1]
    except (RepoNotFound, OSError, ValueError):
        return None


def _phase_order_gate(name: str, arguments: dict):
    """The phase-order decision for one tool call, or ``None`` to allow it."""
    from audit_core.phase_closure import check_phase_order

    output_dir = _gate_output_root(arguments)
    if output_dir is None:
        return None
    return check_phase_order(name, output_dir)


def _record_phase_run(
    name: str, arguments: dict, result: object = None, seconds: float | None = None,
) -> None:
    """Record a completed tool call in the phase ledger.

    Reached only after the tool returned: a call that raises records nothing, so
    a phase cannot be closed by a tool that failed. ``skipped`` (the binary was
    absent) and ``degraded`` (it ran on an unmet upstream) both still *account*
    for the tool — the distinction is kept for the operator reading
    ``phase_status``, not for the gate.
    """
    from audit_core.phase_closure import (
        canonical_tool,
        record_run,
        status_after_run,
        undecided_reason,
    )
    from audit_core.phase_inputs import PHASE_INPUTS, check_preconditions

    key = canonical_tool(name)
    if key is None:
        return
    output_dir = _gate_output_root(arguments, allow_output_only=True)
    if output_dir is None:
        return
    # An analyzer whose own runs failed does not account for the tool: the phase
    # stays open until it is re-run or the gap is waived. (#3311)
    status = status_after_run(key, output_dir)
    if status == "ran" and isinstance(result, dict) and str(
        result.get("skippedReason") or ""
    ).strip():
        status = "skipped"
    spec = next((s for s in PHASE_INPUTS.values() if s.mcp_tool == key), None)
    reason = ""
    if status == "ran" and spec is not None:
        report = check_preconditions(
            spec.key, output_dir, reader=_load_json_file)
        if not report.ok():
            status = "degraded"
            # The call site tested `.ok()` and discarded `.unmet` — the precise
            # list of which required upstream artefacts were missing. That is
            # the whole content of the degradation, and without it `phase_status`
            # shows a bare label and the report renders it into a client
            # deliverable as an unjudgeable coverage claim. (#3617)
            reason = "unmet upstream: " + ", ".join(
                str(u) for u in report.unmet) if report.unmet else ""
    try:
        record_run(output_dir, key, via="mcp", status=status, reason=reason,
                   undecided=undecided_reason(result), seconds=seconds)
    except OSError:
        pass


#: Set by the HTTP server: refuses arguments that name files outside its
#: workspace. ``None`` over stdio, where the caller is the local user. (AUDIT-212)
argument_check: Callable[[dict], None] | None = None


#: Runs the tools while this process serves clients. ``None`` for a caller in the
#: same process, who gets the tool on their own loop.
_tool_thread: ToolThread | None = None

#: What must not wait for a tool that is running. These read state, or change what
#: this session is shown; none runs a phase.
_ANSWERED_AT_ONCE = frozenset({
    "phase_status", "list_artifacts", "list_tool_groups", "set_phase", "set_verbosity",
    "list_external_servers", "check_external_server_env",
})


def _install_gated_call_diagnostic() -> None:
    """Make a *gated-out* tool call say so instead of "Unknown tool".

    Gating removes a tool from the live registry, so ``ToolManager.call_tool``
    raises ``Unknown tool: X`` — byte-identical to what a genuinely
    non-existent tool produces. An agent reading that concludes the capability
    does not exist and moves on, which is silent coverage loss: the tool is one
    ``set_phase`` away. Observed live — ``code_hygiene_scan`` under
    ``set_phase("p3")`` reads as missing when it is merely in ``p3-scan``.

    Wrapping the lookup (rather than keeping gated tools in ``_tools``) keeps the
    *visible* surface narrow, which is the whole point of gating, while making the
    call path self-describing.

    It is also where **per-session enforcement** happens. The decision uses the
    *calling* session's phase, and a tool that session is entitled to is
    dispatched from the ``_ALL_TOOLS`` snapshot even when another session has
    narrowed the shared registry — so a concurrent agent can no longer make a
    permitted call fail. Only ``tools/list`` remains shared, because MCPServer
    serves it from one registry dict. (#3301)
    """
    tm = mcp._tool_manager
    if getattr(tm, "_audit_core_gate_diagnostic", False):
        return

    from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError

    original = tm.call_tool

    # Mirror ``ToolManager.call_tool``'s real signature rather than forwarding
    # ``*args``/``**kwargs``: untyped varargs typecheck fine per-file but fail
    # under the project-wide ``mypy`` CI runs, because the forwarded ``object``s
    # do not match the typed ``context``/``convert_result`` parameters. Naming
    # them also removes the ``kwargs.get("context")`` lookup below.
    async def call_tool(
        name: str,
        arguments: dict,
        context: Context | None = None,
        convert_result: bool = False,
    ):
        if _tool_thread is None or name in _ANSWERED_AT_ONCE:
            return await gated_call(name, arguments, context, convert_result)
        return await _tool_thread.run(
            lambda: gated_call(name, arguments, context, convert_result))

    async def gated_call(
        name: str,
        arguments: dict,
        context: Context | None,
        convert_result: bool,
    ):
        try:
            return await checked_call(
                name, arguments, context or Context(mcp_server=mcp), convert_result)
        except UnexpectedToolError as exc:
            # The SDK keeps the text of any other exception from the client. Here that
            # text is the answer: which path is no repository, which artifact is
            # missing. A client may already read every file that a tool can name.
            cause = exc.__cause__
            logger.warning("tool %s failed", name, exc_info=cause)
            raise ToolError(f"{exc}: {cause}") from cause

    async def checked_call(
        name: str,
        arguments: dict,
        context: Context,
        convert_result: bool,
    ):
        if name not in _ALL_TOOLS:
            # A genuinely unknown tool must keep reading as unknown.
            return await original(
                name, arguments, context=context, convert_result=convert_result)

        # Before the phase gate, which already reads the caller's output folder.
        if argument_check is not None:
            try:
                argument_check(arguments)
            except ValueError as exc:
                raise ToolError(str(exc)) from None

        # ── phase-order gate ────────────────────────────────────────────
        # Sequencing, not visibility: `set_phase` narrows what an agent *sees*
        # and is voluntary, so nothing stopped a p4 tool from running on a p3
        # that never finished. This refuses that call and says what is open.
        # Dispatch is the right seam — it covers all 214 phase tools, where the
        # declared-input gate covers the eleven that declare inputs. (#3301)
        gate = _phase_order_gate(name, arguments)
        if gate is not None:
            raise ToolError(gate.message())

        # This server runs hundreds of calls in one process, so the "did it
        # decide anything" evidence has to be scoped to the call that produced
        # it. Reset here, read in `_record_phase_run`. (#3697)
        from audit_core.phase_closure import reset_decisions

        reset_decisions()
        started = time.monotonic()

        # THIS SESSION'S phase decides, and the registry only decides where to
        # dispatch from. The order used to be the other way round -- present in
        # the live registry meant callable, on the reasoning that "refusing a
        # tool `tools/list` offers would be incoherent". That held only while
        # the registry was one session's phase. Since #3473 it is the UNION of
        # every session's, so registry-as-permission would let a p3 session call
        # a p5 tool purely because a concurrent agent selected p5 -- silently
        # widening every session's surface to the union, which is exactly the
        # cost that made the union safe to adopt in the first place.
        #
        # The #3301 concern this replaces was about `_active_groups`, the shared
        # listing state; `_groups_for_session` never reads it, so a caller that
        # sets `_active_groups` directly still cannot narrow anyone's calls.
        key = _session_key(context)
        groups = _groups_for_session(key)
        permitted = (
            set(_ALL_TOOLS) if groups is None
            else mcp_phases.active_tool_names(_GROUP_MAP, groups)
        )
        if name in permitted:
            if tm.get_tool(name) is not None:
                result = await original(
                    name, arguments, context=context,
                    convert_result=convert_result)
            else:
                # Entitled but not advertised (a startup `--phase` narrower than
                # this session's). Dispatch from the snapshot so cross-session
                # state cannot deny a call this session may make.
                result = await _ALL_TOOLS[name].run(
                    arguments, context=context, convert_result=convert_result,
                )
            _record_phase_run(name, arguments, result, time.monotonic() - started)
            return result
        # Not permitted. A tool absent from `_ALL_TOOLS` entirely is not a
        # gating question at all -- hand it back to the original dispatcher so
        # an unknown name still reports as unknown.
        if name not in _ALL_TOOLS:
            result = await original(
                name, arguments, context=context, convert_result=convert_result)
            _record_phase_run(name, arguments, result, time.monotonic() - started)
            return result
        selectors = " / ".join(f"set_phase({g!r})" for g in _groups_exposing(name))
        active = sorted(groups) if groups else "all"
        raise ToolError(
            f"tool {name!r} is gated out of the active phase, not absent. "
            f"It belongs to group {_GROUP_MAP.get(name, '?')!r} while this "
            f"session's active group(s) are {active}. Expose it with "
            f"{selectors}, then retry."
        )

    tm.call_tool = call_tool  # type: ignore[method-assign,assignment]
    tm._audit_core_gate_diagnostic = True  # type: ignore[attr-defined]


_install_gated_call_diagnostic()


# ── Entrypoint ─────────────────────────────────────────────────────────


def _guard_calls(check: Callable[[dict], None]) -> None:
    global argument_check
    argument_check = check


def _http_args(args: list[str]) -> list[str]:
    """*args* without the options :func:`main` reads itself."""
    rest: list[str] = []
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in ("--output-dir", "--phase"):
            skip = True
        elif arg not in ("--http", "--terse"):
            rest.append(arg)
    return rest


@contextlib.contextmanager
def _tools_off_loop() -> Iterator[None]:
    """Keep the server answering while a tool runs."""
    global _tool_thread
    _tool_thread = ToolThread()
    try:
        yield
    finally:
        _tool_thread.close()
        _tool_thread = None


def main() -> None:
    """Run the MCP server: over stdio, or with ``--http`` for other services."""
    import os
    import sys

    from audit_core.tool_defects import pin_process_rev

    # Pin the revision this SERVER is executing, before anything can change on
    # disk. A mid-run framework fix (the `tool-debugger` agent) edits source
    # this process has already imported, so afterwards the server is running
    # code the repo no longer contains — and the natural way to verify a fix,
    # "call the tool again", would re-run the defect. Comparing this pin
    # against the working tree is how `server_is_stale` says so. (tool-debugger)
    pin_process_rev()

    # Allow --output-dir to set the resource root
    global _resource_root, _active_groups, _default_groups, _terse
    args = sys.argv[1:]
    phase_selector = os.environ.get("AUDIT_CORE_MCP_PHASES")
    if os.environ.get("AUDIT_CORE_MCP_TERSE", "").strip().lower() in ("1", "true", "on", "terse"):
        _terse = True
    for i, arg in enumerate(args):
        if arg == "--output-dir" and i + 1 < len(args):
            _resource_root = Path(args[i + 1]).resolve()
        elif arg == "--phase" and i + 1 < len(args):
            phase_selector = args[i + 1]
        elif arg == "--terse":
            _terse = True

    # Opt-in phase gating: narrow the exposed tools to the selected phase(s).
    # Unset / "all" leaves the full surface exposed (unchanged behaviour). An
    # unknown token is dropped with a warning rather than silently collapsing
    # the surface to the core tools for the whole session; if nothing valid is
    # left, stay ungated — a startup typo must not read as "this server has 13
    # tools". (#2440)
    _active_groups, unknown = _resolve_phase_selector(phase_selector)
    if unknown:
        print(
            f"audit-core-mcp: ignoring unknown phase group(s): {', '.join(unknown)} "
            f"(known: {', '.join(sorted(_known_groups()))})",
            file=sys.stderr,
        )
        _active_groups = _active_groups or None
    # The operator's startup choice is the one thing a session that never calls
    # `set_phase` should be held to, so it is captured separately here and left
    # alone for the life of the process. (#3348)
    _default_groups = _active_groups
    _apply_gating()

    if "--http" in args:
        import logging

        from audit_core.mcp_http import serve

        logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                            format="%(asctime)s %(levelname)s %(name)s %(message)s")
        with _tools_off_loop():
            serve(mcp, _http_args(args), _guard_calls)
        return
    with _tools_off_loop():
        mcp.run()


if __name__ == "__main__":
    main()
