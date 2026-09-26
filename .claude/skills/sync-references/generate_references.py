#!/usr/bin/env python3
"""Introspect the live audit-core surface and emit the reference-doc extracts.

This is the engine behind the ``sync-references`` skill. It never edits the
committed docs — it reads the *real* registered surface (the CLI parser, the MCP
tool registry, and the ``_Artefact`` dataclasses) and writes markdown-ready
extract files plus an authoritative count summary and a drift check, so a human
or agent can update:

  * ``docs/cli-reference.md``   (the full subcommand catalogue)
  * ``docs/mcp-reference.md``   (every MCP tool, grouped by phase)
  * ``docs/artifacts.md``       (every ``_Artefact`` schema)
  * the headline counts in ``README.md`` / ``AGENTS.md`` / ``docs/`` guarded by
    ``tests/test_readme_counts.py``, and every phrasing :func:`run_drift_check`
    knows, which ``tests/test_p3_docs_review.py`` runs in CI.

Run it (needs ``src`` importable — an editable install or ``PYTHONPATH=src``):

    PYTHONPATH=src python .claude/skills/sync-references/generate_references.py [--out DIR]

The introspection entry points, all confirmed against the live registries:

  * CLI  : ``audit_core.cli.build_parser(include_packs=...)`` → its single
           ``_SubParsersAction``. Distinct subparser objects (aliases fold onto
           the same object) are the true command count. ``include_packs=False``
           is the core count the README pins; ``include_packs=True`` adds the
           language packs.
  * MCP  : ``audit_core.mcp_server.mcp._tool_manager._tools`` (name → Tool) and
           ``audit_core.mcp_server._GROUP_MAP`` (name → phase-group id, built by
           ``audit_core.mcp_phases.build_group_map``).
  * Model: ``audit_core.models`` dataclasses that subclass ``_Artefact``; fields
           via ``dataclasses.fields``.
"""

from __future__ import annotations

import argparse
import dataclasses
import inspect
import re
import sys
import tempfile
from pathlib import Path

# Repo root: this file lives at <root>/.claude/skills/sync-references/<file>.
_REPO_ROOT = Path(__file__).resolve().parents[3]


class _IntrospectionError(RuntimeError):
    """A required entry point could not be imported/introspected."""


# ─────────────────────────────────────────────────────────────────────────────
# CLI surface
# ─────────────────────────────────────────────────────────────────────────────
def _load_cli():
    """Return ``(build_parser, _subparser_action)`` or raise a clear error."""
    try:
        from audit_core.cli import _subparser_action, build_parser
    except Exception as exc:  # pragma: no cover - import guard
        raise _IntrospectionError(
            "cannot import audit_core.cli.build_parser / _subparser_action "
            f"({exc!r}). Run with `PYTHONPATH=src` or after `pip install -e .`."
        ) from exc
    return build_parser, _subparser_action


def _distinct_subcommands(parser, subparser_action):
    """Fold aliases: return ``[(primary, [aliases], help)]`` for distinct parsers.

    Aliases point at the *same* subparser object; the first choice key seen for a
    given object (insertion order) is the descriptive/primary name argparse was
    given, later keys are its aliases.
    """
    sub = subparser_action(parser)
    help_by_dest = {
        pa.dest: (pa.help or "") for pa in getattr(sub, "_choices_actions", [])
    }
    seen: dict[int, dict] = {}
    order: list[int] = []
    for name, p in sub.choices.items():
        key = id(p)
        if key not in seen:
            seen[key] = {"primary": name, "aliases": [], "parser": p}
            order.append(key)
        else:
            seen[key]["aliases"].append(name)
    out = []
    for key in order:
        rec = seen[key]
        out.append(
            (
                rec["primary"],
                rec["aliases"],
                help_by_dest.get(rec["primary"], ""),
                rec["parser"],
            )
        )
    return out


def _parser_args(p) -> list[tuple[str, str]]:
    """``[(flags-or-dest, help)]`` for a subparser, skipping the -h/--help noise."""
    args = []
    for a in p._actions:
        if isinstance(a, argparse._SubParsersAction):
            continue
        if a.option_strings == ["-h", "--help"]:
            continue
        label = ", ".join(a.option_strings) if a.option_strings else a.dest
        args.append((label, (a.help or "").strip()))
    return args


def collect_cli():
    build_parser, subparser_action = _load_cli()
    core = _distinct_subcommands(build_parser(include_packs=False), subparser_action)
    full = _distinct_subcommands(build_parser(include_packs=True), subparser_action)
    core_names = {c[0] for c in core}
    packs = [c for c in full if c[0] not in core_names]
    return core, packs


def render_cli_extract(core, packs) -> str:
    lines = ["# CLI reference — generated extract", ""]
    lines.append(
        f"Distinct subparsers (aliases folded): **{len(core)} core** + "
        f"**{len(packs)} pack** = **{len(core) + len(packs)} total**. "
        "Source of truth for `docs/cli-reference.md`."
    )
    lines.append("")

    def block(title, rows):
        out = [f"## {title} ({len(rows)})", ""]
        for primary, aliases, help_text, parser in rows:
            alias_str = f" (aliases: {', '.join(aliases)})" if aliases else ""
            out.append(f"### `{primary}`{alias_str}")
            if help_text:
                out.append(f"{help_text}")
            for label, help_ in _parser_args(parser):
                out.append(f"- `{label}` — {help_}" if help_ else f"- `{label}`")
            out.append("")
        return out

    lines += block("Core subcommands", core)
    lines += block("Ecosystem-pack subcommands", packs)
    return "\n".join(lines).rstrip() + "\n"


# ─────────────────────────────────────────────────────────────────────────────
# MCP surface
# ─────────────────────────────────────────────────────────────────────────────
def _load_mcp():
    try:
        from audit_core.mcp_server import _GROUP_MAP, mcp
    except Exception as exc:  # pragma: no cover - import guard
        raise _IntrospectionError(
            "cannot import audit_core.mcp_server.mcp / _GROUP_MAP "
            f"({exc!r}). Run with `PYTHONPATH=src` or after `pip install -e .`."
        ) from exc
    tools = getattr(getattr(mcp, "_tool_manager", None), "_tools", None)
    if not isinstance(tools, dict):
        raise _IntrospectionError(
            "mcp._tool_manager._tools is not a dict — the FastMCP internals "
            "moved; update this script's MCP entry point."
        )
    if not isinstance(_GROUP_MAP, dict):
        raise _IntrospectionError(
            "audit_core.mcp_server._GROUP_MAP is not a dict — the phase-gating "
            "wiring moved; update this script."
        )
    return dict(tools), dict(_GROUP_MAP)


def _first_line(text: str) -> str:
    """The docstring's opening *summary*, not its first physical line.

    A summary that wraps across lines was cut at the wrap, so the generated
    checklist showed e.g. `skeleton` ending on a dangling "with" — conveying
    neither that bodies are elided nor which languages are covered, which is
    exactly what makes an agent choose to read skeleton.md before the source.
    Join the opening paragraph and stop at the first sentence end. (#2976)
    """
    para: list[str] = []
    for ln in (text or "").splitlines():
        if not ln.strip():
            if para:
                break          # blank line ends the summary paragraph
            continue
        para.append(ln.strip())
    summary = " ".join(para)
    # Stop at the first sentence terminator that is not part of an ellipsis, a
    # decimal ("Phase 3.1.4"), or an abbreviation-like single capital.
    for i, ch in enumerate(summary):
        if ch not in ".!?":
            continue
        nxt = summary[i + 1:i + 2]
        if ch == "." and (nxt.isdigit() or nxt == "."):
            continue
        if nxt in ("", " "):
            return summary[:i + 1]
    return summary


def _tool_param_names(tool) -> list[str]:
    params = getattr(tool, "parameters", None)
    if isinstance(params, dict):
        return list((params.get("properties") or {}).keys())
    return []


def collect_mcp():
    tools, group_map = _load_mcp()
    # group id → [(name, first-line-desc, [param names])]
    grouped: dict[str, list[tuple[str, str, list[str]]]] = {}
    for name, tool in tools.items():
        grp = group_map.get(name, "core")
        grouped.setdefault(grp, []).append(
            (name, _first_line(getattr(tool, "description", "")), _tool_param_names(tool))
        )
    for grp in grouped:
        grouped[grp].sort(key=lambda r: r[0])
    return tools, group_map, grouped


def collect_p3_scan(group_map) -> dict:
    """Phase-3's detector surface, from the live registry + ``scan_all``.

    These four numbers are restated in prose right across README / CLAUDE.md /
    docs / commands and none of them was pinned by a rule, so the detector count
    drifted into five simultaneous values (58, ~58, 63, ~54, ~53) while the
    registry held 66. (#2809)
    """
    scanners = {n for n, g in group_map.items() if g.startswith("p3-scan")}
    gate = {n for n, g in group_map.items() if g in ("p3", "core")}
    try:
        from audit_core.phases.p3_automated_triage.scan_all import _PASSES
    except Exception as exc:  # pragma: no cover - import guard
        raise _IntrospectionError(
            f"cannot import scan_all._PASSES ({exc!r}). Run with `PYTHONPATH=src`."
        ) from exc
    return {
        "p3_scanners": len(scanners),
        "p3_gate": len(gate),
        "scan_all_passes": len(_PASSES),
        "scan_all_modules": len({module for _, module, _ in _PASSES}),
    }


def render_mcp_extract(tools, grouped) -> str:
    lines = ["# MCP tool reference — generated extract", ""]
    lines.append(
        f"**{len(tools)} `mcp__audit-core__*` tools**, grouped by their "
        "`_GROUP_MAP` phase gate. Source of truth for `docs/mcp-reference.md`."
    )
    lines.append("")
    for grp in sorted(grouped):
        rows = grouped[grp]
        lines.append(f"## `{grp}` ({len(rows)})")
        lines.append("")
        for name, desc, params in rows:
            param_str = f" _(args: {', '.join(params)})_" if params else ""
            lines.append(f"- **`{name}`** — {desc}{param_str}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ─────────────────────────────────────────────────────────────────────────────
# Artefact model surface
# ─────────────────────────────────────────────────────────────────────────────
def _load_models():
    try:
        import audit_core.models as models
    except Exception as exc:  # pragma: no cover - import guard
        raise _IntrospectionError(
            f"cannot import audit_core.models ({exc!r}). Run with `PYTHONPATH=src`."
        ) from exc
    if not hasattr(models, "_Artefact"):
        raise _IntrospectionError(
            "audit_core.models has no _Artefact base — the model mixin moved; "
            "update this script."
        )
    return models


def collect_artefacts():
    models = _load_models()
    base = models._Artefact
    classes = []
    for _, obj in inspect.getmembers(models, inspect.isclass):
        if obj is base:
            continue
        if not (isinstance(obj, type) and issubclass(obj, base)):
            continue
        if not dataclasses.is_dataclass(obj):
            continue
        if obj.__module__ != models.__name__:
            continue
        classes.append(obj)
    # Order by definition line so the extract mirrors models.py (phase order).
    def _lineno(cls):
        try:
            return inspect.getsourcelines(cls)[1]
        except (OSError, TypeError):
            return 1 << 30

    classes.sort(key=_lineno)
    return classes


def render_artefacts_extract(classes) -> str:
    lines = ["# Artefact reference — generated extract", ""]
    lines.append(
        f"**{len(classes)} top-level `_Artefact` classes** (in models.py "
        "definition order). Source of truth for the count in `docs/artifacts.md`."
    )
    lines.append("")
    for cls in classes:
        doc = _first_line(cls.__doc__ or "")
        # Suppress the auto-synthesised dataclass signature (``Cls(field=…)``);
        # only keep a hand-written docstring.
        if doc.startswith(f"{cls.__name__}("):
            doc = ""
        lines.append(f"### `{cls.__name__}`")
        if doc:
            lines.append(doc)
        for f in dataclasses.fields(cls):
            type_str = f.type if isinstance(f.type, str) else getattr(f.type, "__name__", str(f.type))
            lines.append(f"- `{f.name}`: `{type_str}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ─────────────────────────────────────────────────────────────────────────────
# Drift check
# ─────────────────────────────────────────────────────────────────────────────
def _drift_files() -> list[Path]:
    files = [
        _REPO_ROOT / "README.md",
        _REPO_ROOT / "AGENTS.md",
        _REPO_ROOT / "CLAUDE.md",
    ]
    files += sorted((_REPO_ROOT / "docs").glob("*.md"))
    return [f for f in files if f.exists()]


def _p3_drift_files() -> list[Path]:
    """The p3 detector rules sweep wider than the headline-count rules.

    `docs/phases/*.md` and `.claude/commands/*.md` were outside the sweep, so
    `docs/phases/p3-automated-triage.md` and `.claude/commands/triage.md` carried
    their own stale detector numbers (63 and ~53) while the top-level docs stated
    three others. They stay out of :func:`_drift_files` because the numbers *they*
    quote for tools are deliberately phase-local ("the p2 surface is 21 tools"),
    which the global `N MCP tools` rules would misread as drift. (#2809)
    """
    files = _drift_files()
    files += sorted((_REPO_ROOT / "docs" / "phases").glob("*.md"))
    files += sorted((_REPO_ROOT / ".claude" / "commands").glob("*.md"))
    return [f for f in files if f.exists()]


def run_drift_check(counts: dict) -> list[str]:
    """Scan headline-count phrases across the docs; return human-readable lines.

    Each rule is ``(regex, {allowed values})``. Every match anywhere in the docs
    must carry an allowed number, else it is stale and flagged.
    """
    core = counts["core_cli"]
    packs = counts["with_packs"]
    pack_only = counts["pack_only"]
    mcp = counts["mcp_tools"]
    arte = counts["artefacts"]
    scanners = counts["p3_scanners"]
    p3_gate = counts["p3_gate"]
    passes = counts["scan_all_passes"]
    modules = counts["scan_all_modules"]

    rules: list[tuple[str, set[int], str]] = [
        (r"(\d+)\s+CLI subcommands", {core}, "'N CLI subcommands'"),
        (r"(\d+)\s+core CLI subcommands", {core}, "'N core CLI subcommands'"),
        (r"(\d+)\s+core subcommands", {core}, "'N core subcommands'"),
        (r"\((\d+) core \+", {core}, "'(N core + …)'"),
        (r"(\d+)\s+subcommands\b", {core, packs}, "'N subcommands' (core|with-packs)"),
        (r"(\d+)\s+with the \d+ packs", {packs}, "'N with the 11 packs'"),
        (r"(\d+)\s+ecosystem-pack", {pack_only}, "'N ecosystem-pack'"),
        (r"(\d+)\s+MCP tools", {mcp}, "'N MCP tools'"),
        (r"\*\*(\d+)\s+tools\*\*", {mcp}, "'**N tools**'"),
        # The tool count is spelled several other ways in prose. Matching only
        # the literal phrase "N MCP tools" let docs/mcp-reference.md carry
        # "199 `mcp__audit-core__*` tools" and "the full 199-tool surface" while
        # the same file said 212 fourteen lines later — the drift checker
        # reported "no drift" for a document that contradicted itself and, per
        # its own line 391, is the parity/count source. (#2947, #2977)
        (r"(\d+)\s+`mcp__audit-core__\*`\s+tools", {mcp},
         "'N `mcp__audit-core__*` tools'"),
        (r"(\d+)-tool surface", {mcp}, "'N-tool surface'"),
        (r"(\d+)\s+audit-core (?:MCP )?tools", {mcp}, "'N audit-core tools'"),
        # Bare "N tools" was never pinned, so CLAUDE.md said "(`audit-core-mcp`,
        # 249 tools)", getting-started / docs/README said "MCP server (239 tools)"
        # and tool-surface.md said "registers 221 tools" — three stale totals
        # beside a correct "266 MCP tools", and this check reported "no drift".
        # Three digits or more because only the whole MCP surface is that big:
        # phase-local counts ("the p2 surface is 21 tools") stay two-digit.
        (r"(?<![\d.,])(\d{3,})\s+tools\b", {mcp}, "'N tools' (3+ digits)"),
        (r"(\d+)\s+(?:core\s+)?subcmds\b", {core}, "'N core subcmds'"),
        (r"(\d+)\s+counting packs", {packs}, "'N counting packs'"),
        (r"(\d+)\s+top-level\s+`_Artefact`", {arte}, "'N top-level `_Artefact`'"),
        (r"(\d+)\s+`_Artefact`\s+classes", {arte}, "'N `_Artefact` classes'"),
    ]
    # Phase 3's detector surface. Nothing pinned it, so "N source-level
    # detectors" said 58 in the README, ~58 in tool-surface.md, 63 in the MCP
    # reference, ~54 in detectors.md and ~53 in /triage — all at once, against a
    # live 66. An agent sizing the phase off any of them under-runs the
    # completeness contract, so every phrasing gets a rule. (#2809)
    p3_rules: list[tuple[str, set[int], str]] = [
        (r"(\d+)\s+(?:always-on\s+|curated\s+)*source-level", {scanners},
         "'N source-level …' (p3 detectors)"),
        (r"(\d+)\s+individual\s+(?:`\*_scan`\s+detectors|scanners)", {scanners},
         "'N individual scanners'"),
        # `(?<!\w)` so "p3 scanner sub-groups" isn't read as "3 scanners".
        (r"(?<!\w)(\d+)\s+scanners?\b", {scanners}, "'N scanners'"),
        (r"(\d+)\s+scanner handles", {scanners}, "'N scanner handles'"),
        (r"(\d+)\s+Phase-3\s+`\*_scan`", {scanners}, "'N Phase-3 `*_scan`'"),
        (r"(\d+)\s+`\*_scan`\s+(?:producers|passes)", {scanners},
         "'N `*_scan` producers/passes'"),
        (r"scanner sub-groups \((\d+)\)", {scanners}, "'scanner sub-groups (N)'"),
        # `set_phase("p3")` leaves the p3 group plus the always-on core group
        # visible; the docs quoted "~16" against a live 27.
        (r"-tool surface to (\d+)", {p3_gate}, "'N-tool surface to M' (p3 gate)"),
        # `scan_all` is *not* the whole scanner surface — the held-out passes
        # make the two numbers different, and conflating them is how an auditor
        # reads a partial sweep as exhaustive.
        (r"runs? (\d+) of (?:them|the \d+)", {passes}, "'scan_all runs N of them'"),
        (r"(\d+)\s+curated modules", {modules}, "'N curated modules'"),
        (r"curated modules \((\d+) passes\)", {passes}, "'N passes'"),
    ]

    def _compile(rs):
        return [(re.compile(pat), allowed, label) for pat, allowed, label in rs]

    passes_over = (
        (_drift_files(), _compile(rules)),
        (_p3_drift_files(), _compile(p3_rules)),
    )

    out: list[str] = []
    drift = 0
    for files, compiled in passes_over:
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            rel = path.relative_to(_REPO_ROOT)
            for regex, allowed, label in compiled:
                for m in regex.finditer(text):
                    got = int(m.group(1))
                    if got in allowed:
                        out.append(f"  OK    {rel}: {label} = {got}")
                    else:
                        exp = "|".join(str(a) for a in sorted(allowed))
                        out.append(
                            f"  DRIFT {rel}: {label} = {got}  (expected {exp})"
                        )
                        drift += 1
    out.append("")
    out.append(
        f"  → {drift} drift(s) found."
        if drift
        else "  → no drift: every stated count matches the live surface."
    )
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Directory for the extract files (default: a fresh temp dir; "
        "NOT the docs directory).",
    )
    args = ap.parse_args(argv)

    out_dir = args.out or Path(tempfile.mkdtemp(prefix="audit-core-refs-"))
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        core, packs = collect_cli()
        tools, group_map, grouped = collect_mcp()
        artefacts = collect_artefacts()
    except _IntrospectionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    counts = {
        "core_cli": len(core),
        "with_packs": len(core) + len(packs),
        "pack_only": len(packs),
        "mcp_tools": len(tools),
        "artefacts": len(artefacts),
        **collect_p3_scan(group_map),
    }

    # Write extracts.
    extracts = {
        "cli_extract.md": render_cli_extract(core, packs),
        "mcp_extract.md": render_mcp_extract(tools, grouped),
        "artifacts_extract.md": render_artefacts_extract(artefacts),
    }
    for name, body in extracts.items():
        (out_dir / name).write_text(body, encoding="utf-8")

    # Report.
    print("=" * 70)
    print("COUNT SUMMARY (live introspection)")
    print("=" * 70)
    print(f"  Core CLI subcommands  (build_parser(include_packs=False)) : {counts['core_cli']}")
    print(f"  With-packs total      (build_parser(include_packs=True))  : {counts['with_packs']}"
          f"   (packs alone: {counts['pack_only']})")
    print(f"  MCP tools             (mcp._tool_manager._tools)          : {counts['mcp_tools']}")
    print(f"  _Artefact classes     (models.py dataclasses)             : {counts['artefacts']}")
    print()
    print("  MCP tools per phase-group (_GROUP_MAP):")
    for grp in sorted(grouped):
        print(f"    {grp:<14} : {len(grouped[grp])}")
    print()

    print("=" * 70)
    print("DRIFT CHECK (stated counts in README.md / AGENTS.md / docs/*.md)")
    print("=" * 70)
    for line in run_drift_check(counts):
        print(line)
    print()

    print("=" * 70)
    print("EXTRACTS WRITTEN")
    print("=" * 70)
    for name in extracts:
        print(f"  {out_dir / name}")
    print()
    print("Next: update docs/cli-reference.md, docs/mcp-reference.md,")
    print("docs/artifacts.md and the README/AGENTS/docs counts from these")
    print("extracts, then run: python -m pytest tests/test_readme_counts.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
