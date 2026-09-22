"""Render JSON artefacts as human-readable Markdown."""

from __future__ import annotations

from collections.abc import Callable

from audit_core.redact import redact as _redact
from audit_core.severity_rubrics import ladder_rank


def _scrub_submission_ids(data: dict, out: str) -> str:
    """Resolve the pipeline's internal ids out of a submission-view render.

    The submission body is what gets pasted into a platform's form, one finding
    at a time, so ``F-001`` / ``CAND-002`` / ``Exploit_CAND_002`` point at
    records the reader has no way to open. The severity-tier labels stay: this
    view is still a consolidated document with a findings table, which is
    exactly where a tier index belongs. Same boundary discipline as ``_redact``,
    one line below it. (#3466)
    """
    from audit_core.phases.p8_reporting.submission_ids import (
        build_alias_map,
        scrub_submission,
    )

    findings = (data.get("findings") or []) if isinstance(data, dict) else []
    informational = (data.get("informationals") or []) if isinstance(data, dict) else []
    aliases = build_alias_map(
        [f for f in [*findings, *informational] if isinstance(f, dict)])
    return scrub_submission(out, aliases, tier_ids=False)


def render(artifact_name: str, data: dict) -> str:
    """Return Markdown for *artifact_name*, or ``""`` if no renderer exists.

    Output is passed through the secrets-redaction guard (:mod:`audit_core.redact`)
    so credentials (RPC API keys, private keys, mnemonics, tokens) that leak into
    an artifact never reach the human-readable, outward-facing render.

    *artifact_name* is the artefact's **file name** (``"report.json"``), not its
    stem. Returning ``""`` for an unregistered name is deliberate and load-bearing
    — the CLI ``_emit`` and the MCP writer both read it as "this artefact has no
    renderer, write JSON only" (#3078) — but that same silence turns a *mistyped*
    key into a caller that writes an empty file over a good one. A name with no
    extension can never match a renderer (all 89 keys end in ``.json``), so it is
    always a programming error and is reported as one rather than as absence. (#3290)
    """
    if "." not in artifact_name:
        raise ValueError(
            f"render() takes an artefact file name, not a stem: got "
            f"{artifact_name!r}, did you mean {artifact_name + '.json'!r}? "
            "An extensionless name matches no renderer and would silently "
            "return an empty string."
        )
    fn = _RENDERERS.get(artifact_name)
    if fn is None:
        return ""
    return _redact(fn(data))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _h1(title: str) -> str:
    return f"# {title}\n"


def _h2(title: str) -> str:
    return f"\n## {title}\n"


def _h3(title: str) -> str:
    return f"\n### {title}\n"


def _bullet(text: str) -> str:
    return f"- {text}"


def _coverage_note(summary: dict) -> str:
    """Render a producer's ``coverage`` sentence under an empty finding list.

    A "none found" line is a claim about the target. It is only true when the
    producer examined something, and several p1 summaries carry a ``coverage``
    string saying whether it did. Rendering the empty list without that string
    presented an undecided scan as a clean one. (#3727)
    """
    coverage = summary.get("coverage")
    if not isinstance(coverage, str) or not coverage:
        return ""
    return f"\n**Coverage:** {coverage}"


def _kv(key: str, value: object) -> str:
    if value in ("", None, [], {}, 0, False):
        return ""
    return f"**{key}:** {value}"


def _cell(value: object) -> str:
    """Render one table cell safely for a GitHub-Flavored-Markdown table.

    Neutralises the two characters that break a table row: an unescaped ``|``
    (ends the cell — even inside backticks) and a newline (splits the row into a
    broken second line). Ordinary machine-generated detector text — a description
    like ``reorder a | b`` or ``dict | None``, a multi-line snippet — then renders
    as one intact cell instead of spilling extra columns or shattering the table.
    """
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    # Escape backslashes *before* pipes: a value ending in a backslash right
    # before a pipe (``a\|b``) would otherwise become ``a\\|b`` — an escaped
    # backslash followed by a still-live ``|`` that ends the cell and shatters
    # the row. Escaping ``\`` first turns it into ``a\\\|b`` (escaped backslash +
    # escaped pipe), one intact cell.
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "_None._\n"
    lines: list[str] = []
    lines.append("| " + " | ".join(_cell(h) for h in headers) + " |")
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        lines.append("| " + " | ".join(_cell(c) for c in row) + " |")
    return "\n".join(lines) + "\n"


def _code(text: str) -> str:
    if not text:
        return ""
    return f"`{text}`"


def _list_items(items: list[str]) -> str:
    if not items:
        return "_None._\n"
    return "\n".join(f"- {item}" for item in items) + "\n"


def _notes(data: dict) -> str:
    n = data.get("notes", "")
    if n:
        return f"\n---\n**Notes:** {n}\n"
    return ""


def _count_label(items: list, label: str) -> str:
    return f"**{label}:** {len(items)}"


def _as_dict(value: object) -> dict:
    """A mapping, or ``{}`` for a present-but-null / wrong-typed field.

    ``validate._compatible`` explicitly declares a ``null`` *actual* to be "a
    field left unset", so a renderer must degrade on one rather than raise
    ``AttributeError`` half-way through building the markdown. (#2688, #2885)
    """
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    """A list, or ``[]`` for a present-but-null / wrong-typed field. (#2688)"""
    return value if isinstance(value, list) else []


def _as_row(value: object, key: str) -> dict:
    """A table row as a mapping; a bare scalar becomes ``{key: value}``.

    The row-level twin of `_as_dict`. A p5 artefact may carry a list whose
    entries are plain names rather than records — `provenProperties:
    ["StakeLedger.ledgerSolvency", ...]` is the published shape of a Certora
    rule list before `_to_proven` wraps it, and a hand-bridged artefact keeps
    it — and a comprehension calling `.get` on every entry then raised
    ``AttributeError: 'str' object has no attribute 'get'`` from inside the
    renderer. That aborts the MCP tool AFTER its artefact is safely on disk, so
    `mutation_test`, `gas_dos_test` and `fork_test` all reported "Error
    executing tool" for a run that had in fact succeeded, while the identical
    CLI subcommand exited 0 (the CLI renders markdown only under
    ``--markdown``; the MCP write path always renders). Rendering is a view: it
    degrades on a shape it did not expect, and never takes the producer down
    with it. (#3770)
    """
    if isinstance(value, dict):
        return value
    if value is None or value == "":
        return {}
    return {key: str(value)}


# ---------------------------------------------------------------------------
# Phase 0
# ---------------------------------------------------------------------------

def _render_scope(d: dict) -> str:
    parts: list[str] = []
    # `engagement`/`target` get the same present-but-null guard `source` already
    # had: `record_engagement_source` leaves a `"engagement": null` in place when
    # the bounty host is unrecognised, and the Phase-0.0 `engagement_source`
    # tool — the very first step of an audit — renders that dict. (#2885)
    target = _as_dict(d.get("target"))
    repo = target.get("repository", "")
    parts.append(_h1(f"Scope: {repo}" if repo else "Scope"))

    eng = _as_dict(d.get("engagement"))
    kvs = [
        _kv("Client", eng.get("client")),
        _kv("Type", eng.get("type")),
        _kv("Platform", eng.get("platform")),
        _kv("Start", eng.get("startDate")),
        _kv("End", eng.get("endDate")),
    ]
    if any(kvs):
        parts.append("\n".join(k for k in kvs if k))

    source = _as_dict(d.get("source"))
    src_kvs = [
        _kv("Competition", source.get("competitionUrl")),
        _kv("Platform", source.get("platform")),
        _kv("Repository", source.get("repositoryUrl")),
    ]
    if any(src_kvs):
        parts.append(_h2("Engagement Source"))
        parts.append("\n".join(k for k in src_kvs if k))

    parts.append(f"\n**Commit:** {_code(target.get('commit', ''))}")
    parts.append(f"**Branch:** {_code(target.get('branch', ''))}")
    parts.append(f"**Framework:** {target.get('framework', '')}")

    if d.get("upgradeModel"):
        parts.append(f"**Upgrade Model:** {d['upgradeModel']}")

    in_scope = _as_list(d.get("inScope"))
    if in_scope:
        parts.append(_h2(f"In-Scope Files ({len(in_scope)})"))
        parts.append(_list_items([_code(f) for f in in_scope]))

    out_scope = _as_list(d.get("outOfScope"))
    if out_scope:
        parts.append(_h2(f"Out-of-Scope ({len(out_scope)})"))
        parts.append(_list_items([_code(f) for f in out_scope]))

    actors = [_as_dict(a) for a in _as_list(d.get("actors"))]
    if actors:
        parts.append(_h2("Actors"))
        parts.append(_table(
            ["Name", "Trust Level", "Powers"],
            [[a.get("name", ""), a.get("trustLevel", ""),
              ", ".join(_as_list(a.get("powers")))] for a in actors],
        ))

    deps = [_as_dict(x) for x in _as_list(d.get("dependencies"))]
    if deps:
        parts.append(_h2("Dependencies"))
        parts.append(_table(
            ["Name", "Version", "Type"],
            [[dp.get("name", ""), dp.get("version", ""), dp.get("type", "")]
             for dp in deps],
        ))

    prev = [_as_dict(x) for x in _as_list(d.get("previousAudits"))]
    if prev:
        parts.append(_h2("Previous Audits"))
        parts.append(_table(
            ["Auditor", "Date", "URL"],
            [[p.get("auditor", ""), p.get("date", ""), p.get("url", "")]
             for p in prev],
        ))

    assumptions = _as_list(d.get("assumptions"))
    if assumptions:
        parts.append(_h2("Assumptions"))
        parts.append(_list_items(assumptions))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_provenance(d: dict) -> str:
    parts: list[str] = [_h1("Provenance")]

    parts.append(f"**Commit:** {_code(d.get('commit', ''))}")
    parts.append(f"**Verified:** {'Yes' if d.get('commitVerified') else 'No'}")
    parts.append(f"**Build Reproducible:** {'Yes' if d.get('buildReproducible') else 'No'}")

    bytecode_match = d.get("deployedBytecodeMatch")
    # An explicit null `notes` is a legal unfilled placeholder; `"x" in None`
    # raised and took the whole provenance page with it. (#2466)
    notes = d.get("notes") or ""
    # Prefer the four-state field: "a mismatch was found", "the comparison could
    # not be performed" and "there is nothing deployed yet" all rendered as a
    # bare "No", which is the one distinction a client needs from this line.
    # Fall back to the boolean + notes for an artefact written before #3395.
    status = d.get("deployedBytecodeStatus") or ""
    if status == "matched" or (not status and bytecode_match):
        parts.append("**Deployed Bytecode Match:** Yes (byte-level comparison)")
    elif status == "mismatch":
        parts.append(
            "**Deployed Bytecode Match:** NO. Deployed code differs from the "
            "audited source",
        )
    elif status == "not-deployed" or "Source-only audit" in notes:
        parts.append("**Deployed Bytecode Match:** N/A (source-only audit)")
    elif status == "not-compared":
        parts.append(
            "**Deployed Bytecode Match:** not compared (unknown, not clean)",
        )
    else:
        parts.append("**Deployed Bytecode Match:** No")

    subs = d.get("submodules", [])
    if subs:
        parts.append(_h2("Submodules"))
        parts.append(_table(
            ["Path", "Pinned To", "Verified"],
            [[s.get("path", ""), _code(s.get("pinnedTo", "")),
              "Yes" if s.get("verified") else "No"] for s in subs],
        ))

    vendored = d.get("vendoredDeps", [])
    if vendored:
        parts.append(_h2("Vendored Dependencies"))
        parts.append(_table(
            ["Path", "Locally Modified", "Diff Summary"],
            [[v.get("path", ""), "Yes" if v.get("locallyModified") else "No",
              v.get("diffSummary", "") or ""] for v in vendored],
        ))

    gen = d.get("generatedFiles", [])
    if gen:
        parts.append(_h2("Generated Files"))
        parts.append(_list_items([_code(f) for f in gen]))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_target_profile(d: dict) -> str:
    parts: list[str] = [_h1("Target Profile")]
    parts.append(_kv("Protocol Type", d.get("protocolType")) or "")
    priorities = d.get("priorityObjectives", [])
    if priorities:
        parts.append(_h2("Priority Objectives"))
        parts.append(_list_items(priorities))
    crit = d.get("selection", d.get("selectionCriteria", {}))
    if crit:
        parts.append(_h2("Selection Criteria"))
        for k, v in crit.items():
            kv = _kv(k, v)
            if kv:
                parts.append(kv)
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_effort_estimate(d: dict) -> str:
    parts: list[str] = [_h1("Effort Estimate")]
    parts.append(_kv("nSLOC total",
                     f"{d.get('nslocTotal', 0)} ({d.get('nslocSource', '')})")
                 or "")
    parts.append(_kv("Review days (person)", d.get("reviewDaysTotal")) or "")
    parts.append(_kv("Auditor-days total",
                     f"{d.get('auditorDaysTotal', 0)} "
                     f"(review × {1 + d.get('overheadFraction', 0.35):.2f})") or "")
    parts.append(_kv("Calendar days needed",
                     f"{d.get('calendarDaysNeeded', 0)} at {d.get('auditors', 1)} "
                     f"auditor(s) × {d.get('parallelEfficiency', 1.0)} eff.") or "")
    parts.append(_kv("Usable capacity",
                     f"{d.get('usableCapacityDays', 0)} "
                     f"({d.get('windowBusinessDays', 0)} business-days × 0.80)") or "")
    gate = d.get("coverageGate", "unknown")
    parts.append(f"**Coverage gate:** {gate.upper()}")

    segments = d.get("segments", [])
    if segments:
        parts.append(_h2("Segments"))
        parts.append(_table(
            ["Segment", "nSLOC", "Tier", "×", "Review-days", "Factors"],
            [[s.get("name", ""), s.get("nsloc", 0), s.get("complexityTier", ""),
              s.get("multiplier", 1.0), s.get("auditorDays", 0.0),
              ", ".join(s.get("factors", []))] for s in segments]))

    levers = d.get("levers", [])
    if levers:
        parts.append(_h2("Levers"))
        parts.append(_list_items(levers))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_deployment_set(d: dict) -> str:
    parts: list[str] = [_h1("Deployment Set")]
    parts.append(f"**On-chain probed:** {'Yes' if d.get('onchainProbed') else 'No'}")

    for chain in d.get("chains", []):
        insts = chain.get("instances", [])
        parts.append(_h2(f"Chain: {chain.get('name', 'unknown')} "
                         f"({len(insts)} instance(s))"))
        if insts:
            parts.append(_table(
                ["Address", "Kind", "Label", "Source"],
                [[_code(i.get("address", "")), i.get("kind", ""),
                  i.get("label", ""), i.get("source", "")] for i in insts]))

    pairs = d.get("proxyImplementationPairs", [])
    if pairs:
        parts.append(_h2("Proxy to Implementation Pairs"))
        parts.append(_table(
            ["Proxy", "Implementation", "Type", "Source"],
            [[_code(p.get("proxy", "")), _code(p.get("implementation", "")),
              p.get("proxyType", ""), p.get("source", "")] for p in pairs]))

    factories = d.get("factories", [])
    if factories:
        parts.append(_h2("Factories"))
        parts.append(_table(
            ["Address", "Child event", "Child count", "Source"],
            [[_code(f.get("address", "")), f.get("childEvent", ""),
              f.get("childCount", -1), f.get("source", "")]
             for f in factories]))

    discovered = d.get("discoveredChains", [])
    if discovered:
        parts.append(_h2(f"Undeclared chains discovered ({len(discovered)})"))
        parts.append(_table(
            ["Chain", "Chain id", "Address", "Source"],
            [[c.get("chain", ""), c.get("chainId", 0),
              _code(c.get("address", "")), c.get("source", "")]
             for c in discovered]))

    children = d.get("enumeratedChildren", [])
    if children:
        parts.append(_h2(f"Enumerated children ({len(children)})"))
        parts.append(_table(
            ["Address", "Kind", "Chain", "Label", "Source"],
            [[_code(c.get("address", "")), c.get("kind", ""),
              c.get("chain", ""), c.get("label", ""), c.get("source", "")]
             for c in children]))

    # The CREATE2 multi-chain grouping Phase 2's world model and Phase 5's
    # two-instance harness are built on — it was produced but never rendered,
    # so an auditor reading deployment-set.md never saw it. (#3029)
    same = d.get("sameAddressMap", [])
    if same:
        parts.append(_h2(f"Same address across chains ({len(same)})"))
        parts.append(_table(
            ["Address", "Chains", "Kind", "Likely CREATE2"],
            [[_code(s.get("address", "")),
              ", ".join(s.get("chains", [])), s.get("kind", ""),
              "Yes" if s.get("likelyCreate2") else "No"] for s in same]))

    unresolved = d.get("unresolved", [])
    if unresolved:
        parts.append(_h2(f"Unresolved ({len(unresolved)})"))
        parts.append(_list_items(unresolved))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_targets(d: dict) -> str:
    parts: list[str] = [_h1("Multi-Target Engagement")]
    roll = d.get("rollup", {}) or {}
    parts.append(_kv("Targets", str(roll.get("targetCount", 0))) or "")
    parts.append(_kv("Chains", str(roll.get("chainCount", 0))) or "")
    frameworks = roll.get("frameworks", [])
    if frameworks:
        parts.append(_kv("Frameworks", ", ".join(frameworks)) or "")

    targets = d.get("targets", [])
    if targets:
        parts.append(_h2(f"Targets ({len(targets)})"))
        parts.append(_table(
            ["ID", "Name", "Repository", "Commit", "Framework", "Chains"],
            [[t.get("id", ""), t.get("name", ""),
              _code(t.get("repository", "")), _code((t.get("commit", "") or "")[:12]),
              t.get("framework", ""),
              ", ".join(c.get("name", "") or str(c.get("chainId", 0))
                        for c in t.get("chains", []))]
             for t in targets]))

    cross = d.get("crossTarget", {}) or {}
    shared = cross.get("sharedChains", [])
    if shared:
        parts.append(_h2("Shared chains"))
        parts.append(_list_items(shared))

    divergent = cross.get("divergentDeployments", [])
    if divergent:
        parts.append(_h2(f"Divergent deployments ({len(divergent)})"))
        parts.append(_table(
            ["Chain", "Chain id", "Targets", "Divergent addresses", "Note"],
            [[v.get("chain", ""), v.get("chainId", 0),
              ", ".join(v.get("targets", [])),
              "Yes" if v.get("divergentAddresses") else "No",
              v.get("note", "")] for v in divergent]))

    drift = cross.get("sharedDependencyDrift", [])
    if drift:
        parts.append(_h2(f"Shared-dependency drift ({len(drift)})"))
        parts.append(_table(
            ["Dependency", "Type", "Versions", "Targets", "Drift"],
            [[x.get("name", ""), x.get("type", ""),
              ", ".join(x.get("versions", [])),
              ", ".join(x.get("targets", [])),
              "Yes" if x.get("drift") else "No"] for x in drift]))

    bridge = cross.get("bridgeAssumptions", [])
    if bridge:
        parts.append(_h2("Bridge / cross-chain assumptions"))
        parts.append(_list_items(bridge))

    parts.append(_notes(cross))
    return "\n".join(parts)


def _render_sbom(d: dict) -> str:
    parts: list[str] = [_h1("SBOM: Dependency Manifest")]
    lockfiles = d.get("lockfiles", [])
    parts.append(_kv("Lockfiles", ", ".join(lockfiles) if lockfiles else "none")
                 or "")
    compiler = d.get("compiler", "")
    if compiler:
        pinned = "pinned" if d.get("compilerPinned") else "UNPINNED"
        parts.append(f"**Compiler:** {_code(compiler)} ({pinned})")

    remaps = d.get("remappings", [])
    if remaps:
        parts.append(_h2("Remappings"))
        parts.append(_table(
            ["Prefix", "Target", "Submodule"],
            [[_code(r.get("prefix", "")), _code(r.get("target", "")),
              "Yes" if r.get("resolvesToSubmodule") else "No"] for r in remaps]))

    direct = d.get("directDependencies", [])
    if direct:
        parts.append(_h2(f"Direct Dependencies ({len(direct)})"))
        parts.append(_table(
            ["Name", "Version", "Source"],
            [[dp.get("name", ""), _code(dp.get("version", "")),
              dp.get("source", "")] for dp in direct]))

    subs = d.get("submodules", [])
    if subs:
        parts.append(_h2(f"Submodules ({len(subs)})"))
        parts.append(_table(
            ["Name", "Pinned commit", "Path"],
            [[s.get("name", ""), _code(s.get("version", "")),
              _code(s.get("resolvedPath", ""))] for s in subs]))

    unpinned = d.get("unpinned", [])
    if unpinned:
        parts.append(_h2(f"⚠ Unpinned ({len(unpinned)})"))
        parts.append(_table(
            ["Name", "Declared", "Reason", "Source"],
            [[u.get("name", ""), _code(u.get("declared", "")),
              u.get("reason", ""), u.get("source", "")] for u in unpinned]))

    advisories = d.get("advisoriesMatched", [])
    if advisories:
        parts.append(_h2(f"Advisories Matched ({len(advisories)})"))
        parts.append(_table(
            ["Dependency", "Version", "Severity", "Advisory"],
            [[a.get("dependency", ""), _code(a.get("version", "")),
              a.get("severity", ""), a.get("advisory", "")]
             for a in advisories]))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_engagement_terms(d: dict) -> str:
    parts: list[str] = [_h1("Rules of Engagement")]
    gate = d.get("roeGate", "fail")
    parts.append(f"**RoE gate:** {gate.upper()}")
    parts.append(f"**Signed before technical work:** "
                 f"{'Yes' if d.get('signedBeforeTechnicalWork') else 'No'}")

    nda = d.get("nda", {})
    parts.append(_h2("NDA"))
    # `ndaRequired` is absent from a pre-#3697 artefact; treat that as required,
    # which is what the gate did unconditionally back then.
    required = d.get("ndaRequired", True)
    parts.append(f"**Required:** {'Yes' if required else 'No (public program)'}  "
                 f"**Signed:** {'Yes' if nda.get('signed') else 'No'}  "
                 f"**Retention:** {nda.get('retention', '') or 'none'}  "
                 f"**Subcontractors:** "
                 f"{'Yes' if nda.get('coversSubcontractors') else 'No'}")

    disc = d.get("disclosure", {})
    parts.append(_h2("Disclosure"))
    parts.append(f"**Policy:** {disc.get('policy', '') or 'none'}  "
                 f"**Embargo:** {disc.get('embargoDays', 0)}d  "
                 f"**Security contact:** {disc.get('securityContact', '') or 'none'}")

    testing = d.get("testing", {})
    parts.append(_h2("Testing Permissions"))
    parts.append(_table(
        ["Permission", "Value"],
        [["Mainnet writes", "Yes" if testing.get("mainnetWritesPermitted") else "No"],
         ["Testnet", "Yes" if testing.get("testnetPermitted") else "No"],
         ["Fork-only", "Yes" if testing.get("forkTestingOnly") else "No"],
         ["Live-exploit repro",
          "Yes" if testing.get("liveExploitReproduction") else "No"]]))

    gaps = d.get("blockingGaps", [])
    if gaps:
        parts.append(_h2(f"⚠ Blocking Gaps ({len(gaps)})"))
        parts.append(_list_items(gaps))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_intake(d: dict) -> str:
    parts: list[str] = [_h1("Client Intake & Readiness")]
    dr = d.get("documentationReadiness", {})
    gate = dr.get("gate", "fail")
    parts.append(f"**Readiness gate:** {gate.upper()}")

    items = dr.get("items", [])
    if items:
        parts.append(_h2("Readiness Checklist"))
        parts.append(_table(
            ["Item", "Pass", "Blocking", "Detail"],
            [[i.get("item", ""), "✓" if i.get("passed") else "✗",
              "yes" if i.get("blocking") else "no", i.get("detail", "")]
             for i in items]))

    gaps = dr.get("blockingGaps", [])
    if gaps:
        parts.append(_h2(f"⚠ Blocking Gaps ({len(gaps)})"))
        parts.append(_list_items(gaps))

    q = _as_dict(d.get("questionnaire"))
    if q:
        parts.append(_h2("Kickoff Questionnaire"))
        # The old hardcoded 7-key whitelist dropped the engagement-source
        # provenance (`bountyCompetitionUrl` / `githubRepoUrl` / `platform`)
        # that `build_questionnaire` deliberately seeds — the human-readable
        # artifact is exactly where that provenance is supposed to surface.
        # Preferred keys lead; every remaining key still renders, in insertion
        # order, so a new questionnaire field can never be silently dropped
        # from intake.md again. (#2983)
        preferred = ("bountyCompetitionUrl", "githubRepoUrl", "platform",
                     "client", "commit", "protocolTypes", "deploymentTargets",
                     "coreInvariants", "specAvailable", "natspecCoverage")
        for key in [k for k in preferred if k in q] + \
                   [k for k in q if k not in preferred]:
            val = q[key]
            if isinstance(val, bool):
                val = "yes" if val else "no"
            elif isinstance(val, list):
                val = ", ".join(str(v) for v in val) or "none"
            elif isinstance(val, dict):
                val = ", ".join(f"{k}={v}" for k, v in val.items()) or "none"
            parts.append(_kv(key, val or "none") or f"**{key}:** none")
    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 1
# ---------------------------------------------------------------------------

def _render_environment(d: dict) -> str:
    """Render environment.json against the real ``models.Environment`` schema.

    The previous renderer read a `compiler` object, `buildCommand`,
    `testResults.total` and `coverage.line/branch/function` — none of which the
    Environment artifact has — while never rendering the keys that do exist. A
    run that found a PUSH0 risk and three zero-coverage contracts produced an
    environment.md of blanks and zeros. (#2946, #2949)
    """
    parts: list[str] = [_h1("Environment")]

    versions = [str(v) for v in _as_list(d.get("compilerVersions"))]
    parts.append(f"**Compiler Versions:** {', '.join(versions) or 'none'}")

    # A `null` optimizer is NOT MEASURED, and rendering that as "disabled" is
    # how the unset dataclass default reached a human reader as a finding about
    # the target. Say which one it is. (#3699)
    _opt_raw = d.get("optimizer")
    _opt_src = str(d.get("optimizerSource") or "")
    if isinstance(_opt_raw, dict):
        parts.append(f"**Optimizer:** enabled, {_opt_raw.get('runs', 0)} runs"
                     if _opt_raw.get("enabled") else "**Optimizer:** disabled")
    else:
        parts.append(
            "**Optimizer:** not measured"
            + (f" ({_opt_src})" if _opt_src else "")
            + ". This is UNKNOWN, not disabled")
    # `Yes if … else No` rendered an unmeasured viaIR as a flat "No", the same
    # way the optimizer above used to. Now that the field is tri-state, say
    # which one it is. (#3708)
    _via = d.get("viaIR")
    parts.append(
        "**via-IR:** not measured. This is UNKNOWN, not disabled"
        if _via is None else f"**via-IR:** {'Yes' if _via else 'No'}"
    )
    parts.append(f"**Framework:** {d.get('framework', '')}")
    # "No" alone conflated "does not compile" with "never attempted"; report
    # the tri-state when the producer set it. (#3111, #3127)
    _status = str(d.get("buildStatus") or "")
    if _status == "not-attempted":
        parts.append("**Build:** not attempted (untrusted-build execution "
                     "disabled). This is UNKNOWN, not a failure")
    elif _status:
        parts.append(f"**Build:** {'succeeded' if _status == 'ok' else _status}")
    else:
        parts.append(
            f"**Build Success:** {'Yes' if d.get('buildSuccess') else 'No'}")

    warnings = [str(w) for w in _as_list(d.get("buildWarnings"))]
    if warnings:
        parts.append(_h2(f"Build Warnings ({len(warnings)})"))
        parts.append(_list_items(warnings[:20]))
        if len(warnings) > 20:
            parts.append(f"\n_…and {len(warnings) - 20} more._\n")

    tr = _as_dict(d.get("testResults"))
    if tr:
        passed = tr.get("passed", 0) or 0
        failed = tr.get("failed", 0) or 0
        skipped = tr.get("skipped", 0) or 0
        parts.append(_h2("Test Results"))
        parts.append(f"- **Total:** {passed + failed + skipped}")
        parts.append(f"- **Passed:** {passed}")
        parts.append(f"- **Failed:** {failed}")
        parts.append(f"- **Skipped:** {skipped}")
        for key, label in (("brokenTests", "Broken tests"),
                           ("missingEnvVars", "Missing env vars"),
                           ("mocksCriticalDeps", "Mocks critical deps")):
            vals = [str(v) for v in _as_list(tr.get(key))]
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")

    cov = _as_dict(d.get("coverage"))
    cov_lines = [
        (label, [_cov_entry(v) for v in _as_list(cov.get(key))])
        for key, label in (("zeroCoverage", "Zero coverage"),
                           ("lowBranchCoverage", "Low branch coverage"),
                           ("untestedPaths", "Untested paths"))
    ]
    if any(vals for _, vals in cov_lines):
        parts.append(_h2("Coverage"))
        for label, vals in cov_lines:
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")

    cc = _as_dict(d.get("chainChecks"))
    if cc:
        parts.append(_h2("Chain Checks"))
        chains = [str(c) for c in _as_list(cc.get("targetChains"))]
        parts.append(f"- **Target chains:** {', '.join(chains) or 'none'}")
        parts.append(f"- **EVM version:** {cc.get('evmVersion', '') or 'none'}")
        parts.append(f"- **PUSH0 risk:** {'Yes' if cc.get('push0Risk') else 'No'}")
        parts.append(
            f"- **Sequencer aware:** {'Yes' if cc.get('sequencerAware') else 'No'}")
        for key, label in (("blockPropertyUsage", "Block-property usage"),
                           ("hardcodedAddresses", "Hardcoded addresses"),
                           ("gasModelRisks", "Gas-model risks")):
            vals = [str(v) for v in _as_list(cc.get(key))]
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")
        if cc.get("notes"):
            parts.append(f"- **Notes:** {cc['notes']}")

    parts.append(_notes(d))
    return "\n".join(parts)


def _cov_entry(value: object) -> str:
    """One coverage entry — a bare path, or a ``CoverageBranchEntry``. (#2946)"""
    if isinstance(value, dict):
        contract = value.get("contract", "")
        branch = value.get("branch", "")
        return f"{contract} ({branch}% branch)" if branch != "" else str(contract)
    return str(value)


def _render_fingerprint(d: dict) -> str:
    """Render fingerprint.json against the real ``models.Fingerprint`` schema.

    Every field the previous renderer read (`protocolCategory`,
    `scope.totalContracts/totalNsloc/complexity`, `ercs`, and six phantom
    `testScan` keys) is absent from the model, so the p1 headline artefact
    rendered as an empty shell — "Test Files: 0 / Invariant Tests: No" for a
    target with 42 tests — while `upgradeModel`, `chains`, `assemblyUsed`,
    `compositionModel`, `unusualPatterns` and the five fingerprint families
    were never rendered at all. (#2951, #2955)
    """
    parts: list[str] = [_h1("Fingerprint")]

    if d.get("protocol"):
        parts.append(f"**Protocol:** {d['protocol']}")
    parts.append(f"**Category:** {d.get('category', '')}")
    parts.append(f"**Framework:** {d.get('framework', '')}")
    chains = [str(c) for c in _as_list(d.get("chains"))]
    if chains:
        parts.append(f"**Chains:** {', '.join(chains)}")
    if d.get("upgradeModel"):
        parts.append(f"**Upgrade Model:** {d['upgradeModel']}")
    if d.get("compositionModel"):
        parts.append(f"**Composition Model:** {d['compositionModel']}")
    parts.append(f"**Assembly Used:** {'Yes' if d.get('assemblyUsed') else 'No'}")
    if d.get("specialistModule"):
        parts.append(f"**Specialist Module:** {d['specialistModule']}")

    compiler = _as_dict(d.get("compiler"))
    cvs = [str(v) for v in _as_list(compiler.get("versions"))]
    if cvs or compiler.get("viaIR") or _as_dict(compiler.get("optimizer")):
        opt = _as_dict(compiler.get("optimizer"))
        # `optimizer: null` is unmeasured — no build config was read, and no
        # pragma states the setting. Silence would read as "off". (#3699)
        _osrc = str(compiler.get("optimizerSource") or "")
        _opt_note = (
            f" (optimizer: {opt.get('runs', 0)} runs)" if opt.get("enabled")
            else "" if isinstance(compiler.get("optimizer"), dict)
            else " (optimizer: not measured)"
        )
        # Say which route answered. A `source-pragma` list is a declared floor
        # (`^0.8.0` → `0.8.0`), not the version a build used, and the numbers
        # alone do not say so. (#3697)
        _vsrc = str(compiler.get("versionsSource") or "")
        parts.append(f"**Compiler:** {', '.join(cvs) or 'none'}"
                     + (" (declared by source pragmas, not a build setting)"
                        if _vsrc == "source-pragma" else "")
                     + _opt_note
                     + (" (via-IR)" if compiler.get("viaIR") else ""))

    scope = _as_dict(d.get("scope"))
    if scope:
        parts.append(_h2("Scope"))
        parts.append(f"- **Contracts:** {len(_as_list(scope.get('contracts')))}")
        parts.append(f"- **Source Contracts:** {scope.get('sourceContracts', 0)}")
        parts.append(f"- **Dependency Contracts:** {scope.get('dependencyContracts', 0)}")
        parts.append(f"- **Test Contracts:** {scope.get('testContracts', 0)}")
        parts.append(f"- **nSLOC:** {scope.get('nsloc', 0)}")

    ercs = _as_list(d.get("ercsDetected"))
    if ercs:
        parts.append(_h2("Detected ERCs"))
        parts.append(_list_items([str(e) for e in ercs]))

    deps = [_as_dict(x) for x in _as_list(d.get("dependencies"))]
    if deps:
        parts.append(_h2("Dependencies"))
        parts.append(_table(
            ["Name", "Type", "Bug Families"],
            [[dp.get("name", ""), dp.get("type", ""),
              ", ".join(_as_list(dp.get("bugFamilies")))] for dp in deps],
        ))

    ts = _as_dict(d.get("testScan"))
    if ts:
        parts.append(_h2("Test Scan"))
        parts.append(f"- **Tests:** {ts.get('testCount', 0)}")
        parts.append(f"- **Revert Tests:** {ts.get('revertTestCount', 0)}")
        parts.append(f"- **Invariant Tests:** {ts.get('invariantTestCount', 0)}")
        parts.append(f"- **Fork Tests:** {ts.get('forkTestCount', 0)}")
        parts.append("- **Adversarial Tests:** "
                     f"{'Yes' if ts.get('adversarialTestsExist') else 'No'}")
        tcov = _as_dict(ts.get("testCoverage"))
        if any(tcov.get(k) for k in
               ("linePercent", "branchPercent", "functionPercent")):
            parts.append(f"- **Coverage:** line {tcov.get('linePercent', 0)}%, "
                         f"branch {tcov.get('branchPercent', 0)}%, "
                         f"function {tcov.get('functionPercent', 0)}%")
        untested = [str(u) for u in _as_list(ts.get("untestedPaths"))]
        if untested:
            parts.append(f"- **Untested Paths ({len(untested)}):** "
                         f"{', '.join(untested)}")

    unusual = [str(u) for u in _as_list(d.get("unusualPatterns"))]
    if unusual:
        parts.append(_h2(f"Unusual Patterns ({len(unusual)})"))
        parts.append(_list_items(unusual))

    families = [(key, label) for key, label in (
        ("metadataFingerprints", "Metadata"),
        ("selectorFingerprints", "Selector"),
        ("abiFingerprints", "ABI"),
        ("structuralFingerprints", "Structural"),
        ("similarityFingerprints", "Similarity"),
    ) if _as_list(d.get(key))]
    if families:
        parts.append(_h2("Bytecode Fingerprints"))
        parts.append(_table(
            ["Family", "Address", "Chain", "Classification", "Source"],
            [[label, _code(_as_dict(e).get("address", "")),
              str(_as_dict(e).get("chainId", "")),
              _as_dict(e).get("classification", "")
              or _as_dict(e).get("cloneOf", "")
              or _as_dict(e).get("proxyPattern", ""),
              _as_dict(e).get("source", "")]
             for key, label in families for e in _as_list(d.get(key))],
        ))

    ecd = d.get("ercComplianceDiff", [])
    if ecd:
        parts.append(_h2(f"ERC Compliance Diff ({len(ecd)})"))
        parts.append(_table(
            ["Contract", "Standard", "Function", "Issue", "Spec Requirement",
             "Composability Impact", "Risk"],
            [[e.get("contract", ""), e.get("standard", ""),
              e.get("function", ""), e.get("issue", ""),
              e.get("specRequirement", ""),
              e.get("composabilityImpact", ""), e.get("risk", "")]
             for e in ecd],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_actors(d: dict) -> str:
    parts: list[str] = [_h1("Actors & Access Control")]

    parts.append(f"**Auth Model:** {d.get('authModel', '')}")

    actors = d.get("actors", [])
    if actors:
        parts.append(_h2(f"Actors ({len(actors)})"))
        # `models.Actor` carries the privileged capabilities in `powers`, plus
        # the timelock/instant fields — the old Functions/Modifiers columns read
        # keys the model never emits, so every actor rendered with two blank
        # columns and the whole privileged-capability surface was absent from
        # the report. The legacy keys are still shown when a producer supplies
        # them. (#2957)
        parts.append(_table(
            ["Name", "Trust Level", "Type", "Timelocked", "Powers"],
            [[a.get("name", ""), a.get("trustLevel", ""), a.get("type", ""),
              "yes" if a.get("timelocked") else "no",
              ", ".join(
                  a.get("powers")
                  or (a.get("functions") or []) + (a.get("modifiers") or []))]
             for a in actors],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_value_flow(d: dict) -> str:
    """Render value-flow.json against the real ``models.ValueFlow`` schema.

    The previous renderer read `custody`, `mevExposure.sandwich/frontrun/
    backrun/jit` and `tokenSurface.nativeETH/erc721s/erc1155s` — the producer
    emits `valueCustody`, `mevExposure.*Targets` (no `jit` at all) and
    `nativeEth`/`erc721`/`erc1155`. A router with three detected sandwich
    targets rendered "**Sandwich:** No": the inverse of the scan's verdict, in
    a client-facing deliverable. `roundingStrategy`, `oracleRisks`,
    `economicParams`, `permit2Usage` and `signatureSemantics` were never
    rendered at all. (#2959, #2962)
    """
    parts: list[str] = [_h1("Value Flow")]

    custody = _as_dict(d.get("valueCustody"))
    if any(_as_list(custody.get(k))
           for k in ("direct", "external", "accountingOnly")):
        parts.append(_h2("Value Custody"))
        for key, label in (("direct", "Direct"), ("external", "External"),
                           ("accountingOnly", "Accounting-only")):
            vals = [str(v) for v in _as_list(custody.get(key))]
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")

    if d.get("accountingModel"):
        parts.append(f"**Accounting Model:** {d['accountingModel']}")
    fees = [str(f) for f in _as_list(d.get("feeExtractionPoints"))]
    if fees:
        parts.append(_h2(f"Fee Extraction Points ({len(fees)})"))
        parts.append(_list_items(fees))

    tokens = _as_dict(d.get("tokenSurface"))
    if tokens:
        parts.append(_h2("Token Surface"))
        erc20s = [str(t) for t in _as_list(tokens.get("erc20s"))]
        if erc20s:
            parts.append(f"- **ERC-20s ({len(erc20s)}):** {', '.join(erc20s)}")
        flags = [label for key, label in (
            ("nativeEth", "native ETH"), ("erc721", "ERC-721"),
            ("erc1155", "ERC-1155"), ("erc4626", "ERC-4626"),
            ("feeOnTransfer", "fee-on-transfer"), ("rebasing", "rebasing"),
        ) if tokens.get(key)]
        if flags:
            parts.append(f"- **Surfaces:** {', '.join(flags)}")
        if tokens.get("approvalPattern"):
            parts.append(f"- **Approval pattern:** {tokens['approvalPattern']}")
        for key, label in (
            ("callbackTriggers", "Callback triggers"),
            ("pausableRisks", "Pausable risks"),
            ("blocklistRisks", "Blocklist risks"),
            ("upgradeableTokenRisks", "Upgradeable-token risks"),
            ("multiEntryPointRisks", "Multi-entry-point risks"),
            ("flashMintRisks", "Flash-mint risks"),
            ("forceSentEthRisks", "Force-sent ETH risks"),
        ):
            vals = [str(v) for v in _as_list(tokens.get(key))]
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")
        if tokens.get("hasReceive") or tokens.get("hasFallback"):
            parts.append(
                f"- **ETH entry points:** receive={tokens.get('hasReceive', False)} "
                f"fallback={tokens.get('hasFallback', False)}")

    mev = _as_dict(d.get("mevExposure"))
    if mev:
        parts.append(_h2("MEV Exposure"))
        for key, label in (("sandwichTargets", "Sandwich"),
                           ("frontrunTargets", "Frontrun"),
                           ("backrunTargets", "Backrun"),
                           ("uselessDeadlines", "Useless deadlines"),
                           ("blockStuffingRisks", "Block-stuffing risks")):
            vals = [str(v) for v in _as_list(mev.get(key))]
            parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals) or 'none'}")
        if mev.get("sequencerRisk"):
            parts.append(f"- **Sequencer risk:** {mev['sequencerRisk']}")
        slippage = [str(v) for v in _as_list(mev.get("slippageProtection"))]
        if slippage:
            parts.append(f"- **Slippage protection:** {', '.join(slippage)}")

    rounding = _as_dict(d.get("roundingStrategy"))
    if rounding:
        parts.append(_h2("Rounding"))
        parts.append(f"- **Direction:** {rounding.get('direction', '') or 'none'}")
        parts.append(f"- **Consistent:** {'Yes' if rounding.get('consistent') else 'No'}")
        for key, label in (("sensitivePaths", "Sensitive paths"),
                           ("unsafeCasts", "Unsafe casts"),
                           ("phantomOverflowSites", "Phantom-overflow sites"),
                           ("divisionZeroRisks", "Division-by-zero risks")):
            vals = [str(v) for v in _as_list(rounding.get(key))]
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")

    econ = _as_dict(d.get("economicParams"))
    econ_rows = [(label, [str(v) for v in _as_list(econ.get(key))])
                 for key, label in (("feeRates", "Fee rates"),
                                    ("thresholds", "Thresholds"),
                                    ("caps", "Caps"),
                                    ("hardcodedConstants", "Hardcoded constants"),
                                    ("magicNumbers", "Magic numbers"))]
    if any(vals for _, vals in econ_rows):
        parts.append(_h2("Economic Parameters"))
        for label, vals in econ_rows:
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")

    oracle = _as_dict(d.get("oracleRisks"))
    oracle_rows = [(label, [str(v) for v in _as_list(oracle.get(key))])
                   for key, label in (
                       ("multiOracleNoDeviation", "Multi-oracle, no deviation check"),
                       ("decimalMismatches", "Decimal mismatches"),
                       ("twapShortWindows", "Short TWAP windows"),
                       ("roundCompletenessGaps", "Round-completeness gaps"),
                       ("timeStalenessGaps", "Staleness gaps"),
                       ("unvalidatedZeroPrice", "Unvalidated zero price"),
                       ("l2GracePeriodMissing", "Missing L2 grace period"))]
    if any(vals for _, vals in oracle_rows) or oracle.get("hasOracleFallback"):
        parts.append(_h2("Oracle Risks"))
        parts.append("- **Fallback oracle:** "
                     f"{'Yes' if oracle.get('hasOracleFallback') else 'No'}")
        for label, vals in oracle_rows:
            if vals:
                parts.append(f"- **{label} ({len(vals)}):** {', '.join(vals)}")

    p2 = [_as_dict(x) for x in _as_list(d.get("permit2Usage"))]
    if p2:
        parts.append(_h2(f"Permit2 Usage ({len(p2)})"))
        parts.append(_table(
            ["File", "Line", "Kind", "Token", "Spender", "Amount",
             "Expiration", "Risk", "Note"],
            [[e.get("file", ""), str(e.get("line", "")), e.get("kind", ""),
              e.get("token", ""), e.get("spender", ""), e.get("amount", ""),
              str(e.get("expiration", "")), e.get("risk", ""), e.get("note", "")]
             for e in p2],
        ))

    sig = _as_dict(d.get("signatureSemantics"))
    sig_rows = [[label, _as_dict(e).get("file", ""),
                 str(_as_dict(e).get("line", "")),
                 _as_dict(e).get("pattern", ""), _as_dict(e).get("risk", ""),
                 _as_dict(e).get("note", "")]
                for key, label in (("ecrecoverSites", "ecrecover"),
                                   ("erc1271Sites", "ERC-1271"),
                                   ("permitSites", "permit"),
                                   ("malleabilityRisks", "malleability"),
                                   ("domainSeparatorIssues", "domain separator"),
                                   ("replayRisks", "replay"))
                for e in _as_list(sig.get(key))]
    if sig_rows:
        parts.append(_h2(f"Signature Semantics ({len(sig_rows)})"))
        parts.append(_table(
            ["Category", "File", "Line", "Pattern", "Risk", "Note"], sig_rows))

    rva = d.get("returnValueAssumptions", [])
    if rva:
        parts.append(_h2(f"Return Value Assumptions ({len(rva)})"))
        parts.append(_table(
            ["File", "Line", "Handling", "Risk", "Note"],
            [[a.get("file", ""), str(a.get("line", "")),
              a.get("returnHandling", ""), a.get("risk", ""),
              a.get("note", "")] for a in rva],
        ))

    tcm = d.get("tokenCompatibilityMatrix", [])
    if tcm:
        parts.append(_h2(f"Token Compatibility Matrix ({len(tcm)})"))
        headers = [
            "Function", "File",
            "Fee-on-Transfer", "Rebasing", "ERC-777",
            "Zero Decimals", "No-Return", "Pausable", "Blocklist",
        ]
        rows: list[list[str]] = []
        for e in tcm:
            row = [e.get("function", ""), e.get("file", "")]
            for key in (
                "feeOnTransfer", "rebasing", "erc777Callback",
                "zeroDecimals", "noReturnTransfer", "pausable", "blocklist",
            ):
                check = e.get(key, {})
                safe = check.get("safe", False)
                pat = check.get("pattern", "")
                cell = ("Y" if safe else "N") + (f" ({pat})" if pat else "")
                row.append(cell)
            rows.append(row)
        parts.append(_table(headers, rows))

    ae = d.get("approvalExposure", [])
    if ae:
        parts.append(_h2(f"Approval Exposure ({len(ae)})"))
        parts.append(_table(
            ["File", "Line", "Token", "Spender", "Amount",
             "Upgradeable", "Revocation", "Risk", "Note"],
            [[a.get("file", ""), str(a.get("line", "")),
              a.get("token", ""), a.get("spender", ""),
              a.get("amount", ""),
              "Yes" if a.get("spenderUpgradeable") else "No",
              "Yes" if a.get("revocationExists") else "No",
              a.get("risk", ""), a.get("note", "")] for a in ae],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_attack_surface(d: dict) -> str:
    """Render attack-surface.json against the real ``models.AttackSurface``.

    The ranked review targets live under `attackSurface` as
    ``{target, priority, rationale}``; the renderer read `d["entries"]` with
    file/function/category/riskLevel columns, so the prioritised list an
    auditor is meant to read first never appeared — and there was no branch at
    all for asyncBoundaries / lifecycle / timingDeps / invariants /
    errorHandling / encodingRisks / gaps / questionsAnswered, i.e. 8 of the 9
    answer fields the phase produces. (#2965, #2969)
    """
    parts: list[str] = [_h1("Attack Surface")]

    answered = d.get("questionsAnswered")
    if answered:
        parts.append(f"**Questions answered:** {answered}")

    entries = [_as_dict(e) for e in _as_list(d.get("attackSurface"))]
    if entries:
        parts.append(_h2(f"Prioritised Surface ({len(entries)})"))
        parts.append(_table(
            ["Target", "Priority", "Rationale"],
            [[_code(e.get("target", "")), e.get("priority", ""),
              e.get("rationale", "")] for e in entries],
        ))

    # Q5 / Q13 / Q14 / Q17 / Q18 — pattern-plus-files answer blocks, which
    # p2/p3/p4 consumers read but the renderer dropped entirely. (#2965)
    for key, label in (("asyncBoundaries", "Async Boundaries"),
                       ("timingDeps", "Timing Dependencies"),
                       ("errorHandling", "Error Handling"),
                       ("encodingRisks", "Encoding Risks")):
        items = [_as_dict(x) for x in _as_list(d.get(key))]
        if items:
            parts.append(_h2(f"{label} ({len(items)})"))
            parts.append(_table(
                ["Pattern", "Files"],
                [[i.get("pattern", ""), ", ".join(_as_list(i.get("files")))]
                 for i in items],
            ))

    lifecycle = [_as_dict(x) for x in _as_list(d.get("lifecycle"))]
    if lifecycle:
        parts.append(_h2(f"Lifecycle States ({len(lifecycle)})"))
        parts.append(_table(
            ["State", "Entry", "Exit", "Files"],
            [[ls.get("state", ""),
              ", ".join(_as_list(ls.get("entryFunctions"))),
              ", ".join(_as_list(ls.get("exitFunctions"))),
              ", ".join(_as_list(ls.get("files")))] for ls in lifecycle],
        ))

    invariants = [str(i) for i in _as_list(d.get("invariants"))]
    if invariants:
        parts.append(_h2(f"Invariants ({len(invariants)})"))
        parts.append(_list_items(invariants))

    tc = d.get("testCoverage", {})
    if tc:
        parts.append(_h2("Test Coverage Gaps"))
        lbc = tc.get("lowBranchCoverage", [])
        if lbc:
            parts.append(_table(
                ["Contract", "Branch %", "Statement %"],
                [[c.get("contract", ""), c.get("branch", ""),
                  c.get("statement", "")] for c in lbc],
            ))

    deps = d.get("dependencies", [])
    if deps:
        parts.append(_h2("Dependencies"))
        parts.append(_table(
            ["Name", "Type", "Bug Families"],
            [[dp.get("name", ""), dp.get("type", ""),
              ", ".join(dp.get("bugFamilies", []))] for dp in deps],
        ))

    liveness = d.get("livenessDeps", [])
    if liveness:
        parts.append(_h2("Liveness / Off-chain-actor Dependencies"))
        parts.append(_table(
            ["Actor", "Files", "Impact if absent"],
            [[ld.get("actor", ""), ", ".join(ld.get("files", [])),
              ld.get("impact", "")] for ld in liveness],
        ))

    gaps = [str(g) for g in _as_list(d.get("gaps"))]
    if gaps:
        parts.append(_h2(f"Gaps ({len(gaps)})"))
        parts.append(_list_items(gaps))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_recon(d: dict) -> str:
    parts: list[str] = [_h1("Recon")]

    prev = d.get("previousAudits", [])
    if prev:
        parts.append(_h2(f"Previous Audits ({len(prev)})"))
        for a in prev:
            parts.append(f"\n**{a.get('auditor', '')}** ({a.get('date', '')})")
            if a.get("url"):
                parts.append(f"- URL: {a['url']}")
            kf = a.get("keyFindings", [])
            if kf:
                parts.append("- Key findings:")
                parts.append(_list_items([f"  {f}" for f in kf]))

    exploits = d.get("relatedExploits", [])
    if exploits:
        parts.append(_h2(f"Related Exploits ({len(exploits)})"))
        parts.append(_table(
            ["Protocol", "Date", "Category", "Relevance"],
            [[e.get("protocol", ""), e.get("date", ""),
              e.get("category", ""), e.get("relevance", "")] for e in exploits],
        ))

    # `run_doc_recon` scans TODO/FIXME/HACK markers even when the target has no
    # `.git` directory (#953 — "a source snapshot must still surface
    # developer-flagged concerns") and records the README/whitepaper/frontend
    # paths it read, but the renderer emitted only previousAudits,
    # relatedExploits and activeBountyProgram. Every developer-flagged concern
    # and every spec-drift item the producer went out of its way to collect was
    # dropped from the human-readable deliverable. (#3225)
    git = _as_dict(d.get("gitHistory"))
    recent = [str(c) for c in _as_list(git.get("recentChanges"))]
    todos = [str(t) for t in _as_list(git.get("todoFixmeHack"))]
    if recent or todos or git.get("contributorCount"):
        parts.append(_h2("Git History"))
        parts.append(f"**Contributors:** {git.get('contributorCount', 0)}")
        if recent:
            parts.append(_h3(f"Recent Changes ({len(recent)})"))
            parts.append(_list_items(recent))
        if todos:
            parts.append(_h3(f"TODO / FIXME / HACK ({len(todos)})"))
            parts.append(_list_items(todos))

    drift = [_as_dict(s) for s in _as_list(d.get("specDrift"))]
    if drift:
        parts.append(_h2(f"Spec Drift ({len(drift)})"))
        parts.append(_table(
            ["Doc Source", "Claim", "Actual", "Severity", "Location"],
            [[s.get("docSource", ""), s.get("claim", ""), s.get("actual", ""),
              s.get("severity", ""), s.get("location", "")] for s in drift],
        ))

    srcs = _as_dict(d.get("specDriftSources"))
    src_rows = [[label, _code(str(srcs.get(key, "")))] for key, label in (
        ("readme", "README"), ("whitepaper", "Whitepaper"),
        ("frontend", "Frontend"), ("testAssumptions", "Test assumptions"),
        ("deployedConfig", "Deployed config"),
    ) if srcs.get(key)]
    mismatches = [str(m) for m in _as_list(srcs.get("mismatches"))]
    if src_rows or mismatches:
        parts.append(_h2("Spec-Drift Sources"))
        if src_rows:
            parts.append(_table(["Source", "Path"], src_rows))
        if mismatches:
            parts.append(_h3(f"Mismatches ({len(mismatches)})"))
            parts.append(_list_items(mismatches))

    parts.append(f"\n**Active Bounty Program:** {'Yes' if d.get('activeBountyProgram') else 'No'}")
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_visualizations(d: dict) -> str:
    parts: list[str] = [_h1("Visualizations")]

    for section, label in [
        ("callGraphs", "Call Graphs"),
        ("inheritanceGraphs", "Inheritance Graphs"),
        ("sequenceDiagrams", "Sequence Diagrams"),
        ("flattenedFiles", "Flattened Files"),
    ]:
        items = d.get(section, [])
        if items:
            parts.append(_h2(f"{label} ({len(items)})"))
            parts.append(_table(
                ["Tool", "Scope", "Format", "Path"],
                [[v.get("tool", ""), v.get("scope", ""),
                  v.get("format", ""), _code(v.get("path", ""))] for v in items],
            ))

    for section, label in [
        ("storageMaps", "Storage Maps"),
        ("cfgs", "CFGs"),
        # `viz_arch_extraction` produces DFGs and `graph_analysis` consumes
        # them, but the section was never rendered. `DfgEntry` shares the
        # tool/address/format/path shape this loop already handles. (#2814)
        ("dfgs", "DFGs"),
        ("decompilations", "Decompilations"),
    ]:
        items = d.get(section, [])
        if items:
            parts.append(_h2(f"{label} ({len(items)})"))
            parts.append(_table(
                ["Tool", "Target", "Format", "Path"],
                [[v.get("tool", ""),
                  v.get("contract", "") or v.get("address", ""),
                  v.get("format", ""), _code(v.get("path", ""))] for v in items],
            ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_graph_analysis(d: dict) -> str:
    parts: list[str] = [_h1("Graph Analysis")]

    cg = d.get("callGraph", {})
    if cg.get("entryPoints"):
        parts.append(_h2("Entry Points"))
        parts.append(_table(
            ["Function", "Contract", "Reachable", "Depth"],
            [[e.get("function", ""), e.get("contract", ""),
              e.get("reachableCount", 0), e.get("maxDepth", 0)]
             for e in cg["entryPoints"]],
        ))

    if cg.get("sinks"):
        parts.append(_h2("Sinks"))
        # `CallGraphSink` is {function, contract} and no producer anywhere
        # emits a `sinkType`, so the old third column rendered empty on every
        # row — a permanently blank "Type" reads as "the type is unknown for
        # this sink" rather than "this artefact has no such field". (#3228)
        parts.append(_table(
            ["Function", "Contract"],
            [[s.get("function", ""), s.get("contract", "")]
             for s in cg["sinks"]],
        ))

    if cg.get("cycles"):
        parts.append(_h2("Call Cycles"))
        for c in cg["cycles"]:
            parts.append(
                f"- {' to '.join(c.get('nodes', []))} "
                f"(external: {c.get('involvesExternalCall', False)}, "
                f"value: {c.get('involvesValueTransfer', False)})"
            )

    if cg.get("fanMetrics"):
        high = [f for f in cg["fanMetrics"] if f.get("classification")]
        if high:
            parts.append(_h2("Fan Metrics"))
            parts.append(_table(
                ["Function", "Fan-In", "Fan-Out", "Class"],
                [[f.get("function", ""), f.get("fanIn", 0),
                  f.get("fanOut", 0), f.get("classification", "")]
                 for f in high],
            ))

    inh = d.get("inheritanceGraph", {})
    if inh.get("diamondPatterns"):
        parts.append(_h2("Diamond Inheritance"))
        for dp in inh["diamondPatterns"]:
            parts.append(
                f"- **{dp.get('descendant', '')}** inherits "
                f"{dp.get('sharedAncestor', '')} via "
                f"{len(dp.get('paths', []))} paths"
            )

    if inh.get("overrideDepth"):
        deep = [o for o in inh["overrideDepth"] if o.get("depth", 0) > 2]
        if deep:
            parts.append(_h2("Deep Override Chains"))
            # `OverrideDepthEntry` is {function, contracts, depth} — the old
            # `contract`/`chain` reads never matched, so every row rendered
            # blank. The legacy names are still accepted. (#2865)
            parts.append(_table(
                ["Function", "Depth", "Override chain"],
                [[o.get("function", "") or o.get("contract", ""), o.get("depth", 0),
                  " to ".join(o.get("contracts") or o.get("chain") or [])]
                 for o in deep],
            ))

    seq = d.get("sequenceDiagrams", {})
    if seq.get("callbackPatterns"):
        parts.append(_h2("Callback Patterns"))
        # `CallbackPattern` is {source, reEntrantParticipant, callChain} — the
        # old caller/callee reads never matched. (#2865)
        for cb in seq["callbackPatterns"]:
            chain = cb.get("callChain") or []
            tail = (
                " to ".join(chain) if chain
                else f"depth: {cb.get('depth', 0)}"
            )
            source = cb.get("source", "") or cb.get("caller", "")
            participant = (
                cb.get("reEntrantParticipant", "") or cb.get("callee", ""))
            parts.append(
                f"- **{source}** to {participant} to callback ({tail})")

    cfgs = d.get("cfgFacts", [])
    if cfgs:
        notable = [c for c in cfgs if c.get("cyclomaticComplexity", 0) > 5
                   or c.get("unreachableBlocks", 0) > 0]
        if notable:
            parts.append(_h2("Notable CFGs"))
            parts.append(_table(
                ["Function", "Contract", "Complexity", "Loops", "Unreachable"],
                [[c.get("function", ""), c.get("contract", ""),
                  c.get("cyclomaticComplexity", 0), c.get("loops", 0),
                  c.get("unreachableBlocks", 0)] for c in notable],
            ))

    xrefs = d.get("crossReferences", {})
    summary = xrefs.get("summary", {})
    if any(summary.get(k, 0) for k in summary):
        parts.append(_h2("Cross-Reference Summary"))
        parts.append(_table(
            ["Metric", "Count"],
            [[k, v] for k, v in summary.items() if v],
        ))

    # Read-Only Reentrancy
    ro = d.get("readOnlyReentrancy", [])
    if ro:
        parts.append(_h2("Read-Only Reentrancy Surface"))
        rows: list[list] = []
        for entry in ro:
            dirty = entry.get("dirtyDuring", {})
            rows.append([
                entry.get("viewFunction", ""),
                ", ".join(entry.get("readsSlots", [])),
                dirty.get("mutatingFunction", ""),
                dirty.get("externalCallInWindow", "")[:80],
                entry.get("risk", ""),
            ])
        parts.append(_table(
            ["View Function", "Reads Slots", "Dirty During", "Ext Call", "Risk"],
            rows,
        ))

    hooks = d.get("hookInventory", [])
    if hooks:
        parts.append(_h2(f"Hook / Callback Inventory ({len(hooks)})"))
        parts.append(_table(
            ["File", "Function", "Hook Type", "Hook Site", "Line",
             "Dirty State", "Guards", "Value at Risk", "Risk", "Note"],
            [[h.get("file", ""), _code(h.get("function", "")),
              h.get("hookType", ""), _code(h.get("hookSite", "")[:60]),
              str(h.get("line", "")),
              ", ".join(h.get("dirtyState", [])),
              ", ".join(h.get("guards", [])),
              "Yes" if h.get("valueAtRisk") else "No",
              h.get("risk", ""), h.get("note", "")] for h in hooks],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_zk_provenance(d: dict) -> str:
    """Render zk-provenance.json — the verifier-key / trusted-setup verdict.

    zk-provenance.json was a declared p1 artefact with no `_RENDERERS` entry,
    so `render()` returned "" and `_emit` silently wrote no sibling .md: the
    vkMatch verdict — the whole point of the check — was readable only as raw
    JSON, against the documented ".json (+ rendered .md)" contract. (#3230)

    `vkMatch`/`ceremonyVerified` carry a bool once proven and the string
    "unknown" otherwise, so an unproven verdict is rendered as "Unknown" and
    never collapsed to "No" — a mismatch that was merely never checked must
    not read as a mismatch that was checked and refuted. (#1621)
    """
    def _tri(value: object) -> str:
        if value is True:
            return "Yes"
        if value is False:
            return "No"
        return "Unknown"

    parts: list[str] = [_h1("ZK Verifier-Key Provenance")]

    if d.get("degraded"):
        # "Empty ≠ clean": when the circom/snarkjs toolchain or the circuit
        # sources are absent the harness cannot rebuild and diff the key, and
        # that must not read as a key that matches.
        parts.append("> ⚠ **Degraded run**: the circuit could not be rebuilt "
                     "and diffed against the deployed verifier; an unknown "
                     "verdict is not evidence of a matching verifying key.\n")

    parts.append(_table(
        ["Check", "Value"],
        [["VK match", _tri(d.get("vkMatch"))],
         ["Ceremony verified", _tri(d.get("ceremonyVerified"))],
         ["Circuit hash", _code(str(d.get("circuitHash", "unknown")))],
         ["Regenerated VK hash",
          _code(str(d.get("regeneratedVkHash", "unknown")))],
         ["Deployed VK hash", _code(str(d.get("deployedVkHash", "unknown")))]],
    ))

    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 2
# ---------------------------------------------------------------------------

def _render_attack_scenarios(d: dict) -> str:
    """Render attack-scenarios.json (#2013)."""
    parts: list[str] = [_h1("Attack Scenarios (ASP cut-set enumeration)")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(_kv("Trees analyzed", d.get("treesAnalyzed", 0)))
    if d.get("truncated"):
        parts.append(_kv("Truncated (too many leaves)", ", ".join(d["truncated"])))
    parts.append(_table(
        ["Tree", "Root goal", "Plausibility", "Leaves", "Leaf preconditions"],
        [[s.get("treeId", ""), s.get("rootGoal", ""), s.get("plausibility", ""),
          str(s.get("size", "")), "; ".join(s.get("leaves") or [])]
         for s in d.get("scenarios", []) or []],
    ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_mitigation_cutset(d: dict) -> str:
    """Render mitigation-cutset.json — the remediation dual of the attack tree.

    The fix table comes first because it is the deliverable ("fix these N guards
    and M paths close"); the per-path coverage follows so a reader can check the
    claim rather than take it. (#3376)
    """
    parts: list[str] = [_h1("Minimal Mitigation Cut-Set")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(
        f"**Guards:** {d.get('cutSetSize', 0)} | "
        f"**Paths severed:** {d.get('pathsSevered', 0)} of "
        f"{d.get('pathsAnalyzed', 0)} | "
        f"**Search:** {d.get('method', '')}"
        + ("" if d.get("optimal") else " (approximation)")
    )
    if d.get("pathsUncuttable"):
        parts.append(_kv(
            "Paths with no leaf precondition (no guard cuts them)",
            d["pathsUncuttable"],
        ))
    fixes = _as_list(d.get("fixes"))
    if fixes:
        parts.append(_h2("Guards, highest coverage first"))
        parts.append(_table(
            ["Rank", "Id", "Guard", "Paths severed", "Coverage",
             "Top plausibility", "Sole guard for"],
            [[str(f.get("rank", "")), f.get("id", ""), f.get("leaf", ""),
              str(f.get("pathsSevered", 0)),
              f"{float(f.get('coverage') or 0) * 100:.0f}%",
              f.get("topPlausibility", ""),
              ", ".join(_as_list(f.get("soleGuardFor")))] for f in fixes],
        ))
    coverage = _as_list(d.get("pathCoverage"))
    if coverage:
        parts.append(_h2("Attack paths and the guards that break them"))
        parts.append(_table(
            ["Scenario", "Tree", "Root goal", "Plausibility", "Severed by"],
            [[c.get("scenarioId", ""), c.get("treeId", ""),
              c.get("rootGoal", ""), c.get("plausibility", ""),
              ", ".join(_as_list(c.get("severedBy")))
              or ("uncuttable" if not c.get("cuttable") else "")]
             for c in coverage],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_privilege_minimization(d: dict) -> str:
    """Render privilege-minimization.json — the least-privilege result. (#3377)"""
    parts: list[str] = [_h1("Least Privilege")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    excess = _as_list(d.get("excessiveGrants"))
    parts.append(
        f"**Roles analysed:** {d.get('rolesAnalyzed', 0)} | "
        f"**Excessive grants:** {len(excess)}"
    )
    if d.get("unverifiedRoles"):
        parts.append(_kv(
            "Roles with declared-only powers (UNKNOWN, not excessive)",
            ", ".join(_as_list(d["unverifiedRoles"])),
        ))
    if excess:
        parts.append(_h2("Excessive grants, widest blast radius first"))
        parts.append(_table(
            ["Id", "Role", "Capability", "Reaches", "Instant", "Timelocked"],
            [[e.get("id", ""), e.get("role", ""), e.get("capability", ""),
              ", ".join(_as_list(e.get("blastRadius"))) or "none recorded",
              "yes" if e.get("instant") else "no",
              "yes" if e.get("timelocked") else "no"] for e in excess],
        ))
    roles = _as_list(d.get("roles"))
    if roles:
        parts.append(_h2("Per-role minimization"))
        parts.append(_table(
            ["Role", "Trust", "Evidence", "Granted", "Needed", "Over-broad",
             "Least privilege"],
            [[r.get("role", ""), r.get("trustLevel", ""), r.get("evidence", ""),
              str(r.get("grantedCount", 0)), str(r.get("neededCount", 0)),
              str(len(_as_list(r.get("overBroad")))),
              "yes" if r.get("isLeastPrivilege") else "no"] for r in roles],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_review_allocation(d: dict) -> str:
    """Render review-allocation.json — the review budget, spent. (#3378)"""
    parts: list[str] = [_h1("Review-Effort Allocation")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(
        f"**Budget:** {d.get('budgetHours', 0)}h | "
        f"**Allocated:** {d.get('hoursAllocated', 0)}h | "
        f"**Loci funded:** {d.get('lociFunded', 0)} of {d.get('lociTotal', 0)} | "
        f"**Risk covered:** {float(d.get('riskCoverage') or 0) * 100:.0f}%"
    )
    if d.get("coverageLimitation"):
        parts.append(f"> ⚠️ {d['coverageLimitation']}")
    lanes = _as_list(d.get("laneBudget"))
    if lanes:
        parts.append(_h2("Budget by lane"))
        parts.append(_table(
            ["Lane", "Hours", "Loci", "Risk"],
            [[b.get("lane", ""), str(b.get("hours", 0)), str(b.get("loci", 0)),
              str(b.get("risk", 0))] for b in lanes],
        ))
    allocations = _as_list(d.get("allocations"))
    if allocations:
        parts.append(_h2("Loci, highest risk density first"))
        parts.append(_table(
            ["Entry point", "Lane", "Risk", "Hours", "Density", "Funded", "Why"],
            [[a.get("entryPoint", ""), a.get("lane", ""), str(a.get("risk", 0)),
              str(a.get("hours", 0)), f"{float(a.get('riskDensity') or 0):.2f}",
              "yes" if a.get("funded") else "deferred",
              "; ".join(_as_list(a.get("drivers")))] for a in allocations],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_threat_model(d: dict) -> str:
    parts: list[str] = [_h1("Threat Model")]

    parts.append(f"**Protocol:** {d.get('protocol', '')}")
    parts.append(f"**Auditor:** {d.get('auditor', '')}")
    parts.append(f"**Date:** {d.get('date', '')}")

    boundaries = d.get("trustBoundaries", [])
    if boundaries:
        parts.append(_h2(f"Trust Boundaries ({len(boundaries)})"))
        parts.append(_table(
            ["Name", "Crossing Data", "Validation", "Risk"],
            [[b.get("name", ""), b.get("crossingData", ""),
              b.get("validation", ""), b.get("riskLevel", "")] for b in boundaries],
        ))

    env_assumptions = d.get("environmentAssumptions", [])
    if env_assumptions:
        parts.append(_h2(f"Environment Assumptions ({len(env_assumptions)})"))
        parts.append(_table(
            ["Assumption", "Enforced?", "Location", "Breakage Consequence"],
            [[ea.get("assumption", ""),
              "Yes" if ea.get("enforcedInCode") else "No",
              _code(ea.get("enforcementLocation", "")),
              ea.get("breakageConsequence", "")] for ea in env_assumptions],
        ))

    clusters = d.get("riskClusters", [])
    if clusters:
        parts.append(_h2(f"Risk Clusters ({len(clusters)})"))
        for c in clusters:
            parts.append(f"\n**{c.get('name', '')}**: {c.get('description', '')}")
            risks = c.get("risks", [])
            if risks:
                parts.append(_list_items(risks))

    bugs = d.get("topBugClasses", [])
    if bugs:
        parts.append(_h2(f"Top Bug Classes ({len(bugs)})"))
        parts.append(_table(
            ["Bug Class", "Rationale"],
            [[b.get("bugClass", ""), b.get("rationale", "")] for b in bugs],
        ))

    queue = d.get("reviewQueue", [])
    if queue:
        parts.append(_h2(f"Review Queue ({len(queue)})"))
        parts.append(_table(
            ["Priority", "Entry Point", "Access Control"],
            [[str(q.get("priority", "")), _code(q.get("entryPoint", "")),
              q.get("accessControl", "")] for q in queue],
        ))

    hyps = d.get("hypotheses", [])
    if hyps:
        parts.append(_h2(f"Hypotheses ({len(hyps)})"))
        parts.append(_table(
            ["Hypothesis", "Risk Cluster", "Test Strategy"],
            [[h.get("hypothesis", ""), h.get("riskCluster", ""),
              h.get("testStrategy", "")] for h in hyps],
        ))

    priv = d.get("privilegeMatrix", [])
    if priv:
        parts.append(_h2(f"Privilege Matrix ({len(priv)})"))
        parts.append(_table(
            ["Actor", "Function", "Instant", "Timelocked", "Can Steal", "Can Freeze", "Can Brick"],
            [[p.get("actor", ""), _code(p.get("function", "")),
              "X" if p.get("instant") else "",
              "X" if p.get("timelocked") else "",
              "X" if p.get("canSteal") else "",
              "X" if p.get("canFreeze") else "",
              "X" if p.get("canBrick") else ""] for p in priv],
        ))

    trees = d.get("attackTrees", [])
    if trees:
        parts.append(_h2(f"Attack Trees ({len(trees)})"))
        for t in trees:
            parts.append(f"\n**{t.get('id', '')}** ({t.get('protocolType', '')})")
            root = t.get("root", {})
            if root:
                parts.append(_render_attack_tree_node(root, indent=0))

    ext_deps = d.get("externalStateDependencies", [])
    if ext_deps:
        parts.append(_h2(f"External State Dependencies ({len(ext_deps)})"))
        parts.append(_table(
            ["File", "Function", "External Call", "Type", "Manipulable?",
             "Validated?", "Risk", "Note"],
            [[ed.get("file", ""), _code(ed.get("function", "")),
              _code(ed.get("externalCall", "")), ed.get("dependencyType", ""),
              "Yes" if ed.get("inTxManipulable") else "No",
              "Yes" if ed.get("validationFound") else "No",
              ed.get("risk", ""), ed.get("note", "")] for ed in ext_deps],
        ))

    flows = d.get("flowSpecs", [])
    if flows:
        parts.append(_h2(f"Flow Specs ({len(flows)})"))
        for f in flows:
            parts.append(f"\n**{f.get('flow', '')}**")
            for key in ("preconditions", "stateTransitions", "postconditions",
                        "events", "assetMovements", "edgeCases"):
                items = f.get(key, [])
                if items:
                    parts.append(f"- *{key}:* {', '.join(items)}")

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_attack_tree_node(node: dict, indent: int) -> str:
    prefix = "  " * indent
    goal = node.get("goal", "")
    ntype = node.get("type", "")
    feasibility = node.get("feasibility", "")
    mitigated = node.get("mitigated", False)

    label = f"{prefix}- [{ntype}] {goal}"
    if feasibility:
        label += f" (feasibility: {feasibility})"
    if mitigated:
        label += " **[MITIGATED]**"

    lines = [label]
    for child in node.get("children", []):
        lines.append(_render_attack_tree_node(child, indent + 1))
    return "\n".join(lines)


def _render_invariants(d: dict) -> str:
    parts: list[str] = [_h1("Invariants")]

    for category in ("accounting", "authorization", "lifecycle", "economic"):
        items = d.get(category, [])
        if items:
            parts.append(_h2(f"{category.title()} ({len(items)})"))
            parts.append(_table(
                ["ID", "Description", "Related"],
                [[i.get("id", ""), i.get("description", ""),
                  ", ".join(i.get("related", []))] for i in items],
            ))

    return "\n".join(parts)


def _render_consolidated_invariants(d: dict) -> str:
    items = d.get("invariants", [])
    cov = d.get("coverage", {}) or {}
    parts: list[str] = [_h1("Consolidated Invariants (5B)")]
    parts.append(
        f"**Total:** {cov.get('total', 0)} from {d.get('totalCandidates', 0)} "
        f"candidate(s) | **Machine-checkable (claimed):** "
        f"{cov.get('machineCheckableClaimed', 0)} "
        f"| **Proven violable:** {cov.get('provenViolable', 0)} "
        f"| **Regression-ready:** {cov.get('regressionReady', 0)}"
    )
    if d.get("notes"):
        parts.append(f"\n> {d['notes']}")

    by_ev = d.get("byEvidence", {}) or {}
    if by_ev:
        parts.append(_h2("By evidence"))
        parts.append(_table(
            ["Evidence", "Count"],
            [[k, str(v)] for k, v in sorted(by_ev.items(), key=lambda x: -x[1])],
        ))

    if items:
        parts.append(_h2(f"Invariants ({len(items)})"))
        parts.append(_table(
            ["ID", "Evidence", "Category", "Description", "Expression", "Witness"],
            [[i.get("id", ""), i.get("evidence", ""), i.get("category", ""),
              i.get("description", "")[:160], i.get("expression", "") or "none",
              i.get("witness", "") or "none"] for i in items],
        ))

    excluded = d.get("excluded", [])
    if excluded:
        parts.append(_h2("Not adopted"))
        parts.append(_table(
            ["Artifact", "Entries", "Reason"],
            [[e.get("artifact", ""), str(e.get("count", 0)), e.get("reason", "")]
             for e in excluded],
        ))

    return "\n".join(parts)



def _lock_lead_headline(summary: dict) -> str:
    """The permanent-lock count, or why it is not one. (#3572)

    `permanentLockLeads: 0` was a count over ZERO decided queries, and the
    headline rendered it identically to a real zero. `AG(EF exit)` needs no model
    checker, so it is the only half that produces anything on a box without one
    — and it is what an auditor reads.
    """
    decided = summary.get("permanentLockDecided")
    total = summary.get("permanentLockQueries")
    leads = summary.get("permanentLockLeads")
    if leads is None or (isinstance(decided, int) and decided == 0):
        return (
            f"UNDECIDED (0 of {total} quer(ies) decided)"
            if isinstance(total, int) else "UNDECIDED"
        )
    if isinstance(decided, int) and isinstance(total, int) and decided < total:
        return f"{leads} from {decided} of {total} decided"
    return str(leads)


def _render_design_model_check(d: dict) -> str:
    """Render design-model-check.json (2.13).

    The degraded banner is load-bearing here: with no checker on PATH every
    property comes back `skipped`, and a table of skipped properties reads as a
    clean design unless the run says otherwise. The reachability half needs no
    binary, so it is rendered separately: those verdicts ARE answers even on a
    machine with nothing installed. (#3362, #3363)
    """
    parts: list[str] = [_h1("Design-Level Model Check (2.13)")]
    summary = d.get("summary", {}) or {}
    parts.append(
        f"**Status:** {d.get('status', '')} "
        f"| **Checker:** {d.get('checker') or 'none'} "
        f"| **Properties:** {summary.get('checked', 0)} "
        f"(violated {summary.get('violated', 0)}, holds {summary.get('holds', 0)}, "
        f"skipped {summary.get('skipped', 0)}) "
        f"| **Permanent-lock leads:** {_lock_lead_headline(summary)}"
    )
    if d.get("skippedReason"):
        parts.append(f"\n> ⚠ **Degraded run**: {d['skippedReason']}\n")

    missing = (d.get("modelSources", {}) or {}).get("missingUpstream") or []
    if missing:
        parts.append(
            "\n> The model was built without: " + ", ".join(str(m) for m in missing)
            + ". A thin model here is a missing upstream producer, not a small target.\n"
        )

    specs = d.get("specs", {}) or {}
    if specs:
        parts.append(_h2("Generated specs"))
        parts.append(_table(
            ["Spec", "Path"],
            [[name, _code(str(path))] for name, path in sorted(specs.items())],
        ))

    props = d.get("properties", []) or []
    results = {r.get("invariant", ""): r for r in (d.get("results", []) or [])
               if isinstance(r, dict)}
    if props:
        parts.append(_h2(f"Temporal properties ({len(props)})"))
        parts.append(_table(
            ["Property", "Kind", "Formula", "Verdict"],
            [[p.get("name", ""), p.get("kind", ""), _code(p.get("formula", "")),
              (results.get(p.get("name", ""), {}) or {}).get("status", "not run")]
             for p in props],
        ))

    reach = d.get("reachability", []) or []
    if reach:
        parts.append(_h2("Reachability (CTL, no binary needed)"))
        parts.append(_table(
            ["Machine", "Property", "Formula", "Status", "Permanent locks"],
            [[r.get("machine", ""), r.get("property", ""),
              _code(r.get("formula", "")), r.get("status", ""),
              ", ".join(r.get("permanentLocks", [])) or "none"] for r in reach],
        ))

    leads = d.get("permanentLockLeads", []) or []
    if leads:
        parts.append(_h2(f"Permanent-lock leads ({len(leads)})"))
        parts.append(
            "Leads, not proven findings: the machine is an abstraction of the "
            "code, so confirm the escape guard is unsatisfiable rather than "
            "merely unmodelled.\n"
        )
        parts.append(_table(
            ["Machine", "State", "Property", "LTL would pass", "Escape states"],
            [[x.get("machine", ""), x.get("state", ""), x.get("property", ""),
              "Yes" if x.get("ltlWouldPass") else "No",
              ", ".join(x.get("escapeStates", [])) or "none"] for x in leads],
        ))

    seeds = d.get("pocSeeds", []) or []
    if seeds:
        parts.append(_h2(f"PoC seeds handed to Phase 6 ({len(seeds)})"))
        parts.append(_table(
            ["Violated property", "Steps"],
            [[s.get("invariant", ""), " then ".join(s.get("steps", []) or [])]
             for s in seeds],
        ))

    verified = d.get("verifiedInvariants", []) or []
    if verified:
        parts.append(_h2(f"Model-verified seeds handed to Phase 5 ({len(verified)})"))
        parts.append(_table(
            ["Invariant", "Source", "Confidence"],
            [[v.get("invariant", ""), v.get("source", ""), v.get("confidence", "")]
             for v in verified],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_temporal_invariants(d: dict) -> str:
    """Render temporal-invariants.json (5T) — the design-to-code lowering (#3355)."""
    parts: list[str] = [_h1("Temporal Invariants: design lowered onto code (5T)")]
    parts.append(
        f"**Status:** {d.get('status', '')} "
        f"| **Lowered:** {len(d.get('invariants', []) or [])} "
        f"from {d.get('totalProperties', 0)} design propert(ies) "
        f"| **With a ground expression:** {d.get('machineCheckableClaimed', 0)} "
        f"| **Model-verified:** {d.get('modelVerified', 0)}"
    )
    if d.get("skippedReason"):
        parts.append(f"\n> ⚠ **Degraded run**: {d['skippedReason']}\n")
    if d.get("notes"):
        parts.append(f"\n> {d['notes']}")

    by_route = d.get("byRoute", {}) or {}
    if by_route:
        parts.append(_h2("By route"))
        parts.append(_table(
            ["Route", "Count"],
            [[k, str(v)] for k, v in sorted(by_route.items())],
        ))

    items = d.get("invariants", []) or []
    if items:
        parts.append(_h2(f"Candidates ({len(items)})"))
        parts.append(_table(
            ["ID", "Design property", "Design verdict", "Kind", "Route",
             "Expression", "Description"],
            [[i.get("id", ""), i.get("designProperty", ""),
              i.get("designStatus", ""), i.get("kind", ""), i.get("route", ""),
              _code(i.get("expression", "")) if i.get("expression") else "none",
              i.get("description", "")[:160]] for i in items],
        ))
        aggregates = [i for i in items if i.get("aggregate")]
        if aggregates:
            parts.append(_h2("Handler-maintained aggregates"))
            parts.append(_table(
                ["ID", "What the handler must maintain"],
                [[i.get("id", ""), i.get("aggregate", "")] for i in aggregates],
            ))

    return "\n".join(parts)


def _render_invariant_suite(d: dict) -> str:
    parts: list[str] = [_h1("Invariant Suite (5B)")]
    parts.append(
        f"**Status:** {d.get('status', '')} | "
        f"**Verified:** {d.get('verifiedProperties', 0)} "
        f"(encoded {d.get('encoded', 0)} of {d.get('consolidatedTotal', 0)}) "
        f"| **Regression properties:** {d.get('regressionProperties', 0)}"
        + (f" | **Test dir:** `{d['testDir']}`" if d.get("testDir") else "")
    )
    # The build state belongs in the header, and it has three values. It used
    # to appear nowhere in the rendered report at all, while the JSON reported
    # a not-attempted check as `buildVerified: true`. (#3745)
    build = str(d.get("buildStatus") or "")
    if build:
        detail = d.get("buildNotAttemptedReason") or d.get("buildError") or ""
        parts.append(f"**Build:** {build}" + (f": {detail}" if detail else ""))
    if d.get("notes"):
        parts.append(f"\n> {d['notes']}")

    files = d.get("files", [])
    if files:
        parts.append(_h2("Harnesses"))
        parts.append(_table(
            ["File", "Engine", "Properties"],
            [[f.get("path", ""), f.get("engine", ""), str(f.get("properties", 0))]
             for f in files],
        ))

    props = d.get("properties", [])
    if props:
        parts.append(_h2(f"Encoded properties ({len(props)})"))
        parts.append(_table(
            ["ID", "Function", "Evidence", "Witness"],
            [[p.get("id", ""), p.get("function", ""), p.get("evidence", ""),
              p.get("witness", "") or "none"] for p in props],
        ))

    skipped = d.get("skipped", [])
    if skipped:
        parts.append(_h2(f"Not encoded ({len(skipped)})"))
        parts.append(_table(
            ["ID", "Evidence", "Reason"],
            [[s.get("id", ""), s.get("evidence", ""), s.get("reason", "")]
             for s in skipped[:60]],
        ))

    return "\n".join(parts)


def _render_adversary_hypotheses(d: dict) -> str:
    hyps = d.get("hypotheses", [])
    parts: list[str] = [_h1("Adversary-Hypothesis Elicitation (2.1.7)")]
    parts.append(
        f"**Status:** {d.get('status', 'planned')} | "
        f"**Lenses evaluated:** {d.get('lensesEvaluated', 0)} | "
        f"**Hypotheses (top-{d.get('topK', 0)}):** {len(hyps)}"
    )
    parts.append(
        "\n_Decision-support / hypothesis-generation, not a verdict. Each row is "
        "a ranked 'check this' with a review pointer. Covers collusion (22.3), "
        "sybil (22.6), principal-agent (22.8); auction/mechanism gaming (22.9) is "
        "handled by the equilibrium solver._"
    )
    if hyps:
        parts.append(_h2(f"Candidate hypotheses ({len(hyps)})"))
        parts.append(_table(
            ["Bug class", "Lens", "Actors", "Strategy", "est", "plaus", "score",
             "Review ref"],
            [[h.get("bugClass", ""), h.get("lens", ""),
              ", ".join(h.get("actors", [])), h.get("strategy", ""),
              str(h.get("estProfit", "")), str(h.get("plausibility", "")),
              str(h.get("score", "")), _code(h.get("reviewRef", ""))]
             for h in hyps],
        ))
    parts.append(_notes(d))
    return "\n".join(parts)


# ── Phase 2 extended ──────────────────────────────────────────────────


def _render_vm_semantic_diff(d: dict) -> str:
    parts: list[str] = [_h1("VM Semantic Diff")]

    # An unregistered chain writes an artefact with no mismatches, which renders
    # identically to a clean measured diff unless the skip is stated. (#3855)
    skipped = (d.get("skippedReason") or "").strip()
    if skipped:
        parts.append(f"**Skipped:** {skipped}")

    src = d.get("source", {})
    dst = d.get("dest", {})
    if src.get("chain") or dst.get("chain"):
        parts.append(f"**Source:** {src.get('chain', '')}")
        parts.append(f"**Dest:** {dst.get('chain', '')}")

    mismatches = d.get("mismatches", [])
    if mismatches:
        parts.append(_h2(f"Mismatches ({len(mismatches)})"))
        parts.append(_table(
            ["Category", "Source", "Dest", "Risk", "Difference"],
            [[m.get("category", ""), m.get("sourceEnv", ""),
              m.get("destEnv", ""), str(m.get("riskScore", "")),
              m.get("difference", "")] for m in mismatches],
        ))

    invs = d.get("suggestedInvariants", [])
    if invs:
        parts.append(_h2(f"Suggested Invariants ({len(invs)})"))
        parts.append(_table(
            ["ID", "Description", "Category"],
            [[i.get("id", ""), i.get("description", ""),
              i.get("category", "")] for i in invs],
        ))

    harnesses = d.get("suggestedHarnesses", [])
    if harnesses:
        # `SuggestedHarness` carries mismatchId/description/testStrategy — it
        # has no `title` and no `category`, so the old headers read two keys
        # that never exist and every row rendered as `| HARNESS-… |  |  |`.
        # The one column an auditor needs (what to actually test) was the one
        # dropped. (#2535)
        parts.append(_h2(f"Suggested Harnesses ({len(harnesses)})"))
        parts.append(_table(
            ["ID", "Mismatch", "Description", "Test strategy"],
            [[h.get("id") or "", h.get("mismatchId") or "",
              h.get("description") or "",
              h.get("testStrategy") or ""] for h in harnesses],
        ))

    # The verdict itself was rendered NOWHERE. With no mismatches the whole .md
    # was a heading and two chain names, so the one sentence saying whether the
    # empty mismatch list was measured or is an artefact of comparing a profile
    # with itself never reached the reader. (#3697)
    risk = (d.get("riskSummary") or "").strip()
    if risk:
        parts.append(_h2("Risk Summary"))
        parts.append(risk)

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_message_lifecycle(d: dict) -> str:
    parts: list[str] = [_h1("Message Lifecycle")]

    ch = d.get("channel", {})
    if ch.get("protocol"):
        parts.append(f"**Protocol:** {ch.get('protocol', '')}")
        parts.append(f"**Source Chain:** {ch.get('sourceChain', '')}")
        parts.append(f"**Dest Chain:** {ch.get('destChain', '')}")

    states = d.get("states", [])
    if states:
        parts.append(_h2(f"States ({len(states)})"))
        parts.append(_table(
            ["Name", "Description", "Terminal"],
            [[s.get("name", ""), s.get("description", ""),
              "Yes" if s.get("terminal") else ""] for s in states],
        ))

    transitions = d.get("transitions", [])
    if transitions:
        parts.append(_h2(f"Transitions ({len(transitions)})"))
        parts.append(_table(
            ["From", "To", "Action", "Guard"],
            [[t.get("fromState", ""), t.get("toState", ""),
              t.get("action", ""), t.get("guard", "")] for t in transitions],
        ))

    replay = d.get("replayClasses", [])
    if replay:
        parts.append(_h2(f"Replay Classes ({len(replay)})"))
        parts.append(_table(
            ["Name", "Category", "Description"],
            [[r.get("name", ""), r.get("category", ""),
              r.get("description", "")] for r in replay],
        ))

    edge_cases = d.get("edgeCases", [])
    if edge_cases:
        parts.append(_h2(f"Edge Cases ({len(edge_cases)})"))
        parts.append(_table(
            ["ID", "Title", "Severity", "Failure Mode"],
            [[e.get("id", ""), e.get("title", ""),
              e.get("severityHypothesis", ""),
              e.get("failureMode", "")] for e in edge_cases],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_config_interactions(d: dict) -> str:
    parts: list[str] = [_h1("Config Interactions")]

    if d.get("protocol"):
        parts.append(f"**Protocol:** {d.get('protocol', '')}")

    surfaces = d.get("surfaces", [])
    if surfaces:
        parts.append(_h2(f"Config Surfaces ({len(surfaces)})"))
        parts.append(_table(
            ["Name", "Module", "Setter", "Role", "Grace Period"],
            [[s.get("name", ""), s.get("module", ""),
              _code(s.get("setter", "")), s.get("setterRole", ""),
              s.get("gracePeriod", "")] for s in surfaces],
        ))

    scenarios = d.get("scenarios", [])
    if scenarios:
        parts.append(_h2(f"Scenarios ({len(scenarios)})"))
        parts.append(_table(
            ["ID", "Title", "Category", "Severity", "Failure Mode"],
            [[sc.get("id", ""), sc.get("title", ""),
              sc.get("category", ""), sc.get("severity", ""),
              sc.get("failureMode", "")] for sc in scenarios],
        ))

    transitions = d.get("suspiciousTransitions", [])
    if transitions:
        parts.append(_h2(f"Suspicious Transitions ({len(transitions)})"))
        parts.append(_table(
            ["ID", "From Era", "To Era", "Changed Surface", "Risk"],
            [[t.get("id", ""), t.get("fromEra", ""),
              t.get("toEra", ""), t.get("changedSurface", ""),
              t.get("risk", "")] for t in transitions],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_oapp_integration_misuse(d: dict) -> str:
    parts: list[str] = [_h1("OApp Integration Misuse")]

    surfaces = d.get("surfaces", [])
    if surfaces:
        parts.append(_h2(f"Integration Surfaces ({len(surfaces)})"))
        parts.append(_table(
            ["Name", "Hook Type", "Module", "Can Revert", "Mutates State"],
            [[s.get("name", ""), s.get("hookType", ""),
              s.get("module", ""),
              "Yes" if s.get("canRevert") else "No",
              "Yes" if s.get("mutatesState") else "No"] for s in surfaces],
        ))

    scenarios = d.get("scenarios", [])
    if scenarios:
        parts.append(_h2(f"Misuse Scenarios ({len(scenarios)})"))
        parts.append(_table(
            ["ID", "Title", "Target Hook", "Severity", "Category"],
            [[sc.get("id", ""), sc.get("title", ""),
              sc.get("targetHook", ""), sc.get("severity", ""),
              sc.get("category", "")] for sc in scenarios],
        ))

    profiles = d.get("hostileProfiles", [])
    if profiles:
        parts.append(_h2(f"Hostile OApp Profiles ({len(profiles)})"))
        parts.append(_table(
            ["ID", "Name", "Behaviour", "Target Hooks"],
            [[p.get("id", ""), p.get("name", ""),
              p.get("behaviour", ""),
              ", ".join(p.get("targetHooks", []))] for p in profiles],
        ))

    assumptions = d.get("assumptions", [])
    if assumptions:
        parts.append(_h2(f"Protocol Assumptions ({len(assumptions)})"))
        parts.append(_table(
            ["ID", "Assumption", "Surface", "Violation Impact"],
            [[a.get("id", ""), a.get("assumption", ""),
              a.get("surface", ""),
              a.get("violationImpact", "")] for a in assumptions],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_cross_chain_code_scan(d: dict) -> str:
    parts: list[str] = [_h1("Cross-Chain Code Scan")]

    parts.append(f"**Files Scanned:** {d.get('totalFilesScanned', 0)}")

    patterns = d.get("messagePatterns", [])
    if patterns:
        parts.append(_h2(f"Message Patterns ({len(patterns)})"))
        parts.append(_table(
            ["Pattern", "File", "Line", "Contract", "Function"],
            [[p.get("pattern", ""), _code(p.get("file", "")),
              str(p.get("line", "")), p.get("contract", ""),
              p.get("function", "")] for p in patterns],
        ))

    config = d.get("configSurfaces", [])
    if config:
        parts.append(_h2(f"Config Surfaces ({len(config)})"))
        parts.append(_table(
            ["Name", "File", "Setter", "Role", "Grace Period"],
            [[c.get("name", ""), _code(c.get("file", "")),
              _code(c.get("setter", "")), c.get("setterRole", ""),
              "Yes" if c.get("hasGracePeriod") else "No"] for c in config],
        ))

    features = d.get("oappFeatures", [])
    if features:
        parts.append(_h2(f"OApp Features ({len(features)})"))
        parts.append(_table(
            ["Feature", "File", "Confidence"],
            [[f.get("feature", ""), _code(f.get("file", "")),
              f.get("confidence", "")] for f in features],
        ))

    bugs = d.get("bugCandidates", [])
    if bugs:
        parts.append(_h2(f"Bug Candidates ({len(bugs)})"))
        parts.append(_table(
            ["ID", "Category", "Severity", "File", "Description"],
            [[b.get("id", ""), b.get("category", ""),
              b.get("severity", ""), _code(b.get("file", "")),
              b.get("description", "")] for b in bugs],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_assumption_liveness(d: dict) -> str:
    parts: list[str] = [_h1("Assumption Liveness")]

    ledger = d.get("ledger", [])
    if ledger:
        parts.append(_h2(f"Assumption Ledger ({len(ledger)})"))
        parts.append(_table(
            ["ID", "Statement", "Owner", "Impact Class", "Status"],
            [[r.get("id", ""), r.get("statement", ""),
              r.get("owner", ""), r.get("impactClass", ""),
              r.get("status", "")] for r in ledger],
        ))

    scenarios = d.get("scenarios", [])
    if scenarios:
        parts.append(_h2(f"Liveness Scenarios ({len(scenarios)})"))
        parts.append(_table(
            ["ID", "Title", "Category", "Severity", "Impact Class"],
            [[s.get("id", ""), s.get("title", ""),
              s.get("category", ""), s.get("severity", ""),
              s.get("impactClass", "")] for s in scenarios],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_scenario_harnesses(d: dict) -> str:
    parts: list[str] = [_h1("Scenario Harnesses")]

    if d.get("summary"):
        parts.append(f"**Summary:** {d['summary']}")

    scenarios = d.get("scenarios", [])
    if scenarios:
        parts.append(_h2(f"Scenarios ({len(scenarios)})"))
        for sc in scenarios:
            parts.append(_h3(f"{sc.get('id', '')}: {sc.get('title', '')}"))
            parts.append(f"**Category:** {sc.get('category', '')} | **Severity:** {sc.get('severity', '')}")
            if sc.get("sourcePhase"):
                parts.append(f"**Source:** {sc.get('sourcePhase', '')} / {sc.get('sourceArtifact', '')}")
            for section in ("setupSteps", "actionSteps", "assertionSteps"):
                items = sc.get(section, [])
                if items:
                    parts.append(f"\n*{section}:*")
                    parts.append(_list_items(items))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_state_machine_analysis(d: dict) -> str:
    parts: list[str] = [_h1("State Machine Analysis")]

    parts.append(f"**Enums Found:** {d.get('totalEnumsFound', 0)}")
    parts.append(f"**Transitions Extracted:** {d.get('totalTransitionsExtracted', 0)}")

    joint = _as_dict(d.get("jointLifecycle"))
    if joint and joint.get("status") != "not-requested":
        parts.append(_h2("Joint Lifecycle Analysis"))
        parts.append(f"Status: {joint.get('status', 'incomplete')}")
        parts.append(f"States explored: {joint.get('statesExplored', 0)}")
        parts.append("Model counterexamples require EVM replay before they confirm a vulnerability.")
        parts.append(_code(str(joint.get("bounds", {}))))
        for witness in _as_list(joint.get("counterexamples")):
            witness = _as_dict(witness)
            parts.append(_h3(f"{witness.get('invariantId', '')} (entity {witness.get('entity')})"))
            for step in _as_list(witness.get("trace")):
                step = _as_dict(step)
                parts.append(f"- {_code(str(step.get('instance')) + '.' + str(step.get('function')))}"
                             f" arguments {_code(str(step.get('arguments', [])))}"
                             f" at {_code(str(step.get('file')))}:{step.get('line', 0)}")
            parts.append(_code(str(witness.get("violatedState", {}))))
        for reason in [*_as_list(joint.get("coverageLimitations")), *_as_list(joint.get("assumptions"))]:
            parts.append(f"- {reason}")

    machines = d.get("machines", [])
    if machines:
        parts.append(_h2(f"State Machines ({len(machines)})"))
        for m in machines:
            parts.append(_h3(f"{m.get('contract', '')}: {m.get('enumName', '')}"))
            parts.append(f"**Variable:** {_code(m.get('stateVariable', ''))}")
            parts.append(f"**Members:** {', '.join(m.get('enumMembers', []))}")
            if m.get("entryState"):
                parts.append(f"**Entry:** {m['entryState']}")
            if m.get("terminalStates"):
                parts.append(f"**Terminal:** {', '.join(m['terminalStates'])}")
            if m.get("unreachableStates"):
                parts.append(f"**Unreachable:** {', '.join(m['unreachableStates'])}")
            transitions = m.get("transitions", [])
            if transitions:
                parts.append(_table(
                    ["From", "To", "Function", "Guard", "Access Role"],
                    [[t.get("fromState", ""), t.get("toState", ""),
                      _code(t.get("function", "")), t.get("guard", ""),
                      t.get("accessRole", "")] for t in transitions],
                ))

    risks = d.get("risks", [])
    if risks:
        parts.append(_h2(f"Risks ({len(risks)})"))
        parts.append(_table(
            ["Category", "Severity", "Contract", "Function", "Description"],
            [[r.get("category", ""), r.get("severity", ""),
              r.get("contract", ""), _code(r.get("function", "")),
              r.get("description", "")] for r in risks],
        ))

    # An enum that produced no machine, with the reason. Rendering the count
    # without the reasons is what made "7 enums found, 0 machines" read as a
    # crash. (#3701)
    unbuilt = [_as_dict(u) for u in _as_list(d.get("enumsWithoutMachines"))]
    if unbuilt:
        parts.append(_h2(f"Enums Without a Machine ({len(unbuilt)})"))
        parts.append(_table(
            ["Enum", "Declared In", "Members", "Used As", "Reason"],
            [[_code(u.get("enum", "")), u.get("declaredIn", ""),
              ", ".join(_as_list(u.get("members"))),
              ", ".join(_as_list(u.get("usage"))) or "not used",
              u.get("reason", "")] for u in unbuilt],
        ))

    limitations = [str(x) for x in _as_list(d.get("coverageLimitations"))]
    if limitations:
        parts.append(_h2("Coverage Limitations"))
        parts.extend(f"- {x}" for x in limitations)

    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 3
# ---------------------------------------------------------------------------

def _render_static_analysis(d: dict) -> str:
    parts: list[str] = [_h1("Static Analysis")]

    # `_as_list`/`_as_dict` throughout: a `null` list field is a field left
    # unset per `validate._compatible`, and the renderer used to raise a
    # TypeError on one. (#2688)
    runs = [_as_dict(r) for r in _as_list(d.get("runs"))]
    total_findings = sum(len(_as_list(r.get("findings"))) for r in runs)
    if d.get("degraded"):
        # "Empty ≠ clean": a run where every analyzer crashed used to render
        # byte-identically to a clean run. (#2690)
        parts.append("> ⚠ **Degraded run**: the results below are incomplete; "
                     "an empty section is not evidence of a clean result.\n")
    parts.append(f"**Tools Run:** {len(runs)}  ")
    parts.append(f"**Total Findings:** {total_findings}")

    for run in runs:
        tool = run.get("tool", "unknown")
        findings = [_as_dict(f) for f in _as_list(run.get("findings"))]
        status = run.get("status", "")
        suffix = ""
        if status and status != "ok":
            rc = run.get("returnCode")
            suffix = f": {status.upper()}" + (f" (exit {rc})" if rc is not None else "")
        parts.append(_h2(f"{tool} ({len(findings)} findings){suffix}"))
        if run.get("error"):
            parts.append(f"> {run['error']}\n")
        if findings:
            parts.append(_table(
                ["Severity", "Detector", "File", "Line", "Description"],
                # A project-level row (slither `solc-version`, whose subject is
                # the compilation unit) renders as what it is rather than as an
                # empty cell, which reads as a lost anchor. (#3707)
                [[f.get("severity", ""), f.get("detector", ""),
                  ("project-level" if f.get("projectLevel")
                   else _code(f.get("file", ""))),
                  ("n/a" if f.get("projectLevel") else str(f.get("line", ""))),
                  f.get("description", "")] for f in findings],
            ))

    # ── Reentrancy Lock Scope ───────────────────────────────────────
    rls = _as_dict(d.get("reentrancyLockScope"))
    if rls and (rls.get("lockType") or rls.get("guarded") or rls.get("unguarded")):
        parts.append(_h2("Reentrancy Lock Scope"))
        parts.append(f"**Lock Type:** {rls.get('lockType', 'N/A')}  ")
        parts.append(f"**Lock Scope:** {rls.get('lockScope', 'N/A')}")

        guarded = _as_list(rls.get("guarded"))
        unguarded = _as_list(rls.get("unguarded"))
        if guarded or unguarded:
            parts.append(_h3("Function Coverage"))
            rows = []
            for fn in guarded:
                rows.append([_code(fn), "guarded"])
            for fn in unguarded:
                rows.append([_code(fn), "**UNGUARDED**"])
            parts.append(_table(["Function", "Status"], rows))

        conflicts = [_as_dict(c) for c in _as_list(rls.get("sharedStateConflicts"))]
        if conflicts:
            parts.append(_h3("Shared State Conflicts"))
            parts.append(_table(
                ["Slot", "Guarded Writers", "Unguarded Writers", "Risk", "Note"],
                [[c.get("slot", ""),
                  ", ".join(_as_list(c.get("guardedWriters"))),
                  ", ".join(_as_list(c.get("unguardedWriters"))),
                  c.get("risk", ""),
                  c.get("note", "")] for c in conflicts],
            ))

        gaps = [_as_dict(g) for g in _as_list(rls.get("crossContractGaps"))]
        if gaps:
            parts.append(_h3("Cross-Contract Gaps"))
            parts.append(_table(
                ["Contract A", "Contract B", "Shared State", "Lock Shared", "Risk", "Note"],
                [[g.get("contractA", ""),
                  g.get("contractB", ""),
                  g.get("sharedState", ""),
                  str(g.get("lockShared", False)),
                  g.get("risk", ""),
                  g.get("note", "")] for g in gaps],
            ))

        vulns = [_as_dict(v) for v in _as_list(rls.get("lockVulnerabilities"))]
        if vulns:
            parts.append(_h3("Lock Vulnerabilities"))
            parts.append(_table(
                ["Pattern", "Contract", "Function", "Risk", "Note"],
                [[v.get("pattern", ""),
                  v.get("contract", ""),
                  _code(v.get("function", "")) if v.get("function") else "",
                  v.get("risk", ""),
                  v.get("note", "")] for v in vulns],
            ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_triage(d: dict) -> str:
    parts: list[str] = [_h1("Triage")]

    # Null-tolerant reads (#2688) plus the degradation banner (#2690): a triage
    # over a static-analysis run where every analyzer crashed used to render
    # identically to a triage that genuinely found nothing.
    confirmed = [_as_dict(x) for x in _as_list(d.get("confirmedLeads"))]
    suspicious = [_as_dict(x) for x in _as_list(d.get("suspicious"))]
    dismissed = [_as_dict(x) for x in _as_list(d.get("dismissed"))]
    extra = [_as_dict(x) for x in _as_list(d.get("extraReviewTargets"))]

    if d.get("degraded"):
        parts.append("> ⚠ **Degraded run**: the upstream analysis was "
                     "incomplete; an empty queue is not evidence of a clean "
                     "result.\n")

    parts.append(f"**Confirmed:** {len(confirmed)} | "
                 f"**Suspicious:** {len(suspicious)} | "
                 f"**Dismissed:** {len(dismissed)} | "
                 f"**Extra Review Targets:** {len(extra)}")

    if confirmed:
        parts.append(_h2(f"Confirmed Leads ({len(confirmed)})"))
        parts.append(_table(
            ["#", "File", "Line", "Detector", "Risk Cluster", "Category", "Confidence"],
            [[str(i), _code(c.get("file", "")), str(c.get("line", "")),
              c.get("detector", ""), c.get("matchesRiskCluster", ""),
              c.get("category", ""), str(c.get("confidence", ""))]
             for i, c in enumerate(confirmed, 1)],
        ))

    if suspicious:
        parts.append(_h2(f"Suspicious ({len(suspicious)})"))
        parts.append(_table(
            ["#", "File", "Line", "Detector", "Category", "Confidence", "Reason"],
            [[str(i), _code(s.get("file", "")), str(s.get("line", "")),
              s.get("detector", ""), s.get("category", ""),
              str(s.get("confidence", "")), s.get("reason", "")]
             for i, s in enumerate(suspicious, 1)],
        ))

    if dismissed:
        parts.append(_h2(f"Dismissed ({len(dismissed)})"))
        parts.append(_table(
            ["File", "Line", "Detector", "Reason"],
            [[_code(dm.get("file", "")), str(dm.get("line", "")),
              dm.get("detector", ""), dm.get("dismissalReason", "")]
             for dm in dismissed],
        ))

    if extra:
        parts.append(_h2(f"Extra Review Targets ({len(extra)})"))
        parts.append(_table(
            ["File", "Function", "Reason"],
            [[_code(e.get("file", "")), _code(e.get("function", "")),
              e.get("reason", "")] for e in extra],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_coverage_analysis(d: dict) -> str:
    parts: list[str] = [_h1("Coverage Analysis")]

    summary = d.get("summary", {})
    parts.append(f"**Tool:** {d.get('tool', '')}")
    parts.append(f"**Contracts Scanned:** {d.get('contractsScanned', 0)}")

    # The artefact has carried `coverageLimitation` since #3417 and this
    # renderer never showed it, so "coverage not measured" and "29 of 155
    # measured" both reached the reader as a table of clean numbers. (#3861)
    scope = d.get("scopeCoverage") or {}
    if scope.get("inScopeContracts"):
        parts.append(
            f"**In-scope contracts:** {scope.get('measuredContracts', 0)} "
            f"measured of {scope.get('inScopeContracts', 0)}"
        )
    if d.get("coverageLimitation"):
        parts.append(f"> {d['coverageLimitation']}")

    if summary:
        parts.append(_h2("Summary"))
        parts.append(f"- **Zero Coverage:** {summary.get('zeroCoverageCount', 0)}")
        parts.append(f"- **Low Branch:** {summary.get('lowBranchCount', 0)}")
        parts.append(f"- **Happy Path Only:** {summary.get('happyPathOnlyCount', 0)}")
        parts.append(f"- **Critical Targets:** {summary.get('criticalTargets', 0)}")
        parts.append(f"- **High Targets:** {summary.get('highTargets', 0)}")
        parts.append(f"- **Zero-Coverage Functions:** {summary.get('zeroCoverageFunctionCount', 0)}")
        ms = summary.get("mutationScore")
        if ms is not None:
            parts.append(f"- **Mutation Score:** {ms}")

    zc = d.get("zeroCoverage", [])
    if zc:
        parts.append(_h2(f"Zero Coverage ({len(zc)})"))
        parts.append(_list_items([_code(c) if isinstance(c, str) else str(c) for c in zc]))

    lbc = d.get("lowBranchCoverage", [])
    if lbc:
        parts.append(_h2(f"Low Branch Coverage ({len(lbc)})"))
        if lbc and isinstance(lbc[0], dict):
            parts.append(_table(
                ["Contract", "Branch %", "Statement %"],
                [[c.get("contract", ""), str(c.get("branch", "")),
                  str(c.get("statement", ""))] for c in lbc],
            ))
        else:
            parts.append(_list_items([str(c) for c in lbc]))

    rt = d.get("reviewTargets", [])
    if rt:
        parts.append(_h2(f"Review Targets ({len(rt)})"))
        parts.append(_list_items([str(t) for t in rt]))

    parts.append(_notes(d))
    return "\n".join(parts)


_COVERAGE_TIER_LABELS = {
    "staticAnalyzed": "Static",
    "manuallyReviewed": "Manual",
    "fuzzed": "Fuzz",
    "invariantTested": "Invariant",
    "mutationTested": "Mutation",
    "monitored": "Monitored",
}


def _render_coverage_dashboard(d: dict) -> str:
    """Unified coverage matrix (contract × analysis-tier) with gaps. (#1296)"""
    parts: list[str] = [_h1("Coverage")]

    parts.append(f"**Contracts:** {d.get('totalContracts', 0)}")
    parts.append(f"**Fully Covered:** {len(d.get('fullyCovered', []))}")
    parts.append(f"**Uncovered:** {len(d.get('uncovered', []))}")
    ms = d.get("mutationScore")
    if ms is not None:
        parts.append(f"**Mutation Score:** {ms}")

    detectors = d.get("detectorsRun", [])
    if detectors:
        parts.append(f"**Detectors Run:** {', '.join(str(x) for x in detectors)}")

    tiers = d.get("tiers") or list(_COVERAGE_TIER_LABELS)
    totals = d.get("tierTotals", {})

    contracts = d.get("contracts", [])
    if contracts:
        parts.append(_h2("Coverage Matrix"))
        headers = ["Contract", *[_COVERAGE_TIER_LABELS.get(t, t) for t in tiers], "Priority"]
        rows: list[list[str]] = []
        for c in contracts:
            cells = [c.get("contract", "")]
            cells += ["✓" if c.get(t) else "-" for t in tiers]
            cells.append(c.get("priority", "") or "")
            rows.append(cells)
        # Totals footer row
        total_row = ["**Total**"]
        total_row += [str(totals.get(t, 0)) for t in tiers]
        total_row.append("")
        rows.append(total_row)
        parts.append(_table(headers, rows))

    inv = d.get("invariants", {})
    if inv and inv.get("total"):
        parts.append(_h2("Invariants"))
        parts.append(f"- **Total:** {inv.get('total', 0)}")
        parts.append(f"- **Machine-Checked:** {inv.get('machineCheckedCount', 0)}")
        parts.append(f"- **Descriptive-Only:** {inv.get('descriptiveOnlyCount', 0)}")
        parts.append(f"- **Monitored:** {inv.get('monitored', 0)}")

    gaps = d.get("gaps", [])
    if gaps:
        parts.append(_h2(f"Gaps ({len(gaps)})"))
        parts.append(_table(
            ["Contract", "Priority", "Missing Tiers", "Note"],
            [[
                g.get("contract", ""),
                g.get("priority", ""),
                ", ".join(_COVERAGE_TIER_LABELS.get(t, t) for t in g.get("missingTiers", [])),
                g.get("note", ""),
            ] for g in gaps],
        ))

    zcf = d.get("zeroCoverageFunctions", [])
    if zcf:
        parts.append(_h2(f"Zero-Coverage Functions ({len(zcf)})"))
        parts.append(_list_items([_code(str(f)) for f in zcf]))

    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 4
# ---------------------------------------------------------------------------

def _lead_priority(entry: dict) -> float:
    """Numeric sort key for a synthesis lead's ``finalPriority``.

    A null or non-numeric priority sorts last rather than raising mid-render —
    ordering the work queue must never be able to kill the whole page. (#2465)
    """
    try:
        return float(entry.get("finalPriority") or 0)
    except (TypeError, ValueError):
        return 0.0


def _render_review_prep(d: dict) -> str:
    parts: list[str] = [_h1("Review Prep")]

    transfers = d.get("transferSites", [])
    if transfers:
        parts.append(_h2(f"Transfer Sites ({len(transfers)})"))
        parts.append(_table(
            ["File", "Line", "Function", "Type", "Snippet"],
            [[_code(t.get("file", "")), str(t.get("line", "")),
              _code(t.get("function", "")), t.get("transferType", ""),
              _code(t.get("snippet", ""))] for t in transfers],
        ))

    auth = d.get("authSurface", [])
    if auth:
        parts.append(_h2(f"Auth Surface ({len(auth)})"))
        parts.append(_table(
            ["File", "Function", "Modifiers", "State Vars Written"],
            [[_code(a.get("file", "")), _code(a.get("function", "")),
              ", ".join(a.get("modifiers", [])),
              ", ".join(a.get("stateVarsWritten", []))] for a in auth],
        ))

    cves = d.get("cveScan", [])
    if cves:
        parts.append(_h2(f"CVE Scan ({len(cves)})"))
        parts.append(_table(
            ["Package", "Version", "CVE", "Severity", "Description"],
            [[c.get("package", ""), c.get("version", ""),
              c.get("cve", ""), c.get("severity", ""),
              c.get("description", "")] for c in cves],
        ))

    upgrades = d.get("upgradeChecks", [])
    if upgrades:
        skipped = sum(1 for u in upgrades if u.get("skippedReason"))
        heading = f"Upgrade Checks ({len(upgrades)})"
        if skipped:
            heading += f": {skipped} skipped, NOT validated"
        parts.append(_h2(heading))
        parts.append(_table(
            ["Tool", "Result", "Findings"],
            # A check that never ran shows "skipped", not a pass/fail cell: an
            # unvalidated upgradeable target used to render as green rows. (#2354)
            [[u.get("tool", ""),
              "skipped" if u.get("skippedReason") else ("Yes" if u.get("passed") else "No"),
              u.get("skippedReason") or "; ".join(u.get("findings", []))]
             for u in upgrades],
        ))

    gas = d.get("gasPatterns", [])
    if gas:
        parts.append(_h2(f"Gas Patterns ({len(gas)})"))
        parts.append(_table(
            ["File", "Line", "Pattern"],
            [[_code(g.get("file", "")), str(g.get("line", "")),
              g.get("pattern", "")] for g in gas],
        ))

    # The 4A.6 synthesis bridge's risk-ordered entry-point work queue reached no
    # human reader: review-prep.md stopped at gas patterns while `synthesisLeads`
    # sat in the JSON, consumed only programmatically by the proposal builder. An
    # auditor reading the .md got no work queue at all. (#2465)
    leads = [le for le in _as_list(d.get("synthesisLeads")) if isinstance(le, dict)]
    if leads:
        ranked = sorted(leads, key=_lead_priority, reverse=True)
        parts.append(_h2(f"Synthesis Leads ({len(ranked)})"))
        parts.append(_table(
            ["Entry Point", "Priority", "Risk Cluster", "Fork-Changed", "Boost Reasons"],
            # Capped at the top 50 — the queue is worked top-down, and the tail
            # stays available in review-prep.json.
            [[_code(le.get("entryPoint", "")), str(le.get("finalPriority", "")),
              le.get("riskCluster", ""),
              "Yes" if le.get("forkChanged") else "",
              ", ".join(str(b) for b in _as_list(le.get("boostReasons")))]
             for le in ranked[:50]],
        ))

    # The p2→p4 lane routing, with the why-provenance that is the whole point of
    # expressing it as rules: a reviewer sees which lanes the target selected and
    # the signals behind each. A routing that did not run says so rather than
    # rendering an empty lane list, which would read as "no lane applies". (#2415)
    routing = d.get("laneRouting")
    if isinstance(routing, dict) and (routing.get("lanes") or routing.get("skippedReason")):
        parts.append(_h2("Review Lanes"))
        if routing.get("skippedReason"):
            parts.append(f"\n_Not routed: {routing['skippedReason']}_")
        else:
            lanes = [le for le in _as_list(routing.get("lanes")) if isinstance(le, dict)]
            parts.append(_table(
                ["Lane", "Because"],
                [[_code(le.get("lane", "")),
                  ", ".join(str(b) for b in _as_list(le.get("because")))]
                 for le in lanes],
            ))
            signals = [str(s) for s in _as_list(routing.get("signals"))]
            if signals:
                parts.append("\n**Signals:** " + ", ".join(_code(s) for s in signals))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_review_workspace(d: dict) -> str:
    parts: list[str] = [_h1("Review Workspace")]

    acct = d.get("accountingEquations", [])
    if acct:
        parts.append(_h2(f"Accounting Equations ({len(acct)})"))
        for eq in acct:
            parts.append(f"\n**{eq.get('contract', '')}:** {_code(eq.get('shareEquation', ''))}")
            stubs = eq.get("propertyStubs", [])
            if stubs:
                parts.append("- Property stubs: " + ", ".join(stubs))
            rounding = eq.get("suspiciousRounding", [])
            if rounding:
                parts.append("- Suspicious rounding: " + ", ".join(rounding))

    diffs = d.get("diffTargets", [])
    if diffs:
        parts.append(_h2(f"Diff Targets ({len(diffs)})"))
        parts.append(_table(
            ["Reference", "Modified Files", "+Lines", "-Lines"],
            [[dt.get("reference", ""),
              ", ".join(dt.get("modifiedFiles", [])[:3]),
              str(dt.get("addedLines", 0)),
              str(dt.get("removedLines", 0))] for dt in diffs],
        ))

    mev = d.get("mevSurfaces", [])
    if mev:
        parts.append(_h2(f"MEV Surfaces ({len(mev)})"))
        parts.append(_table(
            ["Function", "File", "Line", "Missing Protection"],
            [[_code(m.get("function", "")), _code(m.get("file", "")),
              str(m.get("line", "")), m.get("missingProtection", "")]
             for m in mev],
        ))

    gaps = _as_dict(d.get("coverageGaps"))
    if gaps:
        # `synthesisBlindSpots` is the sixth `CoverageGapAgg` key and was missing
        # from this tuple, so the risk clusters 4A.6 flagged as never reached by
        # any lane rendered nowhere — the one gap class an auditor most needs to
        # see. An all-empty aggregate now says "_None._" instead of leaving a bare
        # heading that reads as a truncated document. (#2413)
        gap_parts: list[str] = []
        for key in ("untestedRiskClusters", "untracedTransferSites",
                     "zeroCoverageFunctions", "unresolvedSuspicious",
                     "unguardedStateWriters", "synthesisBlindSpots"):
            items = _as_list(gaps.get(key))
            if items:
                gap_parts.append(f"\n**{key}:** {len(items)}")
                gap_parts.append(_list_items([str(i) for i in items[:10]]))
        parts.append(_h2("Coverage Gaps"))
        parts.extend(gap_parts or ["_None._\n"])

    # 4B produces fuzz scaffolds, the per-contract attack checklist, the off-chain
    # actor inventory and an entire embedded cross-contract accounting report —
    # all four were dropped by this renderer, so a fully populated workspace
    # rendered as a title plus an empty Coverage Gaps heading. (#2413)
    scaffolds = _as_list(d.get("fuzzScaffolds"))
    if scaffolds:
        parts.append(_h2(f"Fuzz Scaffolds ({len(scaffolds)})"))
        parts.append(_table(
            ["Contract", "Tool", "Scaffold", "Invariants Covered"],
            [[s.get("contract", ""), s.get("tool", ""),
              _code(s.get("scaffoldPath", "")),
              ", ".join(str(i) for i in _as_list(s.get("invariantsCovered")))]
             for s in scaffolds],
        ))

    checklist = _as_list(d.get("attackChecklist"))
    if checklist:
        # Relevant cells first: they are the ones that become review work.
        relevant = [c for c in checklist if c.get("relevant")]
        parts.append(
            _h2(f"Attack Checklist ({len(relevant)}/{len(checklist)} relevant)")
        )
        parts.append(_table(
            ["Contract", "Objective", "Label", "Relevant", "Notes"],
            [[c.get("contract", ""), str(c.get("objective", "")),
              c.get("objectiveLabel", ""),
              "Yes" if c.get("relevant") else "No", c.get("notes", "")]
             for c in checklist],
        ))

    actors = _as_list(d.get("offChainActors"))
    if actors:
        parts.append(_h2(f"Off-Chain Actors ({len(actors)})"))
        parts.append(_table(
            ["Role", "File", "Line", "Pattern", "Trust Assumption"],
            [[a.get("role", ""), _code(a.get("file", "")),
              str(a.get("line", "")), a.get("pattern", ""),
              a.get("trustAssumption", "")] for a in actors],
        ))

    parts.append(_render_cross_contract_accounting(_as_dict(
        d.get("crossContractAccounting"))))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_cross_contract_accounting(x: dict) -> str:
    """The `CrossContractAccountingReport` embedded in review-workspace.json.

    A whole sub-report — value flows, cross-contract invariant links, callback
    hazards and the three propagation-risk lists — previously had no rendered
    representation at all. (#2413)
    """
    flows = _as_list(x.get("flows"))
    links = _as_list(x.get("invariantLinks"))
    hazards = _as_list(x.get("callbackHazards"))
    fee = [str(r) for r in _as_list(x.get("feePropagationRisks"))]
    rounding = [str(r) for r in _as_list(x.get("roundingPropagationRisks"))]
    xchain = [str(r) for r in _as_list(x.get("crossChainMessageRisks"))]
    if not any((flows, links, hazards, fee, rounding, xchain)):
        return ""

    parts: list[str] = [_h2("Cross-Contract Accounting")]
    parts.append(
        f"**Flows analysed:** {x.get('totalFlowsAnalyzed', 0)} | "
        f"**Suspicious:** {x.get('suspiciousFlows', 0)}"
    )

    if flows:
        parts.append(_h3(f"Value Flows ({len(flows)})"))
        parts.append(_table(
            ["Chain", "Conservation", "Risk", "Fee Points", "Rounding Sites", "Note"],
            [[" to ".join(str(c) for c in _as_list(f.get("chain"))),
              f.get("conservationStatus", ""), f.get("risk", ""),
              ", ".join(str(p) for p in _as_list(f.get("feePoints"))),
              ", ".join(str(r) for r in _as_list(f.get("roundingSites"))),
              f.get("note", "")] for f in flows],
        ))

    if links:
        parts.append(_h3(f"Invariant Links ({len(links)})"))
        parts.append(_table(
            ["Contract A", "Variable A", "Relationship", "Contract B",
             "Variable B", "Verified"],
            # An unverified link is a live assumption, not a checked fact — it
            # must not read as green.
            [[le.get("contractA", ""), _code(le.get("variableA", "")),
              le.get("relationship", ""), le.get("contractB", ""),
              _code(le.get("variableB", "")),
              "Yes" if le.get("verified") else "No"] for le in links],
        ))

    if hazards:
        parts.append(_h3(f"Callback Hazards ({len(hazards)})"))
        parts.append(_table(
            ["Contract", "Callback Point", "Stale Variable", "Risk", "Note"],
            [[h.get("contract", ""), _code(h.get("callbackPoint", "")),
              _code(h.get("staleVariable", "")), h.get("risk", ""),
              h.get("note", "")] for h in hazards],
        ))

    for label, risks in (("Fee propagation risks", fee),
                         ("Rounding propagation risks", rounding),
                         ("Cross-chain message risks", xchain)):
        if risks:
            parts.append(_h3(f"{label} ({len(risks)})"))
            parts.append(_list_items(risks))

    parts.append(_notes(x))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 5
# ---------------------------------------------------------------------------

def _render_test_prep(d: dict) -> str:
    parts: list[str] = [_h1("Test Prep")]

    esr = d.get("existingSuiteResults", {})
    if esr:
        parts.append(_h2("Existing Test Suite"))
        parts.append(f"- **Framework:** {esr.get('framework', '')}")
        parts.append(f"- **Total:** {esr.get('totalTests', 0)} | "
                     f"Passed: {esr.get('passed', 0)} | "
                     f"Failed: {esr.get('failed', 0)} | "
                     f"Skipped: {esr.get('skipped', 0)}")
        # Which build root the tally came from, and which roots it did not.
        # A monorepo tally that names no root cannot be checked. (#3801)
        cands = esr.get("candidateRoots") or []
        if cands:
            driven = esr.get("projectRoot", "") or "."
            parts.append(f"- **Suite root:** `{driven}`")
            others = [c for c in cands if c != driven]
            if others:
                parts.append(
                    "- **Roots not run:** "
                    + ", ".join(f"`{c}`" for c in others))

    invs = d.get("discoveredInvariants", [])
    if invs:
        parts.append(_h2(f"Discovered Invariants ({len(invs)})"))
        parts.append(_table(
            ["Source", "Property", "Confidence", "Category"],
            [[i.get("source", ""), i.get("property", ""),
              i.get("confidence", ""), i.get("category", "")] for i in invs],
        ))

    scaffolds = d.get("differentialScaffolds", [])
    if scaffolds:
        parts.append(_h2(f"Differential Scaffolds ({len(scaffolds)})"))
        parts.append(_table(
            ["Target", "Preview Fn", "Execution Fn", "Path"],
            [[s.get("target", ""), _code(s.get("previewFn", "")),
              _code(s.get("executionFn", "")),
              _code(s.get("scaffoldPath", ""))] for s in scaffolds],
        ))

    return "\n".join(parts)


def _render_test_workspace(d: dict) -> str:
    parts: list[str] = [_h1("Test Workspace")]

    scaffolds = d.get("handlerScaffolds", [])
    if scaffolds:
        parts.append(_h2(f"Handler Scaffolds ({len(scaffolds)})"))
        parts.append(_table(
            ["Contract", "Functions", "Status", "Path"],
            [[s.get("contract", ""), ", ".join(s.get("functions", [])[:3]),
              s.get("status", ""), _code(s.get("scaffoldPath", ""))]
             for s in scaffolds],
        ))

    fuzz = d.get("fuzzCampaigns", [])
    if fuzz:
        parts.append(_h2(f"Fuzz Campaigns ({len(fuzz)})"))
        parts.append(_table(
            ["Tool", "Targets", "Status", "Command"],
            [[f.get("tool", ""), ", ".join(f.get("targets", [])[:3]),
              f.get("status", ""),
              _code(" ".join(f.get("command") or [])) if f.get("command") else ""]
             for f in fuzz],
        ))
        # A campaign whose engine is on PATH but whose compiler driver is not is
        # configured and still cannot compile. Saying so beside the table is
        # what stops the phase reading as ready. (#3433)
        for f in fuzz:
            if f.get("missingDependency"):
                parts.append(
                    f"> WARNING: {f.get('tool', '')}: {f['missingDependency']}")

    invs = d.get("triagedInvariants", [])
    if invs:
        parts.append(_h2(f"Triaged Invariants ({len(invs)})"))
        parts.append(_table(
            ["Property", "Source", "Verdict", "Assigned To"],
            [[i.get("property", ""), i.get("source", ""),
              i.get("verdict", ""), i.get("assignedTo", "")] for i in invs],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_test_results(d: dict) -> str:
    parts: list[str] = [_h1("Dynamic Analysis Results")]

    runs = d.get("testRuns", [])
    violations = d.get("violations", [])
    proven = d.get("provenProperties", [])

    parts.append(f"**Test Runs:** {len(runs)} | "
                 f"**Violations:** {len(violations)} | "
                 f"**Proven Properties:** {len(proven)}")

    if violations:
        parts.append(_h2(f"Violations ({len(violations)})"))
        rows = [_as_row(v, "property") for v in violations]
        parts.append(_table(
            ["Property", "Method", "Tool", "Severity", "Counterexample"],
            [[v.get("property", "") or v.get("name", ""), v.get("method", ""),
              v.get("tool", ""), v.get("severity", ""),
              _code(v.get("counterexample", ""))] for v in rows],
        ))

    if proven:
        parts.append(_h2(f"Proven Properties ({len(proven)})"))
        rows = [_as_row(p, "property") for p in proven]
        parts.append(_table(
            ["Property", "Tool", "Scope"],
            [[p.get("property", "") or p.get("name", ""), p.get("tool", ""),
              p.get("scope", "")] for p in rows],
        ))

    if runs:
        parts.append(_h2(f"Test Runs ({len(runs)})"))
        parts.append(_table(
            ["Method", "Tool", "Target", "Result", "Duration"],
            [[r.get("method", ""), r.get("tool", ""),
              r.get("target", ""), r.get("result", ""),
              r.get("duration", "")] for r in (
                  _as_row(x, "method") for x in runs)],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_invariant_kill_rate(d: dict) -> str:
    """Render invariant-kill-rate.json — the DERIVATION layer's score. (#3372)

    An unmeasured run is rendered as unmeasured, never as 0%: "our invariants
    killed nothing" and "we never ran them" are opposite conclusions and the
    same empty artefact would otherwise carry both.
    """
    parts: list[str] = [_h1("Generated-Invariant Mutation Kill-Rate")]
    status = d.get("status", "planned")
    rate = d.get("invariantKillRate")
    if status == "run" and rate is not None:
        parts.append(
            f"**Kill-rate:** {rate:.1%} "
            f"({d.get('mutantsKilled', 0)}/{d.get('mutantsScored', 0)} mutants) | "
            f"**Invariants scored:** {d.get('invariantsScored', 0)}"
            f" of {d.get('invariantsPlanned', 0)} | "
            f"**Driver:** {d.get('driver') or 'none'}"
        )
    else:
        parts.append(
            f"**Status:** {status}. Kill-rate **UNMEASURED**, not zero. "
            f"Plan: {d.get('mutantsPlanned', 0)} mutant(s), "
            f"{d.get('invariantsPlanned', 0)} generated invariant(s) that would run."
        )
        if d.get("skippedReason"):
            parts.append(f"> Skipped: {d['skippedReason']}")
    parts.append(_render_campaign_intensity(d.get("campaignIntensity")))

    methods = _as_list(d.get("perMethod"))
    if methods:
        parts.append(_h2("By derivation method (the gate number)"))
        parts.append(_table(
            ["Method", "Invariants", "Mutants killed", "Kill-rate"],
            [[
                m.get("method", ""), str(m.get("invariants", 0)),
                str(m.get("mutantsKilled", 0)),
                "unmeasured" if m.get("killRate") is None
                else f"{m['killRate']:.1%}",
            ] for m in methods],
        ))
    gate = d.get("gate") or {}
    if gate.get("methodsUnmeasured"):
        parts.append(
            "> Unmeasured method(s): "
            + ", ".join(gate["methodsUnmeasured"])
            + ". " + str(gate.get("rule", ""))
        )

    divergences = [c for c in _as_list(d.get("dischargeCrossCheck"))
                   if c.get("divergence")]
    if divergences:
        parts.append(_h2(f"Discharge cross-check divergences ({len(divergences)})"))
        parts.append(
            "Mutation score is an independent confirmation of the discharge "
            "verdict, so a disagreement is a bug in one of the two passes. "
            "Which one is not decidable from here."
        )
        for c in divergences:
            parts.append(
                f"- **{c.get('invariantId', '')}** ({c.get('verdict', '')}, "
                f"{c.get('mutantsKilled', 0)} kill(s)): {c.get('note', '')}"
            )

    unkilled = _as_list(d.get("unkilled"))
    if unkilled:
        parts.append(_h2(f"Mutants no invariant killed ({len(unkilled)})"))
        parts.append(
            "Each is a coverage gap in the **derivation**, not in the target's "
            "tests: a lead to add a family or a manual invariant."
        )
        parts.append(_table(
            ["Mutant", "File:line", "Operator", "Snippet"],
            [[
                m.get("mutantId", ""),
                f"{m.get('file', '')}:{m.get('line', 0)}",
                m.get("operator", ""), (m.get("snippet") or "")[:70],
            ] for m in unkilled[:40]],
        ))

    excluded = _as_list(d.get("excludedInvariants"))
    if excluded:
        parts.append(_h2(f"Invariants excluded from scoring ({len(excluded)})"))
        for e in excluded:
            parts.append(
                f"- `{e.get('function', '')}` ({e.get('id', '')}): "
                f"{e.get('reason', '')}"
            )
    if d.get("notes"):
        parts.append(_h2("Notes"))
        parts.append(str(d["notes"]))
    return "\n".join(parts)


def _render_campaign_intensity(intensity: dict | None) -> str:
    """The settings the campaign ran at, next to the score. (#3880)

    A mutation score without them is not comparable with the next run's: the
    same tree and the same plan scored 62.5% at the project's configured fuzz
    intensity and 37.5% with `FOUNDRY_FUZZ_RUNS=1` in the environment, and the
    rendered report was identical apart from the numbers.
    """
    if not isinstance(intensity, dict):
        return ""
    if not intensity.get("source"):
        reason = intensity.get("reason") or "no reason recorded"
        return (
            f"**Intensity:** could not be read ({reason}), so this score is "
            f"not comparable with another run's."
        )
    line = (
        f"**Intensity:** profile `{intensity.get('profile') or 'default'}` | "
        f"fuzz runs {intensity.get('fuzzRuns')} | "
        f"invariant runs {intensity.get('invariantRuns')} | "
        f"invariant depth {intensity.get('invariantDepth')}"
    )
    overrides = intensity.get("envOverrides") or []
    if overrides:
        line += (
            f"\n\n**These settings came from the ENVIRONMENT, not the project:** "
            f"{', '.join(str(o) for o in overrides)}. The score is therefore not "
            f"the one the project's own configuration produces. Every surviving "
            f"mutant is a lower bound, because it may be killed at the "
            f"configured intensity, and every kill was earned against a weaker "
            f"suite than the project ships."
        )
    return line


def _render_mutation_results(d: dict) -> str:
    parts: list[str] = [_h1("Mutation Testing")]

    status = d.get("status", "planned")
    engine = d.get("engine") or "none"
    score = d.get("mutationScore")
    score_str = f"{score:.1%}" if isinstance(score, (int, float)) else "not measured"
    parts.append(
        f"**Status:** {status} | **Engine:** {engine} | "
        f"**Files:** {d.get('filesAnalyzed', 0)} | "
        f"**Mutants:** {d.get('totalMutants', 0)} | "
        f"**Killed:** {d.get('killed', 0)} | **Survived:** {d.get('survived', 0)} | "
        f"**Score:** {score_str}"
    )
    parts.append(_render_campaign_intensity(d.get("campaignIntensity")))

    survivors = d.get("survivors", [])
    if survivors:
        parts.append(_h2(f"Surviving Mutants ({len(survivors)}): test-adequacy gaps"))
        parts.append(_table(
            ["ID", "File", "Line", "Operator", "Snippet"],
            [[s.get("id", ""), s.get("file", ""), str(s.get("line", "")),
              s.get("operator", ""), _code(s.get("snippet", ""))]
             for s in survivors],
        ))

    by_file = d.get("byFile", [])
    if by_file:
        parts.append(_h2("Mutants by File"))
        parts.append(_table(
            ["File", "Mutants", "Survived"],
            [[b.get("file", ""), str(b.get("mutants", 0)), str(b.get("survived", 0))]
             for b in by_file],
        ))

    truncated = d.get("truncatedFiles", [])
    if truncated:
        parts.append(_h2("Truncated Files (per-file cap reached)"))
        parts.append(_table(
            ["File", "Generated", "Dropped"],
            [[t.get("file", ""), str(t.get("generated", 0)), str(t.get("dropped", 0))]
             for t in truncated],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_gas_dos(d: dict) -> str:
    parts: list[str] = [_h1("Dynamic Gas & DoS Testing")]
    hotspots = d.get("hotspots", [])
    scaling = d.get("scalingResults", [])
    parts.append(
        f"**Status:** {d.get('status', 'planned')} | "
        f"**Files:** {d.get('filesAnalyzed', 0)} | "
        f"**Hotspots:** {len(hotspots)} | "
        f"**Block gas limit:** {d.get('blockGasLimit', 0)}"
    )

    if hotspots:
        parts.append(_h2(f"Gas / DoS Hotspots ({len(hotspots)})"))
        parts.append(_table(
            ["ID", "Sev", "Kind", "Growth", "File:Line", "Function"],
            [[h.get("id", ""), h.get("severity", ""), h.get("kind", ""),
              h.get("growthClass", ""),
              f"{h.get('file', '')}:{h.get('line', '')}", h.get("function", "")]
             for h in hotspots],
        ))

    # `crossesLimitAt` of 0 is a real input size (already over the gate at the
    # smallest measured point — the worst DoS result), so the truthiness filter
    # dropped exactly the row that most needed reporting. (#2308)
    crossed = [s for s in scaling if s.get("crossesLimit") or s.get("crossesLimitAt")]
    if crossed:
        parts.append(_h2(f"Measured DoS thresholds ({len(crossed)})"))
        parts.append(_table(
            ["Hotspot", "Function", "Crosses gate at input size"],
            [[s.get("hotspotId", ""), s.get("function", ""),
              str(s.get("crossesLimitAt", ""))] for s in crossed],
        ))

    reg = d.get("gasRegression") or {}
    if reg.get("status") and reg.get("status") != "none":
        entries = reg.get("entries", [])
        parts.append(_h2(
            f"Gas Regression ({reg.get('status')}, {reg.get('regressions', 0)} "
            f"regression(s) over {reg.get('tolerancePct', 0)}%)"
        ))
        if entries:
            parts.append(_table(
                ["Function", "Baseline", "Current", "Δ", "Δ%", "Regressed"],
                [[e.get("function", ""), str(e.get("baselineGas", 0)),
                  str(e.get("currentGas", 0)), str(e.get("deltaGas", 0)),
                  str(e.get("deltaPct", 0)),
                  "yes" if e.get("regressed") else ""] for e in entries],
            ))

    if d.get("harnessScaffoldPath"):
        parts.append(f"**Gas-scaling harness:** `{d['harnessScaffoldPath']}`")

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_incentive_sim(d: dict) -> str:
    strategies = d.get("strategies", [])
    parts: list[str] = [_h1("Incentive / Agent-Strategy Simulation (5D)")]
    parts.append(
        f"**Status:** {d.get('status', 'planned')} | "
        f"**Protocol:** {d.get('protocolType', 'unknown')} | "
        f"**Templates evaluated:** {d.get('templatesEvaluated', 0)} | "
        f"**Strategies surfaced:** {len(strategies)}"
    )
    if strategies:
        parts.append(_h2(f"Candidate class-22 strategies ({len(strategies)})"))
        parts.append(_table(
            ["Bug class", "Strategy", "Actor", "N", "Honest", "Adversarial",
             "Gain", "Fork"],
            [[s.get("bugClass", ""), s.get("title", ""), s.get("actor", ""),
              str(s.get("actors", "")),
              str(s.get("honestPayoff", "")), str(s.get("adversarialPayoff", "")),
              str(s.get("profitDelta", "")),
              s.get("forkValidation", "") or "none"] for s in strategies],
        ))
        modelled = [s for s in strategies if s.get("fidelityModel")]
        if modelled:
            parts.append(_h2("Deeper-fidelity models"))
            for s in modelled:
                fm = s.get("fidelityModel", {})
                parts.append(_h3(
                    f"{s.get('bugClass', '')}: {s.get('title', '')}"))
                parts.append(_table(
                    ["Field", "Value"],
                    [[k, str(v)] for k, v in fm.items()],
                ))
        harnessed = [s for s in strategies if s.get("harnessPath")]
        if harnessed:
            parts.append(_h2("Posture-C sim-harnesses"))
            parts.append(_table(
                ["Bug class", "Strategy", "Harness", "Fork validation"],
                [[s.get("bugClass", ""), s.get("id", ""),
                  _code(s.get("harnessPath", "")),
                  (s.get("forkValidation", "") or "unknown")
                  + (" (degraded)" if s.get("degraded") else "")]
                 for s in harnessed],
            ))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_fork_testing(d: dict) -> str:
    parts: list[str] = [_h1("Fork Testing")]
    scenarios = d.get("scenarios", [])
    bound = d.get("boundAddresses", [])
    parts.append(
        f"**Status:** {d.get('status', 'planned')} | "
        f"**Chains:** {', '.join(d.get('chains', [])) or 'none'} | "
        f"**Scenarios:** {len(scenarios)} | **Bound addresses:** {len(bound)} | "
        f"**RPC required:** {d.get('rpcRequired', True)}"
    )
    if scenarios:
        parts.append(_h2(f"Fork scenarios ({len(scenarios)})"))
        parts.append(_table(
            ["ID", "Kind", "Target", "Description"],
            [[s.get("id", ""), s.get("kind", ""), s.get("target", ""),
              s.get("description", "")] for s in scenarios],
        ))
    if bound:
        parts.append(_h2(f"Bound addresses ({len(bound)})"))
        parts.append(_table(
            ["Name", "Role", "Chain", "Address"],
            [[b.get("name", ""), b.get("role", ""), b.get("chain", ""),
              _code(b.get("address", ""))] for b in bound],
        ))
    if d.get("harnessScaffoldPath"):
        parts.append(f"**Fork harness:** `{d['harnessScaffoldPath']}`")
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_two_instance_harness(d: dict) -> str:
    """Render two-instance-harness.json. (#3370)

    Its p5 siblings `fork-testing` and `gas-dos` were rendered from the start;
    this one was not, so the only cross-chain harness in the pipeline never
    appeared in a report and a reader had to open the raw JSON to learn whether
    it was scaffolded, wired, or not applicable. `status` and `wiringTodos` lead,
    because "scaffolded" is not "run" and the whole point of the manifest is
    keeping those apart.
    """
    parts: list[str] = [_h1("Two-Instance Cross-Chain Harness")]
    status = d.get("status", "")
    todos = d.get("wiringTodos", []) or []
    asserted = d.get("assertedInvariants", []) or []
    # Scaffolded and asserted are printed side by side because they differ, and
    # a reader who sees only the first number reads a scaffold as coverage.
    # (#3712)
    scaffolded = d.get("scaffoldedInvariants", []) or []
    parts.append(
        f"**Status:** {status or 'unknown'} | "
        f"**Instances:** {d.get('srcInstance', '')} / {d.get('dstInstance', '')} | "
        f"**Scaffolded invariants:** {len(scaffolded)} | "
        f"**Asserted invariants:** {len(asserted)} | "
        f"**Wiring gaps:** {len(todos)}"
    )
    if d.get("skippedReason"):
        parts.append(f"**Not scaffolded:** {d['skippedReason']}")
    if d.get("scaffoldPath"):
        parts.append(f"**Scaffold:** {_code(d['scaffoldPath'])}")
    adversary = d.get("relayerAdversary", []) or []
    if adversary:
        parts.append(f"**Relayer adversary:** {', '.join(str(a) for a in adversary)}")
    if asserted:
        parts.append(_h2(f"Asserted cross-instance invariants ({len(asserted)})"))
        parts.extend(f"- {_code(str(i))}" for i in asserted)
    if scaffolded and not asserted:
        parts.append(
            _h2(f"Scaffolded, not asserted ({len(scaffolded)})"))
        parts.append(
            "These ids were carried into the scaffold's header. No emitted body "
            "can break on them, so they are not phase-5 coverage."
        )
        parts.extend(f"- {_code(str(i))}" for i in scaffolded)
    if todos:
        parts.append(_h2(f"Wiring gaps ({len(todos)})"))
        parts.append(
            "Scaffolded is not verified: each gap below is a part of the harness "
            "that could not be derived and is not asserting anything yet."
        )
        parts.extend(f"- {t}" for t in todos)
    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 6
# ---------------------------------------------------------------------------

def _render_exploit_prep(d: dict) -> str:
    parts: list[str] = [_h1("Exploit Prep")]

    pre = d.get("privilegePreScreen", {})
    if pre:
        parts.append(_h2("Privilege Pre-Screen"))
        parts.append(f"- **Trusted Actor Candidates:** {pre.get('trustedActorCandidates', 0)}")
        parts.append(f"- **Untrusted Actor Candidates:** {pre.get('untrustedActorCandidates', 0)}")
        parts.append(f"- **Unknown Actor Candidates:** {pre.get('unknownActorCandidates', 0)}")

    cands = d.get("candidates", [])
    if cands:
        parts.append(_h2(f"Candidates ({len(cands)})"))
        for c in cands:
            flag = c.get("privilegeFlag", "unknown")
            parts.append(f"\n### {c.get('id', '')}: {c.get('title', '')} [{flag}]")
            parts.append(f"- **Source:** Phase {c.get('sourcePhase', '')} / {c.get('sourceId', '')}")
            parts.append(f"- **Classification:** {c.get('suggestedClassification', '')}")
            parts.append(f"- **Required Actor:** {c.get('requiredActor', '')} ({c.get('actorTrustLevel', '')})")
            if c.get("pocScaffoldPath"):
                parts.append(f"- **PoC Scaffold:** {_code(c['pocScaffoldPath'])}")

    return "\n".join(parts)


def _render_exploit_validation(d: dict) -> str:
    parts: list[str] = [_h1("Exploit Validation")]

    validated = d.get("validatedCandidates", [])
    if validated:
        parts.append(_h2(f"Validated Candidates ({len(validated)})"))
        parts.append(_table(
            ["ID", "Title", "Verdict", "Confidence Signals", "Classification OK"],
            [[v.get("candidateId", ""), v.get("title", ""),
              v.get("verdict", ""), str(v.get("confidenceSignals", "")),
              "Yes" if v.get("classificationValidated") else "No"]
             for v in validated],
        ))

    # PoC EXECUTION first, because it is the only row here that is evidence of
    # a PoC. `compiled` is not: the scaffold is generated to compile before
    # anything is implemented, so 142 sentinel stubs all reported
    # `compiled: true`. (#3531, #3532)
    poc_runs = d.get("pocRuns", [])
    if poc_runs:
        passing = sum(1 for r in poc_runs if r.get("status") == "passing")
        pending = sum(1 for r in poc_runs if r.get("status") == "not-implemented")
        parts.append(_h2(f"PoC Execution ({len(poc_runs)})"))
        parts.append(
            f"**Passing:** {passing} | **Still a scaffold:** {pending} | "
            f"**Failing or undecided:** {len(poc_runs) - passing - pending}"
        )
        parts.append(_table(
            ["ID", "Status", "Tests Executed", "Notes"],
            [[r.get("candidateId", ""), r.get("status", ""),
              str(r.get("testsExecuted", "")), r.get("notes", "")]
             for r in poc_runs],
        ))

    compilations = d.get("compilationResults", [])
    if compilations:
        parts.append(_h2(f"Compilation Results ({len(compilations)})"))
        parts.append(
            "Compilation is NOT PoC evidence: the scaffold is generated to "
            "compile before an exploit is written, so a sentinel stub compiles "
            "clean. Read PoC Execution above for whether anything reproduces."
        )
        parts.append(_table(
            ["ID", "Compiled", "Errors"],
            [[c.get("candidateId", ""),
              "Yes" if c.get("compiled") else "No",
              c.get("errors", "")] for c in compilations],
        ))

    incentives = d.get("incentiveScreens", [])
    if incentives:
        parts.append(_h2(f"Incentive Screens ({len(incentives)})"))
        parts.append(_table(
            ["ID", "Profitable", "Capital Required", "Repeatable", "Scales w/ TVL"],
            [[i.get("candidateId", ""), i.get("profitable", ""),
              i.get("capitalRequired", ""), i.get("repeatable", ""),
              i.get("scalesWithTvl", "")] for i in incentives],
        ))

    return "\n".join(parts)


def _render_validated_findings(d: dict) -> str:
    parts: list[str] = [_h1("Validated Findings")]

    # Null findings/discarded are legal unfilled placeholders, not a crash (#2466)
    findings = _as_list(d.get("findings"))
    discarded = _as_list(d.get("discarded"))

    parts.append(f"**Proven:** {len(findings)} | **Discarded:** {len(discarded)}")

    if findings:
        parts.append(_h2(f"Proven Findings ({len(findings)})"))
        for f in findings:
            parts.append(f"\n### [{f.get('classification', '')}] {f.get('title', '')} (`{f.get('id', '')}`)")
            parts.append(f"- **Status:** {f.get('status', '')}")
            parts.append(f"- **Root Cause:** {f.get('rootCause', '')}")
            parts.append(f"- **Impact:** {f.get('impact', '')}")
            preconds = f.get("preconditions", [])
            if preconds:
                parts.append(f"- **Preconditions:** {', '.join(preconds)}")
            seq = f.get("callSequence", [])
            if seq:
                parts.append(f"- **Call Sequence:** {', then '.join(seq)}")
            inv = f.get("invariantViolated", "")
            if inv:
                parts.append(f"- **Invariant Violated:** {inv}")
            poc = f.get("poc", {})
            if poc.get("file"):
                parts.append(f"- **PoC:** {_code(poc['file'])} (`{poc.get('command', '')}`)")
            econ = f.get("economics", {})
            if econ.get("profitable"):
                parts.append(f"- **Profitable:** Yes | Capital: {econ.get('capitalRequired', '')}")

    if discarded:
        parts.append(_h2(f"Discarded ({len(discarded)})"))
        parts.append(_table(
            ["ID", "Title", "Reason"],
            [[dc.get("id", ""), dc.get("title", ""),
              dc.get("reason", "")] for dc in discarded],
        ))

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 7
# ---------------------------------------------------------------------------

def _render_severity_prep(d: dict) -> str:
    parts: list[str] = [_h1("Severity Prep")]

    findings = _as_list(d.get("findings"))  # null findings is legal (#2466)
    parts.append(f"**Findings:** {len(findings)}")

    if findings:
        parts.append(_table(
            ["ID", "Title", "Impact Category", "Typical Severity", "Access", "Scope"],
            [[f.get("findingId", ""), f.get("title", ""),
              f.get("impactCategory", ""), f.get("typicalSeverity", ""),
              f.get("accessLevel", ""), f.get("scope", "")] for f in findings],
        ))

    return "\n".join(parts)


def _render_severity_calibration(d: dict) -> str:
    parts: list[str] = [_h1("Severity Calibration")]

    findings = d.get("findings", [])
    if findings:
        parts.append(_table(
            ["ID", "Title", "Suggested Severity", "Chained", "Conditions", "Design Issue"],
            [[f.get("findingId", ""), f.get("title", ""),
              f.get("severitySuggestion", ""),
              "Yes" if f.get("chainDetection", {}).get("isChained") else "",
              "Yes" if f.get("conditionAnnotation", {}).get("hasConditions") else "",
              "Yes" if f.get("designVsImpl", {}).get("isDesignIssue") else ""]
             for f in findings],
        ))
        for f in findings:
            warnings = f.get("calibrationWarnings", [])
            if warnings:
                parts.append(f"\n**{f.get('findingId', '')}** warnings:")
                parts.append(_list_items(warnings))

    return "\n".join(parts)


#: The one ``TriagedFinding.recordKind`` that may be counted (#3348). A second
#: copy of the p8 ``_REPORTABLE_RECORD_KIND``: `render` is imported BY `runner`,
#: which `automated_report_prep` imports, so sharing the constant from there
#: would be circular. Keep the two in step — grep both on any change. (#3802)
_COUNTABLE_RECORD_KIND = "finding"


def _render_triaged_findings(d: dict) -> str:
    parts: list[str] = [_h1("Triaged Findings")]

    findings = _as_list(d.get("findings"))  # null findings is legal (#2466)

    # Summary by severity — CANONICAL findings only. This used to tally every
    # record in the artefact, which is not the countable set: `TriagedFinding`
    # documents "only `finding` may be counted, graded or reported" (#3348),
    # `TriagedFindings.realFindings` enforces it, and p7 MARKS a collapsed
    # cluster member with `duplicateOf` rather than deleting it (#3534) — so the
    # naive tally counts one bug once per instance. On a 66-record run the
    # header read "critical: 6" against 2 real Criticals (the other 4 were
    # cluster members of those same 2), plus a bare "**:** 2" bucket for closed
    # records whose severity is deliberately blank and "undetermined: 13" for p5
    # property outcomes. The p8 severity table and HTML pills were fixed for
    # this in #3801, but `triaged-findings.md` is the artefact a human reads
    # BEFORE p8 exists, so a p7 hand-off shipped the ~3x count. The other
    # records stay in the body — link, never delete: a duplicate carries its own
    # evidence and lane attribution, and on a public contest it is what gets
    # compared against another researcher's submission — and are reported on
    # their own labelled line instead of inside a tier. (#3802)
    canonical: list[dict] = []
    duplicates = 0
    closed: dict[str, int] = {}
    for f in findings:
        kind = str(f.get("recordKind") or _COUNTABLE_RECORD_KIND).strip()
        if str(f.get("duplicateOf") or "").strip() or kind == "duplicate":
            duplicates += 1
        elif kind and kind != _COUNTABLE_RECORD_KIND:
            closed[kind] = closed.get(kind, 0) + 1
        else:
            canonical.append(f)

    sev_counts: dict[str, int] = {}
    for f in canonical:
        s = f.get("severity", "unknown")
        sev_counts[s] = sev_counts.get(s, 0) + 1
    if sev_counts:
        parts.append(" | ".join(f"**{s}:** {c}" for s, c in
                                sorted(sev_counts.items(),
                                       key=lambda x: _sev_order(x[0]))))
    if findings:
        # The record inventory, stated separately so the tier counts above are
        # never read as covering it. Every record here is listed in the body.
        inventory = [f"{len(canonical)} canonical (counted above)"]
        if duplicates:
            inventory.append(f"{duplicates} duplicate instances")
        for kind, n in sorted(closed.items()):
            inventory.append(f"{n} {kind}")
        parts.append(f"**Records:** {' | '.join(inventory)} "
                     f"(all {len(findings)} listed below)")

    for f in findings:
        sev = f.get("severity", "?")
        # Tag the non-countable records at the heading, so a reader scanning the
        # body can tell which sections the tier counts refer to. (#3802)
        suffix = ""
        dup_of = str(f.get("duplicateOf") or "").strip()
        kind = str(f.get("recordKind") or _COUNTABLE_RECORD_KIND).strip()
        if dup_of:
            suffix = f" (duplicate of `{dup_of}`, not counted)"
        elif kind and kind != _COUNTABLE_RECORD_KIND:
            suffix = f" ({kind}, not counted)"
        parts.append(
            f"\n## [{sev}] {f.get('title', 'Untitled')} "
            f"(`{f.get('id', '')}`){suffix}")
        parts.append(f"- **Confidence:** {f.get('confidence', '')}")
        parts.append(f"- **Impact Category:** {f.get('impactCategory', '')}")
        parts.append(f"- **Access:** {f.get('access', '')}")
        if f.get("privilegedRole"):
            parts.append(f"- **Privileged Role:** {f['privilegedRole']}")
        if f.get("conditions"):
            parts.append(f"- **Conditions:** {f['conditions']}")
        parts.append(f"- **Scope:** {f.get('scope', '')}")
        parts.append(f"- **Duration:** {f.get('duration', '')}")
        if f.get("recoveryPath"):
            parts.append(f"- **Recovery Path:** {f['recoveryPath']}")
        parts.append(f"- **Root Cause:** {f.get('rootCause', '')}")
        parts.append(f"- **Impact:** {f.get('impact', '')}")
        poc = f.get("poc", {})
        if poc.get("file"):
            parts.append(f"- **PoC:** {_code(poc['file'])}")
        chained = f.get("chainedWith", [])
        if chained:
            parts.append(f"- **Chained With:** {', '.join(chained)}")

    return "\n".join(parts)


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "gas": 5}


def _sev_order(s: str) -> int:
    return _SEV_ORDER.get(s.lower(), 99)


# ---------------------------------------------------------------------------
# Phase 8
# ---------------------------------------------------------------------------

def _render_report_prep(d: dict) -> str:
    parts: list[str] = [_h1("Report Prep")]

    meta = d.get("meta", {})
    if meta:
        # Was 4 of ReportMeta's 8 fields. (#2200)
        parts.append(f"**Auditor:** {meta.get('auditor', '')}")
        parts.append(f"**Platform:** {meta.get('platform', '')}")
        parts.append(f"**Commit:** {_code(meta.get('commitHash', ''))}")
        parts.append(f"**Date:** {meta.get('date', '')}")
        if meta.get("scope"):
            parts.append(f"**Scope:** {meta['scope']}")
        if meta.get("methodology"):
            parts.append(f"**Methodology:** {meta['methodology']}")
        tools = meta.get("toolsUsed") or []
        if tools:
            parts.append(f"**Tools:** {', '.join(str(t) for t in tools)}")
    if d.get("platformTemplate"):
        parts.append(f"**Platform template:** {_code(d['platformTemplate'])}")

    cov = (meta or {}).get("coverageLimitations") or []
    if cov:
        parts.append(_h2("Coverage & Limitations"))
        parts.append(_list_items([str(c) for c in cov if c]))

    ids = d.get("findingIds", [])
    if ids:
        parts.append(_h2(f"Finding IDs ({len(ids)})"))
        parts.append(_table(
            ["Finding ID", "Assigned ID", "Severity", "Title"],
            [[f.get("findingId", ""), f.get("assignedId", ""),
              f.get("severity", ""), f.get("title", "")] for f in ids],
        ))

    prefilled = d.get("preFilled", [])
    if prefilled:
        parts.append(_h2(f"Pre-Filled Findings ({len(prefilled)})"))
        for pf in prefilled:
            parts.append(f"\n### [{pf.get('severity', '')}] {pf.get('title', '')} ({pf.get('assignedId', '')})")
            parts.append(f"- **Affected Code:** {_code(pf.get('affectedCode', ''))}")
            parts.append(f"- **Root Cause:** {pf.get('rootCause', '')}")
            parts.append(f"- **Impact:** {pf.get('impact', '')}")
            parts.append(f"- **Recommendation:** {pf.get('recommendation', '')}")
            merged = [str(m) for m in (pf.get("mergedFrom") or []) if m]
            if merged:
                parts.append(f"- **Corroborated by:** {', '.join(merged)}")

    # 8A.5's whole output lives in `submissionPreSort` — the
    # `low-confidence-review` / `low-value-pattern` / `possible-duplicate:`
    # flags. It was rendered nowhere, and `build_submission_order` strips the
    # flags (`entry.split("[")[0]`) on the way into report.json, so the flags
    # existed only inside report-prep.json and reached no reader. (#2200)
    presort = d.get("submissionPreSort") or []
    if presort:
        parts.append(_h2(f"Submission Pre-Sort ({len(presort)})"))
        rows = []
        for i, entry in enumerate(presort, 1):
            text = str(entry)
            fid, _, flag_part = text.partition("[")
            flags = flag_part.rstrip("]").strip() if flag_part else ""
            rows.append([str(i), fid.strip(), flags])
        parts.append(_table(["#", "Finding", "Flags"], rows))

    return "\n".join(parts)


def _render_report_validation(d: dict) -> str:
    parts: list[str] = [_h1("Report Validation")]

    hardening = d.get("hardeningFlags", [])
    if hardening:
        parts.append(_h2(f"Hardening Flags ({len(hardening)})"))
        parts.append(_table(
            ["ID", "Flag", "Category", "Suggestion"],
            [[h.get("assignedId", ""), h.get("flag", ""),
              h.get("category", ""), h.get("suggestion", "")] for h in hardening],
        ))

    completeness = d.get("completenessChecks", [])
    if completeness:
        incomplete = [c for c in completeness if not c.get("complete")]
        if incomplete:
            parts.append(_h2(f"Incomplete Findings ({len(incomplete)})"))
            parts.append(_table(
                ["ID", "Missing Fields"],
                [[c.get("assignedId", ""), ", ".join(c.get("missingFields", []))]
                 for c in incomplete],
            ))

    packaging = d.get("packagingWarnings", [])
    if packaging:
        parts.append(_h2(f"Packaging Warnings ({len(packaging)})"))
        parts.append(_table(
            ["ID", "Mistake", "Details"],
            [[p.get("assignedId", ""), p.get("mistake", ""),
              p.get("details", "")] for p in packaging],
        ))

    # 8B.4's output was not rendered at all, so a reader of report-validation.md
    # could not see which findings fail their platform's requirements. (#2200)
    compliance = d.get("platformCompliance") or []
    non_compliant = [c for c in compliance if not c.get("compliant")]
    if compliance:
        parts.append(
            _h2(f"Platform Compliance ({len(compliance) - len(non_compliant)}"
                f"/{len(compliance)} compliant)")
        )
        if non_compliant:
            parts.append(_table(
                ["ID", "Issues"],
                [[c.get("assignedId", ""), "; ".join(c.get("issues", []) or [])]
                 for c in non_compliant],
            ))
        else:
            parts.append("All findings meet the platform's requirements.")

    disputes = d.get("disputePrep", [])
    if disputes:
        parts.append(_h2(f"Dispute Prep ({len(disputes)})"))
        for dp in disputes:
            parts.append(f"\n**{dp.get('assignedId', '')}**")
            args = dp.get("likelyCounterarguments", [])
            if args:
                parts.append("- Likely counterarguments:")
                parts.append(_list_items([f"  {a}" for a in args]))
            # Rendered alongside the counterarguments they answer — previously
            # computed and dropped. (#2200)
            rebuttals = dp.get("rebuttalTemplates", [])
            if rebuttals:
                parts.append("- Rebuttal templates:")
                parts.append(_list_items([f"  {r}" for r in rebuttals]))

    return "\n".join(parts)


def _render_gas_optimizations(d: dict) -> str:
    """The gas submission, standalone. (#3674)

    Its own document because on Code4rena and CodeHawks the gas pot is awarded
    separately, judged separately, and wants a table of instances with
    estimated savings rather than an impact / PoC / remediation write-up.
    """
    meta = d.get("meta") or {}
    parts: list[str] = [_h1("Gas Optimizations")]
    target = str(meta.get("protocol") or meta.get("client") or "")
    if target:
        parts.append(f"**Target:** {target}")
    parts.append(
        "A separate submission from the security report: separately judged, "
        "and awarded from its own pot.")
    parts += _gas_section(d)
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_disclosure(d: dict) -> str:
    parts: list[str] = [_h1("Disclosure & Embargo Plan")]
    gate = "OPEN ✓" if d.get("readyForPublic") else "CLOSED ✗"
    parts.append(
        f"**Policy:** {d.get('policy', '')} | "
        f"**Report date:** {d.get('reportDate') or 'none'} | "
        f"**Max embargo:** {d.get('maxEmbargoDays', 0)}d | "
        f"**Public release:** {gate}"
    )
    if d.get("gateRationale"):
        parts.append(f"_{d['gateRationale']}_")
    mode = d.get("disclosureMode")
    plat = d.get("platform")
    if mode or plat:
        label = f"**Disclosure mode:** {mode or 'none'}"
        if plat:
            label += f" | **Platform:** {plat}"
        parts.append(label)
    if d.get("parties"):
        parts.append(f"**Parties:** {', '.join(d['parties'])}")
    if d.get("escalation"):
        parts.append(f"**Escalation:** {' to '.join(d['escalation'])}")
    sh = d.get("safeHarbor") or {}
    if sh.get("exists") or sh.get("reference"):
        scope = "scope matches" if sh.get("scopeMatchesEngagement") else "scope unconfirmed"
        parts.append(
            f"**Safe harbor:** {sh.get('reference') or 'reference not recorded'} "
            f"({scope})"
        )

    timeline = d.get("timeline", [])
    if timeline:
        parts.append(_h2("Coordinated-disclosure timeline"))
        parts.append(_table(
            ["Day", "Date", "Milestone", "Party", "Note"],
            [[str(t.get("day", "")), t.get("date", ""), t.get("milestone", ""),
              t.get("party", ""), t.get("note", "")] for t in timeline],
        ))

    embargoes = d.get("embargoes", [])
    if embargoes:
        parts.append(_h2(f"Per-finding embargo ({len(embargoes)})"))
        parts.append(_table(
            ["Finding", "Severity", "Track", "Embargo (days)", "Public on", "Safe harbor"],
            [[e.get("findingId", ""), e.get("severity", ""), e.get("track", ""),
              str(e.get("embargoDays", "")), e.get("publicOn", ""),
              e.get("safeHarbor", "")]
             for e in embargoes],
        ))

    # Rendered so the reader can see the plan's count is a filtered count, not
    # the p7 record total. Reading p7 unfiltered claimed 40 findings against a
    # true 29, and a fix that leaves no trace is the next version of that.
    # (#3672)
    suppressed = d.get("suppressedRecords") or []
    if suppressed:
        parts.append(_h2(f"Not disclosable ({len(suppressed)})"))
        parts.append(_table(
            ["Record", "Title", "Closed by", "Label"],
            [[s.get("findingId", ""), s.get("title", ""),
              s.get("reason", ""), s.get("label", "")]
             for s in suppressed],
        ))

    parts.append(_notes(d))
    return "\n".join(parts)


def _token_compat_sections(
    tc: dict,
) -> list[tuple[str, list[str], list[list[str]]]]:
    """Flatten a report's ``tokenCompatibility`` payload (p1's weird-ERC20 /
    token-compatibility analysis, #1297) into ``(title, headers, rows)``
    subsections shared by the markdown + HTML report renderers. Only sub-analyses
    with rows are emitted, so an empty or partial payload yields fewer/no sections.
    """
    sections: list[tuple[str, list[str], list[list[str]]]] = []

    matrix = tc.get("tokenCompatibilityMatrix") or []
    if matrix:
        rows: list[list[str]] = []
        for e in matrix:
            row = [e.get("function", ""), e.get("file", "")]
            for key in ("feeOnTransfer", "rebasing", "erc777Callback",
                        "zeroDecimals", "noReturnTransfer", "pausable", "blocklist"):
                chk = e.get(key) or {}
                pat = chk.get("pattern", "")
                row.append(("Y" if chk.get("safe") else "N") + (f" ({pat})" if pat else ""))
            rows.append(row)
        sections.append((
            "Weird-ERC20 Compatibility Matrix",
            ["Function", "File", "Fee-on-Transfer", "Rebasing", "ERC-777",
             "Zero Decimals", "No-Return", "Pausable", "Blocklist"],
            rows,
        ))

    approvals = tc.get("approvalExposure") or []
    if approvals:
        sections.append((
            "Approval Exposure",
            ["File", "Line", "Token", "Spender", "Amount", "Upgradeable",
             "Revocation", "Risk", "Note"],
            [[a.get("file", ""), str(a.get("line", "")), a.get("token", ""),
              a.get("spender", ""), a.get("amount", ""),
              "Yes" if a.get("spenderUpgradeable") else "No",
              "Yes" if a.get("revocationExists") else "No",
              a.get("risk", ""), a.get("note", "")] for a in approvals],
        ))

    permit2 = tc.get("permit2Usage") or []
    if permit2:
        sections.append((
            "Permit2 Usage",
            ["File", "Line", "Kind", "Token", "Spender", "Amount", "Expiration",
             "Risk", "Note"],
            [[p.get("file", ""), str(p.get("line", "")), p.get("kind", ""),
              p.get("token", ""), p.get("spender", ""), p.get("amount", ""),
              p.get("expiration", ""), p.get("risk", ""), p.get("note", "")]
             for p in permit2],
        ))

    sig = tc.get("signatureSemantics") or {}
    sig_rows: list[list[str]] = []
    if isinstance(sig, dict):
        for category, entries in sig.items():
            for e in (entries or []):
                if isinstance(e, dict):
                    sig_rows.append([
                        category, e.get("file", ""), str(e.get("line", "")),
                        e.get("pattern", ""), e.get("risk", ""), e.get("note", ""),
                    ])
    if sig_rows:
        sections.append((
            "Signature-Scheme Risks",
            ["Category", "File", "Line", "Pattern", "Risk", "Note"],
            sig_rows,
        ))

    returns = tc.get("returnValueAssumptions") or []
    if returns:
        sections.append((
            "Unchecked Return-Value Sites",
            ["File", "Line", "External Call", "Handling", "Risk", "Note"],
            [[r.get("file", ""), str(r.get("line", "")), r.get("externalCall", ""),
              r.get("returnHandling", ""), r.get("risk", ""), r.get("note", "")]
             for r in returns],
        ))

    return sections


def _coverage_limitation_lines(d: dict) -> list[str]:
    """Auto "Coverage & Limitations" content for the report (#1290).

    Combines the prose limitation notes on ``meta.coverageLimitations`` (#1279)
    with lines derived from the report's degradation ``provenance`` block, so a
    degraded/partial run reads as "unknown", not "clean". Deduplicated, stable.
    """
    lines: list[str] = []
    meta = d.get("meta", {}) or {}
    for note in meta.get("coverageLimitations", []) or []:
        if isinstance(note, str) and note.strip():
            lines.append(note.strip())

    prov = d.get("provenance", {}) or {}
    if prov.get("degraded"):
        skipped = [str(s) for s in (prov.get("toolsSkipped") or []) if s]
        failed = [
            str((t or {}).get("name", ""))
            for t in (prov.get("toolsRun") or [])
            if isinstance(t, dict) and not t.get("ok")
        ]
        failed = [f for f in failed if f]
        reasons: list[str] = []
        if skipped:
            reasons.append(f"tools skipped or absent: {', '.join(skipped)}")
        if failed:
            reasons.append(f"tools failed: {', '.join(failed)}")
        detail = "; ".join(reasons) if reasons else "coverage was degraded"
        completeness = prov.get("completeness")
        pct = ""
        if isinstance(completeness, (int, float)):
            pct = f" (completeness {round(float(completeness) * 100)}%)"
        lines.append(
            f"This run was degraded{pct}: {detail}. Empty results in the "
            f"affected areas are unverified, not a clean pass."
        )

    # Deduplicate while preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out


def _severity_table(findings: list) -> list[str]:
    """Calibrated severity table — counts by tier. (#2203)

    ``docs/reporting.md``, ``docs/phases/p8-reporting.md`` and the
    ``report-writer`` brief all promise "a calibrated severity table (counts by
    tier)"; the Markdown path emitted none (only the HTML pills conveyed it) and
    the only tier counts anywhere were inside the exec-summary sentence.

    Counts CANONICAL findings only. A record carrying a non-empty ``duplicateOf``
    is a linked instance of another finding (p7 clusters, #3672/#3534), not a
    distinct finding — reports go per canonical / per root cause. This table
    used to iterate every record, so a run with 79 records / 56 canonical showed
    "High 6 / Total 79" while the authored exec summary said "3 High / 56
    canonical" from `compose_executive_summary`: two contradictory headline
    counts in one document. The severity rows and the total now count canonicals
    (matching the exec-summary histogram); duplicate instances are still listed
    inline in the body (link, never delete) and reported on their own row so the
    reader sees the record total without it inflating any tier. (#3801)
    """
    canonical: list[dict] = []
    duplicates = 0
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        if str(f.get("duplicateOf") or "").strip():
            duplicates += 1
            continue
        canonical.append(f)
    counts: dict[str, int] = {}
    for f in canonical:
        sev = str(f.get("severity") or "?").strip() or "?"
        key = sev.capitalize() if sev.islower() else sev
        counts[key] = counts.get(key, 0) + 1
    if not counts and not duplicates:
        return []
    # One canonical ladder (`severity_rubrics.SEVERITY_LADDER`). This list was
    # a second hand-maintained copy: it had `Invalid` and no `Gas`, so a `Gas`
    # finding 8A had minted `G-01` for sorted after `Invalid`, beneath every
    # real tier — and the two also disagreed about where `QA` sits relative to
    # `Informational`. (#3674)
    ranked = sorted(counts.items(), key=lambda kv: (ladder_rank(kv[0]), kv[0]))
    rows = [[tier, str(n)] for tier, n in ranked]
    rows.append(["**Total (canonical)**", f"**{sum(counts.values())}**"])
    if duplicates:
        rows.append(["Duplicate instances", str(duplicates)])
    return [_h2("Severity Summary"), _table(["Severity", "Count"], rows)]


def _gas_section(d: dict) -> list[str]:
    """The gas deliverable, as its own section. (#3674)

    Not rows in the findings table: on Code4rena and CodeHawks the gas pot is
    awarded separately, judged separately, and wants a different format — a
    table of instances with estimated savings, not an impact / PoC /
    remediation write-up. It is excluded from the severity summary's total for
    the same reason.
    """
    gas = [g for g in (d.get("gasOptimizations") or []) if isinstance(g, dict)]
    if not gas:
        return []
    return [
        _h2(f"Gas Optimizations ({len(gas)})"),
        "_A separate submission on Code4rena and CodeHawks, judged on its own "
        "and awarded from its own pot. Not counted in the severity summary._",
        _table(
            ["ID", "Instance", "Pattern", "Est. saving", "Suggested change"],
            [[g.get("id", ""),
              ":".join(p for p in (str(g.get("file") or ""),
                                   str(g.get("line") or "")) if p and p != "0"),
              g.get("pattern", ""), g.get("estimatedSaving", ""),
              g.get("suggestedChange", "") or g.get("title", "")]
             for g in gas],
        ),
    ]


def _finding_tag_line(f: dict) -> str:
    """CWE/SWC taxonomy tags and cross-tier corroboration for a finding.

    ``cwe``/``swc`` (8A.6, #1208) and ``mergedFrom`` (#1305) were computed,
    stored on ``report.json`` and rendered by neither path, so they reached no
    reader. (#2199, #2197)
    """
    bits: list[str] = []
    tags = [str(f.get(k) or "") for k in ("cwe", "swc")]
    tags = [t for t in tags if t]
    if tags:
        bits.append(f"**Tags:** {', '.join(tags)}")
    merged = [str(m) for m in (f.get("mergedFrom") or []) if m]
    if merged:
        bits.append(f"**Corroborated by:** {', '.join(merged)}")
    # A RETAINED duplicate, which is not the same state as a collapsed one:
    # both rows stay in the table and this says which is the primary. p7 has
    # written `duplicateOf` since #3534 and no p8 reader existed, so the only
    # way to record a cluster was the verdict that deletes the record. (#3672)
    dup = str(f.get("duplicateOf") or "")
    if dup:
        bits.append(f"**Duplicate of:** {dup}")
    return "  ".join(bits)


def _disclosure_summary(f: dict) -> str:
    """The per-finding embargo block 8.6 folds into report.json, as one line.

    ``merge_embargo_into_report`` (#1207) writes ``track`` / ``embargoDays`` /
    ``publicOn`` / ``safeHarbor`` onto each matching finding; neither render
    path emitted any of it. Returns "" when the finding carries no block —
    which is the signal that no embargo matched it. (#2199)
    """
    disc = f.get("disclosure")
    if not isinstance(disc, dict):
        return ""
    bits: list[str] = []
    if disc.get("track"):
        bits.append(f"track {disc['track']}")
    days = disc.get("embargoDays")
    if isinstance(days, (int, float)) and days:
        bits.append(f"{int(days)}-day embargo")
    if disc.get("publicOn"):
        bits.append(f"public on {disc['publicOn']}")
    if disc.get("safeHarbor"):
        bits.append(f"safe harbor: {disc['safeHarbor']}")
    return "; ".join(bits)


def _live_titles(report: dict) -> dict[str, str]:
    """``{finding id: the title the report body carries NOW}``. (#3538)

    ``traceability`` snapshots each title at 8C.6. A title edited afterwards —
    by ``apply_report_writeups``, or by hand — leaves the snapshot behind, so
    one finding appears twice in the same document under two names; six rows
    diverged that way on one run. The finding table is the authority on its own
    titles, so resolve against it at render time and fall back to the snapshot
    only for a row the body no longer carries.
    """
    out: dict[str, str] = {}
    for f in report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id") or "")
        title = str(f.get("title") or "")
        if fid and title:
            out[fid] = title
    return out


def _render_report(d: dict) -> str:
    parts: list[str] = [_h1("Audit Report")]

    meta = d.get("meta", {})
    if meta:
        parts.append(f"**Auditor:** {meta.get('auditor', '')}")
        parts.append(f"**Platform:** {meta.get('platform', '')}")
        parts.append(f"**Commit:** {_code(meta.get('commitHash', ''))}")
        parts.append(f"**Date:** {meta.get('date', '')}")
        parts.append(f"**Scope:** {meta.get('scope', '')}")
        tools = meta.get("toolsUsed", [])
        if tools:
            parts.append(f"**Tools:** {', '.join(tools)}")

    cov_lines = _coverage_limitation_lines(d)
    if cov_lines:
        parts.append(_h2("Coverage & Limitations"))
        parts.append(_list_items(cov_lines))

    if d.get("executiveSummary"):
        parts.append(_h2("Executive Summary"))
        parts.append(d["executiveSummary"])

    if d.get("systemOverview"):
        parts.append(_h2("System Overview"))
        parts.append(d["systemOverview"])

    findings = d.get("findings", [])
    parts.extend(_severity_table(findings))

    if findings:
        # Heading counts canonical findings, matching the Severity Summary and
        # the authored exec summary; duplicate instances are still rendered
        # inline below (each tagged "Duplicate of: …"), just not counted as
        # distinct findings in the headline. (#3801)
        _dict_findings = [f for f in findings if isinstance(f, dict)]
        _canonical_n = sum(
            1 for f in _dict_findings if not str(f.get("duplicateOf") or "").strip())
        _dup_n = len(_dict_findings) - _canonical_n
        _heading = f"Findings ({_canonical_n}"
        if _dup_n:
            _heading += f", +{_dup_n} duplicate instances listed inline"
        _heading += ")"
        parts.append(_h2(_heading))
        for f in findings:
            sev = f.get("severity", "?")
            parts.append(f"\n### [{sev}] {f.get('title', '')} ({f.get('id', '')})")
            parts.append(f"**Confidence:** {f.get('confidence', '')}")
            tag_line = _finding_tag_line(f)
            if tag_line:
                parts.append(tag_line)
            if f.get("affectedCode"):
                parts.append(f"\n**Affected Code:** {_code(f['affectedCode'])}")
            # The narrative body sits above the root cause. Produced by 8A prep
            # and the posture-B writeup assist, stored on report.json, and
            # previously rendered by neither path. (#1664, #2199)
            if f.get("description"):
                parts.append(f"\n{f['description']}")
            if f.get("rootCause"):
                parts.append(f"\n**Root Cause:** {f['rootCause']}")
            if f.get("attackScenario"):
                parts.append(f"\n**Attack Scenario:** {f['attackScenario']}")
            if f.get("impact"):
                parts.append(f"\n**Impact:** {f['impact']}")
            if f.get("poc"):
                parts.append(f"\n**PoC:**\n```\n{f['poc']}\n```")
            # What running that PoC actually printed. Same `**Label:**` + fence
            # convention as the PoC block above it, and the same order the
            # per-finding Immunefi renderer uses (reproduce, then result). The
            # field is empty unless a PoC ran green, so a finding without a
            # demonstration renders exactly as it did before. (#3781, #3698)
            if f.get("observedResult"):
                parts.append(
                    f"\n**Observed Result:**\n```\n{f['observedResult']}\n```")
            if f.get("recommendation"):
                parts.append(f"\n**Recommendation:** {f['recommendation']}")
            disc_line = _disclosure_summary(f)
            if disc_line:
                parts.append(f"\n**Disclosure:** {disc_line}")

    info = d.get("informationals", [])
    if info:
        parts.append(_h2(f"Informationals ({len(info)})"))
        parts.append(_list_items(info))

    parts += _gas_section(d)

    chains = d.get("chainedExploits", []) or []
    if chains:
        parts.append(_h2(f"Chained Exploits ({len(chains)})"))
        for chain in chains:
            parts.append(
                f"\n### {chain.get('id', '')}: {chain.get('title', '')} "
                f"[{chain.get('combinedSeverity', '')}]"
            )
            if chain.get("combinedImpact"):
                parts.append(f"**Combined impact:** {chain['combinedImpact']}")
            if chain.get("rationale"):
                parts.append(f"_{chain['rationale']}_")
            steps = chain.get("steps", []) or []
            if steps:
                parts.append(_table(
                    ["#", "Role", "Finding", "Classification", "Precondition",
                     "Postcondition"],
                    [[str(s.get("order", "")), s.get("role", ""),
                      s.get("findingId", "") + (
                          " (candidate)"
                          if s.get("provenance", "validated") != "validated" else ""),
                      s.get("classification", ""), s.get("precondition", ""),
                      s.get("postcondition", "")] for s in steps],
                ))
            if chain.get("pocScaffoldPath"):
                parts.append(f"**PoC scaffold:** {_code(chain['pocScaffoldPath'])}")

    token_compat = d.get("tokenCompatibility", {}) or {}
    tc_sections = _token_compat_sections(token_compat) if token_compat else []
    if tc_sections:
        parts.append(_h2("Token & Signature Compatibility"))
        for title, headers, rows in tc_sections:
            parts.append(_h3(title))
            parts.append(_table(headers, rows))

    cut_set = d.get("mitigationCutSet", {}) or {}
    cut_fixes = _as_list(cut_set.get("fixes"))
    if cut_fixes:
        parts.append(_h2("Mitigation Cut-Set"))
        if cut_set.get("summary"):
            parts.append(str(cut_set["summary"]))
        if not cut_set.get("optimal"):
            parts.append(
                "_The candidate set was past the exact-search limit, so this is "
                "an approximation: it breaks every cuttable path but may not be "
                "the smallest set that does._"
            )
        parts.append(_table(
            ["Rank", "Guard", "Paths severed", "Coverage", "Top plausibility"],
            [[str(f.get("rank", "")), f.get("leaf", ""),
              str(f.get("pathsSevered", 0)),
              f"{float(f.get('coverage') or 0) * 100:.0f}%",
              f.get("topPlausibility", "")] for f in cut_fixes],
        ))

    # 8C.10 — the assume-guarantee residue (#3364/#3366). These are the results
    # that hold only if an integrated protocol or a counterparty chain behaves,
    # and the report is the only place saying so does any good.
    residual_trust = [
        r for r in _as_list(d.get("residualTrustAssumptions")) if isinstance(r, dict)
    ]
    if residual_trust:
        parts.append(_h2(f"Residual Trust Assumptions ({len(residual_trust)})"))
        parts.append(
            "_Each result that depends on one of these holds only while the "
            "named party behaves as stated. None was discharged by this audit._")
        parts.append(_table(
            ["Id", "Component", "Assumption", "Guarantee required", "Why it stands"],
            [[r.get("id", ""), r.get("component", ""), r.get("assume", ""),
              r.get("guarantee", ""), r.get("reason", "")]
             for r in residual_trust],
        ))

    trace = d.get("traceability", [])
    if trace:
        live = _live_titles(d)
        parts.append(_h2("Traceability"))
        parts.append(_table(
            ["Finding", "Source", "PoC", "Invariant / Monitor"],
            [[
                f"{t.get('findingId', '')} "
                f"{live.get(t.get('findingId', ''), t.get('title', ''))}".strip(),
                " ".join(x for x in (t.get("sourcePhase", ""), t.get("sourceId", "")) if x),
                (t.get("pocFile", "") or t.get("pocCommand", "")
                 or t.get("pocStatus", "")),
                t.get("invariantViolated", ""),
            ] for t in trace],
        ))

    # Tools-run appendix — promised by docs/reporting.md and the report-writer
    # brief, and previously only a single "**Tools:** a, b, c" line in the meta
    # block. (#2203)
    tools = (d.get("meta", {}) or {}).get("toolsUsed", []) or []
    if tools:
        parts.append(_h2("Appendix: Tools Run"))
        parts.append(_list_items([str(t) for t in tools if t]))

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 9
# ---------------------------------------------------------------------------

def _render_remediation(d: dict) -> str:
    # Null-safe: a missing / malformed artefact must render, not crash. Coerce a
    # non-dict root to an empty dict and each container to its expected shape, so
    # every ``.get`` / iteration below is safe even on a hand-corrupted file.
    if not isinstance(d, dict):
        d = {}

    def _as_list(v: object) -> list:
        return v if isinstance(v, list) else []

    def _as_dict(v: object) -> dict:
        return v if isinstance(v, dict) else {}

    parts: list[str] = [_h1("Remediation")]

    # 9A — fix verification (re-run each PoC; it must now revert).
    fixes = [f for f in _as_list(d.get("fixes")) if isinstance(f, dict)]
    if fixes:
        parts.append(_h2(f"Fix Verification ({len(fixes)})"))
        # `not run` on every cell of a fix that records no fix. The table used
        # to pass `regressionResult` straight through, so a run with no fix
        # branch printed `Regression | fail` on all 29 rows -- and #3542's guard,
        # which suppresses exactly that, was a local inside `derive_statuses`
        # and never reached here. So `remediation.md` said "acknowledged, no
        # verdict" in one section and "fail" three sections above, about the
        # same finding. (#3681)
        from audit_core.phases.p9_remediation.manual_remediation import (
            fix_is_unverifiable,
        )

        def _cell(f: dict, key: str) -> str:
            if fix_is_unverifiable(f):
                return "not run"
            return str(f.get(key) or "")

        def _layout(f: dict) -> str:
            if fix_is_unverifiable(f) or f.get("storageLayoutSafe") is None:
                return "not assessed"
            return "Yes" if f.get("storageLayoutSafe") else "No"

        parts.append(_table(
            ["Finding ID", "Status", "Root Cause Addressed", "PoC Result",
             "Regression", "Layout Safe"],
            [[f.get("findingId", ""), f.get("status", ""),
              "Yes" if f.get("rootCauseAddressed") else "No",
              _cell(f, "pocResult"), _cell(f, "regressionResult"), _layout(f)]
             for f in fixes],
        ))

    # 9A.6 — the p2 cut-set as a fix order. Printed right after the fix table
    # because it answers "which of these first", which is the question the fix
    # table leaves open. (#3376)
    priority = [p for p in _as_list(d.get("mitigationPriority")) if isinstance(p, dict)]
    priority_notes = str(d.get("mitigationPriorityNotes") or "")
    if priority:
        parts.append(_h2("Mitigation Priority (9A.6)"))
        # `Findings closed` is the column that makes this table actionable, so it
        # leads. A row that closes nothing no longer reaches here at all. (#3464)
        parts.append(_table(
            ["Rank", "Guard", "Findings closed", "Finding IDs", "Source",
             "Paths severed", "Top plausibility"],
            [[str(p.get("rank", "")), p.get("guard", ""),
              str(p.get("findingsClosed", 0)),
              ", ".join(str(f) for f in _as_list(p.get("findingIds"))),
              p.get("source", ""), str(p.get("pathsSevered", 0)),
              p.get("topPlausibility", "")]
             for p in priority],
        ))
        if priority_notes:
            parts.append(f"_{priority_notes}_")
    elif priority_notes:
        parts.append(_h2("Mitigation Priority (9A.6)"))
        parts.append(f"_No fix order was emitted. {priority_notes}_")

    # 9B — semi-automated fix-diff review, folded in here: the standalone
    # remediation-review.json carries the same block and is intentionally
    # embedded-only (no separate renderer in the dispatch table).
    review = _as_dict(d.get("review"))
    if review:
        parts.append(_h2("Fix-Diff Review (9B)"))
        if review.get("degraded"):
            parts.append("_Review degraded: no fixes were present to review._")
        reviews = [r for r in _as_list(review.get("reviews")) if isinstance(r, dict)]
        if reviews:
            parts.append(_table(
                ["Finding ID", "Category", "Classification", "Files",
                 "Storage-Safe", "Suspicious", "Incomplete"],
                [[r.get("findingId", ""), r.get("fixCategory", ""),
                  r.get("classification", ""),
                  ", ".join(str(x) for x in _as_list(r.get("filesTouched"))[:3]),
                  # Tri-state: None is "not assessed", and rendering it as
                  # "Yes" re-asserted the default the producer stopped
                  # claiming. (#3463)
                  ("not assessed" if r.get("storageLayoutSafe") is None
                   else "Yes" if r.get("storageLayoutSafe") else "No"),
                  "Yes" if r.get("suspicious") else "No",
                  "Yes" if r.get("incompleteFix") else "No"] for r in reviews],
            ))
            for r in reviews:
                reasons = [str(x) for x in _as_list(r.get("suspiciousReasons"))]
                locs = [str(x) for x in _as_list(r.get("incompleteFixLocations"))]
                hits = [str(x) for x in _as_list(r.get("fixInducedHits"))]
                scoped = [str(x) for x in _as_list(r.get("diffScopedFindings"))]
                detail: list[str] = []
                if reasons:
                    detail.append(f"suspicious: {'; '.join(reasons)}")
                if locs:
                    detail.append(f"incomplete at: {', '.join(locs)}")
                if hits:
                    detail.append(f"fix-induced detector hits: {', '.join(hits)}")
                if scoped:
                    detail.append(f"diff-scoped findings: {', '.join(scoped)}")
                if detail:
                    parts.append(f"- **{r.get('findingId', '')}**: " + "; ".join(detail))
        reg_notes = [str(x) for x in _as_list(review.get("regressionRiskNotes"))]
        if reg_notes:
            parts.append("\n**Regression-risk notes:**")
            parts.append(_list_items(reg_notes))
        incomplete = [str(x) for x in _as_list(review.get("incompleteFixes"))]
        if incomplete:
            parts.append(f"\n**Incomplete fixes:** {', '.join(incomplete)}")
        if review.get("notes"):
            parts.append(f"\n_{review['notes']}_")

    # 9C.1 / 9C.2 — per-finding remediation status + accept/reject verdict.
    statuses = [s for s in _as_list(d.get("statuses")) if isinstance(s, dict)]
    if statuses:
        parts.append(_h2(f"Remediation Status ({len(statuses)})"))
        counts: dict[str, int] = {}
        for s in statuses:
            counts[str(s.get("status") or "unknown")] = (
                counts.get(str(s.get("status") or "unknown"), 0) + 1
            )
        summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
        if summary:
            parts.append(f"_{summary}._")
        parts.append(_table(
            ["Finding ID", "Status", "Verdict", "Note"],
            [[s.get("findingId", ""), s.get("status", ""),
              s.get("verdict", ""), s.get("note", "")] for s in statuses],
        ))

    # 9C.3 — residual-risk register (what is knowingly left open).
    residual = [r for r in _as_list(d.get("residualRisks")) if isinstance(r, dict)]
    if residual:
        parts.append(_h2(f"Residual-Risk Register ({len(residual)})"))
        parts.append(_table(
            ["Finding ID", "Severity", "Description", "Owner", "Mitigation"],
            [[r.get("findingId", ""), r.get("severity", ""),
              r.get("description", ""), r.get("owner", ""),
              r.get("mitigation", "")] for r in residual],
        ))

    deploy = _as_dict(d.get("deployment"))
    if deploy:
        parts.append(_h2("Deployment Verification"))
        # Tri-state, and the renderer is half of the defect: `'Yes' if x else
        # 'No'` collapses NOT CHECKED into the same word a measured mismatch
        # gets, so a pre-deployment target printed four failed checks and read
        # as "the deployed bytecode is wrong and the proxy was never
        # initialized". Same treatment `storageLayoutDiff` gets below, and the
        # same one #3542 needed for `regressionResult`. A real `False` still
        # prints "No". (#3720)
        def _tri(key: str) -> str:
            value = deploy.get(key)
            return ("Yes" if value is True
                    else "No" if value is False
                    else "not checked")

        status = str(deploy.get("status") or "")
        reason = str(deploy.get("reason") or "")
        if status and status != "run":
            parts.append(f"**NOT CHECKED** ({status}). {reason}".rstrip())
        elif reason:
            parts.append(reason)
        parts.append(f"- **Bytecode Match:** {_tri('bytecodeMatch')}")
        parts.append(f"- **Commit Match:** {_tri('commitMatch')}")
        parts.append(
            "- **Proxy Wiring:** "
            + (str(deploy.get("proxyWiring") or "") or "not checked"),
        )
        parts.append(f"- **Initializer Called:** {_tri('initializerCalled')}")
        parts.append(f"- **Parameters Correct:** {_tri('parametersCorrect')}")
        asserted = deploy.get("operatorAsserted", {})
        if isinstance(asserted, dict) and asserted:
            parts.append("- Operator-asserted (unverified):")
            parts.append(_list_items(
                [f"{k}: {v}" for k, v in asserted.items()],
            ))
        links = [str(x) for x in _as_list(deploy.get("verificationLinks"))]
        if links:
            parts.append("- Verification links:")
            parts.append(_list_items(links))

    ops = _as_dict(d.get("operationalReadiness"))
    if ops:
        parts.append(_h2("Operational Readiness"))
        parts.append(f"- **Key Management:** {ops.get('keyManagement', '')}")
        parts.append(f"- **Multisig Distribution:** {ops.get('multisigDistribution', '')}")
        parts.append(f"- **Emergency Procedures:** {ops.get('emergencyProcedures', '')}")
        mon = [str(x) for x in _as_list(ops.get("monitoring"))]
        if mon:
            parts.append(f"- **Monitoring:** {', '.join(mon)}")

    kc = _as_dict(d.get("knowledgeCaptured"))
    if kc:
        parts.append(_h2("Knowledge Captured"))
        for key in ("bugPatterns", "scannerRules", "invariantTemplates",
                     "flowTemplates", "adversarialMocks"):
            items = [str(x) for x in _as_list(kc.get(key))]
            if items:
                parts.append(f"\n**{key}:**")
                parts.append(_list_items(items))

    scanner = _as_dict(d.get("scannerHealth"))
    if scanner:
        parts.append(_h2("Scanner Health"))
        parts.append(f"- **Total Rules:** {scanner.get('totalRules', 0)}")
        parts.append(f"- **New Rules Added:** {scanner.get('newRulesAdded', 0)}")
        parts.append(f"- **Hit Rate:** {scanner.get('hitRate', '')}")
        parts.append(f"- **FP Rate:** {scanner.get('falsePositiveRate', '')}")

    # 9C.4 / 9C.5 — auditor sign-off + fix-review letter (feeds the p8 addendum).
    # 9A.7 — the phase's only MECHANICAL upgrade-safety check. It was computed,
    # written into `remediation.json` by 9A, deleted by 9C's dataclass
    # round-trip, and rendered nowhere: the cost was paid and the answer thrown
    # away, a breaking layout change dropped exactly like a clean one. (#3680)
    layout = _as_dict(d.get("storageLayoutDiff"))
    if layout:
        status = str(layout.get("status") or "")
        breaking = int(layout.get("breakingCount") or 0)
        parts.append(_h2("Upgrade Safety: Storage Layout"))
        verdict = (
            f"**{breaking} breaking layout change(s)**" if breaking
            else "no breaking layout change" if status == "run"
            else f"**NOT CHECKED** ({status})"
        )
        parts.append(f"{verdict}. {layout.get('reason', '')}")
        rows = [
            [name, str((row or {}).get("baseCommit") or "?")[:12],
             str((row or {}).get("headCommit") or "?")[:12],
             "No" if (row or {}).get("breakingChanges")
             or (row or {}).get("isBreaking") else "Yes"]
            for name, row in (layout.get("diffs") or {}).items()
            if isinstance(row, dict)
        ]
        if rows:
            parts.append(_table(["Contract", "Base", "Head", "Safe"], rows))

    signoff = _as_dict(d.get("signoff"))
    if signoff:
        parts.append(_h2("Sign-off"))
        parts.append(f"- **Auditor:** {signoff.get('auditor', '')}")
        parts.append(f"- **Date:** {signoff.get('date', '')}")
        parts.append(f"- **Verified Commit Range:** {signoff.get('verifiedCommitRange', '')}")
        parts.append(f"- **Signed:** {'Yes' if signoff.get('signed') else 'No'}")
        letter = signoff.get("fixReviewLetter", "")
        if letter:
            parts.append(_h3("Fix-Review Letter"))
            parts.append(str(letter))

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 4C
# ---------------------------------------------------------------------------

def _render_findings(d: dict) -> str:
    parts: list[str] = [_h1("Findings")]
    findings = d.get("findings", [])
    if findings:
        parts.append(_table(
            ["ID", "Severity", "Title", "File", "Line", "Lane", "Status"],
            [[f.get("id", ""), f.get("severity", ""), f.get("title", ""),
              _code(f.get("file", "")), str(f.get("line", "")),
              f.get("lane", ""), f.get("status", "")] for f in findings],
        ))
        for f in findings:
            parts.append(f"\n### {f.get('id', '')}: {f.get('title', '')}\n")
            parts.append(f"**Severity:** {f.get('severity', '')} | "
                         f"**Lane:** {f.get('lane', '')} | "
                         f"**Status:** {f.get('status', '')}")
            if f.get("file"):
                parts.append(f"**Location:** {_code(f['file'])}:{f.get('line', 0)}")
            if f.get("description"):
                parts.append(f"\n{f['description']}")
            flags = []
            if f.get("needsPoc"):
                flags.append("PoC")
            if f.get("needsFuzz"):
                flags.append("Fuzz")
            if f.get("needsFormal"):
                flags.append("Formal")
            if flags:
                parts.append(f"\n**Needs:** {', '.join(flags)}")
    else:
        parts.append("_No findings recorded yet._")
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_suspicious_sites(d: dict) -> str:
    parts: list[str] = [_h1("Suspicious Sites")]
    sites = d.get("sites", [])
    if sites:
        parts.append(_table(
            ["File", "Function", "Reason", "Lane", "Severity"],
            [[_code(s.get("file", "")), _code(s.get("function", "")),
              s.get("reason", ""), s.get("lane", ""),
              s.get("severity", "")] for s in sites],
        ))
    else:
        parts.append("_No suspicious sites recorded yet._")
    return "\n".join(parts)


def _render_exploit_candidates(d: dict) -> str:
    parts: list[str] = [_h1("Exploit Candidates")]
    cands = d.get("candidates", [])
    if cands:
        parts.append(_table(
            ["Finding", "Title", "Severity", "Attack Path", "Ready"],
            [[c.get("findingId", ""), c.get("title", ""),
              c.get("severity", ""), c.get("attackPath", ""),
              "Yes" if c.get("readyForPoc") else "No"] for c in cands],
        ))
    else:
        parts.append("_No exploit candidates yet._")
    return "\n".join(parts)


def _render_untested_invariants(d: dict) -> str:
    parts: list[str] = [_h1("Untested Invariants")]
    invs = d.get("invariants", [])
    if invs:
        parts.append(_table(
            ["ID", "Description", "Category", "Source"],
            [[i.get("id", ""), i.get("description", ""),
              i.get("category", ""), i.get("source", "")] for i in invs],
        ))
    else:
        parts.append("_No untested invariants recorded yet._")
    return "\n".join(parts)


def _render_async_composition(d: dict) -> str:
    # `d.get("items", [])` only covers an *absent* key; `validate._compatible`
    # declares an explicit null to be a legal unfilled placeholder, so a
    # `{"items": null}` artefact reached `len(None)` and killed the render. (#2466)
    items = _as_list(d.get("items"))
    parts: list[str] = [_h1("Async-Composition Review")]
    parts.append(
        f"**Boundaries:** {d.get('boundaryCount', 0)} | "
        f"**Review items:** {len(items)}"
    )
    if items:
        parts.append(_table(
            ["ID", "Sev", "Hazard", "Phase", "Site", "Files"],
            [[i.get("id", ""), i.get("severity", ""), i.get("hazard", ""),
              i.get("lifecyclePhase", ""), _code(i.get("site", "")),
              ", ".join(i.get("files", [])[:3])] for i in items],
        ))
        parts.append(_h2("Reviewer prompts"))
        for i in items:
            parts.append(f"- **{i.get('id', '')}**: {i.get('reviewerPrompt', '')}")
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_scope_conflicts(d: dict) -> str:
    """The 0B scope reconciliation's Markdown view. (#3078, #3700)

    #3078 moved the body next to the producer that owns the schema and left
    `render.py` "only to dispatch to it" — but the `_RENDERERS` entry was never
    added, so `render()` kept returning `""` and both writers kept reading that
    as "no renderer, JSON only". The artefact an auditor hands the client to
    argue the scope boundary was the one file in `p0_scoping/` with no `.md`
    sibling. Imported lazily, like every other producer-owned renderer here.
    """
    from audit_core.phases.p0_scoping.semi_automated_scoping import (
        render_scope_conflicts,
    )

    return render_scope_conflicts(d)


def _render_surface_sweep(d: dict) -> str:
    """The p4 surface sweep's Markdown view. (#2464, #2484)

    The body lives in the module that owns the artefact's shape, so the ranking
    the sweep exists to produce is applied by the producer rather than
    re-derived here. Imported lazily: render.py has no module-level
    `audit_core.phases` import, and a top-level one would be a cycle.
    """
    from audit_core.phases.p4_manual_review.surface_sweep import render_markdown

    return render_markdown(d)


def _render_lifecycle_review(d: dict) -> str:
    items = _as_list(d.get("items"))  # null items is legal, not a crash (#2466)
    parts: list[str] = [_h1("Lifecycle-State Review")]
    parts.append(f"**States:** {d.get('stateCount', 0)} | **Review items:** {len(items)}")
    if items:
        # `Files` matches the sibling async-composition table: a reviewer handed
        # a state name with no path has nothing to open. (#2426)
        parts.append(_table(
            ["ID", "Sev", "State", "Files", "Hazard", "Enter", "Exit"],
            [[i.get("id", ""), i.get("severity", ""), i.get("state", ""),
              ", ".join(_as_list(i.get("files"))[:3]),
              i.get("hazard", ""), ", ".join(_as_list(i.get("entryFunctions"))[:3]),
              ", ".join(_as_list(i.get("exitFunctions"))[:3])] for i in items],
        ))
        parts.append(_h2("Reviewer prompts"))
        for i in items:
            parts.append(f"- **{i.get('id', '')}**: {i.get('reviewerPrompt', '')}")
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_lane_briefing(d: dict) -> str:
    """Render lane-briefing.json — the derived per-lane review briefing.

    Every lead is printed with its evidence (`file:line` + the source fragment
    that produced it), because a lead without evidence is prose, and prose that
    names state the target lacks is the failure this producer exists to avoid.
    (#3298)
    """
    model = d.get("protocolModel") or {}
    summary = d.get("summary") or {}
    parts: list[str] = [_h1("Review-Lane Briefing")]
    parts.append(
        f"**Structural facts:** {summary.get('factCount', 0)} | "
        f"**Leads:** {summary.get('leadCount', 0)} | "
        f"**Lanes briefed:** {len(_as_list(summary.get('lanesBriefed')))}"
    )
    for note in _as_list(summary.get("notes")):
        parts.append(f"> ⚠️ {note}")

    parts.append(_h2("Protocol model"))
    rows = [
        [k, ", ".join(str(x) for x in v[:6]) if isinstance(v, list) else str(v)]
        for k, v in model.items()
        if k not in {"actors", "statedIntent", "specDrift"} and v
    ]
    if rows:
        parts.append(_table(["Field", "Value"], rows))
    actors = _as_list(model.get("actors"))
    if actors:
        parts.append(_h3("Actors"))
        parts.append(_table(
            ["Actor", "Trust", "Powers"],
            [[a.get("name", ""), a.get("trustLevel", ""),
              ", ".join(_as_list(a.get("powers"))[:4])] for a in actors],
        ))
    intent = _as_list(model.get("statedIntent"))
    if intent:
        parts.append(_h3("Stated intent (the authors' own words)"))
        parts.append(_table(
            ["Function", "Locus", "Statement"],
            [[p.get("function", ""), p.get("locus", ""),
              (p.get("statement") or "")[:80]] for p in intent],
        ))

    by_source = summary.get("leadsBySource") or {}
    if by_source:
        parts.append(_h3("Leads by source"))
        parts.append(_table(
            ["Source", "Leads"],
            [[k, str(v)] for k, v in sorted(by_source.items())],
        ))

    for entry in _as_list(d.get("laneBriefings")):
        parts.append(_h2(f"Lane: {entry.get('lane', '')}"))
        for lead in _as_list(entry.get("leads")):
            parts.append(f"**{lead.get('leadId', '')}**: {lead.get('question', '')}")
            parts.append(f"*Why:* {lead.get('why', '')}")
            for ev in _as_list(lead.get("evidence"))[:6]:
                parts.append(
                    f"- `{ev.get('file', '')}:{ev.get('line', 0)}` "
                    f"**{ev.get('subject', '')}**: {ev.get('detail', '')}"
                )

    appendix = _as_list(d.get("priorArtAppendix"))
    if appendix:
        parts.append(_h2("Prior art: low confidence (appendix)"))
        parts.append(
            "Kept out of the lanes so it cannot crowd the briefing; not "
            "discarded. Every bridge resembles Nomad if you squint."
        )
        parts.append(_table(
            ["Exploit", "Protocol", "Bug class", "Confidence"],
            [[m.get("exploit", ""), m.get("protocol", ""), m.get("bugClass", ""),
              m.get("confidence", "")] for m in appendix],
        ))

    seeds = _as_list(d.get("profitabilitySeeds"))
    if seeds:
        parts.append(_h2("Profitability-ledger seeds"))
        parts.append(
            "Quantifiable deviation hypotheses handed to p6 so \"is this "
            "actually profitable\" is answered by the ledger rather than left "
            "as prose."
        )
        parts.append(_table(
            ["Id", "Actor", "Strategy", "Est. profit"],
            [[s.get("id", ""), s.get("actor", ""),
              (s.get("strategy") or "")[:60], str(s.get("estProfit", ""))]
             for s in seeds],
        ))
    return "\n".join(parts)


def _render_lane_convergence(d: dict) -> str:
    """Render lane-convergence.json — the independent-lane agreement ranking.

    The caveats are rendered as prominently as the ranking: a convergence column
    read without "only one lane was attributed" is a number that looks like a
    verdict and measures nothing. (#3299)
    """
    clusters = _as_list(d.get("clusters"))
    summary = d.get("summary") or {}
    parts: list[str] = [_h1("Review-Lane Convergence")]
    parts.append(
        f"**Findings:** {summary.get('findings', 0)} | "
        f"**Clusters:** {summary.get('clusters', 0)} | "
        f"**Lanes:** {len(_as_list(summary.get('lanes')))}"
        f" of {summary.get('lanesDispatched', 0)} | "
        f"**Max convergence:** {summary.get('maxConvergence', 0)} | "
        f"**≥3 lanes:** {summary.get('converged', 0)}"
    )
    for note in _as_list(summary.get("notes")):
        parts.append(f"> ⚠️ {note}")
    if clusters:
        parts.append(_h2("Ranked by independent-lane convergence"))
        parts.append(_table(
            ["Cluster", "Lanes", "Severity", "File:line", "Mechanism", "Title"],
            [[
                c.get("clusterId", ""),
                f"{c.get('convergence', 0)} ({', '.join(_as_list(c.get('foundByLanes'))[:4])})",
                c.get("topSeverity", ""),
                f"{c.get('file', '')}:{(_as_list(c.get('lineSpan')) or [0])[0]}",
                ", ".join(_as_list(c.get("mechanisms"))[:3]),
                (c.get("title") or "")[:60],
            ] for c in clusters],
        ))
    refute = _as_list(d.get("refutationQueue"))
    if refute:
        parts.append(_h2(f"Route to refutation first ({len(refute)})"))
        parts.append(
            "A Critical/High that exactly one lane reached, while the others read "
            "the same code and walked past, has the shape of a false positive."
        )
        for c in refute:
            # The queue is per finding since #3420, so the entry names the
            # finding and its single lane; `foundByLanes` is the pre-#3420
            # cluster shape and is still read for an artefact written by an
            # older run.
            lane = c.get("lane") or ", ".join(_as_list(c.get("foundByLanes")))
            parts.append(
                f"- **{c.get('findingId') or c.get('clusterId', '')}** "
                f"{c.get('file', '')}:{c.get('line', '')} "
                f"{(c.get('title') or '')[:80]} (lane: {lane})"
            )
    return "\n".join(parts)


def _render_lane_shard_merge(d: dict) -> str:
    """Render lane-shard-merge.json — what the single writer folded back in.

    The unreadable shards are rendered first, above the counts. A shard that did
    not merge is a lane's whole output missing from findings.json, and a thinner
    findings.json reads as a cleaner audit unless something says otherwise.
    (#3330)
    """
    parts: list[str] = [_h1("Lane-Shard Merge")]
    status = d.get("status") or ""
    parts.append(
        f"**Status:** {status} | **Records merged:** {d.get('merged', 0)} "
        f"(findings {d.get('findings', 0)}, sites {d.get('sites', 0)}, "
        f"candidates {d.get('candidates', 0)}, "
        f"invariants {d.get('invariants', 0)}) | "
        f"**Shards:** {len(_as_list(d.get('shards')))}"
    )
    unreadable = _as_list(d.get("unreadableShards"))
    if unreadable:
        parts.append(_h2(f"NOT merged: unreadable shards ({len(unreadable)})"))
        parts.append(
            "Each of these is one lane's records missing from this run. Recover "
            "the file or re-run that lane before reading the finding count."
        )
        for path in unreadable:
            parts.append(f"- `{path}`")
    errors = _as_list(d.get("errors"))
    if errors:
        parts.append(_h2(f"Records that failed to replay ({len(errors)})"))
        for err in errors:
            parts.append(f"- {err}")
    shards = _as_list(d.get("shards"))
    if shards:
        parts.append(_h2("Merged shards"))
        parts.append(_table(
            ["Lane", "Writer", "Findings", "Sites", "Candidates", "Invariants"],
            [[
                s.get("lane", ""), s.get("writer", ""),
                str(s.get("findings", 0)), str(s.get("sites", 0)),
                str(s.get("candidates", 0)), str(s.get("invariants", 0)),
            ] for s in shards],
        ))
    if d.get("notes"):
        parts.append(_h2("Notes"))
        parts.append(str(d.get("notes")))
    return "\n".join(parts)


def _render_differential_harness(d: dict) -> str:
    """Render differential-harness.json — the weird-token comparison campaign.

    The verdict line is the load-bearing part: "not run" and "no divergence" must
    never look the same, which is the whole reason the campaign records both.
    (#3301)
    """
    summary = d.get("summary") or {}
    parts: list[str] = [_h1("Weird-Token Differential Harness")]
    parts.append(f"**Verdict:** {summary.get('verdict', 'unknown')}")
    parts.append(
        f"**Dimensions selected:** {summary.get('dimensionCount', 0)} | "
        f"**Auto-driven:** {summary.get('drivenCount', 0)} | "
        f"**Mock-only:** {summary.get('mockOnlyCount', 0)} | "
        f"**Divergences:** {summary.get('divergenceCount', 0)}"
    )
    if d.get("routing"):
        parts.append(f"*Routing:* {d['routing']}")
    # A run that reached only the first call and one that walked a p2 attack
    # shape are different results, and the reader has to be able to tell. (#3320)
    if d.get("seeding"):
        parts.append(f"*Seeding:* {d['seeding']}")
    if d.get("skippedReason"):
        parts.append(f"> ⚠️ {d['skippedReason']}")
    campaign = d.get("campaign") or {}
    if campaign.get("skippedReason"):
        parts.append(f"> ⚠️ campaign: {campaign['skippedReason']}")
    seeds_skipped = _as_list(d.get("seedsSkipped"))
    if seeds_skipped:
        parts.append(_h2("Scenario sequences not replayed"))
        parts.append(_table(
            ["Sequence", "Why"],
            [[x.get("id", ""), x.get("reason", "")] for x in seeds_skipped],
        ))

    divergences = _as_list(d.get("divergences"))
    if divergences:
        parts.append(_h2(f"Divergences ({len(divergences)})"))
        parts.append(_table(
            ["Dimension", "Oracle", "Function", "What differed"],
            [[x.get("dimension", ""), x.get("parity", ""),
              x.get("function", ""), x.get("note", "")] for x in divergences],
        ))
    mock_only = _as_list(d.get("mockOnlyDimensions"))
    if mock_only:
        parts.append(_h2("Written but not auto-driven"))
        parts.append(
            "A mock here was generated for hand-authored tests. Nothing asserts "
            "on it, so this dimension is **not checked**, not clean."
        )
        parts.append(_table(
            ["Dimension", "Mock", "Why not driven"],
            [[x.get("dimension", ""), x.get("mock", ""), x.get("reason", "")]
             for x in mock_only],
        ))
    if d.get("mocks"):
        parts.append(_h2("Generated files"))
        for m in _as_list(d.get("mocks")):
            parts.append(f"- `{m}`")
        if d.get("suite"):
            parts.append(f"- `{d['suite']}`")
    return "\n".join(parts)


def _render_reference_differential(d: dict) -> str:
    """Render reference-differential.json — the exact-reference cross-check.

    Two things carry: the status line, because ``scaffolded`` means NOTHING was
    compared and must never read like "no divergence"; and the out-of-fragment
    table, because "we did not cross-check this function, and here is why" is a
    coverage statement a reader can act on. (#3371)
    """
    status = d.get("status") or "scaffolded"
    parts: list[str] = [_h1("Reference-Implementation Differential")]
    parts.append(
        "The oracle is the *other* implementation: the target's arithmetic "
        "re-implemented independently in exact Python and diffed over the same "
        "inputs. No invariant is asserted, which is why this reaches the "
        "nonlinear and rounding math the derived invariants structurally cannot."
    )
    divergences = _as_list(d.get("divergences"))
    parts.append(
        f"**Status:** {status} | **Target:** {d.get('targetContract') or 'none'} | "
        f"**Cross-checked:** {len(_as_list(d.get('fragment')))} | "
        f"**Vectors:** {d.get('vectorsCaptured', 0)} | "
        f"**Divergences:** {len(divergences)}"
    )
    if d.get("skippedReason"):
        parts.append(f"> ⚠️ {d['skippedReason']}")
    if d.get("notes"):
        parts.append(f"*{d['notes']}*")

    if divergences:
        parts.append(_h2(f"Divergences ({len(divergences)})"))
        parts.append(_table(
            ["Function", "Input", "On-chain", "Exact", "Direction", "Favours caller"],
            [[x.get("function", ""),
              ", ".join(str(a) for a in _as_list(x.get("args"))),
              str(x.get("onchain", "")), str(x.get("reference", "")),
              x.get("direction", ""), "yes" if x.get("favoursCaller") else "no"]
             for x in divergences],
        ))
        parts.append(_h2("PoC seeds"))
        for seed in _as_list(d.get("pocSeeds")):
            parts.append(f"- {seed}")

    fragment = _as_list(d.get("fragment"))
    if fragment:
        parts.append(_h2("Cross-checked fragment"))
        parts.append(_table(
            ["Function", "Signature", "Math score"],
            [[f.get("name", ""),
              f"({', '.join(_as_list(f.get('paramTypes')))}) -> "
              f"{f.get('returnType', '')}",
              str(f.get("mathScore", 0))] for f in fragment],
        ))
    outside = _as_list(d.get("outOfFragment"))
    if outside:
        parts.append(_h2("Not cross-checked"))
        parts.append(
            "A pure reference is not an oracle for these. Reported rather than "
            "dropped, so an absence reads as a decision rather than an oversight."
        )
        parts.append(_table(
            ["Function", "Why"],
            [[x.get("function", ""), x.get("reason", "")] for x in outside],
        ))
    if d.get("referenceStub"):
        parts.append(_h2("Generated files"))
        if d.get("suite"):
            parts.append(f"- `{d['suite']}` (vector capture)")
        parts.append(f"- `{d['referenceStub']}` (author the reference here)")
    return "\n".join(parts)


def _render_scenario_seeds(d: dict) -> str:
    """Render scenario-seeds.json — the lowered sequences and what refused to lower.

    The `unlowered` table is the load-bearing half. A scenario nobody could
    compile looked exactly like one that compiled and passed, which is the
    failure mode that made the generated invariant suite vacuous, so it is
    rendered next to the successes rather than left in the JSON. (#3320)
    """
    summary = d.get("summary") or {}
    parts: list[str] = [_h1("Scenario Seed Sequences")]
    parts.append(
        f"**Scenarios:** {summary.get('scenarios', 0)} | "
        f"**Lowered:** {summary.get('lowered', 0)} | "
        f"**Could not lower:** {summary.get('unloweredCount', 0)} | "
        f"**Longest sequence:** {summary.get('longestSequence', 0)} call(s)"
    )
    if summary.get("note"):
        parts.append(f"- {summary['note']}")
    if d.get("skippedReason"):
        parts.append(f"> {d['skippedReason']}")
    if d.get("suite"):
        parts.append(f"- Replay suite: `{d['suite']}`")

    seeds = _as_list(d.get("seeds"))
    if seeds:
        parts.append(_h2("Lowered sequences"))
        parts.append(_table(
            ["ID", "Title", "Severity", "Sequence", "From"],
            [[s.get("id", ""), s.get("title", ""), s.get("severity", ""),
              " then ".join(
                  str(st.get("function", ""))
                  for st in _as_list(s.get("steps"))
              ),
              s.get("sourceArtifact", "")]
             for s in seeds],
        ))
    unlowered = _as_list(d.get("unlowered"))
    if unlowered:
        parts.append(_h2(f"Could not be lowered ({len(unlowered)})"))
        parts.append(_table(
            ["ID", "Title", "Why"],
            [[u.get("id", ""), u.get("title", ""), u.get("reason", "")]
             for u in unlowered],
        ))
    driven = _as_list(d.get("drivenFunctions"))
    if driven:
        parts.append(_h2("Functions the handler drives"))
        parts.append(", ".join(f"`{f}`" for f in driven))
    return "\n".join(parts)


def _render_metamorphic(d: dict) -> str:
    """Render metamorphic.json — the derived relations and what was refused.

    The rejections are rendered, not hidden: "we refused this function because it
    has a minimum" is the evidence that the relation is not firing on correct
    code, and it is what a reader needs before enabling it. (#3303)
    """
    summary = d.get("summary") or {}
    parts: list[str] = [_h1("Metamorphic Relations")]
    parts.append(
        f"**Verdict:** {summary.get('verdict', 'not run')} | "
        f"**Relations:** {summary.get('relationCount', 0)} | "
        f"**Refused:** {summary.get('rejectedCount', 0)} | "
        f"**Violations:** {summary.get('violationCount', 0)}"
    )
    if not d.get("enabled", False):
        parts.append(
            "> ⚠️ **Opt-in.** These relations were derived but nothing was "
            "asserted: the false-positive rate has not been measured by "
            "execution across the corpus. Enable explicitly to run them."
        )
    if d.get("skippedReason"):
        parts.append(f"> {d['skippedReason']}")
    for note in _as_list(summary.get("notes")):
        parts.append(f"- {note}")

    families = d.get("families")
    if isinstance(families, dict) and families:
        # Per family, because one of the three has a corpus measurement and two
        # do not: a single number here would be read as covering all of them.
        parts.append(_h2("Relation families"))
        parts.append(_table(
            ["Relation", "Derived", "Refused", "Corpus evidence"],
            [
                [name,
                 str(row.get("relationCount", 0)),
                 str(row.get("rejectedCount", 0)),
                 str(row.get("corpusEvidence", ""))]
                for name, row in families.items() if isinstance(row, dict)
            ],
        ))

    relations = _as_list(d.get("relations"))
    if relations:
        parts.append(_h2("Derived relations"))
        for r in relations:
            parts.append(f"**{r.get('id', '')}**: `{r.get('signature', '')}`")
            parts.append(f"- {r.get('description', '')}")
            parts.append(f"- *Precondition:* {r.get('precondition', '')}")
            if r.get("form"):
                parts.append(f"- *Form:* {r['form']}")
            parts.append(f"- *SpecIR:* `{r.get('term', '')}`")
            if r.get("expression"):
                parts.append(f"- *Lowered:* `{r['expression']}`")
    rejected = _as_list(d.get("rejected"))
    if rejected:
        parts.append(_h2("Refused (legitimately non-equivalent)"))
        parts.append(_table(
            ["Relation", "Function", "Why", "Evidence"],
            [[x.get("relation", ""), x.get("function", ""),
              x.get("reason", ""), x.get("evidence", "")]
             for x in rejected],
        ))
    violations = _as_list(d.get("violations"))
    if violations:
        parts.append(_h2(f"Violations ({len(violations)})"))
        parts.append(_table(
            ["Relation", "Function", "What differed"],
            [[x.get("relation", ""), x.get("function", ""), x.get("note", "")]
             for x in violations],
        ))
    not_impl = _as_list(d.get("notImplemented"))
    if not_impl:
        parts.append(_h2("Not implemented yet"))
        parts.append(
            "One relation at a time, each gated on its own measured "
            "false-positive rate: " + ", ".join(str(x) for x in not_impl)
        )
    return "\n".join(parts)


def _render_bugbench(d: dict) -> str:
    """Render bugbench.json — the score against real labelled bugs.

    Recall is printed as a range whenever anything awaits adjudication, and the
    not-scored count sits next to it. A single confident percentage here would be
    the next number that means nothing. (#3305)
    """
    s = d.get("summary") or {}
    parts: list[str] = [_h1("Real-Bug Benchmark")]
    lower, upper = s.get("lClassRecallLowerPct", 0), s.get("lClassRecallUpperPct", 0)
    recall = f"{lower}%" if lower == upper else f"{lower}% to {upper}%"
    parts.append(
        f"**L-class recall:** {recall} "
        f"({s.get('lClassHit', 0)} confirmed"
        + (f", {s.get('lClassPendingAdjudication', 0)} pending adjudication"
           if s.get("lClassPendingAdjudication") else "")
        + f" of {s.get('lClassTotal', 0)})"
    )
    parts.append(
        f"**Targets scored:** {s.get('targets', 0)} of "
        f"{s.get('corpusTargets', 0)} | "
        f"**Findings:** {s.get('findingsTotal', 0)} | "
        f"**Unmatched (FP budget):** {s.get('unmatchedFindings', 0)} "
        f"({s.get('falsePositiveBudgetPct', 0)}%)"
    )
    for note in _as_list(s.get("notes")):
        parts.append(f"> ⚠️ {note}")

    attribution = s.get("attribution") or {}
    if attribution:
        parts.append(_h2("Per-tool attribution"))
        parts.append(
            "Which tool surfaced each matched bug: the number that decides "
            "whether a tool earns its runtime."
        )
        parts.append(_table(
            ["Tool / lane", "Bugs surfaced"],
            [[k, str(v)] for k, v in attribution.items()],
        ))

    queue = [
        m for score in _as_list(d.get("scores"))
        for m in _as_list(score.get("adjudicationQueue"))
    ]
    if queue:
        parts.append(_h2(f"Awaiting human adjudication ({len(queue)})"))
        parts.append(
            "Mechanism-class overlap only. **Not scored**: a weak match counted "
            "silently is how a benchmark starts reporting confident nonsense."
        )
        parts.append(_table(
            ["Bug", "Finding", "Tool", "Evidence"],
            [[m.get("bugId", ""), m.get("findingId", ""), m.get("tool", ""),
              m.get("evidence", "")] for m in queue[:40]],
        ))

    misses = [
        b for score in _as_list(d.get("scores"))
        for b in _as_list(score.get("unmatchedBugs"))
        if b.get("category") == "L"
    ]
    if misses:
        parts.append(_h2(f"L-class bugs nothing matched ({len(misses)})"))
        parts.append(_table(
            ["Bug", "Description"],
            [[b.get("bugId", ""), b.get("description", "")] for b in misses[:40]],
        ))
    if d.get("notScored"):
        parts.append(_h2("Not scored"))
        parts.append(
            "Unmeasured, not missed: "
            + ", ".join(str(x) for x in _as_list(d.get("notScored"))[:30])
        )
    return "\n".join(parts)


def _render_business_logic_review(d: dict) -> str:
    items = _as_list(d.get("items"))  # null items is legal, not a crash (#2466)
    parts: list[str] = [_h1("Business-Logic / Spec-Conformance Review")]
    parts.append(
        f"**Invariants:** {d.get('invariantCount', 0)} | "
        f"**Spec-drift gaps:** {d.get('driftCount', 0)} | "
        f"**Flows checked:** {d.get('flowCount', 0)} | "
        f"**Review items:** {len(items)}"
    )
    if items:
        parts.append(_table(
            ["ID", "Sev", "Status", "Category", "Spec", "Enforced at"],
            [[i.get("id", ""), i.get("severity", ""), i.get("status", ""),
              i.get("category", ""), (i.get("spec") or "")[:60],
              ", ".join(_as_list(i.get("enforcedAt"))[:3])] for i in items],
        ))
        # Both sibling lane renderers emit this section; this one did not, so the
        # code side of every spec drift (`actual`) and the missing-layer list of
        # every unenforced flow — the whole reason the lane ran — never reached
        # business-logic-review.md. (#2467)
        parts.append(_h2("Reviewer prompts"))
        for i in items:
            parts.append(f"- **{i.get('id', '')}**: {i.get('reviewerPrompt', '')}")
    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Composability detector renderers
# ---------------------------------------------------------------------------

def _render_composability_assumptions(d: dict) -> str:
    parts: list[str] = [_h1("Return Value Assumptions")]
    summary = d.get("summary", {})
    if summary:
        parts.append(f"**Total:** {summary.get('total', 0)} ")
        parts.append(
            f"(High: {summary.get('high', 0)}, "
            f"Medium: {summary.get('medium', 0)}, "
            f"Low: {summary.get('low', 0)})"
        )
        by_handling = summary.get("byHandling", {})
        if by_handling:
            parts.append(_h2("By Handling Type"))
            parts.append(_table(
                ["Handling", "Count"],
                [[k, str(v)] for k, v in by_handling.items()],
            ))
    rva = d.get("returnValueAssumptions", [])
    if rva:
        parts.append(_h2(f"Findings ({len(rva)})"))
        parts.append(_table(
            ["File", "Line", "External Call", "Handling", "Risk", "Note"],
            [[a.get("file", ""), str(a.get("line", "")),
              a.get("externalCall", "")[:60],
              a.get("returnHandling", ""), a.get("risk", ""),
              a.get("note", "")] for a in rva],
        ))
    else:
        # "None found" alone read as a clean result even when the scan had
        # classified nothing, so the coverage sentence travels with it. (#3727)
        parts.append("\n_No return-value assumption issues found._")
        parts.append(_coverage_note(summary))
    return "\n".join(parts)


def _render_token_compatibility(d: dict) -> str:
    parts: list[str] = [_h1("Token Compatibility Matrix")]
    summary = d.get("summary", {})
    if summary:
        parts.append(
            f"**Functions analysed:** {summary.get('functionsAnalysed', 0)}  "
            f"**Fully compatible:** {summary.get('fullyCompatible', 0)}"
        )
        unsafe = summary.get("unsafeCounts", {})
        if unsafe:
            parts.append(_h2("Unsafe Counts by Check"))
            parts.append(_table(
                ["Check", "Unsafe Functions"],
                [[k, str(v)] for k, v in unsafe.items()],
            ))
    tcm = d.get("tokenCompatibilityMatrix", [])
    if tcm:
        parts.append(_h2(f"Matrix ({len(tcm)})"))
        headers = [
            "Function", "File",
            "Fee-on-Transfer", "Rebasing", "ERC-777",
            "Zero Decimals", "No-Return", "Pausable", "Blocklist",
        ]
        rows: list[list[str]] = []
        for e in tcm:
            row = [e.get("function", ""), e.get("file", "")]
            for key in (
                "feeOnTransfer", "rebasing", "erc777Callback",
                "zeroDecimals", "noReturnTransfer", "pausable", "blocklist",
            ):
                check = e.get(key, {})
                safe = check.get("safe", False)
                pat = check.get("pattern", "")
                cell = ("Y" if safe else "N") + (f" ({pat})" if pat else "")
                row.append(cell)
            rows.append(row)
        parts.append(_table(headers, rows))
    else:
        parts.append("\n_No value-moving functions found._")
    return "\n".join(parts)


def _render_read_only_reentrancy(d: dict) -> str:
    parts: list[str] = [_h1("Read-Only Reentrancy Surface Map")]
    summary = d.get("summary", {})
    if summary:
        parts.append(
            f"**Total:** {summary.get('total', 0)}  "
            f"(Critical: {summary.get('critical', 0)}, "
            f"High: {summary.get('high', 0)}, "
            f"Medium: {summary.get('medium', 0)})"
        )
        vf = summary.get("viewFunctions", [])
        if vf:
            parts.append(_h2("Affected View Functions"))
            for f in vf:
                parts.append(_bullet(f"`{f}`"))
        mf = summary.get("mutatingFunctions", [])
        if mf:
            parts.append(_h2("Mutating Functions with External Calls"))
            for f in mf:
                parts.append(_bullet(f"`{f}`"))
    ro = d.get("readOnlyReentrancy", [])
    if ro:
        parts.append(_h2(f"Findings ({len(ro)})"))
        rows: list[list[str]] = []
        for entry in ro:
            dirty = entry.get("dirtyDuring", {})
            rows.append([
                entry.get("viewFunction", ""),
                ", ".join(entry.get("readsSlots", [])),
                dirty.get("mutatingFunction", ""),
                dirty.get("externalCallInWindow", "")[:80],
                ", ".join(dirty.get("slotsModifiedBeforeCall", [])),
                ", ".join(dirty.get("slotsModifiedAfterCall", [])),
                entry.get("risk", ""),
                entry.get("note", ""),
            ])
        parts.append(_table(
            ["View Function", "Reads Slots", "Dirty During",
             "Ext Call", "Before Call", "After Call", "Risk", "Note"],
            rows,
        ))
    else:
        parts.append("\n_No read-only reentrancy surfaces found._")
    # The coverage sentence used to print under the EMPTY branch only, the same
    # half-applied shape #3727 left in the producer. A findings table is just as
    # much a claim about the target: a reader who sees three rows takes the other
    # state-writing functions for functions the scan cleared, when the scan looks
    # for the call in each function's own body and follows nothing one frame
    # down. This markdown is the copy a review lane actually reads. (#3739)
    parts.append(_coverage_note(summary))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Phase 6D — Economic Modeling
# ---------------------------------------------------------------------------

def _render_economic_modeling(d: dict) -> str:
    parts: list[str] = [_h1("Economic Modeling Report")]

    # 6D.1 Attack Profitability
    prof = d.get("attackProfitability", {})
    results = prof.get("results", [])
    parts.append(_h2(f"6D.1 Attack Profitability ({len(results)} candidates)"))
    if results:
        rows = []
        for r in results:
            rows.append([
                r.get("candidateId", ""),
                r.get("title", "")[:40],
                r.get("classification", ""),
                r.get("extractableValueUsd", ""),
                r.get("netProfitUsd", ""),
                r.get("economicSeverity", ""),
            ])
        parts.append(_table(
            ["ID", "Title", "Class", "Extractable", "Net Profit", "Econ Sev"],
            rows,
        ))
    tvl = prof.get("tvlContext", "")
    if tvl:
        parts.append(f"**TVL:** {tvl}")

    # 6D.2 Liquidation Cascade
    casc = d.get("liquidationCascade", {})
    steps = casc.get("cascadeScenarios", [])
    parts.append(_h2(f"6D.2 Liquidation Cascade ({len(steps)} steps)"))
    oracle_deps = casc.get("oracleDependencies", [])
    if oracle_deps:
        parts.append(f"**Oracle Dependencies:** {', '.join(oracle_deps)}")
    for step in steps:
        parts.append(f"- **Step {step.get('step', '')}:** {step.get('trigger', '')} leads to bad debt: {step.get('badDebtUsd', '')}")
    mitigations = casc.get("mitigations", [])
    if mitigations:
        parts.append("\n**Mitigations:**")
        parts.extend(f"  - {m}" for m in mitigations)

    # 6D.3 Governance Attack Cost
    gov = d.get("governanceAttackCost", {})
    gov_vectors = gov.get("vectors", [])
    parts.append(_h2(f"6D.3 Governance Attack Cost ({len(gov_vectors)} vectors)"))
    if gov.get("governanceToken"):
        parts.append(f"**Token:** {gov['governanceToken']} | **Quorum:** {gov.get('quorumPercent', 'unknown')}")
    parts.append(f"**Cheapest Attack:** {gov.get('cheapestAttackCostUsd', 'unknown')}")
    if gov_vectors:
        rows = []
        for v in gov_vectors:
            rows.append([
                v.get("vectorId", ""),
                v.get("description", "")[:50],
                "Yes" if v.get("flashLoanFeasible") else "No",
                v.get("extractableValueUsd", ""),
                v.get("feasibility", ""),
            ])
        parts.append(_table(
            ["ID", "Description", "Flash Loan", "Extractable", "Feasibility"],
            rows,
        ))

    # 6D.4 MEV Extraction
    mev_rep = d.get("mevExtraction", {})
    all_mev = (
        mev_rep.get("sandwichOpportunities", [])
        + mev_rep.get("frontrunOpportunities", [])
        + mev_rep.get("backrunOpportunities", [])
        + mev_rep.get("liquidationOpportunities", [])
    )
    parts.append(_h2(f"6D.4 MEV Extraction ({len(all_mev)} opportunities)"))
    parts.append(f"**Total Estimated MEV:** {mev_rep.get('totalEstimatedMevUsd', 'unknown')}")
    if mev_rep.get("sequencerRisk"):
        parts.append("**Sequencer Risk:** YES")
    slippage = mev_rep.get("slippageProtectionGaps", [])
    if slippage:
        parts.append(f"**Slippage Gaps:** {len(slippage)}")
        parts.extend(f"  - {s}" for s in slippage[:5])
    if mev_rep.get("mitigations"):
        parts.append("\n**Mitigations:**")
        parts.extend(f"  - {m}" for m in mev_rep["mitigations"])

    # 6D.5 Token Emission
    tok = d.get("tokenEmission", {})
    risks = tok.get("dilutionRisks", [])
    parts.append(_h2(f"6D.5 Token Emission ({len(risks)} risks)"))
    parts.append(f"**Sustainability:** {tok.get('rewardSustainability', 'unknown')}")
    ponzi = tok.get("ponziFlags", [])
    if ponzi:
        parts.append("**Ponzi/Dilution Flags:**")
        parts.extend(f"  - {f}" for f in ponzi[:5])
    for risk in risks:
        parts.append(f"- **[{risk.get('severity', '?').upper()}]** {risk.get('description', '')}")

    # 6D.6 ERC Properties
    erc = d.get("ercProperties", {})
    standards = erc.get("detectedStandards", [])
    harnesses = erc.get("harnesses", [])
    parts.append(_h2(f"6D.6 crytic/properties ({', '.join(standards) or 'none detected'})"))
    for h in harnesses:
        parts.append(f"- **{h.get('ercStandard', '')}:** {h.get('propertyCount', 0)} properties, harness: {_code(h.get('harnessPath', '')) or 'scaffolded'}")
    failed = erc.get("failedProperties", [])
    if failed:
        parts.append(f"**FAILED PROPERTIES:** {len(failed)}")
        for f in failed[:10]:
            parts.append(f"  - [{f.get('ercStandard', '')}] {f.get('description', '')}")
    if standards:
        parts.append("\n_Run fuzzer on harness files to execute properties._")

    # 6D.7 radCAD
    radcad = d.get("radCadSimulation", {})
    parts.append(_h2("6D.7 radCAD Simulation"))
    script = radcad.get("simulationScript", "")
    if script:
        parts.append(f"**Script:** {_code(script)}")
    params = radcad.get("sweepParameters", [])
    if params:
        parts.append(f"**Sweep Parameters:** {', '.join(p.get('name', '') for p in params)}")
    if radcad.get("criticalParameters"):
        parts.append(f"**Critical Parameters:** {', '.join(radcad['criticalParameters'])}")
    if radcad.get("sensitivityNotes"):
        parts.append(f"**Sensitivity:** {radcad['sensitivityNotes']}")
    violations = radcad.get("invariantViolationCount", 0)
    if violations:
        parts.append(f"**Invariant Violations (simulation):** {violations}")

    # 6D.8 token sink/source sweep (cadCAD / TokenSPICE)
    tss = d.get("tokenSinkSource", {})
    if tss:
        parts.append(_h2("6D.8 Token Sink/Source Sweep (cadCAD / TokenSPICE)"))
        if tss.get("cadcadScript"):
            parts.append(f"**cadCAD script:** {_code(tss['cadcadScript'])}")
        if tss.get("tokenspiceScript"):
            parts.append(f"**TokenSPICE script:** {_code(tss['tokenspiceScript'])}")
        sp = tss.get("sweepParameters", [])
        if sp:
            parts.append(
                f"**Sweep Parameters:** {', '.join(p.get('name', '') for p in sp)}")
        ran = [b for b, k in (("cadCAD", "cadcadRan"),
                              ("TokenSPICE", "tokenspiceRan")) if tss.get(k)]
        parts.append(f"**Backends run:** {', '.join(ran) or 'none (scaffold-only)'}")
        if ran:
            runway = tss.get("minRunwayPeriods", -1)
            parts.append(
                f"**Scenarios:** {tss.get('scenarios', 0)} | "
                f"**Insolvent:** {tss.get('insolventScenarios', 0)} | "
                f"**Min runway:** "
                f"{'sustainable' if runway == -1 else f'{runway} periods'}")
        if tss.get("notes"):
            parts.append(f"**Notes:** {tss['notes']}")

    notes = d.get("notes", "")
    if notes:
        parts.append(f"\n---\n**Notes:** {notes}")

    return "\n".join(parts)


def _chain_scorecard_block(d: dict) -> list[str]:
    """The chain-quality scorecard, rendered. (#3698)

    A gate nobody reads is not a gate. Every metric here was already at its
    failing value on the run that prompted it -- 0% of transitions executed,
    one finding standing as the enabler in 46 of 68 chains, edges resting on
    `material` and `that` -- and the rendered artefact showed none of them, so
    "constructed 68 exploit chain(s)" was the whole story a reader got.
    `publishable` leads, because it is the only line that answers the question
    the reader actually has.
    """
    card = d.get("scorecard") or {}
    if not card:
        return []
    parts = [_h2("Chain-quality scorecard")]
    if card.get("publishable"):
        parts.append("**Publishable:** yes, every transition was executed")
    else:
        parts.append(
            f"**Publishable:** NO. {card.get('notPublishableBecause', '')}")
    rows = [
        ["Transitions executed",
         f"{card.get('transitionsExecuted', 0)} of "
         f"{card.get('transitions', 0)}", "100% to publish"],
        ["Top finding's share as enabler",
         f"{card.get('topEnablerFinding', '') or 'n/a'} "
         f"({card.get('topEnablerShare', 0):.0%})", "< 20%"],
        ["Stopword-linked edges", str(card.get("stopwordLinkedEdges", 0)), "0"],
        ["Pool that is poc-verified",
         f"{card.get('poolPocVerified', 0)} of {card.get('poolSize', 0)}",
         "pool-restricted"],
        ["Atoms code-grounded",
         f"{card.get('atomsGrounded', False)} "
         f"({card.get('atomCount', 0)} atoms, "
         f"{card.get('atomSource', '') or 'none read'})",
         "true"],
    ]
    cov = card.get("requiresBrokenCoverage") or {}
    if cov:
        rows.append([
            "requiresBroken authored",
            f"{cov.get('requiresBrokenAuthored', 0)} of "
            f"{cov.get('pocVerified', 0)} poc-verified",
            ">= 90%",
        ])
    parts.append(_table(["Metric", "This run", "Target"], rows))
    return parts


def _render_exploit_chains(d: dict) -> str:
    chains = d.get("chains", [])
    parts: list[str] = [_h1("Chained / Multi-step Exploits")]
    parts.append(f"**Chains constructed:** {len(chains)}")
    parts += _chain_scorecard_block(d)

    for chain in chains:
        # A severity in a heading reads as a verdict. Say so in the heading when
        # the chain carries no evidence of composition at all, rather than
        # leaving it to a `rationale` line below the fold. (#3761)
        speculative = " SPECULATIVE" if chain.get("speculative") else ""
        parts.append(_h2(
            f"{chain.get('id', '')}: {chain.get('title', '')} "
            f"[{chain.get('combinedSeverity', '')}{speculative}]"
        ))
        if chain.get("combinedImpact"):
            parts.append(f"**Combined impact:** {chain['combinedImpact']}")
        if chain.get("rationale"):
            parts.append(f"_{chain['rationale']}_")
        steps = chain.get("steps", [])
        parts.append(_table(
            ["#", "Role", "Finding", "Classification", "Precondition", "Postcondition"],
            [[str(s.get("order", "")), s.get("role", ""),
              # Name the tag rather than hardcoding "candidate": a step can
              # also be `unproven`, a finding from validated-findings.json
              # whose own record says it was never demonstrated (#3763).
              s.get("findingId", "") + (
                  f" _({s.get('provenance')})_"
                  if s.get("provenance", "validated") != "validated" else ""),
              s.get("classification", ""), s.get("precondition", ""),
              s.get("postcondition", "")] for s in steps],
        ))
        if chain.get("pocScaffoldPath"):
            parts.append(f"**PoC scaffold:** `{chain['pocScaffoldPath']}`")

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_chain_verification(d: dict) -> str:
    """Render chain-verification.json (fork-verify)."""
    parts: list[str] = [_h1("Exploit-Chain Fork Verification")]
    parts.append(_kv("Fork configured", d.get("forkConfigured", False)))
    parts.append(_kv("Chain id", d.get("chainId", 0)))
    parts.append(_kv("Fork block", d.get("forkBlock")))
    parts.append(_kv("Chains reproduced on-fork", d.get("chainsVerified", 0)))
    parts.append(_kv("Chains refuted", d.get("chainsRefuted", 0)))
    parts.append(_kv("Chains undecided", d.get("chainsUndecided", 0)))
    for v in d.get("verifications", []) or []:
        status = "REPRODUCED" if v.get("reproduced") else v.get("status", "")
        parts.append(_h2(f"Chain [{status}]"))
        if v.get("reason"):
            parts.append(f"_{v['reason']}_")
        if v.get("command"):
            parts.append(f"**Command:** `{v['command']}`")
        for step in v.get("steps", []) or []:
            parts.append(_bullet(
                f"{step.get('findingId', '')} "
                f"({step.get('status', '')}) {step.get('title', '')}"))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_optimal_exploit_chains(d: dict) -> str:
    """Render optimal-exploit-chains.json (#2011)."""
    parts: list[str] = [_h1("Optimal Exploit-Chain Composition (ASP / clingo)")]
    parts.append(_kv("Status", d.get("status", "")))
    parts.append(_kv("Solver", d.get("solver", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(_kv("Findings considered", d.get("findingsConsidered", 0)))
    # A pool of N reads differently once you know what was kept out of it, and
    # the count belongs next to it rather than only in the JSON. (#3765)
    held_out = d.get("excludedNodes") or []
    if held_out:
        parts.append(_kv(
            "Held out of the pool",
            f"{len(held_out)} finding(s): refuted, informational or discarded "
            f"by validated_findings"))
    parts.append(_kv("Objective (escalation impact)", d.get("objectiveImpact", 0)))
    # The census is what tells a reader whether an empty chain list is a verdict
    # or an empty search space, so it is rendered next to the count rather than
    # left in the JSON. (#3490)
    cm = d.get("capabilityModel") or {}
    if cm:
        parts.append(_kv("Admissible transitions searched",
                         cm.get("admissibleTransitions", 0)))
        parts.append(_kv(
            "Capability model",
            f"{cm.get('capabilityAtoms', 0)} atoms, "
            f"{cm.get('baselineCapabilities', 0)} baseline, "
            f"{cm.get('findingsStatingPreconditions', 0)} finding(s) state a "
            f"precondition"))
        # WHICH SUBSTRATE produced those numbers. A census over prose atoms and
        # one over the target's own identifiers are not comparable, and
        # printing them in the same shape without saying which is what let
        # "1981 atoms, 0 transitions" read as a measurement. (#3693)
        parts.append(_kv(
            "Atom substrate",
            "the target's own identifiers and invariant ids"
            if cm.get("atomsGrounded") else
            "TOKENISED FROM PROSE -- no target tree was read, so these chains "
            "are not graded"))
    parts += _chain_scorecard_block(d)

    for chain in d.get("chains", []) or []:
        parts.append(_h2(
            f"{chain.get('id', '')}: {chain.get('title', '')} "
            f"[{chain.get('combinedSeverity', '')}]"))
        if chain.get("rationale"):
            parts.append(f"_{chain['rationale']}_")
        parts.append(_table(
            ["#", "Role", "Finding", "Classification", "Precondition", "Postcondition"],
            [[str(s.get("order", "")), s.get("role", ""), s.get("findingId", ""),
              s.get("classification", ""), s.get("precondition", ""),
              s.get("postcondition", "")] for s in chain.get("steps", [])],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_profitability_ledger(d: dict) -> str:
    entries = d.get("entries", []) or []
    unit = d.get("unit", "USD")
    parts: list[str] = [_h1("Profitability Ledger: attack cost vs attack profit")]
    parts.append(
        f"**Rows:** {len(entries)}  |  **Flagged:** {d.get('flaggedCount', 0)}  "
        f"|  **Undetermined:** {d.get('undeterminedCount', 0)}  "
        f"|  **Safety factor:** {d.get('safetyFactor', 1.0)}  |  **Unit:** {unit}"
    )

    rows: list[list[str]] = []
    for e in entries:
        # Three states, not two: a row that was never priced must not render as
        # "no", which reads as a measured "not profitable". (#3690)
        if not e.get("determined", True):
            flag = "undetermined"
        else:
            flag = "⚠️ yes" if e.get("flagged") else "no"
        rows.append([
            e.get("assumption", ""),
            f"{e.get('attackCost', 0):,.2f}",
            f"{e.get('attackProfit', 0):,.2f}",
            f"{e.get('margin', 0):,.2f}",
            e.get("confidence", ""),
            flag,
        ])
    parts.append(_table(
        ["Assumption", f"Cost ({unit})", f"Profit ({unit})", "Margin", "Conf.", "Flagged"],
        rows,
    ))

    ran = d.get("estimatorsRun", []) or []
    if ran:
        parts.append(f"**Estimators run:** {', '.join(ran)}")

    lims = d.get("coverageLimitations", []) or []
    if lims:
        parts.append(_h2("Coverage limitations"))
        parts.append(_list_items(lims))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_economic_optimum(d: dict) -> str:
    """Render economic-optimum.json (#2012)."""
    unit = d.get("unit", "USD")
    parts: list[str] = [_h1("Optimal Attack Portfolio (clingo knapsack)")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(
        f"**Net profit:** {d.get('totalNetProfitUsd', 0):,.0f} {unit}  |  "
        f"**Capital used:** {d.get('capitalUsedUsd', 0):,.0f} / "
        f"{d.get('capitalBudgetUsd', 0):,.0f} {unit}  |  "
        f"**Attacks considered:** {d.get('attacksConsidered', 0)}")
    parts.append(_table(
        ["Assumption", f"Cost ({unit})", f"Profit ({unit})", "Margin", "Flash-loan",
         f"Upfront ({unit})"],
        [[e.get("assumption", ""), f"{e.get('attackCost', 0):,.0f}",
          f"{e.get('attackProfit', 0):,.0f}", f"{e.get('margin', 0):,.0f}",
          "yes" if e.get("flashLoan") else "no", f"{e.get('upfrontUsd', 0):,.0f}"]
         for e in d.get("selectedAttacks", []) or []],
    ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_economic_attack_paths(d: dict) -> str:
    paths = d.get("paths", []) or []
    unit = d.get("unit", "USD")
    parts: list[str] = [_h1("Economic Attack-Path Search")]
    parts.append(
        f"**Profitable paths:** {d.get('profitableCount', 0)}  "
        f"|  **Max severity:** {d.get('maxSeverity', 'info')}  |  **Unit:** {unit}"
    )

    rows: list[list[str]] = []
    for p in paths:
        c = p.get("costs", {}) or {}
        costs = (
            f"fee {c.get('flashLoanFeeUsd', 0):,.0f} / gas {c.get('gasUsd', 0):,.0f} "
            f"/ slip {c.get('slippageUsd', 0):,.0f}"
        )
        rows.append([
            p.get("pattern", ""),
            p.get("severity", ""),
            f"{p.get('grossProfitUsd', 0):,.0f}",
            costs,
            f"{p.get('netProfitUsd', 0):,.0f}",
            f"{p.get('optimalSizeUsd', 0):,.0f}",
            p.get("confidence", ""),
        ])
    parts.append(_table(
        ["Pattern", "Severity", f"Gross ({unit})", "Costs", f"Net ({unit})",
         f"Size ({unit})", "Conf."],
        rows,
    ))

    considered = d.get("patternsConsidered", []) or []
    if considered:
        parts.append(f"**Patterns considered:** {', '.join(considered)}")

    lims = d.get("coverageLimitations", []) or []
    if lims:
        parts.append(_h2("Coverage limitations"))
        parts.append(_list_items(lims))

    parts.append(_notes(d))
    return "\n".join(parts)


def _render_author_field_tasks(d: dict) -> str:
    tasks = d.get("tasks", []) or []
    parts: list[str] = [_h1("Author-Field Drafting Tasks (6C, MCP prepare)")]
    parts.append(f"**Tasks:** {d.get('taskCount', 0)} finding(s) with empty author fields")
    rows = [[t.get("findingId", ""), t.get("title", ""), t.get("classification", ""),
             ", ".join(t.get("targetFields", []))] for t in tasks]
    parts.append(_table(["Finding", "Title", "Class", "Fields to draft"], rows))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_author_field_proposals(d: dict) -> str:
    applied = d.get("applied", []) or []
    skipped = d.get("skipped", []) or []
    parts: list[str] = [_h1("Author-Field Proposals Applied (6C, MCP apply)")]
    parts.append(f"**Applied:** {d.get('appliedCount', 0)}  |  **Skipped:** {len(skipped)}")
    # Show the replaced fields in their own column. A correction that reads as
    # an ordinary fill in the rendered receipt defeats the point of keeping the
    # prior value at all. (#3719)
    rows = [[a.get("findingId", ""), ", ".join(a.get("filledFields", []) or []),
             ", ".join(a.get("replacedFields", []) or [])] for a in applied]
    parts.append(_table(["Finding", "Fields filled", "Fields replaced"], rows))
    if skipped:
        parts.append(_h2("Skipped (already authored / unknown)"))
        parts.append(_list_items([
            f"{s.get('findingId', '')}{('.' + s['field']) if s.get('field') else ''}: {s.get('reason', '')}"
            for s in skipped
        ]))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_finding_proposal_tasks(d: dict) -> str:
    tasks = d.get("tasks", []) or []
    parts: list[str] = [_h1("Finding-Proposal Tasks (4C, MCP prepare)")]
    parts.append(f"**Tasks:** {d.get('taskCount', 0)} review lead(s) for the agent")
    rows = [[t.get("kind", ""), t.get("target", ""), t.get("objective", ""),
             str(t.get("priority", 0))] for t in tasks]
    parts.append(_table(["Kind", "Target", "Objective", "Priority"], rows))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_finding_proposals_applied(d: dict) -> str:
    added = d.get("findingsAdded", []) or []
    sites = d.get("sitesAdded", []) or []
    skipped = d.get("skipped", []) or []
    parts: list[str] = [_h1("Finding Proposals Applied (4C, MCP apply)")]
    parts.append(
        f"**Added:** {d.get('addedCount', 0)} "
        f"({len(added)} finding(s), {len(sites)} site(s))  |  "
        f"**Skipped:** {len(skipped)}"
    )
    rows = [[a.get("id", ""), a.get("title", ""),
             f"{a.get('file', '')}:{a.get('line', '')}"] for a in added]
    parts.append(_table(["ID", "Title", "Location"], rows))
    if skipped:
        parts.append(_h2("Skipped (already confirmed)"))
        parts.append(_list_items([
            f"{s.get('title', '')} ({s.get('file', '')}:{s.get('line', '')}): {s.get('reason', '')}"
            for s in skipped
        ]))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_proposal_tasks(d: dict, title: str, cols: list[str], keys: list[str]) -> str:
    tasks = d.get("tasks", []) or []
    parts: list[str] = [_h1(title)]
    parts.append(f"**Tasks:** {d.get('taskCount', 0)} for the connected agent")
    rows = [[str(t.get(k, "")) for k in keys] for t in tasks]
    parts.append(_table(cols, rows))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_applied(d: dict, title: str) -> str:
    applied = d.get("applied", []) or d.get("verdicts", []) or []
    skipped = d.get("skipped", []) or []
    parts: list[str] = [_h1(title)]
    parts.append(f"**Applied:** {d.get('appliedCount', len(applied))}  |  "
                 f"**Skipped:** {len(skipped)}")
    rows = [[str(a.get("findingId", a.get("id", ""))),
             ", ".join(a.get("setKeys", a.get("filledFields", [])))
             or a.get("rootCauseVerdict", "")] for a in applied]
    parts.append(_table(["Item", "Result"], rows))
    if skipped:
        parts.append(_h2("Skipped"))
        parts.append(_list_items([
            f"{s.get('findingId', s.get('id', ''))}: {s.get('reason', '')}"
            for s in skipped
        ]))
    parts.append(_notes(d))
    return "\n".join(parts)


def _render_severity_decision_tasks(d: dict) -> str:
    return _render_proposal_tasks(
        d, "Severity-Decision Tasks (7C, MCP prepare)",
        ["Finding", "Title", "Fields"], ["findingId", "title", "targetFields"])


def _render_severity_decisions_applied(d: dict) -> str:
    return _render_applied(d, "Severity Decisions Applied (7C, MCP apply)")


def _render_report_writeup_tasks(d: dict) -> str:
    return _render_proposal_tasks(
        d, "Report-Writeup Tasks (8C, MCP prepare)",
        ["Item", "Kind", "Fields"], ["id", "kind", "targetFields"])


def _render_report_writeups_applied(d: dict) -> str:
    return _render_applied(d, "Report Writeups Applied (8C, MCP apply)")


def _render_rootcause_verdict_tasks(d: dict) -> str:
    return _render_proposal_tasks(
        d, "Fix-Review Tasks (9, MCP prepare)",
        ["Finding", "Commit", "Fields"], ["findingId", "commitHash", "targetFields"])


def _render_rootcause_verdicts(d: dict) -> str:
    verdicts = d.get("verdicts", []) or []
    parts: list[str] = [_h1("Root-Cause Fix Verdicts (9, MCP apply)")]
    parts.append(f"**Verdicts recorded:** {len(verdicts)}  |  "
                 f"**New this run:** {d.get('appliedCount', 0)}")
    rows = [[v.get("findingId", ""), v.get("rootCauseVerdict", ""),
             v.get("rootCauseRationale", "")] for v in verdicts]
    parts.append(_table(["Finding", "Verdict", "Rationale"], rows))
    parts.append(_notes(d))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Renderer registry
# ---------------------------------------------------------------------------

def _fork_delta_caveats(d: dict) -> list[str]:
    """What the fork-delta artefact says about its own limits, for the .md.

    The coverage limitation and the upstreams the tree names itself: on a target
    whose real lineage is outside the registry, the self-declared list is the
    only lead the tool has, and the limitation's instruction ("diff them by
    hand") is unactionable without it.
    """
    out: list[str] = []
    if d.get("coverageLimitation"):
        out.append(f"\n> Coverage limitation: {d['coverageLimitation']}")
    declared = _as_list(d.get("selfDeclaredUpstreams"))
    if declared:
        out.append(_h2("Upstreams the tree declares itself"))
        out.append(_table(
            ["Upstream", "Declared in"],
            [[
                str(u.get("repo", "")),
                ", ".join(str(p) for p in _as_list(u.get("declaredIn"))[:5]),
            ] for u in declared if isinstance(u, dict)],
        ))
    return out


def _render_fork_delta(d: dict) -> str:
    parts: list[str] = [_h1("Fork-Delta Review Queue")]
    forks = d.get("forks", []) or []
    if not forks:
        # Rendering the empty case as one flat sentence undid the whole point of
        # `coverageLimitation`. Matching runs against a four-entry CURATED
        # registry, so "no forks" is a corpus miss (#3311) — and the JSON says
        # so, at length, in the field this renderer dropped. The .md is the half
        # a reader skims, and "_No forks of known upstreams identified._" alone
        # is precisely the verified-clean reading that #3311/#3503/#3833 each
        # went to trouble to prevent on the JSON side.
        parts.append("\n_No forks of known upstreams identified._")
        parts.extend(_fork_delta_caveats(d))
        return "\n".join(parts)

    parts.append(f"**Forks identified:** {len(forks)}")
    parts.extend(_fork_delta_caveats(d))

    frows: list[list[str]] = []
    for f in forks:
        frows.append([
            f.get("contract", ""),
            f"{f.get('forkBase', '')}@{f.get('version', '')}",
            f.get("baseContract", ""),
            str(f.get("confidence", "")),
            f"{f.get('matchedSelectors', '')}/{f.get('baseSelectors', '')}",
            "yes" if f.get("snapshotAvailable") else "no",
        ])
    parts.append(_h2("Identified Forks"))
    parts.append(_table(
        ["Contract", "Base", "Base Contract", "Confidence", "Selectors", "Snapshot"],
        frows,
    ))

    hunks = [h for f in forks for h in (f.get("changedHunks") or [])]
    hunks.sort(key=lambda h: (
        -float(h.get("score", 0) or 0), h.get("file", ""), h.get("startLine", 0),
    ))
    parts.append(_h2("Prioritised Review Queue"))
    if hunks:
        rows: list[list[str]] = []
        for h in hunks:
            loc = f"{h.get('file', '')}:{h.get('startLine', '')}-{h.get('endLine', '')}"
            rows.append([
                loc,
                h.get("kind", ""),
                ", ".join(h.get("riskTags", []) or []),
                str(h.get("score", "")),
            ])
        parts.append(_table(["Location", "Kind", "Risk Tags", "Score"], rows))
    else:
        parts.append(
            "\n_Forks identified but no vendored base snapshot to diff against; "
            "add a base snapshot to populate the queue._"
        )
    return "\n".join(parts)


def _render_reaudit_delta(d: dict) -> str:
    parts: list[str] = [_h1("Incremental Re-Audit Delta")]
    scope = d.get("scope", {}) or {}
    counts = d.get("counts", {}) or {}

    ref = scope.get("baselineRef", "")
    if ref:
        parts.append(f"**Baseline:** `{ref}`")
    changed = scope.get("changedFiles", []) or []
    dependents = scope.get("dependents", []) or []
    parts.append(
        f"**Re-audit scope:** {len(changed)} changed file(s)"
        f" + {len(dependents)} dependent(s)"
    )

    parts.append(_h2("Summary"))
    parts.append(_table(
        ["New", "Changed", "Still-Open", "Newly-Fixed", "Carried Forward"],
        [[
            str(counts.get("new", 0)),
            str(counts.get("changed", 0)),
            str(counts.get("stillOpen", 0)),
            str(counts.get("newlyFixed", 0)),
            str(counts.get("carriedForward", 0)),
        ]],
    ))

    new = d.get("new", []) or []
    if new:
        parts.append(_h2(f"New ({len(new)})"))
        parts.extend(_bullet(fid) for fid in new)

    changed_f = d.get("changed", []) or []
    if changed_f:
        parts.append(_h2(f"Changed ({len(changed_f)})"))
        rows = [[
            c.get("id", ""),
            f"{c.get('from', {}).get('status', '')} to {c.get('to', {}).get('status', '')}",
            f"{c.get('from', {}).get('severity', '')} to {c.get('to', {}).get('severity', '')}",
        ] for c in changed_f]
        parts.append(_table(["Finding", "Status", "Severity"], rows))

    newly_fixed = d.get("newlyFixed", []) or []
    if newly_fixed:
        parts.append(_h2(f"Newly-Fixed ({len(newly_fixed)})"))
        parts.extend(_bullet(fid) for fid in newly_fixed)

    still_open = d.get("stillOpen", []) or []
    if still_open:
        parts.append(_h2(f"Still-Open ({len(still_open)})"))
        parts.extend(_bullet(fid) for fid in still_open)

    return "\n".join(parts)


def _render_checklist(d: dict) -> str:
    parts: list[str] = [_h1("Protocol-Specific Review Checklist")]
    items = d.get("items", []) or []
    if not items:
        parts.append("\n_No historical-findings patterns matched this run._")
        return "\n".join(parts)

    counts = d.get("counts", {}) or {}
    parts.append(
        f"**{len(items)} items** "
        f"(High: {counts.get('high', 0)}, Medium: {counts.get('medium', 0)}, "
        f"Low: {counts.get('low', 0)}, Info: {counts.get('info', 0)})"
    )

    for sev in ("high", "medium", "low", "info"):
        group = [it for it in items if it.get("severity") == sev]
        if not group:
            continue
        parts.append(_h2(f"{sev.upper()} ({len(group)})"))
        for it in group:
            sites = it.get("sites", []) or []
            loc = ""
            if sites:
                s = sites[0]
                loc = f" - {s.get('file', '')}:{s.get('line', '')}"
                if len(sites) > 1:
                    loc += f" (+{len(sites) - 1} more)"
            parts.append(f"- [ ] {it.get('title', '')}{loc}")
            for pre in it.get("preconditions", []) or []:
                parts.append(f"    - {pre}")
    return "\n".join(parts)


def _render_skeleton(d: dict) -> str:
    """The skeleton artifact renders to the signature-level source view itself —
    a header with the reduction stats, then the elided source. This is the
    token-cheap thing an agent reads *instead of* the raw contracts."""
    t = d.get("totals", {}) if isinstance(d.get("totals"), dict) else {}
    header = (
        f"# Source skeleton: {t.get('files', 0)} file(s), "
        f"{t.get('skeletonLines', 0)}/{t.get('originalLines', 0)} lines "
        f"({t.get('reductionPct', 0)}% smaller)\n\n"
        "Signatures + NatSpec + declarations only; function/modifier bodies are\n"
        "elided as `{ /* N lines */ }`. Read the full body of a specific function\n"
        "from the real source only when you need it.\n\n```solidity\n"
    )
    return header + str(d.get("skeleton", "")) + "\n```\n"


def _render_invariant_discharge(d: dict) -> str:
    """Render invariant-discharge.json (#2014)."""
    parts: list[str] = [_h1("Static Invariant Discharge (z3)")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(
        f"**Machine-checkable:** {d.get('machineCheckable', 0)}  |  "
        f"**Tautology:** {d.get('tautologies', 0)}  |  "
        f"**Contradiction:** {d.get('contradictions', 0)}  |  "
        f"**Contingent:** {d.get('contingent', 0)}  |  "
        f"**Unparsed:** {d.get('unparsed', 0)}")
    if d.get("interfaceContracts"):
        parts.append(
            f"**Callee guarantees used:** {d.get('interfaceContracts', 0)}  |  "
            f"**Assumption-entailed:** {d.get('assumptionEntailed', 0)}  |  "
            f"**Assumption-refuted:** {d.get('assumptionRefuted', 0)}")
    parts.append(_table(
        ["Id", "Family", "Verdict", "Degenerate", "Expression", "CHC",
         "Rests on"],
        [[v.get("id", ""), v.get("family", ""), v.get("verdict", ""),
          "⚠️ yes" if v.get("degenerate") else "no", v.get("expression", ""),
          v.get("preservation", ""), ", ".join(v.get("assumptions") or [])]
         for v in d.get("verdicts", []) or []],
    ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_interface_contracts(d: dict) -> str:
    """Render interface-contracts.json (#3364)."""
    parts: list[str] = [_h1("Interface Contracts (assume-guarantee)")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(
        f"**Internal callees:** {d.get('internalCallees', 0)}  |  "
        f"**External:** {d.get('externalCallees', 0)}  |  "
        f"**Unresolved:** {d.get('unresolvedCallees', 0)}  |  "
        f"**Discharged:** {d.get('discharged', 0)}  |  "
        f"**Violated:** {d.get('violated', 0)}  |  "
        f"**Residual:** {d.get('residual', 0)}")

    status_by_id = {
        str(v.get("contractId", "")): v
        for v in _as_list(d.get("discharges")) if isinstance(v, dict)
    }
    contracts = [c for c in _as_list(d.get("contracts")) if isinstance(c, dict)]
    parts.append(_h2("Contracts"))
    parts.append(_table(
        ["Id", "Component", "Callee", "Assume", "Guarantee", "Verdict"],
        [[c.get("id", ""), c.get("component", ""), c.get("calleeKind", ""),
          c.get("assume", ""),
          (c.get("guarantee") or {}).get("predicate", ""),
          status_by_id.get(str(c.get("id", "")), {}).get("status", "")]
         for c in contracts],
    ))

    violated = [f for f in _as_list(d.get("findings")) if isinstance(f, dict)]
    if violated:
        parts.append(_h2(f"Findings ({len(violated)})"))
        parts.append(_table(
            ["Id", "Component", "Location", "Description"],
            [[f.get("id", ""), f.get("component", ""), f.get("location", ""),
              f.get("description", "")] for f in violated],
        ))

    residual = [
        r for r in _as_list(d.get("residualTrustAssumptions")) if isinstance(r, dict)
    ]
    if residual:
        parts.append(_h2(f"Residual Trust Assumptions ({len(residual)})"))
        parts.append(_table(
            ["Id", "Component", "Assume", "Why it is undischargeable"],
            [[r.get("id", ""), r.get("component", ""), r.get("assume", ""),
              r.get("reason", "")] for r in residual],
        ))

    guarantees = [
        g for g in _as_list(d.get("calleeGuarantees")) if isinstance(g, dict)
    ]
    if guarantees:
        parts.append(_h2(f"Callee Guarantees (cross-call transition model, {len(guarantees)})"))
        parts.append(_table(
            ["Term", "Kind", "Bound", "Preserves", "Origin"],
            [[g.get("term", ""), g.get("kind", ""),
              (f"[{g.get('lo')}, {g.get('hi')}]"
               if g.get("lo") is not None or g.get("hi") is not None else ""),
              ", ".join(g.get("preserves") or []), g.get("origin", "")]
             for g in guarantees],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_bridge_contracts(d: dict) -> str:
    """Render bridge-interface-contracts.json (#3366)."""
    parts: list[str] = [_h1("Bridge Interface (assume-guarantee pair)")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    parts.append(_kv(
        "Emitting handler in the audited tree",
        "yes" if d.get("sourceSideAudited") else
        "no, so every source guarantee is claimed rather than confirmed"))
    parts.append(
        f"**Covered:** {d.get('covered', 0)}  |  **Gaps:** {d.get('gaps', 0)}")

    pairs = [p for p in _as_list(d.get("pairs")) if isinstance(p, dict)]
    parts.append(_h2("Pairs"))
    parts.append(_table(
        ["Id", "Field", "Destination assumes", "Source guarantees", "Covered",
         "Disposition"],
        [[p.get("id", ""), p.get("field", ""), p.get("destinationAssume", ""),
          p.get("sourceGuarantee", "") or p.get("evidence", ""),
          "yes" if p.get("covered") else "no", p.get("disposition", "")]
         for p in pairs],
    ))

    findings = [f for f in _as_list(d.get("findings")) if isinstance(f, dict)]
    if findings:
        parts.append(_h2(f"Findings ({len(findings)})"))
        parts.append(_table(
            ["Id", "Field", "Description"],
            [[f.get("id", ""), f.get("component", ""), f.get("description", "")]
             for f in findings],
        ))

    residual = [
        r for r in _as_list(d.get("residualTrustAssumptions")) if isinstance(r, dict)
    ]
    if residual:
        parts.append(_h2(f"Residual Cross-Chain Trust Assumptions ({len(residual)})"))
        parts.append(_table(
            ["Id", "Component", "Assume", "Why it is undischargeable"],
            [[r.get("id", ""), r.get("component", ""), r.get("assume", ""),
              r.get("reason", "")] for r in residual],
        ))

    witnesses = [str(w) for w in _as_list(d.get("witnessScenarios"))]
    if witnesses:
        parts.append(_h2("Witness scenarios handed to the two-instance harness"))
        for w in witnesses:
            parts.append(f"- {w}")
        parts.append("")
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_invariant_derivation(d: dict) -> str:
    """Render invariant-derivation.json (#1986)."""
    out = [_h1("Invariant / Harness Derivation")]
    status = d.get("status", "")
    out.append(_kv("Status", status))
    out.append(_kv("Ruleset", d.get("rulesetVersion", "")))
    out.append(_kv("Fact sources", ", ".join(d.get("factSources") or [])))
    out.append(_kv("Facts extracted", d.get("factsExtracted", 0)))
    out.append(_kv("Contracts", ", ".join(d.get("contractsAnalyzed") or [])))
    out.append(_kv("Machine-checkable", d.get("machineCheckableCount", 0)))
    out.append(_kv("Descriptive", d.get("descriptiveCount", 0)))

    invs = d.get("candidateInvariants") or []
    out.append(_h2("Candidate invariants (ranked)"))
    rows = [
        [
            str(i.get("severity", "")),
            i.get("contract", ""),
            i.get("id", ""),
            i.get("family", ""),
            "✓" if i.get("machineCheckable") else "",
            i.get("expression") or i.get("description", ""),
            "; ".join(i.get("preconditions") or []),
        ]
        for i in invs
    ]
    out.append(_table(
        ["Sev", "Contract", "Template", "Family", "MC", "Expression / description",
         "Preconditions (why)"],
        rows,
    ))

    harnesses = d.get("candidateHarnesses") or []
    out.append(_h2("Candidate harness skeletons"))
    out.append(_table(
        ["Contract", "Skeleton", "Engine", "Rationale"],
        [[h.get("contract", ""), h.get("skeleton", ""), h.get("engine", ""),
          h.get("rationale", "")] for h in harnesses],
    ))
    if d.get("notes"):
        out.append(_h2("Notes"))
        out.append(d["notes"])
    return "\n".join(x for x in out if x) + "\n"


def _render_correlation(d: dict) -> str:
    """Render correlation.json (#1987/#2018)."""
    out = [_h1("Cross-phase Correlation / Triage Promotion")]
    out.append(_kv("Status", d.get("status", "")))
    out.append(_kv("Findings analyzed", d.get("findingsAnalyzed", 0)))
    out.append(_kv("Promoted", d.get("promotedCount", 0)))
    out.append(_kv("Needs review", d.get("needsReviewCount", 0)))
    out.append(_kv("Blocked", d.get("blockedCount", 0)))

    for label, key in (
        ("Promoted", "promoted"),
        ("Needs review", "needsReview"),
        ("Blocked", "blocked"),
    ):
        entries = d.get(key) or []
        out.append(_h2(f"{label} ({len(entries)})"))
        out.append(_table(
            ["Id", "Detector", "File", "Why (provenance)"],
            [[e.get("id", ""), e.get("detector", ""), e.get("file", ""),
              "; ".join(e.get("why") or [])] for e in entries],
        ))
    if d.get("notes"):
        out.append(_h2("Notes"))
        out.append(d["notes"])
    return "\n".join(x for x in out if x) + "\n"


def _render_taint_scan(d: dict) -> str:
    """Render taint.json (#1988/#2018)."""
    out = [_h1("Inter-procedural Taint (source to sink)")]
    out.append(_kv("Status", d.get("status", "")))
    out.append(_kv("Tool", d.get("tool", "")))
    if d.get("skippedReason"):
        out.append(_kv("Skipped", d.get("skippedReason", "")))
    out.append(_kv("Flows", d.get("flowCount", 0)))

    flows = d.get("flows") or []
    out.append(_h2("Flagged flows"))
    out.append(_table(
        ["Variable", "Sink", "Path (facts)"],
        [[f.get("variable", ""), f.get("sink", ""), " to ".join(f.get("path") or [])]
         for f in flows],
    ))
    if d.get("notes"):
        out.append(_h2("Notes"))
        out.append(d["notes"])
    return "\n".join(x for x in out if x) + "\n"


def _render_monitor_patterns(d: dict) -> str:
    """Render monitor-patterns.json — the audit's properties as CEP patterns.

    The per-origin table comes first because it answers the question a reader
    opens this with: did BOTH lowerings run. A single top-level status could not
    say that, and "the invariants had no expression" reading as "this protocol
    needs no monitors" is the exact mistake this artifact exists to prevent.
    (#3367)
    """
    parts: list[str] = [_h1("Runtime Monitor Patterns")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    sources = _as_list(d.get("sources"))
    if sources:
        parts.append(_h2("Sources"))
        parts.append(_table(
            ["Origin", "Status", "Records read", "Monitors", "Not lowerable",
             "Reason"],
            [[s.get("origin", ""), s.get("status", ""), str(s.get("read", 0)),
              str(s.get("lowered", 0)), str(s.get("unlowered", 0)),
              s.get("skippedReason", "")] for s in sources],
        ))
    patterns = _as_list(d.get("patterns"))
    if patterns:
        parts.append(_h2("Patterns"))
        parts.append(_table(
            ["Id", "Name", "Origin", "Source", "Severity", "Pattern"],
            [[p.get("id", ""), p.get("name", ""), p.get("origin", ""),
              p.get("sourceId", ""), p.get("severity", ""), p.get("dsl", "")]
             for p in patterns],
        ))
    skipped = _as_list(d.get("skipped"))
    if skipped:
        parts.append(_h2("Not lowered to a monitor"))
        parts.append(_table(
            ["Origin", "Source", "Property", "Why"],
            [[s.get("origin", ""), s.get("sourceId", ""), s.get("source", ""),
              s.get("reason", "")] for s in skipped],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)


def _render_compiled_monitors(d: dict) -> str:
    """Render compiled-monitors.json — the patterns as deployable configs. (#3367)"""
    parts: list[str] = [_h1("Compiled Runtime Monitors")]
    parts.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        parts.append(_kv("Skipped", d["skippedReason"]))
    monitors = _as_list(d.get("monitors"))
    parts.append(
        f"**Configurations:** {len(monitors)} | "
        f"**Patterns:** {d.get('patternsRead', 0)} | "
        f"**Backends:** {', '.join(str(b) for b in _as_list(d.get('backends')))} | "
        f"**Stateful handlers:** {d.get('statefulHandlers', 0)}"
    )
    deployability = _as_list(d.get("deployability"))
    if deployability:
        parts.append(_h2("Deployability"))
        parts.append(_table(
            ["Backend", "Credential", "Configured", "Note"],
            [[b.get("backend", ""), b.get("credentialEnv", ""),
              "yes" if b.get("configured") else "no",
              b.get("skippedReason", "")] for b in deployability],
        ))
    if monitors:
        parts.append(_h2("Configurations"))
        parts.append(_table(
            ["Id", "Pattern", "Backend", "Name", "Severity", "Deployable",
             "Stateful", "Notes"],
            [[m.get("id", ""), m.get("patternId", ""), m.get("backend", ""),
              m.get("name", ""), m.get("severity", ""),
              "yes" if m.get("deployable") else "no",
              "yes" if m.get("handler") else "no",
              "; ".join(str(n) for n in _as_list(m.get("notes")))]
             for m in monitors],
        ))
    unlowered = _as_list(d.get("unlowered"))
    if unlowered:
        parts.append(_h2("Not compiled"))
        parts.append(_table(
            ["Origin", "Source", "Pattern", "Why"],
            [[u.get("origin", ""), u.get("sourceId", ""), u.get("source", ""),
              u.get("reason", "")] for u in unlowered],
        ))
    parts.append(_notes(d))
    return "\n".join(x for x in parts if x)
def _render_solql(d: dict) -> str:
    """Render solql.json (#3367, #2067).

    The per-detector roll-up comes first and lists every detector, including the
    ones that derived nothing: a report that shows only the detectors that fired
    cannot tell "this query matched no function" from "this query never ran".
    """
    out = [_h1("SolQL Declarative Detectors")]
    out.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        out.append(_kv("Skipped", d["skippedReason"]))
    out.append(
        f"**Files:** {d.get('filesAnalyzed', 0)} | "
        f"**Functions:** {d.get('functionsAnalyzed', 0)} | "
        f"**Findings:** {d.get('findingCount', 0)}"
    )
    detectors = _as_list(d.get("detectors"))
    if detectors:
        out.append(_h2("Detectors"))
        out.append(_table(
            ["Detector", "Findings", "Functions"],
            [[t.get("detector", ""), str(t.get("findings", 0)),
              ", ".join(_as_list(t.get("functions"))) or "none"]
             for t in detectors],
        ))
    findings = _as_list(d.get("findings"))
    if findings:
        out.append(_h2("Findings, with the facts each rule fired on"))
        out.append(_table(
            ["Id", "Detector", "Function", "File", "Line", "Severity",
             "Confidence", "Derived from"],
            [[f.get("id", ""), f.get("detector", ""), f.get("function", ""),
              f.get("file", ""), str(f.get("line", 0)), f.get("severity", ""),
              f.get("confidence", ""),
              "; ".join(_as_list(f.get("because")))] for f in findings],
        ))
    out.append(_notes(d))
    return "\n".join(x for x in out if x)


def _render_negative_space(d: dict) -> str:
    """Render negative-space.json (#3367, #2071)."""
    out = [_h1("Missing-Mechanism Family")]
    out.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        out.append(_kv("Skipped", d["skippedReason"]))
    out.append(
        f"**Files:** {d.get('filesAnalyzed', 0)} | "
        f"**Facts:** {d.get('factCount', 0)} | "
        f"**Defects:** {d.get('defectCount', 0)}"
    )
    if d.get("coverageLimitation"):
        out.append(f"> Coverage limitation: {d['coverageLimitation']}")
    kinds = _as_list(d.get("kinds"))
    if kinds:
        out.append(_h2("Rules"))
        out.append(_table(
            ["Kind", "Rule", "Defects"],
            [[k.get("kind", ""), k.get("predicate", ""), str(k.get("defects", 0))]
             for k in kinds],
        ))
    defects = _as_list(d.get("defects"))
    if defects:
        out.append(_h2("Defects, with the facts each rule fired on"))
        out.append(_table(
            ["Id", "Kind", "Subject", "File", "Line", "Severity", "What is absent",
             "Derived from"],
            [[x.get("id", ""), x.get("kind", ""), x.get("subject", ""),
              x.get("file", ""), str(x.get("line", 0)), x.get("severity", ""),
              x.get("message", ""),
              "; ".join(_as_list(x.get("because")))] for x in defects],
        ))
    out.append(_notes(d))
    return "\n".join(x for x in out if x)


def _render_rule_equivalence(d: dict) -> str:
    """Render rule-equivalence.json (#3367, #2078)."""
    out = [_h1("Datalog Rule Equivalence")]
    out.append(_kv("Status", d.get("status", "")))
    if d.get("skippedReason"):
        out.append(_kv("Skipped", d["skippedReason"]))
    out.append(
        f"**Backend:** {d.get('backend', '')} | "
        f"**Packs:** {d.get('packsChecked', 0)} | "
        f"**Agreeing:** {d.get('packsAgreeing', 0)} | "
        f"**Failing:** {d.get('packsFailing', 0)}"
    )
    if not d.get("souffleAvailable"):
        out.append(
            "> The souffle binary is absent, so the packs were checked against "
            "their goldens only and the two backends were not diffed."
        )
    packs = _as_list(d.get("packs"))
    if packs:
        out.append(_h2("Rule packs"))
        out.append(_table(
            ["Pack", "Ruleset", "Outputs", "Matches golden", "Backends agree",
             "Compared", "Derived", "Mismatches"],
            [[p.get("pack", ""), p.get("ruleset", "") or "engine",
              ", ".join(_as_list(p.get("outputs"))),
              "yes" if p.get("matchesGolden") else "no",
              "yes" if p.get("backendsAgree") else "no",
              p.get("comparedBackend", ""), str(p.get("derivedCount", 0)),
              "; ".join(_as_list(p.get("mismatches"))) or "none"]
             for p in packs],
        ))
    out.append(_notes(d))
    return "\n".join(x for x in out if x)


def _render_exploit_frontier(d: dict) -> str:
    """Render exploit-frontier.json, the non-dominated exploit set.

    The frontier flag and the third axis carry the meaning here. An exploit is
    on the frontier because nothing beats it on ALL of profit, capital and
    detectability, so the table shows what dominates each one that is off it.
    Detectability is a proxy, and the basis column is what lets a reader
    disagree with it rather than take the number. (#3367, #2095)
    """
    parts: list[str] = [_h1("Exploit Frontier")]
    parts.append(
        f"**Status:** {d.get('status') or 'skipped'} | "
        f"**On frontier:** {d.get('frontierSize', 0)} of "
        f"{d.get('exploitsConsidered', 0)} | "
        f"**Unranked:** {len(_as_list(d.get('unranked')))} "
        # The unpriced split is the difference between "we had no row for it"
        # and "the row held no measurement", and only the second says the
        # ledger ran and decided nothing about this exploit. (#3706)
        f"({d.get('unpricedCount', 0)} unpriced)"
    )
    if d.get("skippedReason"):
        parts.append(f"> WARNING: {d['skippedReason']}")
    parts.append(_notes(d))

    entries = _as_list(d.get("entries"))
    if entries:
        parts.append(_h2("Trade-off surface"))
        parts.append(_table(
            ["On frontier", "Exploit", "Profit", "Capital", "Detectability",
             "Basis", "Dominated by"],
            [["yes" if e.get("onFrontier") else "no",
              f"{e.get('id', '')} {e.get('title', '')}".strip(),
              str(e.get("profit", 0)), str(e.get("capital", 0)),
              str(e.get("detectability", 0)), e.get("detectabilityBasis", ""),
              ", ".join(str(x) for x in _as_list(e.get("dominatedBy"))) or "nothing"]
             for e in entries],
        ))
    unranked = _as_list(d.get("unranked"))
    if unranked:
        parts.append(_h2(f"Unranked ({len(unranked)})"))
        parts.append(
            "_These chains carry no price, so they are reported rather than "
            "placed. An unpriced attack ranked at zero cost would sit on the "
            "frontier and dominate every priced one._"
        )
        parts.append(_table(
            ["Exploit", "Why"],
            [[f"{u.get('id', '')} {u.get('title', '')}".strip(), u.get("reason", "")]
             for u in unranked],
        ))
    return "\n".join(x for x in parts if x)


def _render_monitor_placement(d: dict) -> str:
    """Render monitor-placement.json, the budgeted monitor set.

    The uncovered table is the load-bearing half: it is the list of value paths
    that will not be watched, split by whether the gap is in the monitor set or
    in the budget. Those call for opposite actions, so they are never merged.
    (#3367, #2092)
    """
    parts: list[str] = [_h1("Monitor Placement")]
    parts.append(
        f"**Status:** {d.get('status') or 'skipped'} | "
        f"**Spent:** {d.get('spent', 0)}/{d.get('budget', 0)} | "
        f"**Within budget:** {'yes' if d.get('withinBudget') else 'no'} | "
        f"**Full coverage:** {'yes' if d.get('fullCoverage') else 'no'} | "
        f"**Flows:** {len(_as_list(d.get('flows')))}"
    )
    if d.get("skippedReason"):
        parts.append(f"> WARNING: {d['skippedReason']}")
    parts.append(_notes(d))

    chosen = _as_list(d.get("chosen"))
    if chosen:
        parts.append(_h2(f"Chosen ({len(chosen)})"))
        parts.append(_table(
            ["Monitor", "Type", "Cost", "Cost basis", "Covers"],
            [[c.get("id", ""), c.get("type", ""), str(c.get("cost", 0)),
              c.get("costBasis", ""),
              ", ".join(str(x) for x in _as_list(c.get("covers")))]
             for c in chosen],
        ))
    uncovered = _as_list(d.get("uncovered"))
    if uncovered:
        parts.append(_h2(f"Left unwatched ({len(uncovered)})"))
        parts.append(_table(
            ["Value flow", "Why", "Would be covered by"],
            [[u.get("flow", ""), u.get("reason", ""),
              ", ".join(str(x) for x in _as_list(u.get("coveredBy"))) or "nothing"]
             for u in uncovered],
        ))
    rejected = _as_list(d.get("rejected"))
    if rejected:
        parts.append(_h2(f"Not placed ({len(rejected)})"))
        parts.append(_table(
            ["Monitor", "Type", "Cost", "Covers"],
            [[c.get("id", ""), c.get("type", ""), str(c.get("cost", 0)),
              ", ".join(str(x) for x in _as_list(c.get("covers"))) or "no named flow"]
             for c in rejected],
        ))
    return "\n".join(x for x in parts if x)


def _render_concolic_seeds(d: dict) -> str:
    """Render concolic-seeds.json, the inputs solved past the coverage wall.

    The status line carries the meaning. `no-history` means nobody measured
    whether the fuzzer plateaued, which is not the same as measuring that it had
    not, and a reader who takes the two as the same will read an unmeasured
    campaign as a finished one. (#3367, #2112)
    """
    parts: list[str] = [_h1("Concolic Seeds")]
    status = d.get("status") or "skipped"
    parts.append(
        f"**Status:** {status} | "
        f"**Plateaued:** {'yes' if d.get('plateaued') else 'no'} | "
        f"**Seeds:** {len(_as_list(d.get('seeds')))} | "
        f"**Unreached functions:** {len(_as_list(d.get('uncoveredFunctions')))}"
    )
    # Which upstream named the unreached set, and which were looked for. The
    # tool used to read only the p8 dashboard, which a p5 run never has, so
    # naming the source is what makes the fallback visible. (#3432)
    seen = _as_list(d.get("coverageSourcesSeen"))
    if d.get("coverageSource") or seen:
        parts.append(
            f"**Unreached set from:** {d.get('coverageSource') or 'nothing'} "
            f"(looked at: {', '.join(str(s) for s in seen) or 'nothing'})")
    history = _as_list(d.get("coverageHistory"))
    if history:
        parts.append(
            "**Coverage per round:** " + " -> ".join(str(x) for x in history))
    observations = _as_list(d.get("coverageObservations"))
    if observations:
        parts.append(_h2(f"Coverage observations ({len(observations)})"))
        parts.append(
            "_One row per DISTINCT upstream measurement. Re-reading a file "
            "nobody regenerated is not a round, so a plateau is never inferred "
            "from one that never happened._"
        )
        parts.append(_table(
            ["Measurement", "Source", "Unreached", "Newly reached"],
            [[o.get("measurementId", ""), o.get("source", ""),
              str(o.get("uncovered", 0)), str(o.get("reached", 0))]
             for o in observations if isinstance(o, dict)],
        ))
    if d.get("skippedReason"):
        parts.append(f"> WARNING: {d['skippedReason']}")
    parts.append(_notes(d))

    seeds = _as_list(d.get("seeds"))
    if seeds:
        parts.append(_h2(f"Solved seeds ({len(seeds)})"))
        parts.append(_table(
            ["Variable", "Value", "Branch", "Solved by"],
            [[s.get("var", ""), s.get("value", ""), s.get("branch", ""),
              s.get("solvedBy", "")] for s in seeds],
        ))
    dead = _as_list(d.get("deadBranches"))
    if dead:
        parts.append(_h2(f"Dead branches ({len(dead)})"))
        parts.append(
            "_No input satisfies these guards, so the code behind them is "
            "unreachable. That is a finding about the contract, not a gap in "
            "the campaign._"
        )
        parts.append(_table(
            ["Branch", "Guard"],
            [[b.get("branch", ""), b.get("guard", "")] for b in dead],
        ))
    symbolic = _as_list(d.get("needsSymbolic"))
    if symbolic:
        parts.append(_h2(f"Need a symbolic engine ({len(symbolic)})"))
        parts.append(_table(
            ["Branch", "Guard", "Why"],
            [[b.get("branch", ""), b.get("guard", ""), b.get("reason", "")]
             for b in symbolic],
        ))
    return "\n".join(x for x in parts if x)


def _render_autofix_patch(d: dict) -> str:
    """Render autofix-patch.json, the mechanical fixes as diffs.

    The banner says NOT APPLIED, because a reader who takes these as landed
    changes would re-run remediation-check against a tree that never changed and
    read the still-open finding as a failed fix. (#3367, #2098)
    """
    parts: list[str] = [_h1("Mechanical Remediation Patches")]
    parts.append(
        f"**Status:** {d.get('status') or 'skipped'} | "
        f"**Engine:** {d.get('engine') or 'none'} | "
        f"**Files patched:** {d.get('filesPatched', 0)} | "
        f"**Rules fired:** {len(_as_list(d.get('rulesFired')))}"
    )
    parts.append(
        "> **These patches are NOT applied.** Review each diff, apply it "
        "yourself, then re-run `remediation-check`."
    )
    if not d.get("engineAvailable") and d.get("status") == "run":
        parts.append(
            "_No structural engine was installed, so these diffs come from the "
            "textual applier. They are not AST-precise._"
        )
    if d.get("skippedReason"):
        parts.append(f"> WARNING: {d['skippedReason']}")
    parts.append(_notes(d))

    for patch in _as_list(d.get("patches")):
        parts.append(_h2(patch.get("file", "")))
        rules = ", ".join(str(r) for r in _as_list(patch.get("rulesApplied")))
        parts.append(f"_Rules: {rules or 'none'}_")
        diff = str(patch.get("diff") or "")
        if diff:
            parts.append("```diff\n" + diff.rstrip("\n") + "\n```")
    unmatched = _as_list(d.get("unmatchedRules"))
    if unmatched:
        parts.append(_h2(f"Rules that produced no patch ({len(unmatched)})"))
        parts.append(_table(
            ["Rule", "What it fixes", "Why it did not fire"],
            [[u.get("id", ""), u.get("description", ""), u.get("reason", "")]
             for u in unmatched],
        ))
    return "\n".join(x for x in parts if x)


def _render_monotonicity(d: dict) -> str:
    """Render monotonicity.json, the per-variable transition verdicts.

    The withheld table and the wrapping-arithmetic list are the load-bearing
    halves: a variable with no verdict because the domain cannot speak about it,
    and a contract with no verdicts at all because its pragma wraps, both read
    as "clean" if they are only ever counted. (#3367, #3101)
    """
    parts: list[str] = [_h1("Monotonicity")]
    parts.append(
        f"**Status:** {d.get('status') or 'skipped'} | "
        f"**Contracts:** {d.get('contractsAnalyzed', 0)} | "
        f"**Candidates:** {len(_as_list(d.get('candidates')))} | "
        f"**Review leads:** {len(_as_list(d.get('reviewLeads')))} | "
        f"**Monitor seeds:** {len(_as_list(d.get('monitorSeeds')))}"
    )
    if d.get("skippedReason"):
        parts.append(f"> WARNING: {d['skippedReason']}")
    wrapping = _as_list(d.get("wrappingArithmetic"))
    if wrapping:
        parts.append(
            "> **No verdict at all for:** " + ", ".join(str(c) for c in wrapping)
            + ". Their pragma predates checked arithmetic, so an addition wraps "
            "and no direction survives an overflow."
        )
    parts.append(_notes(d))

    leads = _as_list(d.get("reviewLeads"))
    if leads:
        parts.append(_h2(f"Name promises a direction the code does not hold ({len(leads)})"))
        parts.append(_table(
            ["Variable", "Expected", "Verdict", "Why"],
            [[x.get("variable", ""), x.get("expected", ""), x.get("verdict", ""),
              x.get("reason", "")] for x in leads],
        ))
    candidates = _as_list(d.get("candidates"))
    if candidates:
        parts.append(_h2(f"Candidate invariants ({len(candidates)})"))
        parts.append(_table(
            ["Invariant", "Read off"],
            [[x.get("invariant", ""),
              ", ".join(str(e) for e in _as_list(x.get("entryPoints")))]
             for x in candidates],
        ))
    for row in _as_list(d.get("contracts")):
        withheld = _as_list(row.get("withheld"))
        if not withheld:
            continue
        parts.append(_h2(f"Withheld in {row.get('contract', '')}"))
        parts.append(
            "_The domain cannot speak about these, so they carry no verdict "
            "rather than an approximated one._"
        )
        parts.append(_table(
            ["Variable", "Why"],
            [[w.get("variable", ""), w.get("reason", "")] for w in withheld],
        ))
    return "\n".join(x for x in parts if x)


_RENDERERS: dict[str, Callable[[dict], str]] = {
    # Phase 0
    "scope.json": _render_scope,
    "provenance.json": _render_provenance,
    "target-profile.json": _render_target_profile,
    "effort-estimate.json": _render_effort_estimate,
    "deployment-set.json": _render_deployment_set,
    "targets.json": _render_targets,
    "sbom.json": _render_sbom,
    "engagement-terms.json": _render_engagement_terms,
    "intake.json": _render_intake,
    "rule-equivalence.json": _render_rule_equivalence,
    "scope-conflicts.json": _render_scope_conflicts,
    # Phase 1
    "environment.json": _render_environment,
    "fingerprint.json": _render_fingerprint,
    "skeleton.json": _render_skeleton,
    "actors.json": _render_actors,
    "value-flow.json": _render_value_flow,
    "attack-surface.json": _render_attack_surface,
    "recon.json": _render_recon,
    "visualizations.json": _render_visualizations,
    "graph-analysis.json": _render_graph_analysis,
    "zk-provenance.json": _render_zk_provenance,
    "fork-delta.json": _render_fork_delta,
    "reaudit-delta.json": _render_reaudit_delta,
    # Phase 1 — composability detectors
    "composability-assumptions.json": _render_composability_assumptions,
    "token-compatibility.json": _render_token_compatibility,
    "read-only-reentrancy.json": _render_read_only_reentrancy,
    # Phase 2
    "threat-model.json": _render_threat_model,
    "attack-scenarios.json": _render_attack_scenarios,
    "mitigation-cutset.json": _render_mitigation_cutset,
    "privilege-minimization.json": _render_privilege_minimization,
    "review-allocation.json": _render_review_allocation,
    "checklist.json": _render_checklist,
    "invariants.json": _render_invariants,
    "invariants-consolidated.json": _render_consolidated_invariants,
    "invariant-suite.json": _render_invariant_suite,
    "design-model-check.json": _render_design_model_check,
    "temporal-invariants.json": _render_temporal_invariants,
    "adversary-hypotheses.json": _render_adversary_hypotheses,
    "vm-semantic-diff.json": _render_vm_semantic_diff,
    "message-lifecycle.json": _render_message_lifecycle,
    "config-interactions.json": _render_config_interactions,
    "oapp-integration-misuse.json": _render_oapp_integration_misuse,
    "cross-chain-code-scan.json": _render_cross_chain_code_scan,
    "assumption-liveness.json": _render_assumption_liveness,
    "scenario-harnesses.json": _render_scenario_harnesses,
    "state-machine-analysis.json": _render_state_machine_analysis,
    # Phase 3
    "static-analysis.json": _render_static_analysis,
    "triage.json": _render_triage,
    "coverage-analysis.json": _render_coverage_analysis,
    # Phase 4
    "review-prep.json": _render_review_prep,
    "review-workspace.json": _render_review_workspace,
    "async-composition.json": _render_async_composition,
    "lifecycle-review.json": _render_lifecycle_review,
    "surface-sweep.json": _render_surface_sweep,
    "business-logic-review.json": _render_business_logic_review,
    "lane-briefing.json": _render_lane_briefing,
    "lane-convergence.json": _render_lane_convergence,
    "lane-shard-merge.json": _render_lane_shard_merge,
    "differential-harness.json": _render_differential_harness,
    "reference-differential.json": _render_reference_differential,
    "metamorphic.json": _render_metamorphic,
    "scenario-seeds.json": _render_scenario_seeds,
    "bugbench.json": _render_bugbench,
    "findings.json": _render_findings,
    "suspicious-sites.json": _render_suspicious_sites,
    "exploit-candidates.json": _render_exploit_candidates,
    "untested-invariants.json": _render_untested_invariants,
    # Phase 5
    "test-prep.json": _render_test_prep,
    "invariant-derivation.json": _render_invariant_derivation,
    "invariant-discharge.json": _render_invariant_discharge,
    "interface-contracts.json": _render_interface_contracts,
    "bridge-interface-contracts.json": _render_bridge_contracts,
    "correlation.json": _render_correlation,
    "taint.json": _render_taint_scan,
    "solql.json": _render_solql,
    "negative-space.json": _render_negative_space,
    "test-workspace.json": _render_test_workspace,
    "test-results.json": _render_test_results,
    "mutation-results.json": _render_mutation_results,
    "invariant-kill-rate.json": _render_invariant_kill_rate,
    "gas-dos.json": _render_gas_dos,
    "incentive-simulation.json": _render_incentive_sim,
    "fork-testing.json": _render_fork_testing,
    "two-instance-harness.json": _render_two_instance_harness,
    # Phase 6
    "exploit-prep.json": _render_exploit_prep,
    "exploit-validation.json": _render_exploit_validation,
    "validated-findings.json": _render_validated_findings,
    "economic-modeling.json": _render_economic_modeling,
    "exploit-chains.json": _render_exploit_chains,
    "optimal-exploit-chains.json": _render_optimal_exploit_chains,
    "chain-verification.json": _render_chain_verification,
    "profitability-ledger.json": _render_profitability_ledger,
    "exploit-frontier.json": _render_exploit_frontier,
    "economic-optimum.json": _render_economic_optimum,
    "economic-attack-paths.json": _render_economic_attack_paths,
    "author-field-tasks.json": _render_author_field_tasks,
    "author-field-proposals.json": _render_author_field_proposals,
    "finding-proposal-tasks.json": _render_finding_proposal_tasks,
    "finding-proposals-applied.json": _render_finding_proposals_applied,
    "severity-decision-tasks.json": _render_severity_decision_tasks,
    "severity-decisions-applied.json": _render_severity_decisions_applied,
    "report-writeup-tasks.json": _render_report_writeup_tasks,
    "report-writeups-applied.json": _render_report_writeups_applied,
    "rootcause-verdict-tasks.json": _render_rootcause_verdict_tasks,
    "rootcause-verdicts.json": _render_rootcause_verdicts,
    # Phase 7
    "severity-prep.json": _render_severity_prep,
    "severity-calibration.json": _render_severity_calibration,
    "triaged-findings.json": _render_triaged_findings,
    # Phase 8
    "report-prep.json": _render_report_prep,
    "report-validation.json": _render_report_validation,
    "report.json": _render_report,
    "coverage.json": _render_coverage_dashboard,
    "gas-optimizations.json": _render_gas_optimizations,
    "disclosure.json": _render_disclosure,
    # Phase 9
    "remediation.json": _render_remediation,
    # Phase 10 — the monitor-lowering track (#3367)
    "monitor-patterns.json": _render_monitor_patterns,
    "compiled-monitors.json": _render_compiled_monitors,
    # Phase 10.9 — budgeted monitor placement (#3367, #2092)
    "monitor-placement.json": _render_monitor_placement,
    # Phase 5B.9 — concolic seeds past the coverage wall (#3367, #2112)
    "concolic-seeds.json": _render_concolic_seeds,
    # Phase 9.6 — mechanical remediation patches (#3367, #2098)
    "autofix-patch.json": _render_autofix_patch,
    # Phase 3.2.7 — the monotonicity domain (#3367, #3101)
    "monotonicity.json": _render_monotonicity,
}


# ---------------------------------------------------------------------------
# HTML rendering (client-ready report deliverable)
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
_SEVERITY_COLORS = {
    "critical": "#8b0000",
    "high": "#c0392b",
    "medium": "#d68910",
    "low": "#2874a6",
    "informational": "#616a6b",
}

_HTML_CSS = """
:root { color-scheme: light dark; --accent: #2874a6; --accent-fg: #fff; }
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.55; margin: 0; padding: 2rem; max-width: 60rem; margin: 0 auto;
  color: #1a1a1a; background: #fff; }
h1 { font-size: 1.9rem; margin: 0 0 0.25rem; }
h2 { font-size: 1.3rem; margin: 2rem 0 0.75rem; border-bottom: 2px solid var(--accent); padding-bottom: 0.3rem; }
.brand { display: flex; align-items: center; gap: 1rem; border-bottom: 3px solid var(--accent);
  padding-bottom: 1rem; margin-bottom: 1.5rem; }
.brand img { max-height: 3rem; max-width: 12rem; }
.brand .who { font-size: 0.9rem; color: #555; }
.brand .who b { color: var(--accent); }
.viewtag { display: inline-block; background: var(--accent); color: var(--accent-fg);
  border-radius: 4px; padding: 0.1rem 0.55rem; font-size: 0.7rem; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.03em; vertical-align: middle; }
.meta { color: #555; font-size: 0.9rem; margin-bottom: 1.5rem; }
.meta span { margin-right: 1.25rem; }
.summary { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 1rem 0 0; }
.pill { color: #fff; border-radius: 999px; padding: 0.2rem 0.75rem; font-size: 0.85rem; font-weight: 600; }
.card { border: 1px solid #e0e0e0; border-left-width: 6px; border-radius: 6px;
  padding: 1rem 1.25rem; margin: 1rem 0; }
.card h3 { margin: 0 0 0.5rem; font-size: 1.1rem; }
.badge { display: inline-block; color: #fff; border-radius: 4px; padding: 0.1rem 0.5rem;
  font-size: 0.75rem; font-weight: 700; text-transform: uppercase; margin-right: 0.5rem; }
.field { margin: 0.4rem 0; }
.field b { color: #333; }
pre { background: #f5f5f5; border-radius: 4px; padding: 0.75rem; overflow-x: auto; font-size: 0.85rem; }
code { background: #f0f0f0; border-radius: 3px; padding: 0.05rem 0.3rem; font-size: 0.9em; }
table.trace { border-collapse: collapse; width: 100%; font-size: 0.85rem; }
table.trace th, table.trace td { border: 1px solid #ddd; padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }
table.trace th { background: #f5f5f5; }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #ddd;
  color: #888; font-size: 0.8rem; }
@media (prefers-color-scheme: dark) {
  body { color: #e6e6e6; background: #161616; }
  h2 { } .meta { color: #aaa; } .field b { color: #ddd; } .brand .who { color: #aaa; }
  .card { border-color: #333; } pre, code { background: #222; }
  table.trace th, table.trace td { border-color: #333; } table.trace th { background: #222; }
  footer { border-color: #333; color: #999; }
}
@media print {
  body { max-width: none; padding: 0; color: #000; background: #fff; }
  .card, pre, table.trace { page-break-inside: avoid; }
  h2 { page-break-after: avoid; }
}
"""

# Report views: which sections each audience-tailored rendering includes. (#1306)
#   full       — the complete technical deliverable (default; prior behaviour).
#   exec       — executive summary for non-technical stakeholders: prose,
#                severity distribution, and condensed findings (no PoC/code).
#   submission — per-platform submission body: findings with full technical
#                detail ordered by submissionOrder, minimal front-matter.
_REPORT_VIEWS = ("full", "exec", "submission")


def _esc(value: object) -> str:
    from html import escape

    return escape(str(value if value is not None else ""))


def _severity_key(sev: str) -> str:
    s = (sev or "").strip().lower()
    return s if s in _SEVERITY_COLORS else "informational"


def _theme_css(theme: dict) -> str:
    """Return a ``:root`` override block for the client/auditor *theme*, or ``""``.

    Only colour tokens are emitted here; a logo (if any) is embedded in the
    branding header. Any non-``data:`` logo URL is dropped by the caller so the
    document stays fully self-contained.
    """
    overrides = []
    accent = str(theme.get("primaryColor") or theme.get("accentColor") or "").strip()
    if accent:
        overrides.append(f"--accent: {accent};")
    fg = str(theme.get("accentTextColor") or "").strip()
    if fg:
        overrides.append(f"--accent-fg: {fg};")
    if not overrides:
        return ""
    return "\n:root { " + " ".join(overrides) + " }\n"


def _brand_header(theme: dict) -> str:
    """Return a branding header (logo + client/auditor names) or ``""``."""
    logo = str(theme.get("logo") or "").strip()
    client = str(theme.get("clientName") or "").strip()
    auditor = str(theme.get("auditorName") or "").strip()
    if not (logo.startswith("data:") or client or auditor):
        return ""
    bits = []
    if logo.startswith("data:"):
        bits.append(f"<img src='{_esc(logo)}' alt='logo'>")
    who = []
    if client:
        who.append(f"<div>Prepared for <b>{_esc(client)}</b></div>")
    if auditor:
        who.append(f"<div>Prepared by <b>{_esc(auditor)}</b></div>")
    if who:
        bits.append(f"<div class='who'>{''.join(who)}</div>")
    return f"<div class='brand'>{''.join(bits)}</div>"


def _ordered_findings(findings: list, order: list) -> list:
    """Return *findings* sequenced by the ids in *order* (unlisted appended)."""
    if not order:
        return list(findings)
    by_id = {f.get("id"): f for f in findings if f.get("id")}
    seen: set = set()
    out = []
    for fid in order:
        f = by_id.get(fid)
        if f is not None and id(f) not in seen:
            out.append(f)
            seen.add(id(f))
    for f in findings:
        if id(f) not in seen:
            out.append(f)
            seen.add(id(f))
    return out


def _render_report_html(d: dict, theme: dict | None = None, view: str = "full") -> str:
    theme = theme or {}
    view = view if view in _REPORT_VIEWS else "full"
    findings = d.get("findings", []) or []
    meta = d.get("meta", {}) or {}

    parts: list[str] = []
    brand = _brand_header(theme)
    if brand:
        parts.append(brand)

    title = _esc(meta.get("scope") or "Audit Report")
    if view != "full":
        tag = "Executive Summary" if view == "exec" else "Submission"
        parts.append(f"<h1>{title} <span class='viewtag'>{tag}</span></h1>")
    else:
        parts.append(f"<h1>{title}</h1>")

    meta_bits = []
    for label, key in (("Auditor", "auditor"), ("Platform", "platform"),
                       ("Date", "date"), ("Commit", "commitHash")):
        if meta.get(key):
            meta_bits.append(f"<span><b>{label}:</b> {_esc(meta[key])}</span>")
    if meta_bits:
        parts.append(f"<div class='meta'>{''.join(meta_bits)}</div>")

    # Severity distribution pills. Canonical findings only: a record with a
    # non-empty `duplicateOf` is a linked instance, not a distinct finding, and
    # counting it inflated the headline pill above the authored exec summary —
    # the same double-count the Markdown severity table carried. (#3801)
    counts: dict[str, int] = {}
    dup_instances = 0
    for f in findings:
        if str(f.get("duplicateOf") or "").strip():
            dup_instances += 1
            continue
        counts[_severity_key(f.get("severity", ""))] = (
            counts.get(_severity_key(f.get("severity", "")), 0) + 1
        )
    if counts or dup_instances:
        pills = []
        for sev in _SEVERITY_ORDER:
            if counts.get(sev):
                color = _SEVERITY_COLORS[sev]
                pills.append(
                    f"<span class='pill' style='background:{color}'>"
                    f"{counts[sev]} {sev}</span>"
                )
        if dup_instances:
            pills.append(
                f"<span class='pill' style='background:#9aa0a6'>"
                f"{dup_instances} duplicate instances</span>"
            )
        parts.append(f"<div class='summary'>{''.join(pills)}</div>")

    # Prose front-matter — omitted from the platform-submission body.
    if view != "submission":
        cov_lines = _coverage_limitation_lines(d)
        if cov_lines:
            parts.append("<h2>Coverage &amp; Limitations</h2>")
            parts.append("<ul>")
            for line in cov_lines:
                parts.append(f"<li>{_esc(line)}</li>")
            parts.append("</ul>")

        if d.get("executiveSummary"):
            parts.append("<h2>Executive Summary</h2>")
            parts.append(f"<p>{_esc(d['executiveSummary'])}</p>")

        if d.get("systemOverview"):
            parts.append("<h2>System Overview</h2>")
            parts.append(f"<p>{_esc(d['systemOverview'])}</p>")

    # The exec view condenses findings (no PoC/affected-code); submission and
    # full carry the complete technical detail. Submission honours the
    # platform submissionOrder so findings paste in the expected sequence.
    condensed = view == "exec"
    if view == "submission":
        findings = _ordered_findings(findings, d.get("submissionOrder", []) or [])

    if findings:
        # Canonical count in the heading; duplicate instances stay in the body
        # (each tagged "Duplicate of: …") but do not inflate the headline. (#3801)
        _canonical_n = sum(
            1 for f in findings if not str(f.get("duplicateOf") or "").strip())
        _dup_n = len(findings) - _canonical_n
        _fh = f"Findings ({_canonical_n}"
        if _dup_n:
            _fh += f", +{_dup_n} duplicate instances listed inline"
        _fh += ")"
        parts.append(f"<h2>{_fh}</h2>")
        for f in findings:
            sev = _severity_key(f.get("severity", ""))
            color = _SEVERITY_COLORS[sev]
            parts.append(f"<div class='card' style='border-left-color:{color}'>")
            parts.append(
                f"<h3><span class='badge' style='background:{color}'>"
                f"{_esc(f.get('severity', '?'))}</span>"
                f"{_esc(f.get('title', ''))} "
                f"<code>{_esc(f.get('id', ''))}</code></h3>"
            )
            # CWE/SWC tags and cross-tier corroboration ride on the header, so
            # the condensed exec view keeps them too — they are one short line
            # and they are what a reader triages by. (#2199, #2197)
            tag_bits: list[str] = []
            for tag in (f.get("cwe"), f.get("swc")):
                if tag:
                    parts_tag = _esc(str(tag))
                    tag_bits.append(f"<span class='pill tag'>{parts_tag}</span>")
            if tag_bits:
                parts.append(f"<div class='tags'>{''.join(tag_bits)}</div>")
            # The cross-tier merge ledger is internal bookkeeping: a list of
            # source ids the submission reader cannot resolve, and evidence of
            # how many other candidates the run produced. It stays in the full
            # and exec views and is dropped from the submission body. (#3466)
            merged = [str(m) for m in (f.get("mergedFrom") or []) if m]
            if merged and view != "submission":
                parts.append(
                    f"<div class='field'><b>Corroborated by:</b> "
                    f"{_esc(', '.join(merged))}</div>"
                )
            elif merged:
                parts.append(
                    f"<div class='field'><b>Corroborated by:</b> "
                    f"{len(merged)} independent finding(s) at the same "
                    f"code locus</div>"
                )
            # p7's retained-duplicate cluster. Like the merge ledger it names
            # another row of the findings table, so it goes the same way in a
            # submission read in isolation. (#3672, #3466)
            dup = str(f.get("duplicateOf") or "")
            if dup and view != "submission":
                parts.append(
                    f"<div class='field'><b>Duplicate of:</b> "
                    f"{_esc(dup)}</div>"
                )
            # The narrative body, above the root cause. (#1664, #2199)
            if not condensed and f.get("description"):
                parts.append(f"<p class='desc'>{_esc(f['description'])}</p>")
            fields = (("Impact", "impact"), ("Recommendation", "recommendation")) \
                if condensed else \
                (("Confidence", "confidence"), ("Root Cause", "rootCause"),
                 ("Attack Scenario", "attackScenario"), ("Impact", "impact"),
                 ("Recommendation", "recommendation"))
            for label, key in fields:
                if f.get(key):
                    parts.append(
                        f"<div class='field'><b>{label}:</b> {_esc(f[key])}</div>"
                    )
            if not condensed and f.get("affectedCode"):
                parts.append(
                    f"<div class='field'><b>Affected Code:</b> "
                    f"<code>{_esc(f['affectedCode'])}</code></div>"
                )
            if not condensed and f.get("poc"):
                parts.append(f"<pre>{_esc(f['poc'])}</pre>")
            # The PoC's terminal output, beside the PoC in the HTML deliverable
            # too. `report.md` and `report.html` render the same `report.json`,
            # and a section present in one and missing from the other is two
            # documents disagreeing about how well the finding is evidenced.
            # `<pre>` because it is fixed-width output whose indentation is
            # part of the evidence. (#3781)
            if not condensed and f.get("observedResult"):
                parts.append(
                    f"<div class='field'><b>Observed Result:</b></div>"
                    f"<pre>{_esc(f['observedResult'])}</pre>"
                )
            # Per-finding disclosure track / embargo (#1207) — rendered nowhere
            # before. Kept out of the platform-submission body. (#2199)
            disc_line = _disclosure_summary(f)
            if view == "full" and disc_line:
                parts.append(
                    f"<div class='field'><b>Disclosure:</b> {_esc(disc_line)}</div>"
                )
            parts.append("</div>")

    info = d.get("informationals", []) or []
    if info and view != "submission":
        parts.append(f"<h2>Informationals ({len(info)})</h2>")
        parts.append("<ul>" + "".join(f"<li>{_esc(i)}</li>" for i in info) + "</ul>")

    # The gas deliverable. Omitted from `submission`, which is one SECURITY
    # finding's body: on the platforms that award a gas pot it is a separate
    # submission, so pasting it into a security form is wrong twice. (#3674)
    gas = [g for g in (d.get("gasOptimizations") or []) if isinstance(g, dict)]
    if gas and view != "submission":
        parts.append(f"<h2>Gas Optimizations ({len(gas)})</h2>")
        parts.append(
            "<p class='desc'>A separate submission on Code4rena and "
            "CodeHawks, judged on its own and awarded from its own pot. Not "
            "counted in the severity summary.</p>")
        parts.append(
            "<table><thead><tr><th>ID</th><th>Instance</th><th>Pattern</th>"
            "<th>Est. saving</th><th>Suggested change</th></tr></thead><tbody>"
            + "".join(
                "<tr>" + "".join(
                    f"<td>{_esc(cell)}</td>" for cell in (
                        str(g.get("id") or ""),
                        ":".join(p for p in (str(g.get("file") or ""),
                                             str(g.get("line") or ""))
                                 if p and p != "0"),
                        str(g.get("pattern") or ""),
                        str(g.get("estimatedSaving") or ""),
                        str(g.get("suggestedChange") or g.get("title") or ""),
                    )) + "</tr>"
                for g in gas)
            + "</tbody></table>")

    # Chained exploits, token compatibility, and traceability are full-technical
    # detail — omitted from the condensed exec view.
    chains = (d.get("chainedExploits", []) or []) if view != "exec" else []
    if chains:
        parts.append(f"<h2>Chained Exploits ({len(chains)})</h2>")
        for chain in chains:
            sev = _severity_key(chain.get("combinedSeverity", ""))
            color = _SEVERITY_COLORS[sev]
            parts.append(f"<div class='card' style='border-left-color:{color}'>")
            parts.append(
                f"<h3><span class='badge' style='background:{color}'>"
                f"{_esc(chain.get('combinedSeverity', '?'))}</span>"
                f"{_esc(chain.get('title', ''))} "
                f"<code>{_esc(chain.get('id', ''))}</code></h3>"
            )
            if chain.get("combinedImpact"):
                parts.append(
                    f"<div class='field'><b>Combined Impact:</b> "
                    f"{_esc(chain['combinedImpact'])}</div>"
                )
            if chain.get("rationale"):
                parts.append(
                    f"<div class='field'><b>Rationale:</b> "
                    f"{_esc(chain['rationale'])}</div>"
                )
            steps = chain.get("steps", []) or []
            if steps:
                rows = [
                    "<tr><th>#</th><th>Role</th><th>Finding</th>"
                    "<th>Classification</th><th>Postcondition</th></tr>"
                ]
                for s in steps:
                    fid = s.get("findingId", "") + (
                        " (candidate)"
                        if s.get("provenance", "validated") != "validated" else ""
                    )
                    rows.append(
                        f"<tr><td>{_esc(str(s.get('order', '')))}</td>"
                        f"<td>{_esc(s.get('role', ''))}</td>"
                        f"<td>{_esc(fid)}</td>"
                        f"<td>{_esc(s.get('classification', ''))}</td>"
                        f"<td>{_esc(s.get('postcondition', ''))}</td></tr>"
                    )
                parts.append("<table>" + "".join(rows) + "</table>")
            parts.append("</div>")

    token_compat = (d.get("tokenCompatibility", {}) or {}) if view != "exec" else {}
    tc_sections = _token_compat_sections(token_compat) if token_compat else []
    if tc_sections:
        parts.append("<h2>Token &amp; Signature Compatibility</h2>")
        for tc_title, tc_headers, tc_rows in tc_sections:
            parts.append(f"<h3>{_esc(tc_title)}</h3>")
            head = "<tr>" + "".join(f"<th>{_esc(h)}</th>" for h in tc_headers) + "</tr>"
            body = "".join(
                "<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in tc_row) + "</tr>"
                for tc_row in tc_rows
            )
            parts.append(f"<table>{head}{body}</table>")

    # The mitigation cut-set answers "which N fixes close the most attack paths",
    # which is a remediation-planning answer rather than an executive one, so it
    # follows the same view gate as the other technical folds. (#3376)
    cut_set = (d.get("mitigationCutSet", {}) or {}) if view != "exec" else {}
    cut_fixes = [f for f in (cut_set.get("fixes") or []) if isinstance(f, dict)]
    if cut_fixes:
        parts.append("<h2>Mitigation Cut-Set</h2>")
        if cut_set.get("summary"):
            parts.append(f"<div class='field'>{_esc(str(cut_set['summary']))}</div>")
        rows = [
            "<tr><th>Rank</th><th>Guard</th><th>Paths severed</th>"
            "<th>Coverage</th><th>Top plausibility</th></tr>"
        ]
        for f in cut_fixes:
            pct = f"{float(f.get('coverage') or 0) * 100:.0f}%"
            rows.append(
                f"<tr><td>{_esc(str(f.get('rank', '')))}</td>"
                f"<td>{_esc(str(f.get('leaf', '')))}</td>"
                f"<td>{_esc(str(f.get('pathsSevered', 0)))}</td>"
                f"<td>{_esc(pct)}</td>"
                f"<td>{_esc(str(f.get('topPlausibility', '')))}</td></tr>"
            )
        parts.append("<table>" + "".join(rows) + "</table>")

    trace = (d.get("traceability", []) or []) if view == "full" else []
    if trace:
        parts.append("<h2>Traceability</h2>")
        rows = [
            "<tr><th>Finding</th><th>Source</th><th>PoC</th>"
            "<th>Invariant / Monitor</th></tr>"
        ]
        live = _live_titles(d)
        for t in trace:
            src = " ".join(
                x for x in (t.get("sourcePhase", ""), t.get("sourceId", "")) if x
            )
            fid = t.get("findingId", "")
            label = f"{fid} {live.get(fid, t.get('title', ''))}".strip()
            # A blank PoC cell hid whether the row means "no PoC needed" or
            # "the PoC was an unimplemented scaffold and was suppressed"; the
            # status carries the difference. (#3614)
            poc = (t.get("pocFile", "") or t.get("pocCommand", "")
                   or t.get("pocStatus", ""))
            rows.append(
                "<tr>"
                f"<td>{_esc(label)}</td>"
                f"<td>{_esc(src)}</td>"
                f"<td>{_esc(poc)}</td>"
                f"<td>{_esc(t.get('invariantViolated', ''))}</td>"
                "</tr>"
            )
        parts.append(
            "<table class='trace'>" + "".join(rows) + "</table>"
        )

    auditor = str(theme.get("auditorName") or "").strip() or meta.get("auditor", "")
    if auditor:
        parts.append(f"<footer>Report generated by {_esc(auditor)}.</footer>")

    body = "\n".join(parts)
    doc_title = _esc(meta.get("scope") or "Audit Report")
    css = _HTML_CSS + _theme_css(theme)
    return (
        "<!doctype html>\n<html lang='en'>\n<head>\n"
        "<meta charset='utf-8'>\n"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>\n"
        f"<title>{doc_title}</title>\n<style>{css}</style>\n"
        f"</head>\n<body>\n{body}\n</body>\n</html>\n"
    )


_HTML_RENDERERS: dict[str, Callable[..., str]] = {
    "report.json": _render_report_html,
}


def render_html(
    artifact_name: str,
    data: dict,
    *,
    theme: dict | None = None,
    view: str = "full",
) -> str:
    """Return a self-contained HTML document for *artifact_name*, or ``""``.

    ``theme`` supplies client/auditor branding (``clientName``, ``auditorName``,
    ``primaryColor``, ``accentTextColor``, and a self-contained ``data:`` URI
    ``logo``); a non-``data:`` logo is dropped so the document stays offline.
    ``view`` selects the audience-tailored rendering: ``"full"`` (default,
    complete technical deliverable), ``"exec"`` (condensed executive summary),
    or ``"submission"`` (per-platform submission body). The HTML carries a print
    stylesheet, so any browser's "Print → Save as PDF" produces the PDF
    deliverable without a runtime dependency. (#1306)
    """
    fn = _HTML_RENDERERS.get(artifact_name)
    if fn is None:
        return ""
    out = str(_redact(fn(data, theme=theme, view=view)))
    if view == "submission":
        out = _scrub_submission_ids(data, out)
    return out
